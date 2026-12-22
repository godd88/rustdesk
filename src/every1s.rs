use crate::{
    every1s_device as device, ipc, trusted_devices::config as host_config, RendezvousMediator,
};
use base::config::keys::{
    OPTION_CUSTOM_RENDEZVOUS_SERVER as ID_SERVER, OPTION_KEY as KEY, OPTION_RELAY_SERVER as RELAY,
};
use hbb_common::{
    anyhow::{anyhow, Context},
    bail,
    config::Config,
    tokio, ResultType,
};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    ffi::{c_char, CStr, CString},
    fs,
    io::ErrorKind,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    ptr,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};
use windows::Win32::{
    Foundation::{HANDLE, WAIT_TIMEOUT},
    System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

const IPC_CONNECT_MS: u64 = 1_000;
const REGISTRATION_WAIT: Duration = Duration::from_secs(25);
static BUSY: AtomicBool = AtomicBool::new(false);
static SETUP_GENERATION: AtomicU32 = AtomicU32::new(0);

struct RequestGuard;

impl RequestGuard {
    fn acquire() -> ResultType<Self> {
        BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| anyhow!("Another every1s request is still running"))?;
        Ok(Self)
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct Network {
    id_server: String,
    key: String,
    relay: String,
}

impl Network {
    fn current() -> Self {
        Self::from_options(&Config::get_options())
    }

    fn from_options(options: &HashMap<String, String>) -> Self {
        Self {
            id_server: options.get(ID_SERVER).cloned().unwrap_or_default(),
            key: options.get(KEY).cloned().unwrap_or_default(),
            relay: options.get(RELAY).cloned().unwrap_or_default(),
        }
    }

    fn write_to(&self, options: &mut HashMap<String, String>) {
        for (name, value) in [
            (ID_SERVER, &self.id_server),
            (KEY, &self.key),
            (RELAY, &self.relay),
        ] {
            options.insert(name.to_owned(), value.clone());
        }
    }

    async fn apply(self) -> ResultType<()> {
        host_config::update(move || {
            let mut options = Config::get_options();
            let old = Self::from_options(&options);
            self.write_to(&mut options);
            if Self::from_options(&host_config::effective_options(options.clone())) != self {
                bail!("RustDesk preset prevents changing the network settings");
            }
            host_config::set_options(options)?;
            let saved = host_config::stored_options().and_then(|options| {
                if Self::current() != self || Self::from_options(&options) != self {
                    bail!("RustDesk could not save the network settings");
                }
                Ok(())
            });
            if let Err(error) = saved {
                // Config::set_options can change the in-memory value even if
                // disk writes fail. Revert it so a restore can retry the write.
                let mut options = Config::get_options();
                old.write_to(&mut options);
                host_config::set_options(options)?;
                return Err(error);
            }
            if old.id_server != self.id_server || old.key != self.key {
                Config::set_key_confirmed(false);
                RendezvousMediator::restart();
            }
            Ok(())
        })
        .await
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct Binding {
    rustdesk_id: String,
    region: String,
}

#[derive(Deserialize, Serialize)]
struct Setup {
    owner_pid: u32,
    #[serde(default)]
    owner_sid: String,
    email: String,
    previous: Network,
    managed: Network,
    attested_id: Option<String>,
    #[serde(default)]
    relay_servers: Vec<String>,
    #[serde(default)]
    session: Option<SavedSession>,
}

#[derive(Deserialize, Serialize)]
struct SavedSession {
    origin: String,
    encrypted_token: String,
}

#[derive(Default, Deserialize, Serialize)]
struct State {
    bindings: HashMap<String, Binding>,
    setup: Option<Setup>,
}

fn state_path() -> PathBuf {
    Config::file().with_file_name("every1s-state.json")
}

fn device_key() -> ResultType<hbb_common::sodiumoxide::crypto::sign::SecretKey> {
    device::device_key(&Config::file().with_file_name("every1s-device.dpapi"))
}

impl State {
    async fn load() -> ResultType<Self> {
        host_config::update(|| match fs::read(state_path()) {
            Ok(contents) => Ok(serde_json::from_slice(&contents)?),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        })
        .await
    }

    async fn store(&self) -> ResultType<()> {
        let contents = serde_json::to_vec(self)?;
        host_config::update(move || device::atomic_write(&state_path(), &contents)).await
    }

    fn setup(&self) -> ResultType<&Setup> {
        self.setup.as_ref().context("Sign in to every1s first")
    }

    fn setup_mut(&mut self) -> ResultType<&mut Setup> {
        self.setup.as_mut().context("Sign in to every1s first")
    }

    async fn restore(&mut self) -> ResultType<()> {
        if let Some(setup) = &self.setup {
            setup.previous.clone().apply().await?;
            self.setup = None;
            self.store().await?;
            SETUP_GENERATION.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    async fn restore_incomplete(&mut self) -> ResultType<()> {
        if self
            .setup
            .as_ref()
            .is_some_and(|setup| setup.session.is_none())
        {
            self.restore().await?;
        }
        Ok(())
    }
}

pub(crate) async fn recover_interrupted() {
    if let Err(error) = async {
        let _guard = RequestGuard::acquire()?;
        State::load().await?.restore_incomplete().await
    }
    .await
    {
        hbb_common::log::warn!("Could not restore interrupted every1s setup: {error}");
    }
}

fn watch_account_process(process: OwnedHandle) {
    let generation = SETUP_GENERATION
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    tokio::spawn(async move {
        while SETUP_GENERATION.load(Ordering::Relaxed) == generation {
            // The handle stays valid and identifies the same process even if Windows reuses its PID.
            let wait = unsafe { WaitForSingleObject(HANDLE(process.as_raw_handle()), 0) };
            if wait != WAIT_TIMEOUT {
                if let Ok(_guard) = RequestGuard::acquire() {
                    if SETUP_GENERATION.load(Ordering::Relaxed) != generation {
                        return;
                    }
                    match async { State::load().await?.restore_incomplete().await }.await {
                        Ok(()) => return,
                        Err(error) => hbb_common::throttled_log!(
                            Duration::from_secs(30),
                            warn,
                            "Could not restore every1s settings after the account process exited: {error}"
                        ),
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

fn open_account_process(pid: u32) -> ResultType<OwnedHandle> {
    // SAFETY: OpenProcess returns an owned handle on success.
    let process = unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )?;
        OwnedHandle::from_raw_handle(handle.0)
    };
    Ok(process)
}

fn account_process_sid(process: &OwnedHandle) -> ResultType<String> {
    crate::platform::windows::process_user_sid_string(HANDLE(process.as_raw_handle()))
}

fn string_arg<'a>(args: &'a Value, name: &str, max_len: usize) -> ResultType<&'a str> {
    args[name]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= max_len && !value.contains('\0'))
        .with_context(|| format!("Invalid every1s argument {name}"))
}

fn email(args: &Value) -> ResultType<String> {
    let value = string_arg(args, "email", 254)?;
    Ok(value.trim().to_lowercase())
}

fn region(args: &Value) -> ResultType<String> {
    let value = string_arg(args, "region", 2)?;
    if !matches!(value, "ap" | "na" | "eu") {
        bail!("Invalid every1s region");
    }
    Ok(value.to_owned())
}

async fn registration(state: &mut State, args: &Value) -> ResultType<Value> {
    let digest = string_arg(args, "session_sha256", 64)?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("Invalid every1s session digest");
    }
    let key = host_config::update(device_key).await?;
    let setup = state.setup()?;
    // The existing rendezvous mediator handles UUID_MISMATCH. Only hbbs can
    // attest that the ID and RustDesk signing key are registered together.
    let verify = async {
        loop {
            if Network::current() != setup.managed {
                bail!("The managed RustDesk network settings changed");
            }
            if Config::get_key_confirmed() {
                let id = Config::get_id();
                let (secret, _) = Config::get_key_pair();
                if let Ok(receipt) =
                    device::registration(&setup.managed.id_server, &id, &secret, &key, digest).await
                {
                    if Config::get_id() == id && Network::current() == setup.managed {
                        return Ok((id, receipt));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    };
    let (id, receipt) = tokio::time::timeout(REGISTRATION_WAIT, verify)
        .await
        .context("Could not verify the RustDesk ID with the every1s ID server")??;
    state.setup_mut()?.attested_id = Some(id.clone());
    state.store().await?;
    Ok(json!({
        "rustdesk_id": id,
        "public_key": device::public_key(&key),
        "registration_receipt": receipt,
    }))
}

async fn dispatch(request: Value, peer_pid: Option<u32>) -> ResultType<Value> {
    let method = string_arg(&request, "method", 32)?;
    let args = &request["args"];
    let peer_pid = peer_pid.context("Windows could not identify the every1s account process")?;
    if method == "capabilities" {
        return Ok(json!(2));
    }

    let _guard = RequestGuard::acquire()?;
    let mut state = State::load().await?;
    if let Some(setup) = &state.setup {
        let authorized = if setup.session.is_some() {
            !setup.owner_sid.is_empty()
                && account_process_sid(&open_account_process(peer_pid)?)? == setup.owner_sid
        } else {
            setup.owner_pid == peer_pid
        };
        if !authorized {
            bail!("Another Windows account or RustDesk process owns the every1s session");
        }
    }
    match method {
        "resume" => {
            let origin = string_arg(args, "origin", 512)?;
            let Some(setup) = &state.setup else {
                return Ok(Value::Null);
            };
            let Some(saved) = &setup.session else {
                return Ok(Value::Null);
            };
            if saved.origin != origin {
                return Ok(Value::Null);
            }
            let binding = state
                .bindings
                .get(&setup.email)
                .context("Device has no saved binding")?;
            let token = device::unprotect_session_token(&saved.encrypted_token)?;
            return Ok(json!({
                "email": setup.email,
                "rustdesk_id": binding.rustdesk_id,
                "region": binding.region,
                "token": token,
            }));
        }
        "binding" => return Ok(serde_json::to_value(state.bindings.get(&email(args)?))?),
        "beginSetup" => {
            let email = email(args)?;
            let managed = Network {
                id_server: string_arg(args, "id_server", 512)?.to_owned(),
                key: string_arg(args, "key", 512)?.to_owned(),
                relay: String::new(),
            };
            let process = open_account_process(peer_pid)?;
            let owner_sid = account_process_sid(&process)?;
            // A journal left by an interrupted attempt still has the real
            // pre-login configuration. Restore it before starting over.
            state.restore().await?;
            state.setup = Some(Setup {
                owner_pid: peer_pid,
                owner_sid,
                email,
                previous: Network::current(),
                managed: managed.clone(),
                attested_id: None,
                relay_servers: Vec::new(),
                session: None,
            });
            state.store().await?;
            watch_account_process(process);
            managed.apply().await?;
            let managed = &state.setup()?.managed;
            if Config::get_rendezvous_servers() != vec![managed.id_server.clone()]
                || crate::common::get_key(true).await != managed.key
            {
                bail!("RustDesk preset overrides the every1s server settings");
            }
        }
        "registration" => return registration(&mut state, args).await,
        "sign" => {
            let message = string_arg(args, "message", 600)?;
            let setup = state.setup()?;
            let binding = state
                .bindings
                .get(&setup.email)
                .context("Device has no saved binding")?;
            let old_id = &binding.rustdesk_id;
            let new_id = setup
                .attested_id
                .as_deref()
                .context("Device registration is unverified")?;
            if !((old_id == new_id && message == format!("every1s-unbind-v1\n{old_id}"))
                || (old_id != new_id
                    && message == format!("every1s-replace-id-v1\n{old_id}\n{new_id}")))
            {
                bail!("Invalid every1s device signature request");
            }
            let key = host_config::update(device_key).await?;
            return Ok(json!(device::sign_message(&key, message)));
        }
        "rememberBinding" => {
            let email = email(args)?;
            let id = string_arg(args, "rustdesk_id", 253)?;
            let setup = state.setup()?;
            if setup.email != email || setup.attested_id.as_deref() != Some(id) {
                bail!("Device binding does not match verified registration");
            }
            state.bindings.insert(
                email,
                Binding {
                    rustdesk_id: id.to_owned(),
                    region: region(args)?,
                },
            );
            state.store().await?;
        }
        "forgetBinding" => {
            let email = email(args)?;
            if state.setup()?.email != email {
                bail!("Device binding does not belong to the active account");
            }
            state.restore().await?;
            state.bindings.remove(&email);
            state.store().await?;
        }
        "applyRelay" => {
            let region = region(args)?;
            let relay = string_arg(args, "relay_server", 512)?.to_owned();
            let relay_servers = crate::every1s_relay::configured_relays(args, &relay)?;
            let saved = if let Some(value) = args.get("session") {
                let origin = string_arg(value, "origin", 512)?;
                let token = string_arg(value, "token", 256)?;
                Some(SavedSession {
                    origin: origin.to_owned(),
                    encrypted_token: device::protect_session_token(token)?,
                })
            } else {
                None
            };
            let setup = state.setup.as_mut().context("Sign in to every1s first")?;
            if setup.session.is_some() == saved.is_some() {
                bail!("Invalid every1s session transition");
            }
            let completing = saved.is_some();
            let previous = setup.managed.clone();
            let binding = state
                .bindings
                .get_mut(&setup.email)
                .context("Device has no saved binding")?;
            if setup.attested_id.as_deref() != Some(binding.rustdesk_id.as_str()) {
                bail!("Device binding does not match verified registration");
            }
            if Network::current() != previous {
                bail!("The managed RustDesk network settings changed");
            }
            let next = Network { relay, ..previous.clone() };
            binding.region = region;
            setup.managed = next.clone();
            setup.relay_servers = relay_servers;
            if completing {
                setup.session = saved;
            }
            if let Err(error) = apply_relay(next, &state).await {
                previous
                    .apply()
                    .await
                    .context("Could not restore the previous relay settings")?;
                return Err(error);
            }
            if completing {
                SETUP_GENERATION.fetch_add(1, Ordering::Relaxed);
            }
        }
        "restoreNetwork" => state.restore().await?,
        _ => bail!("Unknown every1s request"),
    }
    Ok(Value::Null)
}

pub(crate) async fn active_relay() -> ResultType<Option<crate::every1s_relay::RelayContext>> {
    let state = State::load().await?;
    let Some(setup) = state.setup else {
        return Ok(None);
    };
    let Some(binding) = state.bindings.get(&setup.email) else {
        return Ok(None);
    };
    if setup.session.is_none()
        || setup.relay_servers.is_empty()
        || setup.attested_id.as_deref() != Some(binding.rustdesk_id.as_str())
        || Network::current() != setup.managed
        || Config::get_id() != binding.rustdesk_id
    {
        return Ok(None);
    }
    Ok(Some(crate::every1s_relay::RelayContext {
        id: binding.rustdesk_id.clone(),
        rendezvous: setup.managed.id_server,
        relay: setup.managed.relay,
        allowed: setup.relay_servers,
    }))
}

pub(crate) async fn sign_relay(id: &str, message: &str) -> ResultType<String> {
    let key = host_config::update(device_key).await?;
    if !active_relay().await?.is_some_and(|context| context.id == id) {
        bail!("The every1s relay account is no longer active");
    }
    Ok(device::sign_message(&key, message))
}

async fn apply_relay(next: Network, state: &State) -> ResultType<()> {
    next.apply().await?;
    state.store().await
}

pub(crate) async fn handle(request: Value, peer_pid: Option<u32>) -> Value {
    match dispatch(request, peer_pid).await {
        Ok(result) => json!({ "result": result }),
        Err(error) => {
            // Keep account identifiers, network options, and proof material off logs.
            hbb_common::throttled_log!(
                Duration::from_secs(30),
                warn,
                "every1s local operation failed: {error}"
            );
            json!({ "error": "native_operation_failed" })
        }
    }
}

async fn request_host(request: Value) -> ResultType<Value> {
    let wait_ms = if request["method"] == "registration" {
        28_000
    } else {
        8_000
    };
    let changed_network = matches!(
        request["method"].as_str(),
        Some("beginSetup" | "applyRelay" | "forgetBinding" | "restoreNetwork")
    );
    let mut connection = match ipc::connect(IPC_CONNECT_MS, "").await {
        Ok(connection) => connection,
        Err(_) => {
            // The installed host may be opening a new pipe after a session switch.
            tokio::time::sleep(Duration::from_millis(450)).await;
            ipc::connect(IPC_CONNECT_MS, "").await?
        }
    };
    connection.send(&ipc::Data::Every1sRequest(request)).await?;
    let Some(ipc::Data::Every1sResponse(response)) = connection.next_timeout(wait_ms).await? else {
        bail!("RustDesk host did not respond to the every1s request");
    };
    if changed_network && response.get("result").is_some() {
        // Refresh the existing Network UI cache before completing the action.
        // Periodic option polling also refreshes it if this read fails.
        match async {
            connection.send(&ipc::Data::Options(None)).await?;
            connection.next_timeout(IPC_CONNECT_MS).await
        }
        .await
        {
            Ok(Some(ipc::Data::Options(Some(options)))) => {
                crate::ui_interface::sync_host_options(options);
            }
            _ => hbb_common::log::trace!("The every1s Network UI cache will refresh on its next poll"),
        }
    }
    Ok(response)
}

/// The caller owns the NUL-terminated request until this function returns.
/// The returned pointer must be released with `rustdesk_every1s_free`.
/// The Windows runner invokes this on its synchronous worker thread.
#[no_mangle]
pub unsafe extern "C" fn rustdesk_every1s_request(request: *const c_char) -> *mut c_char {
    if request.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the Windows runner passes a live, NUL-terminated C string.
    let bytes = unsafe { CStr::from_ptr(request) }.to_bytes();
    let response = match serde_json::from_slice(bytes) {
        Ok(request) => match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(Into::into)
            .and_then(|runtime| runtime.block_on(request_host(request)))
        {
            Ok(response) => response,
            Err(_) => json!({ "error": "native_unavailable" }),
        },
        Err(_) => json!({ "error": "invalid_request" }),
    };
    match CString::new(response.to_string()) {
        Ok(response) => response.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Releases a pointer previously returned by `rustdesk_every1s_request`.
#[no_mangle]
pub unsafe extern "C" fn rustdesk_every1s_free(response: *mut c_char) {
    if !response.is_null() {
        // SAFETY: each non-null response is returned by CString::into_raw above.
        drop(unsafe { CString::from_raw(response) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoring_network_preserves_unrelated_options() {
        let mut options = HashMap::from([
            (ID_SERVER.to_owned(), "id.example.com".to_owned()),
            (RELAY.to_owned(), "relay.example.com".to_owned()),
            ("api-server".to_owned(), "https://api.example.com".to_owned()),
        ]);
        let snapshot = Network::from_options(&options);
        options.insert(ID_SERVER.to_owned(), "every1s.example.com".to_owned());
        options.insert(KEY.to_owned(), "managed key".to_owned());
        options.insert(RELAY.to_owned(), "na.example.com".to_owned());
        options.insert("stop-service".to_owned(), "Y".to_owned());

        snapshot.write_to(&mut options);

        assert_eq!(Network::from_options(&options), snapshot);
        assert_eq!(options["api-server"], "https://api.example.com");
        assert_eq!(options["stop-service"], "Y");
    }
}
