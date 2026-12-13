use crate::{client::EVERY1S_RELAY_UUID_PREFIX, every1s, ipc};
use hbb_common::{
    anyhow::Context,
    bail,
    base64::{engine::general_purpose::STANDARD, Engine as _},
    config::{RELAY_PORT, RENDEZVOUS_PORT},
    rendezvous_proto::{ConnType, RendezvousMessage, RequestRelay},
    tokio, ResultType, Stream,
};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use uuid::{Uuid, Version};

const IPC_TIMEOUT_MS: u64 = 1_500;
const CHALLENGE_TIMEOUT_MS: u64 = 5_000;
const AUTHORIZATION_TIMEOUT_MS: u64 = 50_000;
const MAX_AUTH_FRAME: usize = 512;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RelayContext {
    pub(crate) id: String,
    pub(crate) rendezvous: String,
    pub(crate) relay: String,
    pub(crate) allowed: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum RelayRequest {
    Context,
    Sign {
        uuid: String,
        role: String,
        id: String,
        nonce: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum RelayReply {
    Context(Option<RelayContext>),
    Signature(String),
    Denied,
}

fn relay_address(address: &str) -> ResultType<String> {
    if address.is_empty()
        || address.len() > 512
        || address
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/\\?#@".contains(c))
    {
        bail!("Invalid every1s relay address");
    }
    Ok(crate::check_port(address, RELAY_PORT).to_ascii_lowercase())
}

pub(crate) fn configured_relays(args: &Value, selected: &str) -> ResultType<Vec<String>> {
    let Some(allowed) = args.get("relay_servers") else {
        return Ok(Vec::new());
    };
    let allowed = allowed.as_array().context("Invalid every1s relay server list")?;
    if allowed.len() > 3 {
        bail!("Too many every1s relay addresses");
    }
    let mut addresses = Vec::with_capacity(allowed.len());
    for address in allowed {
        let address = address.as_str().context("Invalid every1s relay address")?;
        addresses.push(relay_address(address)?);
    }
    if !addresses.is_empty() && !addresses.contains(&relay_address(selected)?) {
        bail!("The selected relay is missing from the every1s relay server list");
    }
    Ok(addresses)
}

fn validate_proof(uuid: &str, role: &str, id: &str, nonce: &str) -> ResultType<()> {
    let raw_uuid = uuid
        .strip_prefix(EVERY1S_RELAY_UUID_PREFIX)
        .context("Invalid every1s relay UUID")?;
    let parsed = Uuid::parse_str(raw_uuid)?;
    if parsed.get_version() != Some(Version::Random)
        || parsed.get_variant() != uuid::Variant::RFC4122
        || parsed.to_string() != raw_uuid
    {
        bail!("Invalid every1s relay UUID");
    }
    if !matches!(role, "controller" | "controlled")
        || !(6..=253).contains(&id.len())
        || id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "\"<>/\\|?*".contains(c))
    {
        bail!("Invalid every1s relay identity");
    }
    if nonce.len() != 44 {
        bail!("Invalid every1s relay nonce");
    }
    let decoded = STANDARD.decode(nonce)?;
    if decoded.len() != 32 || STANDARD.encode(decoded) != nonce {
        bail!("Invalid every1s relay nonce");
    }
    Ok(())
}

pub(crate) async fn handle(request: RelayRequest) -> RelayReply {
    let result = match request {
        RelayRequest::Context => every1s::active_relay().await.map(RelayReply::Context),
        RelayRequest::Sign {
            uuid,
            role,
            id,
            nonce,
        } => async {
            validate_proof(&uuid, &role, &id, &nonce)?;
            let message = format!("every1s-relay-v1\n{uuid}\n{role}\n{id}\n{nonce}");
            Ok(RelayReply::Signature(every1s::sign_relay(&id, &message).await?))
        }
        .await,
    };
    match result {
        Ok(result) => result,
        Err(error) => {
            hbb_common::throttled_log!(
                Duration::from_secs(30),
                warn,
                "every1s relay identity operation failed: {error}"
            );
            RelayReply::Denied
        }
    }
}

async fn host_request(request: RelayRequest) -> ResultType<RelayReply> {
    // The host owns the DPAPI file. An installed controller asks the existing,
    // authenticated main pipe rather than reading another Windows user's storage.
    if crate::common::is_server_running() {
        return Ok(handle(request).await);
    }
    let mut pipe = ipc::connect(IPC_TIMEOUT_MS, "").await?;
    pipe.send(&ipc::Data::Every1sRelayRequest(request)).await?;
    let Some(ipc::Data::Every1sRelayResponse(reply)) = pipe.next_timeout(IPC_TIMEOUT_MS).await? else {
        bail!("RustDesk host did not return an every1s relay identity");
    };
    Ok(reply)
}

async fn context() -> ResultType<Option<RelayContext>> {
    match host_request(RelayRequest::Context).await? {
        RelayReply::Context(value) => Ok(value),
        _ => bail!("RustDesk host denied access to the every1s relay identity"),
    }
}

pub(crate) async fn managed_relay(rendezvous_server: &str) -> Option<String> {
    let context = context().await.ok().flatten()?;
    let expected = crate::check_port(&context.rendezvous, RENDEZVOUS_PORT);
    let actual = crate::check_port(rendezvous_server, RENDEZVOUS_PORT);
    expected.eq_ignore_ascii_case(&actual).then_some(context.relay)
}

pub(crate) async fn new_relay_uuid(rendezvous_server: &str) -> String {
    let uuid = Uuid::new_v4();
    if managed_relay(rendezvous_server).await.is_some() {
        format!("{EVERY1S_RELAY_UUID_PREFIX}{uuid}")
    } else {
        uuid.to_string()
    }
}

pub(crate) async fn require_managed_relay_target(relay_server: &str) -> ResultType<()> {
    let address = relay_address(relay_server)?;
    if !context()
        .await?
        .is_some_and(|context| context.allowed.contains(&address))
    {
        bail!("The relay is outside the configured every1s nodes");
    }
    Ok(())
}

#[derive(Deserialize)]
struct Challenge {
    nonce: String,
}

#[derive(Deserialize)]
struct Admission {
    allowed: bool,
}

pub(crate) async fn authenticate_relay(
    stream: &mut Stream,
    uuid: &str,
    role: &str,
    key: &str,
    conn_type: ConnType,
) -> ResultType<()> {
    if !matches!(stream, Stream::Tcp(_)) {
        bail!("The every1s relay requires TCP");
    }
    let context = context()
        .await?
        .context("Sign in to every1s to use this relay")?;
    stream.set_max_packet_length(MAX_AUTH_FRAME);
    let mut request = RendezvousMessage::new();
    request.set_request_relay(RequestRelay {
        licence_key: key.to_owned(),
        uuid: uuid.to_owned(),
        id: context.id.clone(),
        token: role.to_owned(),
        conn_type: conn_type.into(),
        ..Default::default()
    });
    tokio::time::timeout(Duration::from_millis(CHALLENGE_TIMEOUT_MS), stream.send(&request)).await??;
    let frame = stream
        .next_timeout(CHALLENGE_TIMEOUT_MS)
        .await
        .context("The every1s relay did not send a challenge")??;
    let Challenge { nonce } = serde_json::from_slice(&frame)?;
    validate_proof(uuid, role, &context.id, &nonce)?;
    let request = RelayRequest::Sign {
        uuid: uuid.to_owned(),
        role: role.to_owned(),
        id: context.id,
        nonce,
    };
    let RelayReply::Signature(signature) = host_request(request).await? else {
        bail!("Could not prove the every1s device identity");
    };
    let proof = serde_json::to_vec(&json!({ "signature": signature }))?;
    tokio::time::timeout(Duration::from_millis(CHALLENGE_TIMEOUT_MS), stream.send_raw(proof)).await??;
    let frame = stream
        .next_timeout(AUTHORIZATION_TIMEOUT_MS)
        .await
        .context("The every1s relay did not authorize the session")??;
    let admission: Admission = serde_json::from_slice(&frame)?;
    if !admission.allowed {
        bail!("The every1s relay denied this session");
    }
    stream.set_max_packet_length(usize::MAX);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_endpoints_must_come_from_web_configuration() {
        let args = json!({ "relay_servers": ["na.example.test", "eu.example.test:21117"] });
        assert_eq!(
            configured_relays(&args, "NA.example.test:21117").unwrap(),
            ["na.example.test:21117", "eu.example.test:21117"]
        );
        assert!(configured_relays(&args, "unlisted.example.test").is_err());
    }

    #[test]
    fn relay_proof_is_limited_to_versioned_sessions_and_canonical_nonces() {
        let uuid = format!("{EVERY1S_RELAY_UUID_PREFIX}{}", Uuid::new_v4());
        let nonce = STANDARD.encode([1; 32]);
        assert!(validate_proof(&uuid, "controller", "123456", &nonce).is_ok());
        assert!(validate_proof(&uuid, "observer", "123456", &nonce).is_err());
        assert!(validate_proof(&uuid, "controlled", "123\n456", &nonce).is_err());
        assert!(validate_proof(&uuid, "controller", "123456", nonce.trim_end_matches('=')).is_err());
    }
}
