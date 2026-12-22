use hbb_common::{
    anyhow::anyhow,
    bail,
    base64::{engine::general_purpose::STANDARD, Engine as _},
    bytes::Bytes,
    bytes_codec::BytesCodec,
    config::RENDEZVOUS_PORT,
    futures_util::{SinkExt, StreamExt},
    sodiumoxide::{self, crypto::sign},
    timeout,
    tokio::net::TcpStream,
    tokio_util::codec::Framed,
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    ptr::{null, null_mut},
    slice,
};
use winapi::um::{
    dpapi::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN},
    wincrypt::DATA_BLOB,
};
use windows::{
    core::HSTRING,
    Win32::{
        Foundation::{LocalFree, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, HLOCAL},
        Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MOVE_FILE_FLAGS,
        },
    },
};

const START_FRAME: &[u8] = b"\0every1s-register-v1";
const EXCHANGE_TIMEOUT_MS: u64 = 5_000;
const MAX_FRAME_BYTES: usize = 2_048;
const MAX_KEY_FILE_BYTES: usize = 4_096;

struct ProtectedBuffer(DATA_BLOB);

impl ProtectedBuffer {
    fn empty() -> Self {
        Self(DATA_BLOB {
            cbData: 0,
            pbData: null_mut(),
        })
    }

    fn as_slice(&self) -> &[u8] {
        if self.0.pbData.is_null() {
            return &[];
        }
        // The DPAPI call allocates cbData readable bytes owned by this buffer.
        unsafe { slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }
    }
}

impl Drop for ProtectedBuffer {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // DPAPI hands ownership of the allocation to the caller.
            unsafe {
                sodiumoxide::utils::memzero(slice::from_raw_parts_mut(
                    self.0.pbData,
                    self.0.cbData as usize,
                ));
                let _ = LocalFree(Some(HLOCAL(self.0.pbData.cast())));
            }
        }
    }
}

fn protect(data: &[u8], encrypt: bool) -> ResultType<ProtectedBuffer> {
    let mut input = DATA_BLOB {
        cbData: data.len().try_into()?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = ProtectedBuffer::empty();
    // DPAPI treats the input data as read-only. Without CRYPTPROTECT_LOCAL_MACHINE
    // the encrypted data is scoped to the caller's Windows user profile.
    let result = unsafe {
        if encrypt {
            CryptProtectData(
                &mut input,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        } else {
            CryptUnprotectData(
                &mut input,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
    };
    if result == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(output)
}

pub(crate) fn protect_session_token(token: &str) -> ResultType<String> {
    Ok(STANDARD.encode(protect(token.as_bytes(), true)?.as_slice()))
}

pub(crate) fn unprotect_session_token(token: &str) -> ResultType<String> {
    let encrypted = STANDARD.decode(token)?;
    let plaintext = protect(&encrypted, false)?;
    Ok(std::str::from_utf8(plaintext.as_slice())?.to_owned())
}

fn load_key(path: &Path) -> ResultType<Option<sign::SecretKey>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let mut data = Vec::new();
    file.take((MAX_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut data)?;
    if data.is_empty() || data.len() > MAX_KEY_FILE_BYTES {
        bail!("Invalid every1s device key file size");
    }
    let key = protect(&data, false)?;
    let key = sign::SecretKey::from_slice(key.as_slice())
        .ok_or_else(|| anyhow!("Invalid DPAPI-protected every1s device key"))?;
    Ok(Some(key))
}

pub(crate) fn device_key(path: &Path) -> ResultType<sign::SecretKey> {
    sodiumoxide::init().map_err(|_| anyhow!("Could not initialize every1s device cryptography"))?;
    if let Some(key) = load_key(path)? {
        return Ok(key);
    }
    let (_, key) = sign::gen_keypair();
    let encrypted = protect(key.as_ref(), true)?;
    // Keep the key already created by another caller.
    if move_into_place(path, encrypted.as_slice(), MOVEFILE_WRITE_THROUGH)? {
        return Ok(key);
    }
    load_key(path)?.ok_or_else(|| anyhow!("The every1s device key disappeared during creation"))
}

pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> ResultType<()> {
    if !move_into_place(path, data, MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING)? {
        bail!("Could not replace the every1s state file");
    }
    Ok(())
}

fn move_into_place(path: &Path, data: &[u8], flags: MOVE_FILE_FLAGS) -> ResultType<bool> {
    if let Some(directory) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(directory)?;
    }
    let temporary = path.with_file_name(format!(".every1s-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let written = file.write_all(data).and_then(|_| file.sync_all());
    drop(file);
    let moved: ResultType<bool> = written.map_err(Into::into).and_then(|_| {
        // Both paths are on the same volume and their strings outlive the call.
        let result = unsafe {
            MoveFileExW(
                &HSTRING::from(temporary.as_path()),
                &HSTRING::from(path),
                flags,
            )
        };
        match result {
            Ok(()) => Ok(true),
            Err(err)
                if err.code() == ERROR_ALREADY_EXISTS.to_hresult()
                    || err.code() == ERROR_FILE_EXISTS.to_hresult() =>
            {
                Ok(false)
            }
            Err(err) => Err(err.into()),
        }
    });
    let _ = fs::remove_file(&temporary);
    moved
}

pub(crate) fn public_key(key: &sign::SecretKey) -> String {
    STANDARD.encode(key.public_key().as_ref())
}

pub(crate) fn sign_message(key: &sign::SecretKey, message: &str) -> String {
    STANDARD.encode(sign::sign_detached(message.as_bytes(), key).to_bytes())
}

#[derive(Deserialize)]
struct Challenge {
    nonce: String,
}

#[derive(Serialize)]
struct Proof<'a> {
    rustdesk_id: &'a str,
    public_key: &'a str,
    session_sha256: &'a str,
    rustdesk_signature: String,
    device_signature: String,
}

#[derive(Deserialize)]
struct Registration {
    registration_receipt: String,
}

pub(crate) async fn registration(
    id_server: &str,
    rustdesk_id: &str,
    rustdesk_secret: &[u8],
    device_key: &sign::SecretKey,
    session_digest: &str,
) -> ResultType<String> {
    if id_server.is_empty()
        || !(6..=253).contains(&rustdesk_id.len())
        || rustdesk_id
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || "\"<>/\\|?*".contains(ch))
        || session_digest.len() != 64
        || !session_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("Invalid every1s registration parameters");
    }
    let rustdesk_key = sign::SecretKey::from_slice(rustdesk_secret)
        .ok_or_else(|| anyhow!("Invalid RustDesk registration key"))?;
    let address = crate::check_port(id_server, RENDEZVOUS_PORT);
    let connection = timeout(EXCHANGE_TIMEOUT_MS, TcpStream::connect(address)).await??;
    let mut stream = Framed::new(connection, BytesCodec::new());
    stream.codec_mut().set_max_packet_length(MAX_FRAME_BYTES);
    timeout(EXCHANGE_TIMEOUT_MS, async {
        stream.send(Bytes::from_static(START_FRAME)).await?;
        let challenge = stream
            .next()
            .await
            .ok_or_else(|| anyhow!("Missing every1s registration challenge"))??;
        let Challenge { nonce } = serde_json::from_slice(&challenge)?;
        let decoded = STANDARD.decode(&nonce)?;
        if decoded.len() != 32 || STANDARD.encode(decoded) != nonce {
            bail!("Invalid every1s registration challenge");
        }
        let public_key = public_key(device_key);
        let transcript = format!("{nonce}\n{rustdesk_id}\n{public_key}\n{session_digest}");
        let proof = Proof {
            rustdesk_id,
            public_key: &public_key,
            session_sha256: session_digest,
            rustdesk_signature: sign_message(
                &rustdesk_key,
                &format!("every1s-registration-rustdesk-v1\n{transcript}"),
            ),
            device_signature: sign_message(
                device_key,
                &format!("every1s-registration-device-v1\n{transcript}"),
            ),
        };
        stream.send(Bytes::from(serde_json::to_vec(&proof)?)).await?;
        let response = stream
            .next()
            .await
            .ok_or_else(|| anyhow!("Missing every1s registration receipt"))??;
        let response: Registration = serde_json::from_slice(&response)?;
        if response.registration_receipt.is_empty() {
            bail!("Empty every1s registration receipt");
        }
        Ok(response.registration_receipt)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_key_is_protected_and_concurrent_creators_share_one_identity() {
        let directory = std::env::temp_dir().join(format!("every1s-test-{}", uuid::Uuid::new_v4()));
        let key_file = directory.join("device.key");
        std::thread::scope(|scope| {
            let first = scope.spawn(|| device_key(&key_file).unwrap());
            let second = device_key(&key_file).unwrap();
            assert_eq!(public_key(&first.join().unwrap()), public_key(&second));
            assert_eq!(
                public_key(&device_key(&key_file).unwrap()),
                public_key(&second)
            );
            assert_ne!(fs::read(&key_file).unwrap().as_slice(), second.as_ref());

            atomic_write(&key_file, b"invalid ciphertext").unwrap();
            assert!(device_key(&key_file).is_err());
            assert_eq!(fs::read(&key_file).unwrap(), b"invalid ciphertext");
        });
        fs::remove_dir_all(directory).unwrap();
    }

    #[hbb_common::tokio::test]
    async fn registration_proves_both_keys_on_the_configured_connection() {
        sodiumoxide::init().unwrap();
        let (rustdesk_public, rustdesk_secret) = sign::gen_keypair();
        let (device_public, device_secret) = sign::gen_keypair();
        let digest = "a".repeat(64);
        let public_key = STANDARD.encode(device_public.as_ref());
        let listener = hbb_common::tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = Framed::new(socket, BytesCodec::new());
            assert_eq!(stream.next().await.unwrap().unwrap().as_ref(), START_FRAME);
            let nonce = STANDARD.encode([42; 32]);
            let challenge = serde_json::json!({"nonce": &nonce});
            stream
                .send(Bytes::from(serde_json::to_vec(&challenge).unwrap()))
                .await
                .unwrap();
            let proof: serde_json::Value =
                serde_json::from_slice(&stream.next().await.unwrap().unwrap()).unwrap();
            assert_eq!(proof["rustdesk_id"], "123456");
            assert_eq!(proof["public_key"], public_key.as_str());
            assert_eq!(proof["session_sha256"], digest.as_str());
            for (name, key) in [("rustdesk", rustdesk_public), ("device", device_public)] {
                let bytes = STANDARD
                    .decode(proof[format!("{name}_signature")].as_str().unwrap())
                    .unwrap();
                let signature = sign::Signature::from_bytes(&bytes).unwrap();
                let transcript = format!(
                    "every1s-registration-{name}-v1\n{nonce}\n123456\n{public_key}\n{digest}"
                );
                assert!(sign::verify_detached(&signature, transcript.as_bytes(), &key));
            }
            stream
                .send(Bytes::from_static(br#"{"registration_receipt":"receipt"}"#))
                .await
                .unwrap();
        };
        let client = registration(
            &address,
            "123456",
            rustdesk_secret.as_ref(),
            &device_secret,
            &digest,
        );
        let (receipt, server) =
            hbb_common::tokio::join!(client, timeout(EXCHANGE_TIMEOUT_MS, server));
        server.unwrap();
        assert_eq!(receipt.unwrap(), "receipt");
    }
}
