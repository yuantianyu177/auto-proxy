//! Bounded private IPC, wire types, and per-connection socket leases.
use super::{ConnectionDescription, SharedSupervisor, StartResult};
use crate::{
    config::AppPaths,
    error::{ApError, Result, SupervisorError},
    model::ResolvedConnection,
    presentation::EnvironmentBlock,
    secrets::SshPassword,
};
use fs2::FileExt;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};
use uuid::Uuid;
use zeroize::Zeroizing;
pub(super) const REQUEST_LIMIT: usize = 8 * 1024;
pub(super) const RESPONSE_LIMIT: usize = 4 * 1024 * 1024;
pub(super) const IPC_TIMEOUT: Duration = Duration::from_secs(3);
pub(super) const MAX_IPC_CLIENTS: usize = 64;

// A supervisor started before the upgrade keeps the 0.1 wire format until
// shutdown. Retain only the count, never its per-port traffic statistics.
pub(super) fn deserialize_proxy_count<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<usize, D::Error> {
    #[derive(Deserialize)]
    struct LegacyProxy {
        #[serde(rename = "remote_port")]
        _remote_port: u16,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ProxyCount {
        Count(usize),
        Legacy(Vec<LegacyProxy>),
    }

    match ProxyCount::deserialize(deserializer)? {
        ProxyCount::Count(count) => Ok(count),
        ProxyCount::Legacy(proxies) => Ok(proxies.len()),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum SupervisorRequest {
    Describe {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_name: Option<String>,
    },
    Environment {
        expected_name: String,
    },
    Close {
        expected_name: String,
        expected_instance_id: Uuid,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum SupervisorReply {
    Description {
        description: ConnectionDescription,
    },
    Environment {
        description: ConnectionDescription,
        environment: Vec<EnvironmentBlock>,
    },
    Closing {
        name: String,
        instance_id: Uuid,
    },
    Error {
        error: WireError,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireError {
    pub(super) code: String,
    pub(super) message: String,
}

impl WireError {
    pub(super) fn from_error(error: &ApError) -> Self {
        let message = match error {
            ApError::Coded { message, .. } => message.clone(),
            ApError::Io(_) => error.to_string(),
            ApError::Ssh(error) => error.to_string(),
            ApError::Supervisor(error) => error.to_string(),
        };
        Self {
            code: error.code().to_owned(),
            message,
        }
    }

    pub(super) fn into_error(self) -> ApError {
        ApError::coded(self.code, self.message)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Readiness {
    Ready { connection: StartResult },
    Error { error: WireError },
}

/// One-shot startup payload for a detached supervisor. The SSH password is
/// carried only by the private stdin pipe; it is not placed in argv, the
/// environment, the configuration snapshot, or any status response.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StartEnvelope {
    pub(super) snapshot: ResolvedConnection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ssh_password: Option<WirePassword>,
}

/// Serializable only for the parent-to-child startup pipe. This type has no
/// `Debug` implementation and zeroizes its allocation when either process is
/// done with it.
pub(super) struct WirePassword(Zeroizing<String>);

impl WirePassword {
    pub(super) fn from_runtime(password: SshPassword) -> Self {
        Self(password.copy())
    }

    pub(super) fn into_runtime(self) -> Result<SshPassword> {
        SshPassword::new(self.0.as_str().to_owned())
    }
}

impl Serialize for WirePassword {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for WirePassword {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|password| Self(Zeroizing::new(password)))
    }
}

pub(super) struct SupervisorBinding {
    socket_path: PathBuf,
    listener: Option<UnixListener>,
    lease: File,
}

impl SupervisorBinding {
    pub(super) fn take_listener(&mut self) -> UnixListener {
        self.listener
            .take()
            .expect("supervisor listener is present")
    }
}

impl Drop for SupervisorBinding {
    fn drop(&mut self) {
        self.listener.take();
        remove_owned_socket(&self.socket_path);
        let _ = FileExt::unlock(&self.lease);
    }
}

pub(super) async fn serve_ipc(listener: UnixListener, shared: Arc<SharedSupervisor>) -> Result<()> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = shared.cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if clients.len() >= MAX_IPC_CLIENTS {
                    drop(stream);
                    continue;
                }
                let shared = Arc::clone(&shared);
                clients.spawn(async move {
                    let _ = timeout(IPC_TIMEOUT, handle_client(stream, shared)).await;
                });
            }
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
        }
    }
    clients.shutdown().await;
    Ok(())
}

async fn handle_client(mut stream: UnixStream, shared: Arc<SharedSupervisor>) -> Result<()> {
    if peer_uid(&stream)? != effective_uid() {
        return Err(ApError::coded(
            "AP_SUPERVISOR_PEER_REJECTED",
            "Supervisor IPC peer UID does not match",
        ));
    }
    let request: SupervisorRequest = read_json_frame(&mut stream, REQUEST_LIMIT).await?;
    let reply = match request {
        SupervisorRequest::Describe { expected_name } => {
            if expected_name
                .as_deref()
                .is_some_and(|name| name != shared.name)
            {
                identity_mismatch_reply()
            } else {
                SupervisorReply::Description {
                    description: shared.describe().await,
                }
            }
        }
        SupervisorRequest::Environment { expected_name } => {
            if expected_name != shared.name {
                identity_mismatch_reply()
            } else {
                let StartResult {
                    description,
                    environment,
                } = shared.environment_snapshot().await;
                SupervisorReply::Environment {
                    description,
                    environment,
                }
            }
        }
        SupervisorRequest::Close {
            expected_name,
            expected_instance_id,
        } if expected_name != shared.name || expected_instance_id != shared.instance_id => {
            identity_mismatch_reply()
        }
        SupervisorRequest::Close { .. } => {
            shared.set_closing().await;
            SupervisorReply::Closing {
                name: shared.name.clone(),
                instance_id: shared.instance_id,
            }
        }
    };
    let closing = matches!(reply, SupervisorReply::Closing { .. });
    let result = write_json_frame(&mut stream, &reply).await;
    // Deliver the close acknowledgement before cancelling all IPC tasks.
    if closing {
        shared.cancel.cancel();
    }
    result
}

fn identity_mismatch_reply() -> SupervisorReply {
    SupervisorReply::Error {
        error: WireError {
            code: "AP_CONNECTION_IDENTITY_MISMATCH".into(),
            message: "Supervisor connection identity does not match the request".into(),
        },
    }
}

pub(super) fn connection_identity_mismatch() -> ApError {
    ApError::coded(
        "AP_CONNECTION_IDENTITY_MISMATCH",
        "Supervisor connection identity does not match the request",
    )
}

pub(super) fn bind_supervisor(paths: &AppPaths, name: &str) -> Result<SupervisorBinding> {
    let socket_path = supervisor_socket_path(paths, name);
    let lock_path = supervisor_lock_path(paths, name);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let lease = options.open(&lock_path).map_err(|error| {
        ApError::coded(
            "AP_SUPERVISOR_LEASE_FAILED",
            format!(
                "Unable to open supervisor lease {}: {error}",
                lock_path.display()
            ),
        )
    })?;
    let metadata = lease.metadata()?;
    if !metadata.is_file() || metadata.uid() != effective_uid() {
        return Err(ApError::coded(
            "AP_SUPERVISOR_LEASE_UNSAFE",
            "Supervisor lease must be a regular file owned by the current user",
        ));
    }
    lease.set_permissions(fs::Permissions::from_mode(0o600))?;
    if let Err(error) = FileExt::try_lock_exclusive(&lease) {
        if error.kind() == ErrorKind::WouldBlock {
            return Err(
                SupervisorError::Active(format!("Connection {name:?} is already active")).into(),
            );
        }
        return Err(ApError::coded(
            "AP_SUPERVISOR_LEASE_FAILED",
            format!("Unable to lock supervisor lease: {error}"),
        ));
    }

    if socket_path.exists() {
        if !is_owned_socket(&socket_path)? {
            return Err(ApError::coded(
                "AP_SUPERVISOR_SOCKET_UNSAFE",
                format!(
                    "Refusing to replace an unsafe supervisor socket: {}",
                    socket_path.display()
                ),
            ));
        }
        fs::remove_file(&socket_path)?;
    }
    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
    Ok(SupervisorBinding {
        socket_path,
        listener: Some(listener),
        lease,
    })
}

pub(super) fn is_owned_socket(path: &Path) -> Result<bool> {
    let metadata = fs::symlink_metadata(path)?;
    Ok(!metadata.file_type().is_symlink()
        && metadata.file_type().is_socket()
        && metadata.uid() == effective_uid())
}

fn remove_owned_socket(path: &Path) {
    if is_owned_socket(path).unwrap_or(false) {
        let _ = fs::remove_file(path);
    }
}

pub(super) fn supervisor_socket_path(paths: &AppPaths, name: &str) -> PathBuf {
    paths
        .runtime_dir
        .join(format!("s-{}.sock", connection_key(name)))
}

fn supervisor_lock_path(paths: &AppPaths, name: &str) -> PathBuf {
    paths
        .runtime_dir
        .join(format!("s-{}.lock", connection_key(name)))
}

pub(super) fn connection_key(name: &str) -> String {
    fn hash(bytes: &[u8], seed: u64) -> u64 {
        let mut value = seed;
        for byte in bytes {
            value ^= u64::from(*byte);
            value = value.wrapping_mul(0x0000_0100_0000_01b3);
        }
        value
    }
    format!(
        "{:016x}{:016x}",
        hash(name.as_bytes(), 0xcbf2_9ce4_8422_2325),
        hash(name.as_bytes(), 0x8422_2325_cbf2_9ce4)
    )
}

pub(super) async fn write_json_frame<W: AsyncWriteExt + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<()> {
    let mut encoded = Zeroizing::new(
        serde_json::to_vec(value)
            .map_err(|error| ApError::coded("AP_SUPERVISOR_PROTOCOL", error.to_string()))?,
    );
    if encoded.len() > RESPONSE_LIMIT {
        return Err(ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            "Supervisor JSON frame is too large",
        ));
    }
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub(super) async fn read_json_frame<R: AsyncReadExt + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    limit: usize,
) -> Result<T> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(1024));
    BufReader::new(reader)
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .await?;
    // Distinguish a disconnected peer from a truncated or malformed frame.
    if bytes.is_empty() {
        return Err(ApError::Io(ErrorKind::UnexpectedEof.into()));
    }
    if bytes.pop() != Some(b'\n') {
        return Err(ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            if bytes.len() >= limit {
                "Supervisor JSON frame is too large"
            } else {
                "Supervisor JSON frame ended before a newline"
            },
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| ApError::coded("AP_SUPERVISOR_PROTOCOL", error.to_string()))
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(credentials).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(credentials.uid)
}

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    let mut uid = 0;
    let mut gid = 0;
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(uid)
}

fn effective_uid() -> libc::uid_t {
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_reject_oversize_truncation_and_invalid_json() {
        for bytes in [b"12345\n".as_slice(), b"1".as_slice(), b"{!}\n".as_slice()] {
            let mut input = bytes;
            let error = read_json_frame::<_, serde_json::Value>(&mut input, 4)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "AP_SUPERVISOR_PROTOCOL");
        }
        let mut input = b"1234\n".as_slice();
        assert_eq!(
            read_json_frame::<_, u32>(&mut input, 4).await.unwrap(),
            1234
        );
    }

    #[tokio::test]
    async fn fragmented_frame_is_read_until_complete() {
        let (mut reader, mut writer) = tokio::io::duplex(2);
        let write = tokio::spawn(async move {
            writer
                .write_all(b"{\"command\":\"describe\"}\n")
                .await
                .unwrap();
        });
        let request = read_json_frame::<_, SupervisorRequest>(&mut reader, REQUEST_LIMIT)
            .await
            .unwrap();
        assert!(matches!(
            request,
            SupervisorRequest::Describe {
                expected_name: None
            }
        ));
        write.await.unwrap();
    }
}
