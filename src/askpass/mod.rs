//! One-shot OpenSSH AskPass bridge.
//!
//! The SSH password is deliberately not placed in argv or the environment.  A
//! short-lived nonce in the environment authorizes exactly one request over a
//! private Unix socket; the password is fetched only after that request has
//! been validated.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(test)]
mod tests;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("ap currently supports only Linux and macOS");

#[cfg(target_os = "linux")]
use linux::{peer_identity, process_executable_path};
#[cfg(target_os = "macos")]
pub(crate) use macos::process_code_matches_current;
#[cfg(target_os = "macos")]
use macos::{audit_token_code_matches_current, peer_identity, process_executable_path};

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{ApError, Result};
use crate::secrets::MAX_SSH_PASSWORD_BYTES;

pub const SOCKET_ENV: &str = "AP_ASKPASS_SOCKET";
pub const NONCE_ENV: &str = "AP_ASKPASS_NONCE";
pub const MODE_ENV: &str = "AP_ASKPASS_MODE";
const MODE_VALUE: &str = "ssh-password-v1";
const MAX_REQUEST: usize = 4096;

pub type PasswordProvider = Arc<dyn Fn() -> Result<Zeroizing<String>> + Send + Sync>;

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    nonce: String,
    pid: u32,
    parent_pid: u32,
}

/// Environment additions required by an OpenSSH password attempt.
#[derive(Clone, Debug)]
pub struct AskpassEnvironment {
    pub socket: PathBuf,
    pub nonce: String,
}

impl AskpassEnvironment {
    pub fn variables(&self, executable: &Path) -> [(OsString, OsString); 5] {
        [
            (
                OsString::from("SSH_ASKPASS"),
                executable.as_os_str().to_owned(),
            ),
            (
                OsString::from("SSH_ASKPASS_REQUIRE"),
                OsString::from("force"),
            ),
            (OsString::from(MODE_ENV), OsString::from(MODE_VALUE)),
            (
                OsString::from(SOCKET_ENV),
                self.socket.as_os_str().to_owned(),
            ),
            (OsString::from(NONCE_ENV), OsString::from(&self.nonce)),
        ]
    }
}

/// A one-use AskPass server associated with one SSH process.
pub struct AskpassBroker {
    environment: AskpassEnvironment,
    expected_ssh_pid: Arc<AtomicU32>,
    task: Option<JoinHandle<Result<()>>>,
}

impl AskpassBroker {
    /// Bind a one-shot broker. `socket_path` must be inside a user-private
    /// runtime directory. The caller sets the SSH pid immediately after spawn.
    pub async fn bind(
        socket_path: PathBuf,
        lifetime: Duration,
        password_provider: PasswordProvider,
        expected_parent_executable: PathBuf,
    ) -> Result<Self> {
        prepare_socket_parent(&socket_path)?;
        if socket_path.exists() {
            return Err(ApError::coded(
                "AP_ASKPASS_SOCKET_EXISTS",
                format!("AskPass socket already exists: {}", socket_path.display()),
            ));
        }

        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

        let nonce = random_nonce()?;
        let expected_ssh_pid = Arc::new(AtomicU32::new(0));
        let task_pid = Arc::clone(&expected_ssh_pid);
        let task_nonce = nonce.clone();
        let task_socket = socket_path.clone();
        let task = tokio::spawn(async move {
            let result = timeout(
                lifetime,
                serve_once(
                    listener,
                    &task_nonce,
                    task_pid,
                    password_provider,
                    expected_parent_executable,
                ),
            )
            .await
            .map_err(|_| ApError::coded("AP_ASKPASS_EXPIRED", "AskPass request expired"))?;
            let _ = fs::remove_file(&task_socket);
            result
        });

        Ok(Self {
            environment: AskpassEnvironment {
                socket: socket_path,
                nonce,
            },
            expected_ssh_pid,
            task: Some(task),
        })
    }

    pub fn environment(&self) -> &AskpassEnvironment {
        &self.environment
    }

    pub fn set_ssh_pid(&self, pid: u32) {
        self.expected_ssh_pid.store(pid, Ordering::Release);
    }

    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub async fn wait(mut self) -> Result<()> {
        self.task
            .take()
            .expect("AskPass task is present")
            .await
            .map_err(|error| ApError::coded("AP_ASKPASS_TASK", error.to_string()))?
    }

    pub fn abort(&self) {
        if let Some(task) = &self.task {
            task.abort();
        }
        let _ = fs::remove_file(&self.environment.socket);
    }
}

impl Drop for AskpassBroker {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
        let _ = fs::remove_file(&self.environment.socket);
    }
}

/// Run the internal helper when the process was invoked by OpenSSH.
///
/// This must be called before normal CLI parsing. It returns `Ok(false)` for a
/// normal invocation and `Ok(true)` after writing the password to stdout.
pub fn maybe_run_from_env() -> Result<bool> {
    if std::env::var_os(MODE_ENV).as_deref() != Some(OsStr::new(MODE_VALUE)) {
        return Ok(false);
    }

    // With LC_ALL=C on the SSH process, a password request contains this word.
    // Rejecting every other prompt is a final guard against host-key and key
    // passphrase prompts reaching the in-memory SSH password.
    let prompt = std::env::args_os().nth(1).unwrap_or_default();
    if !prompt
        .to_string_lossy()
        .to_ascii_lowercase()
        .contains("password")
    {
        return Err(ApError::coded(
            "AP_ASKPASS_UNEXPECTED_PROMPT",
            "refusing a non-password AskPass prompt",
        ));
    }

    let socket = required_env(SOCKET_ENV)?;
    let mut nonce = required_env(NONCE_ENV)?;
    let mut stream = StdUnixStream::connect(Path::new(&socket))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let request = Request {
        nonce: nonce.clone(),
        pid: std::process::id(),
        parent_pid: unsafe { libc::getppid() as u32 },
    };
    let mut encoded = serde_json::to_vec(&request)
        .map_err(|error| ApError::coded("AP_ASKPASS_PROTOCOL", error.to_string()))?;
    nonce.zeroize();
    if encoded.len() > MAX_REQUEST {
        encoded.zeroize();
        return Err(ApError::coded(
            "AP_ASKPASS_PROTOCOL",
            "request is too large",
        ));
    }
    stream.write_all(&(encoded.len() as u32).to_be_bytes())?;
    stream.write_all(&encoded)?;
    encoded.zeroize();

    let mut status = [0_u8; 1];
    stream.read_exact(&mut status)?;
    let mut size = [0_u8; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_SSH_PASSWORD_BYTES {
        return Err(ApError::coded(
            "AP_ASKPASS_PROTOCOL",
            "response is too large",
        ));
    }
    let mut payload = Zeroizing::new(vec![0_u8; size]);
    stream.read_exact(payload.as_mut_slice())?;
    if status[0] != 0 {
        return Err(ApError::coded(
            "AP_ASKPASS_REJECTED",
            String::from_utf8_lossy(&payload).into_owned(),
        ));
    }

    let stdout = std::io::stdout();
    let mut locked = stdout.lock();
    locked.write_all(&payload)?;
    locked.write_all(b"\n")?;
    locked.flush()?;
    Ok(true)
}

async fn serve_once(
    listener: UnixListener,
    nonce: &str,
    expected_ssh_pid: Arc<AtomicU32>,
    password_provider: PasswordProvider,
    expected_parent_executable: PathBuf,
) -> Result<()> {
    let (mut stream, _) = listener.accept().await?;
    let peer = peer_identity(&stream)?;
    let current_uid = unsafe { libc::geteuid() };
    if peer.uid != current_uid {
        send_rejection(&mut stream, "peer uid does not match").await?;
        return Err(ApError::coded("AP_ASKPASS_PEER", "peer uid does not match"));
    }

    let request = read_request(&mut stream).await?;
    let expected_pid = expected_ssh_pid.load(Ordering::Acquire);
    let valid_parent = expected_pid != 0 && request.parent_pid == expected_pid;
    let valid_peer_pid = peer.pid == Some(request.pid);
    let valid_kernel_parent = peer.parent_pid == Some(expected_pid);
    let valid_peer_executable = peer.pid.is_some_and(peer_executable_is_current);
    #[cfg(target_os = "macos")]
    let valid_peer_executable =
        valid_peer_executable && audit_token_code_matches_current(&peer.audit_token);
    let valid_parent_executable =
        expected_pid != 0 && process_executable_matches(expected_pid, &expected_parent_executable);
    let valid_nonce: bool =
        subtle::ConstantTimeEq::ct_eq(request.nonce.as_bytes(), nonce.as_bytes()).into();
    if !valid_parent
        || !valid_peer_pid
        || !valid_kernel_parent
        || !valid_peer_executable
        || !valid_parent_executable
        || !valid_nonce
    {
        send_rejection(&mut stream, "AskPass authorization failed").await?;
        return Err(ApError::coded(
            "AP_ASKPASS_REJECTED",
            "AskPass authorization failed",
        ));
    }

    // Fetch only after all authorization checks. The Zeroizing wrapper clears
    // the controllable allocation when this function returns.
    let password = match tokio::task::spawn_blocking(move || (password_provider)()).await {
        Ok(Ok(password)) => password,
        Ok(Err(error)) => {
            send_rejection(&mut stream, "SSH password is unavailable").await?;
            return Err(error);
        }
        Err(error) => {
            send_rejection(&mut stream, "SSH password is unavailable").await?;
            return Err(ApError::coded("AP_ASKPASS_TASK", error.to_string()));
        }
    };
    if password.len() > MAX_SSH_PASSWORD_BYTES {
        send_rejection(&mut stream, "SSH password is too large").await?;
        return Err(ApError::coded(
            "AP_ASKPASS_PASSWORD_SIZE",
            "SSH password is too large",
        ));
    }
    stream.write_all(&[0]).await?;
    stream
        .write_all(&(password.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(password.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn read_request(stream: &mut UnixStream) -> Result<Request> {
    let mut size = [0_u8; 4];
    stream.read_exact(&mut size).await?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_REQUEST {
        return Err(ApError::coded(
            "AP_ASKPASS_PROTOCOL",
            "invalid request size",
        ));
    }
    let mut bytes = vec![0_u8; size];
    stream.read_exact(&mut bytes).await?;
    let request = serde_json::from_slice(&bytes)
        .map_err(|error| ApError::coded("AP_ASKPASS_PROTOCOL", error.to_string()))?;
    bytes.zeroize();
    Ok(request)
}

async fn send_rejection(stream: &mut UnixStream, reason: &str) -> Result<()> {
    let bytes = reason.as_bytes();
    stream.write_all(&[1]).await?;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(bytes).await?;
    stream.shutdown().await?;
    Ok(())
}

#[derive(Debug)]
struct PeerIdentity {
    uid: libc::uid_t,
    pid: Option<u32>,
    parent_pid: Option<u32>,
    #[cfg(target_os = "macos")]
    audit_token: [u32; 8],
}

fn peer_executable_is_current(pid: u32) -> bool {
    std::env::current_exe().is_ok_and(|current| process_executable_matches(pid, &current))
}

fn process_executable_matches(pid: u32, expected: &Path) -> bool {
    let Some(actual) = process_executable_path(pid) else {
        return false;
    };
    let actual = fs::canonicalize(&actual).unwrap_or(actual);
    let expected = fs::canonicalize(expected).unwrap_or_else(|_| expected.to_owned());
    actual == expected
}

fn prepare_socket_parent(socket_path: &Path) -> Result<()> {
    let parent = socket_path.parent().ok_or_else(|| {
        ApError::coded(
            "AP_ASKPASS_SOCKET",
            "AskPass socket has no parent directory",
        )
    })?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn required_env(name: &str) -> Result<String> {
    std::env::var(name).map_err(|_| {
        ApError::coded(
            "AP_ASKPASS_ENV",
            format!("required AskPass variable {name} is missing"),
        )
    })
}

fn random_nonce() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| ApError::coded("AP_RANDOM", error.to_string()))?;
    let nonce = URL_SAFE_NO_PAD.encode(bytes);
    bytes.zeroize();
    Ok(nonce)
}
