//! Classify OpenSSH stderr at the process boundary. Never expose raw output.
use crate::error::ApError;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::{io::AsyncReadExt, process::ChildStderr, task::JoinHandle};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SshError {
    #[error("SSH authentication failed")]
    AuthenticationFailed,
    #[error("OpenSSH ControlPath exceeded the platform Unix-socket limit")]
    ControlPathTooLong,
    #[error("OpenSSH could not establish every requested remote forwarding port")]
    ForwardFailed,
    #[error("the SSH server administratively prohibited remote forwarding")]
    ForwardingDisabled,
    #[error(
        "SSH host-key verification failed; reconnect from an interactive terminal and verify ap's known_hosts file"
    )]
    HostKey,
    #[error("timed out establishing the SSH connection and remote forwardings")]
    StartTimeout,
    #[error("OpenSSH exited with status {0}")]
    Exited(i32),
}

impl SshError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::AuthenticationFailed => "AP_SSH_AUTH_FAILED",
            Self::ControlPathTooLong => "AP_SSH_CONTROL_PATH_TOO_LONG",
            Self::ForwardFailed => "AP_SSH_FORWARD_FAILED",
            Self::ForwardingDisabled => "AP_SSH_FORWARDING_DISABLED",
            Self::HostKey => "AP_SSH_HOST_KEY",
            Self::StartTimeout => "AP_SSH_START_TIMEOUT",
            Self::Exited(_) => "AP_SSH_EXITED",
        }
    }

    pub fn is_retryable(&self) -> bool {
        match self {
            Self::StartTimeout | Self::Exited(_) => true,
            Self::AuthenticationFailed
            | Self::ControlPathTooLong
            | Self::ForwardFailed
            | Self::ForwardingDisabled
            | Self::HostKey => false,
        }
    }
}

pub(super) fn ssh_exit_error(code: Option<i32>, raw_stderr: &str) -> ApError {
    let lowercase = raw_stderr.to_ascii_lowercase();
    let error = if lowercase.contains("permission denied")
        || lowercase.contains("too many authentication failures")
    {
        SshError::AuthenticationFailed
    } else if lowercase.contains("controlpath too long")
        || lowercase.contains("unix_listener") && lowercase.contains("too long")
    {
        SshError::ControlPathTooLong
    } else if lowercase.contains("remote port forwarding failed")
        || lowercase.contains("forwarding request failed")
        || lowercase.contains("master refused forwarding request")
        || lowercase.contains("cannot listen to port")
    {
        SshError::ForwardFailed
    } else if lowercase.contains("host key verification failed")
        || lowercase.contains("remote host identification has changed")
    {
        SshError::HostKey
    } else if lowercase.contains("administratively prohibited") {
        SshError::ForwardingDisabled
    } else {
        SshError::Exited(code.unwrap_or(-1))
    };
    error.into()
}

pub(super) const STDERR_LIMIT: usize = 64 * 1024;

pub(super) fn capture_stderr(mut pipe: ChildStderr) -> (Arc<Mutex<BoundedStderr>>, JoinHandle<()>) {
    let stderr = Arc::new(Mutex::new(BoundedStderr::default()));
    let stderr_for_task = Arc::clone(&stderr);
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 4096];
        loop {
            match pipe.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => stderr_for_task
                    .lock()
                    .expect("stderr buffer poisoned")
                    .push(&buffer[..read]),
            }
        }
    });
    (stderr, task)
}

#[derive(Default)]
pub(super) struct BoundedStderr {
    bytes: Vec<u8>,
}

impl BoundedStderr {
    pub(super) fn push(&mut self, bytes: &[u8]) {
        if bytes.len() >= STDERR_LIMIT {
            self.bytes.clear();
            self.bytes
                .extend_from_slice(&bytes[bytes.len() - STDERR_LIMIT..]);
            return;
        }
        let excess = self
            .bytes
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(STDERR_LIMIT);
        if excess > 0 {
            self.bytes.drain(..excess);
        }
        self.bytes.extend_from_slice(bytes);
    }

    pub(super) fn raw_text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}
