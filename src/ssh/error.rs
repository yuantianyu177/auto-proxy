//! Classify OpenSSH stderr at the process boundary. Never expose raw output.
use crate::error::ApError;
use thiserror::Error;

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
