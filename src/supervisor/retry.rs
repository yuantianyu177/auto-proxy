//! Retry only transient failures on connections that can authenticate unattended.
use crate::{error::ApError, model::ResolvedSshAuth};
use std::{io::ErrorKind, time::Duration};

const RETRY_DELAYS: &[u64] = &[1, 2, 4, 8, 15, 30, 60];

pub(super) fn supports_automatic_reconnect(auth: &ResolvedSshAuth) -> bool {
    matches!(auth, ResolvedSshAuth::Key { .. })
}

#[derive(Default)]
pub(super) struct RetryPolicy {
    attempt: usize,
}

impl RetryPolicy {
    pub fn next_delay(&mut self, error: &ApError) -> Option<Duration> {
        let retryable = match error {
            ApError::Ssh(error) => error.is_retryable(),
            ApError::Io(error) => matches!(
                error.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::NotConnected
                    | ErrorKind::BrokenPipe
                    | ErrorKind::TimedOut
                    | ErrorKind::Interrupted
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkDown
                    | ErrorKind::WouldBlock
                    | ErrorKind::UnexpectedEof
            ),
            ApError::Supervisor(_) | ApError::Coded { .. } => false,
        };
        if !retryable {
            return None;
        }
        let delay = RETRY_DELAYS[self.attempt];
        self.attempt = (self.attempt + 1).min(RETRY_DELAYS.len() - 1);
        Some(Duration::from_secs(delay))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::SshError;

    #[test]
    fn transient_errors_back_off_and_a_new_connection_resets_the_delay() {
        let mut policy = RetryPolicy::default();
        for seconds in [1, 2, 4, 8, 15, 30, 60, 60, 60] {
            assert_eq!(
                policy.next_delay(&SshError::Exited(255).into()),
                Some(Duration::from_secs(seconds))
            );
        }
        assert_eq!(
            RetryPolicy::default().next_delay(&SshError::StartTimeout.into()),
            Some(Duration::from_secs(1))
        );
        assert!(
            policy
                .next_delay(&std::io::Error::from(ErrorKind::ConnectionReset).into())
                .is_some()
        );
    }

    #[test]
    fn credentials_configuration_and_local_permission_errors_stop_retries() {
        for error in [
            SshError::AuthenticationFailed.into(),
            SshError::HostKey.into(),
            SshError::ForwardingDisabled.into(),
            SshError::ForwardFailed.into(),
            SshError::ControlPathTooLong.into(),
            ApError::cancelled(),
            std::io::Error::from(ErrorKind::PermissionDenied).into(),
            std::io::Error::from(ErrorKind::NotFound).into(),
        ] {
            assert_eq!(RetryPolicy::default().next_delay(&error), None);
        }
    }
}
