//! Only live instances are advertised over IPC. Releasing the socket ends Closing.
use super::{ConnectionDescription, ConnectionPhase, StartResult};
use crate::{error::ApError, presentation::EnvironmentBlock};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RuntimeState {
    Connecting,
    Connected(Option<u32>),
    Reconnecting(String),
    Failed(String),
    Closing,
}

impl RuntimeState {
    fn transition(&mut self, next: Self) -> bool {
        use RuntimeState::*;
        if matches!(
            (&*self, &next),
            (_, Closing)
                | (Connecting | Reconnecting(_), Connected(_))
                | (Connected(_) | Reconnecting(_), Reconnecting(_))
                | (Connecting | Connected(_) | Reconnecting(_), Failed(_))
        ) {
            *self = next;
            true
        } else {
            false
        }
    }
}

pub(super) struct SharedSupervisor {
    pub name: String,
    pub instance_id: Uuid,
    pub state: RwLock<RuntimeState>,
    pub proxy_count: usize,
    pub environment: Vec<EnvironmentBlock>,
    pub cancel: CancellationToken,
}

impl SharedSupervisor {
    pub async fn describe(&self) -> ConnectionDescription {
        let (phase, ssh_pid, error_code) = match &*self.state.read().await {
            RuntimeState::Connecting => (ConnectionPhase::Connecting, None, None),
            RuntimeState::Connected(pid) => (ConnectionPhase::Connected, *pid, None),
            RuntimeState::Reconnecting(code) => {
                (ConnectionPhase::Reconnecting, None, Some(code.clone()))
            }
            RuntimeState::Failed(code) => (ConnectionPhase::Failed, None, Some(code.clone())),
            RuntimeState::Closing => (ConnectionPhase::Closing, None, None),
        };
        ConnectionDescription {
            name: self.name.clone(),
            instance_id: self.instance_id,
            phase,
            ssh_pid,
            error_code,
            proxy_count: self.proxy_count,
        }
    }

    pub async fn environment_snapshot(&self) -> StartResult {
        let description = self.describe().await;
        let environment = if description.phase == ConnectionPhase::Connected {
            self.environment.clone()
        } else {
            Vec::new()
        };
        StartResult {
            description,
            environment,
        }
    }

    async fn transition(&self, next: RuntimeState) -> bool {
        let mut state = self.state.write().await;
        !self.cancel.is_cancelled() && state.transition(next)
    }

    pub async fn set_connected(&self, pid: Option<u32>) -> bool {
        self.transition(RuntimeState::Connected(pid)).await
    }

    pub async fn set_reconnecting(&self, error: &ApError) {
        self.transition(RuntimeState::Reconnecting(error.code().to_owned()))
            .await;
    }

    pub async fn set_failed(&self, error: &ApError) -> bool {
        self.transition(RuntimeState::Failed(error.code().to_owned()))
            .await
    }

    pub async fn set_closing(&self) {
        self.state.write().await.transition(RuntimeState::Closing);
    }
}

#[cfg(test)]
mod tests {
    use super::RuntimeState::*;

    #[test]
    fn late_events_cannot_revive_a_closing_or_failed_instance() {
        let mut state = Connecting;
        assert!(state.transition(Connected(Some(1))));
        assert!(state.transition(Reconnecting("offline".into())));
        assert!(state.transition(Connected(Some(2))));
        assert!(state.transition(Failed("listener".into())));
        assert!(!state.transition(Connected(Some(3))));
        assert!(state.transition(Closing));
        assert!(state.transition(Closing));
        assert!(!state.transition(Failed("late".into())));
        assert!(!state.transition(Reconnecting("late".into())));
        assert!(!state.transition(Connected(None)));
        assert_eq!(state, Closing);
    }
}
