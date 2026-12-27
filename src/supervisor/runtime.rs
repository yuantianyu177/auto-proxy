//! One connection's startup, SSH retry loop and shutdown.

use super::{
    CONNECTION_CANCELLED_CODE, ConnectionPhase, RuntimeState, SharedSupervisor, StartResult,
    ipc::{SupervisorBinding, WireError, bind_supervisor, serve_ipc},
    supports_automatic_reconnect, validate_runtime_password,
};
use crate::{
    config::{AppPaths, validate_resolved_auth},
    error::{ApError, Result},
    gateway::GatewayGroup,
    model::{RemoteForward, ResolvedConnection},
    presentation::environment_blocks,
    secrets::{ProxyCredential, SshPassword},
    ssh::{SshMaster, SshOptions},
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    sync::{RwLock, oneshot},
    task::JoinSet,
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const RETRY_DELAYS: &[u64] = &[1, 2, 4, 8, 15, 30, 60];
type ReadySender = oneshot::Sender<std::result::Result<StartResult, WireError>>;

struct SupervisorRuntime {
    snapshot: ResolvedConnection,
    paths: AppPaths,
    shared: Arc<SharedSupervisor>,
    control_socket: PathBuf,
    forwards: Vec<RemoteForward>,
}

/// Both services must remain available throughout startup, forwarding and backoff.
struct Services {
    ipc: JoinSet<Result<()>>,
    gateways: GatewayGroup,
    cancel: CancellationToken,
}

impl Services {
    async fn stopped(&mut self) -> Result<()> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Ok(()),
            _ = self.ipc.join_next() => self.ipc_exit(),
            error = self.gateways.listener_failure() => Err(error),
        }
    }

    fn ipc_exit(&self) -> Result<()> {
        if self.cancel.is_cancelled() {
            Ok(())
        } else {
            Err(ApError::coded(
                "AP_SUPERVISOR_IPC_FAILED",
                "Supervisor control listener stopped unexpectedly",
            ))
        }
    }

    async fn wait_for_close(&mut self) -> Result<()> {
        self.gateways.stop();
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Ok(()),
            _ = self.ipc.join_next() => self.ipc_exit(),
        }
    }
}

pub(super) async fn supervise(
    snapshot: ResolvedConnection,
    ssh_password: Option<SshPassword>,
    paths: AppPaths,
    cancel: CancellationToken,
    ready: ReadySender,
) -> Result<()> {
    let (runtime, mut binding, gateways) =
        match SupervisorRuntime::prepare(snapshot, ssh_password.as_ref(), paths, cancel.clone())
            .await
        {
            Ok(runtime) => runtime,
            Err(error) => {
                let _ = ready.send(Err(WireError::from_error(&error)));
                return if error.code() == CONNECTION_CANCELLED_CODE {
                    Ok(())
                } else {
                    Err(error)
                };
            }
        };

    // Publish Connecting before OpenSSH starts so list and close work during startup.
    let mut ipc = JoinSet::new();
    ipc.spawn(serve_ipc(
        binding.take_listener(),
        Arc::clone(&runtime.shared),
    ));
    let mut services = Services {
        ipc,
        gateways,
        cancel,
    };
    let result = runtime.run(&mut services, ssh_password, ready).await;

    // Keep the socket lease until every listener has stopped.
    runtime.shared.cancel.cancel();
    services.gateways.shutdown().await;
    while services.ipc.join_next().await.is_some() {}
    drop(binding);
    result
}

impl SupervisorRuntime {
    async fn prepare(
        snapshot: ResolvedConnection,
        ssh_password: Option<&SshPassword>,
        paths: AppPaths,
        cancel: CancellationToken,
    ) -> Result<(Self, SupervisorBinding, GatewayGroup)> {
        snapshot.validate()?;
        validate_runtime_password(&snapshot, ssh_password)?;
        paths.ensure_runtime()?;
        paths.ensure_known_hosts()?;
        let binding = bind_supervisor(&paths, &snapshot.name)?;
        let credential = ProxyCredential::generate()?;
        let environment = environment_blocks(&snapshot, &credential);
        let gateways = GatewayGroup::start(&snapshot.proxies, &credential, &cancel).await?;
        let instance_id = Uuid::new_v4();
        let control_socket = paths.control_socket(instance_id);
        let shared = Arc::new(SharedSupervisor {
            name: snapshot.name.clone(),
            instance_id,
            state: RwLock::new(RuntimeState::Connecting),
            proxy_count: snapshot.proxies.len(),
            environment,
            cancel,
        });
        Ok((
            Self {
                snapshot,
                paths,
                shared,
                control_socket,
                forwards: gateways.forwards().to_vec(),
            },
            binding,
            gateways,
        ))
    }

    async fn run(
        &self,
        services: &mut Services,
        ssh_password: Option<SshPassword>,
        ready: ReadySender,
    ) -> Result<()> {
        let master = match self.connect(services, ssh_password).await {
            Ok(Some(master)) => master,
            Err(error) if self.shared.set_failed(&error).await => {
                let _ = ready.send(Err(WireError::from_error(&error)));
                return Err(error);
            }
            Ok(None) | Err(_) => {
                self.shared.set_closing().await;
                let _ = ready.send(Err(WireError::from_error(&ApError::cancelled())));
                return Ok(());
            }
        };
        let result = self.shared.environment_snapshot().await;
        if result.description.phase != ConnectionPhase::Connected {
            let _ = ready.send(Err(WireError::from_error(&ApError::cancelled())));
            let _ = master.shutdown().await;
            return Ok(());
        }
        if ready.send(Ok(result)).is_err() {
            self.shared.cancel.cancel();
        }
        self.maintain(services, master).await
    }

    async fn connect(
        &self,
        services: &mut Services,
        password: Option<SshPassword>,
    ) -> Result<Option<SshMaster>> {
        let master = tokio::select! {
            biased;
            stopped = services.stopped() => return stopped.map(|_|None),
            result = self.start_ssh(password) => result?,
        };
        if self.shared.set_connected(master.pid()).await {
            Ok(Some(master))
        } else {
            let _ = master.shutdown().await;
            Ok(None)
        }
    }

    async fn start_ssh(&self, password: Option<SshPassword>) -> Result<SshMaster> {
        validate_resolved_auth(&self.snapshot.ssh.auth)?;
        let options = SshOptions::for_connection(
            &self.snapshot,
            password,
            self.paths.known_hosts_file.clone(),
            self.control_socket.clone(),
            &self.forwards,
        )?;
        SshMaster::start(options).await
    }

    async fn maintain(&self, services: &mut Services, mut master: SshMaster) -> Result<()> {
        loop {
            let error = tokio::select! {
                biased;
                stopped = services.stopped() => {
                    if let Err(error) = &stopped {
                        self.shared.set_failed(error).await;
                    } else {
                        self.shared.set_closing().await;
                    }
                    let _ = master.shutdown().await;
                    if stopped.is_err() && !services.ipc.is_empty() {
                        return services.wait_for_close().await;
                    }
                    return stopped;
                }
                status = master.wait() => match status {
                    Ok(status) => master.exit_error(status),
                    Err(error) => error,
                }
            };
            drop(master);
            if !supports_automatic_reconnect(&self.snapshot.ssh.auth) {
                self.shared.set_closing().await;
                return Ok(());
            }
            let Some(replacement) = self.reconnect(services, error).await? else {
                return Ok(());
            };
            master = replacement;
        }
    }

    async fn reconnect(
        &self,
        services: &mut Services,
        mut error: ApError,
    ) -> Result<Option<SshMaster>> {
        let mut retry_index = 0;
        loop {
            if is_permanent_ssh_error(&error) {
                self.shared.set_failed(&error).await;
                if services.ipc.is_empty() {
                    return Err(error);
                }
                return services.wait_for_close().await.map(|_| None);
            }
            self.shared.set_reconnecting(&error).await;
            let delay = RETRY_DELAYS[retry_index];
            retry_index = (retry_index + 1).min(RETRY_DELAYS.len() - 1);
            tokio::select! {
                biased;
                stopped = services.stopped() => match stopped {
                    Ok(()) => return Ok(None),
                    Err(failure) => {error=failure; continue;}
                },
                _ = sleep(Duration::from_secs(delay)) => {}
            }
            match self.connect(services, None).await {
                Ok(master) => return Ok(master),
                Err(next_error) => error = next_error,
            }
        }
    }
}

fn is_permanent_ssh_error(error: &ApError) -> bool {
    !matches!(
        error.code(),
        "AP_SSH_EXITED" | "AP_SSH_START_TIMEOUT" | "AP_IO_ERROR"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProxyMapping, ProxyProtocol};
    use tokio::time::timeout;

    async fn services() -> Services {
        let cancel = CancellationToken::new();
        let gateways = GatewayGroup::start(
            &[ProxyMapping {
                protocol: ProxyProtocol::Mixed,
                local: None,
                remote_port: 17890,
            }],
            &ProxyCredential::generate().unwrap(),
            &cancel,
        )
        .await
        .unwrap();
        let mut ipc = JoinSet::new();
        ipc.spawn(std::future::pending());
        Services {
            gateways,
            ipc,
            cancel,
        }
    }

    #[tokio::test]
    async fn unexpected_ipc_exit_is_a_failure() {
        let mut tasks = services().await;
        tasks.ipc.abort_all();
        let error = timeout(Duration::from_secs(1), tasks.stopped())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code(), "AP_SUPERVISOR_IPC_FAILED");
        tasks.gateways.shutdown().await;
    }

    #[tokio::test]
    async fn gateway_failure_keeps_the_management_channel_until_close() {
        let mut tasks = services().await;
        let addr = tasks.gateways.forwards()[0].local_gateway;
        tasks.gateways.abort_listeners();
        let error = timeout(Duration::from_secs(1), tasks.stopped())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code(), "AP_GATEWAY_LISTENER_FAILED");
        assert!(!tasks.ipc.is_empty());
        assert!(!tasks.cancel.is_cancelled());
        tasks.cancel.cancel();
        tasks.wait_for_close().await.unwrap();
        tasks.gateways.shutdown().await;
        assert!(tokio::net::TcpListener::bind(addr).await.is_ok());
    }

    #[tokio::test]
    async fn requested_shutdown_takes_priority_over_task_exits() {
        let mut tasks = services().await;
        tasks.cancel.cancel();
        tasks.ipc.abort_all();
        tasks.stopped().await.unwrap();
        tasks.gateways.shutdown().await;
    }
}
