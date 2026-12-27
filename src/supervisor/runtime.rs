//! One connection's startup, SSH retry loop and shutdown.

use super::{
    CONNECTION_CANCELLED_CODE, ConnectionPhase, RuntimeState, SharedSupervisor, StartResult,
    ipc::{SupervisorBinding, WireError, bind_supervisor, serve_ipc},
    supports_automatic_reconnect, validate_runtime_password,
};
use crate::{
    config::{AppPaths, validate_resolved_auth},
    error::{ApError, Result},
    gateway::{RunningGateway, shutdown_gateways, start_mapping_gateway},
    model::ResolvedConnection,
    presentation::environment_blocks,
    secrets::{ProxyCredential, SshPassword},
    ssh::{SshMaster, SshOptions},
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    sync::{RwLock, oneshot},
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const RETRY_DELAYS: &[u64] = &[1, 2, 4, 8, 15, 30, 60];
type ReadySender = oneshot::Sender<std::result::Result<StartResult, WireError>>;

struct SupervisorRuntime {
    snapshot: ResolvedConnection,
    paths: AppPaths,
    binding: SupervisorBinding,
    gateways: Vec<RunningGateway>,
    shared: Arc<SharedSupervisor>,
    control_socket: PathBuf,
}

pub(super) async fn supervise(
    snapshot: ResolvedConnection,
    ssh_password: Option<SshPassword>,
    paths: AppPaths,
    cancel: CancellationToken,
    ready: ReadySender,
) -> Result<()> {
    let mut runtime =
        match SupervisorRuntime::prepare(snapshot, ssh_password.as_ref(), paths, cancel).await {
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
    let listener = runtime.binding.take_listener();
    let ipc_task = tokio::spawn(serve_ipc(listener, Arc::clone(&runtime.shared)));
    let result = runtime.run(ssh_password, ready).await;

    // Hold the socket lease until all listeners have stopped.
    runtime.shared.cancel.cancel();
    shutdown_gateways(runtime.gateways).await;
    ipc_task.abort();
    let _ = ipc_task.await;
    drop(runtime.binding);
    result
}

impl SupervisorRuntime {
    async fn prepare(
        snapshot: ResolvedConnection,
        ssh_password: Option<&SshPassword>,
        paths: AppPaths,
        cancel: CancellationToken,
    ) -> Result<Self> {
        snapshot.validate()?;
        validate_runtime_password(&snapshot, ssh_password)?;
        paths.ensure_runtime()?;
        paths.ensure_known_hosts()?;
        let binding = bind_supervisor(&paths, &snapshot.name)?;
        if cancel.is_cancelled() {
            return Err(connection_cancelled_error());
        }
        let credential = ProxyCredential::generate()?;
        let environment = environment_blocks(&snapshot, &credential);

        let mut gateways = Vec::with_capacity(snapshot.proxies.len());
        for mapping in &snapshot.proxies {
            if cancel.is_cancelled() {
                shutdown_gateways(gateways).await;
                return Err(connection_cancelled_error());
            }
            match start_mapping_gateway(mapping, &credential, cancel.clone()).await {
                Ok(gateway) => gateways.push(gateway),
                Err(error) => {
                    shutdown_gateways(gateways).await;
                    return Err(ApError::coded(
                        "AP_GATEWAY_START_FAILED",
                        format!(
                            "Unable to start proxy on remote port {}: {error}",
                            mapping.remote_port
                        ),
                    ));
                }
            }
        }

        let instance_id = Uuid::new_v4();
        let control_socket = paths.control_socket(instance_id);
        let shared = Arc::new(SharedSupervisor {
            name: snapshot.name.clone(),
            instance_id,
            state: RwLock::new(RuntimeState {
                phase: ConnectionPhase::Connecting,
                ssh_pid: None,
                error_code: None,
            }),
            proxy_count: snapshot.proxies.len(),
            environment,
            cancel,
        });
        Ok(Self {
            snapshot,
            paths,
            binding,
            gateways,
            shared,
            control_socket,
        })
    }

    async fn run(&self, ssh_password: Option<SshPassword>, ready: ReadySender) -> Result<()> {
        let master = match self.connect(ssh_password).await {
            Ok(Some(master)) => master,
            Err(error) if self.shared.set_failed(&error).await => {
                let _ = ready.send(Err(WireError::from_error(&error)));
                return Err(error);
            }
            // A close request can win the race with either success or failure.
            Ok(None) | Err(_) => {
                self.shared.set_closing().await;
                let _ = ready.send(Err(WireError::from_error(&connection_cancelled_error())));
                return Ok(());
            }
        };

        let start_result = StartResult {
            description: self.shared.describe().await,
            environment: self.shared.environment.clone(),
        };
        if ready.send(Ok(start_result)).is_err() {
            self.shared.cancel.cancel();
        }
        self.maintain(master).await;
        Ok(())
    }

    /// A close request during startup or reconnection returns no master.
    async fn connect(&self, password: Option<SshPassword>) -> Result<Option<SshMaster>> {
        let master = tokio::select! {
            biased;
            _ = self.shared.cancel.cancelled() => return Ok(None),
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
        let mut options = SshOptions::for_connection(
            &self.snapshot,
            password,
            self.paths.known_hosts_file.clone(),
            self.control_socket.clone(),
            &self.gateways,
        )?;
        options.startup_timeout = Duration::from_secs(
            self.snapshot
                .ssh
                .connect_timeout_seconds
                .saturating_add(10)
                .clamp(15, 310),
        );
        SshMaster::start(options).await
    }

    async fn maintain(&self, mut master: SshMaster) {
        loop {
            let error = tokio::select! {
                _ = self.shared.cancel.cancelled() => {
                    self.shared.set_closing().await;
                    let _ = master.shutdown().await;
                    return;
                }
                status = master.wait() => match status {
                    Ok(status) => master.exit_error(status),
                    Err(error) => error,
                }
            };
            drop(master);

            // Passwords are discarded after the initial authentication.
            if !supports_automatic_reconnect(&self.snapshot.ssh.auth) {
                self.shared.set_closing().await;
                return;
            }
            let Some(replacement) = self.reconnect(error).await else {
                return;
            };
            master = replacement;
        }
    }

    async fn reconnect(&self, mut error: ApError) -> Option<SshMaster> {
        let mut retry_index = 0;
        loop {
            if is_permanent_ssh_error(&error) {
                let _ = self.shared.set_failed(&error).await;
                self.shared.cancel.cancelled().await;
                return None;
            }
            self.shared.set_reconnecting(&error).await;
            let delay = RETRY_DELAYS[retry_index];
            retry_index = (retry_index + 1).min(RETRY_DELAYS.len() - 1);
            tokio::select! {
                _ = self.shared.cancel.cancelled() => return None,
                _ = sleep(Duration::from_secs(delay)) => {}
            }
            match self.connect(None).await {
                Ok(master) => return master,
                Err(next_error) => error = next_error,
            }
        }
    }
}

fn connection_cancelled_error() -> ApError {
    ApError::coded(
        CONNECTION_CANCELLED_CODE,
        "Connection startup was cancelled",
    )
}

fn is_permanent_ssh_error(error: &ApError) -> bool {
    !matches!(
        error.code(),
        "AP_SSH_EXITED" | "AP_SSH_START_TIMEOUT" | "AP_IO_ERROR"
    )
}
