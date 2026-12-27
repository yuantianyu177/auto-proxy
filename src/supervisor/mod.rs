//! Per-connection foreground and detached supervisors.
//!
//! A supervisor owns one immutable configuration snapshot, one in-memory
//! proxy credential, all local authentication gateways, and one OpenSSH
//! ControlMaster at a time. Network reconnection never reloads configuration
//! and never rotates the proxy credential.

mod client;
mod ipc;
#[cfg(test)]
mod tests;

use crate::{
    config::{AppPaths, validate_resolved_auth},
    error::{ApError, Result},
    gateway::{RunningGateway, start_mapping_gateway},
    model::{ResolvedConnection, ResolvedSshAuth},
    presentation::{EnvironmentBlock, environment_blocks, print_environment},
    secrets::{ProxyCredential, SshPassword},
    ssh::{
        RemoteForward, SshMaster, SshOptions, connection_auth, connection_target,
        remove_loader_environment,
    },
};
pub use client::{
    close_all, close_instance, close_one, describe_one, environment_one, list_active,
    wait_until_inactive,
};
use ipc::{
    RESPONSE_LIMIT, Readiness, StartEnvelope, SupervisorBinding, WireError, WirePassword,
    bind_supervisor, read_json_frame, serve_ipc, write_json_frame,
};
use serde::{Deserialize, Serialize};
use std::{
    os::unix::process::CommandExt as _,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    process::Command,
    sync::{RwLock, oneshot},
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
const RETRY_DELAYS: &[u64] = &[1, 2, 4, 8, 15, 30, 60];
const CONNECTION_CANCELLED_CODE: &str = "AP_CONNECTION_CANCELLED";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectionPhase {
    Connecting,
    Connected,
    Reconnecting,
    Failed,
    Closing,
}

/// Secret-free status returned by `ap -l` and scoped status requests.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionDescription {
    pub name: String,
    pub instance_id: Uuid,
    pub phase: ConnectionPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub proxy_count: usize,
}

/// Successful connection data. This type deliberately does not implement
/// `Debug`, because its environment blocks contain the proxy password.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartResult {
    pub description: ConnectionDescription,
    pub environment: Vec<EnvironmentBlock>,
}

struct RuntimeState {
    phase: ConnectionPhase,
    ssh_pid: Option<u32>,
    error_code: Option<String>,
}

struct SharedSupervisor {
    name: String,
    instance_id: Uuid,
    state: RwLock<RuntimeState>,
    proxy_count: usize,
    environment: Vec<EnvironmentBlock>,
    cancel: CancellationToken,
}

impl SharedSupervisor {
    async fn describe(&self) -> ConnectionDescription {
        let state = self.state.read().await;
        ConnectionDescription {
            name: self.name.clone(),
            instance_id: self.instance_id,
            phase: state.phase,
            ssh_pid: state.ssh_pid,
            error_code: state.error_code.clone(),
            proxy_count: self.proxy_count,
        }
    }

    async fn set_connected(&self, pid: Option<u32>) -> bool {
        let mut state = self.state.write().await;
        if state.phase == ConnectionPhase::Closing || self.cancel.is_cancelled() {
            return false;
        }
        state.phase = ConnectionPhase::Connected;
        state.ssh_pid = pid;
        state.error_code = None;
        true
    }

    async fn set_reconnecting(&self, error: &ApError) {
        let mut state = self.state.write().await;
        if state.phase == ConnectionPhase::Closing {
            return;
        }
        state.phase = ConnectionPhase::Reconnecting;
        state.ssh_pid = None;
        state.error_code = Some(error.code().to_owned());
    }

    async fn set_failed(&self, error: &ApError) -> bool {
        let mut state = self.state.write().await;
        if state.phase == ConnectionPhase::Closing || self.cancel.is_cancelled() {
            return false;
        }
        state.phase = ConnectionPhase::Failed;
        state.ssh_pid = None;
        state.error_code = Some(error.code().to_owned());
        true
    }

    async fn set_closing(&self) {
        let mut state = self.state.write().await;
        state.phase = ConnectionPhase::Closing;
        state.ssh_pid = None;
    }
}

struct InitialRuntime {
    binding: SupervisorBinding,
    gateways: Vec<RunningGateway>,
    shared: Arc<SharedSupervisor>,
    control_socket: PathBuf,
}

/// Start a detached per-connection supervisor, or retrieve the current
/// environment from an already active supervisor.
pub async fn start_background(
    snapshot: ResolvedConnection,
    ssh_password: Option<SshPassword>,
    paths: &AppPaths,
) -> Result<StartResult> {
    if let Some(existing) = environment_one(&snapshot.name, paths).await? {
        return Ok(existing);
    }

    snapshot.validate()?;
    validate_runtime_password(&snapshot, ssh_password.as_ref())?;
    paths.ensure_runtime()?;
    paths.ensure_known_hosts()?;

    let readiness_timeout = Duration::from_secs(
        snapshot
            .ssh
            .connect_timeout_seconds
            .saturating_add(20)
            .clamp(30, 330),
    );
    let executable = std::env::current_exe()?;
    let mut command = Command::new(executable);
    command
        .arg(&snapshot.name)
        .arg("--internal-supervisor")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(false);
    remove_loader_environment(&mut command);
    unsafe {
        command.as_std_mut().pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command.spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(|| {
        ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            "Detached supervisor stdin is unavailable",
        )
    })?;
    let mut stdout = child.stdout.take().ok_or_else(|| {
        ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            "Detached supervisor stdout is unavailable",
        )
    })?;
    let envelope = StartEnvelope {
        snapshot,
        ssh_password: ssh_password.map(WirePassword::from_runtime),
    };
    let connection_name = envelope.snapshot.name.clone();
    let startup = timeout(readiness_timeout, async {
        write_json_frame(&mut stdin, &envelope).await?;
        stdin.shutdown().await?;
        drop(stdin);
        drop(envelope);
        read_json_frame::<_, Readiness>(&mut stdout, RESPONSE_LIMIT).await
    })
    .await;
    let readiness = match startup {
        Ok(Ok(readiness)) => readiness,
        failed => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(match failed {
                Ok(Err(error)) => error,
                _ => ApError::coded(
                    "AP_SUPERVISOR_START_TIMEOUT",
                    "Timed out waiting for the detached supervisor",
                ),
            });
        }
    };

    match readiness {
        Readiness::Ready { connection } => Ok(connection),
        Readiness::Error { error } if error.code == "AP_CONNECTION_ACTIVE" => {
            // A concurrent start won the per-connection lease. Its socket may
            // still be between bind and readiness, so retry the private IPC.
            for _ in 0..100 {
                if let Some(existing) = environment_one(&connection_name, paths).await? {
                    return Ok(existing);
                }
                sleep(Duration::from_millis(50)).await;
            }
            Err(error.into_error())
        }
        Readiness::Error { error } => Err(error.into_error()),
    }
}

/// Run one connection attached to the current terminal. The environment is
/// printed after the SSH forward is ready; Ctrl-C or an IPC close request
/// performs an orderly shutdown.
pub async fn start_foreground(
    snapshot: ResolvedConnection,
    ssh_password: Option<SshPassword>,
    paths: &AppPaths,
) -> Result<()> {
    if describe_one(&snapshot.name, paths).await?.is_some() {
        return Err(ApError::coded(
            "AP_CONNECTION_ACTIVE",
            format!("Connection {:?} is already active", snapshot.name),
        ));
    }

    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_cancel.cancel();
        }
    });
    let (ready_tx, ready_rx) = oneshot::channel();
    let task = tokio::spawn(supervise(
        snapshot,
        ssh_password,
        paths.clone(),
        cancel,
        ready_tx,
    ));
    match ready_rx.await {
        Ok(Ok(ready)) => {
            println!("# Connected: {}", ready.description.name);
            print_environment(&ready.environment);
        }
        Ok(Err(error)) => {
            signal_task.abort();
            let cancelled = error.code == CONNECTION_CANCELLED_CODE;
            let result = task
                .await
                .map_err(|error| ApError::coded("AP_SUPERVISOR_TASK", error.to_string()))?;
            if cancelled {
                return result;
            }
            return Err(error.into_error());
        }
        Err(_) => {
            signal_task.abort();
            return task
                .await
                .map_err(|error| ApError::coded("AP_SUPERVISOR_TASK", error.to_string()))?;
        }
    }
    let result = task
        .await
        .map_err(|error| ApError::coded("AP_SUPERVISOR_TASK", error.to_string()))?;
    signal_task.abort();
    result
}

/// Entry point for the hidden detached process. The caller must invoke this
/// only after the internal CLI flag has been recognized.
pub async fn run_internal_supervisor(expected_name: &str, paths: AppPaths) -> Result<()> {
    let envelope: StartEnvelope = read_json_frame(&mut tokio::io::stdin(), RESPONSE_LIMIT).await?;
    let snapshot = envelope.snapshot;
    if snapshot.name != expected_name {
        let error = ApError::coded(
            "AP_SUPERVISOR_SNAPSHOT_MISMATCH",
            "Internal supervisor name does not match the supplied snapshot",
        );
        let readiness = Readiness::Error {
            error: WireError::from_error(&error),
        };
        write_json_frame(&mut tokio::io::stdout(), &readiness).await?;
        return Err(error);
    }
    let ssh_password = envelope
        .ssh_password
        .map(WirePassword::into_runtime)
        .transpose()?;
    let cancel = CancellationToken::new();
    let (ready_tx, ready_rx) = oneshot::channel();
    let task = tokio::spawn(supervise(
        snapshot,
        ssh_password,
        paths,
        cancel.clone(),
        ready_tx,
    ));
    let readiness = match ready_rx.await {
        Ok(Ok(connection)) => Readiness::Ready { connection },
        Ok(Err(error)) => Readiness::Error { error },
        Err(_) => Readiness::Error {
            error: WireError {
                code: "AP_SUPERVISOR_TASK".into(),
                message: "Supervisor exited before reporting readiness".into(),
            },
        },
    };
    if let Err(error) = write_json_frame(&mut tokio::io::stdout(), &readiness).await {
        cancel.cancel();
        let _ = task.await;
        return Err(error);
    }
    task.await
        .map_err(|error| ApError::coded("AP_SUPERVISOR_TASK", error.to_string()))?
}

async fn supervise(
    snapshot: ResolvedConnection,
    mut ssh_password: Option<SshPassword>,
    paths: AppPaths,
    cancel: CancellationToken,
    ready: oneshot::Sender<std::result::Result<StartResult, WireError>>,
) -> Result<()> {
    let mut ready = Some(ready);
    if let Err(error) = snapshot.validate() {
        if let Some(sender) = ready.take() {
            let _ = sender.send(Err(WireError::from_error(&error)));
        }
        return Err(error);
    }
    if let Err(error) = validate_runtime_password(&snapshot, ssh_password.as_ref()) {
        if let Some(sender) = ready.take() {
            let _ = sender.send(Err(WireError::from_error(&error)));
        }
        return Err(error);
    }
    let initial = match prepare_initial(&snapshot, &paths, cancel.clone()).await {
        Ok(initial) => initial,
        Err(error) => {
            if let Some(sender) = ready.take() {
                let _ = sender.send(Err(WireError::from_error(&error)));
            }
            return if error.code() == CONNECTION_CANCELLED_CODE {
                Ok(())
            } else {
                Err(error)
            };
        }
    };

    let InitialRuntime {
        mut binding,
        gateways,
        shared,
        control_socket,
    } = initial;
    let listener = binding.take_listener();
    let ipc_shared = Arc::clone(&shared);
    let ipc_task = tokio::spawn(async move { serve_ipc(listener, ipc_shared).await });

    // Publish the supervisor socket and the Connecting state before waiting on
    // OpenSSH. This keeps list/close/restart responsive throughout bootstrap.
    let automatic_reconnect = supports_automatic_reconnect(&snapshot.ssh.auth);
    let initial_master = tokio::select! {
        biased;
        _ = shared.cancel.cancelled() => None,
        result = start_ssh(
            &snapshot,
            ssh_password.take(),
            &paths,
            &gateways,
            &control_socket,
        ) => Some(result),
    };
    let master = match initial_master {
        Some(Ok(master)) if shared.set_connected(master.pid()).await => master,
        Some(Ok(master)) => {
            let _ = master.shutdown().await;
            shared.set_closing().await;
            let error = connection_cancelled_error();
            if let Some(sender) = ready.take() {
                let _ = sender.send(Err(WireError::from_error(&error)));
            }
            shutdown_supervisor(ipc_task, gateways).await;
            drop(binding);
            return Ok(());
        }
        Some(Err(error)) => {
            if !shared.set_failed(&error).await {
                shared.set_closing().await;
                let cancelled = connection_cancelled_error();
                if let Some(sender) = ready.take() {
                    let _ = sender.send(Err(WireError::from_error(&cancelled)));
                }
                shutdown_supervisor(ipc_task, gateways).await;
                drop(binding);
                return Ok(());
            }
            if let Some(sender) = ready.take() {
                let _ = sender.send(Err(WireError::from_error(&error)));
            }
            shared.cancel.cancel();
            shutdown_supervisor(ipc_task, gateways).await;
            drop(binding);
            return Err(error);
        }
        None => {
            shared.set_closing().await;
            let error = connection_cancelled_error();
            if let Some(sender) = ready.take() {
                let _ = sender.send(Err(WireError::from_error(&error)));
            }
            shutdown_supervisor(ipc_task, gateways).await;
            drop(binding);
            return Ok(());
        }
    };

    let start_result = StartResult {
        description: shared.describe().await,
        environment: shared.environment.clone(),
    };
    if ready
        .take()
        .is_some_and(|sender| sender.send(Ok(start_result)).is_err())
    {
        shared.cancel.cancel();
    }

    let mut master = Some(master);
    let mut retry_index = 0_usize;
    loop {
        let active = master.as_mut().expect("SSH master is active");
        let event = tokio::select! {
            _ = shared.cancel.cancelled() => {
                None
            }
            status = active.wait() => {
                Some(match status {
                    Ok(status) => active.exit_error(status),
                    Err(error) => error,
                })
            }
        };
        let Some(error) = event else {
            shared.set_closing().await;
            if let Some(master) = master.take() {
                let _ = master.shutdown().await;
            }
            break;
        };
        drop(master.take());
        if !automatic_reconnect {
            // Passwords are intentionally one-shot. They are discarded after
            // the initial authentication, so a disconnected password-based
            // connection ends and a later `ap <name>` prompts again.
            shared.set_closing().await;
            break;
        }
        if is_permanent_ssh_error(&error) {
            let _ = shared.set_failed(&error).await;
            shared.cancel.cancelled().await;
            break;
        }
        shared.set_reconnecting(&error).await;

        let delay = RETRY_DELAYS[retry_index.min(RETRY_DELAYS.len() - 1)];
        retry_index = retry_index.saturating_add(1);
        tokio::select! {
            _ = shared.cancel.cancelled() => break,
            _ = sleep(Duration::from_secs(delay)) => {}
        }

        loop {
            if shared.cancel.is_cancelled() {
                break;
            }
            let attempt = tokio::select! {
                biased;
                _ = shared.cancel.cancelled() => None,
                result = start_ssh(
                    &snapshot,
                    None,
                    &paths,
                    &gateways,
                    &control_socket,
                ) => Some(result),
            };
            let Some(attempt) = attempt else {
                break;
            };
            match attempt {
                Ok(new_master) => {
                    if shared.set_connected(new_master.pid()).await {
                        master = Some(new_master);
                        retry_index = 0;
                    } else {
                        let _ = new_master.shutdown().await;
                    }
                    break;
                }
                Err(error) if is_permanent_ssh_error(&error) => {
                    let _ = shared.set_failed(&error).await;
                    shared.cancel.cancelled().await;
                    break;
                }
                Err(error) => {
                    shared.set_reconnecting(&error).await;
                    let delay = RETRY_DELAYS[retry_index.min(RETRY_DELAYS.len() - 1)];
                    retry_index = retry_index.saturating_add(1);
                    tokio::select! {
                        _ = shared.cancel.cancelled() => break,
                        _ = sleep(Duration::from_secs(delay)) => {}
                    }
                }
            }
        }
        if shared.cancel.is_cancelled()
            || shared.state.read().await.phase == ConnectionPhase::Failed
        {
            break;
        }
    }

    shared.cancel.cancel();
    shutdown_supervisor(ipc_task, gateways).await;
    drop(binding);
    Ok(())
}

async fn prepare_initial(
    snapshot: &ResolvedConnection,
    paths: &AppPaths,
    cancel: CancellationToken,
) -> Result<InitialRuntime> {
    paths.ensure_runtime()?;
    paths.ensure_known_hosts()?;
    let binding = bind_supervisor(paths, &snapshot.name)?;
    if cancel.is_cancelled() {
        return Err(connection_cancelled_error());
    }
    let credential = ProxyCredential::generate()?;
    let environment = environment_blocks(snapshot, &credential);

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
    Ok(InitialRuntime {
        binding,
        gateways,
        shared,
        control_socket,
    })
}

fn connection_cancelled_error() -> ApError {
    ApError::coded(
        CONNECTION_CANCELLED_CODE,
        "Connection startup was cancelled",
    )
}

async fn shutdown_supervisor(
    ipc_task: tokio::task::JoinHandle<Result<()>>,
    gateways: Vec<RunningGateway>,
) {
    shutdown_gateways(gateways).await;
    ipc_task.abort();
    let _ = ipc_task.await;
}

async fn shutdown_gateways(gateways: Vec<RunningGateway>) {
    for gateway in gateways {
        gateway.shutdown().await;
    }
}

async fn start_ssh(
    snapshot: &ResolvedConnection,
    ssh_password: Option<SshPassword>,
    paths: &AppPaths,
    gateways: &[RunningGateway],
    control_socket: &Path,
) -> Result<SshMaster> {
    validate_resolved_auth(&snapshot.ssh.auth)?;
    let target = connection_target(snapshot, paths.known_hosts_file.clone());
    let auth = connection_auth(snapshot, ssh_password)?;
    let forwards = snapshot
        .proxies
        .iter()
        .zip(gateways)
        .map(|(mapping, gateway)| RemoteForward {
            remote_port: mapping.remote_port,
            local_gateway: gateway.listen_addr,
        })
        .collect();
    let mut options = SshOptions::new(target, control_socket.to_owned(), forwards, auth)?;
    options.startup_timeout = Duration::from_secs(
        snapshot
            .ssh
            .connect_timeout_seconds
            .saturating_add(10)
            .clamp(15, 310),
    );
    SshMaster::start(options).await
}

fn validate_runtime_password(
    snapshot: &ResolvedConnection,
    ssh_password: Option<&SshPassword>,
) -> Result<()> {
    validate_resolved_auth(&snapshot.ssh.auth)?;
    match (&snapshot.ssh.auth, ssh_password) {
        (ResolvedSshAuth::Key { .. }, None) | (ResolvedSshAuth::Password, Some(_)) => Ok(()),
        (ResolvedSshAuth::Password, None) => Err(ApError::coded(
            "AP_SSH_PASSWORD_REQUIRED",
            format!(
                "SSH password is required for connection {:?}",
                snapshot.name
            ),
        )),
        (ResolvedSshAuth::Key { .. }, Some(_)) => Err(ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            "An SSH password was supplied for a key-authenticated connection",
        )),
    }
}

fn is_permanent_ssh_error(error: &ApError) -> bool {
    !matches!(
        error.code(),
        "AP_SSH_EXITED" | "AP_SSH_START_TIMEOUT" | "AP_IO_ERROR"
    )
}

fn supports_automatic_reconnect(auth: &ResolvedSshAuth) -> bool {
    matches!(auth, ResolvedSshAuth::Key { .. })
}
