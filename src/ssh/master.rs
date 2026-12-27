//! Spawn, watch and terminate one OpenSSH master and its watchdog.
use super::watchdog::{
    WATCHDOG_MODE_ENV, WATCHDOG_MODE_VALUE, WATCHDOG_PROCESS_GROUP_ENV, WATCHDOG_TERM_GRACE,
    configure_watchdog_spawn, read_watchdog_report, signal_ssh, stop_watchdog_after_start_failure,
};
use super::{
    SshAuth, SshError, SshOptions, build_master_args,
    control::{SshControlOptions, control_check, control_exit, request_remote_forwards},
    error::{BoundedStderr, capture_stderr, ssh_exit_error},
    options::validate_ssh_executable,
    remove_loader_environment,
};
#[cfg(target_os = "macos")]
use crate::askpass::process_code_matches_current;
use crate::{
    askpass::AskpassBroker,
    config::ensure_control_dir,
    error::{ApError, Result},
};
use std::{
    fs,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream as StdUnixStream,
        },
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

pub struct SshMaster {
    /// The direct child is the internal watchdog; `ssh_pid` is the actual
    /// OpenSSH process reported by that watchdog.
    child: Child,
    ssh_pid: u32,
    ssh_own_process_group: bool,
    watchdog_liveness: Option<StdUnixStream>,
    control: SshControlOptions,
    stderr: Arc<Mutex<BoundedStderr>>,
    stderr_task: JoinHandle<()>,
}

impl SshMaster {
    /// Start OpenSSH, wait for its multiplex control socket, then synchronously
    /// request every remote forward through that master. Returning success
    /// therefore means the server has acknowledged every requested listener.
    pub async fn start(mut options: SshOptions) -> Result<Self> {
        options.executable = validate_ssh_executable(&options.executable)?;
        options.validate()?;
        let control = SshControlOptions::from(&options);
        let forwards = options.forwards.clone();
        let deadline = Instant::now() + options.startup_timeout;
        prepare_control_parent(&options.control_socket)?;
        if options.control_socket.exists() {
            if control_check(&control).await {
                return Err(ApError::coded(
                    "AP_SSH_CONTROL_EXISTS",
                    format!(
                        "SSH control socket is already active: {}",
                        options.control_socket.display()
                    ),
                ));
            }
            remove_stale_control_socket(&options.control_socket)?;
        }

        #[cfg(target_os = "macos")]
        let password_auth = matches!(options.auth, SshAuth::Password { .. });
        let mut askpass = match &options.auth {
            SshAuth::Password { provider } => {
                let socket = askpass_socket_path(&options.control_socket)?;
                Some(
                    AskpassBroker::bind(
                        socket,
                        options.startup_timeout,
                        Arc::clone(provider),
                        options.executable.clone(),
                    )
                    .await?,
                )
            }
            SshAuth::Key { .. } => None,
        };

        let args = build_master_args(&options)?;
        // All supported authentication modes are non-interactive. Give SSH a
        // dedicated process group so shutdown also reaches helper processes.
        let ssh_own_process_group = true;
        let (parent_liveness, child_liveness) = StdUnixStream::pair()?;
        let mut watchdog_liveness = Some(parent_liveness);
        #[cfg(target_os = "macos")]
        let verify_watchdog_code_identity = {
            // Compare the immutable path values, not two filesystem
            // resolutions: an attacker controlling the containing directory
            // must not be able to toggle a symlink between canonicalize calls
            // and turn this security check off. Production constructs this
            // value directly from current_exe().
            let current = std::env::current_exe()?;
            let is_self = options.ap_executable == current;
            if password_auth && !is_self {
                if let Some(broker) = askpass.take() {
                    broker.abort();
                }
                return Err(ApError::coded(
                    "AP_EXECUTABLE_IDENTITY_CHANGED",
                    "Password authentication on macOS requires the current ap executable to host watchdog and AskPass",
                ));
            }
            is_self
        };
        let mut command = Command::new(&options.ap_executable);
        command
            .arg(&options.executable)
            .args(args)
            .env(WATCHDOG_MODE_ENV, WATCHDOG_MODE_VALUE)
            .env(
                WATCHDOG_PROCESS_GROUP_ENV,
                if ssh_own_process_group { "1" } else { "0" },
            )
            .env("LC_ALL", "C")
            .env_remove("SSH_AUTH_SOCK")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Dropping the parent handle must leave the watchdog alive long
            // enough to observe EOF and reap its OpenSSH child.
            .kill_on_drop(false);
        remove_loader_environment(&mut command);
        match &options.auth {
            SshAuth::Key { .. } => {
                command.stdin(Stdio::null());
            }
            SshAuth::Password { .. } => {
                command.stdin(Stdio::null());
                // Keep the helper lookup path deterministic even though all
                // config-driven command hooks are explicitly disabled.
                command.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
                let environment = askpass.as_ref().expect("created above").environment();
                for (name, value) in environment.variables(&options.ap_executable) {
                    command.env(name, value);
                }
            }
        }
        configure_watchdog_spawn(
            &mut command,
            child_liveness.as_raw_fd(),
            watchdog_liveness
                .as_ref()
                .expect("created above")
                .as_raw_fd(),
            ssh_own_process_group,
        );

        // The command now owns every non-secret value needed to spawn, while
        // the one-shot broker owns the sole provider needed during password
        // authentication. Do not retain the startup options beyond this point.
        drop(options);
        let mut child = command.spawn()?;
        drop(child_liveness);
        #[cfg(target_os = "macos")]
        if verify_watchdog_code_identity && !child.id().is_some_and(process_code_matches_current) {
            stop_watchdog_after_start_failure(&mut child, &mut watchdog_liveness, None).await;
            if let Some(broker) = askpass.take() {
                broker.abort();
            }
            return Err(ApError::coded(
                "AP_EXECUTABLE_IDENTITY_CHANGED",
                "The ap code identity changed before SSH startup; restart ap with a trusted executable",
            ));
        }
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| ApError::coded("AP_SSH_STDERR", "failed to capture SSH stderr"))?;
        let (stderr, stderr_task) = capture_stderr(stderr_pipe);

        let ssh_pid = match read_watchdog_report(
            &mut child,
            deadline.saturating_duration_since(Instant::now()),
        )
        .await
        {
            Ok(pid) => pid,
            Err(error) => {
                stop_watchdog_after_start_failure(&mut child, &mut watchdog_liveness, None).await;
                if let Some(broker) = askpass.take() {
                    broker.abort();
                }
                stderr_task.abort();
                return Err(error);
            }
        };
        if let Some(broker) = &askpass {
            // AskPass authenticates the real trusted OpenSSH pid, never the
            // intermediate watchdog process.
            broker.set_ssh_pid(ssh_pid);
        }

        loop {
            if askpass.as_ref().is_some_and(AskpassBroker::is_finished) {
                let broker = askpass.take().expect("checked above");
                if let Err(error) = broker.wait().await {
                    stop_watchdog_after_start_failure(
                        &mut child,
                        &mut watchdog_liveness,
                        Some((ssh_pid, ssh_own_process_group)),
                    )
                    .await;
                    stderr_task.abort();
                    return Err(error);
                }
            }
            if let Some(status) = child.try_wait()? {
                sleep(Duration::from_millis(20)).await;
                if askpass.as_ref().is_some_and(AskpassBroker::is_finished) {
                    let broker = askpass.take().expect("checked above");
                    // Secret-store and broker authorization failures are more
                    // precise than the generic SSH exit they trigger.
                    broker.wait().await?;
                }
                let stderr = stderr.lock().expect("stderr buffer poisoned");
                let raw = stderr.raw_text();
                return Err(ssh_exit_error(status.code(), &raw));
            }
            if tokio::time::timeout_at(deadline, control_check(&control))
                .await
                .unwrap_or(false)
            {
                if let Some(broker) = askpass.take()
                    && let Err(error) = broker.wait().await
                {
                    stop_watchdog_after_start_failure(
                        &mut child,
                        &mut watchdog_liveness,
                        Some((ssh_pid, ssh_own_process_group)),
                    )
                    .await;
                    stderr_task.abort();
                    return Err(error);
                }

                if let Err(error) = request_remote_forwards(&control, &forwards, deadline).await {
                    stop_watchdog_after_start_failure(
                        &mut child,
                        &mut watchdog_liveness,
                        Some((ssh_pid, ssh_own_process_group)),
                    )
                    .await;
                    stderr_task.abort();
                    return Err(error);
                }

                return Ok(Self {
                    child,
                    ssh_pid,
                    ssh_own_process_group,
                    watchdog_liveness,
                    control,
                    stderr,
                    stderr_task,
                });
            }
            if Instant::now() >= deadline {
                stop_watchdog_after_start_failure(
                    &mut child,
                    &mut watchdog_liveness,
                    Some((ssh_pid, ssh_own_process_group)),
                )
                .await;
                if let Some(broker) = askpass.take() {
                    broker.abort();
                }
                stderr_task.abort();
                return Err(SshError::StartTimeout.into());
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.id().map(|_| self.ssh_pid)
    }

    pub async fn wait(&mut self) -> Result<std::process::ExitStatus> {
        Ok(self.child.wait().await?)
    }

    pub fn exit_error(&self, status: std::process::ExitStatus) -> ApError {
        let stderr = self.stderr.lock().expect("stderr buffer poisoned");
        let raw = stderr.raw_text();
        ssh_exit_error(status.code(), &raw)
    }

    /// Ask the master to exit, then escalate to SIGTERM and finally kill.
    pub async fn shutdown(mut self) -> Result<()> {
        let _ = control_exit(&self.control).await;
        if timeout(WATCHDOG_TERM_GRACE, self.child.wait())
            .await
            .is_err()
        {
            signal_ssh(self.ssh_pid, self.ssh_own_process_group, libc::SIGTERM);
            if timeout(WATCHDOG_TERM_GRACE, self.child.wait())
                .await
                .is_err()
            {
                signal_ssh(self.ssh_pid, self.ssh_own_process_group, libc::SIGKILL);
                if timeout(WATCHDOG_TERM_GRACE, self.child.wait())
                    .await
                    .is_err()
                {
                    drop(self.watchdog_liveness.take());
                    self.child.kill().await?;
                    let _ = self.child.wait().await;
                }
            }
        }
        drop(self.watchdog_liveness.take());
        self.stderr_task.abort();
        let _ = fs::remove_file(&self.control.control_socket);
        Ok(())
    }
}

impl Drop for SshMaster {
    fn drop(&mut self) {
        // Closing the peer endpoint is crash-safe: the independently running
        // watchdog observes EOF and terminates/reaps OpenSSH. If the watchdog
        // itself was killed by a signal, make a final best-effort group kill.
        if self
            .child
            .try_wait()
            .ok()
            .flatten()
            .is_some_and(|status| status.code().is_none())
        {
            signal_ssh(self.ssh_pid, self.ssh_own_process_group, libc::SIGKILL);
        }
        drop(self.watchdog_liveness.take());
        self.stderr_task.abort();
        let _ = fs::remove_file(&self.control.control_socket);
    }
}

fn prepare_control_parent(control_socket: &Path) -> Result<()> {
    let parent = control_socket.parent().ok_or_else(|| {
        ApError::coded(
            "AP_SSH_CONTROL_PATH",
            "control socket has no parent directory",
        )
    })?;
    ensure_control_dir(parent)
}

fn remove_stale_control_socket(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(ApError::coded(
            "AP_SSH_CONTROL_UNSAFE",
            "refusing to replace a control path that is not a user-owned Unix socket",
        ));
    }
    fs::remove_file(path)?;
    Ok(())
}

fn askpass_socket_path(control_socket: &Path) -> Result<PathBuf> {
    let parent = control_socket.parent().ok_or_else(|| {
        ApError::coded(
            "AP_SSH_CONTROL_PATH",
            "control socket has no parent directory",
        )
    })?;
    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).map_err(|error| ApError::coded("AP_RANDOM", error.to_string()))?;
    Ok(parent.join(format!(
        "askpass-{}-{}.sock",
        std::process::id(),
        u64::from_ne_bytes(random)
    )))
}

#[cfg(test)]
#[test]
fn established_master_state_is_authentication_free() {
    // Keep these destructures exhaustive. Adding an authentication field
    // to either long-lived type makes this regression test fail to compile.
    fn assert_layout(master: &SshMaster) {
        let SshMaster {
            child: _,
            ssh_pid: _,
            ssh_own_process_group: _,
            watchdog_liveness: _,
            control,
            stderr: _,
            stderr_task: _,
        } = master;
        let SshControlOptions {
            executable: _,
            control_socket: _,
            target: _,
        } = control;
    }

    let _ = assert_layout as fn(&SshMaster);
}
