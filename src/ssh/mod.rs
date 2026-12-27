//! System OpenSSH process and multiplex-control lifecycle.
mod host_key;
mod options;
pub use host_key::ensure_host_key;
#[cfg(test)]
mod tests;
mod watchdog;

#[cfg(target_os = "macos")]
use crate::askpass::process_code_matches_current;
pub use crate::model::RemoteForward;
use crate::{
    askpass::AskpassBroker,
    config::ensure_control_dir,
    error::{ApError, Result},
};
pub(crate) use options::remove_loader_environment;
pub use options::{SshAuth, SshOptions, SshTarget, build_master_args, system_ssh_executable};
use options::{connection_target, format_forward, option_with_path, validate_ssh_executable};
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
    io::AsyncReadExt,
    process::{Child, ChildStderr, Command},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use watchdog::{
    WATCHDOG_MODE_ENV, WATCHDOG_MODE_VALUE, WATCHDOG_PROCESS_GROUP_ENV, WATCHDOG_TERM_GRACE,
    configure_watchdog_spawn, read_watchdog_report, signal_ssh, stop_watchdog_after_start_failure,
};
pub use watchdog::{run_ssh_watchdog_from_env, watchdog_mode_requested};
const STDERR_LIMIT: usize = 64 * 1024;
const CONTROL_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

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

/// The long-lived subset of [`SshOptions`]. Authentication is deliberately
/// absent: an established master only needs these values for multiplexed
/// `check` and `exit` commands.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SshControlOptions {
    executable: PathBuf,
    control_socket: PathBuf,
    target: SshTarget,
}

impl From<&SshOptions> for SshControlOptions {
    fn from(options: &SshOptions) -> Self {
        Self {
            executable: options.executable.clone(),
            control_socket: options.control_socket.clone(),
            target: options.target.clone(),
        }
    }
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
                return Err(ssh_start_timeout_error());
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

async fn control_check(options: &SshControlOptions) -> bool {
    if !options.control_socket.exists() {
        return false;
    }
    let mut command = control_command(options, "check");
    timeout(CONTROL_COMMAND_TIMEOUT, command.status())
        .await
        .is_ok_and(|status| status.is_ok_and(|status| status.success()))
}

async fn control_exit(options: &SshControlOptions) -> bool {
    let mut command = control_command(options, "exit");
    timeout(CONTROL_COMMAND_TIMEOUT, command.status())
        .await
        .is_ok_and(|status| status.is_ok_and(|status| status.success()))
}

async fn request_remote_forwards(
    options: &SshControlOptions,
    forwards: &[RemoteForward],
    deadline: Instant,
) -> Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ssh_start_timeout_error());
    }

    let mut command = control_forward_command(options, forwards);
    command.stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let stderr_pipe = child.stderr.take().ok_or_else(|| {
        ApError::coded("AP_SSH_STDERR", "failed to capture SSH forwarding stderr")
    })?;
    let (stderr, stderr_task) = capture_stderr(stderr_pipe);

    let status = match timeout(remaining, child.wait()).await {
        Ok(status) => status?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stderr_task.abort();
            return Err(ssh_start_timeout_error());
        }
    };
    let _ = stderr_task.await;
    if status.success() {
        return Ok(());
    }

    let stderr = stderr.lock().expect("stderr buffer poisoned");
    Err(ssh_exit_error(status.code(), &stderr.raw_text()))
}

fn ssh_start_timeout_error() -> ApError {
    ApError::coded(
        "AP_SSH_START_TIMEOUT",
        "timed out establishing the SSH connection and remote forwardings",
    )
}

fn control_command(options: &SshControlOptions, operation: &str) -> Command {
    control_command_for(
        &options.executable,
        &options.control_socket,
        &options.target,
        operation,
        &[],
    )
}

fn control_forward_command(options: &SshControlOptions, forwards: &[RemoteForward]) -> Command {
    control_command_for(
        &options.executable,
        &options.control_socket,
        &options.target,
        "forward",
        forwards,
    )
}

fn control_command_for(
    executable: &Path,
    control_socket: &Path,
    target: &SshTarget,
    operation: &str,
    forwards: &[RemoteForward],
) -> Command {
    let mut command = Command::new(executable);
    command
        .arg("-F")
        .arg("/dev/null")
        .arg("-S")
        .arg(control_socket)
        .arg("-O")
        .arg(operation)
        .arg("-p")
        .arg(target.port.to_string())
        .arg("-l")
        .arg(&target.user)
        .arg("-o")
        .arg(option_with_path("UserKnownHostsFile=", &target.known_hosts))
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("CanonicalizeHostname=no");
    for forward in forwards {
        command.arg("-R").arg(format_forward(forward));
    }
    command
        .arg("--")
        .arg(&target.host)
        .env("LC_ALL", "C")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_ASKPASS_REQUIRE")
        .env_remove("AP_ASKPASS_MODE")
        .env_remove("AP_ASKPASS_SOCKET")
        .env_remove("AP_ASKPASS_NONCE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    remove_loader_environment(&mut command);
    command
}

fn capture_stderr(mut pipe: ChildStderr) -> (Arc<Mutex<BoundedStderr>>, JoinHandle<()>) {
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

#[derive(Default)]
struct BoundedStderr {
    bytes: Vec<u8>,
}

impl BoundedStderr {
    fn push(&mut self, bytes: &[u8]) {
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

    fn raw_text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

fn ssh_exit_error(code: Option<i32>, raw_stderr: &str) -> ApError {
    let lowercase = raw_stderr.to_ascii_lowercase();
    let error_code = if lowercase.contains("permission denied")
        || lowercase.contains("too many authentication failures")
    {
        "AP_SSH_AUTH_FAILED"
    } else if lowercase.contains("controlpath too long")
        || lowercase.contains("unix_listener") && lowercase.contains("too long")
    {
        "AP_SSH_CONTROL_PATH_TOO_LONG"
    } else if lowercase.contains("remote port forwarding failed")
        || lowercase.contains("forwarding request failed")
        || lowercase.contains("master refused forwarding request")
        || lowercase.contains("cannot listen to port")
    {
        "AP_SSH_FORWARD_FAILED"
    } else if lowercase.contains("host key verification failed")
        || lowercase.contains("remote host identification has changed")
    {
        "AP_SSH_HOST_KEY"
    } else if lowercase.contains("administratively prohibited") {
        "AP_SSH_FORWARDING_DISABLED"
    } else {
        "AP_SSH_EXITED"
    };
    // Status intentionally uses a bounded classification
    // instead of echoing arbitrary OpenSSH diagnostics, which can contain the
    // resolved host, user name, key paths, ProxyCommand output, or credentials.
    let details = match error_code {
        "AP_SSH_AUTH_FAILED" => "SSH authentication failed".to_owned(),
        "AP_SSH_CONTROL_PATH_TOO_LONG" => {
            "OpenSSH ControlPath exceeded the platform Unix-socket limit".to_owned()
        }
        "AP_SSH_FORWARD_FAILED" => {
            "OpenSSH could not establish every requested remote forwarding port".to_owned()
        }
        "AP_SSH_FORWARDING_DISABLED" => {
            "the SSH server administratively prohibited remote forwarding".to_owned()
        }
        "AP_SSH_HOST_KEY" => {
            "SSH host-key verification failed; reconnect from an interactive terminal and verify ap's known_hosts file"
                .to_owned()
        }
        _ => format!("OpenSSH exited with status {}", code.unwrap_or(-1)),
    };
    ApError::coded(error_code, details)
}
