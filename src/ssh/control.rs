//! Multiplexed OpenSSH commands that use the established master.
use super::{
    RemoteForward, SshError, SshOptions, SshTarget,
    error::{capture_stderr, ssh_exit_error},
    options::{format_forward, option_with_path, remove_loader_environment},
};
use crate::error::{ApError, Result};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::Command,
    time::{Instant, timeout},
};

const CONTROL_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// The long-lived subset of [`SshOptions`]. Authentication is deliberately
/// absent: an established master only needs these values for multiplexed
/// `check` and `exit` commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SshControlOptions {
    pub(super) executable: PathBuf,
    pub(super) control_socket: PathBuf,
    pub(super) target: SshTarget,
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

pub(super) async fn control_check(options: &SshControlOptions) -> bool {
    if !options.control_socket.exists() {
        return false;
    }
    let mut command = control_command(options, "check");
    timeout(CONTROL_COMMAND_TIMEOUT, command.status())
        .await
        .is_ok_and(|status| status.is_ok_and(|status| status.success()))
}

pub(super) async fn control_exit(options: &SshControlOptions) -> bool {
    let mut command = control_command(options, "exit");
    timeout(CONTROL_COMMAND_TIMEOUT, command.status())
        .await
        .is_ok_and(|status| status.is_ok_and(|status| status.success()))
}

pub(super) async fn request_remote_forwards(
    options: &SshControlOptions,
    forwards: &[RemoteForward],
    deadline: Instant,
) -> Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(SshError::StartTimeout.into());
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
            return Err(SshError::StartTimeout.into());
        }
    };
    let _ = stderr_task.await;
    if status.success() {
        return Ok(());
    }

    let stderr = stderr.lock().expect("stderr buffer poisoned");
    Err(ssh_exit_error(status.code(), &stderr.raw_text()))
}

pub(super) fn control_command(options: &SshControlOptions, operation: &str) -> Command {
    control_command_for(
        &options.executable,
        &options.control_socket,
        &options.target,
        operation,
        &[],
    )
}

pub(super) fn control_forward_command(
    options: &SshControlOptions,
    forwards: &[RemoteForward],
) -> Command {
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
