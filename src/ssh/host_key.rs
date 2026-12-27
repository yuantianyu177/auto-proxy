//! Interactive host-key verification before starting a detached SSH process.
use std::{io::IsTerminal, path::Path, process::Stdio, time::Duration};
use tokio::{process::Command, time::timeout};

use super::{
    connection_target, option_with_path, remove_loader_environment, system_ssh_executable,
};
use crate::{
    config::AppPaths,
    error::{ApError, Result},
    model::ResolvedConnection,
};

const HOST_KEY_TIMEOUT: Duration = Duration::from_secs(20);
const HOST_KEY_CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostKeyProbe {
    Known,
    Unknown,
}

pub async fn ensure_host_key(connection: &ResolvedConnection, paths: &AppPaths) -> Result<()> {
    let executable = system_ssh_executable()?;
    ensure_host_key_with_executable(&executable, connection, paths).await
}

async fn ensure_host_key_with_executable(
    executable: &Path,
    connection: &ResolvedConnection,
    paths: &AppPaths,
) -> Result<()> {
    connection_target(connection, paths.known_hosts_file.clone()).validate()?;
    paths.ensure_known_hosts()?;
    match probe_host_key(executable, connection, paths).await? {
        HostKeyProbe::Known => return Ok(()),
        HostKeyProbe::Unknown => {}
    }
    if !has_terminal() {
        return Err(ApError::coded(
            "AP_SSH_HOST_KEY_UNKNOWN",
            "The host key is unknown; run `ap <connection>` from an interactive terminal to verify it",
        ));
    }

    let mut command = host_key_command(executable, connection, paths, "ask");
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        // OpenSSH writes its confirmation prompt directly to /dev/tty. Capture
        // stderr to avoid showing the expected authentication failure from this
        // authentication-free probe as if the actual connection had failed.
        .stderr(Stdio::piped());
    timeout(HOST_KEY_CONFIRM_TIMEOUT, command.output())
        .await
        .map_err(|_| {
            ApError::coded("AP_SSH_HOST_KEY_TIMEOUT", "Host-key confirmation timed out")
        })??;

    match probe_host_key(executable, connection, paths).await? {
        HostKeyProbe::Known => Ok(()),
        HostKeyProbe::Unknown => Err(ApError::coded(
            "AP_SSH_HOST_KEY_UNKNOWN",
            "The host key was not accepted",
        )),
    }
}

fn has_terminal() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok_and(|terminal| terminal.is_terminal())
}

async fn probe_host_key(
    executable: &Path,
    connection: &ResolvedConnection,
    paths: &AppPaths,
) -> Result<HostKeyProbe> {
    let mut command = host_key_command(executable, connection, paths, "yes");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let output = timeout(HOST_KEY_TIMEOUT, command.output())
        .await
        .map_err(|_| ApError::coded("AP_SSH_HOST_KEY_TIMEOUT", "Host-key check timed out"))??;
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if stderr.contains("remote host identification has changed") || stderr.contains("offending ") {
        return Err(ApError::coded(
            "AP_SSH_HOST_KEY_CHANGED",
            "The SSH host key changed; verify the server before editing ap's known_hosts file",
        ));
    }
    if stderr.contains("host key verification failed")
        || stderr.contains("no host key is known")
        || stderr.contains("not found in")
    {
        return Ok(HostKeyProbe::Unknown);
    }
    if network_error(&stderr) {
        return Err(ApError::coded(
            "AP_SSH_UNREACHABLE",
            "The SSH server is unreachable",
        ));
    }
    if stderr.contains("permission denied") {
        // Authentication failure proves that host-key verification completed.
        return Ok(HostKeyProbe::Known);
    }
    Err(ApError::coded(
        "AP_SSH_HOST_KEY_CHECK_FAILED",
        "OpenSSH exited before host-key verification could be confirmed",
    ))
}

fn host_key_command(
    executable: &Path,
    connection: &ResolvedConnection,
    paths: &AppPaths,
    strict: &str,
) -> Command {
    let ssh = &connection.ssh;
    let mut command = Command::new(executable);
    command
        .arg("-F")
        .arg("/dev/null")
        .arg("-N")
        .arg("-T")
        .arg("-p")
        .arg(ssh.port.to_string())
        .arg("-l")
        .arg(&ssh.user);
    for option in [
        "ControlMaster=no".to_owned(),
        "ControlPath=none".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "PreferredAuthentications=none".to_owned(),
        "PubkeyAuthentication=no".to_owned(),
        "PasswordAuthentication=no".to_owned(),
        "KbdInteractiveAuthentication=no".to_owned(),
        "GSSAPIAuthentication=no".to_owned(),
        "HostbasedAuthentication=no".to_owned(),
        "NumberOfPasswordPrompts=0".to_owned(),
        format!("ConnectTimeout={}", ssh.connect_timeout_seconds),
        "ConnectionAttempts=1".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "ProxyCommand=none".to_owned(),
        "ProxyJump=none".to_owned(),
        "KnownHostsCommand=none".to_owned(),
        "GlobalKnownHostsFile=/dev/null".to_owned(),
        format!("StrictHostKeyChecking={strict}"),
        "HashKnownHosts=no".to_owned(),
    ] {
        command.arg("-o").arg(option);
    }
    command.arg("-o").arg(option_with_path(
        "UserKnownHostsFile=",
        &paths.known_hosts_file,
    ));
    command
        .arg("--")
        .arg(&ssh.host)
        .env("LC_ALL", "C")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env_remove("SSH_ASKPASS")
        .env_remove("AP_ASKPASS_MODE")
        .env_remove("AP_ASKPASS_SOCKET")
        .env_remove("AP_ASKPASS_NONCE")
        .kill_on_drop(true);
    remove_loader_environment(&mut command);
    command
}

fn network_error(stderr: &str) -> bool {
    [
        "could not resolve hostname",
        "connection refused",
        "connection timed out",
        "operation timed out",
        "no route to host",
        "network is unreachable",
    ]
    .iter()
    .any(|needle| stderr.contains(needle))
}
