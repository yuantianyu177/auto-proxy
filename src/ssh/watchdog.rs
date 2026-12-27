//! Owns the OpenSSH child and reaps it when its ap parent disappears.
use super::options::{remove_loader_environment, validate_ssh_executable};
use crate::error::{ApError, Result};
use std::{
    io::Write as _,
    os::{
        fd::FromRawFd,
        unix::{net::UnixStream as StdUnixStream, process::CommandExt as _},
    },
    path::Path,
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::UnixStream,
    process::{Child, Command},
    time::timeout,
};

pub(super) const WATCHDOG_MODE_ENV: &str = "AP_SSH_WATCHDOG_MODE";
pub(super) const WATCHDOG_MODE_VALUE: &str = "ssh-parent-v1";
pub(super) const WATCHDOG_PROCESS_GROUP_ENV: &str = "AP_SSH_WATCHDOG_PROCESS_GROUP";
pub(super) const WATCHDOG_LIVENESS_FD: libc::c_int = 198;
pub(super) const WATCHDOG_REPORT_SIZE: usize = 5;
pub(super) const WATCHDOG_TERM_GRACE: Duration = Duration::from_secs(3);

/// The SSH watchdog is an internal pre-clap entry point. It is intentionally
/// selected by a fixed environment marker rather than a public subcommand, and
/// it never receives password material in argv or its environment.
pub fn watchdog_mode_requested() -> bool {
    std::env::var_os(WATCHDOG_MODE_ENV).as_deref()
        == Some(std::ffi::OsStr::new(WATCHDOG_MODE_VALUE))
}

/// Run the internal process that is the real OpenSSH child's parent.
///
/// The inherited liveness descriptor is one end of an anonymous socket pair.
/// The owning `ap` process retains the only peer endpoint. An abnormal parent
/// exit therefore produces EOF even for SIGKILL, at which point this process
/// terminates and reaps OpenSSH before it exits itself.
pub async fn run_ssh_watchdog_from_env() -> Result<u8> {
    if !watchdog_mode_requested() {
        return Err(ApError::coded(
            "AP_SSH_WATCHDOG_MODE",
            "SSH watchdog was invoked without its internal mode marker",
        ));
    }

    let mut arguments = std::env::args_os().skip(1);
    let executable = arguments.next().ok_or_else(|| {
        ApError::coded(
            "AP_SSH_WATCHDOG_PROTOCOL",
            "SSH watchdog did not receive an OpenSSH executable",
        )
    })?;
    let executable = validate_ssh_executable(Path::new(&executable))?;
    let arguments = arguments.collect::<Vec<_>>();
    if arguments.is_empty() {
        return Err(ApError::coded(
            "AP_SSH_WATCHDOG_PROTOCOL",
            "SSH watchdog did not receive OpenSSH arguments",
        ));
    }
    let own_process_group =
        std::env::var_os(WATCHDOG_PROCESS_GROUP_ENV).as_deref() == Some(std::ffi::OsStr::new("1"));
    let liveness = inherited_watchdog_liveness()?;

    let mut command = Command::new(executable);
    command
        .args(arguments)
        .env_remove(WATCHDOG_MODE_ENV)
        .env_remove(WATCHDOG_PROCESS_GROUP_ENV)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    remove_loader_environment(&mut command);
    configure_ssh_process_group(&mut command, own_process_group);

    let mut child = command.spawn()?;
    let Some(ssh_pid) = child.id() else {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(ApError::coded("AP_SSH_SPAWN", "OpenSSH process has no pid"));
    };
    if let Err(error) = write_watchdog_report(ssh_pid) {
        // The owner may have died in the narrow window between spawning SSH
        // and reading this report. Do not rely on `kill_on_drop`, which only
        // targets the leader and cannot guarantee process-group cleanup.
        let _ = terminate_ssh_child(&mut child, ssh_pid, own_process_group).await;
        return Err(error);
    }
    let status = supervise_ssh_child(child, ssh_pid, own_process_group, liveness).await?;
    Ok(status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(255))
}

pub(super) fn inherited_watchdog_liveness() -> Result<UnixStream> {
    // The descriptor was installed by pre_exec. Mark it close-on-exec now so
    // neither OpenSSH nor AskPass can accidentally retain the watchdog channel.
    let flags = unsafe { libc::fcntl(WATCHDOG_LIVENESS_FD, libc::F_GETFD) };
    if flags < 0 {
        return Err(ApError::coded(
            "AP_SSH_WATCHDOG_PROTOCOL",
            "SSH watchdog liveness descriptor is unavailable",
        ));
    }
    if unsafe {
        libc::fcntl(
            WATCHDOG_LIVENESS_FD,
            libc::F_SETFD,
            flags | libc::FD_CLOEXEC,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    let stream = unsafe { StdUnixStream::from_raw_fd(WATCHDOG_LIVENESS_FD) };
    stream.set_nonblocking(true)?;
    Ok(UnixStream::from_std(stream)?)
}

pub(super) fn configure_ssh_process_group(command: &mut Command, own_process_group: bool) {
    if !own_process_group {
        return;
    }
    unsafe {
        command.as_std_mut().pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn write_watchdog_report(ssh_pid: u32) -> Result<()> {
    let mut report = [0_u8; WATCHDOG_REPORT_SIZE];
    report[0] = 1;
    report[1..].copy_from_slice(&ssh_pid.to_be_bytes());
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    stdout.write_all(&report)?;
    stdout.flush()?;
    Ok(())
}

pub(super) async fn supervise_ssh_child(
    mut child: Child,
    ssh_pid: u32,
    own_process_group: bool,
    mut liveness: UnixStream,
) -> Result<ExitStatus> {
    tokio::select! {
        status = child.wait() => Ok(status?),
        _ = wait_for_parent_eof(&mut liveness) => {
            terminate_ssh_child(&mut child, ssh_pid, own_process_group).await
        }
    }
}

async fn wait_for_parent_eof(liveness: &mut UnixStream) {
    let mut byte = [0_u8; 1];
    loop {
        match liveness.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

pub(super) fn signal_ssh(ssh_pid: u32, own_process_group: bool, signal: libc::c_int) {
    let Ok(pid) = i32::try_from(ssh_pid) else {
        return;
    };
    let target = if own_process_group { -pid } else { pid };
    unsafe {
        libc::kill(target, signal);
    }
}

async fn terminate_ssh_child(
    child: &mut Child,
    ssh_pid: u32,
    own_process_group: bool,
) -> Result<ExitStatus> {
    signal_ssh(ssh_pid, own_process_group, libc::SIGTERM);
    if let Ok(status) = timeout(WATCHDOG_TERM_GRACE, child.wait()).await {
        return Ok(status?);
    }

    signal_ssh(ssh_pid, own_process_group, libc::SIGKILL);
    match timeout(WATCHDOG_TERM_GRACE, child.wait()).await {
        Ok(status) => Ok(status?),
        Err(_) => {
            child.kill().await?;
            Ok(child.wait().await?)
        }
    }
}

pub(super) fn configure_watchdog_spawn(
    command: &mut Command,
    child_liveness_fd: libc::c_int,
    parent_liveness_fd: libc::c_int,
    own_process_group: bool,
) {
    unsafe {
        command.as_std_mut().pre_exec(move || {
            if own_process_group && libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if child_liveness_fd != WATCHDOG_LIVENESS_FD
                && libc::dup2(child_liveness_fd, WATCHDOG_LIVENESS_FD) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(WATCHDOG_LIVENESS_FD, libc::F_GETFD);
            if flags < 0
                || libc::fcntl(
                    WATCHDOG_LIVENESS_FD,
                    libc::F_SETFD,
                    flags & !libc::FD_CLOEXEC,
                ) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if parent_liveness_fd != WATCHDOG_LIVENESS_FD {
                libc::close(parent_liveness_fd);
            }
            if child_liveness_fd != WATCHDOG_LIVENESS_FD {
                libc::close(child_liveness_fd);
            }
            Ok(())
        });
    }
}

pub(super) async fn read_watchdog_report(
    child: &mut Child,
    startup_timeout: Duration,
) -> Result<u32> {
    let mut stdout = child.stdout.take().ok_or_else(|| {
        ApError::coded(
            "AP_SSH_WATCHDOG_PROTOCOL",
            "SSH watchdog did not expose its report channel",
        )
    })?;
    let mut report = [0_u8; WATCHDOG_REPORT_SIZE];
    timeout(startup_timeout, stdout.read_exact(&mut report))
        .await
        .map_err(|_| {
            ApError::coded(
                "AP_SSH_WATCHDOG_TIMEOUT",
                "timed out waiting for the SSH watchdog",
            )
        })?
        .map_err(|_| {
            ApError::coded(
                "AP_SSH_WATCHDOG_PROTOCOL",
                "SSH watchdog exited before reporting the OpenSSH pid",
            )
        })?;
    if report[0] != 1 {
        return Err(ApError::coded(
            "AP_SSH_WATCHDOG_PROTOCOL",
            "SSH watchdog returned an invalid report",
        ));
    }
    let pid = u32::from_be_bytes(report[1..].try_into().expect("fixed report size"));
    if pid == 0 || i32::try_from(pid).is_err() {
        return Err(ApError::coded(
            "AP_SSH_WATCHDOG_PROTOCOL",
            "SSH watchdog returned an invalid OpenSSH pid",
        ));
    }
    Ok(pid)
}

pub(super) async fn stop_watchdog_after_start_failure(
    child: &mut Child,
    liveness: &mut Option<StdUnixStream>,
    ssh_target: Option<(u32, bool)>,
) {
    // EOF asks the watchdog to terminate and reap OpenSSH. Only kill the
    // watchdog itself after both its TERM and KILL grace windows have elapsed.
    drop(liveness.take());
    if timeout(WATCHDOG_TERM_GRACE * 3, child.wait())
        .await
        .is_err()
    {
        if let Some((ssh_pid, own_process_group)) = ssh_target {
            signal_ssh(ssh_pid, own_process_group, libc::SIGKILL);
            let _ = timeout(WATCHDOG_TERM_GRACE, child.wait()).await;
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}
