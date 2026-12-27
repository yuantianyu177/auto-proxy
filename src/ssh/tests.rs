use super::options::*;
use super::watchdog::*;
use super::*;
use crate::askpass::PasswordProvider;
use std::os::unix::ffi::OsStrExt;
use zeroize::Zeroizing;

const WATCHDOG_TEST_CHILD_ENV: &str = "AP_WATCHDOG_TEST_CHILD";
const WATCHDOG_TEST_HELPER_ENV: &str = "AP_WATCHDOG_TEST_HELPER";
const WATCHDOG_TEST_PARENT_ENV: &str = "AP_WATCHDOG_TEST_PARENT";
const WATCHDOG_TEST_REPORT_ENV: &str = "AP_WATCHDOG_TEST_REPORT";
const WATCHDOG_TEST_CHILD_NAME: &str = "ssh::tests::watchdog_test_child_process";
const WATCHDOG_TEST_HELPER_NAME: &str = "ssh::tests::watchdog_test_helper_process";
const WATCHDOG_TEST_PARENT_NAME: &str = "ssh::tests::watchdog_test_parent_process";

fn target() -> SshTarget {
    SshTarget {
        host: "example.invalid".to_owned(),
        user: "deploy".to_owned(),
        port: 2222,
        known_hosts: "/tmp/ap-known_hosts".into(),
        connect_timeout: Duration::from_secs(9),
    }
}

fn options(auth: SshAuth) -> SshOptions {
    SshOptions {
        executable: "ssh".into(),
        ap_executable: "/usr/local/bin/ap".into(),
        target: target(),
        control_socket: "/tmp/ap-test/master.sock".into(),
        forwards: vec![RemoteForward {
            remote_port: 17890,
            local_gateway: "127.0.0.1:43123".parse().unwrap(),
        }],
        auth,
        startup_timeout: Duration::from_secs(1),
    }
}

fn key_options() -> SshOptions {
    options(SshAuth::Key {
        identity_file: "/keys/ap_ed25519".into(),
    })
}

#[test]
fn password_arguments_are_explicit_locked_down_and_secret_free() {
    let args = build_master_args(&options(SshAuth::Password {
        provider: Arc::new(|| Ok(Zeroizing::new("top-secret".to_owned()))),
    }))
    .unwrap();
    let rendered = args
        .iter()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(rendered.starts_with("-F /dev/null "));
    assert!(rendered.contains("-p 2222 -l deploy"));
    assert!(rendered.ends_with("-- example.invalid"));
    assert!(rendered.contains("UserKnownHostsFile=\"/tmp/ap-known_hosts\""));
    assert!(rendered.contains("GlobalKnownHostsFile=/dev/null"));
    assert!(rendered.contains("ConnectTimeout=9"));
    assert!(rendered.contains("PreferredAuthentications=password"));
    assert!(rendered.contains("PasswordAuthentication=yes"));
    assert!(rendered.contains("PubkeyAuthentication=no"));
    assert!(rendered.contains("KbdInteractiveAuthentication=no"));
    assert!(rendered.contains("NumberOfPasswordPrompts=1"));
    assert!(rendered.contains("StrictHostKeyChecking=yes"));
    assert!(rendered.contains("ClearAllForwardings=no"));
    assert!(rendered.contains("ForkAfterAuthentication=no"));
    assert!(rendered.contains("Tunnel=no"));
    assert!(rendered.contains("ProxyCommand=none"));
    assert!(rendered.contains("ProxyJump=none"));
    assert!(rendered.contains("KnownHostsCommand=none"));
    assert!(!rendered.contains("-G"));
    assert!(!rendered.contains(".ssh/config"));
    assert!(!rendered.contains("top-secret"));
}

#[test]
fn remote_forwards_are_synchronously_requested_through_the_master() {
    let mut options = key_options();
    options.forwards.push(RemoteForward {
        remote_port: 17891,
        local_gateway: "[::1]:43124".parse().unwrap(),
    });

    let master_args = build_master_args(&options).unwrap();
    assert!(!master_args.iter().any(|arg| arg == "-R"));
    assert!(
        !master_args
            .iter()
            .any(|arg| arg.to_string_lossy().contains("17890"))
    );

    let control = SshControlOptions::from(&options);
    let command = control_forward_command(&control, &options.forwards);
    let rendered = command
        .as_std()
        .get_args()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(rendered.starts_with("-F /dev/null "));
    assert!(rendered.contains("-O forward"));
    assert!(rendered.contains("-R 127.0.0.1:17890:127.0.0.1:43123"));
    assert!(rendered.contains("-R 127.0.0.1:17891:[::1]:43124"));
    assert!(rendered.ends_with("-- example.invalid"));
    assert!(!rendered.contains("PreferredAuthentications"));
    assert!(!rendered.contains("IdentityFile"));
}

#[test]
fn target_fields_cannot_be_interpreted_as_options() {
    let mut options = key_options();
    options.target.host = "-oProxyCommand=bad".to_owned();
    assert!(build_master_args(&options).is_err());
    options.target.host = "example.invalid".to_owned();
    options.target.user = "bad user".to_owned();
    assert!(build_master_args(&options).is_err());
}

#[test]
fn key_source_is_explicit() {
    let key = build_master_args(&key_options()).unwrap();
    let key = key
        .iter()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(key.contains("-i /keys/ap_ed25519"));
    assert!(key.contains("IdentitiesOnly=yes"));
    assert!(key.contains("IdentityAgent=none"));
}

#[test]
fn known_hosts_path_rejects_openssh_tokens() {
    let mut options = key_options();
    options.target.known_hosts = "/tmp/known-%h".into();
    assert_eq!(
        build_master_args(&options).unwrap_err().code(),
        "AP_INVALID_KNOWN_HOSTS"
    );
}

#[test]
fn control_commands_ignore_ssh_config_and_use_explicit_target() {
    let options = key_options();
    let control = SshControlOptions::from(&options);
    let command = control_command(&control, "check");
    let rendered = command
        .as_std()
        .get_args()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(rendered.starts_with("-F /dev/null "));
    assert!(rendered.contains("-p 2222 -l deploy"));
    assert!(rendered.ends_with("-- example.invalid"));
    assert!(!rendered.contains("-G"));
}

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

    let provider: PasswordProvider = Arc::new(|| Ok(Zeroizing::new("secret".to_owned())));
    let options = options(SshAuth::Password {
        provider: Arc::clone(&provider),
    });
    let control = SshControlOptions::from(&options);
    drop(options);
    assert_eq!(Arc::strong_count(&provider), 1);
    std::hint::black_box(control);
}

#[test]
fn rejects_control_paths_without_openssh_temporary_headroom() {
    let mut options = key_options();
    options.control_socket = PathBuf::from(format!("/{}", "x".repeat(MAX_CONTROL_PATH_BYTES)));
    assert_eq!(
        build_master_args(&options).unwrap_err().code(),
        "AP_SSH_CONTROL_PATH_TOO_LONG"
    );
}

#[test]
fn control_path_limit_accepts_boundary_and_rejects_next_byte() {
    let mut options = key_options();
    options.control_socket = PathBuf::from(format!("/{}", "x".repeat(MAX_CONTROL_PATH_BYTES - 1)));
    assert_eq!(
        options.control_socket.as_os_str().as_bytes().len(),
        MAX_CONTROL_PATH_BYTES
    );
    assert!(build_master_args(&options).is_ok());

    options.control_socket = PathBuf::from(format!("/{}", "x".repeat(MAX_CONTROL_PATH_BYTES)));
    assert_eq!(
        options.control_socket.as_os_str().as_bytes().len(),
        MAX_CONTROL_PATH_BYTES + 1
    );
    assert_eq!(
        build_master_args(&options).unwrap_err().code(),
        "AP_SSH_CONTROL_PATH_TOO_LONG"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_accepts_a_control_path_longer_than_the_macos_limit() {
    let mut options = key_options();
    options.control_socket = PathBuf::from(format!("/{}", "x".repeat(84)));
    assert_eq!(options.control_socket.as_os_str().as_bytes().len(), 85);
    assert!(build_master_args(&options).is_ok());
}

#[test]
fn rejects_openssh_tokens_in_control_path() {
    let mut options = key_options();
    options.control_socket = PathBuf::from("/tmp/ap-%h/control.sock");
    assert_eq!(
        build_master_args(&options).unwrap_err().code(),
        "AP_SSH_CONTROL_PATH_TOKEN"
    );
}

#[test]
fn password_reserves_space_for_askpass_socket() {
    let mut options = options(SshAuth::Password {
        provider: Arc::new(|| Ok(Zeroizing::new("top-secret".to_owned()))),
    });
    options.control_socket = PathBuf::from(format!("/{}/s", "x".repeat(70)));
    assert!(options.control_socket.as_os_str().as_bytes().len() <= MAX_CONTROL_PATH_BYTES);
    assert_eq!(
        build_master_args(&options).unwrap_err().code(),
        "AP_ASKPASS_SOCKET_PATH_TOO_LONG"
    );
}

#[test]
fn classifies_openssh_control_path_failures() {
    let error = ssh_exit_error(
        Some(255),
        "unix_listener: path too long for Unix domain socket",
    );
    assert_eq!(error.code(), "AP_SSH_CONTROL_PATH_TOO_LONG");
    assert!(!error.to_string().contains("/Users/"));
}

#[test]
fn classifies_openssh_authentication_failures() {
    for diagnostic in [
        "Permission denied (publickey,password).",
        "Received disconnect: Too many authentication failures",
    ] {
        assert_eq!(
            ssh_exit_error(Some(255), diagnostic).code(),
            "AP_SSH_AUTH_FAILED"
        );
    }
}

#[test]
fn classifies_mux_forward_failures() {
    for diagnostic in [
        "mux_client_forward: forwarding request failed: remote port forwarding failed for listen port 17890",
        "Master refused forwarding request",
    ] {
        assert_eq!(
            ssh_exit_error(Some(255), diagnostic).code(),
            "AP_SSH_FORWARD_FAILED"
        );
    }
}

#[test]
fn stderr_is_bounded_and_classified_errors_do_not_echo_secrets() {
    let mut buffer = BoundedStderr::default();
    buffer.push(b"Proxy-Authorization: Basic c2VjcmV0\n");
    assert!(
        !ssh_exit_error(Some(255), &buffer.raw_text())
            .to_string()
            .contains("c2VjcmV0")
    );
    buffer.push(&vec![b'x'; STDERR_LIMIT + 10]);
    assert_eq!(buffer.bytes.len(), STDERR_LIMIT);
}

#[test]
fn resolves_a_trusted_absolute_system_ssh() {
    let executable = system_ssh_executable().unwrap();
    assert!(executable.is_absolute());
    assert_eq!(fs::metadata(&executable).unwrap().uid(), 0);
}

/// A deliberately long-lived stand-in for OpenSSH. This test is also an
/// internal process entry point selected with `--exact` by the lifecycle
/// tests below.
#[test]
fn watchdog_test_child_process() {
    if std::env::var_os(WATCHDOG_TEST_CHILD_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    std::thread::sleep(Duration::from_secs(60));
}

/// A test-only watchdog process using the same liveness descriptor,
/// process-group setup, termination escalation, and child-reaping path as
/// the production watchdog. No shell is involved in this process tree.
#[test]
fn watchdog_test_helper_process() {
    if std::env::var_os(WATCHDOG_TEST_HELPER_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let report = PathBuf::from(
        std::env::var_os(WATCHDOG_TEST_REPORT_ENV).expect("watchdog test report path"),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build watchdog test runtime");
    runtime.block_on(async move {
        let liveness = inherited_watchdog_liveness().expect("inherit watchdog liveness fd");
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .arg("--exact")
            .arg(WATCHDOG_TEST_CHILD_NAME)
            .arg("--nocapture")
            .env(WATCHDOG_TEST_CHILD_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        configure_ssh_process_group(&mut command, true);
        let child = command.spawn().expect("spawn watchdog test child");
        let child_pid = child.id().expect("watchdog test child pid");
        fs::write(&report, format!("{} {child_pid}\n", std::process::id()))
            .expect("write watchdog test report");
        supervise_ssh_child(child, child_pid, true, liveness)
            .await
            .expect("supervise watchdog test child");
    });
}

/// A disposable owning process. The outer regression test sends SIGKILL
/// here, proving the private liveness socket works even when Rust Drop and
/// signal handlers cannot run.
#[test]
fn watchdog_test_parent_process() {
    if std::env::var_os(WATCHDOG_TEST_PARENT_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let report = PathBuf::from(
        std::env::var_os(WATCHDOG_TEST_REPORT_ENV).expect("watchdog test report path"),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build watchdog owner test runtime");
    let (watchdog, liveness) = runtime.block_on(async {
        spawn_watchdog_test_helper(&report).expect("spawn watchdog test helper")
    });
    std::thread::sleep(Duration::from_secs(60));
    // Keep both RAII handles live through the sleep. The outer test kills
    // this process before these black-box uses; the socket must therefore
    // be closed by the kernel, not by an early normal Drop.
    std::hint::black_box(&watchdog);
    std::hint::black_box(&liveness);
    std::hint::black_box(&runtime);
}

#[tokio::test]
async fn normal_parent_shutdown_reaps_watchdog_and_ssh_child() {
    let temporary = tempfile::tempdir().expect("create watchdog test directory");
    let report = temporary.path().join("normal.report");
    let (mut watchdog, liveness) =
        spawn_watchdog_test_helper(&report).expect("spawn watchdog test helper");
    let watchdog_pid = watchdog.id().expect("watchdog helper pid");
    let (reported_watchdog_pid, child_pid) = wait_for_watchdog_report(&report).await;
    assert_eq!(reported_watchdog_pid, watchdog_pid);
    assert!(process_exists(child_pid));

    drop(liveness);
    let status = match timeout(Duration::from_secs(10), watchdog.wait()).await {
        Ok(result) => result.expect("wait for watchdog test helper"),
        Err(_) => {
            cleanup_watchdog_test_processes(watchdog_pid, child_pid);
            let _ = watchdog.kill().await;
            let _ = watchdog.wait().await;
            panic!("watchdog did not finish normal EOF shutdown")
        }
    };
    assert!(
        status.success(),
        "watchdog helper failed after normal shutdown: {status}"
    );
    assert!(
        wait_for_process_exit(child_pid, Duration::from_secs(2)).await,
        "watchdog left its SSH child alive after normal shutdown"
    );
    assert!(!process_exists(watchdog_pid), "watchdog was not reaped");
}

#[test]
fn sigkill_parent_still_terminates_and_reaps_ssh_child() {
    let temporary = tempfile::tempdir().expect("create watchdog test directory");
    let report = temporary.path().join("sigkill.report");
    let mut parent = std::process::Command::new(
        std::env::current_exe().expect("resolve watchdog test executable"),
    )
    .arg("--exact")
    .arg(WATCHDOG_TEST_PARENT_NAME)
    .arg("--nocapture")
    .env(WATCHDOG_TEST_PARENT_ENV, "1")
    .env(WATCHDOG_TEST_REPORT_ENV, &report)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn()
    .expect("spawn disposable watchdog owner");
    let parent_pid = parent.id();
    let (watchdog_pid, child_pid) = wait_for_watchdog_report_sync(&report);
    let watchdog_started = process_exists(watchdog_pid);
    let child_started = process_exists(child_pid);
    let processes_started = watchdog_started && child_started;
    if !processes_started {
        let _ = parent.kill();
        let _ = parent.wait();
        cleanup_watchdog_test_processes(watchdog_pid, child_pid);
    }
    assert!(
        processes_started,
        "watchdog process tree exited before SIGKILL (watchdog pid {watchdog_pid}: {watchdog_started}, child pid {child_pid}: {child_started})"
    );

    assert_eq!(
        unsafe {
            libc::kill(
                i32::try_from(parent_pid).expect("parent pid range"),
                libc::SIGKILL,
            )
        },
        0,
        "SIGKILL disposable watchdog owner"
    );
    parent.wait().expect("reap disposable watchdog owner");

    let child_exited = wait_for_process_exit_sync(child_pid, Duration::from_secs(10));
    let watchdog_exited = wait_for_process_exit_sync(watchdog_pid, Duration::from_secs(10));
    if !child_exited || !watchdog_exited {
        cleanup_watchdog_test_processes(watchdog_pid, child_pid);
    }
    assert!(
        child_exited,
        "SSH stand-in survived SIGKILL of its owning ap process"
    );
    assert!(
        watchdog_exited,
        "orphan watchdog did not exit after cleanup"
    );
}

fn spawn_watchdog_test_helper(report: &Path) -> std::io::Result<(Child, StdUnixStream)> {
    let (parent_liveness, child_liveness) = StdUnixStream::pair()?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--exact")
        .arg(WATCHDOG_TEST_HELPER_NAME)
        .arg("--nocapture")
        .env(WATCHDOG_TEST_HELPER_ENV, "1")
        .env(WATCHDOG_TEST_REPORT_ENV, report)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(false);
    configure_watchdog_spawn(
        &mut command,
        child_liveness.as_raw_fd(),
        parent_liveness.as_raw_fd(),
        true,
    );
    let child = command.spawn()?;
    drop(child_liveness);
    Ok((child, parent_liveness))
}

async fn wait_for_watchdog_report(path: &Path) -> (u32, u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(report) = read_watchdog_test_report(path) {
            return report;
        }
        assert!(
            Instant::now() < deadline,
            "watchdog test helper did not publish its process ids"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

fn wait_for_watchdog_report_sync(path: &Path) -> (u32, u32) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(report) = read_watchdog_test_report(path) {
            return report;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "watchdog test helper did not publish its process ids"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn read_watchdog_test_report(path: &Path) -> Option<(u32, u32)> {
    let contents = fs::read_to_string(path).ok()?;
    let mut fields = contents.split_whitespace();
    let watchdog_pid = fields.next()?.parse().ok()?;
    let child_pid = fields.next()?.parse().ok()?;
    (fields.next().is_none() && watchdog_pid != 0 && child_pid != 0)
        .then_some((watchdog_pid, child_pid))
}

fn process_exists(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

async fn wait_for_process_exit(pid: u32, duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    while process_exists(pid) && Instant::now() < deadline {
        sleep(Duration::from_millis(20)).await;
    }
    !process_exists(pid)
}

fn wait_for_process_exit_sync(pid: u32, duration: Duration) -> bool {
    let deadline = std::time::Instant::now() + duration;
    while process_exists(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    !process_exists(pid)
}

fn cleanup_watchdog_test_processes(watchdog_pid: u32, child_pid: u32) {
    signal_ssh(child_pid, true, libc::SIGKILL);
    signal_ssh(watchdog_pid, true, libc::SIGKILL);
}
