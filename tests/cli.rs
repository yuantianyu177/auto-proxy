#[path = "common/cli.rs"]
mod cli_fixture;
use cli_fixture::CliSandbox;
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, process::Stdio, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

#[test]
fn help_describes_only_the_flat_cli_in_english() {
    let cli = CliSandbox::new();
    for flag in ["-h", "--help"] {
        let help = cli.success([flag]);
        for expected in [
            env!("CARGO_PKG_DESCRIPTION"),
            "Usage: ap [OPTIONS] [CONNECTION]",
            "-f, --foreground",
            "-d, --doctor",
            "-r, --restart",
            "-c, --close",
            "-l, --list",
            "-v, --version",
            "-h, --help",
        ] {
            assert!(help.contains(expected), "missing {expected:?} in:\n{help}");
        }
        assert!(!help.contains("Commands:"));
        assert!(!help.contains("internal-supervisor"));
        assert!(!help.contains("--password"));
    }
}

#[test]
fn invalid_config_stops_startup_before_a_supervisor_is_created() {
    let cli = CliSandbox::new();
    cli.write_config("version = 0\n");
    assert!(
        cli.failure(["dev"])
            .contains("AP_CONFIG_VERSION_UNSUPPORTED")
    );
    assert_eq!(cli.success(["-l"]), "No active connections.\n");
}

#[test]
fn malformed_configuration_does_not_print_secret_values() {
    let cli = CliSandbox::new();
    for config in [
        "version = 2\n[dev]\npassword = \"private-value",
        "version = 2\n[connections.dev.ssh]\npassword = \"private-value\"\n",
        "version = \"private-value\"\n",
    ] {
        cli.write_config(config);
        let error = cli.failure(["dev"]);
        assert!(error.contains("AP_CONFIG_PARSE_FAILED"));
        assert!(error.contains("line ") && error.contains("column "));
        assert!(!error.contains("private-value"));
    }
}

#[test]
fn password_flags_are_rejected_without_echoing_the_value() {
    let cli = CliSandbox::new();
    let secret = "top-secret";
    for arguments in [["dev", "-p", secret], ["dev", "--password", secret]] {
        let error = cli.failure(arguments);
        assert!(
            error.contains("unexpected argument") || error.contains("unexpected option"),
            "unexpected parser error: {error}"
        );
        assert!(
            !error.contains(secret),
            "password value was echoed: {error}"
        );
        assert!(
            !error.contains("AP_CONNECTION_NOT_FOUND"),
            "configuration was read before rejecting the password flag: {error}"
        );
    }
}

#[test]
fn version_uses_the_requested_short_flag() {
    let cli = CliSandbox::new();
    for flag in ["-v", "--version"] {
        let version = cli.success([flag]);
        assert!(
            version.starts_with("ap "),
            "unexpected version: {version:?}"
        );
        assert_eq!(version.lines().count(), 1);
    }
}

#[test]
fn removed_command_words_are_ordinary_connection_names() {
    let cli = CliSandbox::new();
    for name in [
        "server",
        "proxy",
        "env",
        "auth",
        "connect",
        "service",
        "enable",
        "disable",
        "proxy-credential",
        "up",
        "down",
        "status",
        "doctor",
        "logs",
    ] {
        let error = cli.failure([name]);
        assert!(
            error.contains("AP_CONNECTION_NOT_FOUND"),
            "{name:?} was not treated as a connection name: {error}"
        );
        assert!(error.contains(&format!("Connection {name:?} is not defined")));
        assert!(!error.contains("Usage:"));
        assert!(!error.to_ascii_lowercase().contains("subcommand"));
    }
}

#[test]
fn connection_required_errors_are_short_and_english() {
    let cli = CliSandbox::new();
    for arguments in [vec![], vec!["-f"], vec!["-d"]] {
        let error = cli.failure(arguments);
        assert!(
            error.contains("A connection name is required."),
            "unexpected error: {error}"
        );
        assert!(!error.contains("Usage:"));
        assert!(error.lines().count() <= 2, "error is too verbose: {error}");
    }

    let error = cli.failure(["missing"]);
    assert!(error.contains("AP_CONNECTION_NOT_FOUND"));
    assert!(error.contains("Connection \"missing\" is not defined"));
}

#[test]
fn conflicting_actions_fail_before_reading_or_using_the_network() {
    let cli = CliSandbox::new();
    for arguments in [
        &["dev", "-f", "-d"][..],
        &["dev", "-d", "-r"][..],
        &["dev", "-r", "-c"][..],
        &["-c", "-l"][..],
    ] {
        let error = cli.failure(arguments);
        assert!(
            error.contains("cannot be used with") || error.contains("conflict"),
            "unexpected conflict error: {error}"
        );
        assert!(error.contains("Usage:"));
    }

    let error = cli.failure(["dev", "-l"]);
    assert!(error.contains("--list does not accept a connection name."));
    assert!(error.lines().count() <= 2, "error is too verbose: {error}");
}

#[test]
fn list_and_close_all_are_quiet_when_nothing_is_running() {
    let cli = CliSandbox::new();
    assert_eq!(cli.success(["-l"]), "No active connections.\n");
    assert_eq!(cli.success(["-c"]), "No active connections.\n");
}

// Keep OpenSSH waiting for the server banner. Accepting the TCP connection
// confirms that the supervisor owns its socket and has started the master.
async fn pending_handshake(cli: &CliSandbox) -> (Child, TcpStream) {
    let server = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let identity = cli.paths.config_dir.join("fixture-key");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&identity)
        .unwrap();
    let envelope = serde_json::json!({
        "snapshot": {
            "name": "dev",
            "ssh": {
                "host": "127.0.0.1",
                "port": server.local_addr().unwrap().port(),
                "user": "fixture",
                "connect_timeout_seconds": 15,
                "auth": {"method": "key", "identity_file": identity}
            },
            "proxies": [{"protocol": "mixed", "remote_port": 17166}]
        }
    });
    let mut supervisor = Command::from(cli.command(["dev", "--internal-supervisor"]))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = supervisor.stdin.take().unwrap();
    stdin
        .write_all(format!("{envelope}\n").as_bytes())
        .await
        .unwrap();
    drop(stdin);
    let (connection, _) = timeout(Duration::from_secs(8), server.accept())
        .await
        .expect("OpenSSH did not reach the test listener")
        .unwrap();
    (supervisor, connection)
}

async fn assert_start_failed(cli: &CliSandbox, supervisor: Child, code: &str) {
    let output = timeout(Duration::from_secs(8), supervisor.wait_with_output())
        .await
        .expect("supervisor did not exit")
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "error");
    assert_eq!(result["error"]["code"], code);
    assert_eq!(cli.success(["-l"]), "No active connections.\n");
    for dir in [&cli.paths.runtime_dir, &cli.paths.control_dir] {
        assert!(dir.read_dir().unwrap().all(|entry| {
            !entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|ext| ext == "sock")
        }));
    }
}

#[tokio::test]
async fn repeated_start_during_a_failed_handshake_never_prints_exports() {
    let cli = CliSandbox::new();
    let (supervisor, connection) = pending_handshake(&cli).await;
    let mut second = Command::from(cli.command(["dev"]))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    assert!(
        timeout(Duration::from_millis(300), second.wait())
            .await
            .is_err()
    );
    let listing = cli.success(["-l"]);
    assert!(listing.contains("connecting"));
    assert!(!listing.contains("export "));
    drop(connection);
    let output = timeout(Duration::from_secs(8), second.wait_with_output())
        .await
        .expect("second invocation kept waiting after a failed handshake")
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    assert_start_failed(&cli, supervisor, "AP_SSH_EXITED").await;
}

#[tokio::test]
async fn close_cancels_an_incomplete_handshake_and_releases_the_socket() {
    let cli = CliSandbox::new();
    let (supervisor, _connection) = pending_handshake(&cli).await;
    assert_eq!(cli.success(["dev", "-c"]), "Closed: dev\n");
    assert_start_failed(&cli, supervisor, "AP_CONNECTION_CANCELLED").await;
}
