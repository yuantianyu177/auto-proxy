#[path = "common/cli.rs"]
mod cli_fixture;
use cli_fixture::CliSandbox;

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
