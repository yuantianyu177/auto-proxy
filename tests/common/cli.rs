use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub(crate) struct CliSandbox {
    _temporary: TempDir,
    config_home: PathBuf,
    state_home: PathBuf,
    runtime_dir: PathBuf,
}

impl CliSandbox {
    pub(crate) fn new() -> Self {
        let temporary = tempfile::Builder::new()
            .prefix("ap-")
            .tempdir_in("/tmp")
            .expect("create isolated CLI test directory");
        let config_home = temporary.path().join("config");
        let state_home = temporary.path().join("state");
        let runtime_dir = temporary.path().join("runtime");

        fs::create_dir_all(config_home.join("ap")).expect("create XDG config directory");
        fs::create_dir_all(&state_home).expect("create XDG state directory");
        fs::create_dir_all(&runtime_dir).expect("create XDG runtime directory");
        #[cfg(unix)]
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))
            .expect("make XDG runtime directory private");

        let config_file = config_home.join("ap/config.toml");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(config_file).expect("create isolated config");
        file.write_all(b"version = 2\n\n[connections]\n")
            .expect("write isolated config");

        Self {
            _temporary: temporary,
            config_home,
            state_home,
            runtime_dir,
        }
    }

    pub(crate) fn command<I, S>(&self, arguments: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ap"));
        command
            .args(arguments)
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env("XDG_STATE_HOME", &self.state_home)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("RUST_LOG", "off")
            .env_remove("AP_CONFIG_DIR")
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_ASKPASS_REQUIRE")
            .env_remove("AP_ASKPASS_MODE")
            .env_remove("AP_ASKPASS_SOCKET")
            .env_remove("AP_ASKPASS_NONCE")
            .env_remove("AP_SSH_WATCHDOG_MODE")
            .stdin(Stdio::null());
        command
    }

    pub(crate) fn run<I, S>(&self, arguments: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command(arguments)
            .output()
            .expect("run ap test binary")
    }

    pub(crate) fn success<I, S>(&self, arguments: I) -> String
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let output = self.run(arguments);
        assert!(
            output.status.success(),
            "command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty(), "successful command wrote stderr");
        let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
        assert!(stdout.is_ascii(), "terminal output must be English ASCII");
        stdout
    }

    pub(crate) fn failure<I, S>(&self, arguments: I) -> String
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let output = self.run(arguments);
        assert!(!output.status.success(), "command unexpectedly succeeded");
        assert!(output.stdout.is_empty(), "failed command wrote stdout");
        let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
        assert!(stderr.is_ascii(), "terminal output must be English ASCII");
        stderr
    }
}

impl CliSandbox {
    #[allow(dead_code)]
    pub(crate) fn paths(&self) -> auto_proxy::config::AppPaths {
        auto_proxy::config::AppPaths::from_xdg_dirs(
            &self.config_home,
            &self.state_home,
            &self.runtime_dir,
        )
        .unwrap()
    }

    #[allow(dead_code)]
    pub(crate) fn write_config(&self, text: &str) {
        fs::write(self.paths().config_file, text).unwrap();
    }
}

impl Drop for CliSandbox {
    fn drop(&mut self) {
        let sockets = fs::read_dir(self.runtime_dir.join("ap")).is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "sock")
            })
        });
        if sockets {
            let _ = self.run(["-c"]);
        }
    }
}
