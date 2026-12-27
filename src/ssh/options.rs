//! Validated SSH options and pure OpenSSH command construction.
use crate::{
    askpass::PasswordProvider,
    error::{ApError, Result},
    model::RemoteForward,
    model::{MIN_REMOTE_PORT, ResolvedConnection, ResolvedSshAuth, is_supported_loopback},
    secrets::SshPassword,
    timeouts::ConnectionTimeouts,
};
use std::{
    ffi::OsString,
    fmt, fs,
    net::IpAddr,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::process::Command;

// OpenSSH first binds a temporary multiplex socket by appending a suffix to
// ControlPath. Keep enough headroom for that suffix instead of accepting a
// path that the final socket alone could fit. The limits leave 23 bytes on
// macOS and 19 bytes on Linux below each platform's usable sun_path capacity;
// Linux therefore does not inherit macOS's more conservative limit.
#[cfg(target_os = "macos")]
pub(super) const MAX_CONTROL_PATH_BYTES: usize = 80;
#[cfg(target_os = "linux")]
pub(super) const MAX_CONTROL_PATH_BYTES: usize = 88;
#[cfg(target_os = "macos")]
pub(super) const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;
#[cfg(target_os = "linux")]
pub(super) const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
pub(super) const MAX_ASKPASS_SOCKET_FILE_BYTES: usize = 44;

/// Resolve the system OpenSSH client to a canonical, root-owned executable in
/// a directory tree that an unprivileged user cannot replace. Password mode
/// must never trust an arbitrary `ssh` found first in `PATH`, because that
/// process is the parent authorized to invoke the one-shot AskPass helper.
pub fn system_ssh_executable() -> Result<PathBuf> {
    let mut candidates = vec![PathBuf::from("/usr/bin/ssh"), PathBuf::from("/bin/ssh")];
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|directory| directory.join("ssh")));
    }

    let mut found_untrusted = false;
    let mut checked = std::collections::BTreeSet::new();
    for candidate in candidates {
        if !candidate.is_absolute() || !checked.insert(candidate.clone()) || !candidate.exists() {
            continue;
        }
        match trusted_ssh_path(&candidate) {
            Ok(path) => return Ok(path),
            Err(()) => found_untrusted = true,
        }
    }
    Err(ApError::coded(
        if found_untrusted {
            "AP_OPENSSH_UNTRUSTED"
        } else {
            "AP_OPENSSH_UNAVAILABLE"
        },
        if found_untrusted {
            "The ssh executable or one of its parent directories is writable by a non-root user"
        } else {
            "No trusted system OpenSSH client was found"
        },
    ))
}

fn trusted_ssh_path(path: &Path) -> std::result::Result<PathBuf, ()> {
    let canonical = fs::canonicalize(path).map_err(|_| ())?;
    let metadata = fs::metadata(&canonical).map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return Err(());
    }
    for directory in canonical.ancestors().skip(1) {
        let metadata = fs::metadata(directory).map_err(|_| ())?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(());
        }
    }
    Ok(canonical)
}

pub(super) fn validate_ssh_executable(path: &Path) -> Result<PathBuf> {
    trusted_ssh_path(path).map_err(|()| {
        ApError::coded(
            "AP_OPENSSH_UNTRUSTED",
            "OpenSSH must be a root-owned executable in a directory tree that is not writable by unprivileged users",
        )
    })
}

/// An explicit SSH destination. OpenSSH is always invoked with
/// `-F /dev/null`, so `host` is a destination and never an SSH config alias.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTarget {
    pub host: String,
    pub user: String,
    pub port: u16,
    pub known_hosts: PathBuf,
    pub connect_timeout: Duration,
}

pub(super) fn connection_target(
    connection: &ResolvedConnection,
    known_hosts: PathBuf,
) -> SshTarget {
    SshTarget {
        host: connection.ssh.host.clone(),
        user: connection.ssh.user.clone(),
        port: connection.ssh.port,
        known_hosts,
        connect_timeout: ConnectionTimeouts::new(connection.ssh.connect_timeout_seconds).connect,
    }
}

fn connection_auth(
    connection: &ResolvedConnection,
    password: Option<SshPassword>,
) -> Result<SshAuth> {
    match &connection.ssh.auth {
        ResolvedSshAuth::Key { identity_file } => Ok(SshAuth::Key {
            identity_file: identity_file.clone(),
        }),
        ResolvedSshAuth::Password => {
            let password = password.ok_or_else(|| {
                ApError::coded(
                    "AP_SSH_PASSWORD_REQUIRED",
                    format!(
                        "SSH password is required for connection {:?}",
                        connection.name
                    ),
                )
            })?;
            Ok(SshAuth::Password {
                provider: Arc::new(move || Ok(password.copy())),
            })
        }
    }
}

impl SshTarget {
    pub fn validate(&self) -> Result<()> {
        validate_destination_field("host", &self.host)?;
        validate_destination_field("user", &self.user)?;
        if self.port == 0 {
            return Err(ApError::coded(
                "AP_INVALID_SSH_PORT",
                "SSH port must be between 1 and 65535",
            ));
        }
        if !self.known_hosts.is_absolute() {
            return Err(ApError::coded(
                "AP_INVALID_KNOWN_HOSTS",
                "known_hosts must be an absolute path",
            ));
        }
        let known_hosts = self.known_hosts.as_os_str().as_bytes();
        if known_hosts.contains(&b'%') || known_hosts.contains(&0) {
            return Err(ApError::coded(
                "AP_INVALID_KNOWN_HOSTS",
                "known_hosts must not contain NUL or OpenSSH percent tokens",
            ));
        }
        if self.connect_timeout.is_zero()
            || self.connect_timeout > Duration::from_secs(u32::MAX.into())
        {
            return Err(ApError::coded(
                "AP_INVALID_CONNECT_TIMEOUT",
                "SSH connect timeout must be between 1 and 4294967295 seconds",
            ));
        }
        Ok(())
    }

    pub(super) fn connect_timeout_seconds(&self) -> u64 {
        self.connect_timeout.as_secs().max(1)
    }
}

#[derive(Clone)]
pub enum SshAuth {
    /// Offer exactly this private key. Interactive private-key passphrases are
    /// not supported.
    Key { identity_file: PathBuf },
    /// Force the standard SSH password method and obtain its sole password via
    /// the one-shot AskPass bridge.
    Password { provider: PasswordProvider },
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key { .. } => formatter.write_str("Key(<configured>)"),
            Self::Password { .. } => formatter.write_str("Password(<redacted>)"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SshOptions {
    pub executable: PathBuf,
    pub ap_executable: PathBuf,
    pub target: SshTarget,
    pub control_socket: PathBuf,
    pub forwards: Vec<RemoteForward>,
    pub auth: SshAuth,
    pub startup_timeout: Duration,
}

impl SshOptions {
    /// Configured connections share one startup budget in doctor and the supervisor.
    pub(crate) fn for_connection(
        connection: &ResolvedConnection,
        password: Option<SshPassword>,
        known_hosts: PathBuf,
        control_socket: PathBuf,
        forwards: &[RemoteForward],
    ) -> Result<Self> {
        let ports = forwards
            .iter()
            .map(|forward| forward.remote_port)
            .collect::<std::collections::BTreeSet<_>>();
        if ports.len() != forwards.len()
            || ports.len() != connection.proxies.len()
            || connection
                .proxies
                .iter()
                .any(|mapping| !ports.contains(&mapping.remote_port))
        {
            return Err(ApError::coded(
                "AP_GATEWAY_START_FAILED",
                "Each proxy mapping requires one local gateway",
            ));
        }
        let target = connection_target(connection, known_hosts);
        let auth = connection_auth(connection, password)?;
        let mut options = Self::new(target, control_socket, forwards.to_vec(), auth)?;
        options.startup_timeout =
            ConnectionTimeouts::new(connection.ssh.connect_timeout_seconds).startup;
        Ok(options)
    }

    pub fn new(
        target: SshTarget,
        control_socket: PathBuf,
        forwards: Vec<RemoteForward>,
        auth: SshAuth,
    ) -> Result<Self> {
        let ap_executable = std::env::current_exe()?;
        Ok(Self {
            executable: system_ssh_executable()?,
            ap_executable,
            target,
            control_socket,
            forwards,
            auth,
            startup_timeout: Duration::from_secs(15),
        })
    }

    pub fn validate(&self) -> Result<()> {
        self.target.validate()?;
        if let SshAuth::Key { identity_file } = &self.auth
            && !identity_file.is_absolute()
        {
            return Err(ApError::coded(
                "AP_INVALID_IDENTITY_FILE",
                "SSH identity file must be an absolute path",
            ));
        }
        let control_path_bytes = self.control_socket.as_os_str().as_bytes();
        if control_path_bytes.contains(&b'%') {
            return Err(ApError::coded(
                "AP_SSH_CONTROL_PATH_TOKEN",
                "OpenSSH ControlPath must not contain percent tokens",
            ));
        }
        if control_path_bytes.len() > MAX_CONTROL_PATH_BYTES {
            return Err(ApError::coded(
                "AP_SSH_CONTROL_PATH_TOO_LONG",
                "OpenSSH ControlPath is too long for the platform Unix-socket limit",
            ));
        }
        if matches!(self.auth, SshAuth::Password { .. }) {
            let parent = self.control_socket.parent().ok_or_else(|| {
                ApError::coded(
                    "AP_SSH_CONTROL_PATH",
                    "control socket has no parent directory",
                )
            })?;
            let askpass_path_bytes = parent
                .as_os_str()
                .as_bytes()
                .len()
                .saturating_add(1 + MAX_ASKPASS_SOCKET_FILE_BYTES);
            if askpass_path_bytes > MAX_UNIX_SOCKET_PATH_BYTES {
                return Err(ApError::coded(
                    "AP_ASKPASS_SOCKET_PATH_TOO_LONG",
                    "AskPass socket path is too long for the platform Unix-socket limit",
                ));
            }
        }
        if self.forwards.is_empty() {
            return Err(ApError::coded(
                "AP_SSH_NO_FORWARD",
                "at least one remote forward is required",
            ));
        }
        let mut ports = std::collections::BTreeSet::new();
        for forward in &self.forwards {
            if forward.remote_port < MIN_REMOTE_PORT {
                return Err(ApError::coded(
                    "AP_INVALID_REMOTE_PORT",
                    format!(
                        "remote port {} is below {MIN_REMOTE_PORT}",
                        forward.remote_port
                    ),
                ));
            }
            if !is_supported_loopback(forward.local_gateway.ip()) {
                return Err(ApError::coded(
                    "AP_NON_LOOPBACK_GATEWAY",
                    "local gateway must use a loopback address",
                ));
            }
            if !ports.insert(forward.remote_port) {
                return Err(ApError::coded(
                    "AP_DUPLICATE_REMOTE_PORT",
                    format!("remote port {} is duplicated", forward.remote_port),
                ));
            }
        }
        Ok(())
    }

    /// Override the executable used for the internal watchdog and AskPass
    /// entry points. Production callers normally keep the current `ap`
    /// executable selected by [`Self::new`]; integration-test harnesses must
    /// point this at the built `ap` binary (or a private mode dispatcher).
    pub fn with_ap_executable(mut self, executable: impl Into<PathBuf>) -> Self {
        self.ap_executable = executable.into();
        self
    }
}

/// Pure command construction, exposed for security regression tests.
pub fn build_master_args(options: &SshOptions) -> Result<Vec<OsString>> {
    options.validate()?;
    let mut args = vec![
        "-F".into(),
        "/dev/null".into(),
        "-M".into(),
        "-S".into(),
        options.control_socket.as_os_str().to_owned(),
        "-N".into(),
        "-T".into(),
        "-o".into(),
        "ControlPersist=no".into(),
        "-o".into(),
        "ClearAllForwardings=no".into(),
        "-o".into(),
        "ForkAfterAuthentication=no".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "ServerAliveInterval=30".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "ForwardAgent=no".into(),
        "-o".into(),
        "ForwardX11=no".into(),
        "-o".into(),
        "PermitLocalCommand=no".into(),
        "-o".into(),
        "Tunnel=no".into(),
        "-o".into(),
        "CanonicalizeHostname=no".into(),
        "-o".into(),
        "ProxyCommand=none".into(),
        "-o".into(),
        "ProxyJump=none".into(),
        "-o".into(),
        "KnownHostsCommand=none".into(),
        "-o".into(),
        "GlobalKnownHostsFile=/dev/null".into(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        format!(
            "ConnectTimeout={}",
            options.target.connect_timeout_seconds()
        )
        .into(),
    ];
    args.push("-o".into());
    args.push(option_with_path(
        "UserKnownHostsFile=",
        &options.target.known_hosts,
    ));
    match &options.auth {
        SshAuth::Key { identity_file } => {
            push_options(
                &mut args,
                &[
                    "PreferredAuthentications=publickey",
                    "PubkeyAuthentication=yes",
                    "PasswordAuthentication=no",
                    "KbdInteractiveAuthentication=no",
                    "NumberOfPasswordPrompts=0",
                    "BatchMode=yes",
                    "IdentitiesOnly=yes",
                    "IdentityAgent=none",
                ],
            );
            args.push("-i".into());
            args.push(identity_file.as_os_str().to_owned());
        }
        SshAuth::Password { .. } => push_options(
            &mut args,
            &[
                "PreferredAuthentications=password",
                "PasswordAuthentication=yes",
                "PubkeyAuthentication=no",
                "KbdInteractiveAuthentication=no",
                "NumberOfPasswordPrompts=1",
                "BatchMode=no",
                "IdentitiesOnly=yes",
                "IdentityFile=none",
                "IdentityAgent=none",
                "PKCS11Provider=none",
                "SecurityKeyProvider=internal",
            ],
        ),
    }
    args.push("-p".into());
    args.push(options.target.port.to_string().into());
    args.push("-l".into());
    args.push(options.target.user.clone().into());
    // Remote forwards are requested synchronously after the multiplex master
    // is ready. A responsive control socket alone does not prove that initial
    // `-R` requests have received their server replies.
    args.push("--".into());
    args.push(options.target.host.clone().into());
    Ok(args)
}

fn push_options(arguments: &mut Vec<OsString>, options: &[&str]) {
    for option in options {
        arguments.push("-o".into());
        arguments.push((*option).into());
    }
}

pub(crate) fn option_with_path(prefix: &str, path: &Path) -> OsString {
    let mut bytes = Vec::with_capacity(prefix.len() + path.as_os_str().as_bytes().len() + 2);
    bytes.extend_from_slice(prefix.as_bytes());
    bytes.push(b'"');
    for byte in path.as_os_str().as_bytes() {
        if matches!(byte, b'\\' | b'"') {
            bytes.push(b'\\');
        }
        bytes.push(*byte);
    }
    bytes.push(b'"');
    OsString::from_vec(bytes)
}

fn validate_destination_field(name: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.starts_with('-')
        || value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(ApError::coded(
            "AP_INVALID_SSH_TARGET",
            format!(
                "SSH {name} must be non-empty, contain no whitespace or control characters, and not start with '-'"
            ),
        ));
    }
    Ok(())
}

pub(super) fn format_forward(forward: &RemoteForward) -> String {
    let host = match forward.local_gateway.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    format!(
        "127.0.0.1:{}:{host}:{}",
        forward.remote_port,
        forward.local_gateway.port()
    )
}

pub(crate) fn remove_loader_environment(command: &mut Command) {
    for name in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
    ] {
        command.env_remove(name);
    }
}
