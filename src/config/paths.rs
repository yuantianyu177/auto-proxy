//! Resolve the XDG locations and create private runtime and host-key paths.
use super::validation::{
    effective_uid, ensure_owned_private_component, ensure_private_dir, validate_owned_regular_file,
    validate_sticky_system_tmp, validate_xdg_runtime_base,
};
use crate::error::{ApError, Result};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeLocation {
    Xdg,
    Fallback,
}

/// Filesystem locations used by `ap`.
///
/// Configuration, persistent state, and runtime files are deliberately kept
/// in separate XDG locations on both Linux and macOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub known_hosts_file: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub control_dir: PathBuf,
    runtime_base: PathBuf,
    runtime_location: RuntimeLocation,
}

impl AppPaths {
    pub fn discover() -> Result<Self> {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
            ApError::coded(
                "AP_HOME_UNAVAILABLE",
                "Unable to determine the current user's home directory",
            )
        })?;
        require_absolute_xdg_path("HOME", &home)?;

        let config_home = nonempty_env("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let state_home =
            nonempty_env("XDG_STATE_HOME").unwrap_or_else(|| home.join(".local/state"));
        match nonempty_env("XDG_RUNTIME_DIR") {
            Some(runtime_base) => Self::from_xdg_dirs(config_home, state_home, runtime_base),
            None => Self::from_parts(
                config_home,
                state_home,
                fallback_runtime_base(),
                RuntimeLocation::Fallback,
            ),
        }
    }

    /// Construct paths from explicit XDG base directories.
    ///
    /// This is useful for tests and embedded callers. Each argument is an XDG
    /// base directory; `ap` is appended internally.
    pub fn from_xdg_dirs(
        config_home: impl Into<PathBuf>,
        state_home: impl Into<PathBuf>,
        runtime_base: impl Into<PathBuf>,
    ) -> Result<Self> {
        Self::from_parts(
            config_home.into(),
            state_home.into(),
            runtime_base.into(),
            RuntimeLocation::Xdg,
        )
    }

    fn from_parts(
        config_home: PathBuf,
        state_home: PathBuf,
        runtime_base: PathBuf,
        runtime_location: RuntimeLocation,
    ) -> Result<Self> {
        require_absolute_xdg_path("XDG_CONFIG_HOME", &config_home)?;
        require_absolute_xdg_path("XDG_STATE_HOME", &state_home)?;
        let runtime_dir = match runtime_location {
            RuntimeLocation::Xdg => {
                require_absolute_xdg_path("XDG_RUNTIME_DIR", &runtime_base)?;
                runtime_base.join("ap")
            }
            RuntimeLocation::Fallback => runtime_base.join(format!("ap-{}", effective_uid())),
        };
        let config_dir = config_home.join("ap");
        let state_dir = state_home.join("ap");
        let control_dir = runtime_dir.join("c");
        Ok(Self {
            config_file: config_dir.join("config.toml"),
            known_hosts_file: state_dir.join("known_hosts"),
            control_dir,
            config_dir,
            state_dir,
            runtime_dir,
            runtime_base,
            runtime_location,
        })
    }

    pub fn ensure_runtime(&self) -> Result<()> {
        match self.runtime_location {
            RuntimeLocation::Xdg => validate_xdg_runtime_base(&self.runtime_base)?,
            RuntimeLocation::Fallback => validate_sticky_system_tmp(&self.runtime_base)?,
        }
        ensure_owned_private_component(&self.runtime_dir)?;
        ensure_owned_private_component(&self.control_dir)
    }

    pub fn ensure_known_hosts(&self) -> Result<()> {
        ensure_private_dir(&self.state_dir)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(&self.known_hosts_file).map_err(|error| {
            ApError::coded(
                "AP_KNOWN_HOSTS_UNAVAILABLE",
                format!(
                    "Unable to open {}: {error}",
                    self.known_hosts_file.display()
                ),
            )
        })?;
        validate_owned_regular_file(&file, &self.known_hosts_file, "AP_INSECURE_PATH")?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    pub fn control_socket(&self, instance_id: Uuid) -> PathBuf {
        self.control_dir
            .join(format!("p-{}.sock", instance_id.simple()))
    }

    pub fn doctor_control_socket(&self) -> PathBuf {
        self.control_dir
            .join(format!("d-{}.sock", Uuid::new_v4().simple()))
    }
}

fn nonempty_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn require_absolute_xdg_path(name: &str, path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(ApError::coded(
            "AP_XDG_PATH_INVALID",
            format!("{name} must be an absolute path"),
        ));
    }
    Ok(())
}

fn fallback_runtime_base() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/private/tmp")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/tmp")
    }
}
