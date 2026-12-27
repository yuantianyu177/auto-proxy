//! Ownership, permissions and size checks for configuration and runtime files.
use super::MAX_IDENTITY_BYTES;
use crate::{
    error::{ApError, Result},
    model::ResolvedSshAuth,
};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

#[cfg(target_os = "linux")]
const STICKY_BIT: u32 = libc::S_ISVTX;
#[cfg(target_os = "macos")]
const STICKY_BIT: u32 = libc::S_ISVTX as u32;

pub(crate) fn validate_resolved_auth(auth: &ResolvedSshAuth) -> Result<()> {
    match auth {
        ResolvedSshAuth::Key { identity_file } => validate_identity_file(identity_file),
        ResolvedSshAuth::Password => Ok(()),
    }
}

pub(super) fn validate_identity_file(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = options.open(path).map_err(|error| {
        ApError::coded(
            "AP_SSH_KEY_FILE_INVALID",
            format!(
                "Unable to open SSH identity file {}: {error}",
                path.display()
            ),
        )
    })?;
    let metadata = validate_owned_regular_file(&file, path, "AP_SSH_KEY_FILE_INVALID")?;
    #[cfg(unix)]
    if metadata.mode() & 0o077 != 0 {
        return Err(ApError::coded(
            "AP_SSH_KEY_FILE_PERMISSIONS",
            format!(
                "SSH identity file must not be accessible by group or other users: {}",
                path.display()
            ),
        ));
    }
    if metadata.len() > MAX_IDENTITY_BYTES {
        return Err(ApError::coded(
            "AP_SSH_KEY_FILE_INVALID",
            format!("SSH identity file exceeds {MAX_IDENTITY_BYTES} bytes"),
        ));
    }
    Ok(())
}

pub(super) fn open_config_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ApError::coded(
                "AP_CONFIG_NOT_FOUND",
                format!("Configuration file not found: {}", path.display()),
            )
        } else {
            ApError::coded(
                "AP_CONFIG_READ_FAILED",
                format!(
                    "Unable to open configuration file {}: {error}",
                    path.display()
                ),
            )
        }
    })?;
    let metadata = validate_owned_regular_file(&file, path, "AP_INSECURE_CONFIG")?;
    #[cfg(unix)]
    if metadata.mode() & 0o022 != 0 {
        return Err(ApError::coded(
            "AP_INSECURE_CONFIG",
            format!(
                "Configuration file must not be writable by group or other users: {}",
                path.display()
            ),
        ));
    }
    Ok(file)
}

pub(super) fn validate_owned_regular_file(
    file: &File,
    path: &Path,
    error_code: &'static str,
) -> Result<fs::Metadata> {
    let metadata = file.metadata()?;
    #[cfg(unix)]
    if !metadata.is_file() || metadata.uid() != effective_uid() {
        return Err(ApError::coded(
            error_code,
            format!(
                "Path must be a regular file owned by the current user: {}",
                path.display()
            ),
        ));
    }
    Ok(metadata)
}

pub(super) fn ensure_private_dir(path: &Path) -> Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != effective_uid()
    {
        return Err(ApError::coded(
            "AP_INSECURE_PATH",
            format!(
                "Directory must be owned by the current user: {}",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub(crate) fn ensure_control_dir(path: &Path) -> Result<()> {
    ensure_owned_private_component(path)
}

pub(super) fn ensure_owned_private_component(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) => return Err(error.into()),
    }

    let metadata = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != effective_uid()
    {
        return Err(ApError::coded(
            "AP_INSECURE_PATH",
            format!(
                "Directory must be owned by the current user: {}",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub(super) fn validate_xdg_runtime_base(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        ApError::coded(
            "AP_XDG_RUNTIME_INVALID",
            format!(
                "Unable to access XDG_RUNTIME_DIR {}: {error}",
                path.display()
            ),
        )
    })?;
    #[cfg(unix)]
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(ApError::coded(
            "AP_XDG_RUNTIME_INVALID",
            "XDG_RUNTIME_DIR must be a private directory owned by the current user",
        ));
    }
    Ok(())
}

pub(super) fn validate_sticky_system_tmp(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & STICKY_BIT == 0
    {
        return Err(ApError::coded(
            "AP_INSECURE_PATH",
            format!(
                "Runtime fallback must be a root-owned sticky directory: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

pub(super) fn effective_uid() -> libc::uid_t {
    unsafe { libc::geteuid() }
}
