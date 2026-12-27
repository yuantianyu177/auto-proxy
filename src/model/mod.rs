//! User configuration and immutable connection snapshots.
mod connection;
mod document;
mod proxy;
#[cfg(test)]
mod tests;

use crate::error::{ApError, Result};

pub use connection::{
    ConnectionConfig, ResolvedConnection, ResolvedSshAuth, ResolvedSshConfig, SshConfig,
    validate_ssh_host, validate_ssh_user,
};
pub use document::Config;
pub use proxy::{ProxyMapping, ProxyProtocol, RemoteForward, is_supported_loopback};

pub const CONFIG_VERSION: u32 = 2;
pub const MIN_REMOTE_PORT: u16 = 1024;
pub const DEFAULT_CONNECT_TIMEOUT_SECONDS: u64 = 15;
pub const MAX_CONNECT_TIMEOUT_SECONDS: u64 = 300;

pub fn validate_name(kind: &str, value: &str) -> Result<()> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphanumeric() || (index > 0 && b"._-".contains(&byte))
        });
    if !valid {
        return Err(invalid_config(format!(
            "{kind} name must start with an ASCII letter or digit, contain only letters, digits, '.', '_' or '-', and be at most 64 bytes"
        )));
    }
    Ok(())
}

fn default_connect_timeout_seconds() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECONDS
}

fn invalid_config(message: impl Into<String>) -> ApError {
    ApError::coded("AP_INVALID_CONFIG", message)
}
