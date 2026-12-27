//! SSH settings, resolved authentication modes and connection validation.
use super::{
    MAX_CONNECT_TIMEOUT_SECONDS, ProxyMapping, default_connect_timeout_seconds, invalid_config,
    proxy::validate_proxy_mappings, validate_name,
};
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionConfig {
    pub ssh: SshConfig,
    #[serde(default)]
    pub proxies: Vec<ProxyMapping>,
}

impl ConnectionConfig {
    pub fn validate(&self, connection_name: &str) -> Result<()> {
        self.ssh.validate(connection_name)?;
        validate_proxy_mappings(connection_name, &self.proxies)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(default = "default_connect_timeout_seconds")]
    pub connect_timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<PathBuf>,
}

impl SshConfig {
    pub fn validate(&self, connection_name: &str) -> Result<()> {
        validate_ssh_fields(
            connection_name,
            &self.host,
            self.port,
            &self.user,
            self.connect_timeout_seconds,
        )?;
        if let Some(identity_file) = &self.identity_file {
            validate_identity_path(identity_file)?;
        }
        Ok(())
    }
}

/// Authentication mode for a resolved connection snapshot. `Password` is a
/// marker only: secret material is supplied by the runtime layer and is never
/// read from configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "method", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ResolvedSshAuth {
    Key { identity_file: PathBuf },
    Password,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolvedSshConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub connect_timeout_seconds: u64,
    pub auth: ResolvedSshAuth,
}

/// A validated, serializable connection snapshot used by the supervisor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolvedConnection {
    pub name: String,
    pub ssh: ResolvedSshConfig,
    pub proxies: Vec<ProxyMapping>,
}

impl ResolvedConnection {
    pub fn validate(&self) -> Result<()> {
        validate_name("connection", &self.name)?;
        validate_ssh_fields(
            &self.name,
            &self.ssh.host,
            self.ssh.port,
            &self.ssh.user,
            self.ssh.connect_timeout_seconds,
        )?;
        if let ResolvedSshAuth::Key { identity_file } = &self.ssh.auth {
            validate_identity_path(identity_file)?;
        }
        validate_proxy_mappings(&self.name, &self.proxies)
    }
}

fn validate_ssh_fields(
    connection_name: &str,
    host: &str,
    port: u16,
    user: &str,
    connect_timeout_seconds: u64,
) -> Result<()> {
    validate_ssh_host(host)?;
    validate_ssh_user(user)?;
    if port == 0 {
        return Err(invalid_config(format!(
            "Connection {connection_name:?} has an invalid SSH port"
        )));
    }
    if !(1..=MAX_CONNECT_TIMEOUT_SECONDS).contains(&connect_timeout_seconds) {
        return Err(invalid_config(format!(
            "Connection {connection_name:?} connect_timeout_seconds must be between 1 and {MAX_CONNECT_TIMEOUT_SECONDS}"
        )));
    }
    Ok(())
}

pub fn validate_ssh_host(host: &str) -> Result<()> {
    let valid = host.parse::<IpAddr>().is_ok() || valid_dns_name(host);
    if !valid {
        return Err(invalid_config(
            "SSH host must be a DNS name or unbracketed IP address, contain no user or option syntax, and be at most 255 bytes",
        ));
    }
    Ok(())
}

fn valid_dns_name(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 255
        || host.starts_with('-')
        || host.contains('@')
        || !host.is_ascii()
    {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub fn validate_ssh_user(user: &str) -> Result<()> {
    let valid = !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
    if !valid {
        return Err(invalid_config(
            "SSH user must contain only ASCII letters, digits, '.', '_' or '-' and be at most 64 bytes",
        ));
    }
    Ok(())
}

fn validate_identity_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(invalid_config("SSH identity_file must be an absolute path"));
    }
    if path.as_os_str().as_encoded_bytes().contains(&b'%') {
        return Err(invalid_config(
            "SSH identity_file must not contain OpenSSH '%' tokens",
        ));
    }
    Ok(())
}
