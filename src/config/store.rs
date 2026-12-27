//! Load a single configuration document and resolve the selected entries.
use super::{
    AppPaths, MAX_CONFIG_BYTES,
    validation::{ensure_private_dir, open_config_file, validate_identity_file},
};
use crate::error::{ApError, Result};
use crate::model::{
    Config, ConnectionConfig, ResolvedConnection, ResolvedSshAuth, ResolvedSshConfig,
};
use std::io::Read;

#[derive(Debug, Clone)]
pub struct ConfigStore {
    paths: AppPaths,
}

impl ConfigStore {
    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    /// Read and semantically validate one immutable configuration snapshot.
    pub fn load(&self) -> Result<Config> {
        ensure_private_dir(&self.paths.config_dir)?;
        let mut file = open_config_file(&self.paths.config_file)?;
        let metadata = file.metadata()?;
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(ApError::coded(
                "AP_CONFIG_TOO_LARGE",
                format!(
                    "Configuration file exceeds {MAX_CONFIG_BYTES} bytes: {}",
                    self.paths.config_file.display()
                ),
            ));
        }

        let mut text = String::with_capacity(metadata.len() as usize);
        file.by_ref()
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|error| {
                ApError::coded(
                    "AP_CONFIG_READ_FAILED",
                    format!(
                        "Unable to read configuration file {}: {error}",
                        self.paths.config_file.display()
                    ),
                )
            })?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ApError::coded(
                "AP_CONFIG_TOO_LARGE",
                format!(
                    "Configuration file exceeds {MAX_CONFIG_BYTES} bytes: {}",
                    self.paths.config_file.display()
                ),
            ));
        }

        let config: Config = toml::from_str(&text).map_err(|error| {
            // TOML diagnostics can quote the entire source line or rejected
            // value, including a password entered in an unsupported field.
            let location = error
                .span()
                .and_then(|span| text.get(..span.start))
                .map(|prefix| {
                    let line = prefix.bytes().filter(|&byte| byte == b'\n').count() + 1;
                    let column = prefix.rsplit('\n').next().unwrap_or("").chars().count() + 1;
                    format!(" at line {line}, column {column}")
                })
                .unwrap_or_default();
            ApError::coded(
                "AP_CONFIG_PARSE_FAILED",
                format!("Invalid configuration{location}. Check TOML syntax, field names and value types against config.example.toml."),
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Load, resolve, and validate one connection for a new lifecycle.
    pub fn load_connection(&self, name: &str) -> Result<ResolvedConnection> {
        self.load_selected_connections(&[name.to_owned()])?
            .into_iter()
            .next()
            .ok_or_else(|| {
                ApError::coded(
                    "AP_CONNECTION_NOT_FOUND",
                    format!("Connection {name:?} is not defined"),
                )
            })
    }

    /// Resolve selected connections from one configuration-file snapshot.
    /// Authentication material for unrelated connections is not accessed.
    pub fn load_selected_connections(&self, names: &[String]) -> Result<Vec<ResolvedConnection>> {
        let config = self.load()?;
        names
            .iter()
            .map(|name| {
                let connection = config.connections.get(name).ok_or_else(|| {
                    ApError::coded(
                        "AP_CONNECTION_NOT_FOUND",
                        format!("Connection {name:?} is not defined"),
                    )
                })?;
                resolve_connection(name, connection)
            })
            .collect()
    }
}

fn resolve_connection(name: &str, connection: &ConnectionConfig) -> Result<ResolvedConnection> {
    let auth = match &connection.ssh.identity_file {
        Some(identity_file) => {
            validate_identity_file(identity_file)?;
            ResolvedSshAuth::Key {
                identity_file: identity_file.clone(),
            }
        }
        None => ResolvedSshAuth::Password,
    };

    Ok(ResolvedConnection {
        name: name.to_owned(),
        ssh: ResolvedSshConfig {
            host: connection.ssh.host.clone(),
            port: connection.ssh.port,
            user: connection.ssh.user.clone(),
            connect_timeout_seconds: connection.ssh.connect_timeout_seconds,
            auth,
        },
        proxies: connection.proxies.clone(),
    })
}
