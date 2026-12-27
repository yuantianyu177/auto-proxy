//! Parse flat and nested v2 documents into the same configuration model.
use super::{
    CONFIG_VERSION, ConnectionConfig, ProxyMapping, ProxyProtocol, SshConfig,
    default_connect_timeout_seconds, validate_name,
};
use crate::error::{ApError, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

/// The complete, user-authored configuration document.
///
/// This type intentionally has no mutation helpers. Every explicit start or
/// restart reads a new document and turns one entry into an immutable
/// [`super::ResolvedConnection`] snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "ConfigDocument", into = "ConfigDocument")]
pub struct Config {
    pub version: u32,
    pub connections: BTreeMap<String, ConnectionConfig>,
}

// Keep the runtime model independent of the user-facing TOML layout. The
// nested v2 layout remains readable; new documents serialize as [server2].
#[derive(Serialize, Deserialize)]
struct ConfigDocument {
    version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    connections: BTreeMap<String, ConnectionConfig>,
    #[serde(flatten)]
    flat_connections: BTreeMap<String, FlatConnectionConfig>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FlatConnectionConfig {
    host: String,
    port: u16,
    user: String,
    #[serde(default = "default_connect_timeout_seconds")]
    connect_timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<ProxyProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    proxies: Vec<ProxyMapping>,
}

impl TryFrom<ConfigDocument> for Config {
    type Error = String;

    fn try_from(document: ConfigDocument) -> std::result::Result<Self, Self::Error> {
        if !document.connections.is_empty() && !document.flat_connections.is_empty() {
            return Err("Do not mix [connections.NAME.ssh] and [NAME] layouts".into());
        }
        let mut connections = document.connections;
        for (name, flat) in document.flat_connections {
            let proxies = if flat.proxies.is_empty() {
                vec![ProxyMapping {
                    protocol: flat
                        .protocol
                        .ok_or_else(|| format!("Connection {name:?} requires protocol"))?,
                    local: flat.local,
                    remote_port: flat
                        .remote_port
                        .ok_or_else(|| format!("Connection {name:?} requires remote_port"))?,
                }]
            } else {
                if flat.protocol.is_some() || flat.local.is_some() || flat.remote_port.is_some() {
                    return Err(format!(
                        "Connection {name:?} must use either protocol/local/remote_port or proxies"
                    ));
                }
                flat.proxies
            };
            connections.insert(
                name,
                ConnectionConfig {
                    ssh: SshConfig {
                        host: flat.host,
                        port: flat.port,
                        user: flat.user,
                        connect_timeout_seconds: flat.connect_timeout_seconds,
                        identity_file: flat.identity_file,
                    },
                    proxies,
                },
            );
        }
        Ok(Self {
            version: document.version,
            connections,
        })
    }
}

impl From<Config> for ConfigDocument {
    fn from(config: Config) -> Self {
        // The root "connections" key belongs to the legacy layout.
        if config.connections.contains_key("connections")
            || config.connections.contains_key("version")
        {
            return Self {
                version: config.version,
                connections: config.connections,
                flat_connections: BTreeMap::new(),
            };
        }
        let mut flat_connections = BTreeMap::new();
        for (name, connection) in config.connections {
            let mut proxies = connection.proxies;
            let single = if proxies.len() == 1 {
                proxies.pop()
            } else {
                None
            };
            flat_connections.insert(
                name,
                FlatConnectionConfig {
                    host: connection.ssh.host,
                    port: connection.ssh.port,
                    user: connection.ssh.user,
                    connect_timeout_seconds: connection.ssh.connect_timeout_seconds,
                    identity_file: connection.ssh.identity_file,
                    protocol: single.as_ref().map(|proxy| proxy.protocol),
                    local: single.as_ref().and_then(|proxy| proxy.local),
                    remote_port: single.as_ref().map(|proxy| proxy.remote_port),
                    proxies,
                },
            );
        }
        Self {
            version: config.version,
            connections: BTreeMap::new(),
            flat_connections,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.version != CONFIG_VERSION {
            return Err(ApError::coded(
                "AP_CONFIG_VERSION_UNSUPPORTED",
                format!(
                    "Configuration version {} is not supported; expected version {CONFIG_VERSION}",
                    self.version
                ),
            ));
        }

        for (name, connection) in &self.connections {
            validate_name("connection", name)?;
            connection.validate(name)?;
        }
        Ok(())
    }
}
