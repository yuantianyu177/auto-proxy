//! Proxy protocols, endpoint constraints and remote-to-local forwarding pairs.
use super::{MIN_REMOTE_PORT, invalid_config};
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

/// A remote listener and the local gateway bound for that mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteForward {
    pub remote_port: u16,
    pub local_gateway: SocketAddr,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Http,
    Socks5,
    Mixed,
}

impl fmt::Display for ProxyProtocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::Mixed => "mixed",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProxyMapping {
    pub protocol: ProxyProtocol,
    /// An omitted endpoint forwards through this machine's network directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<SocketAddr>,
    pub remote_port: u16,
}

impl ProxyMapping {
    pub fn validate(&self) -> Result<()> {
        if let Some(local) = self.local {
            if !is_supported_loopback(local.ip()) {
                return Err(invalid_config(format!(
                    "Proxy mapping for remote port {} must use 127.0.0.1 or ::1 as its local endpoint",
                    self.remote_port
                )));
            }
            if local.port() == 0 {
                return Err(invalid_config(format!(
                    "Proxy mapping for remote port {} must not use local port zero",
                    self.remote_port
                )));
            }
        }
        if self.remote_port < MIN_REMOTE_PORT {
            return Err(invalid_config(format!(
                "Proxy remote port must be between {MIN_REMOTE_PORT} and 65535"
            )));
        }
        Ok(())
    }
}

pub(super) fn validate_proxy_mappings(
    connection_name: &str,
    proxies: &[ProxyMapping],
) -> Result<()> {
    if proxies.is_empty() {
        return Err(invalid_config(format!(
            "Connection {connection_name:?} must define at least one proxy mapping"
        )));
    }

    let mut ports = HashSet::new();
    for mapping in proxies {
        mapping.validate()?;
        if !ports.insert(mapping.remote_port) {
            return Err(invalid_config(format!(
                "Connection {connection_name:?} contains duplicate remote port {}",
                mapping.remote_port
            )));
        }
    }
    Ok(())
}

pub fn is_supported_loopback(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST)
        || matches!(address, IpAddr::V6(ip) if ip == Ipv6Addr::LOCALHOST)
}
