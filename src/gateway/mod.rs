//! Local authenticated proxy gateways used as SSH reverse-forward targets.
//!
//! A gateway listens only on an ephemeral IPv4 loopback port.  It authenticates
//! the remote client, removes `ap`'s credentials, and talks to the user's local
//! unauthenticated proxy, or connects to destinations through this machine's
//! own network when no upstream proxy is configured.

mod group;
pub(crate) use group::GatewayGroup;
mod http;
mod socks;

use crate::{
    model::{ProxyMapping, ProxyProtocol, is_supported_loopback},
    secrets::ProxyCredential,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use http::serve_http;
use socks::serve_socks;
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 256;

/// Secret material needed by a gateway.
///
/// Debug output redacts all credential values.
#[derive(Clone)]
pub struct GatewayCredential {
    username: Arc<Zeroizing<Vec<u8>>>,
    password: Arc<Zeroizing<Vec<u8>>>,
    http_plain: Arc<Zeroizing<Vec<u8>>>,
}

impl GatewayCredential {
    pub fn new(username: impl AsRef<[u8]>, password: impl AsRef<[u8]>) -> Self {
        let username = Arc::new(Zeroizing::new(username.as_ref().to_vec()));
        let password = Arc::new(Zeroizing::new(password.as_ref().to_vec()));
        let mut plain =
            Vec::with_capacity(username.as_slice().len() + password.as_slice().len() + 1);
        plain.extend_from_slice(username.as_slice());
        plain.push(b':');
        plain.extend_from_slice(password.as_slice());
        Self {
            username,
            password,
            http_plain: Arc::new(Zeroizing::new(plain)),
        }
    }

    fn http_matches(&self, candidate: &[u8]) -> bool {
        let Some(separator) = candidate.iter().position(u8::is_ascii_whitespace) else {
            return false;
        };
        if !candidate[..separator].eq_ignore_ascii_case(b"basic") {
            return false;
        }
        let encoded = candidate[separator..].trim_ascii_start();
        if encoded.is_empty() || encoded.iter().any(u8::is_ascii_whitespace) {
            return false;
        }
        let Ok(decoded) = BASE64.decode(encoded).map(Zeroizing::new) else {
            return false;
        };
        constant_time_eq(&decoded, self.http_plain.as_slice())
    }

    fn socks_matches(&self, username: &[u8], password: &[u8]) -> bool {
        constant_time_eq(username, self.username.as_slice())
            & constant_time_eq(password, self.password.as_slice())
    }
}

impl fmt::Debug for GatewayCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GatewayCredential([REDACTED])")
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    // Compare padded buffers as well as lengths.  This avoids an early byte
    // mismatch while retaining exact (not prefix) credential semantics.
    let max_len = left.len().max(right.len());
    let mut difference = (left.len() ^ right.len()) as u8;
    for index in 0..max_len {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= a ^ b;
    }
    let bytes_match = difference.ct_eq(&0);
    let lengths_match = (left.len() as u64).ct_eq(&(right.len() as u64));
    (bytes_match & lengths_match).into()
}

/// A running listener. Dropping it aborts only the accept loop; call
/// [`RunningGateway::shutdown`] for orderly cancellation of child connections.
pub struct RunningGateway {
    pub listen_addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for RunningGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningGateway")
            .field("listen_addr", &self.listen_addr)
            .finish_non_exhaustive()
    }
}

impl RunningGateway {
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RunningGateway {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn bind_listener(upstream: Option<SocketAddr>) -> std::io::Result<TcpListener> {
    if upstream.is_some_and(|address| !is_supported_loopback(address.ip()) || address.port() == 0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "upstream proxy must use a loopback address and a nonzero port",
        ));
    }

    TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await
}

/// Start one authenticated gateway on `127.0.0.1:0`.
/// Pass `None` to connect directly through this machine's network.
pub async fn start_gateway(
    protocol: ProxyProtocol,
    upstream: impl Into<Option<SocketAddr>>,
    credential: GatewayCredential,
    parent_cancel: CancellationToken,
) -> std::io::Result<RunningGateway> {
    let upstream = upstream.into();
    let listener = bind_listener(upstream).await?;
    let listen_addr = listener.local_addr()?;
    let cancel = parent_cancel.child_token();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let _ = run_accept_loop(listener, protocol, upstream, credential, task_cancel).await;
    });

    Ok(RunningGateway {
        listen_addr,
        cancel,
        task: Some(task),
    })
}

/// Start a gateway from one immutable proxy mapping.
pub async fn start_mapping_gateway(
    mapping: &ProxyMapping,
    credential: &ProxyCredential,
    parent_cancel: CancellationToken,
) -> std::io::Result<RunningGateway> {
    start_gateway(
        mapping.protocol,
        mapping.local,
        GatewayCredential::new(credential.username(), credential.password()),
        parent_cancel,
    )
    .await
}

async fn run_accept_loop(
    listener: TcpListener,
    protocol: ProxyProtocol,
    upstream: Option<SocketAddr>,
    credential: GatewayCredential,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut children = tokio::task::JoinSet::new();

    let mut retries = 0;
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            Some(_) = children.join_next(), if !children.is_empty() => {}
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream,_)) => { retries=0; stream }
                    Err(error) if matches!(error.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted |
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::WouldBlock
                    ) && retries<3 => {
                        retries+=1;
                        tokio::time::sleep(Duration::from_millis(20 * retries)).await;
                        continue;
                    }
                    Err(error) => break Err(error),
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Refuse overload instead of queueing unauthenticated sockets.
                    drop(stream);
                    continue;
                };
                let credential = credential.clone();
                let child_cancel = cancel.child_token();
                children.spawn(async move {
                    let _permit = permit;
                    handle_connection(stream, protocol, upstream, credential, child_cancel).await;
                });
            }
        }
    };

    cancel.cancel();
    while children.join_next().await.is_some() {}
    result
}

async fn handle_connection(
    stream: TcpStream,
    protocol: ProxyProtocol,
    upstream: Option<SocketAddr>,
    credential: GatewayCredential,
    cancel: CancellationToken,
) {
    match protocol {
        ProxyProtocol::Http => serve_http(stream, upstream, credential, cancel).await,
        ProxyProtocol::Socks5 => serve_socks(stream, upstream, credential, cancel).await,
        ProxyProtocol::Mixed => {
            let mut first = [0_u8; 1];
            let detected = tokio::select! {
                _ = cancel.cancelled() => return,
                detected = timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first)) => detected,
            };
            match detected {
                Ok(Ok(1)) if first[0] == 0x05 => {
                    serve_socks(stream, upstream, credential, cancel).await
                }
                Ok(Ok(1)) => serve_http(stream, upstream, credential, cancel).await,
                _ => {}
            }
        }
    }
}

/// Resolves names on this machine and bounds both DNS and TCP connection time.
async fn connect_destination(host: &str, port: u16) -> std::io::Result<TcpStream> {
    timeout(HANDSHAKE_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "destination timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credential_comparisons_are_exact() {
        let credential = GatewayCredential::new("ap", "secret");
        assert!(credential.http_matches(b"Basic YXA6c2VjcmV0"));
        assert!(credential.http_matches(b"basic YXA6c2VjcmV0"));
        assert!(!credential.http_matches(b"Basic YXA6d3Jvbmc="));
        assert!(credential.socks_matches(b"ap", b"secret"));
        assert!(!credential.socks_matches(b"ap", b"secret-extra"));
    }
}
