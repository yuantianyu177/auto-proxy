//! Bind a gateway and its remote port together before starting SSH.
use super::{GatewayCredential, bind_listener, run_accept_loop};
use crate::{
    error::{ApError, Result, SupervisorError},
    model::{ProxyMapping, RemoteForward},
    secrets::ProxyCredential,
};
use std::io;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub(crate) struct GatewayGroup {
    forwards: Vec<RemoteForward>,
    tasks: JoinSet<(u16, io::Result<()>)>,
    cancel: CancellationToken,
}

impl GatewayGroup {
    pub async fn start(
        mappings: &[ProxyMapping],
        credential: &ProxyCredential,
        parent: &CancellationToken,
    ) -> Result<Self> {
        let mut group = Self {
            forwards: Vec::with_capacity(mappings.len()),
            tasks: JoinSet::new(),
            cancel: parent.child_token(),
        };
        let gateway_credential =
            GatewayCredential::new(credential.username(), credential.password());
        for mapping in mappings {
            if parent.is_cancelled() {
                group.shutdown().await;
                return Err(ApError::cancelled());
            }
            if let Err(error) = group.bind(mapping, gateway_credential.clone()).await {
                group.shutdown().await;
                return Err(ApError::coded(
                    "AP_GATEWAY_START_FAILED",
                    format!(
                        "Unable to start proxy on remote port {}: {error}",
                        mapping.remote_port
                    ),
                ));
            }
        }
        Ok(group)
    }

    async fn bind(
        &mut self,
        mapping: &ProxyMapping,
        credential: GatewayCredential,
    ) -> io::Result<()> {
        let ProxyMapping {
            protocol,
            local,
            remote_port,
        } = *mapping;
        let listener = bind_listener(local).await?;
        self.forwards.push(RemoteForward {
            remote_port,
            local_gateway: listener.local_addr()?,
        });
        let cancel = self.cancel.child_token();
        self.tasks.spawn(async move {
            (
                remote_port,
                run_accept_loop(listener, protocol, local, credential, cancel).await,
            )
        });
        Ok(())
    }

    pub fn forwards(&self) -> &[RemoteForward] {
        &self.forwards
    }

    /// Called only while serving. A planned shutdown is handled by the caller.
    pub async fn listener_failure(&mut self) -> ApError {
        let message = match self.tasks.join_next().await {
            Some(Ok((port, Err(error)))) => {
                format!("Proxy listener for remote port {port} failed: {error}")
            }
            Some(Ok((port, Ok(())))) => {
                format!("Proxy listener for remote port {port} stopped unexpectedly")
            }
            Some(Err(_)) => "A proxy listener task failed".to_owned(),
            None => "No proxy listeners remain".to_owned(),
        };
        SupervisorError::GatewayFailed(message).into()
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }

    pub async fn shutdown(mut self) {
        self.stop();
        while self.tasks.join_next().await.is_some() {}
    }

    #[cfg(test)]
    pub(crate) fn abort_listeners(&mut self) {
        self.tasks.abort_all();
    }
}
