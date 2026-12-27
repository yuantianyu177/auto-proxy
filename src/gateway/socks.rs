use super::{GatewayCredential, HANDSHAKE_TIMEOUT, connect_destination};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

pub(super) async fn serve_socks(
    mut client: TcpStream,
    upstream: Option<SocketAddr>,
    credential: GatewayCredential,
    cancel: CancellationToken,
) {
    let negotiation = tokio::select! {
        _ = cancel.cancelled() => return,
        negotiation = timeout(
            HANDSHAKE_TIMEOUT,
            negotiate_socks(&mut client, upstream, &credential),
        ) => negotiation,
    };
    let Ok(Ok(Some(mut upstream_stream))) = negotiation else {
        return;
    };

    let _ = tokio::select! {
        _ = cancel.cancelled() => return,
        copied = tokio::io::copy_bidirectional(&mut client, &mut upstream_stream) => copied,
    };
}

async fn negotiate_socks(
    client: &mut TcpStream,
    upstream_addr: Option<SocketAddr>,
    credential: &GatewayCredential,
) -> std::io::Result<Option<TcpStream>> {
    let mut greeting = [0_u8; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Ok(None);
    }
    let mut methods = vec![0_u8; greeting[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x02) {
        client.write_all(&[0x05, 0xff]).await?;
        return Ok(None);
    }
    client.write_all(&[0x05, 0x02]).await?;

    let mut auth_head = [0_u8; 2];
    client.read_exact(&mut auth_head).await?;
    if auth_head[0] != 0x01 || auth_head[1] == 0 {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(None);
    }
    let mut username = vec![0_u8; auth_head[1] as usize];
    client.read_exact(&mut username).await?;
    let password_len = client.read_u8().await?;
    if password_len == 0 {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(None);
    }
    let mut password = vec![0_u8; password_len as usize];
    client.read_exact(&mut password).await?;
    let valid = credential.socks_matches(&username, &password);
    username.fill(0);
    password.fill(0);
    if !valid {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(None);
    }
    client.write_all(&[0x01, 0x00]).await?;

    let mut request_head = [0_u8; 4];
    client.read_exact(&mut request_head).await?;
    if request_head[0] != 0x05 || request_head[2] != 0x00 {
        send_socks_failure(client, 0x01).await?;
        return Ok(None);
    }
    if request_head[1] != 0x01 {
        send_socks_failure(client, 0x07).await?;
        return Ok(None);
    }

    // Preserve the wire representation for upstream proxies. In direct mode,
    // DNS is resolved here, on this machine, rather than on the remote host.
    let mut target = Vec::with_capacity(260);
    target.extend_from_slice(&request_head);
    match request_head[3] {
        0x01 => read_append(client, &mut target, 4 + 2).await?,
        0x04 => read_append(client, &mut target, 16 + 2).await?,
        0x03 => {
            let length = client.read_u8().await?;
            if length == 0 {
                send_socks_failure(client, 0x08).await?;
                return Ok(None);
            }
            target.push(length);
            read_append(client, &mut target, length as usize + 2).await?;
        }
        _ => {
            send_socks_failure(client, 0x08).await?;
            return Ok(None);
        }
    }

    let Some(upstream_addr) = upstream_addr else {
        return connect_socks_destination(client, &target).await;
    };
    let mut upstream = match TcpStream::connect(upstream_addr).await {
        Ok(stream) => stream,
        Err(_) => {
            send_socks_failure(client, 0x01).await?;
            return Ok(None);
        }
    };
    if upstream.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
        return report_socks_upstream_failure(client).await;
    }
    let mut upstream_method = [0_u8; 2];
    if upstream.read_exact(&mut upstream_method).await.is_err() {
        return report_socks_upstream_failure(client).await;
    }
    if upstream_method != [0x05, 0x00] {
        return report_socks_upstream_failure(client).await;
    }
    if upstream.write_all(&target).await.is_err() {
        return report_socks_upstream_failure(client).await;
    }

    let response = match read_socks_response(&mut upstream).await {
        Ok(response) => response,
        Err(_) => return report_socks_upstream_failure(client).await,
    };
    let succeeded = response.get(1) == Some(&0x00);
    client.write_all(&response).await?;
    if succeeded {
        Ok(Some(upstream))
    } else {
        Ok(None)
    }
}

async fn connect_socks_destination(
    client: &mut TcpStream,
    target: &[u8],
) -> std::io::Result<Option<TcpStream>> {
    let host = match target[3] {
        0x01 => Ipv4Addr::new(target[4], target[5], target[6], target[7]).to_string(),
        0x04 => {
            let octets: [u8; 16] = target[4..20].try_into().expect("validated IPv6 target");
            Ipv6Addr::from(octets).to_string()
        }
        0x03 => match std::str::from_utf8(&target[5..target.len() - 2]) {
            Ok(host) if !host.contains('\0') => host.to_owned(),
            _ => {
                send_socks_failure(client, 0x08).await?;
                return Ok(None);
            }
        },
        _ => unreachable!("validated SOCKS5 address type"),
    };
    let port = u16::from_be_bytes([target[target.len() - 2], target[target.len() - 1]]);
    if port == 0 {
        send_socks_failure(client, 0x01).await?;
        return Ok(None);
    }
    match connect_destination(&host, port).await {
        Ok(stream) => {
            let bound = stream.local_addr()?;
            let mut response = vec![5, 0, 0];
            match bound.ip() {
                IpAddr::V4(ip) => {
                    response.push(1);
                    response.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    response.push(4);
                    response.extend_from_slice(&ip.octets());
                }
            }
            response.extend_from_slice(&bound.port().to_be_bytes());
            client.write_all(&response).await?;
            Ok(Some(stream))
        }
        Err(error) => {
            let reply = match error.kind() {
                std::io::ErrorKind::ConnectionRefused => 0x05,
                std::io::ErrorKind::TimedOut => 0x06,
                _ => 0x04,
            };
            send_socks_failure(client, reply).await?;
            Ok(None)
        }
    }
}

async fn report_socks_upstream_failure(
    client: &mut TcpStream,
) -> std::io::Result<Option<TcpStream>> {
    send_socks_failure(client, 0x01).await?;
    Ok(None)
}

async fn read_append(
    stream: &mut TcpStream,
    destination: &mut Vec<u8>,
    length: usize,
) -> std::io::Result<()> {
    let old_len = destination.len();
    destination.resize(old_len + length, 0);
    stream.read_exact(&mut destination[old_len..]).await?;
    Ok(())
}

async fn read_socks_response(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut response = vec![0_u8; 4];
    stream.read_exact(&mut response).await?;
    if response[0] != 0x05 || response[2] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid SOCKS5 upstream response",
        ));
    }
    match response[3] {
        0x01 => read_append(stream, &mut response, 4 + 2).await?,
        0x04 => read_append(stream, &mut response, 16 + 2).await?,
        0x03 => {
            let length = stream.read_u8().await?;
            response.push(length);
            read_append(stream, &mut response, length as usize + 2).await?;
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid SOCKS5 upstream address type",
            ));
        }
    }
    Ok(response)
}

async fn send_socks_failure(stream: &mut TcpStream, reply: u8) -> std::io::Result<()> {
    stream
        .write_all(&[0x05, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}
