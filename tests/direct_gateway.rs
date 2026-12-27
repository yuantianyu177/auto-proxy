use std::{net::SocketAddr, time::Duration};

use auto_proxy::{
    doctor::check_local_proxy,
    gateway::{RunningGateway, start_mapping_gateway},
    model::{ProxyMapping, ProxyProtocol},
    secrets::ProxyCredential,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const LIMIT: Duration = Duration::from_secs(3);

async fn direct_gateway(protocol: ProxyProtocol) -> (RunningGateway, ProxyCredential) {
    let mapping = ProxyMapping {
        protocol,
        local: None,
        remote_port: 17890,
    };
    mapping.validate().unwrap();
    // Diagnostics must not require an upstream listener in direct mode.
    check_local_proxy(&mapping).await.unwrap();
    let credential = ProxyCredential::generate().unwrap();
    let gateway = start_mapping_gateway(&mapping, &credential, CancellationToken::new())
        .await
        .unwrap();
    (gateway, credential)
}

fn authorization(credential: &ProxyCredential) -> String {
    BASE64.encode(format!(
        "{}:{}",
        credential.username(),
        credential.password()
    ))
}

async fn headers(stream: &mut TcpStream) -> String {
    timeout(LIMIT, async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 32768);
        }
        String::from_utf8(bytes).unwrap()
    })
    .await
    .unwrap()
}

async fn assert_closed(stream: &mut TcpStream) {
    let result = timeout(LIMIT, stream.read(&mut [0])).await.unwrap();
    assert!(matches!(result, Ok(0) | Err(_)));
}

#[tokio::test]
async fn direct_http_forwards_body_and_local_dns_without_proxy_credentials() {
    for protocol in [ProxyProtocol::Http, ProxyProtocol::Mixed] {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let request = headers(&mut stream).await;
            assert!(request.starts_with("POST /path?q=1 HTTP/1.1\r\n"));
            let request = request.to_ascii_lowercase();
            assert!(request.contains(&format!("host: localhost:{port}\r\n")));
            assert!(!request.contains("proxy-authorization"));
            assert!(!request.contains("proxy-connection"));
            assert!(!request.contains("x-remove"));
            let mut body = [0; 4];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"data");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await
                .unwrap();
        });
        let (gateway, credential) = direct_gateway(protocol).await;
        let mut client = TcpStream::connect(gateway.listen_addr).await.unwrap();
        client.write_all(format!(
            "POST http://localhost:{port}/path?q=1 HTTP/1.1\r\nHost: wrong.invalid\r\nProxy-Authorization: Basic {}\r\nProxy-Connection: close\r\nConnection: x-remove\r\nX-Remove: secret\r\nContent-Length: 4\r\n\r\ndata", authorization(&credential)
        ).as_bytes()).await.unwrap();
        assert!(headers(&mut client).await.starts_with("HTTP/1.1 200"));
        let mut body = [0; 2];
        timeout(LIMIT, client.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&body, b"OK");
        // Keep-alive must still authenticate each subsequent request.
        client
            .write_all(
                format!("GET http://localhost:{port}/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        assert!(headers(&mut client).await.starts_with("HTTP/1.1 407"));
        timeout(LIMIT, peer).await.unwrap().unwrap();
        gateway.shutdown().await;
    }
}

#[tokio::test]
async fn direct_connect_tunnels_bytes_and_shutdown_closes_both_sides() {
    for protocol in [ProxyProtocol::Http, ProxyProtocol::Mixed] {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let (gateway, credential) = direct_gateway(protocol).await;
        let mut client = TcpStream::connect(gateway.listen_addr).await.unwrap();
        client.write_all(format!(
            "CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\nProxy-Authorization: Basic {}\r\n\r\nclient hello", authorization(&credential)
        ).as_bytes()).await.unwrap();
        assert!(headers(&mut client).await.starts_with("HTTP/1.1 200"));
        let (mut destination, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
        // Early tunnel data must be retained by Hyper's upgrade handling.
        let mut request = [0; 12];
        timeout(LIMIT, destination.read_exact(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&request, b"client hello");
        destination.write_all(b"server hello").await.unwrap();
        let mut response = [0; 12];
        timeout(LIMIT, client.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response, b"server hello");
        gateway.shutdown().await;
        assert_closed(&mut client).await;
        assert_closed(&mut destination).await;
    }
}

async fn socks_login(address: SocketAddr, credential: &ProxyCredential) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(&[5, 1, 2]).await.unwrap();
    let mut response = [0; 2];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [5, 2]);
    let mut auth = vec![1, credential.username().len() as u8];
    auth.extend_from_slice(credential.username().as_bytes());
    auth.push(credential.password().len() as u8);
    auth.extend_from_slice(credential.password().as_bytes());
    stream.write_all(&auth).await.unwrap();
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [1, 0]);
    stream
}

#[tokio::test]
async fn direct_socks_supports_ipv4_ipv6_local_dns_and_half_close() {
    for protocol in [ProxyProtocol::Socks5, ProxyProtocol::Mixed] {
        let (gateway, credential) = direct_gateway(protocol).await;
        for kind in [1, 3, 4] {
            let origin = TcpListener::bind(if kind == 4 { "[::1]:0" } else { "127.0.0.1:0" })
                .await
                .unwrap();
            let port = origin.local_addr().unwrap().port();
            let peer = tokio::spawn(async move {
                let (mut stream, _) = origin.accept().await.unwrap();
                let mut body = Vec::new();
                timeout(LIMIT, stream.read_to_end(&mut body))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(body, b"half-close");
                stream.write_all(&body).await.unwrap();
            });
            let mut client = socks_login(gateway.listen_addr, &credential).await;
            let mut request = vec![5, 1, 0, kind];
            match kind {
                1 => request.extend_from_slice(&[127, 0, 0, 1]),
                3 => {
                    request.push(9);
                    request.extend_from_slice(b"localhost");
                }
                4 => request.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets()),
                _ => unreachable!(),
            }
            request.extend_from_slice(&port.to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut response = [0; 4];
            timeout(LIMIT, client.read_exact(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&response[..3], &[5, 0, 0]);
            let mut bound = vec![0; if response[3] == 4 { 18 } else { 6 }];
            client.read_exact(&mut bound).await.unwrap();
            client.write_all(b"half-close").await.unwrap();
            client.shutdown().await.unwrap();
            let mut echo = Vec::new();
            timeout(LIMIT, client.read_to_end(&mut echo))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echo, b"half-close");
            timeout(LIMIT, peer).await.unwrap().unwrap();
        }
        gateway.shutdown().await;
    }
}

#[tokio::test]
async fn direct_mode_rejects_unauthenticated_requests_and_reports_failed_destinations() {
    let (gateway, credential) = direct_gateway(ProxyProtocol::Mixed).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    for auth in [
        String::new(),
        "Proxy-Authorization: Basic d3Jvbmc6d3Jvbmc=\r\n".to_owned(),
    ] {
        let mut client = TcpStream::connect(gateway.listen_addr).await.unwrap();
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        assert!(headers(&mut client).await.starts_with("HTTP/1.1 407"));
    }
    let mut client = TcpStream::connect(gateway.listen_addr).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 255]);
    let mut client = TcpStream::connect(gateway.listen_addr).await.unwrap();
    client.write_all(&[5, 1, 2]).await.unwrap();
    client.read_exact(&mut reply).await.unwrap();
    client
        .write_all(&[1, 2, b'a', b'p', 1, b'x'])
        .await
        .unwrap();
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [1, 1]);
    assert!(
        timeout(Duration::from_millis(100), origin.accept())
            .await
            .is_err()
    );
    drop(origin);

    for target in [
        format!("CONNECT 127.0.0.1:{port}"),
        format!("GET http://127.0.0.1:{port}/"),
    ] {
        let mut client = TcpStream::connect(gateway.listen_addr).await.unwrap();
        client
            .write_all(
                format!(
                    "{target} HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: Basic {}\r\n\r\n",
                    authorization(&credential)
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert!(headers(&mut client).await.starts_with("HTTP/1.1 502"));
    }
    let mut client = socks_login(gateway.listen_addr, &credential).await;
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&port.to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut response = [0; 10];
    timeout(LIMIT, client.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response[..2], &[5, 5]);
    gateway.shutdown().await;
}
