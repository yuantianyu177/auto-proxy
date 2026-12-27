//! Real, opt-in development integration test for an explicit SSH destination.
//!
//! This test never executes a remote command and does not install or modify
//! anything remotely. Both SSH processes use `-N -T`; their remote listeners
//! disappear with the connections. All proxy and origin behavior is provided
//! by temporary listeners on this machine, so `direct` needs no Internet or
//! DNS access.

#[path = "common/cli.rs"]
mod cli_fixture;
mod common;

use std::{net::SocketAddr, time::Duration};

use auto_proxy::{
    gateway::{GatewayCredential, start_gateway},
    model::ProxyProtocol,
    ssh::{SshMaster, system_ssh_executable},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Child,
    sync::{mpsc, oneshot},
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use common::{
    choose_local_ports, distinct_high_ports, key_target_from_env, spawn_local_forward,
    wait_for_local_forward,
};

const RUN_ENV: &str = "AP_RUN_DIRECT_SSH_DEV_TEST";
const HOST_ENV: &str = "AP_DIRECT_SSH_DEV_HOST";
const PORT_ENV: &str = "AP_DIRECT_SSH_DEV_PORT";
const USER_ENV: &str = "AP_DIRECT_SSH_DEV_USER";
const IDENTITY_ENV: &str = "AP_DIRECT_SSH_DEV_IDENTITY_FILE";
const KNOWN_HOSTS_ENV: &str = "AP_DIRECT_SSH_DEV_KNOWN_HOSTS";

/// Run explicitly with:
///
/// `AP_RUN_DIRECT_SSH_DEV_TEST=1 cargo test --test direct_ssh_dev -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires explicit direct SSH destination variables"]
async fn direct_ssh_reverse_forward_protocols_and_reconnect() {
    if std::env::var(RUN_ENV).as_deref() != Ok("1") {
        eprintln!("skipped: set {RUN_ENV}=1 to authorize the real direct SSH test");
        return;
    }

    let target = key_target_from_env(HOST_ENV, PORT_ENV, USER_ENV, KNOWN_HOSTS_ENV, IDENTITY_ENV);
    let ssh_executable = system_ssh_executable().expect("trusted system OpenSSH is unavailable");

    let (http_upstream, mut observed_http, http_mock_task) = spawn_mock_http_proxy().await;
    let (socks_upstream, observed_socks, socks_mock_task) = spawn_mock_socks_proxy().await;
    let proxy_token = random_proxy_token();
    let credential = GatewayCredential::new("ap", &proxy_token);
    let http_gateway = start_gateway(
        ProxyProtocol::Http,
        http_upstream,
        credential.clone(),
        CancellationToken::new(),
    )
    .await
    .expect("failed to start local HTTP authentication gateway");
    let socks_gateway = start_gateway(
        ProxyProtocol::Socks5,
        socks_upstream,
        credential,
        CancellationToken::new(),
    )
    .await
    .expect("failed to start local SOCKS5 authentication gateway");

    let (http_remote_port, socks_remote_port) = distinct_high_ports();
    let temporary = tempfile::tempdir_in("/tmp").expect("failed to create private temp directory");
    let options = target.options(
        temporary.path().join("master.sock"),
        [
            (http_remote_port, http_gateway.listen_addr),
            (socks_remote_port, socks_gateway.listen_addr),
        ],
    );
    let master = SshMaster::start(options.clone())
        .await
        .expect("failed to establish direct reverse forwards");

    // The second explicit SSH connection only exposes the two remote loopback
    // listeners back to this test.
    let local_ports = choose_local_ports(2).await;
    let (http_local_port, socks_local_port) = (local_ports[0], local_ports[1]);
    let mut local_forward = spawn_local_forward(
        &ssh_executable,
        &target,
        &[
            (http_local_port, http_remote_port),
            (socks_local_port, socks_remote_port),
        ],
    );
    let wrong_authorization = BASE64.encode("ap:definitely-wrong");
    let bad_request = format!(
        "GET http://direct-test.invalid/rejected HTTP/1.1\r\nHost: direct-test.invalid\r\nProxy-Authorization: Basic {wrong_authorization}\r\nConnection: close\r\n\r\n"
    );
    // A freshly started `ssh -L` can bind its local listener just before its
    // transport is ready to open channels. Retry only this readiness probe so
    // a transient reset does not make the opt-in real-host test flaky.
    let bad_response =
        wait_for_http_gateway(&mut local_forward, http_local_port, &bad_request).await;
    assert!(bad_response.starts_with(b"HTTP/1.1 407"));
    assert!(
        timeout(Duration::from_millis(300), observed_http.recv())
            .await
            .is_err(),
        "wrong proxy credentials reached the local proxy"
    );

    let authorization = BASE64.encode(format!("ap:{proxy_token}"));
    let response = send_http_request(
        &mut local_forward,
        http_local_port,
        &format!(
            "GET http://direct-test.invalid/check HTTP/1.1\r\nHost: direct-test.invalid\r\nProxy-Authorization: Basic {authorization}\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(response.ends_with(b"direct-ok"));
    let observed = recv_http_observation(&mut observed_http).await;
    assert!(observed.starts_with("GET http://direct-test.invalid/check HTTP/1.1\r\n"));
    assert!(
        !observed
            .to_ascii_lowercase()
            .contains("proxy-authorization")
    );
    assert!(!observed.to_ascii_lowercase().contains("proxy-connection"));

    exercise_http_connect(
        &mut local_forward,
        http_local_port,
        &authorization,
        &mut observed_http,
    )
    .await;
    exercise_socks_domain(
        &mut local_forward,
        socks_local_port,
        &proxy_token,
        observed_socks,
    )
    .await;

    // Closing the master must release the remote listeners. The independent
    // local-forward SSH remains alive, allowing us to prove that a new channel
    // can no longer reach the HTTP gateway.
    master.shutdown().await.expect("failed to stop SSH master");
    assert_reverse_forward_gone(&mut local_forward, http_local_port, &authorization).await;

    // Reusing the exact same fixed ports proves cleanup, and the request proves
    // that a full profile-style reconnect restores forwarding.
    let reconnected = SshMaster::start(options)
        .await
        .expect("failed to restore the same direct reverse forwards");
    // The long-lived `-L` probe connection may observe the remote listener's
    // teardown/rebind slightly after the new ControlMaster reports success.
    // Re-establish end-to-end readiness with a request that cannot reach the
    // upstream proxy before asserting the successful request below.
    let readiness = wait_for_http_gateway(&mut local_forward, http_local_port, &bad_request).await;
    assert!(readiness.starts_with(b"HTTP/1.1 407"));
    let response = send_http_request(
        &mut local_forward,
        http_local_port,
        &format!(
            "GET http://direct-test.invalid/reconnected HTTP/1.1\r\nHost: direct-test.invalid\r\nProxy-Authorization: Basic {authorization}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(response.ends_with(b"direct-ok"));
    let observed = recv_http_observation(&mut observed_http).await;
    assert!(observed.starts_with("GET http://direct-test.invalid/reconnected HTTP/1.1\r\n"));

    reconnected
        .shutdown()
        .await
        .expect("failed to stop reconnected SSH master");
    assert_reverse_forward_gone(&mut local_forward, http_local_port, &authorization).await;

    // Prefer orderly cleanup. All handles also have exceptional-path cleanup:
    // Child.kill_on_drop, SshMaster::drop, and RunningGateway::drop.
    let _ = local_forward.start_kill();
    let _ = timeout(Duration::from_secs(5), local_forward.wait()).await;
    http_gateway.shutdown().await;
    socks_gateway.shutdown().await;
    http_mock_task.abort();
    socks_mock_task.abort();
}

#[tokio::test]
#[ignore = "requires explicit direct SSH destination variables"]
async fn cli_lifecycle_keeps_snapshots_reconnects_and_rotates_credentials_on_restart() {
    use auto_proxy::{
        model::{Config, ConnectionConfig, ProxyMapping, SshConfig},
        supervisor::{self, ConnectionPhase},
    };
    use std::collections::BTreeMap;

    if std::env::var(RUN_ENV).as_deref() != Ok("1") {
        eprintln!("skipped: set {RUN_ENV}=1 to authorize the real direct SSH test");
        return;
    }
    let target = key_target_from_env(HOST_ENV, PORT_ENV, USER_ENV, KNOWN_HOSTS_ENV, IDENTITY_ENV);
    let cli = cli_fixture::CliSandbox::new();
    let paths = &cli.paths;
    paths.ensure_known_hosts().unwrap();
    std::fs::copy(&target.target.known_hosts, &paths.known_hosts_file).unwrap();
    let (first_port, second_port) = distinct_high_ports();
    let mut config = Config {
        version: 2,
        connections: BTreeMap::from([(
            "dev".to_owned(),
            ConnectionConfig {
                ssh: SshConfig {
                    host: target.target.host.clone(),
                    port: target.target.port,
                    user: target.target.user.clone(),
                    connect_timeout_seconds: 10,
                    identity_file: Some(target.identity_file.clone()),
                },
                proxies: vec![ProxyMapping {
                    protocol: ProxyProtocol::Mixed,
                    local: None,
                    remote_port: first_port,
                }],
            },
        )]),
    };
    cli.write_config(&toml::to_string(&config).unwrap());
    std::thread::scope(|scope| {
        let first = scope.spawn(|| cli.success(["dev"]));
        let second = scope.spawn(|| cli.success(["dev"]));
        let first = first.join().unwrap();
        let second = second.join().unwrap();
        for output in [&first, &second] {
            assert!(matches!(
                output.lines().next(),
                Some("# Connected: dev" | "# Connection dev is connected.")
            ));
            assert_eq!(
                output
                    .lines()
                    .filter(|line| line.starts_with("export "))
                    .count(),
                3
            );
        }
        // Avoid printing either set of credentials on failure.
        let exports = |text: &str| {
            text.lines()
                .filter(|line| line.starts_with("export "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert!(exports(&first) == exports(&second));
    });
    let first = supervisor::environment_one("dev", paths)
        .await
        .unwrap()
        .unwrap();
    cli.success(["dev"]);
    let repeated = supervisor::environment_one("dev", paths)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first.description.instance_id,
        repeated.description.instance_id
    );
    assert!(first.environment[0].variables[0].value == repeated.environment[0].variables[0].value);

    let (origin, mut observations, origin_task) = spawn_mock_http_proxy().await;
    let ports = choose_local_ports(2).await;
    let mut forward = spawn_local_forward(
        &system_ssh_executable().unwrap(),
        &target,
        &[(ports[0], first_port), (ports[1], second_port)],
    );
    let _ = wait_for_local_forward(&mut forward, ports[0]).await;
    let token = |result: &supervisor::StartResult| {
        let url = &result.environment[0].variables[0].value;
        let password = url
            .strip_prefix("http://ap:")
            .unwrap()
            .split('@')
            .next()
            .unwrap();
        BASE64.encode(format!("ap:{password}"))
    };
    let request = |auth: &str| {
        format!(
            "GET http://localhost:{}/check HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n",
            origin.port()
        )
    };
    let first_auth = token(&first);
    let response = wait_for_http_gateway(&mut forward, ports[0], &request(&first_auth)).await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(
        recv_http_observation(&mut observations)
            .await
            .starts_with("GET /check HTTP/1.1")
    );

    // Failed restarts validate configuration before touching active connections.
    cli.write_config("version = 0\n");
    cli.success(["dev"]);
    assert!(
        cli.failure(["dev", "-r"])
            .contains("AP_CONFIG_VERSION_UNSUPPORTED")
    );
    assert_eq!(
        supervisor::describe_one("dev", paths)
            .await
            .unwrap()
            .unwrap()
            .instance_id,
        first.description.instance_id
    );

    // Automatic reconnection must keep both the snapshot and credential.
    let old_pid = first.description.ssh_pid.unwrap();
    assert_eq!(unsafe { libc::kill(old_pid as i32, libc::SIGKILL) }, 0);
    let recovered = timeout(Duration::from_secs(25), async {
        loop {
            let current = supervisor::environment_one("dev", paths)
                .await
                .unwrap()
                .unwrap();
            if current.description.phase == ConnectionPhase::Connected
                && current.description.ssh_pid != Some(old_pid)
            {
                break current;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("key connection did not reconnect");
    assert_eq!(
        recovered.description.instance_id,
        first.description.instance_id
    );
    assert!(
        token(&recovered) == first_auth,
        "automatic reconnection rotated credentials"
    );

    config.connections.get_mut("dev").unwrap().proxies[0].remote_port = second_port;
    cli.write_config(&toml::to_string(&config).unwrap());
    cli.success(["dev", "-r"]);
    let restarted = supervisor::environment_one("dev", paths)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        restarted.description.instance_id,
        first.description.instance_id
    );
    let new_auth = token(&restarted);
    assert!(
        new_auth != first_auth,
        "explicit restart did not rotate credentials"
    );
    assert_eq!(restarted.environment[0].remote_port, second_port);
    let response = wait_for_http_gateway(&mut forward, ports[1], &request(&new_auth)).await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(
        recv_http_observation(&mut observations)
            .await
            .starts_with("GET /check HTTP/1.1")
    );
    assert_reverse_forward_gone(&mut forward, ports[0], &first_auth).await;

    cli.success(["-l"]);
    cli.success(["-r"]);
    let global_restart = supervisor::environment_one("dev", paths)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        global_restart.description.instance_id,
        restarted.description.instance_id
    );
    assert!(token(&global_restart) != new_auth);
    cli.success(["-c"]);
    assert!(
        supervisor::describe_one("dev", paths)
            .await
            .unwrap()
            .is_none()
    );
    assert_reverse_forward_gone(&mut forward, ports[1], &new_auth).await;

    let mut foreground = tokio::process::Command::from(cli.command(["dev", "-f"]))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    timeout(Duration::from_secs(25), async {
        loop {
            assert!(
                foreground.try_wait().unwrap().is_none(),
                "foreground exited before readiness"
            );
            if supervisor::describe_one("dev", paths)
                .await
                .unwrap()
                .is_some_and(|description| description.phase == ConnectionPhase::Connected)
            {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("foreground did not become ready");
    assert!(supervisor::close_one("dev", paths).await.unwrap());
    assert!(
        timeout(Duration::from_secs(5), foreground.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let _ = forward.start_kill();
    let _ = timeout(Duration::from_secs(5), forward.wait()).await;
    origin_task.abort();
}

async fn spawn_mock_http_proxy() -> (
    SocketAddr,
    mpsc::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind mock HTTP proxy");
    let address = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("mock HTTP accept failed");
            let tx = tx.clone();
            tokio::spawn(async move {
                handle_mock_http_connection(stream, tx).await;
            });
        }
    });
    (address, rx, task)
}

async fn handle_mock_http_connection(mut stream: TcpStream, observed: mpsc::Sender<Vec<u8>>) {
    let request = read_headers(&mut stream).await;
    let is_connect = request.starts_with(b"CONNECT ");
    observed
        .send(request)
        .await
        .expect("HTTP observation receiver closed");
    if is_connect {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .expect("mock CONNECT response failed");
        let mut payload = [0_u8; 4];
        stream
            .read_exact(&mut payload)
            .await
            .expect("mock CONNECT payload read failed");
        stream
            .write_all(&payload)
            .await
            .expect("mock CONNECT payload write failed");
    } else {
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndirect-ok",
            )
            .await
            .expect("mock HTTP response failed");
    }
}

async fn spawn_mock_socks_proxy() -> (
    SocketAddr,
    oneshot::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind mock SOCKS5 proxy");
    let address = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("mock SOCKS accept failed");
        let mut greeting = [0_u8; 3];
        stream
            .read_exact(&mut greeting)
            .await
            .expect("mock SOCKS greeting read failed");
        assert_eq!(greeting, [5, 1, 0]);
        stream
            .write_all(&[5, 0])
            .await
            .expect("mock SOCKS greeting response failed");

        let mut head = [0_u8; 5];
        stream
            .read_exact(&mut head)
            .await
            .expect("mock SOCKS request head failed");
        assert_eq!(&head[..4], &[5, 1, 0, 3]);
        let mut tail = vec![0_u8; head[4] as usize + 2];
        stream
            .read_exact(&mut tail)
            .await
            .expect("mock SOCKS request tail failed");
        let mut request = head.to_vec();
        request.extend_from_slice(&tail);
        tx.send(request).ok();
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x20, 0x00])
            .await
            .expect("mock SOCKS CONNECT response failed");
        let mut payload = [0_u8; 4];
        stream
            .read_exact(&mut payload)
            .await
            .expect("mock SOCKS payload read failed");
        stream
            .write_all(&payload)
            .await
            .expect("mock SOCKS payload write failed");
    });
    (address, rx, task)
}

async fn exercise_http_connect(
    local_forward: &mut Child,
    local_port: u16,
    authorization: &str,
    observed_http: &mut mpsc::Receiver<Vec<u8>>,
) {
    let mut client = connect_local(local_forward, local_port).await;
    client
        .write_all(
            format!(
                "CONNECT target-without-remote-dns.invalid:443 HTTP/1.1\r\nHost: target-without-remote-dns.invalid:443\r\nProxy-Authorization: Basic {authorization}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("failed to send CONNECT through direct loopback");
    let response = read_headers(&mut client).await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    client
        .write_all(b"ping")
        .await
        .expect("failed to send CONNECT payload");
    let mut echoed = [0_u8; 4];
    timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
        .await
        .expect("timed out waiting for CONNECT echo")
        .expect("failed to read CONNECT echo");
    assert_eq!(&echoed, b"ping");

    let observed = recv_http_observation(observed_http).await;
    assert!(observed.starts_with("CONNECT target-without-remote-dns.invalid:443 HTTP/1.1\r\n"));
    assert!(
        !observed
            .to_ascii_lowercase()
            .contains("proxy-authorization")
    );
}

async fn exercise_socks_domain(
    local_forward: &mut Child,
    local_port: u16,
    proxy_token: &str,
    observed: oneshot::Receiver<Vec<u8>>,
) {
    let mut client = connect_local(local_forward, local_port).await;
    client
        .write_all(&[5, 1, 2])
        .await
        .expect("failed to send SOCKS greeting");
    let mut two = [0_u8; 2];
    client
        .read_exact(&mut two)
        .await
        .expect("failed to read SOCKS method selection");
    assert_eq!(two, [5, 2]);

    let mut authentication = vec![1, 2, b'a', b'p', proxy_token.len() as u8];
    authentication.extend_from_slice(proxy_token.as_bytes());
    client
        .write_all(&authentication)
        .await
        .expect("failed to send SOCKS authentication");
    client
        .read_exact(&mut two)
        .await
        .expect("failed to read SOCKS authentication response");
    assert_eq!(two, [1, 0]);

    let domain = b"only-local-proxy-resolves.invalid";
    let mut request = vec![5, 1, 0, 3, domain.len() as u8];
    request.extend_from_slice(domain);
    request.extend_from_slice(&443_u16.to_be_bytes());
    client
        .write_all(&request)
        .await
        .expect("failed to send SOCKS domain request");
    let mut response = [0_u8; 10];
    timeout(Duration::from_secs(10), client.read_exact(&mut response))
        .await
        .expect("timed out waiting for SOCKS response")
        .expect("failed to read SOCKS response");
    assert_eq!(&response[..2], &[5, 0]);
    client
        .write_all(b"echo")
        .await
        .expect("failed to send SOCKS payload");
    let mut echoed = [0_u8; 4];
    client
        .read_exact(&mut echoed)
        .await
        .expect("failed to read SOCKS echo");
    assert_eq!(&echoed, b"echo");

    let observed = timeout(Duration::from_secs(5), observed)
        .await
        .expect("mock SOCKS proxy did not receive the request")
        .expect("mock SOCKS observation channel closed");
    assert_eq!(
        observed, request,
        "SOCKS domain was not preserved byte-for-byte"
    );
}

async fn send_http_request(local_forward: &mut Child, port: u16, request: &str) -> Vec<u8> {
    let mut client = connect_local(local_forward, port).await;
    send_http_request_on(&mut client, request).await
}

async fn send_http_request_on(client: &mut TcpStream, request: &str) -> Vec<u8> {
    try_send_http_request_on(client, request)
        .await
        .unwrap_or_else(|error| panic!("failed to read proxied HTTP response: {error}"))
}

async fn try_send_http_request_on(
    client: &mut TcpStream,
    request: &str,
) -> std::io::Result<Vec<u8>> {
    client.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    let read = timeout(Duration::from_secs(10), client.read_to_end(&mut response))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP response timeout"))?;
    if let Err(error) = read
        && !(error.kind() == std::io::ErrorKind::ConnectionReset
            && complete_http_response(&response))
    {
        return Err(std::io::Error::new(
            error.kind(),
            format!(
                "{error}; received {} bytes before reset (complete={})",
                response.len(),
                complete_http_response(&response)
            ),
        ));
    }
    Ok(response)
}

fn complete_http_response(response: &[u8]) -> bool {
    let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let body_start = header_end + 4;
    let headers = String::from_utf8_lossy(&response[..body_start]).to_ascii_lowercase();
    let content_length = headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    response.len() >= body_start + content_length
}

async fn recv_http_observation(receiver: &mut mpsc::Receiver<Vec<u8>>) -> String {
    let observed = timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("mock HTTP proxy did not receive the request")
        .expect("mock HTTP observation channel closed");
    String::from_utf8(observed).expect("mock HTTP request was not UTF-8")
}

async fn assert_reverse_forward_gone(local_forward: &mut Child, port: u16, authorization: &str) {
    assert!(
        local_forward
            .try_wait()
            .expect("failed to inspect local SSH")
            .is_none(),
        "independent local-forward SSH exited unexpectedly"
    );
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("local-forward listener disappeared unexpectedly");
    let request = format!(
        "GET http://direct-test.invalid/must-be-gone HTTP/1.1\r\nHost: direct-test.invalid\r\nProxy-Authorization: Basic {authorization}\r\nConnection: close\r\n\r\n"
    );
    if client.write_all(request.as_bytes()).await.is_err() {
        return;
    }
    let mut one = [0_u8; 1];
    match timeout(Duration::from_secs(3), client.read(&mut one)).await {
        Ok(Ok(0) | Err(_)) => {}
        Ok(Ok(_)) => panic!("remote reverse-forward listener survived SSH master shutdown"),
        Err(_) => panic!("remote reverse-forward cleanup probe did not terminate"),
    }
}

async fn read_headers(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut byte = [0_u8; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        timeout(Duration::from_secs(10), stream.read_exact(&mut byte))
            .await
            .expect("mock proxy header timeout")
            .expect("mock proxy header read failed");
        bytes.push(byte[0]);
        assert!(bytes.len() <= 32 * 1024, "mock proxy header too large");
    }
    bytes
}

fn random_proxy_token() -> String {
    let mut random = [0_u8; 32];
    getrandom::fill(&mut random).expect("OS randomness unavailable");
    let token = URL_SAFE_NO_PAD.encode(random);
    random.fill(0);
    token
}

async fn connect_local(child: &mut Child, port: u16) -> TcpStream {
    if let Some(status) = child.try_wait().expect("failed to inspect local SSH") {
        panic!("direct local-forward SSH exited unexpectedly: {status}");
    }
    timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("timed out connecting to local SSH forward")
    .expect("failed to connect to local SSH forward")
}

async fn wait_for_http_gateway(child: &mut Child, port: u16, request: &str) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut stream = wait_for_local_forward(child, port).await;
        match try_send_http_request_on(&mut stream, request).await {
            Ok(response) if complete_http_response(&response) => return response,
            Ok(_) | Err(_) if Instant::now() < deadline => {
                sleep(Duration::from_millis(100)).await;
            }
            Ok(response) => panic!(
                "local SSH forward became reachable but returned an incomplete HTTP response ({} bytes)",
                response.len()
            ),
            Err(error) => panic!("local SSH forward did not become usable: {error}"),
        }
    }
}
