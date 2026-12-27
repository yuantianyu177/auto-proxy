use super::client::send_request_to_path;
use super::ipc::*;
use super::retry::supports_automatic_reconnect;
use super::*;
use crate::gateway::GatewayGroup;
use crate::model::{ProxyMapping, ProxyProtocol, ResolvedSshConfig};
use crate::presentation::environment_blocks;
use crate::secrets::ProxyCredential;
use crate::ssh::SshOptions;
use std::{fs, os::unix::fs::PermissionsExt};
use std::{path::PathBuf, sync::Arc};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
};
use tokio::{sync::RwLock, time::timeout};
use zeroize::Zeroizing;

fn paths(temp: &TempDir) -> AppPaths {
    let runtime = temp.path().join("runtime");
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    AppPaths::from_xdg_dirs(
        temp.path().join("config"),
        temp.path().join("state"),
        runtime,
    )
    .unwrap()
}

fn short_temp() -> TempDir {
    // macOS test sandboxes may deny Unix-domain sockets in the system
    // temporary directory even when ordinary files are allowed there.
    // The repository path is short enough to retain sockaddr_un headroom.
    tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap()
}

fn snapshot() -> ResolvedConnection {
    ResolvedConnection {
        name: "dev".into(),
        ssh: ResolvedSshConfig {
            host: "server.example".into(),
            port: 22,
            user: "alice".into(),
            connect_timeout_seconds: 15,
            auth: ResolvedSshAuth::Password,
        },
        proxies: vec![ProxyMapping {
            protocol: ProxyProtocol::Mixed,
            local: Some("127.0.0.1:7890".parse().unwrap()),
            remote_port: 17890,
        }],
    }
}

fn shared(secret: &str) -> Arc<SharedSupervisor> {
    shared_named("dev", secret)
}

fn shared_named(name: &str, secret: &str) -> Arc<SharedSupervisor> {
    let snapshot = snapshot();
    let credential = ProxyCredential::from_parts("ap", secret);
    Arc::new(SharedSupervisor {
        name: name.into(),
        instance_id: Uuid::new_v4(),
        state: RwLock::new(RuntimeState::Connected(Some(123))),
        proxy_count: 1,
        environment: environment_blocks(&snapshot, &credential),
        cancel: CancellationToken::new(),
    })
}

#[test]
fn connection_socket_key_is_stable_and_name_free() {
    let first = connection_key("dev");
    assert_eq!(first, connection_key("dev"));
    assert_ne!(first, connection_key("prod"));
    assert!(!first.contains("dev"));
    assert_eq!(first.len(), 32);
}

#[test]
fn password_auth_requires_runtime_secret() {
    let snapshot = snapshot();
    let error = validate_runtime_password(&snapshot, None).unwrap_err();
    assert_eq!(error.code(), "AP_SSH_PASSWORD_REQUIRED");

    let password = SshPassword::new("top-secret".to_owned()).unwrap();
    validate_runtime_password(&snapshot, Some(&password)).unwrap();
}

#[test]
fn only_key_authentication_can_reconnect_without_user_input() {
    assert!(!supports_automatic_reconnect(&ResolvedSshAuth::Password));
    assert!(supports_automatic_reconnect(&ResolvedSshAuth::Key {
        identity_file: PathBuf::from("/keys/id_ed25519"),
    }));
}

#[tokio::test]
async fn cancelled_startup_reports_cancellation_and_releases_the_socket() {
    let temp = short_temp();
    let paths = paths(&temp);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let (ready, response) = oneshot::channel();
    let password = SshPassword::new("unused".into()).unwrap();
    supervise(snapshot(), Some(password), paths.clone(), cancel, ready)
        .await
        .unwrap();

    let Err(error) = response.await.unwrap() else {
        panic!("cancelled supervisor reported readiness");
    };
    assert_eq!(error.code, SupervisorError::CANCELLED_CODE);
    assert!(!supervisor_socket_path(&paths, "dev").exists());
    let _replacement = bind_supervisor(&paths, "dev").unwrap();
}

#[tokio::test]
async fn ssh_forwards_match_by_remote_port_independent_of_order() {
    let mut connection = snapshot();
    connection.proxies.push(ProxyMapping {
        protocol: ProxyProtocol::Http,
        local: None,
        remote_port: 1080,
    });
    let credential = ProxyCredential::generate().unwrap();
    let gateways = GatewayGroup::start(&connection.proxies, &credential, &CancellationToken::new())
        .await
        .unwrap();
    let options = |forwards: &[crate::model::RemoteForward]| {
        SshOptions::for_connection(
            &connection,
            Some(SshPassword::new("unused".into()).unwrap()),
            "/tmp/ap-known-hosts".into(),
            "/tmp/ap-control.sock".into(),
            forwards,
        )
    };
    let forwards = gateways.forwards();
    let repeated = [forwards[0].clone(), forwards[0].clone()];
    let mut mismatched = forwards.to_vec();
    mismatched[1].remote_port += 1;
    for invalid in [&forwards[..1], &repeated, &mismatched] {
        assert_eq!(
            options(invalid).unwrap_err().code(),
            "AP_GATEWAY_START_FAILED"
        );
    }
    let reversed = [forwards[1].clone(), forwards[0].clone()];
    let full = options(&reversed).unwrap();
    assert_eq!(full.startup_timeout, Duration::from_secs(25));
    assert_eq!(full.forwards, reversed);
    assert_eq!(forwards[0].remote_port, 17890);
    assert_eq!(forwards[1].remote_port, 1080);
    assert_ne!(forwards[0].local_gateway, forwards[1].local_gateway);
    gateways.shutdown().await;
    for forward in reversed {
        assert!(
            tokio::net::TcpStream::connect(forward.local_gateway)
                .await
                .is_err()
        );
    }
}

#[test]
fn wire_password_round_trips_through_startup_encoding() {
    let password = SshPassword::new("top-secret".to_owned()).unwrap();
    let wire = WirePassword::from_runtime(password);
    let encoded = Zeroizing::new(serde_json::to_vec(&wire).unwrap());
    let decoded: WirePassword = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(
        decoded.into_runtime().unwrap().copy().as_str(),
        "top-secret"
    );
}

#[tokio::test]
async fn description_is_secret_free() {
    let description = shared("top-secret").describe().await;
    let encoded = serde_json::to_string(&description).unwrap();
    assert!(!encoded.contains("top-secret"));
    assert!(!encoded.contains("http_proxy"));
    assert_eq!(description.phase, ConnectionPhase::Connected);
}

#[tokio::test]
async fn private_ipc_reuses_the_same_environment() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let socket = supervisor_socket_path(&paths, "dev");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let shared = shared("stable-secret");
    let server = tokio::spawn(serve_ipc(listener, Arc::clone(&shared)));

    let first = environment_one("dev", &paths).await.unwrap().unwrap();
    let second = environment_one("dev", &paths).await.unwrap().unwrap();
    assert_eq!(
        first.environment[0].variables[0].value,
        second.environment[0].variables[0].value
    );
    assert!(
        first.environment[0].variables[0]
            .value
            .contains("stable-secret")
    );

    shared.cancel.cancel();
    server.await.unwrap().unwrap();
    let _ = fs::remove_file(socket);
}

#[tokio::test]
async fn upgraded_client_can_list_reuse_and_close_a_v01_supervisor() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let mut binding = bind_supervisor(&paths, "dev").unwrap();
    let listener = binding.take_listener();
    let instance_id = Uuid::new_v4();
    let server = async move {
        let description = serde_json::json!({
            "name": "dev", "instance_id": instance_id, "phase": "connected", "ssh_pid": 123,
            "proxies": [{
                "remote_port": 17890, "active_connections": 1, "total_connections": 7,
                "bytes_to_upstream": 16, "bytes_to_client": 24,
                "authentication_failures": 0, "upstream_errors": 0
            }]
        });
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_json_frame(&mut stream, REQUEST_LIMIT).await.unwrap();
            let reply = match request {
                SupervisorRequest::Describe { .. } => serde_json::json!({
                    "result": "description", "description": description
                }),
                SupervisorRequest::Environment { .. } => serde_json::json!({
                    "result": "environment", "description": description,
                    "environment": shared("fixture").environment
                }),
                SupervisorRequest::Close {
                    expected_instance_id,
                    ..
                } => {
                    assert_eq!(expected_instance_id, instance_id);
                    let reply = SupervisorReply::Closing {
                        name: "dev".into(),
                        instance_id,
                    };
                    write_json_frame(&mut stream, &reply).await.unwrap();
                    break;
                }
            };
            write_json_frame(&mut stream, &reply).await.unwrap();
        }
        drop(binding);
    };
    let client = async {
        let active = list_active(&paths).await.unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].proxy_count, 1);
        assert_eq!(active[0].instance_id, instance_id);
        let current = serde_json::to_value(&active[0]).unwrap();
        assert_eq!(current["proxy_count"], 1);
        assert!(current.get("proxies").is_none());
        let existing = environment_one("dev", &paths).await.unwrap().unwrap();
        assert_eq!(existing.description, active[0]);
        assert_eq!(existing.environment.len(), 1);
        assert!(close_one("dev", &paths).await.unwrap());
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .expect("old supervisor did not shut down");
}

#[tokio::test]
async fn close_request_cancels_the_supervisor() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let socket = supervisor_socket_path(&paths, "dev");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let shared = shared("secret");
    let server = tokio::spawn(serve_ipc(listener, Arc::clone(&shared)));
    let reply = send_request_to_path(
        &socket,
        SupervisorRequest::Close {
            expected_name: "dev".into(),
            expected_instance_id: shared.instance_id,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        reply,
        Some(SupervisorReply::Closing { name, instance_id })
            if name == "dev" && instance_id == shared.instance_id
    ));
    timeout(Duration::from_secs(1), shared.cancel.cancelled())
        .await
        .unwrap();
    server.await.unwrap().unwrap();
    let _ = fs::remove_file(socket);
}

#[tokio::test]
async fn close_waits_through_a_dropped_probe_without_closing_the_replacement() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let mut binding = bind_supervisor(&paths, "dev").unwrap();
    let listener = binding.take_listener();
    let original = shared("original").describe().await;
    let replacement = shared("replacement").describe().await;
    let instance_id = original.instance_id;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_json_frame(&mut stream, REQUEST_LIMIT).await.unwrap();
        assert!(matches!(
            request,
            SupervisorRequest::Close { expected_instance_id, .. } if expected_instance_id == instance_id
        ));
        let reply = SupervisorReply::Closing {
            name: "dev".into(),
            instance_id,
        };
        write_json_frame(&mut stream, &reply).await.unwrap();
        drop(stream);

        // Shutdown can cancel a probe with unread data (reset) or after reading
        // the request but before replying (EOF).
        let (probe, _) = listener.accept().await.unwrap();
        probe.readable().await.unwrap();
        drop(probe);
        let (mut probe, _) = listener.accept().await.unwrap();
        let request = read_json_frame(&mut probe, REQUEST_LIMIT).await.unwrap();
        assert!(matches!(request, SupervisorRequest::Describe { .. }));
        drop(probe);

        let (mut probe, _) = listener.accept().await.unwrap();
        let request = read_json_frame(&mut probe, REQUEST_LIMIT).await.unwrap();
        assert!(matches!(request, SupervisorRequest::Describe { .. }));
        let reply = SupervisorReply::Description {
            description: replacement,
        };
        write_json_frame(&mut probe, &reply).await.unwrap();
    });

    timeout(Duration::from_secs(2), async {
        assert!(close_instance(&original, &paths).await.unwrap());
        server.await.unwrap();
    })
    .await
    .expect("close did not recognize the replacement supervisor");
}

#[tokio::test]
async fn closing_is_idempotent_when_a_concurrent_shutdown_drops_the_first_request() {
    for (already_described, all) in [(false, false), (true, false), (false, true)] {
        let temp = short_temp();
        let paths = paths(&temp);
        paths.ensure_runtime().unwrap();
        let mut binding = bind_supervisor(&paths, "dev").unwrap();
        let listener = binding.take_listener();
        let original = shared("original").describe().await;
        let shutdown = async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_json_frame(&mut stream, REQUEST_LIMIT).await.unwrap();
            assert!(matches!(
                (already_described, request),
                (false, SupervisorRequest::Describe { .. })
                    | (true, SupervisorRequest::Close { .. })
            ));
            drop(stream);
            drop(listener);
            sleep(Duration::from_millis(75)).await;
            drop(binding);
        };
        let close = async {
            let closed = if all {
                close_all(&paths).await.map(|count| count > 0)
            } else if already_described {
                close_instance(&original, &paths).await
            } else {
                close_one("dev", &paths).await
            };
            assert!(!closed.unwrap());
            assert!(!supervisor_socket_path(&paths, "dev").exists());
        };
        timeout(Duration::from_secs(2), async {
            tokio::join!(shutdown, close)
        })
        .await
        .expect("close did not wait for the interrupted shutdown");
    }
}

#[tokio::test]
async fn timed_out_close_or_probe_requires_evidence_of_socket_release() {
    async fn check(probe_first: bool, released: bool) {
        let temp = short_temp();
        let paths = paths(&temp);
        paths.ensure_runtime().unwrap();
        let mut binding = bind_supervisor(&paths, "dev").unwrap();
        let listener = binding.take_listener();
        let original = shared("original").describe().await;
        let client = async {
            if probe_first {
                close_one("dev", &paths).await
            } else {
                close_instance(&original, &paths).await
            }
        };
        let server = async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_json_frame(&mut stream, REQUEST_LIMIT).await.unwrap();
            assert!(matches!(
                (probe_first, request),
                (true, SupervisorRequest::Describe { .. })
                    | (false, SupervisorRequest::Close { .. })
            ));
            // The accepted stream can outlive the socket path during shutdown.
            if released {
                drop(listener);
                drop(binding);
            }
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        let (result, ()) = tokio::join!(client, server);
        if released {
            assert!(!result.unwrap());
        } else {
            assert_eq!(result.unwrap_err().code(), "AP_SUPERVISOR_IPC_TIMEOUT");
        }
    }

    timeout(IPC_TIMEOUT + Duration::from_secs(2), async {
        tokio::join!(check(true, true), check(false, true), check(false, false))
    })
    .await
    .expect("a stalled supervisor must keep the original IPC time limit");
}

#[tokio::test]
async fn a_dropped_close_acknowledgement_only_allows_read_only_probes() {
    for replaced in [false, true] {
        let temp = short_temp();
        let paths = paths(&temp);
        paths.ensure_runtime().unwrap();
        let mut binding = bind_supervisor(&paths, "dev").unwrap();
        let listener = binding.take_listener();
        let original = shared("original").describe().await;
        let current = if replaced {
            shared("replacement").describe().await
        } else {
            original.clone()
        };
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_json_frame(&mut stream, REQUEST_LIMIT).await.unwrap();
            assert!(matches!(request, SupervisorRequest::Close { .. }));
            drop(stream);
            let (mut probe, _) = listener.accept().await.unwrap();
            let request = read_json_frame(&mut probe, REQUEST_LIMIT).await.unwrap();
            assert!(matches!(request, SupervisorRequest::Describe { .. }));
            let reply = SupervisorReply::Description {
                description: current,
            };
            write_json_frame(&mut probe, &reply).await.unwrap();
        };
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(close_instance(&original, &paths), server)
        })
        .await
        .expect("client did not check which supervisor survived");
        if replaced {
            assert!(!result.unwrap());
        } else {
            assert!(matches!(result, Err(ApError::Io(_))));
        }
    }
}

#[tokio::test]
async fn binding_reclaims_only_an_owned_stale_socket() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let socket = supervisor_socket_path(&paths, "dev");
    let stale = UnixListener::bind(&socket).unwrap();
    drop(stale);
    let binding = bind_supervisor(&paths, "dev").unwrap();
    assert!(socket.exists());
    drop(binding);
    assert!(!socket.exists());
}

#[tokio::test]
async fn expected_name_blocks_collision_reads_and_closes() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let socket = supervisor_socket_path(&paths, "dev");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let shared = shared_named("other", "must-not-leak");
    let server = tokio::spawn(serve_ipc(listener, Arc::clone(&shared)));

    let environment = send_request_to_path(
        &socket,
        SupervisorRequest::Environment {
            expected_name: "dev".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(environment, Some(SupervisorReply::Error { .. })));

    let close = send_request_to_path(
        &socket,
        SupervisorRequest::Close {
            expected_name: "dev".into(),
            expected_instance_id: shared.instance_id,
        },
    )
    .await
    .unwrap();
    assert!(matches!(close, Some(SupervisorReply::Error { .. })));
    assert!(!shared.cancel.is_cancelled());

    shared.cancel.cancel();
    server.await.unwrap().unwrap();
    let _ = fs::remove_file(socket);
}

#[tokio::test]
async fn expected_instance_blocks_replacement_close() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let socket = supervisor_socket_path(&paths, "dev");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let shared = shared("must-stay-active");
    let server = tokio::spawn(serve_ipc(listener, Arc::clone(&shared)));

    let close = send_request_to_path(
        &socket,
        SupervisorRequest::Close {
            expected_name: "dev".into(),
            expected_instance_id: Uuid::new_v4(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(close, Some(SupervisorReply::Error { .. })));
    assert!(!shared.cancel.is_cancelled());

    shared.cancel.cancel();
    server.await.unwrap().unwrap();
    let _ = fs::remove_file(socket);
}

#[tokio::test]
async fn connecting_supervisor_is_listed_and_closeable() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let mut binding = bind_supervisor(&paths, "dev").unwrap();
    let listener = binding.take_listener();
    let shared = shared("bootstrap-secret");
    *shared.state.write().await = RuntimeState::Connecting;
    let server = tokio::spawn(serve_ipc(listener, Arc::clone(&shared)));
    let cleanup = tokio::spawn(async move {
        server.await.unwrap().unwrap();
        drop(binding);
    });

    let active = list_active(&paths).await.unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].instance_id, shared.instance_id);
    assert_eq!(active[0].phase, ConnectionPhase::Connecting);
    assert!(close_instance(&active[0], &paths).await.unwrap());
    assert!(shared.cancel.is_cancelled());

    cleanup.await.unwrap();
}

#[tokio::test]
async fn idle_ipc_clients_expire_and_shutdown_closes_pending_requests() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let mut binding = bind_supervisor(&paths, "dev").unwrap();
    let shared = shared("must-not-leak");
    let server = tokio::spawn(serve_ipc(binding.take_listener(), Arc::clone(&shared)));
    let socket = supervisor_socket_path(&paths, "dev");
    let mut idle = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let mut byte = [0; 1];
    assert_eq!(
        timeout(IPC_TIMEOUT + Duration::from_secs(1), idle.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    let mut pending = tokio::net::UnixStream::connect(&socket).await.unwrap();
    pending.write_all(b"{\"command\":").await.unwrap();
    shared.cancel.cancel();
    timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let result = timeout(Duration::from_secs(1), pending.read(&mut byte))
        .await
        .unwrap();
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "IPC task survived supervisor shutdown"
    );
    drop(binding);
}

#[tokio::test]
async fn ipc_refuses_excess_clients_and_reaps_all_pending_requests() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let mut binding = bind_supervisor(&paths, "dev").unwrap();
    let shared = shared("bounded-secret");
    let server = tokio::spawn(serve_ipc(binding.take_listener(), Arc::clone(&shared)));
    let socket = supervisor_socket_path(&paths, "dev");
    let mut pending = Vec::new();
    for _ in 0..MAX_IPC_CLIENTS {
        pending.push(tokio::net::UnixStream::connect(&socket).await.unwrap());
    }
    let mut excess = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(1), excess.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    shared.cancel.cancel();
    timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    for mut client in pending {
        let closed = timeout(Duration::from_secs(1), client.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
    }
}

#[tokio::test]
async fn list_propagates_a_supervisor_protocol_error() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let socket = supervisor_socket_path(&paths, "dev");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _: SupervisorRequest = read_json_frame(&mut stream, REQUEST_LIMIT).await.unwrap();
        stream.write_all(b"{}\n").await.unwrap();
    });

    let error = list_active(&paths).await.unwrap_err();
    assert_eq!(error.code(), "AP_SUPERVISOR_PROTOCOL");

    server.await.unwrap();
    let _ = fs::remove_file(socket);
}

#[tokio::test]
async fn concurrent_start_waits_for_the_same_instance_to_be_ready() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let mut binding = bind_supervisor(&paths, "dev").unwrap();
    let shared = shared("pending-secret");
    *shared.state.write().await = RuntimeState::Connecting;
    let server = tokio::spawn(serve_ipc(binding.take_listener(), Arc::clone(&shared)));
    assert!(shared.environment_snapshot().await.environment.is_empty());
    let pending = environment_one("dev", &paths);
    tokio::pin!(pending);
    assert!(
        timeout(Duration::from_millis(150), &mut pending)
            .await
            .is_err()
    );
    assert!(shared.set_connected(Some(123)).await);
    let ready = timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ready.description.instance_id, shared.instance_id);
    assert!(!ready.environment.is_empty());
    shared
        .set_reconnecting(&ApError::coded("AP_SSH_EXITED", "network loss"))
        .await;
    assert!(shared.environment_snapshot().await.environment.is_empty());
    let result = client::wait_for_environment("dev", &paths, Duration::from_millis(30)).await;
    assert!(matches!(result, Err(error) if error.code() == "AP_SUPERVISOR_START_TIMEOUT"));
    shared
        .set_failed(&ApError::coded("AP_SSH_AUTH_FAILED", "denied"))
        .await;
    assert!(
        matches!(environment_one("dev", &paths).await, Err(error) if error.code() == "AP_CONNECTION_FAILED")
    );
    shared.cancel.cancel();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn waiting_for_readiness_rejects_a_replacement_with_the_same_name() {
    let temp = short_temp();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    let mut binding = bind_supervisor(&paths, "dev").unwrap();
    let listener = binding.take_listener();
    let original = shared("original");
    *original.state.write().await = RuntimeState::Connecting;
    let replacement = shared("replacement");
    let server = async {
        for instance in [original, replacement] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_json_frame(&mut stream, REQUEST_LIMIT).await.unwrap();
            assert!(matches!(request, SupervisorRequest::Environment { .. }));
            let result = instance.environment_snapshot().await;
            let reply = SupervisorReply::Environment {
                description: result.description,
                environment: result.environment,
            };
            write_json_frame(&mut stream, &reply).await.unwrap();
        }
    };
    let (response, ()) = timeout(Duration::from_secs(2), async {
        tokio::join!(environment_one("dev", &paths), server)
    })
    .await
    .expect("client did not detect replacement");
    assert!(matches!(response, Err(error) if error.code() == "AP_CONNECTION_IDENTITY_MISMATCH"));
}

#[test]
fn typed_failures_keep_the_existing_wire_code_and_sanitized_message() {
    use crate::ssh::SshError;
    for error in [
        ApError::from(SshError::AuthenticationFailed),
        SshError::StartTimeout.into(),
        SupervisorError::IpcFailed.into(),
        ApError::cancelled(),
    ] {
        let wire = WireError::from_error(&error);
        assert_eq!(wire.code, error.code());
        let decoded: WireError =
            serde_json::from_slice(&serde_json::to_vec(&wire).unwrap()).unwrap();
        assert_eq!(decoded.into_error().to_string(), error.to_string());
    }
}
