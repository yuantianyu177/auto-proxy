use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use auto_proxy::ssh::{RemoteForward, SshAuth, SshOptions, SshTarget};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{Instant, sleep},
};

#[derive(Clone)]
pub struct DirectKeyTarget {
    pub target: SshTarget,
    pub identity_file: PathBuf,
}

impl DirectKeyTarget {
    pub fn options(
        &self,
        control_socket: impl Into<PathBuf>,
        forwards: impl IntoIterator<Item = (u16, SocketAddr)>,
    ) -> SshOptions {
        let forwards = forwards
            .into_iter()
            .map(|(remote_port, local_gateway)| RemoteForward {
                remote_port,
                local_gateway,
            })
            .collect();
        SshOptions::new(
            self.target.clone(),
            control_socket.into(),
            forwards,
            SshAuth::Key {
                identity_file: self.identity_file.clone(),
            },
        )
        .expect("failed to construct SSH options")
        .with_ap_executable(env!("CARGO_BIN_EXE_ap"))
    }
}

pub fn key_target_from_env(
    host_env: &str,
    port_env: &str,
    user_env: &str,
    known_hosts_env: &str,
    identity_env: &str,
) -> DirectKeyTarget {
    DirectKeyTarget {
        target: SshTarget {
            host: required_env(host_env),
            port: required_port(port_env),
            user: required_env(user_env),
            known_hosts: PathBuf::from(required_env(known_hosts_env)),
            connect_timeout: Duration::from_secs(10),
        },
        identity_file: PathBuf::from(required_env(identity_env)),
    }
}

pub fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"))
}

pub fn required_port(name: &str) -> u16 {
    required_env(name)
        .parse::<u16>()
        .unwrap_or_else(|_| panic!("invalid port in {name}"))
}

pub async fn choose_local_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    for _ in 0..count {
        listeners.push(
            TcpListener::bind("127.0.0.1:0")
                .await
                .expect("failed to reserve a local-forward port"),
        );
    }
    listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect()
}

#[allow(dead_code)]
pub fn distinct_high_ports() -> (u16, u16) {
    let first = random_high_port();
    loop {
        let second = random_high_port();
        if first != second {
            return (first, second);
        }
    }
}

#[allow(dead_code)]
fn random_high_port() -> u16 {
    let mut random = [0_u8; 2];
    getrandom::fill(&mut random).expect("OS randomness unavailable");
    40_000 + (u16::from_ne_bytes(random) % 20_000)
}

pub fn spawn_local_forward(
    executable: &Path,
    target: &DirectKeyTarget,
    forwards: &[(u16, u16)],
) -> Child {
    let mut command = Command::new(executable);
    command
        .args([
            "-F",
            "/dev/null",
            "-N",
            "-T",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "RemoteCommand=none",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
        ])
        .arg("-p")
        .arg(target.target.port.to_string())
        .arg("-l")
        .arg(&target.target.user)
        .arg("-i")
        .arg(&target.identity_file)
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("IdentityAgent=none")
        .arg("-o")
        .arg("PasswordAuthentication=no")
        .arg("-o")
        .arg("KbdInteractiveAuthentication=no")
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg(format!(
            "UserKnownHostsFile={}",
            target.target.known_hosts.display()
        ))
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg("CanonicalizeHostname=no")
        .arg("-o")
        .arg("ProxyCommand=none")
        .arg("-o")
        .arg("ProxyJump=none")
        .arg("-o")
        .arg("KnownHostsCommand=none")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (local_port, remote_port) in forwards {
        command
            .arg("-L")
            .arg(format!("127.0.0.1:{local_port}:127.0.0.1:{remote_port}"));
    }
    command.arg("--").arg(&target.target.host);
    command.spawn().expect("failed to start local-forward SSH")
}

pub async fn wait_for_local_forward(child: &mut Child, port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().expect("failed to inspect local SSH") {
            panic!("local-forward SSH exited before readiness: {status}");
        }
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
            return stream;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for local SSH forward"
        );
        sleep(Duration::from_millis(100)).await;
    }
}
