use super::*;
use tempfile::tempdir;

async fn send_request(broker: &AskpassBroker, nonce: String) -> UnixStream {
    let mut stream = UnixStream::connect(&broker.environment().socket)
        .await
        .unwrap();
    let request = Request {
        nonce,
        pid: std::process::id(),
        parent_pid: unsafe { libc::getppid() as u32 },
    };
    let encoded = serde_json::to_vec(&request).unwrap();
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&encoded).await.unwrap();
    stream
}

#[tokio::test]
async fn rejects_wrong_nonce_without_reading_secret() {
    let temp = tempdir().unwrap();
    let reads = Arc::new(AtomicU32::new(0));
    let reads_for_provider = Arc::clone(&reads);
    let broker = AskpassBroker::bind(
        temp.path().join("askpass.sock"),
        Duration::from_secs(2),
        Arc::new(move || {
            reads_for_provider.fetch_add(1, Ordering::Relaxed);
            Ok(Zeroizing::new("never-return-this".to_owned()))
        }),
        process_executable_path(unsafe { libc::getppid() as u32 }).unwrap(),
    )
    .await
    .unwrap();
    broker.set_ssh_pid(unsafe { libc::getppid() as u32 });

    let mut stream = send_request(&broker, "wrong".to_owned()).await;
    let mut response = [0_u8; 1];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response[0], 1);
    assert_eq!(reads.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn valid_nonce_returns_secret_once() {
    let temp = tempdir().unwrap();
    let broker = AskpassBroker::bind(
        temp.path().join("askpass.sock"),
        Duration::from_secs(2),
        Arc::new(|| Ok(Zeroizing::new("test-password".to_owned()))),
        process_executable_path(unsafe { libc::getppid() as u32 }).unwrap(),
    )
    .await
    .unwrap();
    broker.set_ssh_pid(unsafe { libc::getppid() as u32 });

    let mut stream = send_request(&broker, broker.environment().nonce.clone()).await;
    let mut header = [0_u8; 5];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 0);
    let size = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    let mut password = Zeroizing::new(vec![0_u8; size]);
    stream.read_exact(password.as_mut_slice()).await.unwrap();
    assert_eq!(password.as_slice(), b"test-password");
    broker.wait().await.unwrap();
}

#[tokio::test]
async fn rejects_nonce_holder_when_expected_parent_executable_is_wrong() {
    let temp = tempdir().unwrap();
    let reads = Arc::new(AtomicU32::new(0));
    let provider_reads = Arc::clone(&reads);
    let broker = AskpassBroker::bind(
        temp.path().join("askpass.sock"),
        Duration::from_secs(2),
        Arc::new(move || {
            provider_reads.fetch_add(1, Ordering::Relaxed);
            Ok(Zeroizing::new("must-not-be-read".to_owned()))
        }),
        PathBuf::from("/definitely/not/the/parent/executable"),
    )
    .await
    .unwrap();
    broker.set_ssh_pid(unsafe { libc::getppid() as u32 });

    let mut stream = send_request(&broker, broker.environment().nonce.clone()).await;
    let mut response = [0_u8; 1];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [1]);
    assert_eq!(reads.load(Ordering::Relaxed), 0);
}

#[test]
fn environment_contains_nonce_but_not_password() {
    let environment = AskpassEnvironment {
        socket: PathBuf::from("/tmp/example.sock"),
        nonce: "one-time-value".to_owned(),
    };
    let variables = environment.variables(Path::new("/usr/local/bin/ap"));
    let rendered = format!("{variables:?}");
    assert!(rendered.contains("one-time-value"));
    assert!(!rendered.contains("password-secret"));
}
