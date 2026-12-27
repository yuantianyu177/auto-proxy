use super::validation::validate_identity_file;
use super::*;
use crate::model::{Config, ResolvedConnection, ResolvedSshAuth, ResolvedSshConfig};
use crate::model::{ProxyMapping, ProxyProtocol};
use std::io::Write as _;
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use tempfile::TempDir;

fn paths(temp: &TempDir) -> AppPaths {
    let config_home = temp.path().join("config");
    let state_home = temp.path().join("state");
    let runtime_home = temp.path().join("runtime");
    fs::create_dir(&runtime_home).unwrap();
    fs::set_permissions(&runtime_home, fs::Permissions::from_mode(0o700)).unwrap();
    AppPaths::from_xdg_dirs(config_home, state_home, runtime_home).unwrap()
}

fn write_private(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(path).unwrap();
    file.write_all(contents.as_bytes()).unwrap();
}

fn config_text(identity_file: Option<&Path>) -> String {
    let identity_file = identity_file
        .map(|path| format!("identity_file = {:?}\n", path.display().to_string()))
        .unwrap_or_default();
    format!(
        r#"
version = 2
[connections.dev.ssh]
host = "server.example"
port = 22
user = "alice"
{identity_file}
[[connections.dev.proxies]]
protocol = "mixed"
local = "127.0.0.1:7890"
remote_port = 17890
"#
    )
}

#[test]
fn constructs_separate_xdg_paths() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    assert_eq!(paths.config_file, temp.path().join("config/ap/config.toml"));
    assert_eq!(
        paths.known_hosts_file,
        temp.path().join("state/ap/known_hosts")
    );
    assert_eq!(paths.state_dir, temp.path().join("state/ap"));
    assert_eq!(paths.runtime_dir, temp.path().join("runtime/ap"));
    assert_eq!(paths.control_dir, temp.path().join("runtime/ap/c"));
}

#[test]
fn rejects_relative_xdg_paths() {
    assert_eq!(
        AppPaths::from_xdg_dirs("relative", "/state", "/runtime")
            .unwrap_err()
            .code(),
        "AP_XDG_PATH_INVALID"
    );
}

#[test]
fn creates_private_runtime_and_known_hosts() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    paths.ensure_runtime().unwrap();
    paths.ensure_known_hosts().unwrap();
    assert_eq!(
        fs::metadata(&paths.runtime_dir).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&paths.known_hosts_file).unwrap().mode() & 0o777,
        0o600
    );
}

#[test]
fn resolves_password_authentication_without_reading_a_secret() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    write_private(&paths.config_file, &config_text(None));

    let resolved = ConfigStore::new(paths).load_connection("dev").unwrap();
    assert_eq!(resolved.name, "dev");
    assert_eq!(resolved.ssh.auth, ResolvedSshAuth::Password);
}

#[test]
fn resolves_direct_mapping_without_a_local_proxy_and_preserves_snapshot() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    let text = config_text(None).replace("local = \"127.0.0.1:7890\"", "");
    write_private(&paths.config_file, &text);
    let resolved = ConfigStore::new(paths).load_connection("dev").unwrap();
    assert_eq!(resolved.proxies[0].local, None);
    resolved.validate().unwrap();
    let encoded = serde_json::to_string(&resolved).unwrap();
    let decoded: ResolvedConnection = serde_json::from_str(&encoded).unwrap();
    decoded.validate().unwrap();
    assert_eq!(decoded, resolved);
}

#[test]
fn resolves_key_authentication() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    let identity = temp.path().join("id_ed25519");
    write_private(&identity, "test identity");
    write_private(&paths.config_file, &config_text(Some(&identity)));
    let resolved = ConfigStore::new(paths).load_connection("dev").unwrap();
    assert!(matches!(resolved.ssh.auth, ResolvedSshAuth::Key { .. }));
}

#[test]
fn selected_load_does_not_access_unrelated_authentication_material() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    let identity = temp.path().join("id_ed25519");
    write_private(&identity, "test identity");
    let text = format!(
        r#"
version = 2

[connections.dev.ssh]
host = "dev.example"
port = 22
user = "alice"
identity_file = {:?}
[[connections.dev.proxies]]
protocol = "http"
local = "127.0.0.1:7890"
remote_port = 17890

[connections.unrelated.ssh]
host = "other.example"
port = 22
user = "alice"
identity_file = "/missing/unrelated-key"
[[connections.unrelated.proxies]]
protocol = "http"
local = "127.0.0.1:7890"
remote_port = 17890
"#,
        identity.display().to_string()
    );
    write_private(&paths.config_file, &text);

    let selected = ConfigStore::new(paths)
        .load_selected_connections(&["dev".to_owned()])
        .unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].name, "dev");
}

#[test]
fn concurrent_runtime_creation_shares_the_validated_directories() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|scope| {
        let tasks = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    paths.ensure_runtime()
                })
            })
            .collect::<Vec<_>>();
        for task in tasks {
            task.join().unwrap().unwrap();
        }
    });
}

#[test]
fn refuses_fifo_configuration_and_identity_files_without_waiting_for_a_writer() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    fs::create_dir_all(&paths.config_dir).unwrap();
    let fifo = std::ffi::CString::new(paths.config_file.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(
        ConfigStore::new(paths.clone()).load().unwrap_err().code(),
        "AP_INSECURE_CONFIG"
    );
    assert_eq!(
        validate_identity_file(&paths.config_file)
            .unwrap_err()
            .code(),
        "AP_SSH_KEY_FILE_INVALID"
    );
}

#[test]
fn rejects_writable_or_symlinked_configuration_files() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    write_private(&paths.config_file, &config_text(None));
    fs::set_permissions(&paths.config_file, fs::Permissions::from_mode(0o622)).unwrap();
    assert_eq!(
        ConfigStore::new(paths.clone()).load().unwrap_err().code(),
        "AP_INSECURE_CONFIG"
    );
    fs::remove_file(&paths.config_file).unwrap();
    let target = temp.path().join("target.toml");
    write_private(&target, &config_text(None));
    std::os::unix::fs::symlink(&target, &paths.config_file).unwrap();
    assert_eq!(
        ConfigStore::new(paths).load().unwrap_err().code(),
        "AP_CONFIG_READ_FAILED"
    );
}

#[test]
fn identity_files_must_be_private_regular_files_with_a_size_limit() {
    let temp = tempfile::tempdir().unwrap();
    let key = temp.path().join("identity");
    write_private(&key, "private key fixture");
    validate_identity_file(&key).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        validate_identity_file(&key).unwrap_err().code(),
        "AP_SSH_KEY_FILE_PERMISSIONS"
    );
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    File::options()
        .write(true)
        .open(&key)
        .unwrap()
        .set_len(MAX_IDENTITY_BYTES + 1)
        .unwrap();
    assert_eq!(
        validate_identity_file(&key).unwrap_err().code(),
        "AP_SSH_KEY_FILE_INVALID"
    );
    let link = temp.path().join("linked-identity");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    assert_eq!(
        validate_identity_file(&link).unwrap_err().code(),
        "AP_SSH_KEY_FILE_INVALID"
    );
}

#[test]
fn rejects_public_runtime_bases_and_symlinked_runtime_components() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    let base = paths.runtime_dir.parent().unwrap();
    fs::set_permissions(base, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        paths.ensure_runtime().unwrap_err().code(),
        "AP_XDG_RUNTIME_INVALID"
    );
    fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
    let target = temp.path().join("target-runtime");
    fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, &paths.runtime_dir).unwrap();
    assert_eq!(
        paths.ensure_runtime().unwrap_err().code(),
        "AP_INSECURE_PATH"
    );
}

#[test]
fn rejects_oversized_configuration_and_accepts_the_documented_example() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    write_private(&paths.config_file, "");
    File::options()
        .write(true)
        .open(&paths.config_file)
        .unwrap()
        .set_len(MAX_CONFIG_BYTES + 1)
        .unwrap();
    assert_eq!(
        ConfigStore::new(paths).load().unwrap_err().code(),
        "AP_CONFIG_TOO_LARGE"
    );
    let example: Config = toml::from_str(include_str!("../../config.example.toml")).unwrap();
    example.validate().unwrap();
}

#[test]
fn rejects_unknown_config_fields() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    write_private(&paths.config_file, "version = 2\nunknown = true\n");
    assert_eq!(
        ConfigStore::new(paths).load().unwrap_err().code(),
        "AP_CONFIG_PARSE_FAILED"
    );
}

#[test]
fn rejects_legacy_authentication_fields() {
    let temp = tempfile::tempdir().unwrap();
    let paths = paths(&temp);
    write_private(
        &paths.config_file,
        r#"
version = 2
[connections.dev.ssh]
host = "server.example"
port = 22
user = "alice"
[connections.dev.ssh.auth]
method = "password-file"
password_file = "/tmp/password"
[[connections.dev.proxies]]
protocol = "http"
local = "127.0.0.1:7890"
remote_port = 17890
"#,
    );
    assert_eq!(
        ConfigStore::new(paths).load().unwrap_err().code(),
        "AP_CONFIG_PARSE_FAILED"
    );
}

#[test]
fn resolved_connection_round_trips_through_json() {
    let value = ResolvedConnection {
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
    };
    let encoded = serde_json::to_string(&value).unwrap();
    assert_eq!(
        serde_json::from_str::<ResolvedConnection>(&encoded).unwrap(),
        value
    );
}
