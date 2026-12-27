use super::*;
use std::{collections::BTreeMap, path::PathBuf};

fn ssh(identity_file: Option<&str>) -> SshConfig {
    SshConfig {
        host: "server.example".into(),
        port: 22,
        user: "alice".into(),
        connect_timeout_seconds: DEFAULT_CONNECT_TIMEOUT_SECONDS,
        identity_file: identity_file.map(PathBuf::from),
    }
}

fn mapping(local: &str, remote_port: u16) -> ProxyMapping {
    ProxyMapping {
        protocol: ProxyProtocol::Http,
        local: Some(local.parse().unwrap()),
        remote_port,
    }
}

#[test]
fn flat_connections_merge_ssh_and_proxy_fields_and_round_trip() {
    let input = r#"
version = 2
[server2]
host = "server.example"
port = 22
user = "alice"
identity_file = "/keys/id_ed25519"
protocol = "mixed"
remote_port = 17890

[password-server]
host = "other.example"
port = 2222
user = "bob"
protocol = "socks5"
local = "[::1]:7891"
remote_port = 17891
"#;
    let config: Config = toml::from_str(input).unwrap();
    config.validate().unwrap();
    assert_eq!(
        config.connections["server2"].ssh,
        ssh(Some("/keys/id_ed25519"))
    );
    assert_eq!(config.connections["server2"].proxies[0].local, None);
    assert_eq!(
        config.connections["password-server"].ssh.identity_file,
        None
    );
    assert_eq!(
        config.connections["password-server"].proxies[0].local,
        Some("[::1]:7891".parse().unwrap())
    );
    let encoded = toml::to_string(&config).unwrap();
    assert!(encoded.contains("[server2]"));
    assert!(!encoded.contains("[connections"));
    assert!(!encoded.contains(".ssh]"));
    assert!(!encoded.contains(".proxies]]"));
    assert_eq!(toml::from_str::<Config>(&encoded).unwrap(), config);
}

#[test]
fn flat_connections_support_multiple_inline_mappings() {
    let input = r#"
version = 2
[server2]
host = "server.example"
port = 22
user = "alice"
proxies = [
{ protocol = "mixed", remote_port = 17890 },
{ protocol = "http", local = "127.0.0.1:7890", remote_port = 17891 },
]
"#;
    let config: Config = toml::from_str(input).unwrap();
    config.validate().unwrap();
    assert_eq!(config.connections["server2"].proxies.len(), 2);
    assert_eq!(
        toml::from_str::<Config>(&toml::to_string(&config).unwrap()).unwrap(),
        config
    );
    let duplicate = input.replace("remote_port = 17891", "remote_port = 17890");
    assert!(
        toml::from_str::<Config>(&duplicate)
            .unwrap()
            .validate()
            .is_err()
    );
    for extra in [
        "protocol = 'mixed'",
        "local = '127.0.0.1:7890'",
        "remote_port = 17892",
    ] {
        assert!(toml::from_str::<Config>(&format!("{input}\n{extra}")).is_err());
    }
}

#[test]
fn flat_connections_reject_typos_missing_fields_and_invalid_values() {
    let input = "version = 2\n[server2]\nhost = 'server.example'\nport = 22\nuser = 'alice'\nprotocol = 'mixed'\nremote_port = 17890\n";
    for change in [
        input.replace("protocol = 'mixed'", "protcol = 'mixed'"),
        input.replace("remote_port = 17890", ""),
        input.replace("protocol = 'mixed'", ""),
        format!("{input}password = 'secret'\n"),
        format!("{input}ssh = {{ host = 'other.example' }}\n"),
    ] {
        assert!(toml::from_str::<Config>(&change).is_err());
    }
    for change in [
        input.replace("remote_port = 17890", "remote_port = 1023"),
        format!("{input}local = '192.0.2.1:7890'\n"),
        input.replace("[server2]", "['bad name']"),
    ] {
        assert!(
            toml::from_str::<Config>(&change)
                .unwrap()
                .validate()
                .is_err()
        );
    }
}

#[test]
fn reserved_legacy_connection_names_still_round_trip() {
    for name in ["connections", "version"] {
        let config = Config {
            version: CONFIG_VERSION,
            connections: BTreeMap::from([(
                name.into(),
                ConnectionConfig {
                    ssh: ssh(None),
                    proxies: vec![mapping("127.0.0.1:7890", 17890)],
                },
            )]),
        };
        assert_eq!(
            toml::from_str::<Config>(&toml::to_string(&config).unwrap()).unwrap(),
            config
        );
    }
}

#[test]
fn parses_key_and_password_authentication_modes() {
    let password: Config = toml::from_str(
        r#"
version = 2
[connections.dev.ssh]
host = "server.example"
port = 22
user = "alice"
[[connections.dev.proxies]]
protocol = "mixed"
local = "127.0.0.1:7890"
remote_port = 17890
"#,
    )
    .unwrap();
    password.validate().unwrap();
    assert_eq!(password.connections["dev"].ssh.identity_file, None);

    let key: Config = toml::from_str(
        r#"
version = 2
[connections.dev.ssh]
host = "server.example"
port = 22
user = "alice"
identity_file = "/keys/id_ed25519"
[[connections.dev.proxies]]
protocol = "mixed"
local = "127.0.0.1:7890"
remote_port = 17890
"#,
    )
    .unwrap();
    key.validate().unwrap();
    assert_eq!(
        key.connections["dev"].ssh.identity_file.as_deref(),
        Some(std::path::Path::new("/keys/id_ed25519"))
    );
}

#[test]
fn direct_and_upstream_mappings_round_trip_and_share_port_validation() {
    let direct: ProxyMapping = toml::from_str("protocol = 'mixed'\nremote_port = 17890").unwrap();
    direct.validate().unwrap();
    assert_eq!(direct.local, None);
    let serialized = serde_json::to_string(&direct).unwrap();
    assert_eq!(
        serde_json::from_str::<ProxyMapping>(&serialized).unwrap(),
        direct
    );
    assert_eq!(
        toml::from_str::<ProxyMapping>(&toml::to_string(&direct).unwrap()).unwrap(),
        direct
    );
    let mut invalid = direct.clone();
    invalid.remote_port = 1023;
    assert!(invalid.validate().is_err());
    let connection = ConnectionConfig {
        ssh: ssh(None),
        proxies: vec![direct, mapping("127.0.0.1:7890", 17890)],
    };
    assert!(connection.validate("dev").is_err());
    assert!(mapping("127.0.0.1:0", 17890).validate().is_err());
}

#[test]
fn rejects_unknown_fields() {
    let input = r#"
version = 2
unexpected = true
"#;
    assert!(toml::from_str::<Config>(input).is_err());
}

#[test]
fn validates_loopback_and_remote_port() {
    assert!(mapping("127.0.0.1:7890", 17890).validate().is_ok());
    assert!(mapping("[::1]:7890", 17890).validate().is_ok());
    assert!(mapping("127.0.0.2:7890", 17890).validate().is_err());
    assert!(mapping("192.0.2.1:7890", 17890).validate().is_err());
    assert!(mapping("127.0.0.1:7890", 1023).validate().is_err());
}

#[test]
fn rejects_duplicate_remote_ports() {
    let connection = ConnectionConfig {
        ssh: ssh(None),
        proxies: vec![
            mapping("127.0.0.1:7890", 17890),
            mapping("127.0.0.1:7891", 17890),
        ],
    };
    assert!(connection.validate("dev").is_err());
}

#[test]
fn rejects_alias_and_option_syntax() {
    for host in ["-oProxyCommand=bad", "host name", "user@host", "[::1]", ""] {
        assert!(validate_ssh_host(host).is_err(), "accepted {host:?}");
    }
    for host in ["server.example", "192.0.2.10", "2001:db8::1"] {
        validate_ssh_host(host).unwrap();
    }
}

#[test]
fn requires_an_absolute_authentication_path_without_openssh_tokens() {
    assert!(ssh(Some("id_ed25519")).validate("dev").is_err());
    assert!(ssh(Some("/keys/%h")).validate("dev").is_err());
    assert!(ssh(Some("/keys/id_ed25519")).validate("dev").is_ok());
}

#[test]
fn rejects_every_legacy_authentication_and_proxy_field() {
    let prefix = r#"
version = 2
[connections.dev.ssh]
host = "server.example"
port = 22
user = "alice"
"#;
    let suffix = r#"
[[connections.dev.proxies]]
protocol = "mixed"
local = "127.0.0.1:7890"
remote_port = 17890
"#;
    for legacy in [
        "method = \"agent\"\n",
        "password_file = \"/tmp/password\"\n",
        "socket = \"/tmp/agent.sock\"\n",
        "[connections.dev.ssh.auth]\nmethod = \"key\"\nidentity_file = \"/tmp/key\"\n",
    ] {
        let text = format!("{prefix}{legacy}{suffix}");
        assert!(
            toml::from_str::<Config>(&text).is_err(),
            "accepted {legacy:?}"
        );
    }

    let proxy_name = format!("{prefix}{suffix}name = \"mixed\"\n");
    assert!(toml::from_str::<Config>(&proxy_name).is_err());
}
