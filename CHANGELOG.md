# Changelog

This project follows Semantic Versioning.

## [Unreleased]

## [0.2.0] - 2026-12-27

### Added

- Omit `local` to forward HTTP, HTTPS CONNECT and SOCKS5 traffic directly through the local machine. It resolves destination names and needs no separate proxy software. Keep `local` to use an existing loopback proxy.
- Define a connection in one `[name]` table. The nested v2 format and multiple mappings remain supported.
- Check unknown SSH host keys interactively before detaching and reject changed keys.

### Changed

- A repeated start now waits for the same instance to finish connecting or reconnecting before returning proxy exports. Use `ap -l` to check progress and `ap <name> -c` to cancel. Status and instructions are shell comments.
- Monitor the SSH master, local gateways and control listener together. Retry transient failures with key authentication and report permanent failures in `ap -l`. Automatic reconnection preserves the current configuration and proxy credentials.
- Use the same gateway management and startup deadlines in diagnostics and normal connections. Match each reverse forward to its gateway by remote port.
- Share mise tasks between local builds and GitHub Actions. Manual CI and packaging runs for separate commits have independent queues and support an optional Intel macOS runner.

### Fixed

- Handle concurrent starts, simultaneous close requests, interrupted status probes and replacement instances without leaking credentials or closing a replacement. The new client can list and stop supervisors started by 0.1.0.
- Bound supervisor IPC requests, reject FIFO configuration and key files without blocking, and avoid echoing configuration values in TOML errors.
- Apply an ad-hoc signature at link time on Intel macOS so local builds and tests can verify the identity of AskPass and watchdog processes.

### Upgrading

- Stop active connections with `ap -c` before replacing the executable, then start the connections you need again. Running supervisors keep their original code and configuration.
- Rust library callers should review API changes. `ProxyMapping.local` is optional, gateway functions take `ProxyProtocol`, status uses `proxy_count` in place of traffic statistics, and SSH and supervisor errors have typed variants. CLI flags and configuration version 2 are unchanged.

## [0.1.0] - 2026-07-28

### Added

- A new v2 user configuration format. Each connection directly defines the SSH `host`, `user`, `port`, optional `identity_file`, and any number of unnamed HTTP, SOCKS5, or mixed proxy mappings.
- Flat SSH authentication: an `identity_file` selects key authentication; otherwise, each explicit start or restart reads a password from `/dev/tty` without echoing it.
- A flat CLI: connect with `ap <connection>` and perform all public operations with `-f`, `-d`, `-r`, `-c`, `-l`, `-v`, and `-h`.
- A background supervisor by default and an explicit foreground mode, with no user service installation required.
- Fresh remote proxy credentials for every explicit connection start or restart, followed by remote environment-variable instructions after a successful connection.
- Consistent use of `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and `XDG_RUNTIME_DIR` on macOS and Linux, with a secure runtime fallback.
- A dedicated XDG `known_hosts` file, OpenSSH ControlMaster, a parent-process watchdog, and automatic reconnection after network failures for key-authenticated connections.
- Authenticated HTTP, SOCKS5, and mixed local gateways, plus a four-target Linux musl/macOS release pipeline with SHA-256 checksums.

### Changed

- SSH parameters now come entirely from the ap v2 configuration. ap no longer reads or reuses `~/.ssh/config`.
- Active connections use immutable configuration snapshots. Editing the configuration affects only later explicit starts or restarts.
- Explicit restarts rotate proxy credentials. Automatic reconnection of a key-authenticated connection within the same lifecycle continues to use the original configuration snapshot and credentials.
- SSH passwords remain in controlled memory only during initial authentication and are cleared immediately afterward. Password-authenticated connections terminate after disconnection and do not reconnect automatically; a later explicit start or restart prompts again.
- All terminal output, help text, errors, and runtime logs are concise and in English.
- Configuration is entirely user-authored. The program only reads, validates, and parses configuration; it never modifies or prints configuration contents.
- Stable releases publish Linux archives and ad-hoc-signed macOS archives without requiring Apple credentials. Release notes explicitly identify the macOS binaries as neither Developer ID signed nor notarized.

### Security

- Remote forwarding always listens on `127.0.0.1`, and local upstream endpoints are restricted to `127.0.0.1` or `::1`.
- Each connection lifecycle uses independent random HTTP Basic/SOCKS5 RFC 1929 credentials. Secrets never enter configuration, argv, logs, or connection listings.
- SSH passwords cannot be supplied through the CLI, environment variables, standard input, or configuration files. They are never written to disk, state, logs, OpenSSH argv, or the environment, and are delivered to trusted system OpenSSH through a single-use AskPass channel.
- SSH identity files, XDG directories, runtime sockets, `known_hosts`, and ControlMaster paths are checked for secure ownership and permissions.
- Aliases, forwards, local commands, `ProxyJump`, and `ProxyCommand` from the user's SSH configuration cannot affect ap connections.
- SSH agent forwarding, X11 forwarding, and remote commands are disabled, while host-key verification remains enabled.
- Authentication and hop-by-hop headers are removed before HTTP forwarding. SOCKS5 permits only CONNECT. Logs never record destinations, request bodies, or secrets.

### Testing

- Configuration parsing covers the v2 schema, unknown fields, key-versus-interactive-password selection, path permissions, loopback restrictions, and duplicate ports.
- CLI parsing covers flat actions, scope, mutually exclusive options, English help/version output, unrestricted connection names, and rejection of password arguments before configuration is read while hiding their values.
- Isolated sshd tests do not require remote internet access, public DNS, root login, or remote software, and cover forwarding policy, port conflicts, reconnection, and resource cleanup.
- Lifecycle tests distinguish key- and password-authenticated connections: key connections reconnect automatically, while password connections clear the password after initial authentication and terminate after disconnection.
- Protocol tests cover HTTP, CONNECT, SOCKS5, mixed mode, authentication failure, 32 concurrent connections, large transfers, and half-close propagation.
