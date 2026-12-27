# ap

[![CI](https://github.com/yuantianyu177/auto-proxy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yuantianyu177/auto-proxy/actions/workflows/ci.yml)

`ap` shares your local macOS or Linux machine's network with an SSH-reachable remote host. If the local machine already has unrestricted Internet access, no separate proxy software is needed. You can also share an existing HTTP or SOCKS5 proxy.

```text
remote application -> remote loopback proxy -> SSH reverse forward
                   -> local ap gateway -> destination or existing local proxy
```

Only the local machine runs `ap`. The remote host needs `sshd` with remote TCP forwarding enabled; it needs no ap installation, root access, public DNS, or Internet access.

## Install

Building from source requires Rust 1.88 or later and the system OpenSSH client. If you use mise, follow the [development setup](#development) first.

```bash
cargo install --locked --path .
ap -v
```

Prebuilt Linux and macOS archives are available from GitHub Releases. Verify downloads against `SHA256SUMS`. macOS binaries have ad-hoc signatures and are not Developer ID signed or notarized. Gatekeeper may require manual approval. For Intel macOS builds, [build.rs](build.rs) requests an ad-hoc signature from the linker so local builds and tests also support process identity checks.

## Upgrade from 0.1.0

Run `ap -c` before replacing the executable and reconnect afterwards. If you have already upgraded, the new client can list and stop existing 0.1.0 supervisors. The nested v2 configuration still works. A repeated start now waits for the existing tunnel to become ready before it prints proxy credentials.

## Configure

Create `${XDG_CONFIG_HOME:-$HOME/.config}/ap/config.toml`:

```toml
version = 2

[my-server]
host = "server.example.com"
port = 22
user = "alice"
identity_file = "/absolute/path/to/id_ed25519"

protocol = "mixed"
remote_port = 17890
```

- Omit `local` for direct forwarding. Destinations and DNS use the local machine's network.
- Set `local = "127.0.0.1:7890"` to use an existing proxy. Only `127.0.0.1` and `::1` with nonzero ports are accepted.
- `protocol` is `http`, `socks5`, or `mixed`. Mixed accepts both protocols on one port. HTTPS uses HTTP CONNECT. An existing upstream proxy must support the selected protocol.
- Each connection uses one table, such as `[my-server]` or `[server2]`, containing both SSH and proxy fields. Each `remote_port` must be between `1024` and `65535`.
- For multiple mappings, replace the connection's `protocol`, `local`, and `remote_port` with an inline array: `proxies = [{ protocol = "http", remote_port = 17890 }, { protocol = "socks5", remote_port = 17891 }]`. Ports must be unique within a connection.
- Existing `version = 2` files using `[connections.NAME.ssh]` and `[[connections.NAME.proxies]]` remain supported. Use one layout per file.
- Omit `identity_file` to enter an SSH password from `/dev/tty` on each explicit start or restart. Passwords are never stored.
- Optional `connect_timeout_seconds` is `1`–`300`, default `15`. SSH fields are explicit destinations; `~/.ssh/config` aliases and options are not used.

Unknown fields are rejected. Paths must be absolute; `~` and environment variables are not expanded. Configuration and identity files must be owned by the current user. Configuration must not be writable by others; identity files must not be accessible by others. See [config.example.toml](config.example.toml) for both authentication modes.

## Use

```bash
ap my-server       # Start in the background, or show the active connection
ap my-server -f    # Run in the foreground; Ctrl-C closes it
ap my-server -d    # Optional connection diagnostics
ap my-server -r    # Restart with the latest configuration and fresh credentials
ap my-server -c    # Close
ap -r              # Restart all active connections
ap -c              # Close all active connections
ap -l              # List active connections
ap -h              # Help
```

On the first start, `ap` prompts you to verify and accept the SSH host-key fingerprint in the current terminal before starting the connection. This also applies to foreground starts and restarts; running `ap -d` first is optional. Known hosts do not prompt again. Changed host keys are rejected and must be verified manually. An unknown key in a noninteractive session fails without being accepted.

After connecting, copy and execute the generated block in the remote application's shell. Status and instruction lines start with shell comments, so a single proxy block can be copied in full:

```bash
# Connected: my-server
# Copy and execute the following exports in the remote application's shell.

# Proxy (mixed on 127.0.0.1:17890):
export http_proxy='http://ap:<generated-secret>@127.0.0.1:17890'
export https_proxy='http://ap:<generated-secret>@127.0.0.1:17890'
export all_proxy='socks5h://ap:<generated-secret>@127.0.0.1:17890'
```

Remote applications must use these proxy settings. `ap` does not change the remote environment, files, or system routing. Keep the local process running while using the tunnel.

A repeated start waits for the same connection to reach `connected` before printing exports. This includes automatic reconnection. The wait is bounded at 320 seconds even if the original configuration is gone. If the instance fails, stops or is replaced while waiting, the command fails without printing credentials. Use `ap -l` for immediate status or `ap <name> -c` to cancel a pending start.

Active connections keep their configuration snapshot and credentials. Edits take effect on the next explicit start or restart. After network loss, key connections retry with the same snapshot and credentials at increasing intervals of up to 60 seconds. Password connections end on disconnection. Start them again to enter the password.

If a local gateway stops unexpectedly or reconnection fails with a permanent error such as a rejected key, `ap -l` shows `failed` and an error code. Correct the cause and run `ap <name> -r` to retry, or use `ap <name> -c` to close the instance. If the supervisor loses its control socket listener, it shuts down the tunnel.

Diagnostics check configured upstream proxies, host keys, SSH authentication, forwarding policy, and remote port availability. They do not probe Internet reachability. Host keys live in `${XDG_STATE_HOME:-$HOME/.local/state}/ap/known_hosts`; runtime sockets use `XDG_RUNTIME_DIR` or a private temporary directory.

## Development

[mise](https://mise.jdx.dev/lang/rust.html) reads the Rust version, Clippy and rustfmt from [rust-toolchain.toml](rust-toolchain.toml). From the repository root, review [mise.toml](mise.toml) and set up the project once.

```bash
mise trust ./mise.toml
mise install
mise run check       # Check formatting, run Clippy and run the default tests
```

Use `mise tasks` to list all tasks. You can also run Cargo directly in a mise-activated shell or with `mise exec -- cargo <command>`.

```bash
mise run build       # Build target/debug/ap
mise run ap -- -h    # Pass arguments to the debug binary
mise run fmt         # Format Rust sources in place
mise run test        # Run the default tests
mise run msrv        # Check compatibility with the minimum supported Rust version
mise run release     # Build target/release/ap
mise run clean       # Remove host builds and generated Rust documentation
```

The clean task removes `target/debug/`, `target/release/` and `target/doc/`, including the built binaries. It preserves downloaded bundles in `target/ci-artifacts/`, packaged releases in `dist/` and cross-compiled builds.

After changing the toolchain or task tool versions, run `mise lock` and include the updated `mise.lock` in the same change.

### Project layout

| Code | Responsibility |
| --- | --- |
| `src/main.rs`, `src/cli.rs`, `src/presentation.rs` | Process setup, arguments and terminal output |
| [src/application/](src/application/) | Connect, restart, diagnostics, status and shutdown commands |
| [src/model/](src/model/) | Configuration formats, validated connection snapshots and proxy mappings |
| [src/config/](src/config/) | XDG paths, configuration loading and filesystem permission checks |
| `src/doctor.rs`, `src/error.rs`, `src/timeouts.rs` | Diagnostics, error codes and shared connection deadlines |
| [src/gateway/](src/gateway/) | Listener groups, authentication, HTTP forwarding and SOCKS5 |
| [src/ssh/](src/ssh/) | OpenSSH arguments, host keys, master process, multiplexed commands, error classification and watchdog |
| [src/askpass/](src/askpass/), `src/secrets.rs`, `src/process_security.rs` | Password handoff, platform-specific peer checks and credential handling |
| [src/supervisor/](src/supervisor/) | Lifecycle state, bounded retry delays, task supervision and private IPC |
| [tests/](tests/) | Protocol, CLI and opt-in SSH integration tests with shared fixtures in `tests/common/` |
| [scripts/](scripts/) | Release packaging and verification, plus isolated SSH setup and publishing in `scripts/ci/` |

## GitHub Actions

[CI](.github/workflows/ci.yml) runs on pull requests, merge queues and pushes to `main`. It uses the same mise tasks on Linux and macOS, checks the minimum Rust version, validates scripts and exercises real SSH connections in an isolated Linux network namespace. Manual CI runs can also measure throughput.

Run [Release](.github/workflows/release.yml) manually on a branch to test packaging. Manual checks of different commits on the same branch can run independently. The run summary links to a verified bundle for Linux and macOS on x86_64 and ARM64. Only a matching version tag can publish a GitHub Release. See [RELEASING.md](RELEASING.md) for the release procedure.
