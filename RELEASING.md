# Releasing ap

[The release workflow](.github/workflows/release.yml) runs full CI and builds four targets:

- `x86_64-unknown-linux-musl`
- `aarch64-unknown-linux-musl`
- `x86_64-apple-darwin`
- `aarch64-apple-darwin`

Linux binaries must be statically linked. macOS binaries use only an ad-hoc signature with identifier `dev.approxy.ap`; they are not Developer ID signed or notarized. Release notes state this before the matching version section from `CHANGELOG.md`.

Each archive contains one directory with exactly `ap`, `README.md`, `RELEASING.md`, `CHANGELOG.md`, `config.example.toml`, `LICENSE`, `LICENSE-MIT`, and `LICENSE-APACHE`. A bundle contains exactly four archives and `SHA256SUMS`. [verify-release-bundle.sh](scripts/verify-release-bundle.sh) checks hashes, membership, file types, permissions, architectures, and Linux static linking.

The packaging, checksum and verification scripts share [release-common.sh](scripts/release-common.sh). When changing supported platforms, keep its targets and binary format checks in sync with the workflow build matrices. Run packaging commands from the repository root.

## Validate

From a source checkout, complete the [development setup](README.md#development) and run the local checks.

```bash
mise lock --check
mise run check
mise run msrv
```

The release workflow reuses CI's Linux/macOS, MSRV, workflow/script, and isolated sshd checks. Throughput measurement is optional through CI's `run_throughput` input; `enforce_throughput` requires at least 85% of raw OpenSSH throughput.

## Preview a release

From a branch already pushed to GitHub, start a dry run with the GitHub CLI. Leave the version blank to use the package version from `Cargo.toml`.

```bash
gh workflow run release.yml --ref "$(git branch --show-current)" -f version=
```

If GitHub cannot allocate an Apple Silicon runner, append `-f macos_intel=true` to the manual CI or Release command. The [Intel macOS 26 runner](https://github.com/actions/runner-images#available-images) runs the macOS checks and builds both macOS architectures. The fallback has a separate queue and leaves automatic runs unchanged.

Open the run summary to download the verified bundle and review its checksums. The bundle is retained for 30 days. Both Linux archives are checked on native runners by launching the packaged CLI and verifying version, help, list and close operations. Publication depends on both checks passing. Manual runs skip publication.

Before a stable release, test the packaged binaries on real target systems. Cover foreground/background operation, direct and upstream proxy forwarding, interactive password authentication, host-key changes, denied forwarding, port conflicts, reconnection, and cleanup. Confirm credentials stay out of logs, status and process arguments. Acceptance records must not contain secrets or private connection details.

To package an existing target binary:

```bash
bash scripts/package-release.sh aarch64-apple-darwin 0.2.0 \
  target/aarch64-apple-darwin/release/ap dist
```

Once all four archives exist:

```bash
bash scripts/sha256sums.sh 0.2.0 dist
bash scripts/verify-release-bundle.sh 0.2.0 dist
```

## Publish

1. Update `Cargo.toml` and the matching `CHANGELOG.md` version section. Update README and the configuration example when behavior changes.
2. Pass CI and target-system acceptance on the candidate commit, then merge it into the default branch.
3. Push a `v<semver>` tag matching the Cargo version and pointing to a commit reachable from the default branch. Protect `v*` tags with a repository ruleset.
4. Approve the protected `release` environment when required. The workflow verifies the bundle, tag commit, and uploaded asset hashes before publishing its draft. The Release must contain exactly four archives and `SHA256SUMS`, besides GitHub's automatic source archives.

No Apple signing secrets are required.

Before replacing an installed binary, run `ap -c` with the old version. Install the new version and start the required connections again; running supervisors do not switch binaries or configuration automatically.
