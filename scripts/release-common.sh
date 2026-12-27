#!/usr/bin/env bash
# Shared by the packaging, checksum and verification scripts. Keep Bash 3.2 support.

# This order also determines the order of SHA256SUMS.
readonly -a RELEASE_TARGETS=(
  aarch64-apple-darwin
  aarch64-unknown-linux-musl
  x86_64-apple-darwin
  x86_64-unknown-linux-musl
)
readonly -a RELEASE_DOCUMENTS=(
  README.md RELEASING.md LICENSE LICENSE-MIT LICENSE-APACHE CHANGELOG.md config.example.toml
)

validate_release_version() {
  if [[ ! "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo "invalid release version: $1" >&2
    return 2
  fi
}

release_archive_base() {
  printf 'ap-v%s-%s' "$1" "$2"
}

release_archive_metadata() {
  local archive_base="$1" document
  printf '%s\n' "drwxr-xr-x ${archive_base}/"
  printf '%s\n' "-rwxr-xr-x ${archive_base}/ap"
  for document in "${RELEASE_DOCUMENTS[@]}"; do
    printf '%s\n' "-rw-r--r-- ${archive_base}/${document}"
  done
}

release_binary_pattern() {
  case "$1" in
    x86_64-unknown-linux-musl)  printf '%s' 'ELF.*x86-64' ;;
    aarch64-unknown-linux-musl) printf '%s' 'ELF.*(aarch64|ARM64)' ;;
    x86_64-apple-darwin)        printf '%s' 'Mach-O.*x86_64' ;;
    aarch64-apple-darwin)       printf '%s' 'Mach-O.*arm64' ;;
    *)
      echo "unsupported release target: $1" >&2
      return 2
      ;;
  esac
}

# Populate release_archives only from known targets, never from a directory glob.
load_release_archives() {
  local version="$1" directory="$2" target archive
  validate_release_version "$version" || return 2
  if [[ ! -d "$directory" || -L "$directory" ]]; then
    echo "bundle directory must be a real directory: $directory" >&2
    return 1
  fi

  release_archives=()
  for target in "${RELEASE_TARGETS[@]}"; do
    archive="$(release_archive_base "$version" "$target").tar.gz"
    if [[ ! -f "$directory/$archive" || -L "$directory/$archive" ]]; then
      echo "release asset must be a regular, non-symlink file: $archive" >&2
      return 1
    fi
    release_archives+=("$archive")
  done
}

release_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}
