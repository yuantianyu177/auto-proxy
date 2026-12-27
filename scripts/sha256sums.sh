#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/release-common.sh
source "$(dirname "${BASH_SOURCE[0]}")/release-common.sh"

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <version> <bundle-directory>" >&2
  exit 2
fi

version="$1"
bundle_directory="$2"
load_release_archives "$version" "$bundle_directory"

checksum_file="${bundle_directory}/SHA256SUMS"
checksum_temporary="$(mktemp "${bundle_directory}/.SHA256SUMS.XXXXXX")"
cleanup() {
  rm -f "${checksum_temporary}"
}
trap cleanup EXIT HUP INT TERM
(
  cd "$bundle_directory"
  release_sha256 -- "${release_archives[@]}"
) > "$checksum_temporary"
chmod 0644 "${checksum_temporary}"
mv -f -- "${checksum_temporary}" "${checksum_file}"
