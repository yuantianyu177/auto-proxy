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

command -v file >/dev/null || {
  echo "file is required to verify release binary formats" >&2
  exit 1
}
temporary_root="$(mktemp -d)"
cleanup() {
  if [[ -n "${temporary_root}" && -d "${temporary_root}" && ! -L "${temporary_root}" ]]; then
    rm -rf -- "${temporary_root}"
  fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
checksum_file="${bundle_directory}/SHA256SUMS"

if [[ ! -f "${checksum_file}" || -L "${checksum_file}" ]]; then
  echo "release bundle is missing SHA256SUMS" >&2
  exit 1
fi

expected_bundle_entries="$({
  printf '%s\n' "${release_archives[@]}"
  printf '%s\n' "SHA256SUMS"
} | LC_ALL=C sort)"
actual_bundle_entries="$(find "${bundle_directory}" -mindepth 1 -maxdepth 1 -exec basename {} \; | LC_ALL=C sort)"
if [[ "${actual_bundle_entries}" != "${expected_bundle_entries}" ]]; then
  echo "release bundle does not contain the exact asset set" >&2
  exit 1
fi
checksum_entries="$(wc -l < "${checksum_file}" | tr -d ' ')"
if [[ "${checksum_entries}" != "${#release_archives[@]}" ]]; then
  echo "SHA256SUMS should contain ${#release_archives[@]} entries, found ${checksum_entries}" >&2
  exit 1
fi
if ! LC_ALL=C awk '
  NF != 2 || length($1) != 64 || $1 !~ /^[0-9A-Fa-f]+$/ { exit 1 }
' "${checksum_file}"; then
  echo "SHA256SUMS contains a malformed entry" >&2
  exit 1
fi
for file in "${release_archives[@]}"; do
  matches="$(LC_ALL=C awk -v expected="${file}" '$2 == expected { count++ } END { print count + 0 }' "${checksum_file}")"
  if [[ "${matches}" != "1" ]]; then
    echo "SHA256SUMS must contain exactly one entry for ${file}" >&2
    exit 1
  fi
done

(cd "$bundle_directory" && release_sha256 --check SHA256SUMS)

for target in "${RELEASE_TARGETS[@]}"; do
  archive_base="$(release_archive_base "$version" "$target")"
  archive="${bundle_directory}/${archive_base}.tar.gz"
  expected_metadata="$(release_archive_metadata "$archive_base" | LC_ALL=C sort)"
  expected_members="$(printf '%s\n' "$expected_metadata" | cut -d ' ' -f 2- | LC_ALL=C sort)"
  actual_members="$(tar -tzf "${archive}" | LC_ALL=C sort)"
  if [[ "${actual_members}" != "${expected_members}" ]]; then
    echo "archive ${archive_base}.tar.gz does not contain the exact release file set" >&2
    exit 1
  fi

  actual_metadata="$(
    LC_ALL=C tar -tvzf "${archive}" \
      | awk '{ print substr($1, 1, 10), $NF }' \
      | LC_ALL=C sort
  )"
  if [[ "${actual_metadata}" != "${expected_metadata}" ]]; then
    echo "archive ${archive_base}.tar.gz contains an unexpected file type or mode" >&2
    exit 1
  fi

  binary_temporary="${temporary_root}/${target}-ap"
  tar -xOzf "${archive}" "${archive_base}/ap" > "${binary_temporary}"
  binary_description="$(file -b "${binary_temporary}")"
  expected_description="$(release_binary_pattern "$target")"
  if [[ "$target" == *-linux-musl ]]; then
    expected_description+='.*(statically linked|static-pie linked)'
  fi
  if [[ ! "${binary_description}" =~ ${expected_description} ]]; then
    echo "archive binary does not match ${target}: ${binary_description}" >&2
    exit 1
  fi
done
