#!/usr/bin/env bash
# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
#
# Installs the Dagger CLI at the engine version dagger.json pins, checked
# against the release's checksums, into the directory given (default
# ./.dagger-bin). .github/workflows/dagger.yml runs it, and task dagger:tools
# into bin/ (docs/dagger.md).
set -euo pipefail
dest=${1:-.dagger-bin}
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/.*"engineVersion": *"\(v[^"]*\)".*/\1/p' "$root/dagger.json")
[ -n "$version" ] || { echo "no engineVersion in dagger.json" >&2; exit 1; }
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;; esac
tarball="dagger_${version}_${os}_${arch}.tar.gz"
url="https://github.com/dagger/dagger/releases/download/${version}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Bounded: a stalled download fails in minutes, not at the job's deadline.
fetch() { curl -fsSL --connect-timeout 20 --max-time 300 --retry 3 --retry-delay 5 -o "$1" "$2"; }
fetch "$tmp/$tarball" "$url/$tarball"
fetch "$tmp/checksums.txt" "$url/checksums.txt"
sum="sha256sum"; command -v sha256sum >/dev/null || sum="shasum -a 256"
(cd "$tmp" && grep " ${tarball}\$" checksums.txt | $sum -c - >/dev/null) \
  || { echo "checksum mismatch for $tarball" >&2; exit 1; }
mkdir -p "$dest"
tar -xzf "$tmp/$tarball" -C "$dest" dagger
"$dest/dagger" version
