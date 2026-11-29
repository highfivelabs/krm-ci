#!/usr/bin/env bash
# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
#
# Moves directories out of the checkout before CodeQL's Go extractor runs,
# so it reads them for types only and doesn't extract their source
# (krm-security.yml's codeql-outside input; docs/krm-ci.md, section 7):
#
#   ci/krm/codeql-outside.sh OUT GLOB...
#
# Run from the module root. CodeQL's Go extractor extracts the source of
# every package it loads that sits under the module root of a package it
# was asked for, and only the types of the rest (the module cache, or
# anything that resolves to a path outside, which starts with ".."). A
# directory moved outside is never extracted, only read for types.
# paths-ignore drops files from the database too, but only after the
# extractor has handled them (docs/krm-ci.md, section 7).
#
# Each GLOB is a directory relative to the module root (bash globbing;
# "apis/arm/*/v*"). Each match moves to OUT/<the same path>, and then:
#
#   - every replace in go.mod whose target is in it is pointed at OUT
#     (an upstream checkout, with go.mod files of its own);
#   - a directory with no go.mod in it, part of the main module, becomes a
#     module of its own at OUT,
#     with the main module's path plus its own, the main module's go
#     version and requirements, and go.mod requires and replaces it.
#
# The build still compiles everything, so the analysis sees the moved
# packages' types and signatures; it doesn't see their function bodies.
set -euo pipefail

if (( $# < 2 )); then
  echo "usage: codeql-outside.sh OUT GLOB..." >&2
  exit 2
fi
out="$1"
shift
[[ -f go.mod ]] || { echo "codeql-outside.sh: no go.mod in ${PWD}" >&2; exit 2; }
mkdir -p "${out}"
out="$(cd "${out}" && pwd -P)"
case "${out}/" in
  "$(pwd -P)"/*) echo "codeql-outside.sh: ${out} is inside the checkout" >&2; exit 2 ;;
esac

mod="$(go mod edit -json)"
main_path="$(jq -r .Module.Path <<<"${mod}")"
go_version="$(jq -r .Go <<<"${mod}")"
requires="$(jq -r '.Require // [] | .[] | "\t\(.Path) \(.Version)"' <<<"${mod}")"

shopt -s nullglob
dirs=()
for g in "$@"; do
  # shellcheck disable=SC2206 # the glob is meant to expand here
  matches=(${g})
  for d in "${matches[@]+"${matches[@]}"}"; do
    d="${d%/}"
    d="${d#./}"
    [[ -d "${d}" ]] || continue
    dirs+=("${d}")
  done
done
if (( ${#dirs[@]} == 0 )); then
  echo "codeql-outside.sh: nothing matches $*" >&2
  exit 1
fi
sorted=()
while IFS= read -r d; do sorted+=("${d}"); done < <(printf '%s\n' "${dirs[@]}" | LC_ALL=C sort -u)
dirs=("${sorted[@]}")

moved=()
modules=0
for d in "${dirs[@]}"; do
  # A match inside one already moved went with it.
  inside=false
  for m in "${moved[@]+"${moved[@]}"}"; do
    [[ "${d}/" == "${m}/"* ]] && inside=true && break
  done
  ${inside} && continue
  mkdir -p "${out}/$(dirname "${d}")"
  mv "${d}" "${out}/${d}"
  moved+=("${d}")
  # Repoint the replaces that resolve into it.
  jq -r --arg d "./${d}" '.Replace // [] | .[]
      | select(.New.Path == $d or (.New.Path | startswith($d + "/")))
      | "\(.Old.Path)\(if .Old.Version then "@" + .Old.Version else "" end)\t\(.New.Path)"' <<<"${mod}" |
    while IFS=$'\t' read -r old new; do
      go mod edit -replace="${old}=${out}/${new#./}"
    done
  if [[ -z "$(find "${out}/${d}" -name go.mod -print -quit)" ]]; then
    {
      echo "module ${main_path}/${d}"
      echo
      echo "go ${go_version}"
      if [[ -n "${requires}" ]]; then
        echo
        echo "require ("
        echo "${requires}"
        echo ")"
      fi
    } > "${out}/${d}/go.mod"
    # A last element vN (N >= 2) is a major version suffix to Go, so the
    # module's version must be vN.x.x (apis/arm/compute/v20240701).
    version=v0.0.0
    base="$(basename "${d}")"
    if [[ "${base}" =~ ^v([0-9]+)$ ]]; then
      if (( 10#${BASH_REMATCH[1]} < 2 )); then
        echo "codeql-outside.sh: ${d} ends in ${base}, which can't be a module path; move its parent" >&2
        exit 2
      fi
      version="v$((10#${BASH_REMATCH[1]})).0.0"
    fi
    go mod edit -require="${main_path}/${d}@${version}" -replace="${main_path}/${d}=${out}/${d}"
    modules=$((modules + 1))
  fi
done

echo "codeql-outside.sh: moved ${#moved[@]} directories to ${out} (${modules} of them now modules of their own):"
printf '  %s\n' "${moved[@]}"
