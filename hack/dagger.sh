#!/usr/bin/env bash
# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
#
# dagger.sh <function> [args...]: `dagger call <function> [args...]` with the
# Dagger CLI at the engine version dagger.json pins (docs/dagger.md,
# HFL-1010). `task dagger:check` runs `hack/dagger.sh check`, and so does
# .github/workflows/dagger.yml.
#
# - The Dagger CLI is bin/dagger (task dagger:tools), else the one on PATH;
#   it must be the version dagger.json pins, or nothing runs.
# - The module ignores .git (dagger/main.go), so a git worktree, whose .git
#   is a pointer file, needs nothing special.
# - No credentials: the check is offline tests and linters.
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: hack/dagger.sh <function> [args...]" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"

want=$(sed -n 's/.*"engineVersion": *"\(v[^"]*\)".*/\1/p' dagger.json)
[ -n "$want" ] || { echo "dagger: no engineVersion in dagger.json" >&2; exit 2; }
if [ -x bin/dagger ]; then dagger=bin/dagger
elif command -v dagger >/dev/null; then dagger=$(command -v dagger)
else echo "dagger: no Dagger CLI: run task dagger:tools" >&2; exit 1; fi
got=$("$dagger" version)
case "$got" in
  "dagger $want "*) ;;
  *) echo "dagger: $dagger is '$got'; dagger.json pins $want: run task dagger:tools" >&2; exit 1 ;;
esac

export DAGGER_NO_NAG=1
echo "dagger call $*"
exec "$dagger" call "$@"
