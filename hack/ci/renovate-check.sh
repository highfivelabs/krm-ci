#!/usr/bin/env bash
# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
#
# Tests of a Renovate pull request in a bare Go image: runs check.yml's steps
# (go test ./... and hack/check.sh), supplying the tools the image lacks:
# task, shellcheck, actionlint, zizmor and gitleaks.
set -euo pipefail
cd "$(dirname "$0")/../.."

gopath="$(go env GOPATH)"
export PATH="${gopath}/bin:${PATH}"

if ! command -v task >/dev/null; then
  task_ver="$(sed -n 's/^  TASK_VERSION: *//p' .github/workflows/check.yml | tr -d "'\" \r")"
  : "${task_ver:?no TASK_VERSION in .github/workflows/check.yml}"
  go install "github.com/go-task/task/v3/cmd/task@v${task_ver}"
fi

if ! command -v shellcheck >/dev/null; then
  apt=(apt-get -qq -o Acquire::Retries=3 -o Acquire::http::Timeout=30)
  DEBIAN_FRONTEND=noninteractive "${apt[@]}" update
  DEBIAN_FRONTEND=noninteractive "${apt[@]}" install -y --no-install-recommends shellcheck >/dev/null
fi

ci/krm/tools.sh actionlint zizmor gitleaks
go test ./...
hack/check.sh
