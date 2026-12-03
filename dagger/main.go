// Copyright 2026 High Five Labs
// SPDX-License-Identifier: Apache-2.0

// krm-ci's own check, as check.yml runs it, in a pinned container
// (docs/dagger.md, HFL-1010). `dagger call check` runs it; `task
// dagger:check` (hack/dagger.sh) and .github/workflows/dagger.yml make that
// one call, so a red check reproduces on a laptop with the same command.
//
// The steps stay check.yml's: `go test ./...`, then hack/check.sh (`task
// check`: the gate and sync tests, a render of every repository's callers,
// the shared Taskfiles, the licence headers, shellcheck, actionlint and
// zizmor). This module only supplies the toolchain, at the versions the
// repository already pins: Go from go.mod, task from check.yml's
// TASK_VERSION, actionlint, zizmor and gitleaks from ci/krm/tools.sh (by checksum),
// and shellcheck below, which nothing else pins. It needs no credentials:
// zizmor runs its offline audits only.
package main

import (
	"context"
	"fmt"
	"regexp"

	"dagger/ci/internal/dagger"
)

type Ci struct {
	// The repository's working tree.
	Source *dagger.Directory
}

// shellcheck is pinned here: check.yml takes the runner image's
// (ubuntu-24.04: 0.9.0), and a laptop takes its package manager's
// (Homebrew: 0.11.0). Findings differ between versions. The checksums are
// of the release's tarballs, which publish none of their own.
const shellcheckInstall = `
v=v0.11.0
case "$(uname -m)" in
  x86_64)  a=x86_64;  sum=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198 ;;
  aarch64) a=aarch64; sum=12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588 ;;
  *) echo "shellcheck: no pin for $(uname -m)" >&2; exit 1 ;;
esac
f="shellcheck-$v.linux.$a.tar.xz"
curl -fsSL --connect-timeout 20 --max-time 300 --retry 3 -o "/tmp/$f" "https://github.com/koalaman/shellcheck/releases/download/$v/$f"
echo "$sum  /tmp/$f" | sha256sum -c - >/dev/null
tar -xJf "/tmp/$f" -C /tmp
install -m 0755 "/tmp/shellcheck-$v/shellcheck" /usr/local/bin/shellcheck
rm -rf "/tmp/$f" "/tmp/shellcheck-$v"
shellcheck --version
`

func New(
	// The repository. Ignored: git's own state, the local session state
	// and local credential files (.env and the like, keys, cloud
	// credentials), so the build context is what a clean checkout holds
	// plus any uncommitted edits, and no local secret reaches the engine.
	// +defaultPath="/"
	// +ignore=[".git", ".worktrees", "bin", ".coord", ".claude", ".task", "**/__pycache__", "dagger/internal", "dagger/dagger.gen.go", "**/.env", "**/.env.*", "**/.envrc", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/.netrc", "**/.npmrc", "**/.pypirc", "**/.git-credentials", "**/credentials*.json", "**/*service-account*.json", "**/*.tfvars"]
	source *dagger.Directory,
) *Ci {
	return &Ci{Source: source}
}

var (
	toolchainRE = regexp.MustCompile(`(?m)^toolchain go([0-9][0-9.]*)\s*(//.*)?$`)
	goRE        = regexp.MustCompile(`(?m)^go ([0-9][0-9.]*)\s*(//.*)?$`)
	// check.yml's top-level env TASK_VERSION (two spaces of indent, not a
	// job's or a step's), which its setup-task step installs.
	taskRE = regexp.MustCompile(`(?m)^  TASK_VERSION: *['"]?([0-9][^'"\s]*)['"]?\s*$`)
)

// goVersion is the Go go.mod asks for: its toolchain line, else its go line
// (a go line without a patch, "1.25", takes the newest 1.25 image, as
// check.yml's setup-go takes the newest 1.25 release).
func goVersion(gomod string) (string, error) {
	if m := toolchainRE.FindStringSubmatch(gomod); m != nil {
		return m[1], nil
	}
	if m := goRE.FindStringSubmatch(gomod); m != nil {
		return m[1], nil
	}
	return "", fmt.Errorf("go.mod has no toolchain or go line")
}

// Toolchain is the container the check runs in: Go at go.mod's version,
// task at check.yml's TASK_VERSION, ci/krm/tools.sh's actionlint, zizmor and gitleaks,
// shellcheck, python3 and git.
func (m *Ci) Toolchain(ctx context.Context) (*dagger.Container, error) {
	gomod, err := m.Source.File("go.mod").Contents(ctx)
	if err != nil {
		return nil, fmt.Errorf("read go.mod: %w", err)
	}
	gover, err := goVersion(gomod)
	if err != nil {
		return nil, err
	}
	checkyml, err := m.Source.File(".github/workflows/check.yml").Contents(ctx)
	if err != nil {
		return nil, fmt.Errorf("read check.yml: %w", err)
	}
	t := taskRE.FindStringSubmatch(checkyml)
	if t == nil {
		return nil, fmt.Errorf("check.yml's env pins no TASK_VERSION")
	}
	return dag.Container().From("golang:"+gover+"-trixie").
		WithExec([]string{"sh", "-c", "apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 xz-utils >/dev/null && rm -rf /var/lib/apt/lists/*"}).
		WithExec([]string{"bash", "-ceu", shellcheckInstall}).
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("krm-ci-go-mod")).
		WithMountedCache("/root/.cache/go-build", dag.CacheVolume("krm-ci-go-build")).
		// GOTOOLCHAIN=auto: task may ask for a newer Go than go.mod's.
		WithExec([]string{"env", "GOTOOLCHAIN=auto", "GOBIN=/usr/local/bin", "go", "install", "github.com/go-task/task/v3/cmd/task@v" + t[1]}).
		// check.yml's "Tools" step, into a directory of the image's own;
		// hack/check.sh puts `ci/krm/tools.sh --dir` on PATH. Only the
		// script goes in at this step, so the layer is rebuilt only when it
		// changes.
		WithEnvVariable("KRM_TOOLS", "/opt/krm-tools").
		WithFile("/opt/krm-ci/ci/krm/tools.sh", m.Source.File("ci/krm/tools.sh")).
		WithExec([]string{"bash", "/opt/krm-ci/ci/krm/tools.sh", "actionlint", "zizmor", "gitleaks"}).
		// The check itself runs at go.mod's Go, as check.yml does.
		WithEnvVariable("GOTOOLCHAIN", "local"), nil
}

// Check runs check.yml's steps, `go test ./...` and then hack/check.sh, in
// the toolchain container, and fails if either fails.
func (m *Ci) Check(ctx context.Context) (string, error) {
	tc, err := m.Toolchain(ctx)
	if err != nil {
		return "", err
	}
	return tc.
		WithDirectory("/src", m.Source).
		WithWorkdir("/src").
		// The module leaves the repository's .git out (a worktree's is a
		// pointer file the container can't follow). hack/check.sh renders
		// the callers at `git rev-parse HEAD`, the licence check lists
		// files with git ls-files and actionlint finds the workflows
		// through .git: a repository of one commit stands in. Its identity
		// is on that commit only; tests that commit set their own.
		WithExec([]string{"sh", "-ceu", "git init -q && git add -A && git -c user.name=check -c user.email=check@localhost commit -qm check"}).
		WithExec([]string{"bash", "-o", "pipefail", "-c", "go test ./... 2>&1 && hack/check.sh 2>&1"}).
		Stdout(ctx)
}
