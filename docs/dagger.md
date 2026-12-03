# krm-ci's check in Dagger (HFL-1010)

`dagger call check` runs check.yml's steps, `go test ./...` and then
`hack/check.sh` (`task check`), in a container with a pinned toolchain.
check.yml stays the required check. This module is the second, portable way
to run the same check, measured against it before anything depends on it.

```sh
task dagger:tools   # the Dagger CLI at dagger.json's engine version, into bin/
task dagger:check   # dagger call check (hack/dagger.sh)
gh workflow run dagger.yml -R highfivelabs/krm-ci --ref <branch>   # the same call on Actions
```

## What it pins

The module only supplies the toolchain; the list of checks stays in
check.yml and `hack/check.sh`.

| Tool | Version | From |
| --- | --- | --- |
| Go | go.mod's (`go 1.25`: the newest 1.25 image, as setup-go takes the newest 1.25) | `golang:<version>-trixie` |
| task | 3.54.0 | check.yml's top-level `TASK_VERSION`, which its setup-task step installs |
| actionlint, zizmor, gitleaks | 1.7.12, 1.33.1, 8.30.1 | `ci/krm/tools.sh`, by checksum (check.yml's "Tools" step) |
| shellcheck | 0.11.0 | `dagger/main.go`, by checksum |
| python3, git | Debian trixie's | the image |

The Dagger engine is v0.21.12, as the other repositories' modules pin it.
No credentials reach the container: zizmor runs its offline audits only
(check.yml passes the read-only `GITHUB_TOKEN`, which adds the online ones),
and the module leaves local credential files out of the build context
(`.env` and the like, keys, `.netrc`, cloud credential JSON, `*.tfvars`;
the list is in `dagger/main.go`).

The module leaves the repository's `.git` out (a worktree's is a pointer
file) and makes a one-commit repository in the container, because
`hack/check.sh` renders the callers at `git rev-parse HEAD`, the licence
check lists files with `git ls-files`, and actionlint finds the workflows
through `.git`.

## Parity with check.yml

Measured 2026-12-03 on the first commit of this change. Same steps, same
result: 136 Python tests and both Go packages pass, and shellcheck,
actionlint and zizmor report nothing, in both.

| Run | Where | Wall time |
| --- | --- | --- |
| check.yml (the required check) | GitHub Actions, ubuntu-24.04 | 16 to 22 s a job (4 runs on main and pull requests, 2026-12-03) |
| `dagger call check`, cold | GitHub Actions, ubuntu-24.04 (run 47221530265) | 99 s for the step, 112 s for the job |
| `dagger call check`, cold | offload VM, e2-standard-2 (2 vCPU, 7 GB) | 350 s and 360 s (two VMs): engine and Go image pulls, apt, shellcheck, compiling task, the three tools, then the check |
| warm, nothing changed | same VM | 1 s (cached) |
| warm, one Python file changed | same VM | 8 s |
| a failing Python test | same VM | fails in 6 s, the test named in the log |
| a shellcheck finding (SC2086) | same VM | fails in 6 s, the finding in the log |
| check.yml's steps without Dagger | same VM | tools 1 s, `go test ./...` 27 s (cold module and build cache), `hack/check.sh` 5 s |

Cost: none either way. krm-ci is public, so GitHub-hosted minutes are free.

Differences found:

- **shellcheck.** check.yml takes the runner image's 0.9.0 (Ubuntu 24.04);
  a Mac takes Homebrew's 0.11.0; the module pins 0.11.0. Nothing differs on
  today's scripts, but findings do differ between versions (factory saw
  0.10 and 0.11 disagree), so the version in check.yml is luck. Pinning it
  in `ci/krm/tools.sh` would fix that for check.yml and the module alike.
- **zizmor's online audits.** check.yml runs them with the read-only
  `GITHUB_TOKEN` (34 suppressed findings); the module has no credentials
  and runs the offline ones (33). That is on purpose: the module must stay
  safe to run anywhere.
- **`task check` is not all of check.yml.** check.yml runs `go test ./...`
  before `hack/check.sh`, and `task check` doesn't, so a laptop's `task
  check` skips the Go tests. The module runs both, as check.yml does.

## Should it replace check.yml?

No. check.yml takes about 20 seconds and costs nothing; Dagger takes
5 to 6 times longer cold on Actions, where every run is cold, and gives the
same result. Keep check.yml as the required check, unchanged. Keep the
module for what it adds: one command that reproduces check.yml's toolchain
on any machine with Docker, and a place to see toolchain drift (the
shellcheck finding above). Revisit only if check.yml and a laptop disagree
again, or if the check grows past what a cold runner does quickly.
