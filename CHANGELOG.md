# Changelog

Every change to krm-ci is listed here, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) layout, and the
versions follow [Semantic Versioning](https://semver.org/).

A pull request adds its change under `## [Unreleased]`. To release, a pull
request turns that section into `## [X.Y.Z] - YYYY-MM-DD` and opens a new,
empty `## [Unreleased]` above it. When it merges, the release job tags
`vX.Y.Z` on the merge commit, with the section as the tag's message,
publishes a GitHub release, and opens the pin-move pull request in every
repository (docs/krm-ci.md, "How a change ships").

## [Unreleased]

## [1.11.0] - 2027-01-01

### Added

- grafana-krm-extensions and vault-krm-extensions run their sandbox live tests
  as `e2e` on every pull request. They need no secret (HFL-1961).

### Removed

- The `krm-review.yml` and `krm-live.yml` workflows and their callers: no
  GitHub workflow in these repositories holds a cloud, vendor or model
  credential. Sync deletes each repository's `hfl-review.yml` and
  `hfl-live.yml`. Code review and live runs start outside GitHub
  (HFL-1961).

### Fixed

- config-connector-extensions lints only the Go packages a change touches, as
  aso-extensions does. Its whole tree had come to take all of golangci-lint's
  15 minutes, and a pull request failed with no finding (HFL-1959).
- config-connector-extensions' `test` job runs as three shards and
  aso-extensions' as two, and both have 180 minutes instead of 90. Their
  hermetic check had grown to 90 and 75 minutes, and at the limit GitHub
  cancels the job with no test failing (HFL-1800).
- With `lint_packages`, a push lints only the Go packages it changed, as a
  pull request does. golangci-lint already reported only on the pushed lines,
  but it loaded `./...`, and in aso-extensions that ran the runner out of
  memory in about half of the runs on `main` (HFL-1315).

## [1.10.1] - 2026-12-22

### Fixed

- `sibling_ref` is krm-rest-runtime v0.31.0 (`3b1e6112`) for every vendor
  repository, from the one value in the vendor profile. v1.10.0 rendered the
  older commits `repos.toml` still held over the v0.31.0 the repositories had
  pinned themselves for HFL-1167, so they were regenerated with a generator
  that copies description text out of a vendor's specification. A repository
  that took v1.10.0 regenerates in its v1.10.1 pin move (HFL-1631).
- `krm:sync` refuses to move a repository's `sibling-ref` backwards: when the
  rendered commit does not descend from the pinned one, or that can't be
  shown, it writes nothing in that repository and exits 1 (HFL-1631).
- `krm:sync` no longer overwrites a caller workflow that was edited by hand
  (one without its "Rendered by" header); it leaves the file and exits 1. The
  changed-package lint job aso-extensions added by hand, which the v1.10.0
  pin move dropped, is now rendered from `repos.toml` (`lint_packages`)
  (HFL-1620).

## [1.10.0] - 2026-12-22

### Fixed

- The linked-modules licence step judges a push on before..after, as a pull
  request is on its base. A documentation-only push to an operator
  repository no longer fails it for the upstream checkout the skipped check
  never fetched (config-connector-extensions main, HFL-1120).

### Added

- osv-scanner 2.7.1 (`ci/krm/tools.sh`) and a lint step in `krm-ci.yml`
  that fails a pull request on a known-vulnerable package it adds to a
  lockfile of another ecosystem (npm, pip, Cargo...), judged against its
  merge base by `gate.py osv`; on main it only reports. Go modules stay
  govulncheck's. A repository without such a lockfile passes (HFL-1411).
- `taskfiles/vuln.yml`: `vuln:go` (govulncheck) and `vuln:lockfiles`
  (osv-scanner), the same two scans for a repository's own `task check`,
  failing only on what is new against the merge base with `origin/main`
  (HFL-1411).

### Changed

- A team-rules sync pull request passes `hfl/security-review` without a
  model review when it rewrites nothing but the generated `HFL-WORKSPACE`
  block in the root `AGENTS.md`/`CLAUDE.md` (HFL-1408). The block was
  reviewed when its workspace pull request merged. It must be opened and
  pushed by the `highfivelabs-factory[bot]` App on `hfl/workspace-agent-rules`,
  with every commit the App's; anything else is reviewed as before. A live
  run still can't use this status: it carries no `hfl-review-verdict`.
- `duplication-guard` is skipped on a prose-only pull request, as `lint`,
  `test` and `e2e` already were, so a team-rules sync pull request runs only
  `plan` and `ci`, and the required `ci` check passes at once (HFL-1546).
- A security review that can't run because the model credential hit its usage
  limit or is out of credit reports `hfl/security-review` as skipped
  (success, with the reset time when known) instead of an error (HFL-1436).

## [1.9.0] - 2026-12-09

### Changed

- The security review trusts a moved `sibling-ref` that the workflow
  verifies (HFL-1158). Before the model runs, `gate.py siblings` checks each
  `sibling-ref` a pull request adds or moves against the sibling repository:
  the commit is on its `main` and is the commit of a release tag, which
  `.hfl-review/siblings.json` names. The reviewer takes that as a release,
  not a finding, and does not read the sibling's code. Every other added or
  moved `sibling-ref` stays `high`. Before this, a runtime bump could fail
  the review even when the ref was exactly the release tag.

### Fixed

- `task dagger:check` builds again (HFL-1071). The Dagger module's
  OpenTelemetry pins go back to v1.43.0: the Dagger Go SDK at engine v0.21.12
  rewrites `otel/log` to v0.16.0, which can't build with otel v1.47.0 (an
  import cycle). Nothing a caller uses changes.

## [1.8.0] - 2026-12-04

### Fixed

- The security review no longer fails every bump of a first-party Go module
  (krm-rest-runtime) as code it can't see (HFL-1045). Before the model runs,
  the workflow checks each `github.com/highfivelabs/...` version a `go.mod`
  moves to: the tag exists, its commit is on that repository's `main`, and
  go.sum's hash matches sum.golang.org. It hands the reviewer the release's
  own code diff (`.hfl-review/modules.json`), which is reviewed as part of
  the pull request. A bump that fails any check is still `high`.
- A fork's pull request can be reviewed on `pull_request_target`:
  `actions/checkout` v7.0.1 refuses a fork's head there without
  `allow-unsafe-pr-checkout`, and only the review's read-only checkout sets
  it. `ci/krm/workflow_test.py` fails if the
  review would build, run or source anything from the pull request
  (HFL-1007).

### Added

- A Dagger module (`dagger.json`, `dagger/`) that runs check.yml's steps,
  `go test ./...` and `hack/check.sh`, in a pinned toolchain:
  `task dagger:check` locally, `dagger.yml` on GitHub Actions by hand.
  check.yml stays the required check (docs/dagger.md, HFL-1010).

## [1.7.0] - 2026-12-03

### Changed

- The review's caller names its auth mode (`auth`, from `HFL_REVIEW_AUTH`):
  `subscription`, the default, runs only on `CLAUDE_CODE_OAUTH_TOKEN`, and
  `api-key` only on `ANTHROPIC_API_KEY` or the OpenAI key. Each step gets
  just that credential, and `gate.py credential` checks it first. A missing
  subscription token no longer falls back to a paid API key: the review
  stops with an error status that names the mismatch. `openai` needs
  `api-key` (HFL-1000).

## [1.6.0] - 2026-12-02

### Added

- KRM review callers can opt in to an OpenAI Responses model with a scoped
  runner key. The adapter sends a bounded review bundle without tools and
  preserves the existing security gate. Claude remains the default (HFL-985).

### Changed

- The review reads only a pull request's regular files: `krm-review.yml`
  deletes every symlink from the checkout before either pass and lists
  them in the job summary (the diff still shows them). `probe.sh` adds a
  symlink to a file outside the checkout, so a probe run shows whether the
  sandbox alone refuses it (HFL-976).

## [1.5.0] - 2026-11-30

### Added

- Shared upstream duplication guard, v1 inventory and gap declaration contracts,
  and reusable audit/enforcement CI job (HFL-934, #38).
- Config Connector caller opts into inventory audit mode (HFL-933, HFL-935, #39).

## [1.4.0] - 2026-11-29

### Added

- The weekly scan's CodeQL takes a build command (`codeql_build`, build-mode
  manual) and directories to move out of the checkout first
  (`codeql_outside`, `ci/krm/codeql-outside.sh`), so it extracts only the
  repository's own code. The operator profile builds its module with the
  upstream checkout outside; aso-extensions also moves its generated ARM
  API types out, and config-connector-extensions leaves out
  `cmd/fakecloud` (HFL-913).

### Fixed

- CodeQL no longer exhausts the runner in aso-extensions and
  config-connector-extensions: autobuild extracted the generated and
  upstream code along with the repository's own. CodeQL is capped at
  12 GB, and the CodeQL job can free the runner's disk (`free_disk`)
  (HFL-913).

## [1.3.0] - 2026-11-28

### Added

- `CHANGELOG.md`; a merge that adds a version section is tagged and released
  at merge, and the pin moves follow (HFL-881, #31, #35).
- A command comment gets a reaction, and a reply that follows its run
  (HFL-897, #32).
- The review verifies krm-ci pins before the model reads them (HFL-894,
  #33).

## [1.2.9] - 2026-11-28

### Fixed

- A reviewer denied its own input is an error, not a finding (HFL-878, #30).

## [1.2.8] - 2026-11-28

### Fixed

- The reviewer reads a copy of the checkout outside home: on a runner the
  checkout is under `/home/runner`, which the review's settings deny, so the
  review failed closed (HFL-878, #29).
- The review comment says why a run didn't complete, and what to do next
  (HFL-882, #28).

## [1.2.7] - 2026-11-28

### Added

- Members' pull requests are reviewed without `/review`, when the author and
  every commit's author have a write role or above (HFL-837, #24).
- Prose-only pull requests skip lint, test and e2e (HFL-805, #20).
- Operator repositories run test and e2e on GitHub (`trust_offload = false`)
  (HFL-818, #23).

### Changed

- govulncheck v1.10.0; gitleaks allows known placeholder shapes (HFL-815, #22).
- The vendor profile pins krm-rest-runtime `22f47e6` (HFL-811, #26).

### Fixed

- The review uses the subscription token: `--bare` reads only API keys
  (HFL-878, #27).

## [1.2.6] - 2026-11-26

### Changed

- The lint job frees disk in the background, as test and e2e do (HFL-731, #17).

## [1.2.5] - 2026-11-26

### Changed

- The lint job frees disk, and golangci-lint runs with a soft memory limit
  (HFL-714, #16).
- test and e2e free disk in the background (HFL-731, #14).
- krm-security: a finding fails the run, and opens no GitHub issue
  (HFL-732, #15).
- The test job's name is plain (HFL-728, #12).

### Removed

- `dependabot.yml`: Renovate keeps dependencies current (HFL-730, #13).

## [1.2.4] - 2026-11-25

### Added

- Pull requests can trust the offload gate's status; the test job is sharded
  (HFL-728, #10).

### Fixed

- A push to main is judged on what it pushed, from its `before` (HFL-714, #11).

## [1.2.3] - 2026-11-25

### Added

- `govulncheck-packages`: govulncheck looks at the binaries we ship
  (HFL-714, #9).

### Fixed

- govulncheck is rebuilt when the Go version changes (HFL-721, #8).

## [1.2.2] - 2026-11-25

### Added

- `lint-setup-command`: the lint job and the weekly scan fetch what the
  packages build against (HFL-714, #7).

## [1.2.1] - 2026-11-25

### Fixed

- A push is judged on the commits it pushed (#5).

## [1.2.0] - 2026-11-25

### Added

- Licence checks: `taskfiles/licenses.yml` and the `krm-ci.yml` test job
  (HFL-714, #4).

### Changed

- The vendor profile pins the rebuilt runtime (HFL-714).

## [1.1.0] - 2026-11-25

### Added

- `taskfiles/`, moved here from factory, so a fork's pull request fetches the
  shared Taskfile include with no credentials.
- Vendor, runtime and operator profiles for the rollout (HFL-695, #3).

## [1.0.0] - 2026-11-25

### Added

- The KRM CI baseline's first release: `krm-ci.yml`, `krm-review.yml`,
  `krm-live.yml`, `krm-security.yml`, the gate, and the caller templates
  with `sync.py` (HFL-695, #1).

[Unreleased]: https://github.com/highfivelabs/krm-ci/compare/v1.2.9...HEAD
[1.2.9]: https://github.com/highfivelabs/krm-ci/compare/v1.2.8...v1.2.9
[1.2.8]: https://github.com/highfivelabs/krm-ci/compare/v1.2.7...v1.2.8
[1.2.7]: https://github.com/highfivelabs/krm-ci/compare/v1.2.6...v1.2.7
[1.2.6]: https://github.com/highfivelabs/krm-ci/compare/v1.2.5...v1.2.6
[1.2.5]: https://github.com/highfivelabs/krm-ci/compare/v1.2.4...v1.2.5
[1.2.4]: https://github.com/highfivelabs/krm-ci/compare/v1.2.3...v1.2.4
[1.2.3]: https://github.com/highfivelabs/krm-ci/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/highfivelabs/krm-ci/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/highfivelabs/krm-ci/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/highfivelabs/krm-ci/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/highfivelabs/krm-ci/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/highfivelabs/krm-ci/releases/tag/v1.0.0
