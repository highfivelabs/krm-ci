# The KRM CI baseline

One CI for every KRM extensions repository: the three operator extension
repositories (`config-connector-extensions`, `ack-extensions`,
`aso-extensions`), `krm-rest-runtime` and the twelve vendor repositories
(`*-krm-extensions`). It is defined once and each repository calls it.
Linear: HFL-695. Written 2026-11-24.

**Where it lives:** here, `highfivelabs/krm-ci`, a public repository. A
public repository can only call a reusable workflow from a public one.
tf-infra created it; the code was staged in the private factory repository
until then and moved here with its history.

**Status:** tested offline (`task check`; `check.yml` on every pull
request). No repository calls it yet: the repositories are private on
GitHub Free, where Actions jobs are refused for billing, so `task ci` on
offload stays the merge gate until they go public at launch (HFL-683). Section 9 gives the rollout.

## 1. What the upstream teams do (surveyed 2026-11-24)

Sources: each project's `.github/workflows`, test-infra or `dev/ci`,
lint configs and contributor docs, read through the GitHub API. Azure
Service Operator was also read through our own PR #5844.

| | Azure Service Operator | AWS Controllers for Kubernetes | Config Connector |
| --- | --- | --- | --- |
| **CI system** | GitHub Actions on Microsoft's self-hosted 1ES runners, in a devcontainer | Prow on two EKS clusters; every job is defined centrally in `test-infra` | GitHub Actions, about 200 jobs per PR, with a generated workflow |
| **How a fork PR gets credentialed tests** | A maintainer comments `/ok-to-test sha=<head>`. The SHA is checked three times. There are no stored cloud secrets; the runner's managed identity is the credential | `/ok-to-test` from an org member (stock Prow). It assumes a role in the service team's own test account | It never does. Every presubmit is hermetic (mockgcp + envtest). Contributors record against their own project and commit the HTTP logs |
| **Hermetic layer** | go-vcr record/replay of the envtest suite | none: e2e needs real AWS | mockgcp (160 services) and golden HTTP/object logs |
| **Live layer** | Weekly full live run, plus a kind e2e on each approved PR | Every PR, kind plus pytest against real AWS; soak tests before releases | none in CI |
| **Required status** | Several checks, juggled across workflows | Prow labels and Tide | One gatekeeper (`presubmit-gatekeeper`) and a merge queue |
| **Drift gates** | `verify-no-changes` after format and generate; `go mod tidy -diff` | verify-codegen, CRD compatibility | generate/manifests/docs/fmt then `git diff`; generated-workflow drift; untested-fields |
| **Lint** | golangci v2 with gosec, errorlint, bodyclose, noctx and others; gofumpt; a ban on `%v` | thin (shellcheck, codespell) | golangci (depguard, errorlint, revive), custom analyzers, addlicense |
| **Supply chain** | Every action pinned by SHA, `permissions: {}`, Dependabot with a 7-day cooldown, CodeQL, weekly Trivy, immutable registry | Inconsistent pins, a monthly Trivy | SHA pins in generated workflows, zizmor (org-required), Renovate (Dependabot alerts only) |
| **Missing** | govulncheck, SBOM, signing, Scorecard | signing, SBOM, govulncheck, linters | CodeQL, govulncheck, SBOM, signing |
| **Contributor agreement** | CLA | none | CLA |

## 2. Assessment: what to take and what to leave

**Take:**

1. **Hermetic first** (Config Connector). Every check a fork PR runs needs
   no credentials. We already work this way: mockgcp, moto, the fake
   clouds and recorded cassettes.
2. **A person starts anything live,** on a commit they chose (as Azure
   Service Operator's `/ok-to-test sha=` does).
3. **No cloud, vendor or model credential in GitHub** (HFL-1961). No
   workflow holds one, stored or federated. Azure Service Operator stores no
   cloud keys either; here the runner has no identity at all.
4. **One list, central templates, one line to onboard** (ACK's
   `jobs_config.yaml`), but with GitHub reusable workflows rather than
   Prow.
5. **One required status, a gatekeeper job** (Config Connector).
6. **Regenerate, then `git diff` must be empty** for every generated
   output (all three).
7. **`permissions: {}` and SHA-pinned actions everywhere**, Dependabot
   with a cooldown (Azure Service Operator), zizmor (Config Connector).
8. **A periodic live run to catch recording rot** (Azure Service Operator's
   weekly run). Ours is started by a person (section 6).

**Add, because none of them have it:**

- govulncheck that fails a PR only on what it adds.
- gitleaks on every PR's commits.
- A security review of each pull request, run from outside GitHub (section 5).
- CodeQL and Scorecard on every repository, not just one.
- Signing and SBOMs at release (phase 2, section 9).

**Leave:**

- **Prow.** ACK runs two EKS clusters plus Terraform, Flux and Argo CD
  for it. Reusable workflows on free public runners do the same job.
- **A CLA.** DCO isn't required either. Apache-2.0's inbound=outbound
  clause is enough for now.
- **About 200 jobs per PR.** Each repository has one `test` job, which may
  plan selectively itself (`hack/ci/select.sh`, given `BASE_SHA` and
  `HEAD_SHA`).
- **Live tests on every PR** (ACK). They are expensive and the riskiest
  thing a PR can do, so they run only when a person starts one (section 6).
- **Two dependency bots** (Config Connector). We use Renovate only
  (factory `docs/renovate.md`); Dependabot's version updates are retired
  (HFL-730) and its alerts stay on.

## 3. Shape

```
highfivelabs/krm-ci
  .github/workflows/krm-ci.yml        lint + hermetic test + e2e + the `ci` gatekeeper
  .github/workflows/krm-security.yml  weekly: full gitleaks, govulncheck, zizmor; CodeQL; Scorecard
  .github/workflows/release.yml       CHANGELOG.md changed on main -> factory's release job
  CHANGELOG.md                        every change, and each release's section (Keep a Changelog)
  ci/krm/gate.py                      every gate decision, unit-tested (task check)
  ci/krm/tools.sh                     pinned, checksummed lint and security tools
  ci/krm/{golangci.yml,zizmor.yml,gitleaks.toml}   baseline configs (a repository may override)
  ci/krm/repos.toml                   the one list: each repository and what is particular to it
  ci/krm/callers/                     templates of each repository's thin caller workflows
  ci/krm/sync.py                      renders the callers into each checkout (task krm:sync)

each repository
  .github/workflows/hfl-ci.yml        on pull_request/push/merge_group  -> krm-ci.yml@<sha>
  .github/workflows/hfl-security.yml  weekly + push to main             -> krm-security.yml@<sha>
```

A caller pins krm-ci by commit SHA, with its tag as the comment
(`@<sha> # v1.0.0`). The `uses:` pin and the `ci-ref` input must move
together, so only sync moves them; Renovate's preset leaves
`highfivelabs/krm-ci` alone. No repository changes without its own CI
passing on the change.

Sync overwrites a caller only if it carries its "Rendered by" header. A file
without it was edited by hand: sync leaves it and exits 1, which stops the
pin move until the change is in `repos.toml` or `ci/krm/callers/`. An edit
that keeps the header is still overwritten. Sync deletes the callers it no
longer renders (`RETIRED` in `sync.py`: `hfl-review.yml` and `hfl-live.yml`
since HFL-1961), and only those that carry the header.
`lint_packages` (a script in the repository) adds a `lint-packages` job to `hfl-ci.yml`, so a pull request or a push
lints only its changed Go packages (aso-extensions, HFL-1247, HFL-1315).

### How a change ships

A change to the baseline is a krm-ci pull request that adds its line under
`## [Unreleased]` in `CHANGELOG.md` ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/)).
To release, a pull request turns that section into `## [X.Y.Z] - YYYY-MM-DD`
(patch for a fix, minor for a new input or behavior) with a new, empty
`## [Unreleased]` above it. It can be the change's own pull request. After
the merge, nobody does anything by hand (HFL-881):

1. `.github/workflows/release.yml` sees `CHANGELOG.md` change on main and
   starts factory's `release.yml` for krm-ci. It runs as the
   highfivelabs-release-dispatch App, installed on factory alone with only
   Actions: write. Its keys are krm-ci's `RELEASE_DISPATCH_APP_ID` and
   `RELEASE_DISPATCH_APP_PRIVATE_KEY` secrets. Without them, factory's
   6-hourly schedule tags the release instead.
2. factory's `release.yml` (`factory release`, its `docs/releases.md`) tags
   `vX.Y.Z` on the merge commit that added the section, as an annotated tag
   with the section as its message, and publishes a GitHub release with the
   section as its notes. The App pushes the tag, so workflows that start
   on it run; a tag pushed with `GITHUB_TOKEN` starts none. A section older
   than the newest tag is not tagged (a backfill), and neither is one
   marked `[YANKED]`.
3. It then starts factory's `krm-pin-move.yml`, which runs
   `task krm:sync -- --tag vX.Y.Z` over fresh clones of every repository in
   `ci/krm/repos.toml` and opens one draft pull request in each that changed
   (branch `hfl/krm-ci-vX.Y.Z`, titled "Move krm-ci to vX.Y.Z", "Part of"
   each issue the section names). Each runs the new baseline in its own CI.
   An older pin move still open is closed as superseded. The job marks each
   draft ready once its checks are green; a red one stays in draft.
4. A person merges the pin-move pull requests.

factory's schedule runs the release job every six hours as well, so a
missed event delays a release rather than losing it. To move one
repository by hand, or after a tag someone pushed themselves:
`task krm:sync -- --tag vX.Y.Z --only <repo>` here, or factory's
`krm-pin-move` workflow with that tag (`gh workflow run krm-pin-move.yml -R
highfivelabs/factory -f tag=vX.Y.Z`).

**`sibling-ref` moves only in `repos.toml`, and only forward (HFL-1631).**
Sync renders the profile's `sibling_ref` over whatever a repository's
`hfl-ci.yml` pins, so a pin moved only in the repositories is undone by the
next release. When the rendered commit does not descend from the one a
repository pins, sync writes nothing there and exits 1, which stops
factory's pin move before it opens any pull request. Order is read from the
sibling's own history (a commits-only clone of the public repository), and a
commit that can't be placed counts as backwards. To go back on purpose,
first pin the older commit in the repository's `hfl-ci.yml` by pull request.
A new `sibling_ref` also needs each repository's files regenerated: its
pin-move pull request stays red until that commit is added.

### The contract a repository keeps

The baseline runs the repository's own commands (`repos.toml`). They behave
the same on a laptop, on an offload VM and in CI:

| Input | Operator profile | Vendor profile |
| --- | --- | --- |
| `setup` | `task tools` | none |
| `lint_setup` (lint job and weekly scan, before golangci-lint, govulncheck and CodeQL load the packages) | `task upstream` (go.mod replaces into `third_party/`) | none |
| `codeql_build` (weekly scan, CodeQL's build; section 7) | `go build ./...` | none (autobuild) |
| `codeql_outside` (weekly scan, moved out before that build; section 7) | `third_party` (aso-extensions adds `apis/arm/*/v*`) | none |
| `check` (hermetic) | `task check` | generate, build, vet (including `-tags live`), `go test` |
| `e2e` | `task operator-e2e` | none; grafana and vault run their sandbox live tests |

The grafana and vault live tests run against a server in a local container or
kind cluster and need no secret, so they are an ordinary check (`e2e`,
HFL-1961). The gitlab sandbox tests need no secret either, but GitLab takes 3
to 10 minutes to boot before about 9 minutes of tests, so they stay a run a
person starts.

After `check`, the baseline fails if the working tree changed: generated
files, CRDs and coverage outputs must be committed.

## 4. The pull-request checks (`krm-ci.yml`)

These run on `pull_request`, so a fork gets no secrets and a read-only
token. Nothing in the workflow asks for more.

| Job | Checks | Blocks on |
| --- | --- | --- |
| `lint` | actionlint; zizmor (online: impostor commits, ref confusion); gofmt; golangci-lint (the repository's config or the baseline's, `--new-from-merge-base`); gitleaks over the PR's commits; govulncheck on base and head; dependency review (public repositories) | any finding in what the PR changes (on a push to `main`, in the commits pushed); a reachable vulnerability that is new in the PR's head or the push |
| `test` | no MPL, GPL, AGPL, LGPL, SSPL or BUSL licence header in the repository's own files (`taskfiles/licenses.yml`); the repository's hermetic check; every Go module linked into `licenses_packages` under an accepted licence (on a push, or a PR that changes `go.mod`); "the working tree is clean" | a copyleft or source-available header; a module outside the accepted set and not reviewed in `.licenses-allow.txt`; failure or drift |
| `e2e` | kind end to end, if the repository has one | failure |
| `plan` | whether `lint`, `test`, `e2e` and `duplication-guard` run (a prose-only pull request skips all four; the offload gate's status skips `test` and `e2e`), and `test`'s shards | an unreadable `test_shards` |
| `ci` | the gatekeeper | anything above failed or was cancelled (skipped is fine) |

**The offload gate stands in for `test` and `e2e` (HFL-728).** The operator
repositories' pre-push hook runs `hack/ci/gate.sh`: this same check and e2e,
on the exact commit, on a 16-vCPU offload Spot VM with a warm Go cache
(about 37 GB, more than GitHub's 10 GB cache allows). On success it posts
the commit status `offload/ci`. On GitHub's 4-vCPU runner, starting cold,
the same check took over 90 minutes (config-connector-extensions#170,
ack-extensions#140). So on a pull request, `plan` reads the head commit's
statuses, and `gate.py offload` decides. When the newest `offload/ci` is
success and was posted by a person, `test` and `e2e` are skipped and `ci`
passes on `lint`. A Bot's status never counts: any workflow in the
repository can post one as `github-actions[bot]`, but GitHub lets only a
user with push access post a commit status. A fork's pull request has no
such status, so it runs everything. Pushes to `main` always run `test` and
`e2e`, which also covers what the gate can't: it tested the head, not the
merge with a `main` that moved since. They run with `BASE_SHA` set to the
push's `before`, so an operator repository's selective check
(`hack/ci/select.sh`) judges what the push brought, as merged, rather than
running the whole suite after every merge; each repository's nightly run
covers everything. A push with no usable `before` (a new branch, a forced
push) runs everything. `trust_offload = false` in `repos.toml`
turns this off for a repository. The operator profile has it off since
HFL-818: those repositories are public and a full check fits GitHub's free
runner (in shards where it outgrew one job, below), so their pre-push gate
is opt-in.

**Prose-only pull requests skip every check (HFL-805, HFL-1546).** When
every file a pull request changes is prose no check reads, `plan` says so and
`lint`, `test`, `e2e` and `duplication-guard` are skipped; `ci` still reports, and passes, so a ruleset that
requires `ci` is satisfied. Prose is a fixed list in krm-ci (`gate.py`
`PROSE`): the agent files (`AGENTS.md`, `CLAUDE.md`, at any depth),
`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`,
`LICENSE` and `NOTICE`. It names files, never a type or a directory, because
`docs/*.md` may be generated and checked as current. A repository adds its
own with the `prose-paths` input (globs). A rename counts only if both names
are prose. `plan` lists the files with GitHub's compare of the base and
head, which needs only `contents: read`; 300 files or more (compare's limit)
or any failure to list them means everything runs. The rule is krm-ci's at
`ci-ref`, never the pull request's. Pushes to `main` and merge queues always
run everything. A team-rules sync pull request changes only the root
`AGENTS.md` and `CLAUDE.md`, so it is always prose: only `plan` and `ci` run.

**Shards.** `test_shards = N` (1 to 16) runs `test` as N jobs, `test (1)`
to `test (N)`. Each job's check command gets `KRM_SHARD` (1-based) and
`KRM_SHARDS`, with krm-ci checked out at `KRM_CI_DIR`.
`"${KRM_CI_DIR}/ci/krm/shard.sh" ./...` prints the shard's packages: those
with tests, sorted, every Nth from the shard's index. A repository sets
`test_shards` above 1 only once its check command reads these variables;
until then, every shard would run the whole check. Which shard runs the
static checks is up to the repository (shard 1 is the convention). The
licence steps run in shard 1 only. `ci/krm/shard_test.py` holds that the
shards together print every package with tests exactly once.
config-connector-extensions runs three shards and aso-extensions two
(HFL-1800); their `hack/ci/select.sh` reads the variables. A package is never
split, so the slowest one is the floor: aso-extensions' `test/e2e` takes 23
minutes.

**Licences (HFL-714).** A dependency may be permissive (Apache-2.0, MIT,
BSD, ISC, Zlib, Unicode) or MPL-2.0. MPL code is linked unmodified, never
patched and never copied into our files: the header check catches a copied
file, and config-connector-extensions' decision 41 records the rule. BUSL
(Terraform core since 1.6, Vault, Consul, ...) and the GPL family are never
accepted. A module go-licenses cannot classify fails until someone reviews
it and lists it in the repository's `.licenses-allow.txt` as
`module licence  # why`. The header check runs before the
repository's check. The module check runs after it, because an operator
repository's packages load only once its check has fetched the upstream
checkout. A pull request that changes no `go.mod`, `go.sum` or
`.licenses-allow.txt` links the same modules as its base, so it skips the
module check; every push to `main` runs it. Each repository's
`licenses_packages` in `repos.toml` names the packages: `./...` for the
vendor repositories and the runtime, the binaries for the operators.

**Why govulncheck fails only on what a PR adds:** on 2026-11-24,
`cloudflare-krm-extensions` alone had 14 reachable vulnerabilities (x/net,
x/text and the standard library at `go 1.25.0`). Failing every PR on those
would stop all work on day one. The PR gate stops new vulnerabilities from
coming in. The weekly scan and Renovate clear the existing ones.

## 5. Code review

No workflow here reviews a pull request (HFL-1961). A review runs a model, and
a model needs a credential, so High Five Labs' orchestrator runs the review
from outside GitHub and posts the result on the pull request. It is not a
required check. A contributor needs to do nothing.

The `walkthrough` commit status is not posted by any workflow in these
repositories either: High Five Labs' factory posts it from outside GitHub.

## 6. Live runs

A live run is the only place a pull request's code meets a cloud or vendor
credential, so no GitHub workflow does one (HFL-1961). A maintainer starts it,
on a VM of ours that holds the identity, after reading the change. The command
lives in a private repository. An outside contributor needs no account: every
check their pull request runs is hermetic.

Each repository keeps its live tests and their contract: everything a run makes
is named or tagged with `LIVE_RUN_ID`, and a sweep deletes what carries it.
The sandbox tests that need no secret are in section 3.

## 7. Weekly security (`krm-security.yml`)

- **gitleaks** over the whole history, **govulncheck** over the whole
  module and **zizmor** over every workflow. A finding fails the run, and
  the factory's build doctor files the failed run in Linear (HFL-732).
- **CodeQL** (Go) and **OpenSSF Scorecard**, on public repositories, where
  both are free.
- Schedules are spread across the week (`security_cron` in `repos.toml`).

### What CodeQL analyzes (HFL-913)

CodeQL's Go extractor type-checks every package the build loads, from
source, and extracts the source of each one that sits under the module root
of a package it was asked to build; the rest (the module cache) it reads for
types only. `paths-ignore` does drop Go files from the database: a probe on
ack-extensions scanned 44 of 112 Go files with `services/**` and
`cloudcontrol/**` ignored, and 819 of 976 without. It doesn't keep the
runner alive, though: aso-extensions with `paths-ignore` for
`third_party/**` and `apis/arm/*/v*/**`, and the same build, lost its
runner 4 minutes into the build, and with those directories moved outside
it passes (build 10 minutes, analysis 7). So a database is kept small by
what the build asks for and where the code sits:

- `codeql_build` is the build command, run with CodeQL watching
  (`build-mode: manual`). Empty is autobuild, which the vendor repositories
  and krm-rest-runtime keep. The operator profile builds the repository's
  own module, `go build ./...`. Autobuild ran `go mod tidy` in the upstream
  checkout and extracted thousands of upstream packages.
- `codeql_outside` lists directories (globs) that
  `ci/krm/codeql-outside.sh` moves out of the checkout first. CodeQL then
  reads them for types and signatures, as it does any dependency, and
  doesn't extract or analyze their function bodies. go.mod's replaces into
  them are repointed; a directory of the main module becomes a module of
  its own beside it.

Per repository:

| Repository | CodeQL analyzes | Not analyzed (types only) |
| --- | --- | --- |
| aso-extensions | root-module packages with hand-written Go files (`hack/ci/codeql-build.sh`: `cmd`, `pkg`, `apis` outside `apis/arm/*/v*` and generated-only `customizations`, `hack`, `test`, `generator`) | the generated ARM API types, `apis/arm/<group>/<version>` (192 of the repository's 196 MB of Go); generated `pkg/controllers/arm_resources_gen.go` (stubbed during the build) and generated-only `apis/arm/*/customizations` packages; the upstream checkout, `third_party/` |
| config-connector-extensions | the module, except `cmd/fakecloud` | `third_party/` (Config Connector, its mockgcp and its Terraform provider); `cmd/fakecloud`, a test harness that runs Config Connector's own manager against mockgcp and alone loads its Terraform provider (3,155 packages). No release ships it: the release builds the operator and manager images only, without `-tags fakecloud` |
| ack-extensions | the module | `third_party/` (ACK's code generator and controllers) |

The generated API types are struct definitions, deepcopy, conversions and
ARM serialization, written by the generator rather than by hand. A finding
in them is a finding in the generator, which is analyzed in
`generator/`. Both CodeQL steps also cap CodeQL at 12 GB of the runner's
16 (`ram`), so the runner's agent keeps memory to report with; a CodeQL
that took it all lost the runner ("lost communication", "received a
shutdown signal").

## 8. Repository settings (tf-infra's GitHub provider, at launch)

| Setting | Value |
| --- | --- |
| Ruleset on `main` | Require the `ci` status, one approving review (CODEOWNERS), dismiss stale reviews, linear history, no force push, merge queue on |
| Actions: fork pull request workflows | "Require approval for all external contributors" (GitHub's own gate in front of ours). Set on the organization and every public repository by hand on 2026-11-27 (HFL-805); the GitHub provider has no resource for it |
| Actions: workflow permissions | Read-only `GITHUB_TOKEN` by default; Actions can't approve pull requests |
| Actions: allowed actions | "Selected": GitHub's, `google-github-actions/*`, `aws-actions/*`, `azure/*`, `golangci/*`, `ossf/*`, `arduino/setup-task`, `peter-evans/*`, and require SHA pinning (the org setting `sha_pinning_required`, now false) |
| Security | Secret scanning and push protection; private vulnerability reporting; Dependabot alerts and security updates |
| Environments, variables and secrets | None for CI, review or live runs: a pull request's jobs and `hfl-security.yml` use only `GITHUB_TOKEN`. Publishing is each repository's `release.yml`, from `main` only |
| Actions access | Public repository; callers need no access setting. While a caller is private, a reusable workflow can't check out `highfivelabs/krm-ci` with the caller's `GITHUB_TOKEN`, so the baseline only runs once both are public |
| Files | `SECURITY.md` (report privately through GitHub), `CODEOWNERS` |

## 9. Rollout

1. **This PR.** The baseline, its tests, this design.
2. **Before launch.** These need no Actions minutes.
   - Run the lint tools in `task ci` on offload with `task krm:tools`.
   - Fix what they find (tracked in Linear).
   - Set up tf-infra's repository settings (section 8).
3. **The public home, `highfivelabs/krm-ci`.**
   - tf-infra created it (`terragrunt/prod/github`), and the code moved
     here from factory with its history. Done.
   - Tag `v1.0.0`.
   - The shared Taskfile include moved here too (`taskfiles/`, krm-ci
     v1.1.0), so a fork's PR fetches it with no credentials.
4. **At launch, per repository.**
   - Run `task krm:sync -- --tag vX.Y.Z --only <repo>`, delete its
     old `ci.yml`, and require `ci`.
   - Vendor repositories: `hack/ci.sh` stays the check (`hfl-ci.yml` runs
     it with `RUNTIME` at the sibling checkout) and reads its runtime pin
     from `hfl-ci.yml`'s `sibling-ref`.
   - `krm-rest-runtime`: `hack/ci.sh` too.
   - Operator repositories: `hack/ci/pr.sh check|e2e` keeps their
     selective runs (`hack/ci/select.sh` on BASE_SHA..HEAD_SHA; a push runs
     everything), on GitHub's runners now that the repositories are public.
     Their Taskfile include moves to krm-ci's `taskfiles/`, so the factory
     App (`factory-access`) goes, and with it the reason a fork's pull
     request failed. `nightly.yml` and `release.yml` stay.
   - Start with `cloudflare-krm-extensions`, then the other vendor repos,
     `krm-rest-runtime`, and the operator repos last.
5. **Phase 2: release.**
   - `krm-release.yml`: ko builds (ko writes an SPDX SBOM), cosign keyless
     signing, `actions/attest-build-provenance` (SLSA), and immutable tags.
   - Trivy on the images, installed by checksum rather than through
     trivy-action, whose tags were compromised in 2026.
   - CRD compatibility against the last release (ACK's check).

## 10. Open questions

1. **The repository's name** is decided: `highfivelabs/krm-ci` (the
   builder, 2026-11-24), created through tf-infra.
2. **Sweeps.** The vendor repos have no sweep command. Their live tests
   clean up after themselves, but a killed job leaves whatever it made. Add
   a `live:sweep` task to the vendor template, as gitlab, grafana and vault
   have.
