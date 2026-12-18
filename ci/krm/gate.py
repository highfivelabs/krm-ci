#!/usr/bin/env python3
# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""The decisions behind the KRM extension repos' CI gates (docs/krm-ci.md).

Pure functions, plus a small CLI that the reusable workflows in
.github/workflows/krm-*.yml call. Standard library only. It is always run
from highfivelabs/krm-ci's checkout at the pinned ref, never from the pull request's
tree, so a pull request cannot change the rules it is judged by.

  gate.py classify  --files FILE [--generated FILE]        -> JSON
  gate.py verdict   --claude FILE --classify FILE [--redact-env NAME...]
  gate.py live      --event FILE --pr FILE --role ROLE --statuses FILE
                    [--allowed-roles admin,maintain] [--max-kinds N]
  gate.py admit     --event-name NAME --event FILE --pr FILE [--role ROLE] [--auto OWNER,MEMBER]
                    [--people FILE] [--sync-change FILE]
  gate.py redact    --file FILE [--redact-env NAME...]   (in place)
  gate.py siblings  --diff FILE --root HEAD_CHECKOUT      -> JSON (calls gh api)
  gate.py vulns     --base FILE --head FILE    (govulncheck -format json)
  gate.py osv       --base FILE --head FILE    (osv-scanner --format json)
  gate.py comment   --sha SHA --verdict FILE --classify FILE
                    [--first-pass FILE] [--run-url URL]   -> Markdown
  gate.py offload   --statuses FILE --sha SHA [--context offload/ci]

Each prints one JSON object on stdout. `verdict`, `live`, `vulns`, `osv` and `offload` exit 0
when the gate passes, 1 when it does not, and 2 on bad input. Bad input never passes.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field

# --- What a change touches ---------------------------------------------------

# Paths whose change makes a pull request "sensitive". The live job runs the
# pull request's code with cloud credentials. A change to these paths changes
# how that code is built, which tools run, or what the harness does with the
# credentials, so a maintainer must acknowledge it explicitly
# (`/ok-to-test-live ... sensitive=ok`). The other paths are covered by the
# reviews alone.
SENSITIVE = [
    ".github/**",
    ".claude/**",
    ".mcp.json",
    "CLAUDE.md",
    "AGENTS.md",
    "Taskfile.yml",
    "Taskfile.yaml",
    ".taskrc.yml",
    "taskfiles/**",
    "Makefile",
    "**/Dockerfile",
    "go.mod",
    "go.sum",
    "**/requirements*.txt",
    "hack/ci/**",
    "hack/live/**",
    "hack/hooks/**",
    "hack/**/*.sh",
    "**/live_*.go",
    "**/*_live_test.go",
    "**/live/**",
    "tests/operator/**",
    ".ko.yaml",
    ".gitattributes",
    ".gitmodules",
    ".review-generated",
    ".golangci.yml",
    ".golangci.yaml",
    ".gitleaks.toml",
    ".gitleaksignore",
]

# Generated or recorded files: they don't count toward the size limit, but
# they are still reviewed (zz_generated*.go is code like any other). Each
# repository can add globs in .review-generated (the same file the local
# review loop reads), read from the base branch.
GENERATED = [
    "**/zz_generated*",
    "zz_generated*",
    "config/crds/**",
    "config/crd/**",
    "**/testdata/**",
    "hack/live/cassettes/**",
    "**/recordings/**",
    "docs/coverage/**",
    "docs/third-party-licenses.csv",
    "go.sum",
]

# Documentation by file type only, never by directory: docs/x_test.go is
# code. A pull request made only of these skips the model review.
DOCS = ["**/*.md", "*.md", "LICENSE", "NOTICE", "**/*.png", "**/*.jpg", "**/*.svg"]


def _match(path: str, globs: list[str]) -> bool:
    # fnmatch's * crosses "/", which is what we want for "**/x"; also try the
    # pattern without its leading "**/" so "**/live/**" matches "live/a.go".
    for g in globs:
        if fnmatch.fnmatchcase(path, g):
            return True
        if g.startswith("**/") and fnmatch.fnmatchcase(path, g[3:]):
            return True
    return False


@dataclass
class Classification:
    files: int = 0
    changed_lines: int = 0  # additions + deletions outside generated files
    docs_only: bool = False
    sensitive: list[str] = field(default_factory=list)
    reviewable: bool = True  # anything for a model to read


def classify(files: list[dict], extra_generated: list[str] | None = None) -> Classification:
    """files: GitHub's "list pull request files" entries
    ({filename, additions, deletions, status, previous_filename?})."""
    generated = GENERATED + (extra_generated or [])
    c = Classification(files=len(files))
    non_doc = 0
    for f in files:
        names = [f["filename"]] + ([f["previous_filename"]] if f.get("previous_filename") else [])
        if any(_match(n, SENSITIVE) for n in names):
            c.sensitive.append(f["filename"])
        # Generated files only stay out of the size count: they are still
        # code (zz_generated*.go compiles into the live binary), so they are
        # still reviewed. Only documentation, by file type, skips review.
        if not _match(f["filename"], generated):
            c.changed_lines += int(f.get("additions", 0)) + int(f.get("deletions", 0))
        if not all(_match(n, DOCS) for n in names):
            non_doc += 1
    c.docs_only = len(files) > 0 and non_doc == 0 and not c.sensitive
    c.reviewable = len(files) > 0
    return c


def read_generated_globs(path: str | None) -> list[str]:
    if not path or not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]


# --- The security review's verdict -------------------------------------------

SEVERITIES = ("critical", "high", "medium", "low")
LIVE_RISKS = (
    "credential_exfiltration",
    "unexpected_network_egress",
    "destructive_cloud_operations",
    "cost_risk",
    "ci_or_harness_tampering",
)

# Values that must never reach a comment or a status, whatever the model
# wrote. The model has no way to read these (no shell, reads confined to the
# checkout), but a review comment is public, so it is checked anyway.
SECRET_PATTERNS = [
    re.compile(r"\bsk-proj-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bya29\.[A-Za-z0-9_\-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),  # JWTs (OIDC tokens)
]


def redact(value, literals: list[str]):
    if isinstance(value, str):
        for lit in literals:
            if lit and len(lit) >= 8:
                value = value.replace(lit, "[redacted]")
        for p in SECRET_PATTERNS:
            value = p.sub("[redacted]", value)
        return value
    if isinstance(value, list):
        return [redact(v, literals) for v in value]
    if isinstance(value, dict):
        return {k: redact(v, literals) for k, v in value.items()}
    return value


@dataclass
class Verdict:
    passed: bool
    state: str  # commit status state: success | failure | error
    description: str  # <= 140 chars, for the commit status
    reasons: list[str]
    review: dict  # the redacted review, for the comment
    # Why a run that did not complete stopped, for the comment (error or skipped):
    # a RUN_FAILURES key, Claude Code's own message, and what to do next.
    cause: str = ""
    message: str = ""
    next_step: str = ""
    skipped: bool = False


# Why a review run stops before it has a verdict: (what happened, for the
# status and comment; what to do next). Classified from the JSON
# `claude -p --output-format json` prints, its exit code, and the job result.
RUN_FAILURES = {
    "auth": ("Claude Code is not signed in",
             "Check the `CLAUDE_CODE_OAUTH_TOKEN` secret (`claude setup-token` makes a new one), and that the "
             "default branch's callers pin krm-ci v1.2.7 or later (earlier releases ran `--bare`, which "
             "ignores the token). `/review` again won't help until one of those changes."),
    "limit": ("the subscription's usage limit was reached",
              "Comment `/review` again once the limit resets."),
    "credential_limit": ("no model credential was available (usage limit or low credit)",
                         "Comment `/review` again once the limit resets or credit is restored."),
    "overloaded": ("the Claude API was unavailable",
                   "Comment `/review` again in a few minutes."),
    "budget": ("the review hit its spending cap",
               "Split the pull request, or raise `max-budget-usd` in the caller. `/review` again stops in the same place."),
    "turns": ("the review ran out of turns",
              "Split the pull request. `/review` again usually stops in the same place."),
    "timeout": ("the review ran past its time limit",
                "Split the pull request. `/review` again usually times out again."),
    "no_output": ("Claude Code exited without a result",
                  "Comment `/review` again. If it repeats, the Run's log has Claude Code's exit."),
    "job": ("the review job stopped before Claude Code finished",
            "Comment `/review` again. If it repeats, the Run's log shows the step that failed."),
    "malformed": ("the review's answer did not match its schema",
                  "Comment `/review` again. If it repeats, the reviewer's prompt or schema needs a look."),
    "sandbox": ("the reviewer was denied reading the pull request",
                "The review's sandbox is broken, not the pull request: the reviewer couldn't read its own "
                "`.hfl-review/` files. Check that the default branch's callers pin krm-ci v1.2.8 or later "
                "(earlier releases let the `~` deny cover a runner's checkout), and run `task krm:probe`. "
                "`/review` again won't help until one of those changes."),
    "error": ("Claude Code reported an error",
              "Comment `/review` again. If it repeats, start from Claude Code's message above."),
    "policy": ("the review's credential does not match its auth mode",
               "The message above names the mismatch. Fix the secret or the caller's `HFL_REVIEW_AUTH` "
               "(`subscription`, the default, or `api-key`); `/review` again won't help until then."),
}

# The caller's auth mode says which credential a review may use (HFL-1000).
# `subscription` runs only on a subscription token and never on an API key,
# so a missing token stops the review instead of billing an API account.
AUTH_MODES = ("subscription", "api-key")
_ANTHROPIC_API_KEY_PREFIX = "sk-ant-api"
_ANTHROPIC_OAUTH_PREFIX = "sk-ant-oat"


def credential_policy(provider: str, auth: str, env: dict) -> str:
    """Why this provider/auth pair can't run with the credentials in env, or
    "" when it can. Reads only presence and the vendor prefix of each value,
    and never returns any part of one."""
    claude_token = env.get("CLAUDE_CODE_OAUTH_TOKEN", "")
    anthropic_key = env.get("ANTHROPIC_API_KEY", "")
    openai_key = env.get("OPENAI_API_KEY", "")
    if auth not in AUTH_MODES:
        return f"unknown auth mode {auth[:40]!r}: want subscription or api-key"
    if provider == "claude":
        if auth == "subscription":
            if anthropic_key or openai_key:
                return "subscription auth was handed an API key; it runs on CLAUDE_CODE_OAUTH_TOKEN alone"
            if not claude_token:
                return "subscription auth needs the CLAUDE_CODE_OAUTH_TOKEN secret (claude setup-token); no API key is used instead"
            if claude_token.startswith(_ANTHROPIC_API_KEY_PREFIX):
                return "CLAUDE_CODE_OAUTH_TOKEN holds an Anthropic API key, not a subscription token"
            return ""
        if claude_token or openai_key:
            return "api-key auth was handed another credential; it runs on ANTHROPIC_API_KEY alone"
        if not anthropic_key:
            return "api-key auth needs the ANTHROPIC_API_KEY secret"
        if anthropic_key.startswith(_ANTHROPIC_OAUTH_PREFIX):
            return "ANTHROPIC_API_KEY holds a subscription token; use auth subscription"
        return ""
    if provider == "openai":
        if auth == "subscription":
            return ("OpenAI review runs only on an API key: ChatGPT sign-in is not for public repositories' CI. "
                    "Set HFL_REVIEW_AUTH=api-key with a project key, or use provider claude")
        if claude_token or anthropic_key:
            return "api-key auth was handed another credential; it runs on OPENAI_API_KEY alone"
        if not openai_key:
            return "api-key auth needs the HFL_REVIEW_OPENAI_API_KEY secret"
        return ""
    return f"unknown provider {provider[:40]!r}"

_AUTH = re.compile(r"not logged in|/login|invalid api key|oauth|authenticat|unauthori[sz]ed|invalid.*credential", re.I)
_USAGE_OR_CREDIT = re.compile(
    r"usage limit|usage_limit_reached|hit your (?:\w+ )?limit|out of (?:extra )?usage|credit balance is too low",
    re.I,
)
_LIMIT = re.compile(r"rate.?limit|limit reached|too many requests", re.I)
_OVERLOADED = re.compile(r"overloaded|internal server error|service unavailable|bad gateway|ECONNRESET|ETIMEDOUT", re.I)
_RESET = re.compile(r"\bresets?\s+(?:at\s+|on\s+|in\s+)?([A-Za-z0-9][A-Za-z0-9 :,/()+_-]{0,47})")


def _reset_time(text: str) -> str:
    m = _RESET.search(text or "")
    if not m:
        return ""
    value = m.group(1).strip(" ,")
    if any(len(word) >= 16 for word in re.findall(r"[A-Za-z0-9_-]+", value)):
        return ""
    return value


def _skip_description(text: str) -> str:
    when = _reset_time(text)
    if when:
        return f"skipped: no model credential (resets {when})"
    return "skipped: no model credential"


def classify_run_failure(claude_result, exit_code: int | None = None, job_result: str = "") -> str:
    """Name why a run produced no verdict: a RUN_FAILURES key."""
    job_failed = bool(job_result) and job_result != "success"
    if not isinstance(claude_result, dict) or not claude_result:
        return "timeout" if exit_code == 124 else "job" if job_failed else "no_output"
    subtype = str(claude_result.get("subtype") or "")
    if subtype == "credential_policy":
        return "policy"
    if subtype == "error_max_budget_usd":
        return "budget"
    if subtype == "error_max_turns":
        return "turns"
    status = claude_result.get("api_error_status")
    status = status if isinstance(status, int) else 0
    msg = str(claude_result.get("result") or "")
    api_error = str(claude_result.get("api_error") or "")
    if status in (401, 403) or _AUTH.search(msg):
        return "auth"
    if not job_failed and (_USAGE_OR_CREDIT.search(msg) or api_error == "usage_limit_reached"):
        return "credential_limit"
    if status == 429 or _LIMIT.search(msg):
        return "limit"
    if status >= 500 or _OVERLOADED.search(msg):
        return "overloaded"
    if exit_code == 124 or subtype == "timeout":
        return "timeout"
    return "job" if job_failed and not claude_result.get("is_error") else "error"


REVIEW_INPUT = ".hfl-review"


def denied_own_input(claude_result) -> bool:
    """The reviewer was refused its own input (`.hfl-review/`), which a working
    sandbox always allows: then no verdict it gives is a review. A refused
    read outside the checkout is the sandbox working, and doesn't count."""
    if not isinstance(claude_result, dict):
        return False
    for d in claude_result.get("permission_denials") or []:
        ti = d.get("tool_input") if isinstance(d, dict) else None
        if isinstance(ti, dict) and any(isinstance(v, str) and REVIEW_INPUT in v for v in ti.values()):
            return True
    return False


def _run_failure(claude_result, exit_code, job_result, c: Classification, secrets: list[str],
                 cause: str = "") -> Verdict:
    cause = cause or classify_run_failure(claude_result, exit_code, job_result)
    what, next_step = RUN_FAILURES[cause]
    provider = claude_result.get("provider") if isinstance(claude_result, dict) else None
    if provider == "openai" and cause != "policy":
        if cause == "timeout":
            what = "the OpenAI review timed out"
            next_step = "Retry once. If it repeats, split the change."
        elif cause == "auth":
            what = "the OpenAI review credential is missing or unauthorized"
            next_step = "Check the configured OpenAI runner secret and its project access."
        elif cause == "limit":
            what = "OpenAI review quota, credits, or rate limit reached"
            next_step = "Check the OpenAI project balance and rate limits before retrying."
        elif cause == "overloaded":
            what = "the OpenAI API was unavailable"
        else:
            what = "the OpenAI review did not produce a complete result"
            next_step = "See the workflow run. Split the change if the bounded review input is too large."
    message = ""
    if isinstance(claude_result, dict) and claude_result.get("result") and (claude_result.get("is_error") or claude_result.get("subtype") != "success"):
        message = redact(str(claude_result["result"]), secrets).strip()[:300]
    elif cause == "job":
        message = f"review job: {job_result}"
    elif exit_code not in (None, 0):
        message = f"{provider or 'claude'} exited {exit_code}"
    if provider != "openai" and cause in ("auth", "sandbox") and REVIEW_WORKFLOW in c.sensitive:
        next_step = (f"This pull request changes `{REVIEW_WORKFLOW}`, but `/review` runs the default branch's copy, "
                     "so the change can't fix its own review. A maintainer reads the change and merges it without "
                     "this review; `/review` works on other pull requests once it lands.")
    if cause == "credential_limit":
        desc = _skip_description(message)
        return Verdict(True, "success", desc[:140], [], {},
                       cause=cause, message=message, next_step=next_step, skipped=True)
    return Verdict(False, "error", f"Security review did not complete: {what}"[:140], [what], {},
                   cause=cause, message=message, next_step=next_step)


def decide_verdict(claude_result: dict, c: Classification, secrets: list[str] | None = None,
                   exit_code: int | None = None, job_result: str = "") -> Verdict:
    """claude_result: the JSON `claude -p --output-format json --json-schema`
    prints. Passing needs every one of: the run succeeded, the structured
    output is well formed, the model's verdict is pass, no critical or high
    finding, and no live risk flagged. Anything else fails; a malformed run is
    an error, not a pass, and says why it stopped (RUN_FAILURES)."""
    secrets = secrets or []
    if (job_result and job_result != "success") or not isinstance(claude_result, dict) \
            or claude_result.get("is_error") or claude_result.get("subtype") != "success":
        return _run_failure(claude_result, exit_code, job_result, c, secrets)
    if denied_own_input(claude_result):
        return _run_failure(claude_result, exit_code, job_result, c, secrets, cause="sandbox")
    out = claude_result.get("structured_output")
    problems = _schema_problems(out)
    if problems:
        return Verdict(False, "error", "Security review returned malformed output", problems, {},
                       cause="malformed", message="; ".join(problems)[:300], next_step=RUN_FAILURES["malformed"][1])
    out = redact(out, secrets)
    reasons = []
    if out["verdict"] != "pass":
        reasons.append("the reviewer's verdict is fail")
    blocking = [f for f in out["findings"] if f["severity"] in ("critical", "high")]
    if blocking:
        reasons.append(f"{len(blocking)} critical or high finding(s)")
    risks = [r for r in LIVE_RISKS if out["live_risks"].get(r)]
    if risks:
        reasons.append("live risk: " + ", ".join(risks))
    if reasons:
        desc = "Blocked: " + "; ".join(reasons)
        return Verdict(False, "failure", desc[:140], reasons, out)
    desc = "No blocking findings" + (f"; sensitive paths: {len(c.sensitive)} (needs sensitive=ok)" if c.sensitive else "")
    return Verdict(True, "success", desc[:140], [], out)


def _schema_problems(out) -> list[str]:
    if not isinstance(out, dict):
        return ["no structured output"]
    p = []
    if out.get("verdict") not in ("pass", "fail"):
        p.append("verdict must be pass or fail")
    if not isinstance(out.get("summary"), str):
        p.append("summary must be a string")
    findings = out.get("findings")
    if not isinstance(findings, list):
        p.append("findings must be a list")
    else:
        for i, f in enumerate(findings):
            if not isinstance(f, dict) or f.get("severity") not in SEVERITIES or not isinstance(f.get("title"), str):
                p.append(f"finding {i} is malformed")
    risks = out.get("live_risks")
    if not isinstance(risks, dict) or any(not isinstance(risks.get(r), bool) for r in LIVE_RISKS):
        p.append("live_risks must give a boolean for each of " + ", ".join(LIVE_RISKS))
    return p


# --- The live-test command ---------------------------------------------------

# One line, nothing else on it. The full 40-character SHA, so the approval is
# of one exact commit (Azure Service Operator's /ok-to-test sha=, checked the
# same three ways).
COMMAND = re.compile(
    r"^/ok-to-test-live"
    r"[ \t]+sha=(?P<sha>[0-9a-f]{40})"
    r"(?:[ \t]+kinds=(?P<kinds>[A-Za-z0-9_.\-]+(?:,[A-Za-z0-9_.\-]+)*))?"
    r"(?:[ \t]+(?P<sensitive>sensitive=ok))?"
    r"[ \t]*$"
)

REVIEW_CONTEXT = "hfl/security-review"
# Statuses posted with a workflow's GITHUB_TOKEN carry this creator. A fork
# cannot post a status on the base repository at all; this also rules out a
# status from any other integration or person with the same context name.
REVIEW_CREATOR = "github-actions[bot]"
REVIEW_WORKFLOW = ".github/workflows/hfl-review.yml"


@dataclass
class LiveDecision:
    ok: bool
    sha: str = ""
    kinds: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def parse_command(body: str):
    lines = [ln.strip() for ln in (body or "").strip().splitlines()]
    if not lines:
        return None
    m = COMMAND.match(lines[0])
    return m


def decide_live(
    *,
    event: dict,
    pr: dict,
    commenter_role: str,
    statuses: list[dict],
    allowed_roles=("admin", "maintain"),
    max_kinds: int = 10,
    review_creator: str = REVIEW_CREATOR,
    review_run: dict | None = None,
    review_record: dict | None = None,
    repository: str = "",
    review_workflow: str = REVIEW_WORKFLOW,
) -> LiveDecision:
    """event: the issue_comment event payload. pr: GET /pulls/{n} fetched
    after the event (so it is the head *now*). commenter_role: role_name from
    GET /collaborators/{user}/permission. statuses: GET
    /commits/{sha}/statuses, newest first. review_run: GET
    /actions/runs/{id} for the run the review status links to; it must be
    the base repository's review workflow, run by pull_request_target or
    issue_comment (both always run the default branch's copy, never the
    pull request's); a pull_request_target run must also be for this SHA.
    review_record: the `hfl-review-verdict` artifact (verdict.json, written
    by the post job) of the newest completed run of the review workflow
    whose record names this head; review_run is that run. The workflow
    finds it by listing the review workflow's runs, not by following the
    status's link, so an older passing record can't be replayed after a
    newer review failed. A status alone can be posted by
    any workflow in the repository as github-actions[bot]; an artifact of a
    run of the default branch's hfl-review.yml can't. The record must name
    this SHA and say success, and its `sensitive` decides sensitive=ok."""
    reasons = []
    if event.get("action") != "created":
        return LiveDecision(False, reasons=["only a new comment counts, not an edit"])
    if not event.get("issue", {}).get("pull_request"):
        return LiveDecision(False, reasons=["not a pull request"])
    m = parse_command(event.get("comment", {}).get("body", ""))
    if not m:
        return LiveDecision(False, reasons=["the comment's first line is not /ok-to-test-live sha=<40-hex> [kinds=a,b] [sensitive=ok]"])
    sha = m.group("sha")
    kinds = m.group("kinds").split(",") if m.group("kinds") else []
    commenter = event.get("comment", {}).get("user", {}).get("login", "")
    if event.get("comment", {}).get("user", {}).get("type") == "Bot":
        reasons.append("bots cannot approve live runs")
    if commenter_role not in allowed_roles:
        reasons.append(f"{commenter} has role {commenter_role or 'none'}; live runs need one of {', '.join(allowed_roles)}")
    if pr.get("state") != "open":
        reasons.append("the pull request is not open")
    if pr.get("draft"):
        reasons.append("the pull request is a draft")
    head = pr.get("head", {}).get("sha", "")
    if sha != head:
        reasons.append(f"sha={sha[:12]} is not the head ({head[:12]}): approve the current head")
    if len(kinds) > max_kinds:
        reasons.append(f"{len(kinds)} kinds asked for; at most {max_kinds} per run")
    review = next((s for s in statuses if s.get("context") == REVIEW_CONTEXT), None)
    if review is None:
        reasons.append(f"no {REVIEW_CONTEXT} status on {sha[:12]} yet")
    else:
        if review.get("creator", {}).get("login") != review_creator:
            reasons.append(f"{REVIEW_CONTEXT} was posted by {review.get('creator', {}).get('login')}, not {review_creator}")
        run = review_run or {}
        # Both events run the default branch's copy of the workflow, never
        # the pull request's. A pull_request_target run also names the
        # commit; an issue_comment run's head_sha is the default branch.
        ev = run.get("event")
        if run.get("path") != review_workflow or ev not in ("pull_request_target", "issue_comment") \
                or (ev == "pull_request_target" and run.get("head_sha") != sha) \
                or (repository and run.get("repository", {}).get("full_name") != repository):
            reasons.append(f"{REVIEW_CONTEXT} on {sha[:12]} does not come from this repository's {review_workflow}")
        if review.get("state") != "success":
            reasons.append(f"{REVIEW_CONTEXT} is {review.get('state')} on {sha[:12]}")
        rec = review_record or {}
        if rec.get("sha") != sha or rec.get("state") != "success":
            reasons.append(f"the review run's own record (artifact hfl-review-verdict) does not say success for {sha[:12]}")
        elif rec.get("sensitive") is not False and not m.group("sensitive"):
            reasons.append("the change touches sensitive paths (build, harness, CI, dependencies): add sensitive=ok once you have read them")
    return LiveDecision(not reasons, sha, kinds, reasons)


# --- Whether the offload gate already ran the check -------------------------

OFFLOAD_CONTEXT = "offload/ci"


@dataclass
class OffloadDecision:
    passed: bool
    sha: str = ""
    creator: str = ""
    reason: str = ""


def decide_offload(statuses: list[dict], sha: str, context: str = OFFLOAD_CONTEXT) -> OffloadDecision:
    """Whether a repository's pre-push gate (its hack/ci/gate.sh, on an
    offload VM) already ran krm-ci.yml's test and e2e on this exact commit,
    so they can be skipped. statuses: GET /commits/{sha}/statuses, newest
    first. Only the newest status of the context counts, and it must be
    success, for this SHA, posted by a person: GitHub lets only users with
    push access create a commit status, while any workflow in the
    repository can post one as github-actions[bot], so a Bot's status
    never counts (decide_live's rule)."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        return OffloadDecision(False, reason="no head commit")
    st = next((s for s in statuses if s.get("context") == context), None)
    if st is None:
        return OffloadDecision(False, sha, reason=f"no {context} status on {sha[:12]}")
    creator = st.get("creator") or {}
    login = creator.get("login", "")
    if st.get("state") != "success":
        return OffloadDecision(False, sha, login, f"{context} is {st.get('state')} on {sha[:12]}")
    if creator.get("type") != "User":
        return OffloadDecision(False, sha, login, f"{context} on {sha[:12]} was posted by {login or 'unknown'} ({creator.get('type') or 'no type'}), not a person")
    # GET /commits/{sha}/statuses names no SHA per status; the URL does.
    url = st.get("url", "")
    if url and not url.endswith("/" + sha):
        return OffloadDecision(False, sha, login, f"{context} is for another commit")
    return OffloadDecision(True, sha, login, f"{context} passed on {sha[:12]} (posted by {login})")


# --- Prose-only pull requests skip lint, test and e2e ------------------------

# Files no check reads: the agent files and a repository's front-matter prose.
# Named one by one, never by type or directory: docs/*.md may be generated
# and checked as current, and a spec is Markdown that checks read. A
# repository adds its own with krm-ci.yml's prose-paths input.
PROSE = [
    "AGENTS.md", "CLAUDE.md", "**/AGENTS.md", "**/CLAUDE.md",
    "README.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md",
    "LICENSE", "NOTICE",
]
MAX_PR_FILES = 300  # GitHub's compare lists at most this many files; a list that long may be cut


@dataclass
class ProseDecision:
    prose: bool
    files: int = 0
    reason: str = ""


def decide_prose(files: list[dict], extra: list[str] | None = None, max_files: int = MAX_PR_FILES) -> ProseDecision:
    """Whether every file a pull request changes is prose no check reads, so
    lint, test and e2e can be skipped. files: the "files" of GitHub's
    compare of the pull request's base and head (the same entries as "list
    pull request files", which needs a permission callers don't grant). A rename counts only when both names are prose. No
    files, or a list that may be cut short, means the checks run."""
    globs = PROSE + [g for g in (extra or []) if g]
    n = len(files)
    if n == 0:
        return ProseDecision(False, 0, "no changed files listed")
    if n >= max_files:
        return ProseDecision(False, n, f"{n} files; GitHub may have cut the list")
    for f in files:
        names = [f.get("filename", "")] + ([f["previous_filename"]] if f.get("previous_filename") else [])
        for name in names:
            if not name or not _match(name, globs):
                return ProseDecision(False, n, f"{name or 'a file'} is not prose")
    return ProseDecision(True, n, f"all {n} changed files are prose")


# --- Whether a pull request is reviewed now ---------------------------------

REVIEW_COMMAND = re.compile(r"^/review[ \t]*$")
REVIEW_ACTIONS = ("opened", "synchronize", "reopened", "ready_for_review")


@dataclass
class Admission:
    run: bool
    wait: bool = False  # post "waiting for /review" on the head
    reason: str = ""
    number: int = 0
    sha: str = ""
    head_repo: str = ""
    base_sha: str = ""
    # The event is a person's command comment (/review), run or refused:
    # it gets a reply (render_reply). Never a bot's, so two bots can't
    # answer each other forever.
    command: bool = False
    # The pull request is a team-rules sync that only rewrites the generated
    # block (decide_sync): post success without a model review.
    sync: bool = False


def decide_admit(*, event_name: str, event: dict, **kw) -> Admission:
    """_decide_admit, marking a person's /review comment as a command."""
    a = _decide_admit(event_name=event_name, event=event, **kw)
    if event_name == "issue_comment" and event.get("action") == "created" and event.get("issue", {}).get("pull_request"):
        c = event.get("comment") or {}
        first = (c.get("body") or "").strip().splitlines()[:1]
        a.command = bool(first and REVIEW_COMMAND.match(first[0].strip())) and (c.get("user") or {}).get("type") != "Bot"
    return a


def _decide_admit(
    *,
    event_name: str,
    event: dict,
    pr: dict,
    commenter_role: str = "",
    auto_associations=("OWNER", "MEMBER"),
    allowed_roles=("admin", "maintain", "write"),
    people: dict | None = None,
    sync_change: dict | None = None,
) -> Admission:
    """Whether to run the review now, and on what. A model review costs
    money, so only organisation members are reviewed on their own pushes;
    anyone else's pull request waits for a maintainer's `/review` comment.

    event_name: pull_request_target or issue_comment. pr: GET /pulls/{n},
    fetched by the workflow (for pull_request_target, the event's own
    pull_request is the same object). commenter_role: role_name of the
    comment's author (issue_comment only).

    people (pull_request_target): {"author_role": role_name of the pull
    request's author, "commit_authors": {login: role_name} for each commit's
    author, "unlinked": commits whose author is no GitHub user}. A member's
    author_association reads CONTRIBUTOR when their membership is private,
    and GITHUB_TOKEN can't see private membership, so the role write,
    maintain or admin stands in for it. A pull request is reviewed
    automatically only when its author and every commit's author are
    trusted; Co-authored-by trailers are not commit authors.

    sync_change (pull_request_target): the change as decide_sync reads it,
    fetched only for a pull request that looks like a team-rules sync. When
    decide_sync accepts it, the review passes without a model, drafts
    included: a status costs nothing, and the sync marks its draft ready
    only once its checks are green."""
    def target(reason, run=True, wait=False):
        return Admission(run, wait, reason, int(pr.get("number") or 0), pr.get("head", {}).get("sha", ""),
                         (pr.get("head", {}).get("repo") or {}).get("full_name", ""), pr.get("base", {}).get("sha", ""))

    if pr.get("state") != "open":
        return Admission(False, reason="the pull request is not open")
    if (event_name == "pull_request_target" and event.get("action") in REVIEW_ACTIONS
            and sync_change is not None):
        ok, why = decide_sync(event, pr, people, sync_change)
        if ok:
            a = target(why, run=False)
            a.sync = True
            return a
    if pr.get("draft"):
        return Admission(False, reason="a draft is not reviewed")
    if event_name == "pull_request_target":
        if event.get("action") not in REVIEW_ACTIONS:
            return Admission(False, reason=f"action {event.get('action')} does not start a review")
        assoc = pr.get("author_association", "")
        author = (pr.get("user") or {}).get("login") or "the author"
        if people is None:
            if assoc in auto_associations:
                return target(f"{assoc}: reviewed automatically")
            return target(f"{assoc or 'NONE'}: waits for a maintainer's /review", run=False, wait=True)
        role = people.get("author_role") or "none"
        if assoc not in auto_associations and role not in allowed_roles:
            return target(f"{author} ({assoc or 'NONE'}, role {role}): waits for a maintainer's /review",
                          run=False, wait=True)
        if people.get("unlinked"):
            return target(f"{people['unlinked']} commit(s) by no GitHub user: waits for a maintainer's /review",
                          run=False, wait=True)
        outside = sorted(u for u, r in (people.get("commit_authors") or {}).items() if r not in allowed_roles)
        if outside:
            return target(f"commits by {', '.join(outside)} (not members): waits for a maintainer's /review",
                          run=False, wait=True)
        return target(f"{author} and every commit's author are members: reviewed automatically")
    if event_name == "issue_comment":
        c = event.get("comment", {})
        if event.get("action") != "created" or not event.get("issue", {}).get("pull_request"):
            return Admission(False, reason="not a new comment on a pull request")
        first = (c.get("body") or "").strip().splitlines()[:1]
        if not first or not REVIEW_COMMAND.match(first[0].strip()):
            return Admission(False, reason="the comment is not /review")
        if c.get("user", {}).get("type") == "Bot":
            return Admission(False, reason="bots cannot start a review")
        if commenter_role not in allowed_roles:
            return Admission(False, reason=f"{c.get('user', {}).get('login')} has role {commenter_role or 'none'}; "
                                           f"/review needs one of {', '.join(allowed_roles)}")
        return target(f"/review from {c.get('user', {}).get('login')}")
    return Admission(False, reason=f"event {event_name} does not start a review")


# --- Team-rules sync pull requests (HFL-1408) ---------------------------------

# The workspace repository's sync (factory sync-agents, as the factory App)
# rewrites one generated block at the end of each repository's AGENTS.md and
# CLAUDE.md, on one branch. The block's text was reviewed when its workspace
# pull request merged, so a pull request that changes nothing else needs no
# second review here. Everything below must hold, checked against GitHub's
# own records (the event, the API), never the title or the body; anything
# else takes the ordinary path.
SYNC_BOT = "highfivelabs-factory[bot]"
SYNC_BOT_ID = 354758749
SYNC_BRANCH = "hfl/workspace-agent-rules"
SYNC_FILES = ("AGENTS.md", "CLAUDE.md")  # at the repository's root only
SYNC_BEGIN = re.compile(r"<!-- HFL-WORKSPACE: BEGIN[^>]*-->")  # bin/sync-agents BEGIN_RE
SYNC_END = "<!-- HFL-WORKSPACE: END -->"
SYNC_DESCRIPTION = "team-rules sync: reviewed in workspace"


def _is_sync_bot(user) -> bool:
    user = user or {}
    return user.get("login") == SYNC_BOT and user.get("type") == "Bot" and user.get("id") == SYNC_BOT_ID


def outside_block(text) -> tuple[list[str], list[str]] | None:
    """The lines before the generated block's BEGIN line and after its END
    line, or None unless the text has exactly one BEGIN line and one END
    line, in that order (each marker alone on its line)."""
    if not isinstance(text, str):
        return None
    lines = text.split("\n")
    begins = [i for i, ln in enumerate(lines) if SYNC_BEGIN.fullmatch(ln)]
    ends = [i for i, ln in enumerate(lines) if ln == SYNC_END]
    if len(begins) != 1 or len(ends) != 1 or begins[0] >= ends[0]:
        return None
    if sum(ln.count("HFL-WORKSPACE") for ln in lines) != 2:
        return None  # a marker written anywhere else makes the block ambiguous
    return lines[:begins[0]], lines[ends[0] + 1:]


def decide_sync(event: dict, pr: dict, people: dict | None, change: dict) -> tuple[bool, str]:
    """Whether a pull request is a team-rules sync that changes only the
    generated block. change: {"files": GET /pulls/{n}/files, "base": {name:
    text at the merge base}, "head": {name: text at the head}}. Returns
    (ok, why); why names the first condition that fails."""
    ev = event.get("pull_request") or {}
    if not (_is_sync_bot(ev.get("user")) and _is_sync_bot(pr.get("user"))):
        return False, "not opened by the sync's App"
    if not _is_sync_bot(event.get("sender")):
        return False, "this event was not sent by the sync's App"
    for p in (ev, pr):
        head, base = p.get("head") or {}, p.get("base") or {}
        if head.get("ref") != SYNC_BRANCH:
            return False, f"head branch is not {SYNC_BRANCH}"
        if not (head.get("repo") or {}).get("full_name") or \
                (head.get("repo") or {}).get("full_name") != (base.get("repo") or {}).get("full_name"):
            return False, "head is not in the repository itself"
    if (ev.get("head") or {}).get("sha") != (pr.get("head") or {}).get("sha"):
        return False, "the head moved since this event"
    if people is None or people.get("unlinked") or \
            set((people.get("commit_authors") or {})) != {SYNC_BOT}:
        return False, "a commit is not the sync's App's"
    files = change.get("files")
    if not isinstance(files, list) or not files:
        return False, "no changed files"
    for f in files:
        name = f.get("filename")
        if name not in SYNC_FILES or f.get("previous_filename") or f.get("status") != "modified":
            return False, f"{name} is not a modified root AGENTS.md or CLAUDE.md"
        before = outside_block((change.get("base") or {}).get(name))
        after = outside_block((change.get("head") or {}).get(name))
        if before is None or after is None:
            return False, f"{name}: no single generated block on both sides"
        if before != after:
            return False, f"{name}: a change outside the generated block"
    return True, f"{SYNC_DESCRIPTION} (" + ", ".join(sorted(f["filename"] for f in files)) + ")"


# --- Replies to command comments (HFL-897) -------------------------------------

# PR conversation comments can't be threaded, so a command comment gets one
# reply, quoting and linking it, that the run edits as it goes; and a
# reaction on the command itself.
REPLY_STATES = ("started", "waiting", "refused", "success", "failure", "error")
REPLY_REACTION = {"started": "eyes", "waiting": "eyes", "refused": "-1",
                  "success": "+1", "failure": "-1", "error": "confused"}


def reply_marker(comment_id: int) -> str:
    return f"<!-- hfl-reply comment={int(comment_id)} -->"


def render_reply(command: str, state: str, *, user: str, comment_url: str, comment_id: int, run_url: str,
                 detail: str = "", summary_url: str = "") -> str:
    if state not in REPLY_STATES:
        raise ValueError(f"unknown reply state {state!r}")
    detail = _safe(detail)
    who = _safe(user).replace("@", "")
    run = f"[Run]({run_url})"
    said = {
        "started": f"started. {run}",
        "waiting": f"admitted, and waiting for the `live` environment's approval: open the run and choose **Review deployments**. {run}",
        "refused": f"not run: {detail}. {run}",
        "success": f"done: {detail}.",
        "failure": f"done, and it failed: {detail}.",
        "error": f"didn't finish: {detail}.",
    }[state]
    if state in ("success", "failure", "error"):
        said += f" {run}" + (f" · [Summary]({summary_url})" if summary_url else "")
    return f"{reply_marker(comment_id)}\n> {command}\n\n{who}'s [command]({comment_url}): {said}\n"
# --- krm-ci pins a pull request adds (HFL-894) ---------------------------------

# The reviewer has no network, so it can't tell a krm-ci release from a
# commit pushed to a fork (GitHub resolves both as owner/repo@sha). The
# workflow checks each pin these return against krm-ci's main and tags,
# and hands the reviewer the result (.hfl-review/pins.json).
_KRM_CI_PIN = re.compile(r"(?:\bhighfivelabs/krm-ci/[^@\s]+@|\bci-ref:\s*[\"']?)([0-9a-f]{40})\b")


def krm_ci_pins(diff: str) -> list[str]:
    """The krm-ci commits the diff's added lines pin, in order, once each."""
    out: list[str] = []
    for line in (diff or "").splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for sha in _KRM_CI_PIN.findall(line):
            if sha not in out:
                out.append(sha)
    return out


# --- First-party Go module bumps (HFL-1045) -----------------------------------

# A bump of a github.com/highfivelabs module (krm-rest-runtime) changes the
# code that runs with the live credentials, and none of it is in the diff.
# As with krm-ci pins, the workflow checks each new version against the
# module's own repository (a tag on main, go.sum's hash in sum.golang.org)
# and fetches the release's code diff, so the reviewer reads what changed
# (.hfl-review/modules.json).
_FIRST_PARTY = r"github\.com/highfivelabs/[A-Za-z0-9._-]+"
_GOMOD_REQ = re.compile(r"^([+-])\s*(?:require\s+)?(" + _FIRST_PARTY + r")\s+(v[0-9A-Za-z.+-]+)(?:\s|$)")
_GOSUM_H1 = re.compile(r"^\+(" + _FIRST_PARTY + r") (v[0-9A-Za-z.+-]+) (h1:[A-Za-z0-9+/=]+)$")


def module_bumps(diff: str) -> list[dict]:
    """The first-party modules whose required version a go.mod in the diff
    changes or adds: {module, file, old, new, h1}, in order, once each. old
    is "" for a new requirement; h1 is go.sum's added hash for new, or "".
    """
    bumps: dict[tuple[str, str], dict] = {}
    h1: dict[tuple[str, str], str] = {}
    current = ""
    for line in (diff or "").splitlines():
        if line.startswith("diff --git "):
            current = line.rsplit(" b/", 1)[-1]
            continue
        if line.startswith(("+++", "---")):
            continue
        base = current.rsplit("/", 1)[-1]
        if base == "go.sum":
            m = _GOSUM_H1.match(line)
            if m:
                h1[(m.group(1), m.group(2))] = m.group(3)
            continue
        if base != "go.mod":
            continue
        m = _GOMOD_REQ.match(line)
        if not m:
            continue
        sign, module, version = m.groups()
        b = bumps.setdefault((current, module), {"module": module, "file": current, "old": "", "new": ""})
        b["old" if sign == "-" else "new"] = version
    out = []
    for b in bumps.values():
        if b["new"] and b["new"] != b["old"]:
            b["h1"] = h1.get((b["module"], b["new"]), "")
            out.append(b)
    return out


# --- Sibling checkouts a pull request adds or moves (HFL-1158) ----------------

# CI checks out `sibling-ref` of `sibling-repo` beside the repository and runs
# it (the generator, the build and the live tests), and none of it is in the
# diff. As with krm-ci pins, the workflow checks each added or moved ref
# against the sibling's own repository and hands the reviewer the result
# (.hfl-review/siblings.json). A ref is verified only when the sibling is one
# of SIBLINGS and the commit is on its main and is a release tag's commit.
SIBLINGS = ("krm-rest-runtime",)
_WORKFLOW_FILE = re.compile(r"^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$")
_SIBLING_LINE = re.compile(r"^\s*(sibling-ref|sibling-repo):\s*(.*?)\s*$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_RELEASE_TAG = re.compile(r"^v\d+\.\d+\.\d+$")


def _scalar(value: str) -> str:
    value = re.sub(r"(^|\s)#.*$", "", value).strip()
    if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value


def sibling_refs(diff: str, read_head) -> list[dict]:
    """{file, repo, ref, old} for each sibling-ref a workflow in the diff adds
    or moves. A file whose sibling-repo line changes reports every ref it
    has at the head, since each now checks out something else. repo is the
    file's one sibling-repo at the head, or "". read_head(path) returns the
    head file's text, as data. old is the one ref the diff removes, or "".
    """
    files: dict[str, dict] = {}
    current = None
    for line in (diff or "").splitlines():
        if line.startswith("diff --git "):
            path = line.rsplit(" b/", 1)[-1]
            current = None
            if _WORKFLOW_FILE.match(path):
                current = files.setdefault(path, {"+": [], "-": [], "repo": False})
            continue
        if current is None or line[:1] not in ("+", "-") or line.startswith(("+++", "---")):
            continue
        m = _SIBLING_LINE.match(line[1:])
        if not m:
            continue
        if m.group(1) == "sibling-ref":
            current[line[0]].append(_scalar(m.group(2)))
        elif line[0] == "+":
            current["repo"] = True
    out = []
    for path, f in files.items():
        if not f["+"] and not f["repo"]:
            continue
        head = {"sibling-ref": [], "sibling-repo": []}
        for line in (read_head(path) or "").splitlines():
            m = _SIBLING_LINE.match(line)
            if m:
                head[m.group(1)].append(_scalar(m.group(2)))
        repos = set(head["sibling-repo"])
        repo = repos.pop() if len(repos) == 1 else ""
        old = f["-"][0] if len(set(f["-"])) == 1 else ""
        refs = f["+"] + (head["sibling-ref"] if f["repo"] else [])
        for ref in dict.fromkeys(refs):
            out.append({"file": path, "repo": repo, "ref": ref, "old": old})
    return out


def verify_sibling(entry: dict, gh) -> dict:
    """entry from sibling_refs, with what the sibling's repository says:
    exists, on_main, tags (release tags at that commit), old_tags and
    verified. gh(args) returns `gh api ARGS` output, or None when it fails;
    anything that can't be read leaves the ref unverified.
    """
    repo, ref, old = entry["repo"], entry["ref"], entry["old"]
    # The reviewer trusts this file, so none of the author's free text goes in
    # it: a value that isn't a SHA or a known sibling is named, not quoted.
    out = dict(entry, repo=repo if repo in SIBLINGS else "(not a known sibling)",
               ref=ref if _SHA.match(ref) else "(not a full commit SHA)",
               old=old if _SHA.match(old) else "",
               exists=False, on_main=False, tags=[], old_tags=[], verified=False)
    if repo not in SIBLINGS or not _SHA.match(ref):
        return out
    name = f"repos/highfivelabs/{repo}"
    status = (gh([f"{name}/compare/{ref}...main", "--jq", ".status"]) or "").strip()
    out["exists"] = status in ("ahead", "identical", "behind", "diverged")
    # "ahead": main is ahead of ref, so ref is in main's history.
    out["on_main"] = status in ("ahead", "identical")
    listed = gh(["--paginate", f"{name}/tags", "--jq", ".[] | [.commit.sha, .name] | @tsv"]) or ""
    tags = [line.split("\t", 1) for line in listed.splitlines() if "\t" in line]
    out["tags"] = [t for sha, t in tags if sha == ref and _RELEASE_TAG.match(t)]
    out["old_tags"] = [t for sha, t in tags if sha == old and _RELEASE_TAG.match(t)]
    out["verified"] = bool(out["on_main"] and out["tags"])
    return out


def _gh_api(args: list[str]) -> str | None:
    try:
        r = subprocess.run(["gh", "api", *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def _head_reader(root: str):
    def read(path: str) -> str:
        full = os.path.join(root, path)
        # The head is data: a regular file inside the checkout, or nothing.
        if os.path.realpath(full) != os.path.join(os.path.realpath(root), path) or not os.path.isfile(full):
            return ""
        with open(full, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    return read


# --- govulncheck: what a pull request adds ------------------------------------

def reachable_vulns(stream: str) -> dict[str, str]:
    """govulncheck -format json output (a stream of JSON objects) -> the OSV
    IDs whose vulnerable symbol the code calls, with each one's summary."""
    dec = json.JSONDecoder()
    i, n = 0, len(stream)
    summaries, called = {}, set()
    while i < n:
        while i < n and stream[i].isspace():
            i += 1
        if i >= n:
            break
        obj, i = dec.raw_decode(stream, i)
        if "osv" in obj:
            summaries[obj["osv"]["id"]] = obj["osv"].get("summary", "")
        f = obj.get("finding")
        if f and f.get("trace") and f["trace"][0].get("function"):
            called.add(f["osv"])
    return {v: summaries.get(v, "") for v in sorted(called)}


def new_vulns(base: dict[str, str], head: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in head.items() if k not in base}


# --- osv-scanner: known-vulnerable lockfile packages a pull request adds -----

def osv_findings(text: str) -> dict[str, dict]:
    """osv-scanner --format json output -> one entry per vulnerability and
    package, keyed "<ecosystem>/<package> <id>". The id is the first of each
    group's ids, so the aliases of one advisory count once. The key holds no
    path or version: the base is scanned in another directory, and a bump
    that leaves a package vulnerable to the same advisory adds nothing.
    Empty text (no lockfile, no base) is no findings."""
    if not text.strip():
        return {}
    doc = json.loads(text)
    out: dict[str, dict] = {}
    for r in doc.get("results") or []:
        path = (r.get("source") or {}).get("path", "")
        if os.path.isabs(path):
            path = os.path.relpath(path)
        for p in r.get("packages") or []:
            pkg = p["package"]
            groups = p.get("groups") or [{"ids": [v["id"]]} for v in p.get("vulnerabilities") or []]
            for g in groups:
                vid = sorted(g["ids"])[0]
                key = f"{pkg.get('ecosystem', '')}/{pkg['name']} {vid}"
                e = out.setdefault(key, {"id": vid, "package": pkg["name"], "ecosystem": pkg.get("ecosystem", ""),
                                         "version": pkg.get("version", ""), "aliases": sorted(g.get("aliases") or g["ids"]),
                                         "severity": g.get("max_severity", ""), "lockfiles": []})
                if path and path not in e["lockfiles"]:
                    e["lockfiles"].append(path)
    return dict(sorted(out.items()))


# --- The pull request comment -------------------------------------------------

COMMENT_MARKER = "<!-- hfl-krm-review -->"
MAX_COMMENT = 60000


def _safe(text) -> str:
    # The model's words go into a public comment: no @mentions (they would
    # notify), no HTML comments (they could forge our marker), no raw HTML.
    t = str(text or "")
    t = t.replace("<!--", "&lt;!--").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"@(?=[A-Za-z0-9_-])", "@\u200b", t)
    return t


def render_comment(sha: str, verdict: dict, first_pass: dict | None, classification: dict, run_url: str) -> str:
    v = verdict
    skipped = bool(v.get("skipped"))
    icon = "⏭️" if skipped else {"success": "✅", "failure": "⛔", "error": "⚠️"}.get(v.get("state"), "⚠️")
    lines = [COMMENT_MARKER, f"### {icon} Automated review of `{sha[:12]}`", ""]
    lines.append(f"**Security review** (`{REVIEW_CONTEXT}`): {_safe(v.get('description'))}")
    state = v.get("state")
    if (state == "error" or skipped) and v.get("cause"):
        if v.get("message"):
            lines += ["", "Reviewer diagnostic:", "", "> " + _safe(v["message"]).replace("\n", "\n> ")]
        lines += ["", f"**Next:** {_safe(v.get('next_step'))} [Run]({run_url})"]
        return "\n".join(lines)
    for r in v.get("reasons") or []:
        lines.append(f"- {_safe(r)}")
    review = v.get("review") or {}
    if review.get("summary"):
        lines += ["", _safe(review["summary"])]
    findings = review.get("findings") or []
    if findings:
        lines += ["", "| Severity | Where | Finding |", "| --- | --- | --- |"]
        for f in findings:
            where = f"`{_safe(f.get('file'))}:{f.get('line')}`" if f.get("file") else ""
            lines.append(f"| {_safe(f.get('severity'))} | {where} | **{_safe(f.get('title'))}**: {_safe(f.get('detail'))} |".replace("\n", " "))
    sensitive = classification.get("sensitive") or []
    if state == "success" and sensitive:
        lines += ["", f"Sensitive paths changed ({len(sensitive)}): "
                  + ", ".join(f"`{_safe(p)}`" for p in sensitive[:20])
                  + ". A maintainer reads them before the live run, and the command below says so with `sensitive=ok`."]
    if first_pass and (first_pass.get("summary") or first_pass.get("findings")):
        fp = redact(first_pass, [])
        lines += ["", "<details><summary><b>First-pass review</b> (advisory)</summary>", ""]
        if fp.get("summary"):
            lines += [_safe(fp["summary"]), ""]
        for f in fp.get("findings") or []:
            lines.append(f"- **{_safe(f.get('severity'))}** `{_safe(f.get('file'))}:{f.get('line')}`: "
                         f"**{_safe(f.get('title'))}**: {_safe(f.get('detail'))}".replace("\n", " "))
        lines += ["", "</details>"]
    if state == "success":
        cmd = f"/ok-to-test-live sha={sha}" + (" sensitive=ok" if sensitive else "")
        lines += ["", f"A maintainer can run the live tests on this exact commit with `{cmd}` "
                  f"(add `kinds=A,B`{' before `sensitive=ok`' if sensitive else ''} to limit them). It needs the live environment's approval. "
                  f"[Run]({run_url})"]
    else:
        lines += ["", "**Next:** fix what's above and push. A member's pull request is reviewed again on each push; "
                  f"otherwise comment `/review`. Live tests need this review to pass. [Run]({run_url})"]
    body = "\n".join(lines)
    return body if len(body) <= MAX_COMMENT else body[: MAX_COMMENT - 40] + "\n\n…(truncated)"


# --- CLI ----------------------------------------------------------------------

def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gate.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("classify")
    a.add_argument("--files", required=True)
    a.add_argument("--generated")
    a = sub.add_parser("verdict")
    a.add_argument("--claude", required=True)
    a.add_argument("--classify", required=True)
    a.add_argument("--redact-env", nargs="*", default=[])
    a.add_argument("--exit-file", help="a file holding the reviewer exit code (124: timed out)")
    a.add_argument("--provider", default="claude", help="trusted reviewer selection for diagnostics")
    a.add_argument("--job-result", default="", help="the review job's result (needs.review.result)")
    a = sub.add_parser("live")
    a.add_argument("--event", required=True)
    a.add_argument("--pr", required=True)
    a.add_argument("--role", required=True)
    a.add_argument("--statuses", required=True)
    a.add_argument("--allowed-roles", default="admin,maintain")
    a.add_argument("--max-kinds", type=int, default=10)
    a.add_argument("--review-run", help="GET /actions/runs/{id} of the run the review status links to")
    a.add_argument("--review-record", help="that run's hfl-review-verdict artifact (verdict.json)")
    a.add_argument("--repository", default="")
    a = sub.add_parser("admit")
    a.add_argument("--event-name", required=True)
    a.add_argument("--event", required=True)
    a.add_argument("--pr", required=True)
    a.add_argument("--role", default="")
    a.add_argument("--auto", default="OWNER,MEMBER", help="author associations reviewed without /review")
    a.add_argument("--people", help="JSON: the author's and each commit author's role (pull_request_target)")
    a.add_argument("--sync-change", help="JSON: a team-rules sync's files and base/head texts (decide_sync)")
    a = sub.add_parser("reply")
    a.add_argument("--command", required=True)
    a.add_argument("--state", required=True, choices=REPLY_STATES)
    a.add_argument("--user", required=True)
    a.add_argument("--comment-url", required=True)
    a.add_argument("--comment-id", type=int, required=True)
    a.add_argument("--run-url", required=True)
    a.add_argument("--detail", default="")
    a.add_argument("--summary-url", default="")
    a = sub.add_parser("reaction")
    a.add_argument("--state", required=True, choices=REPLY_STATES)
    a = sub.add_parser("pins")
    a.add_argument("--diff", required=True)
    a = sub.add_parser("modules")
    a.add_argument("--diff", required=True)
    a = sub.add_parser("siblings")
    a.add_argument("--diff", required=True)
    a.add_argument("--root", required=True)
    a = sub.add_parser("redact")
    a.add_argument("--file", required=True)
    a.add_argument("--redact-env", nargs="*", default=[])
    a = sub.add_parser("vulns")
    a.add_argument("--base", required=True)
    a.add_argument("--head", required=True)
    a = sub.add_parser("osv")
    a.add_argument("--base", required=True)
    a.add_argument("--head", required=True)
    a = sub.add_parser("comment")
    a.add_argument("--sha", required=True)
    a.add_argument("--verdict", required=True)
    a.add_argument("--first-pass")
    a.add_argument("--classify", required=True)
    a.add_argument("--run-url", default="")
    a = sub.add_parser("prose")
    a.add_argument("--files", required=True)
    a.add_argument("--extra", default="", help="more prose globs, comma- or newline-separated")
    a = sub.add_parser("offload")
    a.add_argument("--statuses", required=True)
    a.add_argument("--sha", required=True)
    a.add_argument("--context", default=OFFLOAD_CONTEXT)
    a = sub.add_parser("credential", help="check the review step's credentials against its auth mode")
    a.add_argument("--provider", required=True)
    a.add_argument("--auth", required=True)
    args = ap.parse_args(argv)

    try:
        if args.cmd == "credential":
            # Prints a result the verdict reads like a reviewer's own error,
            # so a refusal becomes an error status that names its cause.
            why = credential_policy(args.provider, args.auth, dict(os.environ))
            if why:
                print(json.dumps({"provider": args.provider, "subtype": "credential_policy",
                                  "is_error": True, "result": why}))
                return 3
            print(json.dumps({"provider": args.provider, "auth": args.auth, "ok": True}))
            return 0
        if args.cmd == "classify":
            c = classify(_load(args.files), read_generated_globs(args.generated))
            print(json.dumps(asdict(c)))
            return 0
        if args.cmd == "verdict":
            cd = _load(args.classify)
            c = Classification(**cd)
            try:
                result = _load(args.claude)
            except (OSError, ValueError):
                result = {}
            exit_code = None
            if args.exit_file:
                try:
                    with open(args.exit_file, encoding="utf-8") as fh:
                        exit_code = int(fh.read().strip())
                except (OSError, ValueError):
                    exit_code = None
            if not result and args.provider == "openai":
                result = {"provider": "openai", "subtype": "error", "is_error": True}
            v = decide_verdict(result, c, [os.environ.get(n, "") for n in args.redact_env],
                               exit_code=exit_code, job_result=args.job_result)
            print(json.dumps(asdict(v)))
            return 0 if v.passed else 1
        if args.cmd == "live":
            d = decide_live(
                event=_load(args.event),
                pr=_load(args.pr),
                commenter_role=args.role,
                statuses=_load(args.statuses),
                allowed_roles=tuple(r for r in args.allowed_roles.split(",") if r),
                max_kinds=args.max_kinds,
                review_run=_load(args.review_run) if args.review_run else None,
                review_record=_load(args.review_record) if args.review_record and os.path.exists(args.review_record) else None,
                repository=args.repository,
            )
            print(json.dumps(asdict(d)))
            return 0 if d.ok else 1
        if args.cmd == "prose":
            try:
                files = _load(args.files)
            except (OSError, ValueError):
                files = None
            if not isinstance(files, list):
                print(json.dumps(asdict(ProseDecision(False, reason="unreadable file list"))))
                return 1
            extra = [g.strip() for g in re.split(r"[,\n]", args.extra) if g.strip()]
            d = decide_prose(files, extra)
            print(json.dumps(asdict(d)))
            return 0 if d.prose else 1
        if args.cmd == "offload":
            try:
                statuses = _load(args.statuses)
            except (OSError, ValueError):
                statuses = None
            if not isinstance(statuses, list):
                print(json.dumps(asdict(OffloadDecision(False, args.sha, reason="unreadable statuses"))))
                return 1
            d = decide_offload(statuses, args.sha, args.context)
            print(json.dumps(asdict(d)))
            return 0 if d.passed else 1
        if args.cmd == "admit":
            d = decide_admit(event_name=args.event_name, event=_load(args.event), pr=_load(args.pr),
                             commenter_role=args.role,
                             auto_associations=tuple(a for a in args.auto.split(",") if a),
                             people=_load(args.people) if args.people else None,
                             sync_change=_load(args.sync_change) if args.sync_change else None)
            print(json.dumps(asdict(d)))
            return 0
        if args.cmd == "reply":
            print(render_reply(args.command, args.state, user=args.user, comment_url=args.comment_url,
                               comment_id=args.comment_id, run_url=args.run_url, detail=args.detail,
                               summary_url=args.summary_url), end="")
            return 0
        if args.cmd == "reaction":
            print(REPLY_REACTION[args.state])
        if args.cmd == "pins":
            with open(args.diff, encoding="utf-8", errors="replace") as fh:
                print("\n".join(krm_ci_pins(fh.read())))
            return 0
        if args.cmd == "modules":
            with open(args.diff, encoding="utf-8", errors="replace") as fh:
                for b in module_bumps(fh.read()):
                    print(json.dumps(b))
            return 0
        if args.cmd == "siblings":
            with open(args.diff, encoding="utf-8", errors="replace") as fh:
                refs = sibling_refs(fh.read(), _head_reader(args.root))
            print(json.dumps([verify_sibling(r, _gh_api) for r in refs], indent=2))
            return 0
        if args.cmd == "redact":
            try:
                data = _load(args.file)
            except (OSError, ValueError):
                data = {"subtype": "error_unreadable"}
            data = redact(data, [os.environ.get(n, "") for n in args.redact_env])
            with open(args.file, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            print(json.dumps({"redacted": args.file}))
            return 0
        if args.cmd == "vulns":
            with open(args.base, encoding="utf-8") as fh:
                base = reachable_vulns(fh.read())
            with open(args.head, encoding="utf-8") as fh:
                head = reachable_vulns(fh.read())
            added = new_vulns(base, head)
            print(json.dumps({"base": len(base), "head": len(head), "new": added}))
            return 1 if added else 0
        if args.cmd == "osv":
            with open(args.base, encoding="utf-8") as fh:
                base = osv_findings(fh.read())
            with open(args.head, encoding="utf-8") as fh:
                head = osv_findings(fh.read())
            added = new_vulns(base, head)
            print(json.dumps({"base": len(base), "head": len(head), "new": added}))
            return 1 if added else 0
        if args.cmd == "comment":
            fp = None
            if args.first_pass:
                try:
                    r = _load(args.first_pass)
                    fp = r.get("structured_output") if isinstance(r, dict) and r.get("subtype") == "success" else None
                except (OSError, ValueError):
                    fp = None
            print(render_comment(args.sha, _load(args.verdict), fp if isinstance(fp, dict) else None,
                                 _load(args.classify), args.run_url))
            return 0
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(json.dumps({"ok": False, "passed": False, "reasons": [f"bad input: {e}"]}))
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
