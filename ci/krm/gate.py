#!/usr/bin/env python3
# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""The decisions behind the KRM extension repos' CI gates (docs/krm-ci.md).

Pure functions, plus a small CLI that the reusable workflow
.github/workflows/krm-ci.yml calls. Standard library only. It is always run
from highfivelabs/krm-ci's checkout at the pinned ref, never from the pull
request's tree, so a pull request cannot change the rules it is judged by.

  gate.py vulns     --base FILE --head FILE    (govulncheck -format json)
  gate.py osv       --base FILE --head FILE    (osv-scanner --format json)
  gate.py prose     --files FILE [--extra GLOBS]
  gate.py offload   --statuses FILE --sha SHA [--context offload/ci]

Each prints one JSON object on stdout and exits 0 when the gate passes, 1 when
it does not, and 2 on bad input. Bad input never passes.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass


# --- Path globs ---------------------------------------------------------------


def _match(path: str, globs: list[str]) -> bool:
    # fnmatch's * crosses "/", which is what we want for "**/x"; also try the
    # pattern without its leading "**/" so "**/live/**" matches "live/a.go".
    for g in globs:
        if fnmatch.fnmatchcase(path, g):
            return True
        if g.startswith("**/") and fnmatch.fnmatchcase(path, g[3:]):
            return True
    return False


# --- A pre-push gate's status skips test and e2e -----------------------------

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
    never counts."""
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


# --- CLI ----------------------------------------------------------------------


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gate.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("vulns")
    a.add_argument("--base", required=True)
    a.add_argument("--head", required=True)
    a = sub.add_parser("osv")
    a.add_argument("--base", required=True)
    a.add_argument("--head", required=True)
    a = sub.add_parser("prose")
    a.add_argument("--files", required=True)
    a.add_argument("--extra", default="", help="more prose globs, comma- or newline-separated")
    a = sub.add_parser("offload")
    a.add_argument("--statuses", required=True)
    a.add_argument("--sha", required=True)
    a.add_argument("--context", default=OFFLOAD_CONTEXT)
    args = ap.parse_args(argv)

    try:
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
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(json.dumps({"ok": False, "passed": False, "reasons": [f"bad input: {e}"]}))
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
