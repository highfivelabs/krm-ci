#!/usr/bin/env python3
# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""Render each KRM repository's caller workflows from ci/krm/callers/ and
ci/krm/repos.toml (docs/krm-ci.md, "Adding a repository").

  ci/krm/sync.py --tag vX.Y.Z [--repos-dir ..] [--only NAME...]   write them
  ci/krm/sync.py --tag vX.Y.Z --check                            fail on drift
  ci/krm/sync.py --tag vX.Y.Z --out DIR                          render into DIR/<name>/

The callers pin a highfivelabs/krm-ci commit by SHA, with its tag as the
comment (`uses: ...@<sha> # vX.Y.Z`), which is what zizmor checks. The tag
is resolved to its commit in this checkout (git rev-parse TAG^{commit});
--ref SHA overrides it (tests, a render before the tag exists). Tags are
never moved; a pin move is a sync with a new tag, reviewed like any
change.

Writes .github/workflows/hfl-{ci,review,live,security}.yml. It overwrites one
only if it carries the "Rendered by" header: a file without it was edited by
hand, so sync leaves it and exits 1. It deletes
the files it rendered and no longer renders (RETIRED; hfl-live.yml when
live = false), and only those: a repository's older workflows are the
migration pull request's (docs/krm-ci.md, "Migration").

It never moves a repository's sibling-ref backwards (HFL-1631): when the
checkout pins a commit that the one in repos.toml does not descend from, sync
writes nothing in that repository and exits 1.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
CALLERS = os.path.join(HERE, "callers")
OUTPUTS = {
    "hfl-ci.yml": ".github/workflows/hfl-ci.yml",
    "hfl-review.yml": ".github/workflows/hfl-review.yml",
    "hfl-live.yml": ".github/workflows/hfl-live.yml",
    "hfl-security.yml": ".github/workflows/hfl-security.yml",
}
# Files sync rendered once and no longer does. Dependabot's version updates
# gave way to Renovate (factory docs/renovate.md, HFL-730): its pull requests
# were never tested here, and it moved Go modules off the upstream pins.
RETIRED = {".github/dependabot.yml": "Renovate keeps dependencies current (HFL-730)"}
# Values inserted as YAML scalars: quoted with JSON's escaping, which YAML's
# double-quoted style reads the same way.
QUOTED = {"duplication_command", "duplication_mode", "setup", "lint_setup", "check", "e2e", "sibling", "sibling_ref", "licenses_packages", "live_command", "sweep", "live_cloud", "codeql_build", "codeql_outside"}
RAW = {"ci_ref", "ci_tag", "free_disk", "timeout", "live_timeout", "security_cron", "test_shards", "trust_offload"}
FLAGS = {"live"}
# A script's path in the repository: it is run by the lint-packages job.
SCRIPT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")
# What hfl-ci.yml gains when a repository sets lint_packages (HFL-1247): the
# job in callers/lint-packages.yml, and its outputs passed to krm-ci.yml.
LINT_NEEDS = "    needs: [lint-packages]\n"
LINT_WITH = (
    "      golangci: ${{ needs.lint-packages.outputs.golangci == 'true' }}\n"
    "      go-packages: ${{ needs.lint-packages.outputs.go-packages }}\n"
)
# The header every rendered file starts with (callers/*.yml); sync only
# deletes a file that carries it.
RENDERED_MARK = "Rendered by highfivelabs/krm-ci ci/krm/sync.py"
PLACEHOLDER = re.compile(r"@@\{(\w+)\}")
SHA = re.compile(r"^[0-9a-f]{40}$")
CRON = re.compile(r"^[0-9*/,\- ]+$")
SIBLING_REF = re.compile(r"""^\s*sibling-ref:\s*["']?([0-9a-f]{40})\b""", re.M)
# Where a sibling's history is read from: the repositories are public.
SIBLING_SOURCE = "https://github.com/highfivelabs"


def load(path: str) -> list[dict]:
    with open(path, "rb") as fh:
        cfg = tomllib.load(fh)
    profiles = cfg.get("profile", {})
    repos, seen = [], set()
    for r in cfg.get("repo", []):
        name = r.get("name", "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) or name in seen:
            raise ValueError(f"bad or duplicate repository name {name!r}")
        seen.add(name)
        prof = profiles.get(r.get("profile", ""))
        if prof is None:
            raise ValueError(f"{name}: unknown profile {r.get('profile')!r}")
        merged = {"duplication_command": "", "duplication_mode": "enforce", "lint_packages": "", **prof, **{k: v for k, v in r.items() if k != "profile"}}
        if merged["duplication_mode"] not in ("audit", "enforce"):
            raise ValueError(f"{name}: duplication_mode must be audit or enforce")
        if merged["lint_packages"] and not SCRIPT.fullmatch(merged["lint_packages"]):
            raise ValueError(f"{name}: lint_packages must be a script's path in the repository")
        for k in QUOTED | FLAGS | (RAW - {"ci_ref", "ci_tag"}):
            if k not in merged:
                raise ValueError(f"{name}: {k} is not set (in the repository or its profile)")
        if not isinstance(merged["live"], bool):
            raise ValueError(f"{name}: live must be true or false")
        if merged["live"] and not merged["live_command"]:
            raise ValueError(f"{name}: live = true needs a live_command")
        if merged["live_cloud"] not in ("gcp", "aws", "azure", "none"):
            raise ValueError(f"{name}: live_cloud must be gcp, aws, azure or none")
        for k in ("timeout", "live_timeout"):
            if not isinstance(merged[k], int) or isinstance(merged[k], bool) or not 5 <= merged[k] <= 360:
                raise ValueError(f"{name}: {k} must be minutes, 5 to 360")
        if not isinstance(merged["test_shards"], int) or isinstance(merged["test_shards"], bool) or not 1 <= merged["test_shards"] <= 16:
            raise ValueError(f"{name}: test_shards must be 1 to 16")
        if not isinstance(merged["trust_offload"], bool):
            raise ValueError(f"{name}: trust_offload must be true or false")
        if not CRON.fullmatch(str(merged["security_cron"])):
            raise ValueError(f"{name}: security_cron {merged['security_cron']!r} is not a cron expression")
        repos.append(merged)
    return repos


def render(template: str, values: dict) -> str:
    def sub(m):
        k = m.group(1)
        if k not in values:
            raise KeyError(f"template placeholder {k} has no value")
        v = values[k]
        if k in QUOTED:
            return json.dumps(str(v))
        if isinstance(v, bool):
            return "true" if v else "false"
        return str(v)

    return PLACEHOLDER.sub(sub, template)


def lint_values(script: str) -> dict[str, str]:
    if not script:
        return {"lint_job": "", "lint_needs": "", "lint_with": ""}
    with open(os.path.join(CALLERS, "lint-packages.yml"), encoding="utf-8") as fh:
        job = render(fh.read(), {"lint_packages": script})
    return {"lint_job": job, "lint_needs": LINT_NEEDS, "lint_with": LINT_WITH}


def removed(repo: dict) -> dict[str, str]:
    """Rendered files this repository must no longer have, and why."""
    out = dict(RETIRED)
    if not repo["live"]:
        out[OUTPUTS["hfl-live.yml"]] = "live = false"
    return out


def outputs(repo: dict, ref: str, tag: str = "untagged") -> dict[str, str]:
    values = {"duplication_command": "", "duplication_mode": "enforce", **repo, "ci_ref": ref, "ci_tag": tag}
    values.update(lint_values(repo.get("lint_packages", "")))
    out = {}
    for tmpl, dest in OUTPUTS.items():
        if tmpl == "hfl-live.yml" and not repo["live"]:
            continue
        with open(os.path.join(CALLERS, tmpl), encoding="utf-8") as fh:
            out[dest] = render(fh.read(), values)
    return out


class Siblings:
    """Commit order in the sibling repositories. It reads each one's history
    from source (commits only, no files), not from the checkout beside the
    repositories: factory's pin move clones that at depth 1, where git can't
    tell which commit is older."""

    def __init__(self, source: str, work: str):
        self.source, self.work = source, work

    def _git(self, *args: str) -> int:
        return subprocess.run(["git", *args], stdout=subprocess.DEVNULL).returncode

    def descends(self, name: str, new: str, old: str) -> bool:
        """Whether new is old or comes after it. False when that can't be
        shown: a commit on neither a branch nor a tag, or no history."""
        repo = os.path.join(self.work, name + ".git")
        if not os.path.isdir(repo) and self._git(
                "clone", "--quiet", "--bare", "--filter=tree:0", f"{self.source}/{name}", repo) != 0:
            return False
        return self._git("-C", repo, "merge-base", "--is-ancestor", old, new) == 0


def moves_back(repo: dict, root: str, siblings: Siblings) -> str:
    """Why this render must not replace root's sibling-ref, or ""."""
    path = os.path.join(root, OUTPUTS["hfl-ci.yml"])
    if not repo["sibling"] or not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8") as fh:
        m = SIBLING_REF.search(fh.read())
    old, new = m.group(1) if m else "", repo["sibling_ref"]
    if not old or old == new or siblings.descends(repo["sibling"], new, old):
        return ""
    return (f"sibling-ref would move from {old[:12]} to {new[:12]}, which is not a later commit of "
            f"{repo['sibling']}; nothing written. Move sibling_ref in ci/krm/repos.toml to {old[:12]} or later.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sync.py")
    ap.add_argument("--tag", help="the krm-ci tag the callers pin (vX.Y.Z)")
    ap.add_argument("--ref", help="the commit to pin, instead of the tag's")
    ap.add_argument("--repos-dir", default=os.path.join(HERE, "..", "..", ".."))
    ap.add_argument("--config", default=os.path.join(HERE, "repos.toml"))
    ap.add_argument("--only", nargs="*", default=[])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--sibling-source", default=SIBLING_SOURCE,
                    help="where the sibling repositories are cloned from, to compare sibling-refs")
    args = ap.parse_args(argv)
    if args.tag and not re.fullmatch(r"v\d+\.\d+\.\d+", args.tag):
        print("sync: --tag must be vX.Y.Z", file=sys.stderr)
        return 2
    if args.tag and not args.ref:
        r = subprocess.run(["git", "-C", HERE, "rev-parse", "--verify", "--quiet", args.tag + "^{commit}"],
                           capture_output=True, text=True)
        args.ref = r.stdout.strip()
        if r.returncode != 0:
            print(f"sync: no tag {args.tag} in this checkout (git fetch --tags)", file=sys.stderr)
            return 2
    if not args.ref or not SHA.fullmatch(args.ref):
        print("sync: give --tag vX.Y.Z, or --ref as a full 40-character commit SHA", file=sys.stderr)
        return 2
    repos = load(args.config)
    unknown = set(args.only) - {r["name"] for r in repos}
    if unknown:
        print(f"sync: not in repos.toml: {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as work:
        return sync(args, repos, Siblings(args.sibling_source, work))


def sync(args, repos: list[dict], siblings: Siblings) -> int:
    drift = 0
    kept = 0
    for r in repos:
        if args.only and r["name"] not in args.only:
            continue
        root = os.path.join(args.out, r["name"]) if args.out else os.path.join(args.repos_dir, r["name"])
        if not args.out and not os.path.isdir(root):
            print(f"sync: {r['name']}: no checkout at {root}; skipped")
            continue
        back = moves_back(r, root, siblings)
        if back:
            print(f"sync: {r['name']}: {back}", file=sys.stderr)
            kept += 1
            continue
        for dest, text in outputs(r, args.ref, args.tag or "untagged").items():
            path = os.path.join(root, dest)
            current = None
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    current = fh.read()
            if current == text:
                continue
            if args.check:
                print(f"sync: {r['name']}: {dest} differs from a render")
                drift += 1
                continue
            if current is not None and RENDERED_MARK not in current:
                print(f"sync: {r['name']}: {dest} was not rendered by sync (edited by hand?); not overwritten. "
                      "Put the change in ci/krm/repos.toml or ci/krm/callers/, or delete the file and sync again.",
                      file=sys.stderr)
                kept += 1
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"sync: {r['name']}: wrote {dest}")
        for dest, why in removed(r).items():
            path = os.path.join(root, dest)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                ours = RENDERED_MARK in fh.read()
            if not ours:
                print(f"sync: {r['name']}: {dest} exists but was not rendered by sync; left alone")
                continue
            if args.check:
                print(f"sync: {r['name']}: {dest} should not exist ({why})")
                drift += 1
                continue
            os.remove(path)
            print(f"sync: {r['name']}: removed {dest} ({why})")
    return 1 if drift or kept else 0


if __name__ == "__main__":
    sys.exit(main())
