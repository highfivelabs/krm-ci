# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import gate  # noqa: E402

SHA = "a" * 40
OTHER = "b" * 40


def vuln_stream(*called, uncalled=()):
    objs = []
    for v in called + tuple(uncalled):
        objs.append({"osv": {"id": v, "summary": "s " + v}})
    for v in called:
        objs.append({"finding": {"osv": v, "trace": [{"module": "m", "function": "F"}]}})
    for v in uncalled:
        objs.append({"finding": {"osv": v, "trace": [{"module": "m"}]}})
    return "\n".join(json.dumps(o, indent=2) for o in objs)


class Vulns(unittest.TestCase):
    def test_reachable_only(self):
        r = gate.reachable_vulns(vuln_stream("GO-1", uncalled=("GO-2",)))
        self.assertEqual(list(r), ["GO-1"])

    def test_new(self):
        base = gate.reachable_vulns(vuln_stream("GO-1"))
        head = gate.reachable_vulns(vuln_stream("GO-1", "GO-3"))
        self.assertEqual(list(gate.new_vulns(base, head)), ["GO-3"])
        self.assertEqual(gate.new_vulns(head, base), {})

    def test_empty(self):
        self.assertEqual(gate.reachable_vulns(""), {})


def osv_doc(*pkgs):
    """pkgs: (name, [ids per group as lists])."""
    return json.dumps({"results": [{"source": {"path": "web/package-lock.json", "type": "lockfile"}, "packages": [
        {"package": {"name": n, "version": "1.0.0", "ecosystem": "npm"},
         "vulnerabilities": [{"id": i} for g in gs for i in g],
         "groups": [{"ids": g, "aliases": g, "max_severity": "7.5"} for g in gs]}
        for n, gs in pkgs]}]})


class Osv(unittest.TestCase):
    def test_aliases_count_once(self):
        r = gate.osv_findings(osv_doc(("lodash", [["GHSA-b", "CVE-1"]])))
        self.assertEqual(list(r), ["npm/lodash CVE-1"])
        self.assertEqual(r["npm/lodash CVE-1"]["lockfiles"], ["web/package-lock.json"])

    def test_new(self):
        base = gate.osv_findings(osv_doc(("lodash", [["GHSA-1"]])))
        head = gate.osv_findings(osv_doc(("lodash", [["GHSA-1"]]), ("axios", [["GHSA-2"]])))
        self.assertEqual(list(gate.new_vulns(base, head)), ["npm/axios GHSA-2"])
        self.assertEqual(gate.new_vulns(head, base), {})

    def test_empty(self):
        self.assertEqual(gate.osv_findings(""), {})
        self.assertEqual(gate.osv_findings('{"results": []}'), {})

    def test_bad_input_raises(self):
        with self.assertRaises(ValueError):
            gate.osv_findings("not json")


def off_status(state="success", ctx="offload/ci", login="someone", typ="User", sha=SHA):
    return {"context": ctx, "state": state, "creator": {"login": login, "type": typ},
            "url": f"https://api.github.com/repos/o/r/statuses/{sha}"}


class OffloadTest(unittest.TestCase):
    def test_passed(self):
        d = gate.decide_offload([off_status()], SHA)
        self.assertTrue(d.passed, d.reason)
        self.assertEqual(d.creator, "someone")

    def test_only_the_newest_counts(self):
        # Newest first: a later failure after an older success.
        d = gate.decide_offload([off_status("failure"), off_status()], SHA)
        self.assertFalse(d.passed)
        self.assertIn("failure", d.reason)

    def test_a_bot_never_counts(self):
        for login in ("github-actions[bot]", "highfivelabs-factory[bot]"):
            d = gate.decide_offload([off_status(login=login, typ="Bot")], SHA)
            self.assertFalse(d.passed, login)

    def test_missing_type_does_not_count(self):
        st = off_status()
        del st["creator"]["type"]
        self.assertFalse(gate.decide_offload([st], SHA).passed)

    def test_other_contexts_ignored(self):
        self.assertFalse(gate.decide_offload([off_status(ctx="hfl/review")], SHA).passed)
        self.assertFalse(gate.decide_offload([], SHA).passed)

    def test_other_commit(self):
        self.assertFalse(gate.decide_offload([off_status(sha=OTHER)], SHA).passed)

    def test_bad_sha(self):
        self.assertFalse(gate.decide_offload([off_status()], "HEAD").passed)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            with open(p, "w") as fh:
                json.dump([off_status()], fh)
            r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "gate.py"), "offload", "--statuses", p, "--sha", SHA],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(json.loads(r.stdout)["passed"])
            with open(p, "w") as fh:
                fh.write("not json")
            r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "gate.py"), "offload", "--statuses", p, "--sha", SHA],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)


def pf(name, prev=None):
    f = {"filename": name, "additions": 1, "deletions": 0, "status": "modified"}
    if prev:
        f["previous_filename"] = prev
        f["status"] = "renamed"
    return f


class ProseTest(unittest.TestCase):
    def test_agent_files_and_front_matter_are_prose(self):
        d = gate.decide_prose([pf("AGENTS.md"), pf("CLAUDE.md"), pf("README.md"), pf("LICENSE"), pf("sub/AGENTS.md")])
        self.assertTrue(d.prose, d.reason)
        self.assertEqual(d.files, 5)

    def test_other_markdown_is_not_prose(self):
        # docs/ may be generated and checked as current; specs are read by checks.
        for name in ("docs/kinds/Foo.md", "spec/behaviors.md", "CHANGELOG.md"):
            self.assertFalse(gate.decide_prose([pf("README.md"), pf(name)]).prose, name)

    def test_code_and_ci_are_not_prose(self):
        for name in ("main.go", ".github/workflows/hfl-ci.yml", "Taskfile.yml", "go.mod"):
            d = gate.decide_prose([pf(name)])
            self.assertFalse(d.prose, name)
            self.assertIn(name, d.reason)

    def test_rename_needs_both_names_prose(self):
        self.assertFalse(gate.decide_prose([pf("README.md", prev="hack/run.sh")]).prose)
        self.assertFalse(gate.decide_prose([pf("hack/run.sh", prev="README.md")]).prose)
        self.assertTrue(gate.decide_prose([pf("README.md", prev="CONTRIBUTING.md")]).prose)

    def test_extra_globs(self):
        self.assertFalse(gate.decide_prose([pf("docs/guide/intro.md")]).prose)
        self.assertTrue(gate.decide_prose([pf("docs/guide/intro.md")], ["docs/guide/**"]).prose)

    def test_empty_or_possibly_cut_lists_run_the_checks(self):
        self.assertFalse(gate.decide_prose([]).prose)
        self.assertFalse(gate.decide_prose([pf("README.md")] * gate.MAX_PR_FILES).prose)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "files.json")
            script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate.py")
            with open(p, "w") as fh:
                json.dump([pf("docs/guide/intro.md")], fh)
            r = subprocess.run([sys.executable, "-I", script, "prose", "--files", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            r = subprocess.run([sys.executable, "-I", script, "prose", "--files", p, "--extra", "docs/guide/**, x/**"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(json.loads(r.stdout)["prose"])
            with open(p, "w") as fh:
                fh.write("not json")
            r = subprocess.run([sys.executable, "-I", script, "prose", "--files", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("unreadable", r.stdout)


if __name__ == "__main__":
    unittest.main()
