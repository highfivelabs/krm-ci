# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""What the workflows' text must keep true.

No workflow a KRM repository calls holds a cloud, vendor or model credential
(HFL-1961), and a prose-only pull request skips CI's jobs (HFL-1546).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"


def jobs(text):
    """Each job's text by name, from the two-space keys under jobs:."""
    parts = re.split(r"^  ([a-z][a-z0-9-]*):\n", text.split("\njobs:\n", 1)[1], flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


class ProseSkipsEveryJob(unittest.TestCase):
    """A prose-only pull request, which every team-rules sync is, runs only
    plan and ci; the required ci status still reports."""

    def setUp(self):
        self.jobs = jobs((WORKFLOWS / "krm-ci.yml").read_text())

    def test_every_other_job_waits_for_plan_and_skips(self):
        for name, text in self.jobs.items():
            if name in ("plan", "ci"):
                continue
            self.assertIn("    needs: plan\n", text, name)
            self.assertRegex(text, r"(?m)^    if: (?:[^|\n]* && )?needs\.plan\.outputs\.(?:prose|gated) != 'true'$", name)
        self.assertRegex(self.jobs["plan"], r"gated: \$\{\{[^\n]*steps\.prose\.outputs\.prose == 'true'")

    def test_ci_reports_on_every_job(self):
        ci = self.jobs["ci"]
        self.assertIn("    if: always()\n", ci)
        needs = re.search(r"needs: \[([^\]]*)\]", ci).group(1).split(", ")
        self.assertEqual(sorted(needs), sorted(set(self.jobs) - {"ci"}))



class CalledWorkflowsHoldNoCredential(unittest.TestCase):
    """The reusable workflows and the callers sync renders. id-token is
    allowed only for the OpenSSF Scorecard to publish its result."""

    def files(self):
        found = sorted(WORKFLOWS.glob("krm-*.yml")) + sorted((ROOT / "ci/krm/callers").glob("*.yml"))
        self.assertTrue(found)
        return found

    def test_no_secret_environment_or_fork_trigger(self):
        for f in self.files():
            text = f.read_text()
            self.assertNotRegex(text, r"\bsecrets(?:\.|\[|:)", f.name)
            self.assertNotRegex(text, r"(?m)^\s*environment:", f.name)
            self.assertNotRegex(text, r"(?m)^\s*(?:pull_request_target|issue_comment):", f.name)

    def test_id_token_only_for_scorecard(self):
        granting = {f.name: f.read_text().count("id-token: write") for f in self.files()}
        self.assertEqual({k: v for k, v in granting.items() if v}, {"krm-security.yml": 1, "hfl-security.yml": 1})


if __name__ == "__main__":
    unittest.main()
