# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""What the reusable workflows' text must keep true.

The review job reads the pull request's head and never runs it (HFL-1007).

krm-review.yml runs on pull_request_target with the repository's secrets, and
checks out a fork's head with allow-unsafe-pr-checkout. That is safe only while
nothing in the checkout is executed. These checks read the workflow's text, so
a change that would run the head fails CI instead of shipping. The team-rules
sync's way past the review and past CI's jobs is held here too (HFL-1546).
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate  # noqa: E402

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
WORKFLOW = WORKFLOWS / "krm-review.yml"

# Commands that build, install or run what is in the working directory.
RUNS_CHECKOUT = re.compile(
    r"""(?x)(?:^|(?<=[\s;&|(]))(?:
        \./\S                         # ./script
      | (?:bash|sh|zsh|source)\s+(?![-$"'])\S    # sh file (not -c, not ${w}/...)
      | make\b | go\s+(?:build|run|test|generate|install)\b
      | npm\b | npx\b | yarn\b | pnpm\b | pip3?\b | task\b | cargo\b
      | python3?\s+(?!-I\s+(?:"\$\{[wk]\}/|"\$\{gate\}"|\.hfl-ci/))\S  # python only krm-ci's, isolated
    )""")

# Installing the reviewer's own tools, by exact version, outside pr/. Only
# steps that don't run in the checkout may do this, and only these lines.
TRUSTED_TOOLING = {
    'npm install -g --no-fund --no-audit "@anthropic-ai/claude-code@${VERSION}"',
}

# ". file" sources it, but only in command position (not "jq -s . >").
SOURCES = re.compile(r"(?:^|[;&|(])\s*\.\s+\S")


def runs_checkout(code):
    return RUNS_CHECKOUT.search(code) or SOURCES.search(code)


def steps(text):
    """Each step's text, split at the step list's '- ' items."""
    return re.split(r"\n(?=      - )", text)


def run_lines(step):
    """Every command line of the step's run, whatever its YAML form."""
    lines = []
    for m in re.finditer(r"^(\s+)(?:- )?run:[ \t]*(.*)$", step, re.M):
        indent, value = len(m.group(1)), m.group(2).split(" #", 1)[0].strip()
        if value in ("|", "|-", "|+"):
            body = re.match(r"((?:[ \t]*\n|\s{%d,}.*\n?)*)" % (indent + 1), step[m.end() + 1:])
            lines += body.group(1).splitlines()
        elif value and value[0] not in ">\"'":
            lines.append(value)
        else:
            raise AssertionError(f"run: {value!r} can't be checked; use a | block or one plain line")
    return lines


class ReviewReadsThePullRequestOnly(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text()
        self.steps = steps(self.text)

    def test_only_the_head_checkout_allows_a_fork(self):
        allowed = [s for s in self.steps if "allow-unsafe-pr-checkout" in s]
        self.assertEqual(len(allowed), 1, allowed)
        step = allowed[0]
        self.assertIn("allow-unsafe-pr-checkout: true", step)
        self.assertRegex(step, r"\n\s+path: pr\n")
        self.assertIn("persist-credentials: false", step)
        self.assertIn("repository: ${{ needs.admit.outputs.head-repo }}", step)

    def test_steps_in_the_checkout_run_nothing_from_it(self):
        inside = [s for s in self.steps if re.search(r"^\s+working-directory: pr$", s, re.M)]
        self.assertGreaterEqual(len(inside), 2)
        checked = 0
        for step in self.steps:
            checked += len(re.findall(r"^\s+(?:- )?run:", step, re.M))
            in_checkout = re.search(r"^\s+working-directory: pr", step, re.M)
            for line in run_lines(step):
                if not in_checkout and line.strip() in TRUSTED_TOOLING:
                    continue
                # Single-quoted text (jq programs, messages) is not a command.
                code = re.sub(r"'[^']*'", "''", line.split(" #", 1)[0]).strip()
                if code.startswith("#"):
                    continue
                self.assertIsNone(runs_checkout(code), code)
        # Every run in the file was read, so none slips past in another form.
        self.assertEqual(checked, len(re.findall(r"^\s+(?:- )?run:", self.text, re.M)))
        self.assertGreater(checked, 10)

    def test_every_run_form_is_read_or_refused(self):
        self.assertEqual(run_lines("      - run: make test\n"), ["make test"])
        self.assertEqual(run_lines("        run: |\n          set -e\n\n          ./x.sh\n        env:\n"),
                         ["          set -e", "", "          ./x.sh"])
        for form in ["run: >\n          ./x.sh\n", "run: './x.sh'\n", 'run: "./x.sh"\n', "run: >-\n  x\n"]:
            with self.assertRaises(AssertionError):
                run_lines("        " + form)

    def test_named_programs_are_krm_cis(self):
        # ${gate} above is allowed only because it is always krm-ci's gate.
        for value in re.findall(r"\bgate=(\S+)", self.text):
            self.assertEqual(value, ".hfl-ci/ci/krm/gate.py")

    def test_reviewers_only_read(self):
        calls = re.findall(r"claude -p [^\n]*\n[^\n]*", self.text)
        self.assertTrue(calls)
        for call in calls:
            self.assertIn('--tools "Read,Grep,Glob"', call)
            self.assertIn('--setting-sources ""', call)
            self.assertIn("--strict-mcp-config", call)

    def test_the_patterns_catch_running_the_head(self):
        for code in ["./build.sh", "bash scripts/x.sh", ". ./env", "true; . env.sh", "source env.sh", "make test",
                     "go test ./...", "npm ci", "python3 setup.py", "python3 -I pr/x.py", "task check"]:
            self.assertIsNotNone(runs_checkout(code), code)
        for code in ['python3 -I "${w}/.hfl-ci/ci/krm/gate.py" redact', 'cp -a . "${rv}/pr"',
                     'bash -c true', 'timeout 12m python3 -I "${k}/openai_review.py" .',
                     "python3 -I .hfl-ci/ci/krm/gate.py admit", ".hfl-ci/ci/krm/tools.sh gitleaks", "jq -s . > out.json"]:
            self.assertIsNone(runs_checkout(code), code)


def jobs(text):
    """Each job's text by name, from the two-space keys under jobs:."""
    parts = re.split(r"^  ([a-z][a-z0-9-]*):\n", text.split("\njobs:\n", 1)[1], flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


class SyncPassesWithoutAReview(unittest.TestCase):
    """The admit job, which posts a team-rules sync's success, reads the pull
    request through the API only; gate.py makes the decision."""

    def setUp(self):
        self.jobs = jobs(WORKFLOW.read_text())
        self.admit = self.jobs["admit"]

    def test_admit_checks_out_only_krm_ci(self):
        checkouts = [s for s in steps(self.admit) if "actions/checkout@" in s]
        self.assertEqual(len(checkouts), 1)
        self.assertIn("repository: highfivelabs/krm-ci\n", checkouts[0])
        self.assertIn("ref: ${{ inputs.ci-ref }}\n", checkouts[0])
        self.assertIn("persist-credentials: false", checkouts[0])
        self.assertNotRegex(self.admit, r"\bgit (?:clone|fetch|checkout)\b|gh pr checkout|gh repo clone")

    def test_admit_holds_no_secret_and_two_permissions(self):
        self.assertNotIn("secrets.", self.admit)
        block = re.search(r"^    permissions:\n((?:      .*\n)+)", self.admit, re.M).group(1)
        self.assertEqual(block.split(), ["pull-requests:", "read", "statuses:", "write"])

    def test_success_comes_only_from_the_gate(self):
        self.assertEqual(self.admit.count("state=success"), 1)
        branch = re.search(r'if jq -e \.sync "\$\{t\}/admit\.json" > /dev/null; then\n(.*?)\n          fi\n',
                           self.admit, re.S).group(1)
        self.assertIn("state=success", branch)
        self.assertIn(f'description="{gate.SYNC_DESCRIPTION}"', branch)
        self.assertTrue(branch.rstrip().endswith("exit 0"))

    def test_the_prefilter_names_the_gate_s_app_and_branch(self):
        self.assertIn(f'== "{gate.SYNC_BOT} {gate.SYNC_BRANCH}" ]]', self.admit)

    def test_the_model_runs_only_when_admitted(self):
        self.assertIn("    if: needs.admit.outputs.run == 'true'\n", self.jobs["review"])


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


if __name__ == "__main__":
    unittest.main()
