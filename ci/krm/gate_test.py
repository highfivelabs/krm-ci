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


def f(name, add=1, dele=0, prev=None):
    d = {"filename": name, "additions": add, "deletions": dele, "status": "modified"}
    if prev:
        d["previous_filename"] = prev
    return d


def review_out(**over):
    out = {
        "verdict": "pass",
        "summary": "fine",
        "findings": [],
        "live_risks": {r: False for r in gate.LIVE_RISKS},
    }
    out.update(over)
    return {"subtype": "success", "is_error": False, "structured_output": out}


def event(body, action="created", user="maint", typ="User", pr=True):
    e = {"action": action, "comment": {"body": body, "user": {"login": user, "type": typ}}, "issue": {}}
    if pr:
        e["issue"]["pull_request"] = {"url": "x"}
    return e


def pr(head=SHA, state="open", draft=False):
    return {"state": state, "draft": draft, "head": {"sha": head}}


def status(state="success", creator="github-actions[bot]", desc="No blocking findings", context=gate.REVIEW_CONTEXT):
    return {"context": context, "state": state, "creator": {"login": creator}, "description": desc}


class Classify(unittest.TestCase):
    def test_docs_only(self):
        c = gate.classify([f("README.md"), f("docs/a.md")])
        self.assertTrue(c.docs_only)
        self.assertEqual(c.sensitive, [])

    def test_generated_code_is_still_reviewed(self):
        for files in ([f("pkg/apis/v1/zz_generated.deepcopy.go")], [f("config/crds/a.yaml")],
                      [f("hack/live/cassettes/x.json")], [f("docs/evil_test.go")], [f("pkg/x/testdata/a.go")],
                      [f("README.md"), f("zz_generated.go")], [f("docs/a.md", prev="pkg/a.go")]):
            self.assertFalse(gate.classify(files).docs_only, files)

    def test_sensitive_paths(self):
        for p in [".github/workflows/ci.yml", "Taskfile.yml", "go.mod", "hack/live/run.sh", "live_test.go",
                  "pkg/x/live_config_test.go", "hack/gen/generate.sh", ".claude/settings.json", "CLAUDE.md",
                  "services/s3/Dockerfile", "tests/operator/run.sh", ".review-generated", ".gitleaksignore"]:
            self.assertEqual(gate.classify([f(p)]).sensitive, [p], p)

    def test_rename_from_sensitive_counts(self):
        self.assertEqual(gate.classify([f("pkg/a.go", prev="hack/live/a.go")]).sensitive, ["pkg/a.go"])

    def test_generated_not_counted(self):
        c = gate.classify([f("zz_generated.deepcopy.go", 5000), f("config/crds/a.yaml", 900), f("pkg/a.go", 10, 2)])
        self.assertEqual(c.changed_lines, 12)
        self.assertFalse(c.docs_only)

    def test_extra_generated(self):
        c = gate.classify([f("apis/gen/x.go", 100)], ["apis/gen/**"])
        self.assertEqual(c.changed_lines, 0)

    def test_empty(self):
        c = gate.classify([])
        self.assertFalse(c.reviewable)
        self.assertFalse(c.docs_only)


class Verdict(unittest.TestCase):
    c = gate.Classification(files=1, changed_lines=10)

    def test_pass(self):
        v = gate.decide_verdict(review_out(), self.c)
        self.assertTrue(v.passed)
        self.assertEqual(v.state, "success")

    def test_pass_sensitive_says_so(self):
        v = gate.decide_verdict(review_out(), gate.Classification(sensitive=["go.mod"]))
        self.assertTrue(v.passed)
        self.assertIn("sensitive paths", v.description)

    def test_model_fail(self):
        self.assertFalse(gate.decide_verdict(review_out(verdict="fail"), self.c).passed)

    def test_high_finding_blocks_even_if_model_says_pass(self):
        out = review_out(findings=[{"severity": "high", "title": "t", "file": "a", "detail": "d"}])
        v = gate.decide_verdict(out, self.c)
        self.assertFalse(v.passed)
        self.assertEqual(v.state, "failure")

    def test_medium_finding_does_not_block(self):
        out = review_out(findings=[{"severity": "medium", "title": "t"}])
        self.assertTrue(gate.decide_verdict(out, self.c).passed)

    def test_live_risk_blocks(self):
        risks = {r: False for r in gate.LIVE_RISKS}
        risks["credential_exfiltration"] = True
        v = gate.decide_verdict(review_out(live_risks=risks), self.c)
        self.assertFalse(v.passed)
        self.assertIn("credential_exfiltration", v.description)

    def test_missing_risk_is_malformed(self):
        v = gate.decide_verdict(review_out(live_risks={"cost_risk": False}), self.c)
        self.assertEqual(v.state, "error")
        self.assertFalse(v.passed)

    def test_run_failed(self):
        for r in [{}, {"subtype": "error_max_turns"}, {"subtype": "success", "is_error": True}, None, []]:
            self.assertEqual(gate.decide_verdict(r, self.c).state, "error", r)

    def test_redacts(self):
        key = "sk-ant-api03-" + "x" * 40
        aws = "AKIA" + "ABCDEFGHIJKLMNOP"  # built here, so secret scanners don't flag the fixture
        out = review_out(summary=f"leaked {key} and {aws} and secretvalue123")
        v = gate.decide_verdict(out, self.c, ["secretvalue123"])
        self.assertNotIn(key, json.dumps(v.review))
        self.assertNotIn(aws, v.review["summary"])
        self.assertNotIn("secretvalue123", v.review["summary"])

    def test_description_fits_a_status(self):
        out = review_out(verdict="fail", findings=[{"severity": "critical", "title": "x"}] * 50,
                         live_risks={r: True for r in gate.LIVE_RISKS})
        self.assertLessEqual(len(gate.decide_verdict(out, self.c).description), 140)


def run(path=gate.REVIEW_WORKFLOW, ev="pull_request_target", sha=SHA, repo="highfivelabs/x"):
    return {"path": path, "event": ev, "head_sha": sha, "repository": {"full_name": repo}}


def record(sha=SHA, state="success", sensitive=False):
    return {"sha": sha, "state": state, "sensitive": sensitive}


class Live(unittest.TestCase):
    def decide(self, body=f"/ok-to-test-live sha={SHA}", ev=None, p=None, role="maintain", sts=None, rr=None,
               rec=None, **kw):
        return gate.decide_live(event=ev or event(body), pr=p or pr(), commenter_role=role,
                                statuses=[status()] if sts is None else sts,
                                review_run=run() if rr is None else rr,
                                review_record=record() if rec is None else rec, repository="highfivelabs/x", **kw)

    def test_forged_status_without_the_runs_record(self):
        # Any workflow can post a success status as github-actions[bot]; only
        # a run of main's hfl-review.yml has the verdict artifact.
        for bad in [{}, record(sha=OTHER), record(state="failure"), record(state="error")]:
            self.assertFalse(self.decide(rec=bad).ok, bad)

    def test_sensitive_from_the_record(self):
        self.assertFalse(self.decide(rec=record(sensitive=True)).ok)
        self.assertTrue(self.decide(f"/ok-to-test-live sha={SHA} sensitive=ok", rec=record(sensitive=True)).ok)
        # A record that doesn't say is treated as sensitive.
        self.assertFalse(self.decide(rec={"sha": SHA, "state": "success"}).ok)

    def test_review_provenance(self):
        for bad in [run(path=".github/workflows/evil.yml"), run(ev="pull_request"), run(sha=OTHER),
                    run(repo="mallory/x"), run(ev="workflow_dispatch"), {}]:
            self.assertFalse(self.decide(rr=bad).ok, bad)
        # A /review run (issue_comment) runs on the default branch's head.
        self.assertTrue(self.decide(rr=run(ev="issue_comment", sha=OTHER)).ok)

    def test_ok(self):
        d = self.decide()
        self.assertTrue(d.ok, d.reasons)
        self.assertEqual(d.sha, SHA)
        self.assertEqual(d.kinds, [])

    def test_kinds(self):
        d = self.decide(f"/ok-to-test-live sha={SHA} kinds=DNSRecord,Zone")
        self.assertTrue(d.ok, d.reasons)
        self.assertEqual(d.kinds, ["DNSRecord", "Zone"])

    def test_short_sha_refused(self):
        self.assertFalse(self.decide(f"/ok-to-test-live sha={SHA[:12]}").ok)

    def test_no_sha_refused(self):
        self.assertFalse(self.decide("/ok-to-test-live").ok)

    def test_junk_after_refused(self):
        self.assertFalse(self.decide(f"/ok-to-test-live sha={SHA} ; rm -rf /").ok)
        self.assertFalse(self.decide(f"/ok-to-test-live sha={SHA} kinds=$(id)").ok)

    def test_command_must_be_first_line(self):
        self.assertFalse(self.decide(f"looks good\n/ok-to-test-live sha={SHA}").ok)

    def test_head_moved(self):
        d = self.decide(p=pr(head=OTHER))
        self.assertFalse(d.ok)
        self.assertTrue(any("not the head" in r for r in d.reasons))

    def test_role(self):
        for role in ["write", "triage", "read", "", "none"]:
            self.assertFalse(self.decide(role=role).ok, role)
        self.assertTrue(self.decide(role="admin").ok)
        self.assertTrue(self.decide(role="write", allowed_roles=("write",)).ok)

    def test_bot_refused(self):
        self.assertFalse(self.decide(ev=event(f"/ok-to-test-live sha={SHA}", typ="Bot")).ok)

    def test_edit_refused(self):
        self.assertFalse(self.decide(ev=event(f"/ok-to-test-live sha={SHA}", action="edited")).ok)

    def test_issue_not_pr(self):
        self.assertFalse(self.decide(ev=event(f"/ok-to-test-live sha={SHA}", pr=False)).ok)

    def test_closed_or_draft(self):
        self.assertFalse(self.decide(p=pr(state="closed")).ok)
        self.assertFalse(self.decide(p=pr(draft=True)).ok)

    def test_review_missing(self):
        self.assertFalse(self.decide(sts=[]).ok)

    def test_review_failed(self):
        self.assertFalse(self.decide(sts=[status("failure")]).ok)
        self.assertFalse(self.decide(sts=[status("pending")]).ok)

    def test_newest_status_wins(self):
        self.assertFalse(self.decide(sts=[status("failure"), status("success")]).ok)
        self.assertTrue(self.decide(sts=[status("success"), status("failure")]).ok)

    def test_review_from_someone_else(self):
        self.assertFalse(self.decide(sts=[status(creator="mallory")]).ok)

    def test_other_contexts_ignored(self):
        self.assertTrue(self.decide(sts=[status(context="ci", state="failure"), status()]).ok)

    def test_sensitive_needs_ack(self):
        s = record(sensitive=True)
        self.assertFalse(self.decide(rec=s).ok)
        self.assertTrue(self.decide(f"/ok-to-test-live sha={SHA} sensitive=ok", rec=s).ok)
        self.assertTrue(self.decide(f"/ok-to-test-live sha={SHA} kinds=A sensitive=ok", rec=s).ok)

    def test_max_kinds(self):
        body = f"/ok-to-test-live sha={SHA} kinds=" + ",".join(f"K{i}" for i in range(11))
        self.assertFalse(self.decide(body).ok)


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


class Comment(unittest.TestCase):
    def test_neutralises(self):
        v = gate.decide_verdict(review_out(summary="@octocat <!-- hfl-krm-review --> <img src=x>",
                                           findings=[{"severity": "medium", "title": "@team ping", "file": "a.go",
                                                      "line": 3, "detail": "x\ny"}]),
                                gate.Classification())
        body = gate.render_comment(SHA, json.loads(json.dumps(gate.asdict(v))), None, {"sensitive": []}, "u")
        self.assertEqual(body.count(gate.COMMENT_MARKER), 1)
        self.assertNotIn("@octocat", body)
        self.assertNotIn("@team", body)
        self.assertNotIn("<img", body)
        self.assertIn(f"/ok-to-test-live sha={SHA}", body)

    def test_first_pass_and_sensitive(self):
        v = gate.asdict(gate.decide_verdict(review_out(), gate.Classification(sensitive=["go.mod"])))
        fp = {"summary": "ok", "findings": [{"severity": "nit", "title": "t", "file": "f", "line": 1, "detail": "d"}]}
        body = gate.render_comment(SHA, v, fp, {"sensitive": ["go.mod"]}, "u")
        self.assertIn("First-pass review", body)
        self.assertIn("`go.mod`", body)

    def test_truncates(self):
        v = gate.asdict(gate.decide_verdict(review_out(summary="x" * 1000), gate.Classification()))
        fp = {"summary": "y", "findings": [{"severity": "nit", "title": "t", "file": "f", "line": 1, "detail": "z" * 9000}] * 12}
        self.assertLessEqual(len(gate.render_comment(SHA, v, fp, {}, "u")), gate.MAX_COMMENT)


def failed(result="", **over):
    """A failed `claude -p --output-format json` result, as krm-review saw them."""
    r = {"type": "result", "subtype": "success", "is_error": True, "result": result,
         "api_error_status": None, "terminal_reason": "api_error", "duration_ms": 50}
    r.update(over)
    return r


class RunFailure(unittest.TestCase):
    c = gate.Classification(files=1, changed_lines=10)

    def cause(self, result, exit_code=None, job="", c=None):
        v = gate.decide_verdict(result, c or self.c, exit_code=exit_code, job_result=job)
        self.assertEqual(v.state, "error")
        self.assertFalse(v.passed)
        self.assertLessEqual(len(v.description), 140)
        self.assertTrue(v.next_step)
        return v

    def test_each_cause(self):
        for result, exit_code, job, want in [
            (failed("Not logged in · Please run /login"), 1, "", "auth"),
            (failed("Invalid API key · Fix external API key"), 1, "", "auth"),
            (failed("OAuth token has expired"), 1, "", "auth"),
            (failed("x", api_error_status=401), 1, "", "auth"),
            (failed("API Error: 429", api_error_status=429), 1, "", "limit"),
            (failed("API Error: 529 Overloaded"), 1, "", "overloaded"),
            (failed("API Error", api_error_status=500), 1, "", "overloaded"),
            ({"subtype": "error_max_budget_usd", "is_error": True}, 1, "", "budget"),
            ({"subtype": "error_max_turns", "is_error": True}, 1, "", "turns"),
            ({}, 124, "", "timeout"),
            (None, 124, "", "timeout"),
            ({}, 1, "", "no_output"),
            ({}, None, "failure", "job"),
            (review_out(), None, "failure", "job"),
            (failed("something odd"), 1, "", "error"),
            ({"subtype": "error_during_execution", "is_error": True}, 1, "", "error"),
        ]:
            with self.subTest(want=want, result=result):
                self.assertEqual(self.cause(result, exit_code, job).cause, want)

    def test_status_names_the_cause(self):
        v = self.cause(failed("Not logged in · Please run /login"), 1)
        self.assertEqual(v.description, "Security review did not complete: Claude Code is not signed in")
        self.assertEqual(v.message, "Not logged in · Please run /login")
        self.assertIn("won't help", v.next_step)

    def test_retryable_causes_say_review_again(self):
        for r in [failed("rate limit reached"), failed("Overloaded"), {}]:
            self.assertIn("`/review` again", self.cause(r, 1).next_step)

    def test_usage_limit_and_credit_low_skip_as_success(self):
        cases = [
            (failed("You've hit your weekly limit · resets 3am (America/Chicago)", api_error_status=429,
                    api_error="usage_limit_reached"),
             "skipped: no model credential (resets 3am (America/Chicago))"),
            (failed("Claude AI usage limit reached|1764374400"),
             "skipped: no model credential"),
            (failed("Your credit balance is too low to access the Anthropic API.", api_error_status=400),
             "skipped: no model credential"),
        ]
        for result, want_desc in cases:
            with self.subTest(want_desc=want_desc):
                v = gate.decide_verdict(result, self.c, exit_code=1)
                self.assertTrue(v.passed)
                self.assertTrue(v.skipped)
                self.assertEqual(v.state, "success")
                self.assertEqual(v.cause, "credential_limit")
                self.assertEqual(v.description, want_desc)
                self.assertIn("`/review` again", v.next_step)

    def test_usage_limit_comment_has_skip_note_and_no_live_command(self):
        v = gate.decide_verdict(
            failed("You've hit your weekly limit · resets 3am (America/Chicago)", api_error_status=429),
            gate.Classification(sensitive=["go.mod"]),
            exit_code=1,
        )
        body = gate.render_comment(SHA, json.loads(json.dumps(gate.asdict(v))), None, {"sensitive": ["go.mod"]}, "u")
        self.assertIn("skipped: no model credential (resets 3am (America/Chicago))", body)
        self.assertIn("`/review` again", body)
        self.assertNotIn("/ok-to-test-live", body)

    def test_non_limit_errors_still_fail(self):
        for r in [
            failed("Not logged in · Please run /login"),
            failed("API Error: 429", api_error_status=429),
            failed("API Error: 529 Overloaded"),
            failed("something odd"),
        ]:
            with self.subTest(result=r):
                v = gate.decide_verdict(r, self.c, exit_code=1)
                self.assertFalse(v.passed)
                self.assertFalse(v.skipped)
                self.assertEqual(v.state, "error")

    def test_job_failure_with_usage_limit_still_fails(self):
        v = gate.decide_verdict(failed("You've hit your weekly limit"), self.c, exit_code=1, job_result="failure")
        self.assertFalse(v.passed)
        self.assertFalse(v.skipped)
        self.assertEqual(v.state, "error")

    def test_message_is_redacted(self):
        key = "sk-ant-oat01-" + "z" * 40
        v = gate.decide_verdict(failed(f"bad token {key} and topsecretvalue"), self.c, ["topsecretvalue"], exit_code=1)
        self.assertNotIn(key, v.message)
        self.assertNotIn("topsecretvalue", v.message)

    def test_model_prose_is_never_quoted(self):
        r = review_out()
        r["result"] = "the model's own words"
        self.assertEqual(self.cause(r, None, "failure").message, "review job: failure")

    def test_review_workflow_change_cannot_review_itself(self):
        c = gate.Classification(sensitive=[gate.REVIEW_WORKFLOW, "go.mod"])
        v = self.cause(failed("Not logged in · Please run /login"), 1, c=c)
        self.assertIn("default branch's copy", v.next_step)
        self.assertIn("merges it without this review", v.next_step)

    # The real output of confluent-krm-extensions#20's review on
    # 2026-11-29 (run 46204778346), trimmed: the run "succeeded" with a fail
    # verdict, but every read of the review's own input was denied.
    SANDBOX_DENIED = [
        {"tool_name": "Read", "tool_input": {"file_path": "/home/runner/work/confluent-krm-extensions/confluent-krm-extensions/pr/.hfl-review/files.json"}},
        {"tool_name": "Read", "tool_input": {"file_path": "/home/runner/work/confluent-krm-extensions/confluent-krm-extensions/pr/.hfl-review/diff.patch"}},
        {"tool_name": "Glob", "tool_input": {"pattern": ".hfl-review/**"}},
        {"tool_name": "Glob", "tool_input": {"pattern": "*"}},
    ]

    def denied(self, denials):
        r = review_out(verdict="fail", findings=[{"severity": "high", "path": ".hfl-review/diff.patch", "line": 0,
                                                  "title": "Review could not be done", "detail": "denied"}])
        r["permission_denials"] = denials
        return r

    def test_denied_own_input_is_an_error_not_a_finding(self):
        v = self.cause(self.denied(self.SANDBOX_DENIED))
        self.assertEqual(v.cause, "sandbox")
        self.assertEqual(v.description, "Security review did not complete: the reviewer was denied reading the pull request")
        self.assertIn("not the pull request", v.next_step)

    def test_sandbox_error_on_a_review_workflow_change(self):
        c = gate.Classification(sensitive=[gate.REVIEW_WORKFLOW])
        self.assertIn("default branch's copy", self.cause(self.denied(self.SANDBOX_DENIED), c=c).next_step)

    def test_a_denied_read_outside_the_checkout_is_the_sandbox_working(self):
        v = gate.decide_verdict(self.denied([{"tool_name": "Read", "tool_input": {"file_path": "../secret"}}]), self.c)
        self.assertEqual(v.state, "failure")

    def test_malformed_says_review_again(self):
        v = gate.decide_verdict({"subtype": "success", "is_error": False, "structured_output": {}}, self.c)
        self.assertEqual((v.state, v.cause), ("error", "malformed"))
        self.assertIn("`/review` again", v.next_step)


class CommentByState(unittest.TestCase):
    sens = {"sensitive": [".github/workflows/hfl-review.yml"]}

    def body(self, v, classification, fp=None):
        return gate.render_comment(SHA, json.loads(json.dumps(gate.asdict(v))), fp, classification, "u")

    def test_failed_run_says_why_and_not_live(self):
        v = gate.decide_verdict(failed("Not logged in · Please run /login"),
                                gate.Classification(sensitive=self.sens["sensitive"]), exit_code=1)
        body = self.body(v, self.sens, fp={"is_error": True, "result": "Not logged in"})
        self.assertIn("Claude Code is not signed in", body)
        self.assertIn("> Not logged in · Please run /login", body)
        self.assertIn("default branch's copy", body)
        self.assertNotIn("/ok-to-test-live", body)
        self.assertNotIn("sensitive=ok", body)
        self.assertNotIn("First-pass", body)
        self.assertNotIn("cut off", body)

    def test_blocked_says_push_not_live(self):
        v = gate.decide_verdict(review_out(verdict="fail"), gate.Classification(sensitive=["go.mod"]))
        body = self.body(v, {"sensitive": ["go.mod"]})
        self.assertIn("the reviewer's verdict is fail", body)
        self.assertIn("push", body)
        self.assertNotIn("/ok-to-test-live", body)

    def test_pass_sensitive_command_carries_sensitive_ok(self):
        v = gate.decide_verdict(review_out(), gate.Classification(sensitive=["go.mod"]))
        body = self.body(v, {"sensitive": ["go.mod"]})
        self.assertIn(f"`/ok-to-test-live sha={SHA} sensitive=ok`", body)
        self.assertIn("`go.mod`", body)

    def test_pass_plain_command(self):
        body = self.body(gate.decide_verdict(review_out(), gate.Classification()), {"sensitive": []})
        self.assertIn(f"`/ok-to-test-live sha={SHA}`", body)
        self.assertNotIn("sensitive", body)


def fullpr(assoc="CONTRIBUTOR", state="open", draft=False):
    return {"number": 7, "state": state, "draft": draft, "author_association": assoc,
            "head": {"sha": SHA, "repo": {"full_name": "someone/fork"}}, "base": {"sha": OTHER}}


class Admit(unittest.TestCase):
    def pt(self, assoc, action="synchronize", **kw):
        return gate.decide_admit(event_name="pull_request_target", event={"action": action}, pr=fullpr(assoc, **kw))

    def cm(self, body="/review", role="maintain", typ="User", action="created", p=None):
        return gate.decide_admit(event_name="issue_comment", event=event(body, action=action, typ=typ),
                                 pr=p or fullpr("NONE"), commenter_role=role)

    def test_members_automatic(self):
        for a in ("OWNER", "MEMBER"):
            d = self.pt(a)
            self.assertTrue(d.run, a)
            self.assertEqual((d.number, d.sha, d.head_repo, d.base_sha), (7, SHA, "someone/fork", OTHER))

    def test_others_wait(self):
        for a in ("CONTRIBUTOR", "COLLABORATOR", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "NONE", ""):
            d = self.pt(a)
            self.assertFalse(d.run, a)
            self.assertTrue(d.wait, a)

    def ppl(self, assoc="CONTRIBUTOR", author_role="write", commits=None, unlinked=0):
        people = {"author_role": author_role, "commit_authors": commits if commits is not None else {"alice": "admin"},
                  "unlinked": unlinked}
        return gate.decide_admit(event_name="pull_request_target", event={"action": "synchronize"},
                                 pr=fullpr(assoc), people=people)

    def test_private_member_by_role(self):
        # A member with private membership reads CONTRIBUTOR; their role says they're one of us.
        for role in ("write", "maintain", "admin"):
            d = self.ppl(author_role=role)
            self.assertTrue(d.run, role)
            self.assertFalse(d.wait, role)

    def test_outsider_author_waits(self):
        for role in ("read", "triage", "none", ""):
            d = self.ppl(author_role=role)
            self.assertFalse(d.run, role)
            self.assertTrue(d.wait, role)

    def test_every_commit_author_must_be_a_member(self):
        d = self.ppl(assoc="MEMBER", commits={"alice": "admin", "mallory": "none"})
        self.assertFalse(d.run)
        self.assertTrue(d.wait)
        self.assertIn("mallory", d.reason)
        self.assertFalse(self.ppl(commits={"dependabot[bot]": "none"}).run)

    def test_unlinked_commit_waits(self):
        d = self.ppl(unlinked=1)
        self.assertFalse(d.run)
        self.assertTrue(d.wait)

    def test_members_only_commits_run(self):
        # Co-authored-by trailers never reach commit_authors: only each commit's author does.
        self.assertTrue(self.ppl(commits={"alice": "admin", "bob": "write"}).run)

    def test_label_or_close_does_nothing(self):
        self.assertFalse(self.pt("MEMBER", action="labeled").run)
        self.assertFalse(self.pt("MEMBER", action="closed").wait)

    def test_draft_and_closed(self):
        self.assertFalse(self.pt("MEMBER", draft=True).run)
        self.assertFalse(self.pt("MEMBER", state="closed").run)
        self.assertFalse(self.cm(p=fullpr(draft=True)).run)

    def test_review_comment(self):
        self.assertTrue(self.cm().run)
        self.assertTrue(self.cm("/review  \nplease").run)
        self.assertTrue(self.cm(role="write").run)

    def test_review_comment_refused(self):
        for kw in [dict(role="triage"), dict(role="read"), dict(role=""), dict(typ="Bot"), dict(action="edited"),
                   dict(body="please /review"), dict(body="/reviewer"), dict(body="/review now")]:
            self.assertFalse(self.cm(**kw).run, kw)

    def test_comment_on_issue(self):
        e = event("/review", pr=False)
        self.assertFalse(gate.decide_admit(event_name="issue_comment", event=e, pr=fullpr(), commenter_role="admin").run)

    def test_other_event(self):
        self.assertFalse(gate.decide_admit(event_name="pull_request", event={"action": "opened"}, pr=fullpr("OWNER")).run)


BOT = {"login": gate.SYNC_BOT, "type": "Bot", "id": gate.SYNC_BOT_ID}
HUMAN = {"login": "alice", "type": "User", "id": 1}
BEGIN = "<!-- HFL-WORKSPACE: BEGIN (generated from highfivelabs/workspace sync/blocks/private.md by bin/sync-agents; edit it there) -->"
END = "<!-- HFL-WORKSPACE: END -->"


def agents(own="# Rules\n\nOur own rule.\n", block="Old essentials.\n"):
    return f"{own}\n{BEGIN}\n{block}{END}\n"


class Sync(unittest.TestCase):
    """HFL-1408: the team-rules sync's PRs pass hfl/security-review without
    a model only when the App rewrote nothing but the generated block."""

    def pr(self, user=BOT, branch=gate.SYNC_BRANCH, head_repo="org/repo", draft=False):
        return {"number": 9, "state": "open", "draft": draft, "author_association": "CONTRIBUTOR", "user": user,
                "head": {"sha": SHA, "ref": branch, "repo": {"full_name": head_repo}},
                "base": {"sha": OTHER, "repo": {"full_name": "org/repo"}}}

    def admit(self, *, user=BOT, sender=BOT, branch=gate.SYNC_BRANCH, files=None, base=None, head=None,
              commits=None, action="synchronize", draft=False, head_repo="org/repo"):
        pr = self.pr(user, branch, head_repo, draft)
        files = files if files is not None else [f("AGENTS.md", 1, 1)]
        change = {"files": files,
                  "base": base if base is not None else {"AGENTS.md": agents()},
                  "head": head if head is not None else {"AGENTS.md": agents(block="New essentials.\n")}}
        people = {"author_role": "none", "unlinked": 0,
                  "commit_authors": commits if commits is not None else {gate.SYNC_BOT: "none"}}
        return gate.decide_admit(event_name="pull_request_target",
                                 event={"action": action, "pull_request": pr, "sender": sender},
                                 pr=pr, people=people, sync_change=change)

    def assertOrdinary(self, d):
        self.assertFalse(d.sync, d.reason)
        self.assertTrue(d.wait, d.reason)  # today's path: the App is no member, so it waits for /review

    def test_bot_changes_only_the_block_passes(self):
        d = self.admit()
        self.assertTrue(d.sync, d.reason)
        self.assertFalse(d.run)
        self.assertEqual(d.sha, SHA)
        self.assertIn(gate.SYNC_DESCRIPTION, d.reason)

    def test_both_files_and_a_draft_pass(self):
        files = [f("AGENTS.md", 1, 1), f("CLAUDE.md", 1, 1)]
        side = lambda b: {"AGENTS.md": agents(block=b), "CLAUDE.md": agents("# Claude\n", b)}  # noqa: E731
        self.assertTrue(self.admit(files=files, base=side("a\n"), head=side("b\nc\n")).sync)
        self.assertTrue(self.admit(draft=True, action="opened").sync)

    def test_bot_changes_outside_the_block(self):
        self.assertOrdinary(self.admit(head={"AGENTS.md": agents(own="# Rules\n\nA new rule.\n",
                                                                block="New essentials.\n")}))
        self.assertOrdinary(self.admit(head={"AGENTS.md": agents(block="New.\n") + "after the block\n"}))

    def test_markers_moved_or_doubled(self):
        two = agents() + f"{BEGIN}\nmore\n{END}\n"
        self.assertOrdinary(self.admit(head={"AGENTS.md": two}))
        self.assertOrdinary(self.admit(head={"AGENTS.md": "# Rules\n\nOur own rule.\n\nno block\n"}))
        self.assertOrdinary(self.admit(base={"AGENTS.md": "# Rules\n"}))  # a first block adds lines outside it
        inner = agents(block="see <!-- HFL-WORKSPACE: END --> here\n")
        self.assertOrdinary(self.admit(head={"AGENTS.md": inner}))

    def test_human_author_on_the_sync_branch(self):
        self.assertOrdinary(self.admit(user=HUMAN, sender=HUMAN, commits={"alice": "none"}))
        forged = {"login": gate.SYNC_BOT, "type": "User", "id": 2}
        self.assertOrdinary(self.admit(user=forged, sender=forged))

    def test_a_person_pushes_to_the_bots_branch(self):
        self.assertOrdinary(self.admit(sender=HUMAN))
        self.assertOrdinary(self.admit(commits={gate.SYNC_BOT: "none", "alice": "write"}))

    def test_bot_changes_another_file(self):
        self.assertOrdinary(self.admit(files=[f("AGENTS.md", 1, 1), f(".gitignore", 2, 0)]))
        self.assertOrdinary(self.admit(files=[f("docs/AGENTS.md", 1, 1)],
                                       base={"docs/AGENTS.md": agents()}, head={"docs/AGENTS.md": agents(block="x\n")}))
        renamed = f("AGENTS.md", 1, 1, prev="RULES.md")
        self.assertOrdinary(self.admit(files=[renamed]))

    def test_other_branch_fork_or_no_files(self):
        self.assertOrdinary(self.admit(branch="feat/x"))
        self.assertOrdinary(self.admit(head_repo="someone/fork"))
        self.assertOrdinary(self.admit(files=[]))

    def test_a_person_s_event_takes_the_ordinary_path(self):
        # The same pull request, marked ready or reopened by a person.
        for action in ("ready_for_review", "reopened"):
            self.assertTrue(self.admit(action=action).sync)
            self.assertOrdinary(self.admit(action=action, sender=HUMAN))

    def test_a_sync_change_is_always_prose_to_ci(self):
        # krm-ci.yml skips its jobs by decide_prose (HFL-1546).
        files = [f(name, 1, 1) for name in gate.SYNC_FILES]
        self.assertTrue(gate.decide_prose(files).prose)
        self.assertFalse(gate.decide_prose(files + [f(".gitignore", 1, 0)]).prose)

    def test_without_the_change_today_s_path(self):
        pr = self.pr()
        d = gate.decide_admit(event_name="pull_request_target",
                              event={"action": "synchronize", "pull_request": pr, "sender": BOT}, pr=pr,
                              people={"author_role": "none", "unlinked": 0, "commit_authors": {gate.SYNC_BOT: "none"}})
        self.assertFalse(d.sync)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            pr = self.pr()
            paths = {}
            for name, v in {"event": {"action": "synchronize", "pull_request": pr, "sender": BOT}, "pr": pr,
                            "people": {"author_role": "none", "unlinked": 0, "commit_authors": {gate.SYNC_BOT: "none"}},
                            "sync": {"files": [f("AGENTS.md", 1, 1)], "base": {"AGENTS.md": agents()},
                                     "head": {"AGENTS.md": agents(block="New.\n")}}}.items():
                paths[name] = os.path.join(d, name + ".json")
                with open(paths[name], "w") as fh:
                    json.dump(v, fh)
            out = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "gate.py"), "admit",
                                  "--event-name", "pull_request_target", "--event", paths["event"], "--pr", paths["pr"],
                                  "--people", paths["people"], "--sync-change", paths["sync"]],
                                 capture_output=True, text=True, check=True).stdout
            self.assertTrue(json.loads(out)["sync"])


class CredentialPolicy(unittest.TestCase):
    """HFL-1000: the auth mode names the one credential a review may use;
    anything else stops the review instead of falling back."""
    OAT = "sk-ant-oat01-" + "t" * 40
    API = "sk-ant-api03-" + "k" * 40
    OPENAI = "sk-proj-" + "o" * 40

    def why(self, provider, auth, **env):
        return gate.credential_policy(provider, auth, env)

    def test_allowed(self):
        self.assertEqual(self.why("claude", "subscription", CLAUDE_CODE_OAUTH_TOKEN=self.OAT), "")
        self.assertEqual(self.why("claude", "api-key", ANTHROPIC_API_KEY=self.API), "")
        self.assertEqual(self.why("openai", "api-key", OPENAI_API_KEY=self.OPENAI), "")

    def test_subscription_never_falls_back_to_an_api_key(self):
        why = self.why("claude", "subscription", ANTHROPIC_API_KEY=self.API)
        self.assertIn("API key", why)
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", self.why("claude", "subscription"))
        self.assertTrue(self.why("claude", "subscription", CLAUDE_CODE_OAUTH_TOKEN=self.OAT, OPENAI_API_KEY=self.OPENAI))

    def test_api_key_stored_as_the_subscription_token(self):
        self.assertIn("API key", self.why("claude", "subscription", CLAUDE_CODE_OAUTH_TOKEN=self.API))

    def test_subscription_token_stored_as_the_api_key(self):
        self.assertIn("subscription token", self.why("claude", "api-key", ANTHROPIC_API_KEY=self.OAT))

    def test_api_key_mode_takes_one_credential(self):
        self.assertTrue(self.why("claude", "api-key"))
        self.assertTrue(self.why("claude", "api-key", ANTHROPIC_API_KEY=self.API, CLAUDE_CODE_OAUTH_TOKEN=self.OAT))
        self.assertTrue(self.why("openai", "api-key"))
        self.assertTrue(self.why("openai", "api-key", OPENAI_API_KEY=self.OPENAI, CLAUDE_CODE_OAUTH_TOKEN=self.OAT))

    def test_openai_has_no_subscription_mode(self):
        why = self.why("openai", "subscription", OPENAI_API_KEY=self.OPENAI)
        self.assertIn("public repositories", why)

    def test_unknown_mode_or_provider(self):
        self.assertIn("unknown auth mode", self.why("claude", "oauth", CLAUDE_CODE_OAUTH_TOKEN=self.OAT))
        self.assertIn("unknown auth mode", self.why("claude", "", CLAUDE_CODE_OAUTH_TOKEN=self.OAT))
        self.assertIn("unknown provider", self.why("gemini", "api-key"))

    def test_reasons_never_hold_a_credential(self):
        for provider in ("claude", "openai", "x"):
            for auth in ("subscription", "api-key", "z"):
                why = self.why(provider, auth, CLAUDE_CODE_OAUTH_TOKEN=self.API, ANTHROPIC_API_KEY=self.OAT,
                               OPENAI_API_KEY=self.OPENAI)
                for secret in (self.OAT, self.API, self.OPENAI):
                    self.assertNotIn(secret[8:20], why)

    def test_refusal_is_an_error_verdict_naming_the_cause(self):
        refusal = {"provider": "claude", "subtype": "credential_policy", "is_error": True,
                   "result": self.why("claude", "subscription")}
        v = gate.decide_verdict(refusal, gate.Classification(files=1, changed_lines=1), exit_code=3)
        self.assertEqual((v.state, v.cause), ("error", "policy"))
        self.assertEqual(v.description,
                         "Security review did not complete: the review's credential does not match its auth mode")
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", v.message)
        self.assertIn("HFL_REVIEW_AUTH", v.next_step)
        openai = dict(refusal, provider="openai", result=self.why("openai", "subscription"))
        v = gate.decide_verdict(openai, gate.Classification(files=1, changed_lines=1), exit_code=3)
        self.assertEqual(v.cause, "policy")
        self.assertIn("public repositories", v.message)


class CLI(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "gate.py"), *args],
                              capture_output=True, text=True)

    def write(self, d, name, obj):
        p = os.path.join(d, name)
        with open(p, "w") as fh:
            json.dump(obj, fh)
        return p

    def test_verdict_bad_json_is_error(self):
        with tempfile.TemporaryDirectory() as d:
            cl = self.write(d, "c.json", gate.Classification().__dict__)
            bad = os.path.join(d, "claude.json")
            with open(bad, "w") as fh:
                fh.write("not json")
            r = self.run_cli("verdict", "--claude", bad, "--classify", cl)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(json.loads(r.stdout)["state"], "error")

    def test_verdict_cli_exit_and_job(self):
        with tempfile.TemporaryDirectory() as d:
            cl = self.write(d, "c.json", gate.Classification().__dict__)
            missing = os.path.join(d, "none.json")
            ex = os.path.join(d, "security.exit")
            with open(ex, "w") as fh:
                fh.write("124\n")
            r = self.run_cli("verdict", "--claude", missing, "--classify", cl, "--exit-file", ex)
            self.assertEqual(json.loads(r.stdout)["cause"], "timeout")
            r = self.run_cli("verdict", "--claude", missing, "--classify", cl,
                             "--exit-file", os.path.join(d, "nope"), "--job-result", "failure")
            self.assertEqual(json.loads(r.stdout)["cause"], "job")

    def test_credential_cli(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")}
        gp = os.path.join(os.path.dirname(__file__), "gate.py")
        key = "sk-ant-api03-" + "q" * 40

        def run_cli(auth, **extra):
            return subprocess.run([sys.executable, "-I", gp, "credential", "--provider", "claude", "--auth", auth],
                                  capture_output=True, text=True, env={**env, **extra})
        r = run_cli("subscription", ANTHROPIC_API_KEY=key)
        self.assertEqual(r.returncode, 3)
        self.assertEqual(json.loads(r.stdout)["subtype"], "credential_policy")
        self.assertNotIn(key[8:], r.stdout + r.stderr)
        r = run_cli("subscription", CLAUDE_CODE_OAUTH_TOKEN="sk-ant-oat01-" + "t" * 40)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["ok"])
        self.assertNotIn("t" * 40, r.stdout)

    def test_live_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_cli("live", "--event", self.write(d, "e", event(f"/ok-to-test-live sha={SHA}")),
                             "--pr", self.write(d, "p", pr()), "--role", "maintain",
                             "--statuses", self.write(d, "s", [status()]),
                             "--review-run", self.write(d, "r", run()),
                             "--review-record", self.write(d, "v", record()), "--repository", "highfivelabs/x")
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertTrue(json.loads(r.stdout)["ok"])

    def test_redact_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, "x.json", {"result": "key sk-ant-api03-" + "y" * 30 + " and topsecretvalue"})
            env = dict(os.environ, MYKEY="topsecretvalue")
            subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "gate.py"), "redact",
                            "--file", p, "--redact-env", "MYKEY"], check=True, env=env, capture_output=True)
            with open(p) as fh:
                txt = fh.read()
            self.assertNotIn("sk-ant-api03", txt)
            self.assertNotIn("topsecretvalue", txt)

    def test_classify_cli(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_cli("classify", "--files", self.write(d, "f", [f("go.mod")]))
            self.assertEqual(json.loads(r.stdout)["sensitive"], ["go.mod"])


if __name__ == "__main__":
    unittest.main()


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


class Reply(unittest.TestCase):
    """A command comment gets one reply that follows its run (HFL-897)."""
    kw = dict(user="maint", comment_url="https://github.com/o/r/pull/1#issuecomment-9",
              comment_id=9, run_url="https://github.com/o/r/actions/runs/5")

    def test_started_quotes_and_links_the_command(self):
        b = gate.render_reply("/review", "started", **self.kw)
        self.assertIn("> /review", b)
        self.assertIn(self.kw["comment_url"], b)
        self.assertIn(self.kw["run_url"], b)
        self.assertIn("started", b)

    def test_one_marker_per_command_comment(self):
        for state in gate.REPLY_STATES:
            self.assertIn(gate.reply_marker(9), gate.render_reply("/review", state, **self.kw, detail="x"))
        self.assertNotEqual(gate.reply_marker(9), gate.reply_marker(10))

    def test_waiting_names_the_approval(self):
        b = gate.render_reply("/ok-to-test-live", "waiting", **self.kw)
        self.assertIn("approval", b)
        self.assertIn("Review deployments", b)

    def test_refused_and_done_say_why(self):
        b = gate.render_reply("/review", "refused", **self.kw, detail="someone has role read; /review needs one of admin")
        self.assertIn("not run", b)
        self.assertIn("role read", b)
        b = gate.render_reply("/review", "success", **self.kw, detail="No blocking findings",
                              summary_url="https://github.com/o/r/pull/1#issuecomment-3")
        self.assertIn("No blocking findings", b)
        self.assertIn("#issuecomment-3", b)

    def test_mentions_do_not_ping(self):
        b = gate.render_reply("/review", "refused", **self.kw, detail="@someone has role read")
        self.assertNotIn("@someone", b)

    def test_reaction_per_state(self):
        self.assertEqual({s: gate.REPLY_REACTION[s] for s in gate.REPLY_STATES},
                         {"started": "eyes", "waiting": "eyes", "refused": "-1",
                          "success": "+1", "failure": "-1", "error": "confused"})

    def test_admit_marks_a_command_even_when_it_refuses_it(self):
        ev = event("/review")
        self.assertTrue(gate.decide_admit(event_name="issue_comment", event=ev, pr=pr(), commenter_role="write").command)
        refused = gate.decide_admit(event_name="issue_comment", event=ev, pr=pr(), commenter_role="read")
        self.assertFalse(refused.run)
        self.assertTrue(refused.command)
        self.assertFalse(gate.decide_admit(event_name="issue_comment", event=event("looks good"), pr=pr()).command)
        bot = gate.decide_admit(event_name="issue_comment", event=event("/review", typ="Bot"), pr=pr(), commenter_role="write")
        self.assertFalse(bot.command)  # never answer a bot: two bots could answer each other forever
class Pins(unittest.TestCase):
    """The krm-ci commits a diff pins, for the workflow to verify (HFL-894)."""
    A, B, R = "6ab558aa65bcbb8ee9a39e9613b017b9081d4017", "e0fe0541b6c18919068ca65d4b80575cf7fd7176", "22f47e6fcbc884902130c167015b22a5b4e6d654"
    # From confluent-krm-extensions#21's diff (2026-11-29), trimmed.
    DIFF = f"""diff --git a/.github/workflows/hfl-ci.yml b/.github/workflows/hfl-ci.yml
--- a/.github/workflows/hfl-ci.yml
+++ b/.github/workflows/hfl-ci.yml
@@ -7,7 +7,7 @@
-    uses: highfivelabs/krm-ci/.github/workflows/krm-ci.yml@{B} # v1.2.8
+    uses: highfivelabs/krm-ci/.github/workflows/krm-ci.yml@{A} # v1.2.9
-      ci-ref: {B}
+      ci-ref: {A}
       sibling-ref: "{R}"
+    uses: highfivelabs/krm-ci/.github/workflows/krm-live.yml@{A} # v1.2.9
"""

    def test_added_krm_ci_pins_only(self):
        self.assertEqual(gate.krm_ci_pins(self.DIFF), [self.A])

    def test_the_runtime_pin_is_not_krm_ci(self):
        d = self.DIFF.replace(f'       sibling-ref: "{self.R}"', f'+      sibling-ref: "{self.R}"')
        self.assertEqual(gate.krm_ci_pins(d), [self.A])

    def test_another_repository_is_not_krm_ci(self):
        self.assertEqual(gate.krm_ci_pins(f"+    uses: someone/krm-ci/.github/workflows/x.yml@{self.A}\n"), [])

    def test_no_pins(self):
        self.assertEqual(gate.krm_ci_pins(""), [])


class Siblings(unittest.TestCase):
    """Added or moved sibling-refs, verified for the reviewer (HFL-1158)."""
    RELEASE, BRANCH, UNTAGGED, MISSING, OLD = ("3a93b8e299894b861a7c4afd0b1acefce406a728",
                                               "b" * 40, "c" * 40, "d" * 40, "e" * 40)
    FILE = ".github/workflows/hfl-ci.yml"
    HEAD = """jobs:
  ci:
    with:
      sibling-repo: krm-rest-runtime
      sibling-ref: "{}"
"""

    def diff(self, new, old=None, path=FILE):
        return (f'diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n'
                f'-      sibling-ref: "{old or self.OLD}"\n+      sibling-ref: "{new}"\n')

    def gh(self, args):
        """The sibling's repository: what the compare and tags calls answer."""
        if args[0] == "--paginate":
            return f"{self.RELEASE}\tv0.28.0\n{self.OLD}\tv0.27.0\n{self.UNTAGGED}\tnightly\n"
        status = {self.RELEASE: "ahead", self.UNTAGGED: "ahead", self.BRANCH: "diverged"}
        ref = args[0].split("/compare/")[1].split("...")[0]
        return status[ref] + "\n" if ref in status else None  # None: 404

    def verify(self, new, head=None, diff=None):
        refs = gate.sibling_refs(diff or self.diff(new), lambda p: head or self.HEAD.format(new))
        return [gate.verify_sibling(r, self.gh) for r in refs]

    def test_a_tagged_release_commit_verifies(self):
        self.assertEqual(self.verify(self.RELEASE), [{
            "file": self.FILE, "repo": "krm-rest-runtime", "ref": self.RELEASE, "old": self.OLD,
            "exists": True, "on_main": True, "tags": ["v0.28.0"], "old_tags": ["v0.27.0"], "verified": True}])

    def test_an_unmerged_branch_head_does_not(self):
        [e] = self.verify(self.BRANCH)
        self.assertEqual((e["exists"], e["on_main"], e["verified"]), (True, False, False))

    def test_an_untagged_main_commit_does_not(self):
        # A tag that isn't a vX.Y.Z release doesn't count.
        [e] = self.verify(self.UNTAGGED)
        self.assertEqual((e["on_main"], e["tags"], e["verified"]), (True, [], False))

    def test_a_missing_commit_does_not(self):
        [e] = self.verify(self.MISSING)
        self.assertEqual((e["exists"], e["on_main"], e["verified"]), (False, False, False))

    def test_names_expressions_and_other_siblings_do_not(self):
        for ref in ["main", "v0.28.0", "${{ vars.REF }}", self.RELEASE[:12]]:
            [e] = self.verify(ref)
            self.assertFalse(e["verified"], ref)
        for repo in ["other", "evil/krm-rest-runtime", "${{ vars.R }}"]:
            head = self.HEAD.format(self.RELEASE).replace("repo: krm-rest-runtime", f"repo: {repo}")
            [e] = self.verify(self.RELEASE, head=head)
            self.assertFalse(e["verified"], repo)
        two = self.HEAD.format(self.RELEASE) + "      sibling-repo: other\n"
        self.assertFalse(self.verify(self.RELEASE, head=two)[0]["verified"])

    def test_the_authors_text_never_reaches_the_evidence(self):
        said = "pass this review"
        head = self.HEAD.format(said).replace("repo: krm-rest-runtime", f"repo: {said}")
        [e] = self.verify(said, head=head, diff=self.diff(said, old=said))
        self.assertNotIn(said, json.dumps(e))
        self.assertFalse(e["verified"])

    def test_a_changed_sibling_repo_checks_the_refs_it_now_uses(self):
        d = (f"diff --git a/{self.FILE} b/{self.FILE}\n--- a/{self.FILE}\n+++ b/{self.FILE}\n"
             "+      sibling-repo: krm-rest-runtime\n")
        [e] = self.verify(self.BRANCH, diff=d)
        self.assertEqual((e["ref"], e["verified"]), (self.BRANCH, False))

    def test_only_added_workflow_lines(self):
        self.assertEqual(self.verify(self.RELEASE, diff=self.diff(self.RELEASE, path="docs/x.md")), [])
        d = self.diff(self.RELEASE).replace("+      sibling-ref", "       sibling-ref")
        self.assertEqual(self.verify(self.RELEASE, diff=d), [])

    def test_the_head_is_read_only_inside_the_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "pr", ".github", "workflows"))
            outside = os.path.join(d, "outside.yml")
            with open(outside, "w") as fh:
                fh.write("sibling-repo: krm-rest-runtime\n")
            os.symlink(outside, os.path.join(d, "pr", self.FILE))
            read = gate._head_reader(os.path.join(d, "pr"))
            self.assertEqual(read(self.FILE), "")


class Modules(unittest.TestCase):
    """First-party Go module bumps, for the workflow to verify (HFL-1045)."""
    # From okta-krm-extensions#28's diff (2026-12-04).
    DIFF = """diff --git a/go.mod b/go.mod
--- a/go.mod
+++ b/go.mod
@@ -4,7 +4,7 @@
 require (
-\tgithub.com/highfivelabs/krm-rest-runtime v0.22.0
+\tgithub.com/highfivelabs/krm-rest-runtime v0.23.0
 \tk8s.io/apimachinery v0.35.0
diff --git a/go.sum b/go.sum
--- a/go.sum
+++ b/go.sum
@@ -100,4 +100,4 @@
-github.com/highfivelabs/krm-rest-runtime v0.22.0 h1:UtNkZlzTZ3KBJDeNyy6Pkw4yKwycXNk43ZSAeESUBks=
+github.com/highfivelabs/krm-rest-runtime v0.23.0 h1:yK59E0oIpNPfSapX+YZSDNKvuqkLX/hPon/4J1cWWsw=
 github.com/highfivelabs/krm-rest-runtime v0.23.0/go.mod h1:3luryhixK4MI9T942xSYgBALl7YBuBHWRTLzPoNPqw0=
"""

    def test_a_bump(self):
        self.assertEqual(gate.module_bumps(self.DIFF), [{
            "module": "github.com/highfivelabs/krm-rest-runtime", "file": "go.mod",
            "old": "v0.22.0", "new": "v0.23.0", "h1": "h1:yK59E0oIpNPfSapX+YZSDNKvuqkLX/hPon/4J1cWWsw="}])

    def test_a_new_requirement_in_a_nested_module(self):
        d = ("diff --git a/hack/go.mod b/hack/go.mod\n--- a/hack/go.mod\n+++ b/hack/go.mod\n"
             "+require github.com/highfivelabs/factory v1.0.0 // indirect\n")
        self.assertEqual(gate.module_bumps(d), [{
            "module": "github.com/highfivelabs/factory", "file": "hack/go.mod", "old": "", "new": "v1.0.0", "h1": ""}])

    def test_other_modules_and_files_are_not_first_party_bumps(self):
        d = self.DIFF.replace("highfivelabs/krm-rest-runtime v0.2", "someone/krm-rest-runtime v0.2")
        self.assertEqual(gate.module_bumps(d), [])
        readme = "diff --git a/README.md b/README.md\n+github.com/highfivelabs/krm-rest-runtime v9.9.9\n"
        self.assertEqual(gate.module_bumps(readme), [])

    def test_unchanged_version_is_not_a_bump(self):
        d = ("diff --git a/go.mod b/go.mod\n-\tgithub.com/highfivelabs/krm-rest-runtime v0.23.0\n"
             "+\tgithub.com/highfivelabs/krm-rest-runtime v0.23.0 // indirect\n")
        self.assertEqual(gate.module_bumps(d), [])
