# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""Contract checks for the opt-in hosted backend (no network or key)."""
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import gate
from review import openai_review as backend


class Evidence(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.meta = self.root / ".hfl-review"
        self.meta.mkdir()
        self.patch = "@@ -0,0 +1 @@\n+package p"
        self.files = [{"filename": "main.go", "status": "added", "patch": self.patch,
                       "additions": 1, "deletions": 0}]
        self.write_files()
        for name in ("classify", "pins", "modules", "siblings", "pr"):
            (self.meta / (name + ".json")).write_text("{}")
        (self.root / "main.go").write_text("package p\n")
        (self.meta / "diff.patch").write_text("diff --git a/main.go b/main.go\n" + self.patch + "\n")

    def write_files(self):
        (self.meta / "files.json").write_text(json.dumps(self.files))

    def test_complete_packet(self):
        value = json.loads(backend.context(self.root))
        self.assertEqual(value["changed_files"][0]["head"], "package p\n")
        self.assertIn(self.patch, value["diff.patch"])

    def test_truncated_patch_and_symlink_are_not_reviewable(self):
        self.files[0]["additions"] = 2
        self.write_files()
        with self.assertRaises(backend.Incomplete):
            backend.context(self.root)
        self.files[0]["additions"] = 1
        self.write_files()
        (self.root / "main.go").unlink()
        (self.root / "main.go").symlink_to("/etc/passwd")
        with self.assertRaises(backend.Incomplete):
            backend.context(self.root)

    def test_known_credential_in_unmodified_context_is_rejected(self):
        (self.root / "main.go").write_text("package p\n// sk-" + "proj-" + "x" * 30)
        with self.assertRaisesRegex(backend.Incomplete, "credential"):
            backend.context(self.root)

    def test_scanner_unavailable_fails_closed(self):
        with self.assertRaisesRegex(backend.Incomplete, "scanner unavailable"):
            backend.context(self.root, "/no/scanner")

    @unittest.skipUnless(shutil.which("gitleaks"), "run task krm:tools before the integration check")
    def test_baseline_scanner_catches_slack_format_and_ignores_author_allowlist(self):
        # Split the synthetic test credential so the repository does not
        # retain a literal scanner match at rest.
        token = "xox" + "b-123456789012-123456789012-abcdefghijklmnopqrstuvwx"
        (self.root / "main.go").write_text("package p\n// " + token + " // gitleaks:allow")
        with self.assertRaisesRegex(backend.Incomplete, "failed the secret scan"):
            backend.context(self.root, shutil.which("gitleaks"))

    def test_auth_errors_are_structured_for_both_personas(self):
        directory = Path(backend.__file__).parent
        for name in ("security", "first-pass"):
            run = subprocess.run([sys.executable, "-I", backend.__file__, str(self.root),
                                  str(directory / f"{name}.md"), str(directory / f"{name}.schema.json"),
                                  "gpt-test", "/no/scanner"], capture_output=True, text=True, env={})
            self.assertEqual(run.returncode, 1, run.stderr)
            data = json.loads(run.stdout)
            self.assertEqual(data["api_error_status"], 401)
            result = gate.decide_verdict(data, gate.Classification())
            self.assertEqual(result.state, "error")
            self.assertIn("OpenAI", result.description)


class Responses(unittest.TestCase):
    def test_contract(self):
        tests = [
            ("completed", {"type": "output_text", "text": '{"verdict": "pass"}'}, False),
            ("incomplete", {"type": "output_text", "text": '{"verdict": "pass"}'}, True),
            ("completed", {"type": "refusal", "refusal": "no"}, True),
        ]
        for status, part, rejected in tests:
            with self.subTest(status=status, part=part):
                case = self

                class Recording:
                    def open(self, request, timeout):
                        case.assertEqual(request.full_url, "https://api.openai.com/v1/responses")
                        payload = json.loads(request.data)
                        case.assertEqual(payload["tools"], [])
                        case.assertEqual(payload["input"], "evidence")
                        case.assertFalse(payload["store"])
                        case.assertTrue(payload["text"]["format"]["strict"])
                        return io.BytesIO(json.dumps({"status": status,
                            "output": [{"type": "message", "content": [part]}]}).encode())

                if rejected:
                    with self.assertRaises(backend.Incomplete):
                        backend.call("gpt-test", "fake", "policy", "evidence", {}, Recording())
                else:
                    result = backend.call("gpt-test", "fake", "policy", "evidence", {}, Recording())
                    self.assertEqual(result["subtype"], "success")
                    self.assertEqual(result["structured_output"], {"verdict": "pass"})
                    # Even a provider returning JSON with "pass" but missing
                    # the rest of the security schema cannot unlock a run.
                    self.assertEqual(gate.decide_verdict(result, gate.Classification()).state, "error")
