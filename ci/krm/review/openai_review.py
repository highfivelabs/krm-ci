# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""A bounded, tool-free alternative to the Claude CI review."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath

# The policy code next to this trusted adapter, not the PR's checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate import redact

LIMIT = 250_000
OUTPUT_LIMIT = 12_000
URL = "https://api.openai.com/v1/responses"


class Incomplete(Exception):
    pass


def read_file(root, relative):
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or any(p in (".git", "..") for p in path.parts):
        raise Incomplete("invalid review path")
    target = root
    for i, part in enumerate(path.parts):
        target /= part
        mode = target.lstat().st_mode
        check = stat.S_ISREG if i == len(path.parts) - 1 else stat.S_ISDIR
        if not check(mode):
            raise Incomplete("non-regular review path")
    with target.open("rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT or b"\0" in data:
        raise Incomplete("oversize or binary review file")
    return data.decode("utf-8")


def scan(values, scanner):
    """Scan original text, not JSON escapes, with a trusted default ruleset."""
    with tempfile.TemporaryDirectory(prefix="krm-review-scan-") as d:
        config = Path(d) / "gitleaks.toml"
        config.write_text("[extend]\nuseDefault = true\n")
        try:
            completed = subprocess.run(
                [scanner, "stdin", "--config", str(config), "--gitleaks-ignore-path", d,
                 "--ignore-gitleaks-allow", "--redact=100", "--no-banner", "--timeout", "20"],
                input="\n".join(values).encode(), cwd=d, env={},
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=25)
        except (OSError, subprocess.TimeoutExpired):
            raise Incomplete("outbound evidence scanner unavailable; no request made") from None
        if completed.returncode:
            raise Incomplete("outbound evidence failed the secret scan; no request made")


def context(root, scanner=None):
    # The workflow has already copied only regular files into this
    # checkout and added its own metadata. These inputs are still data.
    folder = ".hfl-review/"
    files = json.loads(read_file(root, folder + "files.json"))
    if not isinstance(files, list) or not files or len(files) >= 300:
        raise Incomplete("missing or truncated changed-file list")
    evidence = {name: read_file(root, folder + name) for name in
                ("diff.patch", "pr.json", "classify.json", "pins.json", "modules.json",
                 "siblings.json")}
    if not evidence["diff.patch"].startswith("diff --git "):
        raise Incomplete("missing full diff")
    size = sum(len(s.encode()) for s in evidence.values())
    source_text = list(evidence.values())
    evidence["changed_files"] = []
    for row in files:
        path = row["filename"]
        if PurePosixPath(path).parts[:1] == (".hfl-review",):
            raise Incomplete("reserved review path")
        patch = row.get("patch", "")
        lines = patch.split("\n")
        additions = sum(line.startswith("+") for line in lines)
        deletions = sum(line.startswith("-") for line in lines)
        # GitHub can silently omit or truncate patches for large changes.
        # Do not let a partial submission return a live-ready verdict.
        if (not patch or patch not in evidence["diff.patch"] or
                additions != row["additions"] or deletions != row["deletions"]):
            raise Incomplete("binary, mode-only, or incomplete patch")
        current = None if row["status"] == "removed" else read_file(root, path)
        size += len(patch.encode()) + len((current or "").encode()) + len(path.encode())
        if size > LIMIT:
            raise Incomplete("review context too large")
        evidence["changed_files"].append({"path": path, "patch": patch, "head": current})
        if current is not None:
            source_text.append(current)
    packet = json.dumps(evidence, ensure_ascii=False)
    if redact(packet, []) != packet:
        raise Incomplete("possible credential found in review evidence; no request made")
    if scanner is not None:
        scan(source_text, scanner)
    return packet


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def call(model, key, instructions, evidence, schema, opener=None):
    if not key:
        raise PermissionError("missing runner credential")
    data = json.dumps({"model": model, "store": False, "tools": [],
                       "instructions": instructions, "input": evidence,
                       "max_output_tokens": OUTPUT_LIMIT, "text": {"format": {
                           "type": "json_schema", "name": "krm_review",
                           "strict": True, "schema": schema}}}).encode()
    req = urllib.request.Request(URL, data, {"Content-Type": "application/json",
                                              "Authorization": "Bearer " + key})
    opener = opener or urllib.request.build_opener(NoRedirect)
    with opener.open(req, timeout=600) as response:
        outer = json.loads(response.read(1_000_001))
    if outer.get("status") != "completed" or outer.get("error"):
        raise Incomplete("incomplete API response")
    parts = [part for item in outer["output"] if item.get("type") == "message"
             for part in item.get("content", [])]
    if len(parts) != 1 or parts[0].get("type") != "output_text":
        raise Incomplete("expected one structured response, not a refusal")
    answer = json.loads(parts[0]["text"])
    if not isinstance(answer, dict):
        raise Incomplete("expected a JSON object")
    return {"provider": "openai", "model": model, "subtype": "success",
            "structured_output": answer}


def main():
    root, prompt, schema_path, model, scanner = sys.argv[1:]
    result = {"provider": "openai", "subtype": "error", "is_error": True}
    try:
        key = os.environ.get("OPENAI_API_KEY", "")
        if not key:
            raise PermissionError("missing runner credential")
        instructions = Path(prompt).read_text()
        packet = context(Path(root), scanner)
        result = call(model, key, instructions, packet, json.loads(Path(schema_path).read_text()))
    except PermissionError:
        result.update(api_error_status=401, result="Missing or inaccessible OpenAI review credential.")
    except urllib.error.HTTPError as error:
        result.update(api_error_status=error.code, result=f"OpenAI review request failed (HTTP {error.code}).")
    except Incomplete as error:
        result["result"] = str(error)  # these errors contain fixed text only
    except TimeoutError:
        result.update(subtype="timeout", result="OpenAI review request timed out.")
    except urllib.error.URLError:
        result.update(api_error_status=503, result="Could not reach the OpenAI review endpoint.")
    except (OSError, ValueError, TypeError, KeyError):
        # Never forward HTTP bodies, exceptions with paths, or model text on error.
        result["result"] = "OpenAI could not load the evidence or return a structured result."
    print(json.dumps(result))
    return int(result.get("is_error", False))


if __name__ == "__main__":
    sys.exit(main())
