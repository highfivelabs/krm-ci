# Copyright 2026 High Five Labs
# SPDX-License-Identifier: Apache-2.0
"""shard.sh loses no package: the shards together print every package that
has tests exactly once, whatever their number."""
import os
import subprocess
import tempfile
import unittest

SHARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shard.sh")
# Packages of a small module: internal tests, external tests, both, none.
TESTED = ["a", "a/b", "c", "d/e", "d/f", "g", "h"]
UNTESTED = ["d", "none"]


class Shard(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.write("go.mod", "module example.com/m\n\ngo 1.21\n")
        for i, p in enumerate(TESTED + UNTESTED):
            name = p.replace("/", "")
            self.write(f"{p}/x.go", f"package {name}\n")
            if p in TESTED and i % 3 != 1:
                self.write(f"{p}/in_test.go", f"package {name}\n")
            if p in TESTED and i % 3 != 0:
                self.write(f"{p}/ext_test.go", f"package {name}_test\n")

    def write(self, path, text):
        path = os.path.join(self.dir.name, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def run_shard(self, *patterns, **env):
        base = {k: v for k, v in os.environ.items() if not k.startswith("KRM_SHARD") and k != "GOFLAGS"}
        return subprocess.run(["bash", SHARD, *patterns], cwd=self.dir.name, capture_output=True, text=True,
                              env={**base, "GOWORK": "off", **env})

    def shard(self, i, n, *patterns):
        r = self.run_shard(*patterns, KRM_SHARD=str(i), KRM_SHARDS=str(n))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split()

    def test_every_package_once(self):
        want = sorted(f"example.com/m/{p}" for p in TESTED)
        for n in (1, 2, 3, 5, 16):  # 16: more shards than packages
            got = [p for i in range(1, n + 1) for p in self.shard(i, n)]
            self.assertEqual(sorted(got), want, f"{n} shards")

    def test_patterns(self):
        got = [p for i in (1, 2) for p in self.shard(i, 2, "./d/...", "./none/...")]
        self.assertEqual(sorted(got), ["example.com/m/d/e", "example.com/m/d/f"])

    def test_unsharded_prints_all(self):
        self.assertEqual(len(self.run_shard().stdout.split()), len(TESTED))

    def test_refuses_what_is_not_a_shard(self):
        for i, n in (("0", "2"), ("3", "2"), ("x", "2"), ("1", "0")):
            self.assertEqual(self.run_shard(KRM_SHARD=i, KRM_SHARDS=n).returncode, 2, f"{i} of {n}")

    def test_a_package_that_does_not_load_fails(self):
        self.write("g/x.go", "not go\n")
        r = self.run_shard(KRM_SHARD="1", KRM_SHARDS="2")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main()
