"""Tests for .claude/qc/qc.py: run with `python3 -m unittest discover -s .claude/qc/tests -v`.

Each test builds a throwaway git repository with a copy of qc.py and reads
what `qc.py classify <base>` reports there (the changed paths, their classes,
the owner-gated classes, the required reviews and the content flags), so
nothing here touches the real checkout or its git directory. StaticTest
checks properties of the shipped files themselves.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

QC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(QC_DIR))
PY = sys.executable


class Repo:
    def __init__(self, parent=None):
        self.dir = tempfile.mkdtemp(prefix="qc-test-", dir=parent)
        self.git("init", "-q")
        self.git("config", "user.email", "t@t")
        self.git("config", "user.name", "t")
        os.makedirs(os.path.join(self.dir, ".claude/qc"))
        shutil.copy(os.path.join(QC_DIR, "qc.py"), os.path.join(self.dir, ".claude/qc/qc.py"))
        self.write("src/app.txt", "v1\n")
        self.write("crates/core-crypto/src/x.rs", "// crypto\n")
        self.write(".github/workflows/ci.yml", "jobs: {}\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *a):
        return subprocess.run(["git", "-C", self.dir, *a], capture_output=True, text=True, check=True).stdout

    def write(self, rel, text):
        p = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def env(self):
        e = dict(os.environ)
        e.pop("CLAUDE_PROJECT_DIR", None)
        return e

    def qc(self, *args, env=None):
        """(exit code, last line of stdout, or stderr if stdout is empty)."""
        p = subprocess.run([PY, ".claude/qc/qc.py", *args], cwd=self.dir, capture_output=True, text=True,
                           env=dict(self.env(), **(env or {})))
        return p.returncode, p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr

    def classify(self, env=None):
        """The JSON `qc.py classify <base>` prints; fails the test if it refuses."""
        p = subprocess.run([PY, ".claude/qc/qc.py", "classify", self.base], cwd=self.dir, capture_output=True,
                           text=True, env=dict(self.env(), **(env or {})))
        assert p.returncode == 0, p.stdout + p.stderr
        return json.loads(p.stdout)

    def refusal(self):
        """(exit code, last line) of `qc.py classify <base>`, for a tree it must refuse."""
        return self.qc("classify", self.base)

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def flagged(out, kind, path):
    """Whether `out["flags"]` has a flag of `kind` for `path`."""
    return any(f.startswith(kind) and path in f for f in out["flags"])


class QcTest(unittest.TestCase):
    def setUp(self):
        self.r = Repo()

    def tearDown(self):
        self.r.cleanup()

    def test_owner_gated_diff_is_reported(self):
        self.r.write("crates/core-crypto/src/x.rs", "// changed\n")
        out = self.r.classify()
        self.assertEqual(out["base"], self.r.base)
        self.assertEqual(out["paths"], {"crates/core-crypto/src/x.rs": ["CRYPTO"]})
        self.assertEqual(out["owner_gated"], ["CRYPTO"])

    def test_owner_gated_diff_requires_security_review(self):
        self.r.write("crates/core-crypto/src/x.rs", "// changed\n")
        self.assertEqual(self.r.classify()["required_reviews"],
                         ["engineering-code-review", "arcium-security-review"])

    def test_masked_ci_gate_is_flagged(self):
        self.r.write(".github/workflows/ci.yml", "jobs: {}\n# run: cargo test || true\n")
        out = self.r.classify()
        self.assertTrue(flagged(out, "CI_MASKED_GATE_CANDIDATE", ".github/workflows/ci.yml"), out["flags"])

    def test_masked_gate_in_a_new_workflow_file_is_flagged(self):
        self.r.write(".github/workflows/new.yml", "jobs:\n  t:\n    continue-on-error: true\n")
        out = self.r.classify()
        self.assertTrue(flagged(out, "CI_MASKED_GATE_CANDIDATE", ".github/workflows/new.yml"), out["flags"])

    def test_missing_arguments_print_usage(self):
        p = subprocess.run([PY, ".claude/qc/qc.py"], cwd=self.r.dir, capture_output=True, text=True,
                           env=self.r.env())
        self.assertEqual(p.returncode, 2)
        self.assertIn("classify [<base>]", p.stdout)
        p = subprocess.run([PY, ".claude/qc/qc.py", "verdict"], cwd=self.r.dir, capture_output=True, text=True,
                           env=self.r.env())
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown command verdict", p.stderr)

    def test_classify_without_a_base_compares_with_head(self):
        self.r.write("crates/core-crypto/src/x.rs", "// crypto, changed\n")
        p = subprocess.run([PY, ".claude/qc/qc.py", "classify"], cwd=self.r.dir, capture_output=True, text=True,
                           env=self.r.env())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual(out["base"], self.r.base)
        self.assertEqual(out["paths"], {"crates/core-crypto/src/x.rs": ["CRYPTO"]})

    def test_a_renamed_gated_file_is_classified_at_its_old_path(self):
        os.makedirs(os.path.join(self.r.dir, "docs"))
        self.r.git("mv", "crates/core-crypto/src/x.rs", "docs/x.md")
        out = self.r.classify()
        self.assertEqual(out["paths"], {"crates/core-crypto/src/x.rs": ["CRYPTO"], "docs/x.md": ["DOCS"]})
        self.assertEqual(out["owner_gated"], ["CRYPTO"])

    def test_unclassified_paths_require_the_security_review(self):
        self.r.write("tools/new.sh", "echo hi\n")
        out = self.r.classify()
        self.assertEqual(out["paths"], {"tools/new.sh": ["UNCLASSIFIED"]})
        self.assertEqual(out["required_reviews"], ["engineering-code-review", "arcium-security-review"])

    def test_an_added_test_ignore_is_flagged(self):
        self.r.write("crates/core-crypto/src/x.rs", "#[ignore]\n#[test]\nfn t() {}\n")
        out = self.r.classify()
        self.assertTrue(flagged(out, "TEST_MASKING_CANDIDATE", "crates/core-crypto/src/x.rs"), out["flags"])

    def test_masked_gate_in_a_quoted_path_is_flagged(self):
        for name in (".github/workflows/\u00fcber.yml", '.github/workflows/q"uote.yml'):
            self.r.write(name, "jobs: {}\n")
            self.r.git("add", "-A")
            self.r.git("commit", "-qm", "add " + name)
        self.r.base = self.r.git("rev-parse", "HEAD").strip()
        for name in (".github/workflows/\u00fcber.yml", '.github/workflows/q"uote.yml'):
            self.r.write(name, "jobs: {}\n# run: cargo test || true\n")
            out = self.r.classify()
            self.assertEqual(list(out["paths"]), [name])
            self.assertTrue(flagged(out, "CI_MASKED_GATE_CANDIDATE", name), out["flags"])
            self.r.write(name, "jobs: {}\n")


class StaticTest(unittest.TestCase):
    """Properties of the shipped files themselves."""

    def test_no_skill_or_agent_grants_permissions(self):
        checked = 0
        for d in (".claude/skills", ".claude/agents"):  # .claude/agents may not exist
            for root, _, files in os.walk(os.path.join(REPO, d)):
                for f in files:
                    with open(os.path.join(root, f)) as fh:
                        text = fh.read()
                    checked += 1
                    head = text.split("---", 2)[1] if text.startswith("---") else ""
                    for bad in ("allowed-tools", "permissionMode", "bypassPermissions", "hooks:"):
                        self.assertNotIn(bad, head, "%s/%s" % (root, f))
        self.assertTrue(os.path.isdir(os.path.join(REPO, ".claude/skills")))
        self.assertGreater(checked, 0, "no skill file was read")

    def test_classification_rules_point_at_existing_paths(self):
        p = subprocess.run([PY, os.path.join(REPO, ".claude/qc/qc.py"), "self-test"], cwd=REPO,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)


if __name__ == "__main__":
    unittest.main()
