"""Seven behaviours of .claude/qc/qc.py that no other test pinned.

A fresh review of the QC-loop removal broke each of them in a copy of qc.py,
and the whole suite still passed. Each test below fails under the break its
comment names: the caller's GIT_* variables, a nested `.git` file, a gitlink
only in HEAD, an executable-bit change, a link to the clone's `.git` itself,
`self-test` on a build directory the repository does not ignore, and the
cache of `rust_tree_escapes` between two `classify` calls in one process.

Run with the other tests: `python3 -B -m unittest discover -s .claude/qc/tests`.
"""

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from test_qc import PY, QC_DIR, Repo

CRYPTO = "crates/core-crypto/src/x.rs"


def load_qc():
    """A fresh copy of the qc module, so that no cache is shared with another test."""
    spec = importlib.util.spec_from_file_location("qc_gaps_under_test", os.path.join(QC_DIR, "qc.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class GapTest(unittest.TestCase):
    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="qc-parent-")
        self.r = Repo(parent=self.parent)

    def tearDown(self):
        shutil.rmtree(self.parent, ignore_errors=True)

    def commit(self):
        self.r.git("add", "-A")
        self.r.git("commit", "-qm", "more")
        self.r.base = self.r.git("rev-parse", "HEAD").strip()

    def assertRefused(self, why):
        rc, line = self.r.refusal()
        self.assertEqual(rc, 12, line)
        self.assertTrue(line.startswith("QC_STATE: BLOCKED"), line)
        self.assertIn(why, line)

    # Break: git_env passes the caller's GIT_* variables on to git.
    def test_the_callers_git_variables_cannot_hide_a_change(self):
        decoy = os.path.join(self.parent, "decoy")
        subprocess.run(["git", "clone", "-q", self.r.dir, decoy], check=True, capture_output=True)
        self.r.write(CRYPTO, "// unauthorized\n")
        # GIT_WORK_TREE would make git name the clean decoy as the root to walk.
        out = self.r.classify(env={"GIT_WORK_TREE": decoy})
        self.assertEqual(out["paths"], {CRYPTO: ["CRYPTO"]})
        # GIT_DIR would take HEAD (the default base) from a decoy whose HEAD already has the edit.
        with open(os.path.join(decoy, CRYPTO), "w") as f:
            f.write("// unauthorized\n")
        subprocess.run(["git", "-C", decoy, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qam", "edit"],
                       check=True)
        p = subprocess.run([PY, ".claude/qc/qc.py", "classify"], cwd=self.r.dir, capture_output=True, text=True,
                           env=dict(self.r.env(), GIT_DIR=os.path.join(decoy, ".git")))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual(out["base"], self.r.base)
        self.assertEqual(out["paths"], {CRYPTO: ["CRYPTO"]})
        # Nor do the caller's other GIT_* variables (GIT_INDEX_FILE could hide an index gitlink): the only
        # GIT_* variables git gets are the five git_env sets itself, with its own values.
        caller = {"GIT_INDEX_FILE": "/nonexistent/index", "GIT_OBJECT_DIRECTORY": "/nonexistent/objects",
                  "GIT_CONFIG_PARAMETERS": "'core.bare'='true'", "GIT_CONFIG_COUNT": "1", "GIT_QC_PROBE": "1",
                  "GIT_TERMINAL_PROMPT": "1"}
        with mock.patch.dict(os.environ, caller):
            env = load_qc().git_env()
        self.assertEqual({k: v for k, v in env.items() if k.startswith("GIT_")},
                         {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_NO_REPLACE_OBJECTS": "1",
                          "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})

    # Break: only a `.git` directory marks a nested repository, not a `.git` file.
    def test_a_nested_git_file_is_blocked(self):
        # A linked worktree or a submodule checkout has a `.git` file that points at its repository.
        self.r.write("inner/.git", "gitdir: /nonexistent/.git/worktrees/inner\n")
        self.r.write("inner/main.rs", "x\n")
        self.assertRefused("nested git repository inner/")

    # Break: gitlinks are looked for in the base tree and the index only, not in HEAD.
    def test_a_gitlink_only_in_head_is_blocked(self):
        self.r.git("update-index", "--add", "--cacheinfo", "160000,%s,vendor/sub" % self.r.base)
        self.r.git("commit", "-qm", "gitlink")  # HEAD has it; the base (self.r.base) does not
        self.r.git("rm", "-q", "--cached", "vendor/sub")  # and the index no longer does
        self.assertEqual(self.r.git("ls-files", "--stage", "vendor/sub"), "")
        self.assertRefused("gitlink")

    # Break: every file on disk is fingerprinted as mode 100644.
    def test_an_executable_bit_change_is_a_change(self):
        script = ".github/scripts/check.sh"
        self.r.write(script, "#!/bin/sh\nexit 0\n")
        self.commit()
        p = os.path.join(self.r.dir, script)
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)  # the bytes stay; git stores the bit
        self.assertEqual(self.r.classify()["paths"], {script: ["CI_INTEGRITY"]})

    # Break: only a link to a path under `.git/` counts as a link into `.git`, not one to `.git` itself.
    def test_a_link_to_the_git_directory_itself_is_blocked(self):
        os.symlink("../.git", os.path.join(self.r.dir, "src/g"))
        self.assertRefused("in the clone's .git")

    # Break: `self-test` exits 0 when a trusted build directory is not one the repository ignores, or
    # when its parent directory is missing.
    def test_self_test_fails_on_a_build_directory_the_repository_does_not_ignore(self):
        qc = load_qc()
        for path, _classes in qc.RULES:
            if path.endswith("/"):
                os.makedirs(os.path.join(self.r.dir, path), exist_ok=True)
            elif not os.path.exists(os.path.join(self.r.dir, path)):
                self.r.write(path, "x\n")
        for d in qc.TRUSTED_BUILD_DIRS:
            os.makedirs(os.path.join(self.r.dir, os.path.dirname(d) or "."), exist_ok=True)
        ignore = "".join("/%s/\n" % d for d in qc.TRUSTED_BUILD_DIRS)
        self.r.write(".gitignore", ignore)
        self.assertEqual(self.self_test(), (0, {"stale_rules": [], "untrusted_build_dirs": []}))
        self.r.write(".gitignore", ignore.replace("/android/app/build/\n", ""))
        self.assertEqual(self.self_test(), (1, {"stale_rules": [], "untrusted_build_dirs": ["android/app/build"]}))
        self.r.write(".gitignore", ignore)
        shutil.rmtree(os.path.join(self.r.dir, "arcium-psi/programs"))
        self.assertEqual(self.self_test(), (1, {"stale_rules": [],
                                                "untrusted_build_dirs": ["arcium-psi/programs/arcium-psi/target"]}))

    def self_test(self):
        p = subprocess.run([PY, ".claude/qc/qc.py", "self-test"], cwd=self.r.dir, capture_output=True, text=True,
                           env=self.r.env())
        return p.returncode, json.loads(p.stdout)

    # Break: `classify` keeps the cache of `rust_tree_escapes` from an earlier call in the same process.
    def test_a_second_classify_in_one_process_reads_the_changed_tree(self):
        qc = load_qc()
        tests_rs = "crates/foo/src/tests.rs"
        self.r.write("crates/foo/src/lib.rs", "#[cfg(test)]\nmod tests;\n")
        self.r.write(tests_rs, "fn encrypt() {}\n")
        first = qc.classify(self.r.dir, self.r.base)
        self.assertNotIn(tests_rs, first["content_classes"])  # test code: its crypto word is not scanned
        # A #[path] in the crate's code means its module tree may differ from its file names:
        # tests.rs is no longer exempt, and its crypto word now counts.
        self.r.write("crates/foo/src/lib.rs", '#[cfg(test)]\nmod tests;\n#[path = "other.rs"]\nmod other;\n')
        second = qc.classify(self.r.dir, self.r.base)
        self.assertEqual(second["content_classes"].get(tests_rs), ["CRYPTO"])


if __name__ == "__main__":
    unittest.main()
