"""Regression tests for what `qc.py classify <base>` lists and refuses (B1,
M1 and P1-P4 of the fourth review round of .claude/qc): files under the
repository's own ignore rules, the trusted build directories, links into
places whose contents are not listed, gitlinks, Rust source taken from a
build directory, agent instruction files, and `self-test`.

Run with the other tests: `python3 -B -m unittest discover -s .claude/qc/tests`.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest

from test_qc import PY, REPO, Repo, flagged


class RepairTest(unittest.TestCase):
    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="qc-parent-")
        self.r = Repo(parent=self.parent)

    def tearDown(self):
        shutil.rmtree(self.parent, ignore_errors=True)

    def commit(self, files):
        for rel, text in files.items():
            self.r.write(rel, text)
        self.r.git("add", "-A")
        self.r.git("commit", "-qm", "more")
        self.r.base = self.r.git("rev-parse", "HEAD").strip()

    def assertRefused(self, why):
        rc, line = self.r.refusal()
        self.assertEqual(rc, 12, line)
        self.assertTrue(line.startswith("QC_STATE: BLOCKED"), line)
        self.assertIn(why, line)

    # B1: a rule already in the repository's tracked .gitignore hides nothing outside the trusted
    # build directories (P1, P3).

    def test_p1_a_file_under_an_existing_ignore_rule_is_part_of_the_tree(self):
        self.commit({".gitignore": "Cargo.lock\n!/Cargo.lock\nbuild/\n*.apk\n"})
        self.r.write("crates/core-crypto/tests/Cargo.lock/inner.rs", "#[test] fn t() {}\n")
        self.assertEqual(self.r.classify()["paths"], {"crates/core-crypto/tests/Cargo.lock/inner.rs": ["CRYPTO"]})

    def test_p3_files_under_existing_ignore_rules_reach_the_owner_gates(self):
        self.commit({".gitignore": "build/\n.codegraph/\n*.apk\n.env\n",
                     "arcium-psi/Anchor.toml": "x\n"})
        hidden = ["crates/core-crypto/src/build/k.rs", "arcium-psi/.env", ".claude/.codegraph/x.md",
                  "crates/mobile-ffi/src/contacts.apk"]
        for rel in hidden:
            self.r.write(rel, "x\n")
        cls = self.r.classify()
        self.assertEqual(sorted(cls["paths"]), sorted(hidden))
        self.assertTrue({"CRYPTO", "PSI", "AGENT_CONTROL"} <= set(cls["owner_gated"]), cls)

    def test_the_trusted_build_directories_stay_out_of_the_tree(self):
        for rel in ("target/debug/deps/x.rlib", "android/app/build/out.apk", "arcium-psi/tests/node_modules/m.js"):
            self.r.write(rel, "x\n")
        self.assertEqual(self.r.classify()["paths"], {})
        self.r.write("crates/target/x.rs", "x\n")  # a directory named target elsewhere is not trusted
        self.assertIn("crates/target/x.rs", self.r.classify()["paths"])

    def test_a_link_named_like_a_trusted_directory_is_not_trusted(self):
        os.makedirs(os.path.join(self.r.dir, "src/real"))
        self.r.write("src/real/x.rs", "x\n")
        self.commit({})
        os.symlink("src/real", os.path.join(self.r.dir, "target"))
        self.assertIn("target", self.r.classify()["paths"])

    def test_rust_source_taken_from_a_build_directory_is_flagged(self):
        self.r.write("crates/core-crypto/src/y.rs", '#[path = "../../../target/gen.rs"]\nmod gen;\n')
        out = self.r.classify()
        self.assertTrue(flagged(out, "BUILD_OUTPUT_INCLUDE", "crates/core-crypto/src/y.rs"), out["flags"])

    # P4: a link to a file whose contents are not listed is a change at its own path; a link to such
    # a directory is refused

    def test_p4_a_link_into_a_trusted_build_directory_is_listed(self):
        self.r.write("target/gen.rs", "v1\n")
        os.symlink("../target/gen.rs", os.path.join(self.r.dir, "src/gen.rs"))
        self.assertEqual(sorted(self.r.classify()["paths"]), ["src/gen.rs"])

    def test_p4_a_link_into_git_is_listed(self):
        os.symlink("../.git/description", os.path.join(self.r.dir, "src/desc"))
        self.assertEqual(sorted(self.r.classify()["paths"]), ["src/desc"])

    def test_p4_a_link_to_a_directory_in_git_is_blocked(self):
        os.symlink("../.git/hooks", os.path.join(self.r.dir, "src/hooks"))
        self.assertRefused("in the clone's .git")

    def test_p4_a_link_to_a_directory_in_a_trusted_build_directory_is_blocked(self):
        self.r.write("target/gen/x.rs", "v1\n")
        os.symlink("../target/gen", os.path.join(self.r.dir, "src/gen"))
        self.assertRefused("trusted build directory")

    # M1: gitlinks (P2)

    def test_p2_an_added_embedded_repository_is_blocked(self):
        inner = os.path.join(self.r.dir, "crates/core-crypto/tests/sub")
        subprocess.run(["git", "init", "-q", inner], check=True)
        self.r.write("crates/core-crypto/tests/sub/inner.rs", "x\n")
        subprocess.run(["git", "-C", inner, "add", "-A"], check=True)
        subprocess.run(["git", "-C", inner, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "i"],
                       check=True)
        subprocess.run(["git", "-C", self.r.dir, "add", "crates/core-crypto/tests/sub"], check=True,
                       capture_output=True)
        self.assertRefused("")
        shutil.rmtree(os.path.join(inner, ".git"))  # the gitlink stays in the index without its .git
        self.assertRefused("gitlink")

    def test_a_gitlink_in_the_base_tree_is_blocked(self):
        sha = self.r.base
        self.r.git("update-index", "--add", "--cacheinfo", "160000,%s,vendor/sub" % sha)
        self.r.git("commit", "-qm", "gitlink")
        self.r.base = self.r.git("rev-parse", "HEAD").strip()
        self.assertRefused("gitlink")

    # Classification

    def test_other_agent_instruction_files_are_agent_control(self):
        for rel in ("CLAUDE.local.md", "docs/CLAUDE.md", "android/CLAUDE.md", ".pi/settings.json"):
            self.r.write(rel, "x\n")
        cls = self.r.classify()
        for rel in ("CLAUDE.local.md", "docs/CLAUDE.md", "android/CLAUDE.md", ".pi/settings.json"):
            self.assertIn("AGENT_CONTROL", cls["paths"][rel], rel)

    def test_the_trusted_build_directories_are_the_repositorys_own(self):
        if not os.path.exists(os.path.join(REPO, ".git")):
            self.skipTest("needs the repository checkout itself")
        p = subprocess.run([PY, "-B", os.path.join(REPO, ".claude/qc/qc.py"), "self-test"], cwd=REPO,
                           capture_output=True, text=True)
        self.assertEqual(json.loads(p.stdout)["untrusted_build_dirs"], [], p.stdout)


if __name__ == "__main__":
    unittest.main()
