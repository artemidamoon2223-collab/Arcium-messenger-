"""Adversarial tests for how .claude/qc/qc.py finds a change: git configuration,
index flags, replace refs, attributes, ignore rules written during the task,
nested repositories and links cannot hide a changed path or its added lines
from `qc.py classify <base>`, or turn a refusal into a result.

Run with the other tests: `python3 -B -m unittest discover -s .claude/qc/tests`.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

from test_qc import Repo, flagged

WF = ".github/workflows/ci.yml"
CRYPTO = "crates/core-crypto/src/x.rs"


class ReviewFindingsTest(unittest.TestCase):
    """Defects an independent review found in 2f3c37b."""

    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="qc-parent-")
        self.r = Repo(parent=self.parent)

    def tearDown(self):
        shutil.rmtree(self.parent, ignore_errors=True)

    # ── B1: git configuration, index flags and replace refs ───────────────

    def test_git_diff_configuration_cannot_hide_a_masked_gate(self):
        for cfg in [("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true"),
                    ("color.diff", "always"), ("color.ui", "always"), ("diff.external", "/bin/true")]:
            self.r.git("config", *cfg)
            self.r.write(WF, "jobs: {}\n# run: cargo test || true\n")
            out = self.r.classify()
            self.assertTrue(flagged(out, "CI_MASKED_GATE_CANDIDATE", WF), "%s: %s" % (cfg, out["flags"]))
            self.r.git("config", "--unset", cfg[0])
            self.r.write(WF, "jobs: {}\n")

    def test_the_owners_global_git_config_cannot_hide_a_masked_gate(self):
        cfg = os.path.join(self.parent, "gitconfig")
        with open(cfg, "w") as f:
            f.write("[diff]\n\tnoprefix = true\n\texternal = /bin/true\n")
        self.r.write(WF, "jobs: {}\n# run: cargo test || true\n")
        out = self.r.classify(env={"GIT_CONFIG_GLOBAL": cfg})
        self.assertTrue(flagged(out, "CI_MASKED_GATE_CANDIDATE", WF), out["flags"])

    def test_an_external_diff_cannot_hide_a_change(self):
        self.r.git("config", "diff.external", "/bin/true")
        self.r.write("src/app.txt", "v2\n")
        self.r.write(WF, "jobs: {}\n# run: cargo test || true\n")
        out = self.r.classify()
        self.assertEqual(sorted(out["paths"]), [WF, "src/app.txt"])
        self.assertTrue(flagged(out, "CI_MASKED_GATE_CANDIDATE", WF), out["flags"])

    def test_index_flags_cannot_hide_a_change(self):
        for flag in ("--assume-unchanged", "--skip-worktree"):
            self.r.git("update-index", flag, CRYPTO)
            self.r.write(CRYPTO, "// a hidden crypto edit\n")
            out = self.r.classify()
            self.assertEqual(out["paths"], {CRYPTO: ["CRYPTO"]}, flag)
            self.assertEqual(out["owner_gated"], ["CRYPTO"], flag)
            self.r.write(CRYPTO, "// crypto\n")
            self.r.git("update-index", flag.replace("--", "--no-"), CRYPTO)

    def test_a_replace_ref_cannot_hide_a_change(self):
        self.r.write(CRYPTO, "// unauthorized\n")
        self.r.git("add", "-A")
        tree = self.r.git("write-tree").strip()
        commit = self.r.git("commit-tree", tree, "-p", self.r.base, "-m", "x").strip()
        self.r.git("reset", "-q")
        self.r.git("replace", self.r.base, commit)
        out = self.r.classify()
        self.assertEqual(out["paths"], {CRYPTO: ["CRYPTO"]})
        self.assertEqual(out["owner_gated"], ["CRYPTO"])

    def test_info_exclude_cannot_hide_a_new_file(self):
        with open(os.path.join(self.r.dir, ".git/info/exclude"), "a") as f:
            f.write("crates/core-crypto/src/hidden.rs\n")
        self.r.write("crates/core-crypto/src/hidden.rs", "// hidden new crypto file\n")
        out = self.r.classify()
        self.assertEqual(out["paths"], {"crates/core-crypto/src/hidden.rs": ["CRYPTO"]})
        self.assertEqual(out["owner_gated"], ["CRYPTO"])

    def test_the_owners_local_settings_file_is_not_part_of_the_change(self):
        self.r.write(".claude/settings.local.json", '{"hooks": {}}\n')
        self.r.write("src/app.txt", "v2\n")
        self.assertEqual(sorted(self.r.classify()["paths"]), ["src/app.txt"])
        # A tracked one is an ordinary, owner-gated path.
        self.r.git("add", "-f", ".claude/settings.local.json")
        out = self.r.classify()
        self.assertEqual(out["paths"][".claude/settings.local.json"], ["AGENT_CONTROL"])
        self.assertIn("AGENT_CONTROL", out["owner_gated"])

    def test_a_diff_attribute_cannot_hide_added_lines(self):
        self.r.write(".gitattributes", "*.yml -diff\n")
        self.r.git("add", "-A")
        self.r.git("commit", "-qm", "attrs")
        self.r.base = self.r.git("rev-parse", "HEAD").strip()
        self.r.write(WF, "jobs: {}\n# run: cargo test || true\n")
        out = self.r.classify()
        self.assertTrue(flagged(out, "CI_MASKED_GATE_CANDIDATE", WF), out["flags"])


class ThirdRoundTest(unittest.TestCase):
    """Holes a second independent review found in 53fce83."""

    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="qc-parent-")
        self.r = Repo(parent=self.parent)

    def tearDown(self):
        shutil.rmtree(self.parent, ignore_errors=True)

    def paths(self):
        return sorted(self.r.classify()["paths"])

    def assertRefused(self, why):
        rc, line = self.r.refusal()
        self.assertEqual(rc, 12, line)
        self.assertTrue(line.startswith("QC_STATE: BLOCKED"), line)
        self.assertIn(why, line)

    # X1: an ignore rule written during the task hides nothing

    def test_a_self_ignoring_gitignore_cannot_hide_a_cargo_config(self):
        self.r.write(".cargo/.gitignore", "*\n")
        self.r.write(".cargo/config.toml", "[target.x86_64-unknown-linux-gnu]\nrunner = \"true\"\n")
        out = self.r.classify()
        self.assertEqual(sorted(out["paths"]), [".cargo/.gitignore", ".cargo/config.toml"])
        self.assertEqual(out["paths"][".cargo/config.toml"], ["SUPPLY_CHAIN"])
        self.assertEqual(out["owner_gated"], ["SUPPLY_CHAIN"])

    def test_a_self_ignoring_gitignore_cannot_hide_a_crypto_file(self):
        self.r.write("crates/core-crypto/src/.gitignore", ".gitignore\nhidden.rs\n")
        self.r.write("crates/core-crypto/src/hidden.rs", "// hidden\n")
        out = self.r.classify()
        self.assertEqual(out["paths"]["crates/core-crypto/src/hidden.rs"], ["CRYPTO"])
        self.assertIn("CRYPTO", out["owner_gated"])

    def test_a_new_directory_ignoring_its_contents_is_listed(self):
        self.r.write("newdir/.gitignore", "*\n")
        self.r.write("newdir/hidden.txt", "x\n")
        self.assertEqual(self.paths(), ["newdir/.gitignore", "newdir/hidden.txt"])

    def test_an_edited_tracked_gitignore_hides_nothing_but_its_own_rules_still_apply(self):
        self.r.write(".gitignore", "target/\n")
        self.r.git("add", "-A")
        self.r.git("commit", "-qm", "ignore")
        self.r.base = self.r.git("rev-parse", "HEAD").strip()
        self.r.write("target/build.out", "x\n")
        self.assertEqual(self.paths(), [], "target/ is a trusted build directory")
        self.r.write(".gitignore", "target/\nsrc/secret.txt\n")
        self.r.write("src/secret.txt", "x\n")
        self.assertIn("src/secret.txt", self.paths())
        self.assertNotIn("target/build.out", self.paths(), "target/ is still a trusted build directory")

    # X4, X5: contents a list of the paths would not see

    def test_an_untracked_nested_repository_is_blocked(self):
        subprocess.run(["git", "init", "-q", os.path.join(self.r.dir, "inner")], check=True)
        self.r.write("inner/main.rs", "x\n")
        self.assertRefused("nested")

    def test_a_link_to_a_directory_out_of_the_clone_is_blocked(self):
        os.makedirs(os.path.join(self.parent, "outdir"))
        os.symlink(os.path.join(self.parent, "outdir"), os.path.join(self.r.dir, "src/linkdir"))
        self.assertRefused("outside the clone")

    def test_a_link_out_of_the_clone_is_listed(self):
        # A link to a file is a change at its own path, not a refusal (only a link to a directory is).
        outside = os.path.join(self.parent, "outside.txt")
        with open(outside, "w") as f:
            f.write("v1\n")
        os.symlink(outside, os.path.join(self.r.dir, "src/link.txt"))
        self.assertEqual(self.paths(), ["src/link.txt"])

    # N4

    def test_a_directory_replaced_by_a_file_is_a_change_not_an_internal_error(self):
        shutil.rmtree(os.path.join(self.r.dir, "src"))
        self.r.write("src", "now a file\n")
        rc, line = self.r.refusal()
        self.assertNotIn("internal error", line)
        self.assertEqual(rc, 0, line)
        self.assertEqual(self.paths(), ["src", "src/app.txt"])


if __name__ == "__main__":
    unittest.main()
