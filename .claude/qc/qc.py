#!/usr/bin/env python3
"""Arcium risk classifier: which review a change needs.

Deterministic, stdlib only. Two commands:

  classify [<base>]  prints, as JSON, the classes of every path that differs
                     from the commit <base> (default HEAD), by its path
                     (RULES) and by its contents (code that names a crypto
                     primitive or a wire-format version), the owner-gated
                     classes among them, and the reviews they require
                     (`CLAUDE.md`, «Ревью и CI»)
  self-test          checks that every RULES path still exists and that every
                     trusted build directory is one the repository's own
                     .gitignore files exclude; exit 1 if not

What changed is computed from the bytes on disk against the base commit's
tree, not from `git diff` or `git status`, and git runs without the user's
global configuration or GIT_* variables: diff and colour settings, external
diff drivers, attributes, replace refs, fsmonitor, assume-unchanged and
skip-worktree flags, .git/info/exclude and core.excludesFile hide nothing.
No ignore rule hides anything: every file on disk is part of the tree
except the root's .git and the exact build-output directories in
TRUSTED_BUILD_DIRS (target/, the Gradle and Anchor build directories,
node_modules/). A nested git repository anywhere, or a gitlink (submodule or
embedded repository) in the tree or the index, is BLOCKED: its contents
cannot be checked. A link to a directory whose contents are not listed at
paths of their own (out of the clone, in .git or in a trusted build
directory) is BLOCKED; a link to such a file is listed as a path, and the
file it points to is not read.
An untracked .claude/settings.local.json is not part of the change.

A refusal prints `QC_STATE: BLOCKED | <reason>` and exits 12, and so does
any internal error: nothing here turns a crash into a result.

This script grants nothing and writes nothing: it never commits, pushes,
merges or dispatches, and it keeps no state.
"""

import difflib
import functools
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

EXIT = {"BLOCKED": 12}

# ── Risk classification ──────────────────────────────────────────────────────
# (path prefix or exact path, classes). Every matching rule applies.
# `self-test` checks every prefix still exists, so a moved directory is
# reported instead of silently unclassified. A new file gets only the rules
# of its directory: one that holds keys, a wire format, an identity or a
# stored record needs a rule of its own (and a line in
# tests/test_qc_rules.py, which pins these classes). Code that names a crypto
# primitive or a wire-format version is also caught by its contents (below).
RULES = [
    ("crates/core-crypto/", {"CRYPTO"}),
    ("crates/core-storage/", {"DURABLE_STATE", "CRYPTO"}),
    ("crates/core-protocol/", {"DURABLE_STATE", "PROTOCOL"}),
    # mobile-ffi: the files of the core beside its FFI surface, by what they
    # hold (the X3DH entry points and wire formats, key material, stored
    # records, the contact card and its fingerprint).
    ("crates/mobile-ffi/src/lib.rs", {"CRYPTO", "PROTOCOL", "IDENTITY", "DURABLE_STATE"}),
    ("crates/mobile-ffi/src/identity.rs", {"IDENTITY", "CRYPTO", "DURABLE_STATE"}),
    ("crates/mobile-ffi/src/prekeys.rs", {"CRYPTO", "PROTOCOL", "DURABLE_STATE"}),
    ("crates/mobile-ffi/src/handshake.rs", {"CRYPTO", "PROTOCOL"}),
    ("crates/mobile-ffi/src/responder.rs", {"CRYPTO", "PROTOCOL", "DURABLE_STATE"}),
    ("crates/mobile-ffi/src/messaging_api.rs", {"PROTOCOL", "DURABLE_STATE"}),
    ("crates/mobile-ffi/src/contacts.rs", {"IDENTITY", "CRYPTO", "PROTOCOL", "DURABLE_STATE"}),
    # The one-time switch to version 2 of the first contact (retires every
    # session in the store) and the count of failed first messages (N2).
    ("crates/mobile-ffi/src/switch.rs", {"CRYPTO", "PROTOCOL", "DURABLE_STATE"}),
    ("crates/mobile-ffi/src/failed_first.rs", {"CRYPTO", "PROTOCOL", "DURABLE_STATE"}),
    # The per-contact version floor and the hold before confirmation
    # (docs/PQ-VERSION-FLOOR-DESIGN.md): which versions a session may start
    # at, and the stored floor record.
    ("crates/mobile-ffi/src/version_floor.rs", {"CRYPTO", "PROTOCOL", "DURABLE_STATE"}),
    # Stores written by an earlier build, and the code that wrote them.
    ("crates/mobile-ffi/fixtures/", {"CRYPTO", "DURABLE_STATE"}),
    # The network layer moves what the durable layer committed: outbox,
    # receipts (ACK), the relay delete, the history and the far-skip record.
    ("crates/mobile-ffi/src/network", {"NETWORK", "PROTOCOL", "DURABLE_STATE"}),
    ("crates/mobile-ffi/", {"FFI"}),
    ("crates/relay/", {"NETWORK", "PROTOCOL"}),
    ("crates/core-transport/", {"NETWORK"}),
    # Android: the code that holds keys and identities, talks to the relay or
    # opens the store, beside the lifecycle class every Android path has.
    ("android/app/src/main/kotlin/com/arcium/messenger/security/", {"IDENTITY", "CRYPTO"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/ffi/", {"FFI"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt", {"CRYPTO", "IDENTITY"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/data/IdentityRepository.kt", {"IDENTITY"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/data/MessageRepository.kt", {"PROTOCOL", "IDENTITY"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/messaging/", {"NETWORK"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/messaging/ContactCardText.kt", {"IDENTITY", "PROTOCOL"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/startup/StoreStartup.kt", {"CRYPTO", "DURABLE_STATE"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/", {"IDENTITY"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/ui/navigation/IdentityGate.kt", {"IDENTITY"}),
    ("android/app/src/main/kotlin/com/arcium/messenger/ui/onboarding/", {"IDENTITY"}),
    ("android/", {"ANDROID_LIFECYCLE"}),
    ("arcium-psi/", {"PSI"}),
    (".github/", {"CI_INTEGRITY"}),
    (".cargo/", {"SUPPLY_CHAIN"}),
    (".devcontainer/", {"SUPPLY_CHAIN"}),
    ("CLAUDE.md", {"AGENT_CONTROL"}),
    (".claude/", {"AGENT_CONTROL"}),
]
# Third-party code built in place of a crates.io release ([patch.crates-io]).
# No crate is vendored since arti 0.49, so the directory may not exist: a
# pattern, not a RULES entry (RULES entries must point at existing paths).
VENDOR_RE = re.compile(r"^vendor/")
SUPPLY_RE = re.compile(r"(^|/)(Cargo\.toml|Cargo\.lock|package\.json|package-lock\.json|"
                       r"[^/]*\.gradle\.kts|gradle-wrapper\.properties|rust-toolchain(\.toml)?|"
                       r"\.git(ignore|attributes|modules)|\.cargo/config(\.toml)?)$")
# Agent and tooling control files that may not exist yet (so not in RULES).
CONTROL_RE = re.compile(r"^(\.mcp\.json|\.githooks/|\.pi/)|(^|/)(CLAUDE[^/]*\.md|AGENTS\.md)$")
# Changing these needs a separate, explicit Owner instruction (CLAUDE.md).
OWNER_GATED = {"CRYPTO", "PROTOCOL", "PSI", "CI_INTEGRITY", "SUPPLY_CHAIN", "AGENT_CONTROL"}
SECURITY_CLASSES = OWNER_GATED | {"DURABLE_STATE", "IDENTITY", "NETWORK", "FFI", "ANDROID_LIFECYCLE"}

# ── Classification by contents ───────────────────────────────────────────────
# Code that names this project's crypto or encrypted-store API, a cryptographic
# primitive, key type, key store or secret-wiping type, or a wire-format
# version (comments and string literals are not code); or that implements one
# under another name: an identifier made of a crypto word (`encrypt`,
# `decrypt_far`, `nonceBytes`, `secretKey`, CRYPTO_WORDS) or a constant of a
# standard algorithm (the SHA-2, MD5 and ChaCha initial words, the AES S-box,
# the Poly1305 clamp, a Keccak round constant: ALGORITHM_CONSTANT_RE). Code
# that does crypto under none of these names is not seen. A changed
# code file that no path rule gates (a new file, or one of another area) is
# CRYPTO or PROTOCOL by what its added code names: `classify` reports it under
# "content_classes". Where a rule already gates the file, the rule decides.
# Test code is left out (CLAUDE.md: tests are not crypto changes) when its
# name and its build both say so (is_test_code), and so is randomness alone
# (SecureRandom, OsRng): it also makes plain ids.
# tests/test_qc_rules.py requires an owner-gated rule for every code file in
# the repository that names one, so these markers fall back only for a change
# not yet committed to main.
CRYPTO_CODE_RE = re.compile(
    # crates and paths: this project's crypto and encrypted store, AEAD, KDF, MAC, hash, key agreement,
    # constant time and secret wiping
    r"\b(?:core_crypto|core_storage|aead|ring|subtle|zeroize|hkdf|hmac|sha2|sha3|chacha20poly1305|chacha20|poly1305|"
    r"aes_gcm(?:_siv)?|x25519_dalek|ed25519_dalek|curve25519_dalek|ml_kem|blake[23]|argon2|pbkdf2|"
    r"scrypt)::|\bjavax\.crypto\b|\b(?:Signature|Mac)\.getInstance\b|"
    # types and functions
    r"\b(?:StaticSecret|EphemeralSecret|ReusableSecret|SharedSecret|SigningKey|VerifyingKey|diffie_hellman|"
    r"PrivateKeyDer|PrivatePkcs8KeyDer|DoubleRatchet|RescueCipher|EncryptedStore|Aead|AeadInPlace|KeyInit|"
    r"XChaCha20Poly1305|ChaCha20Poly1305|Aes(?:128|256)Gcm\w*|Hkdf|Hmac\w*|Sha(?:224|256|384|512)\w*|"
    r"Sha3_\w+|MlKem\w*|Blake[23]\w*|Zeroiz\w*|zeroize|ConstantTimeEq|ct_eq|Cipher|KeyGenerator|"
    r"KeyPairGenerator|KeyStore|KeyGenParameterSpec|GCMParameterSpec|IvParameterSpec|MessageDigest|"
    r"SecretKey\w*|MasterKey\w*|EncryptedSharedPreferences|EncryptedFile)\b")
PROTOCOL_CODE_RE = re.compile(
    r"\b[A-Z][A-Z0-9_]*_(?:FORMAT|RECORD|HANDSHAKE|CARD|REFUSAL|PROTOCOL)_V[0-9]+\b|\b(?:PROTOCOL_VERSION|CIPHER_SUITE)\b")
# One word of an identifier (snake_case and camelCase parts), or two in a row.
CRYPTO_WORDS = {"encrypt", "decrypt", "ciphertext", "nonce", "keypair", "keystream", "kdf", "aead", "hmac",
                "keygen", "rekey", "hkdf", "aesgcm"}
CRYPTO_WORD_PAIRS = {("private", "key"), ("secret", "key"), ("derive", "key"), ("key", "pair"),
                     ("shared", "secret"), ("signing", "key"), ("verifying", "key"), ("root", "key"),
                     ("chain", "key"), ("message", "key"), ("cipher", "text"), ("key", "stream"),
                     ("key", "gen"), ("mac", "key")}
ALGORITHM_CONSTANT_RE = re.compile(
    r"(?i)\b0x(?:6a09e667|bb67ae85|428a2f98|61707865|3320646e|79622d32|6b206574|67452301|efcdab89|"
    r"0ffffffc0fffffff|0ffffffc0ffffffc|800000000000808a|8000000080008000)|"
    r"\b0x63\s*,\s*0x7c\s*,\s*0x77\s*,\s*0x7b\b")
IDENT_RE = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z_][A-Za-z0-9_]*")  # not the `xAEAD` of `0xAEAD`
IDENT_PART_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|[A-Z]+|\d+")
HEX_LITERAL_RE = re.compile(r"0[xX][0-9a-fA-F_]+")
CODE_EXTENSIONS = (".rs", ".kt", ".kts", ".java", ".ts")
# Test code needs both a place or name that says so and a build that compiles it for tests only, so
# that neither alone can hide product code (is_test_code). Places: Cargo's tests/ and benches/ of a
# crate; Gradle's test source sets of the Android app; the PSI test suite; the emulator scripts. A Rust
# file under src/ needs a test name (a tests/ directory, tests.rs, *_test.rs, *_tests.rs) and a
# module chain declared in code, every link, with one link `#[cfg(test)]` (rust_test_module).
TEST_SOURCE_DIR_RE = re.compile(r"^crates/[^/]+/(tests|benches)/|^android/[^/]+/src/(test|androidTest)([A-Z][A-Za-z]*)?/|"
                                r"^arcium-psi/tests/|^android/e2e/")
RUST_TEST_NAME_RE = re.compile(r"/src/(.*/)?tests/|/src/(.*/)?(tests|\w+_tests?)\.rs$")
# Code that makes the module tree differ from the files' names: no exemption in such a crate.
RUST_TREE_ESCAPE_RE = re.compile(r"#!?\s*\[\s*(path\s*=|cfg_attr\s*\([^\]]*\bpath\s*=)|\binclude!\s*\(")
RUST_PATH_ATTR_RE = re.compile(r"#!?\s*\[\s*(path\s*=|cfg_attr\s*\([^\]]*\bpath\s*=)")
RUST_MOD_DECL_RE = re.compile(r"^\s*((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")
CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
# code_lines reads a file left to right, by its language, and follows strings (with escapes), Rust
# raw strings, Kotlin and Java `"""` strings, TypeScript `'…'` and `` `…` `` strings, the code of
# Kotlin and TypeScript `${…}` templates, and block comments (nested in Rust and Kotlin), across
# lines. Not followed: TypeScript regular-expression literals.
RAW_OPEN_RE = re.compile(r'b?r(#*)"')
CHAR_LITERAL_RE = re.compile(r"'(?:\\.|[^'\\\n])'")
KDOC_LINE_RE = re.compile(r"\s*\*(\s|$)")


class QcError(Exception):
    def __init__(self, state, reason):
        super().__init__(reason)
        self.state, self.reason = state, reason


# ── Git helpers ──────────────────────────────────────────────────────────────
# Git is asked only for object and path lists, never for a diff or a status:
# what changed is computed here from the bytes on disk against the commit's
# tree. Diff options, external diff and textconv drivers, colour, path
# prefixes, replace refs, fsmonitor and the index's assume-unchanged and
# skip-worktree flags therefore change nothing. Git runs without the user's
# global and system configuration, without GIT_* variables and without
# hooks. No ignore rule hides a path: the files on disk are listed by walking
# the tree (TRUSTED_BUILD_DIRS aside), not by asking git which are ignored.

GIT_OPTS = ["--no-replace-objects", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
            "-c", "core.quotePath=false", "-c", "core.excludesFile=" + os.devnull, "-c", "color.ui=never",
            "-c", "core.hooksPath=" + os.devnull]


def git_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS="1",
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    env.update(extra or {})
    return env


def git(root, *args, binary=False, stdin=None, env=None):
    p = subprocess.run(["git", *GIT_OPTS, "-C", root, *args], capture_output=True, input=stdin,
                       env=git_env(env))
    if p.returncode != 0:
        raise QcError("BLOCKED", "git %s failed: %s" % (" ".join(args), p.stderr.decode(errors="replace").strip()))
    return p.stdout if binary else p.stdout.decode(errors="replace")


def repo_root(start=None):
    start = start or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    p = subprocess.run(["git", *GIT_OPTS, "-C", start, "rev-parse", "--show-toplevel"], capture_output=True,
                       env=git_env())
    if p.returncode != 0:
        raise QcError("BLOCKED", "not inside a git repository: %s" % start)
    return p.stdout.decode().strip()


def object_format(root):
    return git(root, "rev-parse", "--show-object-format").strip() or "sha1"


def tree_entries(root, rev):
    """{path: (mode, oid)} for every entry of `rev`'s tree (gitlinks as mode 160000)."""
    out = {}
    for rec in git(root, "ls-tree", "-r", "-z", "--full-tree", rev).split("\0"):
        if rec:
            meta, path = rec.split("\t", 1)
            mode, _type, oid = meta.split()
            out[path] = (mode, oid)
    return out


# Untracked files that are a person's local configuration, never part of a
# change: Claude Code's per-user settings. Only while untracked; a tracked
# one is an ordinary path.
LOCAL_ONLY = {".claude/settings.local.json"}

# The trusted build-output policy. These exact directories (from the root, real
# directories only, never a link) hold build output that the repository's own
# tracked .gitignore files exclude; their untracked contents are not part of the
# tree. Nothing else is trusted: every other file on disk,
# ignored or not, is listed, fingerprinted and classified, and a file tracked
# inside one of these directories is still checked. `self-test` checks that each
# one is ignored by a tracked .gitignore and that its parent directory exists.
TRUSTED_BUILD_DIRS = (
    "target",
    "android/.gradle", "android/build", "android/app/build", "android/app/.cxx",
    "android/app/.externalNativeBuild",
    "arcium-psi/target", "arcium-psi/programs/arcium-psi/target", "arcium-psi/encrypted-ixs/target",
    "arcium-psi/.anchor", "arcium-psi/build", "arcium-psi/encrypted-ixs/build", "arcium-psi/artifacts",
    "arcium-psi/test-ledger", "arcium-psi/tests/node_modules", "arcium-psi/tests/dist",
)
# Above this many files outside the trusted directories, listing is refused rather than slow.
MAX_LISTED = 100000


def split0(text):
    return [x for x in text.split("\0") if x]


def in_trusted_dir(rel):
    return any(rel == d or rel.startswith(d + "/") for d in TRUSTED_BUILD_DIRS)


def _walk_error(e):
    raise QcError("BLOCKED", "cannot read %s (%s): its contents cannot be checked" % (e.filename, e.strerror))


def disk_paths(root):
    """Every file, link and special file on disk, except the root's own .git and the trusted build
    directories. A .git anywhere else is a nested repository, whose contents cannot be checked: BLOCKED.
    Links are listed as themselves (never followed here); an unreadable directory is BLOCKED."""
    out = set()
    for d, dirs, files in os.walk(root, onerror=_walk_error):
        rel_d = os.path.relpath(d, root)
        rel_d = "" if rel_d == "." else rel_d + "/"
        if not rel_d:
            dirs[:] = [x for x in dirs if x != ".git"]
            files = [x for x in files if x != ".git"]
        elif ".git" in dirs or ".git" in files:
            raise QcError("BLOCKED", "nested git repository %s: its contents cannot be checked; move it out "
                          "of the clone" % rel_d)
        keep = []
        for x in dirs:
            if os.path.islink(os.path.join(d, x)):
                out.add(rel_d + x)
            elif (rel_d + x) not in TRUSTED_BUILD_DIRS:
                keep.append(x)
        dirs[:] = keep
        out.update(rel_d + f for f in files)
        if len(out) > MAX_LISTED:
            raise QcError("BLOCKED", "more than %d files outside the trusted build directories: remove them "
                          "or move them out of the clone" % MAX_LISTED)
    return out


def index_entries(root):
    """{path: mode} of the index."""
    out = {}
    for rec in split0(git(root, "ls-files", "-z", "--cached", "--stage")):
        meta, path = rec.split("\t", 1)
        out[path] = meta.split()[0]
    return out


def listed_paths(root, rev):
    """Paths in `rev`'s tree, in the index, and every path on disk outside the trusted build directories.
    A gitlink (a submodule or an added embedded repository) anywhere is BLOCKED: its contents are another
    repository's and cannot be checked here."""
    tree, index = tree_entries(root, rev), index_entries(root)
    head = tree if rev == "HEAD" else tree_entries(root, "HEAD")
    gitlinks = sorted({p for t in (tree, head) for p, (m, _o) in t.items() if m == "160000"}
                      | {p for p, m in index.items() if m == "160000"})
    if gitlinks:
        raise QcError("BLOCKED", "gitlinks (submodules or embedded repositories) %s: their contents cannot be "
                      "checked; remove them from the index and the tree" % gitlinks[:5])
    tracked = set(tree) | set(index)
    return tracked | (disk_paths(root) - (LOCAL_ONLY - tracked))


def disk_entry(root, rel, fmt):
    """(mode, oid) of the file at `rel` as git would store it without filters; None if absent."""
    p = os.path.join(root, rel)
    try:
        st = os.lstat(p)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if stat.S_ISLNK(st.st_mode):
        data, mode = os.readlink(p).encode(), "120000"
    elif stat.S_ISREG(st.st_mode):
        with open(p, "rb") as f:
            data = f.read()
        mode = "100755" if st.st_mode & stat.S_IXUSR else "100644"
    elif stat.S_ISDIR(st.st_mode):
        return ("040000", "dir")  # a listed path that is now a directory: its files are listed themselves
    else:
        return ("0", "special")
    h = hashlib.sha256() if fmt == "sha256" else hashlib.sha1()
    h.update(b"blob %d\0" % len(data) + data)
    return (mode, h.hexdigest())


def unlisted_target(root, real_root, rel, listed):
    """The target of the link `rel` if its contents are not fingerprinted at a path of their own: a file
    out of the clone, in its .git or in a trusted build directory. BLOCKED if such a target is a
    directory. None for a link to a listed file, a listed directory's contents, or nothing."""
    target = os.path.realpath(os.path.join(root, rel))
    where = "outside the clone"
    if (target + os.sep).startswith(real_root + os.sep):
        inside = os.path.relpath(target, real_root)
        if inside == ".git" or inside.startswith(".git/"):
            where = "in the clone's .git"
        elif in_trusted_dir(inside):
            where = "in a trusted build directory"
        elif os.path.isdir(target) or not os.path.exists(target) or inside in listed:
            return None  # a listed file, or a directory whose files are walked and listed at their own paths
    elif not os.path.exists(target):
        return None
    if os.path.isdir(target):
        raise QcError("BLOCKED", "%s links to a directory %s (%s): its contents cannot be checked; copy them "
                      "in or remove the link" % (rel, where, target))
    return target


def changed_paths(root, base):
    """Paths whose bytes or mode on disk differ from `base`'s tree (a deleted or moved file at its old path)."""
    fmt = object_format(root)
    base_tree = tree_entries(root, base)
    changed = []
    real_root = os.path.realpath(root)
    listed = listed_paths(root, base)
    for rel in listed:
        e = disk_entry(root, rel, fmt)
        if e and e[0] == "120000":
            unlisted_target(root, real_root, rel, listed)
        if e != base_tree.get(rel):
            changed.append(rel)
    return sorted(changed)


def blob_text(root, oid):
    return git(root, "cat-file", "blob", oid, binary=True).decode("utf-8", "replace")


def file_text(root, rel):
    p = os.path.join(root, rel)
    if os.path.islink(p) or not os.path.isfile(p):
        return ""
    with open(p, "rb") as f:
        return f.read().decode("utf-8", "replace")


def classify_paths(paths):
    out = {}
    for p in paths:
        cls = set()
        for prefix, c in RULES:
            if p == prefix or p.startswith(prefix):
                cls |= c
        if SUPPLY_RE.search(p) or VENDOR_RE.search(p):
            cls.add("SUPPLY_CHAIN")
        if CONTROL_RE.search(p):
            cls.add("AGENT_CONTROL")
        if not cls:
            cls.add("DOCS" if p.startswith("docs/") or p.endswith(".md") else "UNCLASSIFIED")
        out[p] = sorted(cls)
    return out


def added_lines(root, base, paths=None):
    """(path, line) for every line the tree on disk adds over `base`, new files included."""
    base_tree = tree_entries(root, base)
    for rel in (changed_paths(root, base) if paths is None else paths):
        old = blob_text(root, base_tree[rel][1]).splitlines() if rel in base_tree and \
            base_tree[rel][0] != "160000" else []
        new = file_text(root, rel).splitlines()
        for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
            if tag in ("insert", "replace"):
                for line in new[j1:j2]:
                    yield rel, line


# Rust source taken from a path literal (#[path], include!, include_str!, include_bytes!): a build-output
# directory is never a source directory, and its contents are not fingerprinted.
RUST_INCLUDE_RE = re.compile(r'(?:#\s*!?\[\s*path\s*=|\binclude(?:_str|_bytes)?!\s*\()\s*r?#*"([^"]*)"')
BUILD_DIR_COMPONENT_RE = re.compile(r"(^|/)(%s)(/|$)" % "|".join(
    sorted({re.escape(d.rsplit("/", 1)[-1]) for d in TRUSTED_BUILD_DIRS})))


def content_flags(root, base, paths=None):
    """Added lines that CLAUDE.md forbids outright."""
    flags = []
    for cur, add in added_lines(root, base, paths):
        if cur.startswith(".github/") and re.search(r"continue-on-error:\s*true|\|\|\s*true\b", add):
            flags.append("CI_MASKED_GATE_CANDIDATE %s: %s" % (cur, add.strip()[:120]))
        if cur.startswith("arcium-psi/") and re.search(r"XChaCha|chacha20|Aes(Gcm|256)|aes-gcm", add, re.I):
            flags.append("CRYPTO_LAYERING message AEAD in PSI code %s" % cur)
        if (cur.startswith("crates/core-crypto/src/ratchet") or cur.startswith("crates/core-protocol/")) \
                and re.search(r"RescueCipher|rescue::", add):
            flags.append("CRYPTO_LAYERING RescueCipher on the message path %s" % cur)
        if cur.endswith(".rs") and any(BUILD_DIR_COMPONENT_RE.search(lit) for lit in RUST_INCLUDE_RE.findall(add)):
            flags.append("BUILD_OUTPUT_INCLUDE source compiled from a build-output directory %s: %s"
                         % (cur, add.strip()[:120]))
        if re.search(r"#\[ignore\b|@Ignore\b|@Disabled\b|\b(it|describe|test)\.skip\(|\bx(it|describe)\(", add):
            flags.append("TEST_MASKING_CANDIDATE %s: %s" % (cur, add.strip()[:120]))
    return flags


def code_lines(text, path="x.rs", doc_lines=False):
    """Each line of `text` with its literals and comments left out; a literal or comment may span lines.
    `path` gives the language. `doc_lines` drops a `* text` line read without its opening `/**`
    (one line read on its own; a whole file knows where its comments are)."""
    lang = path.rsplit(".", 1)[-1]
    templates, ts = lang in ("kt", "kts"), lang == "ts"  # `${…}` in Kotlin strings; in TypeScript, backticks only
    nested = lang in ("rs", "kt", "kts")  # their block comments nest
    out, stack = [], []  # ["block", depth] | ["str", closer, escapes, templates] | ["tmpl", brace depth]
    for line in text.split("\n"):
        buf, i, n = [], 0, len(line)
        if doc_lines and not stack and KDOC_LINE_RE.match(line):
            out.append("")
            continue
        while i < n:
            top = stack[-1] if stack else None
            if top and top[0] == "block":
                j = line.find("*/", i)
                k = line.find("/*", i) if nested else -1
                if 0 <= k < j or (j < 0 and k >= 0):
                    top[1] += 1
                    i = k + 2
                    continue
                if j < 0:
                    break
                i = j + 2
                top[1] -= 1
                if top[1] == 0:
                    stack.pop()
                    buf.append(" ")
                continue
            if top and top[0] == "str":
                _, closer, escapes, tmpl = top
                if escapes and line[i] == "\\":
                    i += 2
                elif tmpl and line.startswith("${", i):
                    stack.append(["tmpl", 0])
                    i += 2
                elif line.startswith(closer, i):
                    i += len(closer)
                    while closer == '"""' and i < n and line[i] == '"':  # `""""` ends after its last quote
                        i += 1
                    stack.pop()
                    buf.append('""')
                else:
                    i += 1
                continue
            c = line[i]
            if top and top[0] == "tmpl" and c in "{}":
                if c == "}" and top[1] == 0:
                    stack.pop()
                    i += 1
                    continue
                top[1] += 1 if c == "{" else -1
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                stack.append(["block", 1])
                i += 2
            elif line.startswith('"""', i):
                stack.append(["str", '"""', False, templates])
                i += 3
            elif lang == "rs" and c in "br" and not (i and (line[i - 1].isalnum() or line[i - 1] == "_")) \
                    and RAW_OPEN_RE.match(line, i):
                m = RAW_OPEN_RE.match(line, i)
                stack.append(["str", '"' + m.group(1), False, False])
                i = m.end()
            elif c == '"':
                stack.append(["str", '"', True, templates])
                i += 1
            elif ts and c in "'`":
                stack.append(["str", c, True, c == "`"])
                i += 1
            elif c == "'" and not ts and CHAR_LITERAL_RE.match(line, i):
                buf.append("''")
                i = CHAR_LITERAL_RE.match(line, i).end()
            else:
                buf.append(c)
                i += 1
        out.append("".join(buf))
    return out


def crypto_word(code):
    """The first identifier in `code` made of a crypto word (CRYPTO_WORDS, CRYPTO_WORD_PAIRS), or None."""
    for m in IDENT_RE.finditer(code):
        parts = [s.lower() for piece in m.group(0).split("_") for s in IDENT_PART_RE.findall(piece)]
        if any(s in CRYPTO_WORDS or s[:-1] in CRYPTO_WORDS and s.endswith("s") for s in parts) \
                or any(pair in CRYPTO_WORD_PAIRS for pair in zip(parts, parts[1:])):
            return m.group(0)
    return None


def marker_classes(code):
    hexed = HEX_LITERAL_RE.sub(lambda m: m.group(0).replace("_", ""), code)
    crypto = CRYPTO_CODE_RE.search(code) or ALGORITHM_CONSTANT_RE.search(hexed) or crypto_word(code)
    return ({"CRYPTO"} if crypto else set()) | ({"PROTOCOL"} if PROTOCOL_CODE_RE.search(code) else set())


def file_marker_classes(text, lines=None, path="x.rs"):
    """CRYPTO and/or PROTOCOL named by the code of `text` (only the given 0-based lines, if any)."""
    code = code_lines(text, path)
    found = set()
    for j in (range(len(code)) if lines is None else lines):
        found |= marker_classes(code[j])
    return found


def code_marker_classes(line, path="x.rs"):
    """CRYPTO and/or PROTOCOL for one source line read on its own."""
    return marker_classes(code_lines(line, path, doc_lines=True)[0])


@functools.lru_cache(maxsize=None)
def rust_tree_escapes(root, src):
    """Whether the crate of the source directory `src` may build a file under another module path: a
    Rust file of the crate with #[path] (also through cfg_attr) or include! in code, a #[path] in the
    code of any crate's src/ under crates/ (it may name a file here), or a [lib] or [[bin]] `path` in
    its Cargo.toml other than src/lib.rs, src/main.rs or one under src/bin/. Cached within one `classify` (which clears it first, so a
    changed tree is read again)."""
    section = ""
    for line in file_text(root, os.path.dirname(src) + "/Cargo.toml").splitlines():
        s = line.split("#", 1)[0].strip()
        if s.startswith("["):
            section = s
        m = re.match(r"path\s*=\s*[\"']([^\"']*)", s)
        if m and section in ("[lib]", "[[bin]]") and not (m.group(1).startswith("src/bin/")
                                                          or m.group(1) in ("src/lib.rs", "src/main.rs")):
            return True
    for d, subdirs, files in os.walk(os.path.join(root, "crates")):
        subdirs[:] = [s for s in subdirs if s != "target"]
        for f in files:
            other = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
            # Another crate's tests/ and benches/ build no library: a #[path] there names no file of the app.
            if not f.endswith(".rs") or not re.match(r"crates/[^/]+/src/", other):
                continue
            rx = RUST_TREE_ESCAPE_RE if other.startswith(src + "/") else RUST_PATH_ATTR_RE
            if any(rx.search(c) for c in code_lines(file_text(root, other), other)):
                return True
    return False


def rust_declarations(root, rel, name):
    """For each top-level `mod name;` in the code of `rel` (comments and strings left out, inline
    module blocks skipped): whether `#[cfg(test)]` is among its attributes."""
    code = code_lines(file_text(root, rel), rel)
    found, depth = [], 0
    for i, line in enumerate(code):
        m = RUST_MOD_DECL_RE.match(line) if depth == 0 else None
        if m and m.group(2) == name:
            attrs, j = [m.group(1)], i - 1
            while j >= 0 and (not code[j].strip() or code[j].strip().startswith("#[")):
                attrs.append(code[j])
                j -= 1
            found.append(any(CFG_TEST_RE.search(a) for a in attrs))
        depth += line.count("{") - line.count("}")
    return found


def rust_test_module(root, rel):
    """Whether the Rust file `rel` under a crate's src/ is compiled for tests only: every link of its
    module chain is declared in code, and in every crate root that declares its first link one link
    is `#[cfg(test)]`. No exemption in a crate whose code has `#[path]`, `cfg_attr` or `include!`."""
    head, sep, rest = rel.partition("/src/")
    if not sep or not rest.endswith(".rs"):
        return False
    src = head + "/src"
    mods = rest[:-3].split("/")
    if mods[-1] == "mod":
        mods = mods[:-1]
    if not mods or mods in (["lib"], ["main"]) or mods[0] == "bin":
        return False
    if rust_tree_escapes(root, src):
        return False
    tail_test = False
    for k in range(1, len(mods)):  # links below the crate root: declared in src/<parent>.rs or …/mod.rs
        parent = "/".join(mods[:k])
        decl = next((f for f in (src + "/" + parent + ".rs", src + "/" + parent + "/mod.rs")
                     if file_text(root, f)), None)
        found = rust_declarations(root, decl, mods[k]) if decl else []
        if not found:
            return False
        tail_test |= all(found)  # declared twice, once outside a test build, is not a test link
    roots = [r for r in (src + "/lib.rs", src + "/main.rs") if file_text(root, r)]
    firsts = [rust_declarations(root, r, mods[0]) for r in roots]
    if not any(firsts):
        return False
    return all(tail_test or all(f) for f in firsts if f)


def is_test_code(root, rel):
    """Test code by place and build together (TEST_SOURCE_DIR_RE; for Rust under src/, RUST_TEST_NAME_RE
    and rust_test_module). A Cargo test or bench file pulled into the library is caught by the escape
    check of its crate."""
    if rel.startswith("crates/") and rel.endswith(".rs"):
        crate = "/".join(rel.split("/")[:2])
        if TEST_SOURCE_DIR_RE.search(rel):
            return not rust_tree_escapes(root, crate + "/src")
        return bool(RUST_TEST_NAME_RE.search(rel)) and rust_test_module(root, rel)
    return bool(TEST_SOURCE_DIR_RE.search(rel))


def is_scanned_code(root, rel):
    return rel.endswith(CODE_EXTENSIONS) and not is_test_code(root, rel)


def content_classes(root, base, paths, per):
    """Classes the added code of each changed, ungated code file that is not test code names
    (CRYPTO_CODE_RE, CRYPTO_WORDS, ALGORITHM_CONSTANT_RE, PROTOCOL_CODE_RE)."""
    scan = [p for p in paths if is_scanned_code(root, p) and not set(per[p]) & OWNER_GATED]
    base_tree = tree_entries(root, base) if scan else {}
    out = {}
    for rel in scan:
        old = blob_text(root, base_tree[rel][1]).splitlines() if rel in base_tree and \
            base_tree[rel][0] != "160000" else []
        new = file_text(root, rel).splitlines()
        added = [j for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
                 if tag in ("insert", "replace") for j in range(j1, j2)]
        # The whole new file is read for its literals and comments; only the added lines count.
        found = file_marker_classes("\n".join(new), added, rel) if added else set()
        if found:
            out[rel] = sorted(found)
    return out


def classify(root, base):
    rust_tree_escapes.cache_clear()
    paths = changed_paths(root, base)
    per = classify_paths(paths)
    by_content = content_classes(root, base, paths, per) if paths else {}
    for p, extra in by_content.items():
        per[p] = sorted((set(per[p]) - {"UNCLASSIFIED", "DOCS"}) | set(extra))
    classes = sorted({c for v in per.values() for c in v})
    reviews = []
    if paths:
        reviews.append("engineering-code-review")
    if set(classes) & (SECURITY_CLASSES | {"UNCLASSIFIED"}):
        reviews.append("arcium-security-review")
    return {
        "base": base,
        "paths": per,
        "content_classes": by_content,
        "classes": classes,
        "owner_gated": sorted(set(classes) & OWNER_GATED),
        "required_reviews": reviews,
        "load_with_security_review": sorted(
            (["mbr-integration"] if "DURABLE_STATE" in classes else [])
            + (["android-uniffi-bridge"] if "FFI" in classes else [])),
        "flags": content_flags(root, base, paths),
    }


# ── CLI ──────────────────────────────────────────────────────────────────────


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd, args = argv[1], argv[2:]
    try:
        root = repo_root()
        if cmd == "classify":
            base = args[0] if args else git(root, "rev-parse", "HEAD").strip()
            print(json.dumps(classify(root, base), indent=1))
            return 0
        if cmd == "self-test":
            missing = [p for p, _ in RULES if not os.path.exists(os.path.join(root, p.rstrip("/")))]
            # Each trusted build directory is one the repository's own tracked .gitignore files exclude.
            untrusted = [d for d in TRUSTED_BUILD_DIRS
                         if not os.path.isdir(os.path.join(root, os.path.dirname(d) or "."))
                         or subprocess.run(["git", *GIT_OPTS, "check-ignore", "-q", "--no-index", d + "/"],
                                           cwd=root, env=git_env(), capture_output=True).returncode != 0]
            print(json.dumps({"stale_rules": missing, "untrusted_build_dirs": untrusted}))
            return 1 if missing or untrusted else 0
        print("unknown command %s" % cmd, file=sys.stderr)
        return 2
    except QcError as e:
        state, why = e.state, e.reason
    except Exception as e:  # noqa: BLE001 - an internal error is never a pass
        state, why = "BLOCKED", "internal error in qc.py (%s: %s)" % (type(e).__name__, e)
    print("QC_STATE: %s | %s" % (state, why))
    return EXIT[state]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
