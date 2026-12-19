#!/usr/bin/env python3
"""Fail-closed check of the uniffi-bindgen helper's lockfile against the root's.

bindgen-helper/ (next to this file) is the package the bridge action builds
uniffi-bindgen from. Its Cargo.lock is tracked, so that the crates built for
it are the recorded ones and not whatever is newest that day (R-70). The
generated Kotlin has to match the uniffi the app's native library is built
with, which is the one in the repository-root Cargo.lock. This exits 0 only
when all of the following hold:

  1. The root Cargo.lock lists `uniffi` exactly once.
  2. bindgen-helper/Cargo.toml requires exactly that version (`=X.Y.Z`).
  3. bindgen-helper/Cargo.lock lists `uniffi` exactly once, at that version.
  4. Every `uniffi*` package of the helper's lockfile is in the root lockfile
     at the same version.
  5. A package that both lockfiles list at the same version has the same
     source and checksum in both.
  6. Every package of the helper's lockfile except the helper itself comes
     from the crates.io registry and has a checksum; the helper itself is the
     only package without a source.
  7. `uniffi` is the helper's only dependency, in the manifest (given by
     `version` and `features` alone, so not renamed and not taken from a path,
     a git repository or another registry) and in the lockfile.

A missing or unparseable file fails. That the lockfile satisfies the manifest
is not checked here: `cargo install --locked` in action.yml refuses a lockfile
that does not.

Usage: check_helper_lock.py              check the repository this file is in
       check_helper_lock.py --self-test  check the checker itself
"""

import contextlib
import io
import json
import re
import sys
import tempfile
import tomllib
from pathlib import Path

HELPER = Path(".github/actions/uniffi-android-bridge/bindgen-helper")
HELPER_NAME = "arcium-uniffi-bindgen-helper"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CHECKSUM_RE = re.compile(r"[0-9a-f]{64}")


def packages(path):
    """The [[package]] tables of a lockfile; raises ValueError if unusable."""
    try:
        found = tomllib.loads(path.read_text(encoding="utf-8")).get("package")
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ValueError(f"{path}: {e}") from None
    if not isinstance(found, list) or not found:
        raise ValueError(f"{path}: no packages")
    for p in found:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not isinstance(p.get("version"), str):
            raise ValueError(f"{path}: a package without a name or version")
    return found


def check(root):
    """Errors (empty when the helper's lockfile agrees with the root's)."""
    try:
        root_packages = packages(root / "Cargo.lock")
        helper_packages = packages(root / HELPER / "Cargo.lock")
        manifest = tomllib.loads((root / HELPER / "Cargo.toml").read_text(encoding="utf-8"))
    except ValueError as e:
        return [str(e)]
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        return [f"{HELPER / 'Cargo.toml'}: {e}"]

    errors = []
    root_uniffi = [p["version"] for p in root_packages if p["name"] == "uniffi"]
    if len(root_uniffi) != 1:
        return [f"Cargo.lock lists uniffi {len(root_uniffi)} times, expected once: {root_uniffi}"]
    version = root_uniffi[0]

    dependencies = manifest.get("dependencies")
    required = dependencies.get("uniffi") if isinstance(dependencies, dict) else None
    if isinstance(required, dict):
        if not set(required) <= {"version", "features"}:
            errors.append(f"{HELPER / 'Cargo.toml'}: uniffi may be given by version and features only, not {sorted(required)}")
        required = required.get("version")
    if required != f"={version}":
        errors.append(f"{HELPER / 'Cargo.toml'} requires uniffi {required!r}, the root Cargo.lock has ={version}")
    declared = sorted(name for table, entries in manifest.items() if isinstance(entries, dict)
                      for name in (entries if table.endswith("dependencies") else ()))
    declared += sorted(f"target.{name}" for name in manifest.get("target", {}))
    if declared != ["uniffi"]:
        errors.append(f"{HELPER / 'Cargo.toml'} declares dependencies {declared}, expected only uniffi")

    helper_uniffi = [p["version"] for p in helper_packages if p["name"] == "uniffi"]
    if helper_uniffi != [version]:
        errors.append(f"{HELPER / 'Cargo.lock'} has uniffi {helper_uniffi}, the root Cargo.lock has {version}")

    in_root = {}
    for p in root_packages:
        in_root.setdefault((p["name"], p["version"]), []).append(p)
    unsourced = []
    for p in helper_packages:
        label = f"{p['name']} {p['version']}"
        same = in_root.get((p["name"], p["version"]), [])
        if p["name"].startswith("uniffi") and not same:
            errors.append(f"{HELPER / 'Cargo.lock'}: {label} is not in the root Cargo.lock at that version")
        for other in same:
            if (other.get("source"), other.get("checksum")) != (p.get("source"), p.get("checksum")):
                errors.append(f"{HELPER / 'Cargo.lock'}: {label} differs from the root Cargo.lock in source or checksum")
        if "source" not in p:
            unsourced.append(p["name"])
            if p["name"] == HELPER_NAME and p.get("dependencies") != ["uniffi"]:
                errors.append(f"{HELPER / 'Cargo.lock'}: the helper depends on {p.get('dependencies')}, expected only uniffi")
        elif p["source"] != REGISTRY or not CHECKSUM_RE.fullmatch(str(p.get("checksum"))):
            errors.append(f"{HELPER / 'Cargo.lock'}: {label} is not a crates.io package with a checksum")
    if unsourced != [HELPER_NAME]:
        errors.append(f"{HELPER / 'Cargo.lock'}: packages without a source are {unsourced}, expected only {HELPER_NAME}")
    return errors


def self_test():
    def lock(*entries):
        text = "version = 4\n"
        for name, version, source, checksum, *dependencies in entries:
            text += f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
            text += f'source = "{source}"\n' if source else ""
            text += f'checksum = "{checksum}"\n' if checksum else ""
            text += f"dependencies = {json.dumps(dependencies[0])}\n" if dependencies else ""
        return text

    a, b = "a" * 64, "b" * 64
    uniffi = ("uniffi", "0.28.3", REGISTRY, a)
    core = ("uniffi_core", "0.28.3", REGISTRY, a)
    serde = ("serde", "1.0.0", REGISTRY, a)
    clap = ("clap", "4.0.0", REGISTRY, a)
    me = (HELPER_NAME, "0.1.0", None, None, ["uniffi"])
    manifest = '[package]\nname = "x"\n\n[dependencies]\nuniffi = { version = "=0.28.3", features = ["cli"] }\n'
    good_root = lock(uniffi, core, serde, ("app", "0.1.0", None, None))
    good_helper = lock(uniffi, core, serde, clap, me)
    git = "git+https://example.invalid/clap#" + "0" * 40

    cases = [
        ("agreeing lockfiles", good_root, good_helper, manifest, True),
        ("helper has another uniffi", good_root, lock(("uniffi", "0.28.4", REGISTRY, a), core, me), manifest, False),
        ("root moved to another uniffi", lock(("uniffi", "0.29.0", REGISTRY, a), core), good_helper, manifest, False),
        ("manifest requires another uniffi", good_root, good_helper, manifest.replace("=0.28.3", "=0.28.2"), False),
        ("manifest requirement is not exact", good_root, good_helper, manifest.replace("=0.28.3", "0.28.3"), False),
        ("manifest requirement as a plain string", good_root, good_helper,
         '[dependencies]\nuniffi = "=0.28.3"\n', True),
        ("manifest without uniffi", good_root, good_helper, '[dependencies]\nserde = "1"\n', False),
        ("manifest without dependencies", good_root, good_helper, '[package]\nname = "x"\n', False),
        ("manifest is not TOML", good_root, good_helper, "[dependencies", False),
        ("helper lock without uniffi", good_root, lock(core, serde, me), manifest, False),
        ("helper lock with two uniffi", good_root, lock(uniffi, ("uniffi", "0.27.0", REGISTRY, a), core, me), manifest, False),
        ("root lock without uniffi", lock(core, serde), good_helper, manifest, False),
        ("root lock with two uniffi", lock(uniffi, ("uniffi", "0.27.0", REGISTRY, a), core), good_helper, manifest, False),
        ("a uniffi sub-crate at another version", good_root,
         lock(uniffi, ("uniffi_core", "0.28.2", REGISTRY, a), me), manifest, False),
        ("a uniffi sub-crate the root does not have", good_root,
         lock(uniffi, core, ("uniffi_bindgen", "0.28.3", REGISTRY, a), me), manifest, False),
        ("same version, another checksum", good_root, lock(uniffi, core, ("serde", "1.0.0", REGISTRY, b), me), manifest, False),
        ("uniffi with another checksum", good_root, lock(("uniffi", "0.28.3", REGISTRY, b), core, me), manifest, False),
        ("a shared crate at another version is allowed", good_root,
         lock(uniffi, core, ("serde", "1.0.1", REGISTRY, b), me), manifest, True),
        ("a package from git", good_root, lock(uniffi, core, ("clap", "4.0.0", git, None), me), manifest, False),
        ("a package from git with a checksum", good_root, lock(uniffi, core, ("clap", "4.0.0", git, a), me), manifest, False),
        ("a package without a checksum", good_root, lock(uniffi, core, ("clap", "4.0.0", REGISTRY, None), me), manifest, False),
        ("a short checksum", good_root, lock(uniffi, core, ("clap", "4.0.0", REGISTRY, "abc"), me), manifest, False),
        ("a checksum with trailing text", good_root, lock(uniffi, core, ("clap", "4.0.0", REGISTRY, a + "0"), me), manifest, False),
        ("manifest renames another crate to uniffi", good_root, good_helper,
         '[dependencies]\nuniffi = { package = "other", version = "=0.28.3" }\n', False),
        ("manifest takes uniffi from a path", good_root, good_helper,
         '[dependencies]\nuniffi = { version = "=0.28.3", path = "../x" }\n', False),
        ("manifest with a second dependency", good_root, good_helper, manifest + 'serde = "1"\n', False),
        ("manifest with a build dependency", good_root, good_helper, manifest + '\n[build-dependencies]\ncc = "1"\n', False),
        ("manifest with a target dependency", good_root, good_helper,
         manifest + '\n[target."cfg(unix)".dependencies]\nlibc = "0.2"\n', False),
        ("the helper depends on a second crate in the lockfile", good_root,
         lock(uniffi, core, serde, clap, (HELPER_NAME, "0.1.0", None, None, ["clap", "uniffi"])), manifest, False),
        ("the helper without dependencies in the lockfile", good_root,
         lock(uniffi, core, serde, clap, (HELPER_NAME, "0.1.0", None, None)), manifest, False),
        ("a second package without a source", good_root,
         lock(uniffi, core, ("clap", "4.0.0", None, None), me), manifest, False),
        ("the helper itself missing", good_root, lock(uniffi, core, serde, clap), manifest, False),
        ("empty helper lock", good_root, "version = 4\n", manifest, False),
        ("helper lock is not TOML", good_root, "[[package", manifest, False),
        ("a package without a version", good_root, 'version = 4\n\n[[package]]\nname = "uniffi"\n', manifest, False),
        ("root lock is not TOML", "[[package", good_helper, manifest, False),
        ("helper lock missing", good_root, None, manifest, False),
        ("helper manifest missing", good_root, good_helper, None, False),
        ("root lock missing", None, good_helper, manifest, False),
    ]
    failed = []
    for name, root_lock, helper_lock, helper_manifest, ok in cases:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / HELPER).mkdir(parents=True)
            for path, text in [(root / "Cargo.lock", root_lock), (root / HELPER / "Cargo.lock", helper_lock),
                               (root / HELPER / "Cargo.toml", helper_manifest)]:
                if text is not None:
                    path.write_text(text, encoding="utf-8")
            errors = check(root)
            if (not errors) is not ok:
                failed.append(f"{name}: expected {'no errors' if ok else 'an error'}, got {errors}")
            with contextlib.redirect_stdout(io.StringIO()):
                code = run(root)
            if code != (0 if ok else 1):
                failed.append(f"{name}: the whole run exits {code}")
    for f in failed:
        print(f"SELF-TEST FAIL: {f}")
    print(f"self-test: {len(cases)} cases, {len(failed)} failed")
    return 1 if failed else 0


def run(root):
    """Print the result for the repository at `root`; the exit code."""
    errors = check(root)
    for e in errors:
        print(f"ERROR: {e}")
    if not errors:
        version = next(p["version"] for p in packages(root / "Cargo.lock") if p["name"] == "uniffi")
        count = len(packages(root / HELPER / "Cargo.lock"))
        print(f"uniffi-bindgen helper lockfile: uniffi {version} as in the root Cargo.lock; {count} packages")
    return 1 if errors else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if argv[1:]:
        print(__doc__)
        return 2
    return run(Path(__file__).resolve().parents[3])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
