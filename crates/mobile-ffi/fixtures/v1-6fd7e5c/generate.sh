#!/usr/bin/env bash
# Regenerates the databases in this directory with the build of commit
# 6fd7e5c (the last build of version 1 of the first contact), using its own
# code. Usage: crates/mobile-ffi/fixtures/v1-6fd7e5c/generate.sh
# The old build is extracted with `git archive` into a temporary directory
# (no worktree is registered) and built there, in its own target directory.
set -euo pipefail
BASE=6fd7e5c086496c4044f811ba012cc234a6a0725d
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/base" "$work/out"
git -C "$repo" archive "$BASE" | tar -x -C "$work/base"
cp "$here/generator.rs" "$work/base/crates/mobile-ffi/src/tests/v1_fixture_gen.rs"
# Register the generator next to the old build's own test modules.
sed -i 's/^mod pinned_card;$/mod pinned_card;\nmod v1_fixture_gen;/' "$work/base/crates/mobile-ffi/src/tests/mod.rs"
grep -q '^mod v1_fixture_gen;' "$work/base/crates/mobile-ffi/src/tests/mod.rs"

(cd "$work/base" && CARGO_TARGET_DIR="${V1_FIXTURE_TARGET:-$work/target}" ARCIUM_V1_FIXTURE_OUT="$work/out" \
    cargo test --locked -p mobile-ffi --lib v1_fixture_gen -- --ignored --test-threads=1)
cp "$work/out"/*.db "$here/"
(cd "$here" && sha256sum every-alice.db every-bob.db queued-alice.db queued-bob.db > SHA256SUMS)
echo "fixtures written to $here"
