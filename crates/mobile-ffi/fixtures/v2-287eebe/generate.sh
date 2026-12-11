#!/usr/bin/env bash
# Regenerates the databases in this directory with the build of commit
# 287eebe (the last build of version 2 of the first contact), using its own
# code. Usage: crates/mobile-ffi/fixtures/v2-287eebe/generate.sh
# The old build is extracted with `git archive` into a temporary directory
# (no worktree is registered) and built there, in its own target directory.
set -euo pipefail
BASE=287eebea05bdc4f2875df28c453254ee7497c2af
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/base" "$work/out"
git -C "$repo" archive "$BASE" | tar -x -C "$work/base"
cp "$here/generator.rs" "$work/base/crates/mobile-ffi/src/tests/v2_fixture_gen.rs"
# Register the generator next to the old build's own test modules.
sed -i 's/^mod pinned_card;$/mod pinned_card;\nmod v2_fixture_gen;/' "$work/base/crates/mobile-ffi/src/tests/mod.rs"
grep -q '^mod v2_fixture_gen;' "$work/base/crates/mobile-ffi/src/tests/mod.rs"

(cd "$work/base" && CARGO_TARGET_DIR="${V2_FIXTURE_TARGET:-$work/target}" ARCIUM_V2_FIXTURE_OUT="$work/out" \
    cargo test --locked -p mobile-ffi --lib v2_fixture_gen -- --ignored --test-threads=1)
cp "$work/out"/*.db "$here/"
(cd "$here" && sha256sum every-alice.db every-bob.db waiting-greater.db waiting-smaller.db > SHA256SUMS)
echo "fixtures written to $here"
