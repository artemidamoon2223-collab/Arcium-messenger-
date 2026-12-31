# Pre-delivery checklist

Run this before reporting a task done. Do not close a task without an explicit
verification step — "it looks right" is not one.

## Minimum

```
☐ cargo test --workspace --locked                    →  0 упавших
☐ cargo test --locked -p core-transport              →  0 упавших
☐ cargo clippy --workspace --locked -- -D warnings   →  0 предупреждений
☐ tsc --noEmit                              →  0 ошибок  (если трогал TS)
☐ длинный тест переписки, если нужен        →  SOAK DONE … 0 failed, 0 hung, 0 panics … и test result: ok  (когда нужен: ниже, «The long conversation test», When)
☐ grep на висячие ссылки                    →  нет
☐ diff затрагивает ТОЛЬКО запрошенное       →  да
☐ инженерное ревью (karpathy-review.md)     →  блок результата в отчёте
☐ security-ревью, если diff чувствителен    →  блок arcium-security-review в отчёте
```

The first four commands are the ones `.github/workflows/arcium-ci.yml` runs
(the three cargo commands there with `--locked`, so a missing or stale
`Cargo.lock` fails instead of being re-resolved);
`.devcontainer/setup.sh` prints `cargo test --workspace` as its quick-start.
Running them locally is the cheapest way to know what CI will say.

A new source file that holds keys, a wire format, an identity or a stored
record gets only its directory's QC classes (`.claude/qc/qc.py`, `RULES`):
in `crates/mobile-ffi/src/` that is FFI alone, with no owner gate. Give it a
rule of its own and a line in `EXPECTED` of
`.claude/qc/tests/test_qc_rules.py`. CI's qc-unit job fails for a code
file (not test code, which needs both a test place or name and a build that
compiles it for tests only: a Cargo or Gradle test directory, or a Rust test
module declared under `#[cfg(test)]` in code) whose code names this project's crypto
API, a crypto primitive, key type, key store or wire-format version, has an
identifier made of a crypto word (`encrypt`, `nonce`, `secretKey`), or holds
a constant of a standard algorithm, and that no owner-gated rule covers
(`CRYPTO_CODE_RE`, `CRYPTO_WORDS`, `ALGORITHM_CONSTANT_RE`, `PROTOCOL_CODE_RE`;
not every crypto use); until it has one, `qc.py classify` classes such a
change by its contents. Renaming or removing a file a rule names fails
`qc.py self-test` in CI until the rule follows.

## The long conversation test

`crates/mobile-ffi/src/tests/soak.rs` plays random conversations of two
phones and a relay under a bad network, with crashes, restarts and clock
jumps, and looks for a text lost, shown twice or stuck. CI runs only its
short tests (`soak_quick` and its neighbours, part of `cargo test`);
`soak_long` is `#[ignore]` and runs only when somebody starts it.

**When.** The change alters the behaviour of program code in
`crates/mobile-ffi/src/network.rs`, `crates/mobile-ffi/src/network/`,
`crates/mobile-ffi/src/messaging_api.rs`, `crates/core-protocol/src/` or
`crates/relay/src/`. The list is a minimum: it is needed too when a change
to other code (the ratchet, prekeys, handshakes, the store) alters how texts
are delivered, or how a session is started, renewed or recovered. A change
to tests, comments, documentation or error texts alone does not need it; a
change to `soak.rs` itself does. Whether behaviour changes is confirmed as
the ladder in `CLAUDE.md` says («Ревью и CI»); if in doubt, run it.

**How.** 30 minutes, in release, on the code that will be merged, from a new
first seed: without `SOAK_FROM` every run starts from the same seed and
mostly repeats the last one. Run it in the background, with no other build
or test beside it, and give the command a time limit of at least 90 minutes:
the build comes before the 30 minutes, and the last scenarios and the
shrinking of a failure after them.

```bash
FROM=$(date +%s)000; echo "first seed $FROM"
SOAK_FROM=$FROM SOAK_MINUTES=30 SOAK_THREADS=4 \
  cargo test --locked -p mobile-ffi --release soak_long -- --ignored --nocapture
```

Quote the `SOAK DONE …` and `test result:` lines word for word in the PR,
with the first seed and the SHA it ran on. A run without its `SOAK DONE`
line is no result. After a later change to the branch that by **When** needs
the run, run it again. An update that only merges the base
(`repo-change-protocol` §7, step 3) needs a new run only if what the base
brought would need one by **When**; otherwise the earlier run stands, and
the PR says so.

**If it fails.** A failed or hung seed, or a panic, is explained in the PR,
never left out or waved off as noise. Replay the seed several times with
`soak_one` (the commands are in the file's description) on the change and on
its base, with the same `soak.rs` on both, since a change to it can change
what a seed does; if it cannot be the same, say so:

- it fails on the change and passes each time on the base: most likely the
  change broke something, or changed a rule the test has not learned (a new
  wait or limit). Find out which, and show it. Teach the test the new rule;
  never make it ask for less to get it to pass;
- it fails on the base too, with the same kind (the word after `failed:`; a
  hang hangs there too): an older defect of the program or of the test.
  Report it to the owner; its fix is another PR. Another kind on the base
  says nothing about this failure: look for both;
- it does not repeat: say so. The keys are new in every run, so a pass does
  not clear a seed.

The item is met only by a clean run that, by the rules above, stands for the
final code. After a failure that
this PR does not fix, it stays unmet: say so in the PR and to the owner, who
decides. A later clean run does not replace the report of the failed one.

**What it does not show.** A clean run is not proof: a rare failure can be
missed in 30 minutes, and the file's description lists what the scenarios
leave out. Its relay is a V1 one (`serve`), so what only V2 does (TLS, AUTH,
the cap for one sender and the room kept after a deletion) is not run, nor
is Tor: for a change there, name the tests that do cover it. The long test
replaces no other test and no review.

## Which CI checks a diff actually triggers

Knowing this prevents both false confidence and pointless waiting. This is the
one copy of the path filters in the skills; other skills point here. It is
derived from the `on:` block of every file in `.github/workflows/`. Those
blocks are the source, and this copy drifts: re-derive at your target SHA with

```bash
grep -nE "^  (push|pull_request|schedule|workflow_dispatch):|^    branches:|^      - '" .github/workflows/*.yml
```

| workflow | runs on a pull request, and on a push to `main`, when the diff touches |
|---|---|
| `arcium-ci.yml` | anything (no path filter) |
| `android-ci.yml` | `android/**`, its own file |
| `android-native-bridge.yml` | `crates/**`, `Cargo.toml`, `Cargo.lock`, `vendor/**`, `android/app/build.gradle.kts`, its own file |
| `android-instrumentation.yml`, `android-two-device-e2e.yml` | `crates/**`, `Cargo.toml`, `Cargo.lock`, `vendor/**`, `android/**`, `.github/actions/uniffi-android-bridge/**`, its own file |
| `android-build-baseline.yml`, `native-artifact-baseline.yml` | never: manual (`workflow_dispatch`) only |
| `monthly-backup.yml` | never: monthly schedule and manual only |

- A push to any other branch, or of a tag, runs nothing (`branches: [main]`
  under `push`):
  a branch is checked by the `pull_request` run once it has a pull request,
  and that run's check runs are reported on the head commit. GitHub does not
  start a `pull_request` run while the pull request has a merge conflict.
  `workflow_dispatch` still runs a workflow on any branch.
- Each filtered workflow uses the same list for `push` and `pull_request`.
  For a pull request the list is matched against the whole pull request's
  diff from its base, not only the last push.
  `Cargo.toml` and `Cargo.lock` match the repository-root files only; crate
  manifests are under `crates/**`.
- A docs-only or `.claude/`-only diff triggers **only** `arcium-ci.yml`, and so
  does a change confined to `arcium-psi/`.
- A change confined to `.github/actions/uniffi-android-bridge/**` triggers the
  two emulator workflows and `arcium-ci.yml`, but not `android-native-bridge.yml`
  or `android-ci.yml`, although both call that action.
- So a documentation PR that is green shows that the deterministic Rust and
  Arcium jobs still pass on that tree. It says nothing about the Android
  jobs, which did not run.

## Reading the result honestly

- A green check means the job reached its end, nothing more. Whether that end
  means "the commands passed" depends on how the job handles exit codes: read
  the step, and for a claim that matters, the log.
- A `|| true`, `continue-on-error: true` or piped command is a problem only
  when it sits on a step the job depends on for its verdict. Decide by what
  the step gates:
  - **Diagnostic** — the step gates nothing: printing tool versions, or an
    `if: failure()` log dump after the real step has already failed the job.
    `|| true` there is fine and is not a finding.
  - **Masked gate** — the step is the required build, test, lint or audit
    itself, and its non-zero exit is swallowed, or a pipe (`cmd | tee`) hides
    it because `pipefail` is off. That makes the job's colour meaningless, and
    it is a finding. Turning a blocking check into an advisory one is
    forbidden (`CLAUDE.md`, «Ревью и CI»).
- Whether `arcium-ci.yml` fails the job on a non-zero exit of `arcium build`
  and of `arcium test`, and whether each `|| true` in it is a diagnostic, is
  read from the workflow at your SHA; F-11 in `docs/SECURITY-FINDINGS.md`
  records one dated reading. Do not carry either "CI swallows
  failures" or "CI is trustworthy" from this file to a different tree.
- If a check is stuck rather than failing, that is an infrastructure condition,
  not a result. Do not treat it as either pass or fail.

## Where a new test goes

- **Rust:** next to the tests of the same code; follow the neighbours. Small
  unit tests sit in a `#[cfg(test)] mod tests` block at the end of the file
  they cover. Larger crates keep test files apart:
  `crates/mobile-ffi/src/tests/*.rs` (declared in `src/tests/mod.rs`, the
  `#[cfg(test)] mod tests;` of `crates/mobile-ffi/src/lib.rs`),
  `crates/mobile-ffi/src/network/tests.rs` (the `mod tests;` of
  `network.rs`), `crates/core-protocol/src/messaging/tests/*.rs`
  (declared in `messaging/tests.rs`, the `#[cfg(test)] mod tests;` of
  `messaging.rs`), and `crates/relay/src/v2_tests.rs`, a sibling file
  (`mod v2_tests;` in `relay/src/lib.rs`). Cargo integration tests are in
  `crates/<crate>/tests/` where one exists (`crates/core-crypto/tests/`,
  `crates/core-storage/tests/`, `crates/relay/tests/`). Re-derive with
  `find crates -path '*tests*' -name '*.rs' | sort`.
- **TypeScript:** `arcium-psi/tests/src/*.test.ts`, run with
  `npx mocha --require ts-node/register 'src/<name>.test.ts'` from
  `arcium-psi/tests`.

Do not add a test-count total to `CLAUDE.md` or to any always-loaded document —
counts drift, and that is finding F-17.

## Mutation check

When a mutation check is required is set by the ladder in `CLAUDE.md`
(«Ревью и CI»), not by this file: from rung 2 on, so also for a PR that only
adds or changes tests; rungs 3 and 4 keep that and add mutations of the
behaviour code, if it changed. A fix PR always names its mutations. Every
such PR names the mutations it was checked against: each a small source
change that brings the defect back, breaks one rule of the change, or breaks
what a new test is there to catch, and each must make a named test fail. The PR lists every mutation with the test that
caught it; one that nothing catches is a missing test, not a pass.

- Run mutations in the disposable copy (`repo-change-protocol` §2), never in
  the persistent checkout: a mutation edits a source file while it runs, and
  an interrupted run leaves it there.
- One at a time: apply it as an exact text replacement that must match once,
  run the tests that should catch it, then restore the file byte for byte
  from a saved copy and confirm `git status` is clean before the next one.
- Caught means: it compiled, the run failed, and the failure is a test that
  should catch it, read from the `test … FAILED` or `panicked at` lines. A
  compile error, a timeout or a failure somewhere else is not a catch.
- Output of tests running in parallel can interleave, so a script that
  parses test names can miss one. On a failed run with no name found, run
  that mutation alone again and read the output.

## If a step cannot be run

Say which step, and why it could not run — missing network, missing toolchain,
missing permission. Do not substitute a weaker check and describe it as the
verification. Do not infer the answer from indirect signals.
