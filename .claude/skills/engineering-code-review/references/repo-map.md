# Repository map

Orientation only. **This file is derived from the repository and will drift.**
It is kept here, out of always-loaded context, precisely so that a stale copy
cannot be read into every session as ground truth — the defect tracked as F-17
in `docs/SECURITY-FINDINGS.md`.

Re-derive rather than trust:

```bash
ls -1                                  # top level
ls -1 crates/                          # Rust workspace members
find crates -name '*.rs' | sort        # Rust sources
ls -1 .github/workflows/               # CI
```

If anything below disagrees with those commands, the commands are right.

## Two separate cargo workspaces

This is the single most important structural fact, and the easiest to get
wrong.

- The **repository-root `Cargo.toml`** is a workspace whose members are the
  crates under `crates/`. It governs `crates/**`, including the `mobile-ffi`
  cdylib that becomes the Android `.so`.
- **`arcium-psi/Cargo.toml` declares its own `[workspace]`.** The root manifest
  does not include it. `arcium build` and `arcium test` run with
  `working-directory: arcium-psi`, so cargo resolves the workspace root *there*
  and never reaches the repository root.

Consequence: profile settings that `arcium build` demands (for example
`overflow-checks`) belong in `arcium-psi/Cargo.toml`. Putting them in the root
manifest changes the shipped Android `.so` and does not affect `arcium build`
at all.

### Pre-devnet stub in the PSI client

`arcium-psi/tests/src/program.ts` sets `const lutOffset = new BN(0)` as a
placeholder. Before a real devnet deploy it must be replaced by reading the MXE
account's lookup-table offset field, which is named **`lutOffsetSlot`**. A
comment in `arcium-psi/tests/src/scenarios.test.ts` names it `lutLastSlot`,
which is wrong — do not copy that name forward. Verify both line numbers before
citing them; they drift.

## Top level

| Path | What it is |
|------|-----------|
| `crates/` | Rust core: crypto, storage, transport, protocol, FFI, relay |
| `arcium-psi/` | Anchor program, Arcis circuit, TypeScript tests — separate workspace |
| `android/` | Kotlin/Compose app and Gradle build; the UniFFI bindings are generated into its build directory, not committed |
| `docs/` | Findings tracker, specifications, the 2026-06 deep review, operating guides |
| `.github/` | Workflows, their helper scripts, and the composite UniFFI bridge action |
| `.devcontainer/` | Codespaces setup (no Android SDK/NDK) |
| `.claude/` | The rules beside `CLAUDE.md`: skills, hooks (`guard.py`, `continuity.sh`), `settings.json`, the QC classifier (`qc/qc.py`) and commands |
| `.cargo/` | `audit.toml`: the accepted `cargo audit` ignores, each with its reasoning |

## Rust crates

| Crate | Role |
|-------|------|
| `core-crypto` | X3DH, Double Ratchet with the post-quantum rekey of version 3 (`ratchet/rekey.rs`), hybrid KEM, handshake-refusal MAC, contact hash with E.164 normalization, RescueCipher stub |
| `core-storage` | Encrypted SQLite key-value store |
| `core-transport` | Tor client (arti, `TorConnector`); used only for a relay at an onion address, through `mobile-ffi`'s `src/network/tor.rs` (`docs/NET-MESSAGING.md` §3a; F-15) |
| `core-protocol` | Durable sessions over the ratchet: staged transitions with a conditional commit, the outbox and inbox, session removal (S2-B2); `src/messaging/` holds its parts by topic (`records.rs`, `removal.rs`, `beside.rs`, `rekey.rs`, `switch.rs`, `legacy.rs`) |
| `mobile-ffi` | UniFFI cdylib, `[lib] name = "arcium_core"` → `libarcium_core.so`; `src/lib.rs` is `ArciumCore`, with `src/error.rs` (`CoreError`), `src/identity.rs`, `src/prekeys.rs`, `src/handshake.rs` (the X3DH wire formats) and `src/responder.rs` beside it, `src/contacts.rs` (pinned contact cards), `src/messaging_api.rs` (the durable messaging calls), `src/failed_first.rs` (failed first messages and early prekey rotation), `src/version_floor.rs` (the per-contact version floor), `src/switch.rs` (the start-up gate, the one-time switch to version 3 and the list of store namespaces), `src/plaintext.rs` (the redacting plaintext types of the FFI) and `fixtures/` (stores written by earlier builds, for the switch tests); `src/network.rs` is `NetworkMessenger`, the app's sync and chat path over the relay, with its internals by topic in `src/network/` (`mailbox.rs`, `outbox.rs`, `inbox.rs`, `far_skip.rs`, `refusals.rs`, `rekey.rs`, `tor.rs`); `src/network/wire.rs` is the envelope and payload format; `src/network/chat.rs` is the per-contact history |
| `relay` | Untrusted store-and-forward relay: wire protocol (`protocol.rs`), client, server with its resource limits (`server.rs`), mailbox authentication (`auth.rs`), TLS (`tls.rs`), storage (`disk.rs`), the connection string (`address.rs`) and the `arcium-relay` server binary. V2: TLS 1.3 with a pinned key, mailbox authentication, SQLite persistence (`--db`); V1: plain TCP, development and tests only |

Two test assets that are easy to miss:

- `crates/mobile-ffi/src/tests/soak.rs` — the long conversation test of two
  phones and a relay; CI runs only its short part. When to run the long one:
  `delivery-checklist.md`, "The long conversation test".
- `crates/core-crypto/tests/data/` — published test vectors (Wycheproof, and
  NIST ACVP for ML-KEM-1024) for X25519, Ed25519, XChaCha20-Poly1305 and
  ML-KEM; its `README.md` names the sources, the hashes and the tests that
  read them.

Crypto layering rules for these crates are in `CLAUDE.md` and are not repeated
here.

## Documents worth knowing

- `docs/SECURITY-FINDINGS.md` — a dated snapshot of finding status: the
  F-series, A-series, H-series follow-ups, X-series, the R-series (from the
  architecture review of 2026-11-10 and later reviews, in "Update 2026-11-12"
  and later sections), the
  D-numbered leads D-007 … D-011 (from "Reconciliation 2026-11-06", some with
  rows in later updates) and scope notes (N-). Each section names the `main`
  commit it was read at; it is a list of leads, not a live source: re-check a
  row against the source at your own target SHA. A tracker update is always a
  separate PR from the fix, and lands after it (`repo-change-protocol` §9).
- `docs/SECURITY-REVIEW-2026-06-deep.md` — historical snapshot of the 2026-06
  review, kept for the original finding definitions. Its status language
  reflects 2026-06-09 and is not current.
- `docs/S2-B2-DURABLE-MESSAGING.md` — the durable messaging lifecycle: staged
  ratchet transitions, outbox and inbox, recovery after an unknown commit
  outcome.
- `docs/NET-MESSAGING.md` — network messaging over the relay, built on S2-B2:
  the relay protocol, `NetworkMessenger`, and the documented limits.
- `docs/RECONCILIATION-2026-11-06-PROBES.md` — the code, commands and output
  of the temporary probes behind "Reconciliation 2026-11-06" in the tracker.
  Not part of the test suite.
- `docs/HOME-DEPLOY.md` — opens with the Owner's ban on any deploy of the PSI
  program, devnet included; below it, the steps of that later devnet deploy,
  which needs open network and a toolchain the agent sandbox does not have.
- `docs/RELAY-DEPLOY.md` — running one `arcium-relay` (V2, with `--db` and
  `--keys`) on a rented Linux server, and configuring the app for it. The guide
  does not say whether its steps were run; do not cite it as evidence that
  they were.
- `docs/RELAY-PRODUCTION-DESIGN.md` — why the production relay is built as it
  is (persistence, TLS with a pinned key, mailbox authentication) and what it
  left open; its sections 1 and 2 describe the relay before that work.
- `docs/SESSION-RECOVERY-OPTIONS.md` — the options for recovering a session
  (C, A and B implemented: delete a contact, the conflict rules, reset and
  restart), with what any option must keep.
- Design documents, each opening with its own status line; read that line,
  not this list, for what is implemented: `docs/PQ-HANDSHAKE-V2-DESIGN.md`,
  `docs/PQ-REKEY-V3-DESIGN.md`, `docs/PQ-VERSION-FLOOR-DESIGN.md`,
  `docs/PRE-CONFIRMATION-DESIGN.md`, `docs/DELETE-AND-EXPIRY-DESIGN.md`,
  `docs/PSI-QUERY-INTEGRITY-DESIGN.md`.
- `docs/SECURITY-REVIEW-2026-12-15-attack-surface.md` — a read-only snapshot
  review of the attack surface, protocol states and mode combinations at
  the commit it names; leads, like the tracker.
- Models (ProVerif, and simulations for the rekey), each directory's README naming its
  design:
  `docs/pq-handshake-v2-proverif/`, `docs/pq-rekey-v3-models/`,
  `docs/withdrawal-notice-proverif/`. A model checks what it models, not the
  code.
