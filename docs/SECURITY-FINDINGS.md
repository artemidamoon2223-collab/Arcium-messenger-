# Security Findings Tracker — Arcium Messenger

**Reconciled against `main` @ `087b9c8c550e0b96d7b451d3f953e4860cd7765c` (the merge of PR #103), 2026-09-29.**
The previous snapshot was `main` @ `492c5d1f6385ddf698cf210ec29f0d67fb6a1d8f`, 2026-07-19.
F-17 additionally keeps its own 2026-07-28 closure record, with a re-check note at the end of it.
**Partially updated against `main` @ `090bb17b38c80ab0cf66a8de9ed22f0d92034336`, 2026-11-06:** the F-9 master-key-lifecycle residual only (PR #133). See "Update 2026-11-06: master-key loss at start-up"; every other row keeps the SHA it cites.
**Partially reconciled against `main` @ `7455da8440521a14bbb09baf8d646243a8b5d6c6`, 2026-11-06:** the PRs merged since PR #121 and the leads D-007…D-011 only. See "Reconciliation 2026-11-06"; every other row keeps the SHA it cites.
**Rows added 2026-11-12 against `main` @ `a4a8479`:** D-008, D-010, R-1 … R-7, X-5, X-6 (see "Update 2026-11-12"); no earlier row was changed. R-6 is recorded as accepted by the Owner.
**Statuses and rows added 2026-11-13 against `main` @ `c2c967c`:** R-1 … R-5, R-7 (a, c, d), A-4 and D-009 recorded as fixed or decided; new rows R-8 … R-12 (see "Update 2026-11-13"); no earlier row was changed.
**R-12 recorded as fixed 2026-11-13 against `main` @ `c07bf36`** (PR #154; see "Update 2026-11-13: R-12 fixed"). Only the R-12 row gained a dated note; no other row was changed.
**Rows added 2026-11-14 against `main` @ `de328a1`:** R-13 … R-19, and notes on R-7 (b) and R-10 (fix in review) (see "Update 2026-11-14"); no earlier row was changed.
**R-7 (b), R-10 and R-17 recorded as fixed 2026-11-14 against `main` @ `63b606d`** (PRs #157, #158, #163; see "Update 2026-11-14: R-7 (b), R-10 and R-17 fixed"), with a note on F-15 (a); no earlier row was changed.
**Way out of R-13 and R-14 recorded 2026-11-14 against `main` @ `6714921`** (PR #165, delete a contact; see "Update 2026-11-14: delete a contact"); no earlier row was changed.
**R-9 and R-14 narrowed, R-8 noted, 2026-11-14 against `main` @ `bd5dfed`** (production relay, PRs #179–#182; see "Update 2026-11-14: production relay"); no earlier row was changed.
**Rows R-20 … R-22 and the status words added 2026-11-15 against `main` @ `3f104e9`** (see "Update 2026-11-15: R-20 … R-22 and status words"), with a note on H-7's anchors; no earlier row was changed.
**H-7 narrowed 2026-11-15 against `main` @ `79be252`** (PR #189; see "Update 2026-11-15: H-7 narrowed"); no earlier row was changed.
**Rows R-23 and R-24 (C004 NEW-1, NEW-2) added 2026-11-16 against `main` @ `b142ed7`** (see "Update 2026-11-16: R-23 and R-24"), with a note on R-21; no earlier row was changed.
**R-23 recorded as fixed 2026-11-17 against `main` @ `b1257df`** (PR #196; see "Update 2026-11-17: R-23 fixed"), with notes on R-21 and H-6; no earlier row was changed.
**R-25 added as fixed and H-6 narrowed 2026-11-17 against `main` @ `e4e2313`** (PRs #199, #200; see "Update 2026-11-17: R-25 fixed, H-6 narrowed"), with a note on R-21; no earlier row was changed.
**R-24 recorded as fixed 2026-11-17 against `main` @ `3767d94`** (PR #203; see "Update 2026-11-17: R-24 fixed"); no earlier row was changed.
**R-22 recorded as fixed 2026-11-17 against `main` @ `3f0cf9f`** (PR #205; see "Update 2026-11-17: R-22 fixed"); no earlier row was changed.
**R-21 recorded as partial 2026-11-18 against `main` @ `6e00a7f`** (PR #207; see "Update 2026-11-18: R-21 partial"); no earlier row was changed.
**R-14 and R-20 recorded as partial 2026-11-18 against `main` @ `7755efd`** (PR #209; see "Update 2026-11-18: R-14 and R-20 partial"); no earlier row was changed.
**X-6 recorded as fixed 2026-11-18 against `main` @ `f452eb3`** (PR #211; see "Update 2026-11-18: X-6 fixed"), with a note on R-6; no earlier row was changed.
**R-6 revisited 2026-11-18 against `main` @ `9b95493`** (PR #213; see "Update 2026-11-18: R-6 revisited"): still ACCEPTED, one case fixed; no earlier row was changed.
**R-9 narrowed further 2026-11-18 against `main` @ `c2acfb6`** (PR #215; see "Update 2026-11-18: R-9 narrowed further"): still OPEN; no earlier row was changed.
**Option B, R-21, H-6, R-24 and R-22 recorded 2026-11-19 against `main` @ `8bac3f3`** (PRs #217–#220; see "Update 2026-11-19: option B, R-21, H-6, R-24, R-22"): R-13 PARTIAL with a way out by a reset on the waiting device, R-6 reopened, R-21 narrowed further, R-22's remaining cost and R-24's remainder (a) fixed, H-6 narrowed further; no earlier row was changed.
**R-6 recorded as partial 2026-11-19 against `main` @ `553c3ba`** (PR #222; see "Update 2026-11-19: R-6 signed prekey rotated"): the signed prekey is rotated, the key-compromise route bounded; no earlier row was changed.
**R-21, R-14 and R-20 narrowed, R-9 noted, 2026-11-19 against `main` @ `2a6074f`** (PRs #226, #227; see "Update 2026-11-19: R-21 32 chains, R-14 wait kept across restarts"): all still PARTIAL or OPEN; no earlier row was changed.
**R-21 narrowed further, R-14 and R-9 noted, 2026-11-20 against `main` @ `7b6677f`** (PR #230; see "Update 2026-11-20: R-21 beyond 32 chains"): all still PARTIAL or OPEN; no earlier row was changed.
**F-15 and D-008 noted 2026-11-20 against `main` @ `6dd93b2`** (PR #232; see "Update 2026-11-20: core-transport not a mobile-ffi dependency"): `core-transport` is no longer a `mobile-ffi` dependency; no status changed and no earlier row was changed beyond a dated note.
**Code locations after the split noted 2026-11-21 against `main` @ `43a5ae1`** (PRs #240–#242; see "Update 2026-11-21: code locations after the split"): the anchors of R-21, R-14 (and so R-20), R-9, R-6, R-13 and H-7 in `crates/mobile-ffi/src/lib.rs` and `network.rs` moved, to the new files or to new lines in the same files; no status changed and no earlier row was changed beyond a dated note.
**Process-kill tests noted 2026-11-22 against `main` @ `4ad3337`** (PRs #247–#251; see "Update 2026-11-22: process-kill tests inside a round"): five more places in a network round (six crash points) have a test that kills the process there, with notes on R-14 and R-21, and #247 corrected two doc comments; no status changed and no earlier row was changed beyond a dated note.
**arti 0.48 in core-transport noted 2026-11-24 against `main` @ `c73bbbe`** (PR #262; see "Update 2026-11-24: arti 0.48 in core-transport"): F-15, D-008, A-3.5, H-9 and the 2026-11-20 "Not a row" paragraph noted (PR #262 removed the RUSTSEC-2025-0009 ignore); no status changed and no earlier row was changed beyond a dated note.
**F-15(b) recorded as fixed 2026-11-24 against `main` @ `e690168`** (PRs #264, #265; see "Update 2026-11-24: Tor connector in core-transport"): the Tor client uses the directory it is given; D-008 and R-4 noted, with notes on the rows and sections that said F-15(b) still holds; no earlier row was changed beyond a dated note.
**R-4 noted 2026-11-25 against `main` @ `fb34eba`** (PR #268; see "Update 2026-11-25: flush bounded by the request deadline"): the relay client sets the write timeout before every flush to what is left of the request deadline; no status changed and no earlier row was changed beyond a dated note.
**F-15, D-008 and R-4 noted 2026-11-27 against `main` @ `2578962`** (PRs #274, #275; see "Update 2026-11-27: Tor for onion relays"): the Tor transport has a caller, for a relay at an onion address only; no status changed and no earlier row was changed beyond a dated note.
**F-12, F-15 and D-008 noted 2026-11-28 against `main` @ `cdbf9d3`** (PRs #276, #277; see "Update 2026-11-28: Tor route in Settings and core fixes"): Settings labels the route (through Tor or not) by a Kotlin copy of the core's rule, the Kotlin Tor stub is gone, a start that panics pauses like any failed start, and a malformed development address is tried nowhere; no status changed and no earlier row was changed beyond a dated note.
**R-14, R-20 and R-9 noted 2026-11-28 against `main` @ `d6b93cf`** (PR #283 and the Owner's decisions; see "Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14"): the reset past `MAX_FAR_SKIP` and a death before the far pass are tested; the Owner accepted R-14's MEDIUM and LOW residuals as documented and kept R-9's keep-versus-delete unchanged until before a relay serves anyone but the Owner; no status changed and no earlier row was changed beyond a dated note.
**RUSTSEC-2026-0620 fixed, H-7 and H-9 noted 2026-12-05 against `main` @ `fa153a1`** (PRs #286, #287; see "Update 2026-12-05: RUSTSEC-2026-0620, dalek 3 and arti 0.49"): `curve25519-dalek` 5.1.0, `x25519-dalek` and `ed25519-dalek` 3.0.0, arti 0.49 without the vendored `tor-dirmgr`; no status changed and no earlier row was changed beyond a dated note.
**Rows R-26 … R-39 added 2026-12-06 against `main` @ `1d82c03`** (the «Arcium 1.2» expert pass, re-verified; see "Update 2026-12-06: the «Arcium 1.2» expert pass, re-verified"): fourteen new OPEN rows, the pass's other items mapped to existing rows or noted, with notes on F-15 and the 2026-12-05 section; no status changed and no earlier row was changed beyond a dated note.
**R-26 and R-27 fixed, R-28 and R-31 partial, R-33 and R-9 narrowed, 2026-12-06 against `main` @ `cf416af`** (PRs #290, #292–#299; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM"), with notes on F-6, F-7 and the 1.2 C-4 item; no earlier row was changed beyond a dated note.
**R-40 … R-48 added (R-40 as fixed), R-39 fixed and the 1.2 K-6 item narrowed, 2026-12-09 against `main` @ `7c42668`** (PRs #300, #302–#310; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48"), with notes on F-2, F-7, H-2, H-7, R-9, R-13, R-14, R-18, R-31 and R-38; no earlier row was changed beyond a dated note.
**R-41 partial, R-31 narrowed and R-49 … R-53 added, 2026-12-15 against `main` @ `fb8416e`** (PRs #311–#321; see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53"), with notes on F-2, G3, H-7, R-14, R-21, R-44, R-45, R-48 and the 1.2 K-6 item; no earlier row was changed beyond a dated note.
**H-7's G-2 item narrowed and R-9's "delete for everyone" named apart, 2026-12-15 against `main` @ `963b24b`** (PRs #322–#328; see "Update 2026-12-15: G-2 tests and a design for delete for everyone"): no status changed and no earlier row was changed beyond a dated note.
**R-54 … R-81 added 2026-12-15 against `main` @ `78e6f0d`** (PRs #329–#335 and #337, the attack-surface review; see "Update 2026-12-15: attack-surface review, R-54 … R-81"), with the Owner's decisions on R-56, R-58, R-61 and R-68, a note on R-43 and a dated note on F-4; no earlier row was changed beyond a dated note.
**R-82 and R-83 added 2026-12-15 against `main` @ `96cefa8`** (from the PSI query-integrity design of draft PR #340, head `66035d1`; see "Update 2026-12-15: PSI query integrity, R-82 and R-83"), with the Owner's choice of that design's fix and a dated note on F-4; no earlier row was changed beyond a dated note.
**R-84 added 2026-12-17 against `main` @ `0db50bf`** (from the ProVerif re-run of PR #344; see "Update 2026-12-17: ProVerif re-run, R-84"), with a dated note in the 2026-12-09 section's item on #304 and #307 (findings N1 to N7); no earlier row was changed beyond a dated note.
**R-84 recorded as accepted 2026-12-17 against `main` @ `952d4de`** (the Owner's answer Р94 в to `docs/PRE-CONFIRMATION-DESIGN.md`, PR #347; see "Update 2026-12-17: R-84 accepted by the Owner"): no hold before confirmation is built; no earlier row was changed beyond a dated note.
**R-13 narrowed, notes on R-84 and F-3, 2026-12-17 against `main` @ `e37c4c2`** (PRs #349 and #351; see "Update 2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count"): R-13 stays PARTIAL, narrowed by the withdrawal notice, its preconditions corrected; R-84's "no test pins such a card" no longer holds; F-3's count of six tests checked and unchanged; no earlier row was changed beyond a dated note.
**R-56 and R-58 recorded as fixed, R-54 as partial, 2026-12-18 against `main` @ `e7cfabb`** (PRs #358, #359 and #360; see "Update 2026-12-18: relay fixes, R-56 and R-58 fixed, R-54 partial"), with notes on R-62, R-28 and R-60; no earlier row was changed beyond a dated note.
**R-55 recorded as partial, R-61 and R-57 as fixed, 2026-12-19 against `main` @ `9632749`** (PRs #362, #364 and #363; see "Update 2026-12-19: R-55 partial, R-61 and R-57 fixed"), with a note on R-46; no earlier row was changed beyond a dated note.
**R-59 and R-67 recorded as partial, R-60 as fixed, 2026-12-19 against `main` @ `784b2f9`** (PRs #367, #368 and #370; see "Update 2026-12-19: R-59 and R-67 partial, R-60 fixed"), with a note on R-54 and R-28; no earlier row was changed beyond a dated note.
**R-69, R-70 and R-74 recorded as fixed, R-72 as partial, 2026-12-19 against `main` @ `f1336e7`** (PRs #373, #374, #376 and #377; see "Update 2026-12-19: R-69, R-70 and R-74 fixed, R-72 partial"), with a note on R-71; no earlier row was changed beyond a dated note.
**R-85 and R-86 added, R-60, R-54, R-28 and R-59 noted, 2026-12-24 against `main` @ `139de63`** (PRs #399 and #400; see "Update 2026-12-24: relay limits (R-60's remaining item, R-85) and the session handle (R-86)"): R-85 (a connection holding a place of the relay) PARTIAL, R-86 (two contacts with one session handle) FIXED with remaining items, the memory a stored envelope and its mailbox cost now counted by the relay-wide cap (in the cases measured); no earlier row was changed beyond a dated note.
**R-87 … R-90 added, R-67 narrowed and R-3 noted, 2026-12-24 against `main` @ `2f92661`** (PRs #403 and #404; see "Update 2026-12-24: other apps' screens and windows (R-87, R-88, R-89), what a contact can make a device spend (R-90), R-67 and R-3 narrowed"): R-87 (another app's screen in this app's task) and R-88 (touches under another app's window) PARTIAL, R-89 (a contact's text read as the app's words) and R-90 (what a contact can make a device read) FIXED with remaining items; R-67 stays PARTIAL; no earlier row was changed beyond a dated note.
**R-43 recorded as partial, R-54 narrowed and R-91 … R-93 added, 2026-12-24 against `main` @ `32e283a`** (PR #406; see "Update 2026-12-24: relay bounds (R-54 narrowed, R-43 partial, R-91 … R-93)"): R-91 (a deleted envelope stayed in the relay database's log) and R-92 (connections counted per exact IPv6 address) PARTIAL, R-93 (the sender cap shows when an owner deleted a stranger's envelope) OPEN, with notes on R-28, R-9 and R-85; no earlier row was changed beyond a dated note.
**R-49 recorded as fixed, R-37 as partial, R-41 narrowed and R-94 … R-96 added, 2026-12-25 against `main` @ `73edde3`** (PRs #408, #409 and #410; see "Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96)"): R-94 (one contact restarting its session over and over kept others from starting one) and R-95 (a relay that drops the answers it draws opens a gap in the sending chain) PARTIAL, R-96 (a false overdue note can stay) OPEN, with notes on R-21, R-14, R-13 and R-1; no earlier row was changed beyond a dated note.
**R-96 recorded as fixed and R-88 narrowed, 2026-12-25 against `main` @ `f88302e`** (PRs #412 and #413; see "Update 2026-12-25: small leftovers (R-96 fixed, R-88 narrowed)"): R-96 (a false overdue note can stay) FIXED with remaining items, R-88 (touches under another app's window) stays PARTIAL, with notes on R-49 and R-37; no earlier row was changed beyond a dated note.
**R-93 recorded as partial and R-97 added, 2026-12-25 against `main` @ `39d2aec`** (PR #417; see "Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97)"): R-93 (the sender cap shows when an owner deleted a stranger's envelope) PARTIAL, R-97 (a contact can use up what a device may send) OPEN, with notes on R-54, R-9, R-28 and R-91; no earlier row was changed beyond a dated note.
**R-97 recorded as partial and R-98 added, 2026-12-26 against `main` @ `03eba91`** (PR #419; see "Update 2026-12-26: what one contact can make a device send (R-97 partial, R-98)"): R-97 (a contact can use up what a device may send) PARTIAL, R-98 (a contact that refuses every handshake can do the same) OPEN, with notes on R-37 and R-95; no earlier row was changed beyond a dated note.
**R-98 recorded as fixed and R-97 narrowed, 2026-12-27 against `main` @ `83d2a2b`** (PR #421; see "Update 2026-12-27: sessions started for a contact that refuses them (R-98 fixed, R-97 narrowed)"): R-98 (a contact that refuses every handshake can use up what a device may send) FIXED with remaining items, R-97 (a contact can use up what a device may send) stays PARTIAL; no earlier row was changed beyond a dated note.
**R-99 added as fixed and R-55 narrowed, 2026-12-29 against `main` @ `53c2ee2`** (PR #426; see "Update 2026-12-29: a reset cut off by a process death (R-99 fixed, R-55 narrowed)"): R-99 (a reset cut off by a process death beside the contact's own start left the conversation stuck) FIXED with remaining items, R-55 (a crash inside `reset_session`) stays PARTIAL, with a note on R-38; no earlier row was changed beyond a dated note.
**R-100 added as open and the reboot half of the 1.2 A-6 item closed, 2027-01-02 against `main` @ `82b8916`** (PR #431; see "Update 2027-01-02: background receive after a reboot (R-100, 1.2 A-6)"): background receive now starts again after a reboot (1.2 A-6), and on a phone with full-disk encryption it may do so before any unlock (R-100, OPEN), with notes on R-18 and the 1.2 A-4 item; no earlier row was changed beyond a dated note.

## What this file is — and is not

This is a dated **snapshot** of security-finding status, written by reading source.
It is not a live source of truth, and being checked in does not make it one: a row is
only as current as the commit it cites, and the previous snapshot had drifted away from
`main` in several rows by the time this one was written. **If a row and the source
disagree, the source is right and the row is stale.**

Rules for readers, and for reviews that use this file:

1. Before relying on a row, re-check the `path:line` and the test it cites against the
   exact commit you are reviewing. Line numbers move; cite them at your own target SHA.
2. A row records what was verified and what was not. `FIXED` is about the code paths the
   row names, not about the underlying property in general.
3. `arcium-security-review` treats this file as a list of leads and as the place where
   accepted residuals are recorded. It does not replace reading the source.
4. A status change lands in a tracker PR of its own, after the code fix
   (`repo-change-protocol` §9).

### Evidence basis of this reconciliation

- Every current-status claim below cites the source of `main` @ `087b9c8` (`path:line`),
  a test that passes there, or CI evidence. Tests: `cargo test -p core-crypto -p
  core-storage` (90 and 35 passed, 0 failed) and seven named `mobile-ffi` tests, all run
  locally on this commit on 2026-09-29. CI: Arcium CI run 36488538945 on `087b9c8`,
  job `core-rust` — core-crypto 90, core-protocol 107, core-storage 35 (+2 ignored),
  core-transport 5 (+1 ignored), mobile-ffi 116, relay 17, doctests 4, 0 failed; the
  clippy and `cargo audit` steps ended `success`; job `arcium-test` reported `6 passing`.
- The corrections to F-2, F-8, F-11, F-12 and F-13 and the A-1…A-3 entries follow an
  owner-supplied audit, ARCIUM-SECURITY-STATE-RECONCILIATION-001, whose report is **not
  stored in this repository**. It is therefore not cited as evidence: each of those claims
  was re-derived from source here, and where a claim needed a stated limit (F-8, F-10,
  F-13, F-15) the limit is written in the row.
- Statements about `hmac`, `hkdf` and `sha2` cite the crate sources at the versions CI
  resolved (`hmac 0.12.1`, `hkdf 0.12.4`, `sha2 0.10.9`, `digest 0.10.7`; core-rust job
  log of Arcium CI run 36484817324, the CI run of this tree before the merge). `Cargo.lock`
  was git-ignored (`.gitignore:2`), so the repository itself did not pin those versions (A-3.7 tracks it).
  Statements about `@arcium-hq/client` cite version 0.10.4, pinned in
  `arcium-psi/tests/package-lock.json:77-78`.

### Where the finding definitions come from

- Full original definitions of F-1 … F-17 live in
  [`docs/SECURITY-REVIEW-2026-06-deep.md`](./SECURITY-REVIEW-2026-06-deep.md), the
  2026-06-09 deep review, imported verbatim as a historical snapshot. Its status language
  reflects 2026-06-09, not today. The review defines 17 findings (1 HIGH, 5 MED, 6 LOW,
  5 INFO).
- The A-series (A-1, A-2, A-3) and the follow-ups (H-series) below were opened after that
  review; their definitions are in the rows themselves and in the pull requests they cite.

### Status vocabulary

- **FIXED** — the vulnerable code named in the row is gone from `main`; evidence is a
  `path:line` and/or a passing test. Read the row's scope note before citing it.
- **PARTIAL** — part is fixed, part remains; both sides are cited.
- **NOT-FIXED** — the vulnerable code the review quoted is still on `main`.
- **VERIFIED-BENIGN** — the concern was checkable from source and the source does not
  support it, at the version named in the row. Nothing was changed.
- **NEEDS-HOME / CANNOT-VERIFY-FROM-CODE** — cannot be settled by reading source (needs
  devnet, a device, an open network, or library internals not available here).
- *(corrected 2026-09-29)* marks a row whose status or scope differs from the 2026-07-19
  snapshot.

---

## F-series findings (from the 2026-06 deep review)

| ID | Sev | One-line (from the review) | Status | Evidence (`main` @ `087b9c8` unless noted) |
|----|-----|----------------------------|--------|-----------------------------------------------|
| **F-1** | HIGH | Ratchet state mutated before AEAD auth → an unauthenticated attacker permanently desyncs a session | **FIXED** *(wording corrected 2026-09-29)* | Original fix commit `1ae5f72`. Now: `DoubleRatchet::decrypt` (`crates/core-crypto/src/ratchet.rs:205-222`) takes a snapshot (`:211`, `snapshot` at `:261`) and restores it on any error (`:217-218`, `restore` at `:277`). Since A-3 (PR #103) `RatchetSnapshot` (`:360`) has **no `Drop` impl**: its key fields are `Zeroizing`/`StaticSecret` and wipe themselves when the snapshot is dropped or moved back. (The 2026-07-19 row cited a zeroizing `Drop` on `RatchetSnapshot`; that no longer exists.) Tests `forged_unknown_dh_message_does_not_mutate_state` (`:520`) and `forged_ciphertext_reusing_skipped_key_header_does_not_consume_key` (`:578`) pass — run locally and in CI `core-rust` on `087b9c8`. |
| **F-2** | MED | X3DH: no binding between the Ed25519 `signing_pk` and the X25519 `identity_pk` | **FIXED** *(corrected 2026-09-29)* | `crates/core-crypto/src/x3dh.rs`: the signature covers `signed_prekey_object_v1` (`:69-82`), a 116-byte object of domain `arcium/x3dh-spk/v1` (`:17`), version, suite, **`identity_dh_pk`**, `signing_pk` and `signed_prekey_pk`; `verify_signed_prekey_v1` (`:91-101`) uses `verify_strict`. Substituting the X25519 identity under a signature made for another one fails: tests `substituted_identity_dh_key_is_rejected` (`x3dh.rs:288`) and, at the FFI boundary, `bundle_with_substituted_identity_key_is_rejected` (`mobile-ffi/src/lib.rs:1771`) pass. AD is still initiator identity then responder identity (`x3dh.rs:137-139`, `:176-178`). **Scope:** the signing key still arrives inside the bundle it authenticates; what makes it trustworthy is the pinned contact card (`CONTACT_CARD_V1` carries both keys, `mobile-ffi/src/contacts.rs:17`), i.e. the out-of-band comparison. This row does not claim anything about the card exchange itself. *(Note 2026-12-09: since PR #309 no session is made with `x3dh.rs`; version 2 signs both identity keys and both prekeys in one object and binds both pinned cards; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48". Status unchanged.)* |
| **F-3** | MED | PSI zero-padding produces false-positive matches on padding slots | **FIXED — merged (PR #118)** *(updated 2026-10-06; was NOT-FIXED)* | Evidence at `main` @ `ed5737c` (merge commit `ed5737c9916b8bbaf4b73d26d6b418a1d4454d30`, PR HEAD `aba4c14`). **Fix:** both encrypted inputs carry their number of real entries, `count: BaseField25519` (`arcium-psi/encrypted-ixs/src/lib.rs:32`, `:38`). `real_slots` (`:54`) accepts a count only if it equals one of 0…10 (`:59`), so no other field value is reduced into range, and marks slots `i < count` as real. Only real server slots are compared (`:90`), and a slot matches only if it is a real client slot and both counts are valid (`:94`). For any other count `MatchResult.valid` (`:48`) is false and no match is set. A real hash of 0 is compared like any other value. The client still pads with 0, which no longer matters (`arcium-psi/tests/src/client.ts:34-47`). More than 10 contacts or a hash outside `u64` is an error (`:36`, `:40`). `decryptResult` (`:114-146`) checks the request count, a result of 11 × 32 bytes, a nonce equal to the request nonce + 1, every value exactly 0 or 1, the validity flag and every padding slot. It throws on an invalid result instead of reading it as "no matches" (`:140`). **ABI:** `SharedEncryptedStruct<10>` → `<11>` for both inputs (`programs/arcium-psi/src/lib.rs:61-62`, `:211-212`; the counts are `ciphertexts[10]`, `:96`, `:110`; `#[check_args]` `:58`) and for the result (`:149-150`). **`CIRCUIT_HASH`:** `dd3bda7c6101e45f765165bfb01327313300758f0e3ae59ad79beace94b7b919` (`tests/src/scenarios.test.ts:21`). Arcium CI fails unless it is the hash of the circuit it built (`.github/workflows/arcium-ci.yml:103-109`). **Verified (RUNTIME_VERIFIED)** in Arcium CI run 37400401705 on `ed5737c` (push, attempt 1, success): (a) arcium-build: the built `psi_intersect.arcis.ir` hashes to `dd3bda7c…b919` (1,307,059,902 ACUs). The compiled circuit, run through Arcis mock MPC (`encrypted-ixs/src/lib.rs:107-271`), passes 6 tests: empty sets and count bounds, a real zero hash, padding never matching, duplicates, and counts 11, 255, 256, `u64::MAX`, `u128::MAX` and p−1 failing closed on either side. (b) ts-crypto: `crypto.test.ts` 17 passing. (c) arcium-test: three real MPC computations on localnet, each on its own fresh localnet, decrypted to the expected matches `[1,0,1,0,…,1]`; to `[0,0,1,0,…,1]` for a real zero hash with every padding collision; and to all zeros for client count 11, which `decryptResult` rejects. **Executor-reported only:** the negative controls in PR #118 (circuit masks removed, an invalid count accepted, client checks removed — all caught on disposable copies) were not reproduced for this row. **Limits:** (1) Strict 0/1 decoding is not authentication. RescueCipher is unauthenticated counter mode, and a 0→1 ciphertext change passes (test `does not detect a ciphertext changed from 0 to 1`, `crypto.test.ts:168`). A wrong-key result is rejected only if some value decodes outside 0/1, as in the tested sample. (2) The server's count is as trustworthy as the server (F-4). Results are still not delivered to a client (F-14). (3) Only the zero-padding probe is closed: no general secrecy of the server's cardinality is claimed, and ordinary `u64` hash collisions remain possible. (4) `submit_psi_query` was 1231 of 1232 bytes as a v0 transaction with the MXE lookup table. That is the observed size of the tested path, not a guarantee for other account sets or transaction forms. (5) Each MPC scenario runs on a fresh localnet to work around an Arx node race (arcium 0.10.4): a later computation for the same definition can stay queued. This is a CI workaround, not an upstream fix. (6) Devnet or production behaviour, and whether any circuit is deployed, are NOT_VERIFIED. |
| **F-4** | MED | `submit_psi_query`: the server dataset is supplied and encrypted by the caller, no on-chain anchoring | **NOT-FIXED** | `arcium-psi/programs/arcium-psi/src/lib.rs:57` — `server_data: SharedEncryptedStruct<10>` is still an instruction argument; the only validation is a non-zero encryption key (`:66-69`). No account, PDA or commitment binds it. (Full impact is `NEEDS-HOME`; the code state is unambiguous.) *(Note 2026-12-15, `78e6f0d`: by the Owner's decision of 2026-12-15 (journal D-410), the PSI program is not to be deployed anywhere, devnet included, until a separate fix; see "Update 2026-12-15: attack-surface review, R-54 … R-81". Status unchanged.)* *(Note 2026-12-15, `96cefa8`: two related weaknesses of `submit_psi_query`, R-82 and R-83, and the Owner's choice of one fix for F-4, R-82 and R-83 (draft PR #340, head `66035d1`); see "Update 2026-12-15: PSI query integrity, R-82 and R-83". This row's anchors moved: at `96cefa8` the argument is `server_data: SharedEncryptedStruct<11>` at `lib.rs:108` and the non-zero key checks are at `:113-120`. Status unchanged.)* |
| **F-5** | MED | Unpinned GitHub Actions and package installs in workflows holding `ANTHROPIC_API_KEY` | **FIXED — merged (PR #116)** *(updated 2026-10-05; was PARTIAL)* | Evidence at `main` @ `fbf7243`. **Earlier:** every workflow that held `ANTHROPIC_API_KEY` — `karpathy-review.yml`, `pi-review.yml`, `security-review.yml` — was removed in commit `17682c5` (LLM reviews now run locally; `CLAUDE.md` «Ревью и CI» forbids LLM keys in workflows), and `graphify.yml` before that (PR #62); no file under `.github/` references the key, `claude-code-action`, `claude-code-security-review` or `pi-coding-agent`. That closed the secret-exposure path; the pinning concern stayed open. **PR #116** (merge commit `fbf72434be25d4e47ef706125c8e3eee301a01bd`, PR HEAD `596160a`) closed it: every external `uses:` in `.github/workflows/` and `.github/actions/` is `owner/repo@<40-hex commit SHA> # vX.Y.Z` — 30 references, none by tag, branch or short SHA; the 5 `./.github/actions/uniffi-android-bridge` references stay local. For each action kept at its release the SHA is the commit its previous tag pointed at: checkout v4.4.0, setup-node v4.4.0, upload-artifact v4.6.2, github-script v7.1.0, android-emulator-runner v2.38.0, setup-arcium v0.10.4. setup-java v4, deprecated upstream, became v5.7.0 (`b6effb0`), and `actions/checkout@v3` in `monthly-backup.yml` became v4.4.0 (`:26`). The archived `actions/create-release` and `actions/upload-release-asset` are gone: `monthly-backup.yml:45-64` runs `gh release create --draft` with the ZIP, requires the asset's exact name, size and `uploaded` state, and only then `gh release edit --draft=false`; `GH_TOKEN: ${{ github.token }}` is set on that step only (`:47`), checkout has `persist-credentials: false` (`:29`), and permissions stay `contents: write` (`:15-16`). (The old upload step read the output of a step id that did not exist and failed on all 8 runs, leaving releases backup-6/7/8 without the archive; those releases were left as they are.) `arcium-ci.yml:49-51` installs `cargo-audit --version 0.22.2 --locked` and prints its version before `cargo audit --file Cargo.lock`. **Enforcement:** the `action-pins` job (`arcium-ci.yml:21-28`; Arcium CI has no path filter) runs `.github/scripts/check_action_pins.py --self-test` and then the check, which scans every workflow and local action by glob, accepts only existing local paths, full lowercase SHAs with a version comment, or `docker://…@sha256:` digests, and fails on any `uses:` line it cannot parse. **Verified:** the check at `fbf7243`: `9 files: 30 pinned external, 5 local, 0 docker; 0 errors`, self-test 0 failed. Temporary controls (not committed): a SHA replaced by `@v4`, `@main`, a new workflow with an unpinned action, `docker://alpine:3`, a 39-character SHA, an unpinned reusable workflow and an unpinned composite-action step are all caught; a local action and a docker digest pass. CI: 12 runs on `596160a` (attempt 1) and the 5 push runs on the merge commit (Arcium CI 37250766339, Android CI 37250766366, Native Bridge 37250766348, Instrumentation 37250766374, two-device 37250766363) all `success`; the core-rust log prints `cargo-audit-audit 0.22.2`. **Not verified:** MONTHLY BACKUP REAL RELEASE TEST: NOT PERFORMED; MONTHLY BACKUP GITHUB WRITE PATH: NOT_VERIFIED. The draft/upload/verify/publish sequence is source-verified and was exercised against a stubbed `gh` (upload, asset-check and publish failures never published; a missing or empty ZIP failed before any `gh` call), but no real GitHub Release was created. This does not keep F-5 open: F-5 is the action and install supply-chain finding, and that condition is closed. **Scope:** a commit SHA stops an upstream tag or branch from being moved to different code. It does not protect against malicious code already in a pinned commit, a compromise of GitHub or the hosted runner, or of a registry used at run time (crates.io, npm, sdkmanager, rustup, the advisory database), and builds are not claimed to be bit-for-bit reproducible. The Rust toolchain (`stable`), the npm/Gradle graphs and the Android SDK/NDK packages are not pinned by this. |
| **F-6** | MED | `hybrid_encaps` panics on a malformed peer public key (future FFI DoS) | **FIXED** | Commit `3dcd9c81` (PR #52). `crates/core-crypto/src/hybrid.rs:78` returns `Result<_, HybridError>`; the former `.expect()` calls on peer input are `.map_err(\|_\| HybridError)?` (`:85-90`). Tests `encaps_rejects_wrong_length_ml_kem_key`, `encaps_rejects_empty_ml_kem_key`, `encaps_rejects_right_length_but_invalid_ml_kem_key` pass. (The return type now carries a `Zeroizing<[u8; 64]>`, A-3.) *(Note 2026-12-06: since PR #297 `HybridError` is an enum (`Malformed`, `LowOrderKey`) and these conversions are `.map_err(\|_\| HybridError::Malformed)?`; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM". Status unchanged.)* |
| **F-7** | LOW | The hybrid KEM combiner does not bind ciphertexts and public keys into the KDF | **FIXED** (dormant) | PR #56 (merge `88243800`). `combine_secrets` (`hybrid.rs:158-188`) binds `eph_pk`, `ml_ct` and the recipient's X25519 and ML-KEM public keys; test `real_encaps_binds_recipient_identity_not_just_shared_secrets` passes. **Caveat:** `hybrid_encaps`/`hybrid_decaps` have no callers outside `core-crypto` (a search of `crates/` finds none) and are not exported through UniFFI, so the binding is correct at code level and has no effect until the module is wired into session establishment. *(Note 2026-12-06: since PRs #296 and #297 the module also refuses low-order X25519 keys and is checked against Wycheproof ML-KEM-768 cases, with `ml-kem` 0.3.4; it still has no caller outside `core-crypto`; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM". Status unchanged.)* *(Note 2026-12-09: since PR #309 sessions start from version 2 with ML-KEM-1024, called directly, not through `hybrid.rs`, which still has no caller outside `core-crypto`; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48". Status unchanged.)* |
| **F-8** | LOW | Transient secret copies are not zeroized | **PARTIAL** *(corrected 2026-09-29)* | **Fixed:** the transients of the 2026-07 sweep (identity blob in `load_identity`, `derive_root`'s `ikm`, hybrid seeds, `ArciumCore::new`'s master-key `Vec`; PR #54 and `d68ab02`) and, in A-3 (PR #103), the secrets that `core-crypto` owns in the ratchet, KDFs, X3DH, hybrid and checkpoint paths and the FFI temporaries in `mobile-ffi` — see A-3 for what is wiped and where. **Before A-3.5, residual outside this crate's control:** secret-derived state inside `hmac 0.12.1`, `hkdf 0.12.4` and `sha2 0.10.9` values was not wiped by those crates — none of them depends on `zeroize` or implements `Drop`; a keyed `Hmac` keeps `K ⊕ ipad` and `K ⊕ opad` compression states and its output block, `Hkdf` keeps a PRK-keyed HMAC core, and their stack locals are not wiped either (`hmac-0.12.1/src/optim.rs:152-173, 207-219`, `hkdf-0.12.4/src/lib.rs:150-170, 228-262`, `sha2-0.10.9/src/core_api.rs:60-68`). A-3.5 enables partial upstream cleanup with `hmac 0.13.0` and `sha2 0.11.0`'s `zeroize` features; `hkdf 0.13.0` benefits transitively and has no `zeroize` feature of its own. The audited stock versions still leave local residuals, and complete safe-Rust source-level remediation has not been established or proven impossible; see H-9. (As of A-3.5, merged in PR #110 (`f72043e`), Arcium's own call sites use the 0.13/0.11 lines; see H-9 for what is and is not wiped.) Other transients still not wiped are H-2, H-6 and H-7 (H-1, H-3, H-4 and H-5 were closed by A-3.1, merged in PR #105). |
| **F-9** | LOW | `load_identity` panics on a poisoned mutex; masks wrong-key decryption as "no identity" | **FIXED — merged (PR #120)**, scoped to the store's own master key *(updated 2026-10-06; was PARTIAL)* | Evidence at `main` @ `e0e825c` (merge commit `e0e825c858d017f5158229a8df9d0ff81ae14dd9`, parents `28406b8` and PR HEAD `6fdb90d`; the merge tree equals the PR HEAD tree). **Both conditions of the review's definition are closed for `load_identity`:** (1) a poisoned mutex returns `Err(CoreError::Storage)` instead of panicking or returning `None` (`crates/mobile-ffi/src/lib.rs:664-671`); (2) errors are no longer collapsed into "no identity": `load_identity` returns `Result<Option<Arc<Identity>>, CoreError>` (`:664`), and its classifier `identity_from_record` (`:241-265`) maps only `StorageError::NotFound` to `Ok(None)` (`:244`). `Decryption` and a record that is not 64 bytes are the new `IdentityUnreadable` (`:151`, `:245-256`); every other storage error is `Storage` (`:250`). The error text names only the cause and, for a wrong length, the length; it carries no record content. **The overwrite the review described is closed on this path:** `save_identity` (`:638-654`) is create-only. One `store.transaction()` (`BEGIN IMMEDIATE`, `crates/core-storage/src/lib.rs:224-228`) reads the record and writes only on `NotFound` (`mobile-ffi/src/lib.rs:647-652`). A readable record is the new `IdentityAlreadyExists` (`:156`, `:649`); an unreadable record or any read error aborts, and nothing is written. `require_identity` propagates load errors and keeps `InvalidKey("no identity saved …")` for absence only (`:1030-1033`). **Android:** `IdentityState` is Loading, Present, Absent or Failed (`android/app/src/main/kotlin/com/arcium/messenger/data/IdentityRepository.kt:8-17`); a `CoreException` becomes `Failed`, never `Absent` (`:31-35`). `startDestinationFor` gives Loading and Failed no start destination and sends only Absent to onboarding (`ui/navigation/IdentityGate.kt:56-60`); the gate's retry only calls `load()` again (`:43-47`). Onboarding's `createOrLoadExisting` loads the stored identity on `IdentityAlreadyExists` and proceeds only once it has loaded (`data/IdentityRepository.kt:44-48`, `ui/onboarding/OnboardingViewModel.kt:33`). `MessengerService` catches the load error, reports `IdentityUnavailable` and keeps its loop running without creating anything (`messaging/MessengerService.kt:136`, `:150-156`). The bridge's generated-string inventory classifies the new `CoreException.IdentityUnreadable.msg` as `F`, Rust error text (`.github/actions/uniffi-android-bridge/generated-string-fields.txt:20`). **Verified (RUNTIME_VERIFIED) on `e0e825c`:** Arcium CI run 37415175397 (push, attempt 1, success). Its `core-rust` job runs `cargo test --workspace --locked`, which includes the ten tests in `crates/mobile-ffi/src/tests/identity.rs`: absence; a store locked by another connection; a poisoned mutex; corrupt ciphertext; record lengths 0, 1, 32, 63, 65 and 128; creation in an empty store; creation over a readable record; 10 rounds of racing creators; a failed creation. The failure and conflict tests compare the raw stored rows before and after. The per-test lines of that log were not read. Android Instrumentation run 37415175416 (push, attempt 1, success, `tests=23 failures=0`) names the six new tests: `IdentityInstrumentationTest.anEmptyStoreHasNoIdentity`, `aStoreThatCannotBeReadIsAnErrorAndRecoversUnchanged` and `aStoredIdentityIsNeverReplacedAndIsLoadedInstead` (native path; a read failure is injected by overwriting the database header), and `IdentityGateInstrumentationTest.aFailedReadShowsARetryAndNeverOnboarding`, `aRetryRecoversFromATransientFailure` and `onlyAStoreWithNoIdentityStartsOnboarding`. Android CI 37415175378, Native Bridge 37415175451 and two-device 37415175490: push, attempt 1, success. Records in the existing 64-byte format still load: `a_record_written_in_the_existing_format_loads_with_the_same_keys`, and the `legacy_upgrade` fixtures written by an older build. **Executor-reported only:** the mutation controls and disposable experiments of PR #120 were not reproduced for this row. These include a COMMIT refused before its commit point, after which nothing was stored and a retry stored the identity it returned. **Not verified:** the JVM `IdentityRepositoryTest` belongs to Android CI's `testDebugUnitTest` step, which succeeded, but no per-class result is available, so its execution is NOT_VERIFIED. A COMMIT that takes effect but reports an error has no fault injection; by source, a retry gets `IdentityAlreadyExists` and onboarding loads the stored identity (INFERRED). Physical devices and power loss are not covered. **Scope — read before citing:** FIXED covers load errors and identity creation under the master key the store was opened with. Record names are derived from the master key (`key_name_hash`, `storage_key`, `crates/core-storage/src/lib.rs:318`, `:330`; see F-10). Under a wrong, lost or replaced master key the lookup misses, and `load_identity` returns `Ok(None)`, which cannot be told apart from a first run. The app then onboards and creates a new identity in a separate row; the old row stays on disk, unreadable under that key, and peers see a new identity. `MasterKeyProvider` still creates a new master key when its blob is missing (`android/app/src/main/kotlin/com/arcium/messenger/security/MasterKeyProvider.kt:42-58`); PR #120 does not change this. This master-key-lifecycle path is **unresolved** and is not claimed here. Also unchanged: there is no reset or recovery flow for an unreadable identity, so onboarding stays blocked with an error and a retry. Overlapping retry loads can publish a stale gate state, and cancellation and double-tap handling are recorded observations, not fixed (INFERRED; none of them creates or replaces an identity). **Cross-ref (2026-11-06, `7455da8`):** the master-key path above is re-confirmed at `7455da8` (D-007 in "Reconciliation 2026-11-06"): a missing blob, a corrupted blob and a wrong key are now told apart there, and a Rust-level probe shows a new key on an existing database reads as `Ok(None)`, lets a second identity be saved, and leaves the original row readable under the old key. Status unchanged. **Update (2026-11-06, `090bb17`):** the start-up half of the master-key-lifecycle path above is closed by PR #133. On Android, an existing store with a missing, corrupted or unusable `master_key.blob` now blocks start-up on an error screen; no replacement key, onboarding or second identity follows, and the blob and store are left unchanged (see "Update 2026-11-06: master-key loss at start-up" for evidence and limits). The Rust-level behaviour described here is unchanged: a different key that reaches `ArciumCore` still reads as `Ok(None)`. F-9's status is unchanged. |
| **F-10** | LOW | Storage: plaintext key names, size/pattern metadata leak, no rollback or secure-delete | **FIXED** *(scope stated 2026-09-29)* | PR #58 (merge `b2d3c5db`). **Covered:** (a) key names — `kv.k` is a `BLOB` of two HKDF-derived hashes and the name itself is stored encrypted in `ek` (`crates/core-storage/src/lib.rs:103-107`, `key_name_hash` `:286`, `storage_key` `:298`, `encrypt_key_name` `:320`); (b) `PRAGMA secure_delete = ON` (`:102`). Tests `key_names_are_not_stored_in_plaintext` (`:709`), `secure_delete_pragma_is_enabled` (`:775`), `deleted_row_bytes_are_overwritten_on_disk` (`:787`) pass. **Not covered, and not claimed:** row count and ciphertext length (no padding); rollback protection — an older copy of the database file is accepted (module doc `:15-21`; `docs/S2-B2-DURABLE-MESSAGING.md` §8, "malicious rollback … not provided"); `VACUUM`/`auto_vacuum`. The review itself called padding and rollback counters optional. FIXED here means the two sub-issues the review's fix named, not that the store is metadata-private against someone holding the file. **Cross-ref (2026-11-06, `7455da8`):** besides the whole-file case, a single record can be rolled back by writing its older ciphertext into its own row; this is accepted, while moving a ciphertext into another record's row is refused (D-009 in "Reconciliation 2026-11-06", RUNTIME_VERIFIED by temporary probes). Status unchanged. |
| **F-11** | LOW | CI integrity: `arcium test` failure swallowed; dead `CLAUDE_SUCCESS`; Pi reviews a truncated diff | **FIXED** *(corrected 2026-09-29)* | `.github/workflows/arcium-ci.yml`: `arcium build` and its verification steps are plain commands that fail the job (`:53-54`, `:67-90`); the borsh tests run under `set -o pipefail` with a required-tests-ran check (`:81-90`); `arcium test` runs under `set -o pipefail` and `tee`, and fails on no passing test or any pending test (`:114-128`). The other two sub-items belonged to workflows that were deleted (`17682c5`, see F-5). The `\|\| true` that remain are diagnostics and gate nothing: tool versions (`:62-66`) and an `if: failure()` log dump (`:129-136`). CI evidence on `087b9c8`: Arcium CI run 36488538945, `arcium-build` and `arcium-test` `success`, `arcium-test` log `6 passing`. |
| **F-12** | LOW | Kotlin crypto stubs return plaintext as "ciphertext" | **FIXED** *(corrected 2026-09-29)* | `android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt` no longer contains `ratchetEncrypt`, `ratchetDecrypt` or `x3dhInit` (a search of `android/app/src/main` finds none). Messaging methods forward to the generated UniFFI calls (`:63-250`); `submitPsiQuery` (`:257-263`) and `startTorTransport` (`:270-276`) throw `NotImplementedError` instead of returning a value that could be mistaken for a result. This is a static read; no Android tooling was used for this row (the Android CI jobs exercise the wrapper, but their results are not cited here). *(Note 2026-11-28: `startTorTransport` was removed by PR #276; `submitPsiQuery` still throws; see "Update 2026-11-28: Tor route in Settings and core fixes". Status unchanged.)* |
| **F-13** | INFO | X3DH: SPK signature lacks domain separation; OPK single-use unenforced | **FIXED** *(corrected 2026-09-29)* | (a) Domain separation: see F-2 (`x3dh.rs:17`, `:69-82`); a raw-key signature does not verify (test `signatures_from_other_contexts_are_rejected`). (b) One-time-prekey single use: `accept_first_message` (`mobile-ffi/src/lib.rs:849-927`) takes the one-time prekey (`:879`), rotates the prekey record (`:880-883`) and replaces it through a conditional `SideWrite::replace` (`:905-911`) in the same transaction that promotes the session; a lost race is `OneTimePrekeyUnavailable` (`:922`); `check_answerable` (`:824-838`) refuses a wrong id or a stripped one-time prekey. Tests `matching_one_time_prekey_is_consumed_and_replaced`, `replaying_an_accepted_handshake_is_rejected_and_changes_nothing`, `concurrent_first_messages_create_one_session_and_consume_the_prekey_once`, `stripping_the_one_time_prekey_is_refused_rather_than_downgraded`, `wrong_one_time_prekey_id_does_not_consume_the_current_one` pass. **Scope:** single use is enforced only where the responder holds a one-time prekey; a handshake answered without one has no replay property (`mobile-ffi/src/lib.rs:769-772`). |
| **F-14** | INFO | On-chain placeholders and result-delivery gap (pre-deploy) | **NOT-FIXED (pre-deploy)** · behavior `NEEDS-HOME` | `arcium-psi/programs/arcium-psi/src/lib.rs:7` — placeholder `declare_id!("PSiArc1um111…")`. The callback verifies the output signature (`:133-136`) but only `msg!`-logs the client's encryption key (`:141-144`); the match vector is written to no account or event. Legacy `submit_query` (`:21-32`) still ignores `encrypted_contacts` (`:30`). Access control on the implemented instructions read sound statically (payer-seeded `init_user` PDA `:153-158`, `has_one = owner` `:167`, monotonic nonce `:27`); MXE authority semantics are `NEEDS-HOME`. |
| **F-15** | INFO | Solana RPC path bypasses Tor by design; `core-transport` ignores `state_dir` | **NOT-FIXED (design)** · `NEEDS-HOME` *(scope clarified 2026-09-29)* | (a) `android/app/src/main/kotlin/com/arcium/messenger/network/SolanaClient.kt:7` uses `BuildConfig.SOLANA_RPC_URL` directly (clearnet). (b) `crates/core-transport/src/lib.rs:23-24` — `new(_state_dir)` ignores its argument and uses `TorClientConfig::default()`. **Scope:** the review wrote "messaging rides Tor (arti)"; that is not true of current code. `core-transport` is a `mobile-ffi` dependency in `Cargo.toml` but no source in `crates/` calls it, and `docs/NET-MESSAGING.md` records Tor as a stub and future work (`:25`) and states the relay path has "no anonymity and no Tor" (`:138-139`, `:231`). So F-15 covers the unwired Tor transport and the PSI/Solana RPC path only; the relay path's lack of anonymity is a documented design limit, not something this row tracks or claims to fix. **Cross-ref (2026-11-06, `7455da8`):** `TorTransport::new` also has no bootstrap timeout and still has no production caller (D-008 in "Reconciliation 2026-11-06"). Status unchanged. *(Note 2026-11-20: `core-transport` is no longer a `mobile-ffi` dependency (PR #232); see "Update 2026-11-20: core-transport not a mobile-ffi dependency". Status unchanged.)* *(Note 2026-11-24: arti is 0.48 since PR #262; (b) is unchanged; see "Update 2026-11-24: arti 0.48 in core-transport". Status unchanged.)* *(Note 2026-11-24: (b) is fixed by PR #265; see "Update 2026-11-24: Tor connector in core-transport".)* *(Note 2026-11-27: the Tor transport now has a caller in the app's core, for a relay at an onion address only (PR #275); see "Update 2026-11-27: Tor for onion relays". Status unchanged.)* *(Note 2026-11-28: Settings labels whether the relay is reached through Tor, by a Kotlin copy of the core's rule, and the Kotlin Tor stub is gone (PR #276); see "Update 2026-11-28: Tor route in Settings and core fixes". Status unchanged.)* *(Note 2026-12-06: the file (a) names was deleted by PR #157, as "Update 2026-11-14: R-7 (b), R-10 and R-17 fixed" records; see "Update 2026-12-06: the «Arcium 1.2» expert pass, re-verified". Status unchanged.)* |
| **F-16** | INFO | TS client: raw ECDH output used directly as the `RescueCipher` key | **VERIFIED-BENIGN** at `@arcium-hq/client` 0.10.4 *(resolved 2026-09-29)* | The 2026-07 row was `CANNOT-VERIFY-FROM-CODE` because the library's derivation was not read. It can be read: `RescueCipher`'s constructor derives the key with `RescuePrimeHash` over `counter ‖ sharedSecret ‖ L`, a single-step KDF after NIST SP 800-56C Option 1 (`@arcium-hq/client@0.10.4`, `src/cryptography/rescueCipher.ts:13-20` and `rescueCipherCommon.ts:38-75`; source obtained with `npm pack` of the pinned version). `arcium-psi/tests/src/client.ts:16` still returns the raw X25519 output and `:28`, `:47` pass it to `new RescueCipher(...)`, so the raw point is not itself the cipher key. **Limits:** verified for 0.10.4 only — `package.json:10` allows `^0.10.4` and the lockfile pins 0.10.4; the review's other two notes stand unchanged — no contributory-behavior (low-order point) check exists in this repository's code, and nonces are caller-supplied (`client.ts:19-23`, `:36-40`), so a production caller must guarantee per-query uniqueness (the tests reuse fixed nonces). This client lives under `arcium-psi/tests/`. |
| **F-17** | INFO | `CLAUDE.md` carries derived-from-source content that drifts and is loaded as authoritative every session | **FIXED** | **Closed by inspection at `main` @ `1a7b1904`** — `CLAUDE.md` (blob `4a860dd3`, 171 lines) read in full against the closure condition below: no file/workflow counts, no directory trees, no listings of function signatures or APIs, and — applying the condition's general term rather than only its three named examples — no status tables, branch lists, or PR history either. The file additionally now carries a standing rule against re-introducing such content («Правила работы» → «Не инвентаризируй состояние репозитория»), so the state is asserted as a rule and not only as an absence. The edits landed in PRs #60, #62, #64, #65, #66, all merged before this tracker update per the fix-first rule; this row's PR changes no code and does not touch `CLAUDE.md`. Verification basis, how independent the check was, the four borderline cases weighed, and the scope limit of this closure: see [F-17 closure record](#f-17-closure-record) below. **Original defect and closure condition, retained verbatim:** The defect is not that specific counts are stale — it's that `CLAUDE.md` holds content *derived from* the repo (workflow tables, repo-structure trees, API signature listings) with nothing that re-derives it when the source changes, and this file is read into every session as ground truth. Concrete case, already in this repo's history: before PR #60, `CLAUDE.md`'s "Ключевые API" section documented `hybrid_encaps` as returning a plain tuple; `crates/core-crypto/src/hybrid.rs` had by then returned `Result<(Vec<u8>, [u8; 64]), HybridError>` since F-6 (PR #52). A session loading that section would write code against a signature roughly 8 PRs out of date, with no signal that it had drifted short of reading the source directly — sharper than a workflow-count mismatch, since it teaches a wrong API rather than an outdated inventory. PR #60 resolved that one instance by deleting the section rather than re-deriving it; the same class of content (repo-structure map, workflow table) is still present elsewhere in the file. **Closure condition, checkable by inspection and independent of any specific number:** `CLAUDE.md` contains no inventories of repository state — no file/workflow counts, no directory trees, no listings of function signatures or APIs. A single version constraint recorded as a warning is not an inventory. |

### F-17 closure record

**What was checked.** `CLAUDE.md` at `main` @ `1a7b1904` (blob `4a860dd3`, 171 lines) was
read in full against the closure condition quoted in the F-17 row, applying that
condition's general term — "inventories of repository state" — with its three named
categories treated as examples rather than an exhaustive checklist. That is the reading
recorded in PR #66, and it is what the condition's own carve-out requires: a single
version constraint would never have matched "file/workflow counts", "directory trees",
or "listings of function signatures or APIs" in the first place, so under a narrow
three-category reading the carve-out would exclude nothing.

**How independent the check was.** The checking pass was given the condition text and its
reading, was barred from opening the diffs of the PRs that edited `CLAUDE.md` (#60, #62,
#64, #65, #66), and did not reconstruct the removed content by any other route — the
verdict was reached from the file's current text alone. Its independence was partial, not
total: the same session had, earlier in the same run, read the post-merge `CLAUDE.md` and
the body of PR #66, and it disclosed this before starting. A genuinely cold pass — a
session handed only `CLAUDE.md` and the condition — would be stronger evidence than what
backs this row. Recorded rather than smoothed over, so a later reader can weigh the
evidence and not just the verdict.

**Borderline cases weighed and found not to be inventories.** Written down so a later pass
can see they were considered rather than missed:

- *The «Версии» block (four dependency pins).* Against: derived from the manifests, and it
  drifts whenever a version is bumped. For: each line is a constraint recorded with its
  reason ("требует anchor-lang =1.0.2", "не 0.2", "не менять без причины") — the
  compatibility decision is not re-derivable from the manifest, which records what is
  pinned but never why it may not move. The carve-out covers exactly this shape; its
  singular ("a single version constraint") reads as a description of the form of one
  entry, not a quota of one per file.
- *«Сейчас STUB на chacha20poly1305» for `crates/core-crypto/src/rescue.rs`.* Against: a
  statement about current source that goes stale the moment the stub is replaced. For: it
  is written as a prohibition with its rationale ("НЕ заменяй … пока circuit не
  задеплоен"; arcium-client would pull the whole Solana/Anchor stack into the Android
  `.so`) — a NO-GO decision, the same shape the carve-out protects, not a listing.
- *Single pointer facts — "TS-сторона уже следует этому (tests/src/utils.ts)" and
  "Kotlin-биндинги уже скомпилированы в …/ffi/ArciumCore.kt".* Against: one-off assertions
  about the current state of named files, and they will drift silently. For: a lone fact
  attached to a canonical rule is neither a count, a tree, nor a signature listing, and
  the carve-out concedes that not every recorded fact is an inventory. These sit closest
  to the line of anything left in the file.
- *The «Открытые задачи» block.* Against: status-shaped, it drifts as items close, and
  "PR #5 … ✅ смёржен 2026-06-07" is repository history rather than an open task — the
  strongest single argument for a stricter verdict. For: the block enumerates what is
  absent and owed (no billed API key, no devnet deploy, branch protection not enabled),
  which is not derived from source at all and cannot be re-derived by reading it; each
  entry is a warning or a REVISIT condition, not a count, tree, or signature listing.

**Scope of this closure — read this before citing it.** The closure condition is narrower
than the defect described in the F-17 row. FIXED here means the class of content the
condition names is gone from `CLAUDE.md`. It does not mean `CLAUDE.md` is structurally
protected against drift. Single derived facts remain in the file — the pointers and the
version pins listed above — and they do not violate the condition. The standing rule added
to «Правила работы» is a rule, not a mechanism: nothing re-derives or re-checks the file
when the source changes. If what is wanted is drift-immunity rather than
inventory-removal, that is a different problem, it is not covered by closing F-17, and it
would need its own finding.

**Re-check at `main` @ `087b9c8` (2026-09-29).** The closure above records what was checked
at `1a7b1904`; it is not re-derived. What was re-read on `087b9c8`: `CLAUDE.md` (186 lines)
still carries the standing rule against inventories, now in section «Что за проект»
(`CLAUDE.md:22-28`; the «Правила работы» heading the record names no longer exists), and a
reading of the file finds no file or workflow counts, directory trees, or function-signature
listings. Differences from the record: the «Открытые задачи» block it weighed is gone; the
«Версии» block (`:145`) and the RescueCipher-stub note (section «КРИТИЧЕСКИЕ криптографические правила», `:31`) remain and are still
prohibition-shaped; the «Навыки» list (`:170`) names the skills under `.claude/skills/` and
is the closest thing to an inventory now in the file — it drifts if a skill is added or
removed, and it is recorded here as borderline rather than as a violation. The two cautions
above still apply: the closure covers the class of content the condition names, not
drift-immunity, and this re-check speaks only for this commit.

---

## A-series (opened after the 2026-06 review)

Each row was re-derived from `main` @ `087b9c8`. The pull request numbers are where the
change landed; the evidence column is what this snapshot re-read.

| ID | Description | Status | Evidence (`main` @ `087b9c8`) |
|----|-------------|--------|-------------------------------|
| **A-1** | A received X3DH handshake used to create a responder session at once, so an unauthenticated (public) handshake held the peer's slot and later handshakes from that peer were refused. Also: sessions already stored in that shape by older builds. | **FIXED** (PR #101 and its legacy-upgrade part) | Receiving a handshake now creates no session: `establish_session_responder` (`crates/mobile-ffi/src/lib.rs:738-805`) records only a *provisional* `hsin:v1/<handle>` record (key `crates/core-protocol/src/messaging/records.rs:31-33`; `Messenger::record_provisional_handshake` `crates/core-protocol/src/messaging.rs:197`). The session is created by `accept_first_message` (`messaging.rs:276`, FFI `mobile-ffi/src/lib.rs:849-927`) only when the initiator's first message authenticates under the keys the handshake derives; a failed authentication writes nothing (`messaging.rs:262-265`). Legacy upgrade: a stored responder session of exactly the old untouched shape is retired, in one transaction, when a later handshake from the same peer is recorded (`crates/core-protocol/src/messaging/legacy.rs:1-21`, `is_legacy_unconfirmed` `:42`, `retire_legacy` `:74`); one that authenticated anything, sent anything, or differs in shape is never retired. Tests (in the passing suites of CI run 36488538945): `only_the_untouched_old_responder_shape_is_legacy_unconfirmed` (`messaging/tests/legacy.rs:146`), `every_other_shape_keeps_its_session_and_changes_nothing` (`:172`), `a_legacy_session_is_retired_into_the_new_handshake_and_nothing_else_changes` (`:265`), `encrypt_or_decrypt_before_handshake_creates_no_ownership` (`mobile-ffi/src/lib.rs:1541`). **Scope:** this closes "a handshake alone creates a session". By design a later handshake for the same handle still replaces the provisional record (`mobile-ffi/src/lib.rs:742-743`), and no property is claimed about who the sender is beyond what the first message's authentication proves. The prekey record and the one-time prekey a retired legacy session consumed are not restored (`legacy.rs:19-21`). |
| **A-2** | The relay's mailbox read (`FETCH`) returned the first N envelopes only, so a retained prefix (envelopes the client keeps for later, or junk sent to the mailbox) could hide later envelopes, including a handshake or a message that follows it. | **FIXED** (PR #102) | Relay op 6 `FETCH_AFTER recipient after max` (`crates/relay/src/protocol.rs:15-28`, server `crates/relay/src/server.rs:195, 307`, client `crates/relay/src/client.rs:99`) pages forward from a sequence number. The client runs a two-pass scan — `Pass::Handshakes`, then `Pass::Messages` (`crates/mobile-ffi/src/network.rs:127-132`, `scan` `:365`) — paging with `fetch_after` (`:377`), bounded by `MAX_SCAN_PAGES` and `MAX_SCAN_ENVELOPES = DEFAULT_MAX_MAILBOX` (`:118-125`), rejecting a relay that returns out-of-order sequence numbers (`:391-395`). Tests: `fetch_after_pages_through_a_mailbox_without_removing_anything` (`crates/relay/src/lib.rs:107`), `a_relay_without_fetch_after_refuses_it_explicitly` (`:262`), `a_retained_prefix_of_any_length_no_longer_hides_a_later_message` (`crates/mobile-ffi/src/tests/mailbox_scan.rs:177`), `a_handshake_behind_a_retained_prefix_still_opens_its_session` (`:310`). **Scope:** the relay is untrusted and remains able to withhold envelopes; the scan is bounded, and the code says a relay can keep the rest out of one round's reach (`network.rs:118-119`). A relay that predates op 6 answers `BAD_REQUEST` and the client has no fallback (`protocol.rs:36-38`). Sequence numbers are transport positions only, not evidence of anything (`protocol.rs:30-33`). |
| **A-3** | Secret key material outlived its use: `Copy` key types and by-value copies in the ratchet, KDF, X3DH, hybrid, checkpoint-decode and FFI paths. | **PARTIAL** (PR #103) | **Done:** the ratchet's secret fields and every key-derived temporary that `core-crypto` owns are `Zeroizing`/wiping types (`crates/core-crypto/src/ratchet.rs:50-52`; `impl ZeroizeOnDrop for DoubleRatchet` `:350`; no manual `Drop` on the ratchet); the rollback snapshot wipes through its fields; X3DH (`x3dh.rs:106, 151`), hybrid and checkpoint decode hold their secrets in `Zeroizing`; the FFI temporaries in `mobile-ffi` are wrapped (`mobile-ffi/src/lib.rs:336-337, 364-376, 570, 582, 600, 606-607`). Wire and checkpoint formats are unchanged. Tests: compile-time pins `secret_fields_are_wiping_types` (`ratchet.rs:832`), drop-time probes `secret_fields_wipe_on_drop` (`:862`) and `the_production_container_wipes_on_drop` (`:904`), `no_temporary_key_outlives_an_operation` (`:983`), `copies_and_restores_give_every_key_back` (`:1040`). **Not done — why it is PARTIAL:** secret-derived state inside third-party `hmac`/`hkdf`/`sha2` values (H-9) and the items H-2, H-6…H-8, H-10 (H-1, H-3, H-4, H-5: see A-3.1). Not established: the actual memory contents after drop on a device, and that the Android release `.so` keeps `zeroize`'s writes (H-8); the wipe tests show *where* containers are dropped, not that memory was cleared. |
| **A-3.1** | Arcium-owned lifetime hardening of four leftovers of A-3 (ARCIUM-SECRET-LIFETIME-HARDENING-002): the X3DH initiator session's `Debug`, `core-storage` subkeys, the master-key copy in `ArciumCore::new`, and staged plaintext. A-3 itself stays PARTIAL (H-9 and others below). | **FIXED — merged** in PR #105 (merge commit `6266c0befedefb0523d4fc354d6f7db6ad206c29`) — verified at code commit `bb6b633` (a later commit in the PR changed only this file) | H-1: `crates/core-storage/src/lib.rs:330, 367` return `Zeroizing<[u8; 32]>`, the master key is `Zeroizing` (`:62`) and there is no manual `zeroize()` left in the file. H-3: manual `Debug` for `AliceSession` (`crates/core-crypto/src/x3dh.rs:114`) prints `<redacted>` for `root_key`. H-4: `ArciumCore::new` borrows the key (`crates/mobile-ffi/src/lib.rs:576`, `EncryptedStore::open_with_key` `core-storage/src/lib.rs:75`), and the store makes the one copy it keeps, in its wiping owner (`:286`). H-5: `stage_decrypt`, `stage_first_decrypt` and `promote_with` carry `Zeroizing<Vec<u8>>` (`crates/core-protocol/src/durable.rs:727, 906, 921`), so a staged transition that is dropped, rejected, unresolved or conflicted wipes the plaintext, while a successful commit moves it to the caller unwiped. Tests: `alice_session_debug_does_not_print_the_root_key` (`x3dh.rs:492`), `a_handshake_sessions_debug_does_not_print_its_derived_root_key` (`:516`); `master_key_and_subkeys_are_wiping_types` (`core-storage/src/lib.rs:604`), `subkey_derivations_match_independent_hkdf` (`:615`), `every_error_exit_after_a_subkey_derivation_is_reached` (`:636`), `open_with_key_and_open_are_interchangeable` (`:686`); `core_new_checks_key_length_and_opens_the_same_store` (`mobile-ffi/src/lib.rs:1075`); `staged_plaintext_is_held_in_a_wiping_type` (`durable.rs:1791`), `a_successful_commit_hands_the_output_to_the_caller_undestroyed` (`:1849`), `an_abandoned_transition_drops_its_output_and_changes_nothing` (`:1870`), `every_failed_commit_drops_the_staged_output` (`:1889`), `a_first_message_is_released_only_by_a_successful_promotion` (`:2010`). **Limits:** the wiping is by ownership (`Zeroizing`, drop glue); no test reads freed memory, and the `Debug` test covers accidental formatting only. Not covered: `by-value` arguments (`EncryptedStore::open` still takes `[u8; 32]`, used by tests only), stack copies of moved values, `hmac`/`hkdf`/`sha2` state (H-9), the `IndexMap` remnants (H-6), the raw `DoubleRatchet::decrypt` return value before the durable layer wraps it, and other types that derive `Debug` over plaintext (see H-11). The regression that reintroduces an ordinary key array inside `ArciumCore::new` is **not** caught by any test. |
| **A-3.2** | Plaintext-lifetime and Debug hardening of the messaging receive path (ARCIUM-PLAINTEXT-LIFETIME-HARDENING-003): decrypted message text reached `Debug` output through several plaintext-bearing types (H-11), and the raw `DoubleRatchet::decrypt` returned the plaintext as an ordinary `Vec<u8>` (H-12). A-3 itself stays PARTIAL (H-9 and others below); A-3.1 is unchanged by this stage. | **FIXED — merged** in PR #106 (merge commit `e5331edf70ba19ab334e447b2edeecdd48b62d0b`) — verified at code commit `460c6e2` (later commits in the PR changed only this file or a test comment, no non-test code) | H-12: `DoubleRatchet::decrypt` returns `zeroize::Zeroizing<Vec<u8>>` (`crates/core-crypto/src/ratchet.rs:210`); the AEAD's buffer is wrapped at its single source, `aead_decrypt` (`:435`), so the in-order, skipped-key and DH-ratchet paths all return the wiping owner; `stage_decrypt` (`crates/core-protocol/src/durable.rs:728`) passes it through and the staged transition moves it to the caller unwiped, as before. The AEAD checks the tag before it applies the keystream (`chacha20poly1305-0.10.1/src/cipher.rs`, `decrypt_in_place_detached`), so a failed decrypt never holds plaintext. H-11: manual `Debug` that prints ids and metadata and `"<redacted>"` for the text, replacing derived `Debug`, on `core_protocol::messaging::IncomingMessage` (`messaging/types.rs:58`), the FFI `IncomingMessage` (`crates/mobile-ffi/src/messaging_api.rs:118`), `ReceivedText` (`network.rs:71`), `Payload` (`network/wire.rs:98`) and `ChatEntry` (`network/chat.rs:112`; not in the original H-11 list, found by this stage's search); `Received`, `ReceiveResult` and `Conversation` derive `Debug` over those and are covered through them. No production code formats any of these (no `println!`, `dbg!`, `log` or `tracing` use in the crates, two unrelated `{:?}` sites, and no `Log.*` call in `android/app/src/main`): this closes a type-level exposure, not an observed log leak. Network receive: `ArciumCore::receive_committed` and `pending_committed` (`messaging_api.rs:180, 212`, plain `impl`, not exported through UniFFI) return the messenger's own types; the exported `receive_message` and `pending_incoming` wrap them, so their behaviour is unchanged. The network layer and chat refresh use the internal ones (`network.rs:600, 649, 658`, `chat.rs:799`), so a text no longer passes through the application's plain `Vec<u8>` record between the messenger and the boundary. Tests: `decrypt_returns_a_wiping_owner_on_every_path` (`ratchet.rs:637`), `a_failed_decrypt_returns_no_plaintext` (`:683`), `the_released_plaintext_is_the_staged_buffer_not_a_copy` (`durable.rs:1854`), `a_committed_incoming_message_does_not_print_its_plaintext` (`messaging/tests.rs:654`), and in `mobile-ffi/src/tests/debug_redaction.rs`: `ffi_incoming_message_and_its_results_hide_the_plaintext` (`:56`), `received_text_hides_the_text` (`:78`), `payload_hides_a_text_and_shows_the_rest` (`:90`), `chat_entry_and_conversation_hide_the_text_and_keep_the_metadata` (`:109`), `what_a_real_receive_returns_hides_the_plaintext` (`:137`). **Limits:** the Debug hardening covers accidental formatting and logging only. The application's own copy of a text (`IncomingMessage.plaintext`, `ReceivedText.text`, `ChatEntry.text`) is a plain `Vec<u8>` or `String` by design of the UniFFI records and is outside Rust's wiping once it crosses the boundary; Kotlin-generated classes are not covered (H-14). A copy made between the ratchet and staging (for instance a `.to_vec()`) is **not** caught by any test: the heap-address test compares the staged and the released buffer, not the ratchet's. Not covered: the outgoing path (H-13), the `Payload::decode` copy that strips the type byte (wiping, retained), `hmac`/`hkdf`/`sha2` state (H-9). |
| **A-3.3** | Outgoing plaintext-lifetime hardening (ARCIUM-OUTGOING-PLAINTEXT-LIFETIME-HARDENING-004): the outgoing text left its wiping owner for an ordinary `Vec<u8>` on two production paths before `send_message` wrapped it again (H-13). A-3 itself stays PARTIAL (H-9 and others below); A-3.1 and A-3.2 are unchanged by this stage. | **FIXED — merged** in PR #107 (merge commit `a96d72b7a00ceb720fdb5360aec216350b69afa7`) — verified at code commit `8dd6912` (a later commit in the PR changed only this file) | `ArciumCore::send_committed` (`crates/mobile-ffi/src/messaging_api.rs:181`) and `NetworkMessenger::send_committed_text` (`crates/mobile-ffi/src/network.rs:277`) are internal (plain `impl` blocks, not exported through UniFFI) and take the plaintext in a wiping owner: the first borrows a `&Zeroizing<Vec<u8>>` and passes it to `Messenger::send`, the second takes the text's `Zeroizing<Vec<u8>>`, moves it into `Payload::Text`, and lends the wiping encoding (`:284`) to `send_committed`. The exported `send_message` (`messaging_api.rs:285`) and `send_text` (`network.rs:213`) wrap their argument first (`:291`, `:219`) and call them, so each keeps one implementation and its behaviour; `send_message` now wraps before its first fallible step. `refresh` moves a queued entry's own wiping text into `send_committed_text` (`network/chat.rs:829`). The two ordinary copies H-13 names, `Payload::Text(text).encode().to_vec()` and `e.text.to_vec()`, are gone, and no ordinary owner of the text replaced them in Arcium's code between the FFI entry and `Messenger::send`. Payload, wire, durable, idempotency and retry behaviour are unchanged; the bytes given to `Messenger::send` are the same. Tests: `the_internal_send_functions_take_a_wiping_owner` (`mobile-ffi/src/tests/outgoing.rs:22`, signature pins), `the_exported_and_the_internal_send_are_one_path` (`:31`), `a_sent_text_arrives_byte_for_byte` (`:97`; empty, ASCII, UTF-8, every byte value, 16 KiB), `a_queued_chat_text_is_sent_unchanged_once_a_session_exists` (`:130`), `payload_bytes_are_pinned_and_held_in_a_wiping_owner` (`network/wire.rs:228`); the byte tests also pass on the base commit `e5331ed`. **Limits:** a copy made inside a function that keeps these signatures (for instance an ordinary clone just before `Messenger::send`, or a return to the exported `send_message`/`send_text` with `.to_vec()`) is **not** caught by any test; catching it would need an allocation-counting allocator (`unsafe`). The AEAD's own staging buffer in `aead_encrypt` (`aead-0.5.2/src/lib.rs:385-395`) holds a plain copy that the keystream overwrites in place before it returns; it is dropped unwiped only on an error that needs a message of about 256 GiB. Not covered: the application's copies across the boundary (UniFFI lifting of `Vec<u8>`/`String`, `ChatEntry.text`), Kotlin-generated classes (H-14), `hmac`/`hkdf`/`sha2` state (H-9), stack copies, physical memory. |
| **A-3.4** | Generated-Kotlin plaintext stringification (ARCIUM-KOTLIN-PLAINTEXT-STRINGIFICATION-HARDENING-005): the UniFFI-generated Kotlin records that carry message plaintext printed it from `toString` and string templates (H-14). A-3 itself stays PARTIAL (H-9 and others below); A-3.1…A-3.3 are unchanged by this stage. | **FIXED — merged** in PR #108 (merge commit `5d61d5a740d3fd1ce4137020fae68c1a1bf37486`) — verified at code commit `a349966` (later commits in the PR changed only documentation) | **Observed before** (Kotlin generated from `main` @ `a96d72b` by `uniffi-bindgen` 0.28.3 through the bridge action's steps, compiled with Kotlin 2.0.21 and run on the JVM): the records are `data class`es, whose generated `toString` prints every property — `ChatEntry.text` (`String`) verbatim, `IncomingMessage.plaintext` and `ReceivedText.text` (`ByteArray`) as their decimal bytes (`Arrays.toString`); `ReceiveResult.Accepted`/`Duplicate`, `Conversation.last` and lists of these printed the same transitively. A bare `ByteArray.toString()` printed only `[B@…`. `OutgoingMessage.wire` is ciphertext. **Change:** the three fields use UniFFI custom types `PlaintextBytes`/`PlaintextText` (`crates/mobile-ffi/src/plaintext.rs:12, 16, 18-19`; fields `messaging_api.rs:114`, `network.rs:67`, `network/chat.rs:107`), mapped by `crates/mobile-ffi/uniffi.toml:6, 11` to Kotlin value classes of the same names whose `toString` is `"<redacted>"` (`android/app/src/main/kotlin/com/arcium/messenger/ffi/Plaintext.kt:17-24`); equality and hashing are the wrapped value's, and the application reads `.bytes`/`.value`. No generated file is edited or committed. UniFFI symbols (93) and all 44 generated method/constructor signatures are unchanged; the Kotlin types of those three fields change, and their call sites are updated. **Fail-closed:** the bridge action (`.github/actions/uniffi-android-bridge/action.yml:126`) runs `check_generated_plaintext.py`, which requires every generated constructor property of type `kotlin.String`, `kotlin.ByteArray` or `Plaintext*` to match `generated-string-fields.txt` exactly (28 fields, 3 of them message plaintext), the custom types to be imported rather than typealiased, and every property to be parsed; it then proves on mutated copies of the real file that it rejects a plaintext field back to a builtin type, typealiased custom types, a new unclassified `String` field and a changed class header. Tests: `GeneratedRecordStringificationTest` (JVM, generated classes built directly; `android/app/src/test/.../ffi/`), `PlaintextStringificationInstrumentationTest` (device, values a real send and receive return; `android/app/src/androidTest/.../ffi/`) — the canary appears in no textual, decimal, `contentToString` or hex form, and ids/state still do. **Limits:** covers accidental formatting of the generated records only; code that reads `.value`/`.bytes` and logs it, method parameters and return values (not formatted as records), Kotlin/Java strings and byte arrays in memory, and UI memory are not covered. No production `Log.*`, `Timber`, `println` or `System.out` call exists in `android/app/src/main` or `src/debug`, so no log leak was observed before either. |
| **A-3.5** | Upstream-supported partial hardening of third-party secret state (ARCIUM-H9-UPSTREAM-MEMORY-HARDENING-A3.5): `hmac 0.13.0` and `sha2 0.11.0` enable their `zeroize` features; `hkdf 0.13.0` has no `zeroize` feature of its own and benefits transitively through its HMAC context's feature-enabled SHA state and digest block buffer. The storage KDFs now hold and wipe the HKDF pseudorandom key. **Partial:** H-9 becomes PARTIALLY_FIXED, not FIXED. A-3 itself stays PARTIAL (H-9 residuals and others below); A-3.1…A-3.4 are unchanged by this stage. | **FIXED — merged** in PR #110 (merge commit `f72043e4c92ccee54e308709091139871bef6359`) — verified at code commit `1fe320c` (later commits in the PR, up to its final HEAD `cb71e9e`, changed only this file) | **Graph** (`cargo metadata` on the A-3.5 tested tree; at that time the root lockfile was untracked, see H-10 and A-3.7): `hmac 0.13.0` (feature `zeroize`), `hkdf 0.13.0` (no features), `sha2 0.11.0` (`zeroize`, `alloc`, `default`, `oid`) over `digest 0.11.3` (`zeroize`), `block-buffer 0.12.1` (`zeroize`), `crypto-common 0.2.2`, `hybrid-array 0.4.15`, `zeroize 1.9.0`; declared at `Cargo.toml:20-22`. At `31f7915` it was `hmac 0.12.1`, `hkdf 0.12.4`, `sha2 0.10.9`, `digest 0.10.7`, none with `zeroize`. Direct users: `core-crypto` (all three), `core-storage` (`hkdf`, `sha2`), `core-protocol` and `mobile-ffi` (`sha2`). **Arcium-owned change:** the HMAC key constructor moved to `KeyInit::new_from_slice`; `hmac_tag` (`crates/core-crypto/src/ratchet.rs:416-421`) borrows the `CtOutput` until it is copied into the wiping destination and does not call `into_bytes`, which takes `&self` in `digest 0.11` and would clone the tag (`digest-0.11.3/src/mac.rs:207-209`). Before A-3.5, this Arcium path already explicitly wiped the caller-owned output after copying it; the new path preserves that protection through `CtOutput`'s drop cleanup and avoids the ordinary clone the new API would make; the three storage KDFs take the HKDF pseudorandom key from `extract` and wipe it (`KeyMaterial::hkdf`, `crates/core-storage/src/lib.rs:298-302`) where `Hkdf::new` dropped it unwiped. The existing `extract` + wipe in `kdf_rk`, `derive_root` and `combine_secrets` is kept. No `unsafe`, no custom or copied crypto, no fork or patch. **Cleanup provided by the upgraded dependency graph** (drop cleanup in the resolved versions, sources read; new in A-3.5 are the owned `Sha256` state cleanup, the `BlockBuffer` cleanup and the cleanup of the bytes owned by `CtOutput` in the new API — together with the Arcium-owned changes above, the avoided `into_bytes(&self)` clone and the explicit storage PRK wipe; the caller-owned output buffer of `hmac_tag` was already explicitly wiped before A-3.5): the `Sha256` hasher and `Sha256VarCore` state (`sha2-0.11.0/src/block_api.rs:89-101`, only with `sha2/zeroize`), the `BlockBuffer` (`block-buffer-0.12.1/src/lib.rs:424-442`) and the bytes owned by HMAC's `CtOutput` (`digest-0.11.3/src/mac.rs:241-253`), both via `digest/zeroize`. The owned inner and outer SHA state and block buffer of a keyed `Hmac<Sha256>`, including those fields in each HMAC context cloned by HKDF expand, wipe through field drop glue (`Hmac` has no `ZeroizeOnDrop` of its own). HKDF's ordinary `T(n)`, `output` and `prev` locals are not covered. Each direct `Sha256` has the same state/buffer cleanup; `record_digest` hashes the session checkpoint record, which holds ratchet secrets. `hmac/zeroize` alone does not wipe the hash state: it reaches only `digest`. **Bytes unchanged:** golden outputs captured from the production functions at `31f7915` before the change and pinned in `ratchet/golden.rs`, `x3dh/golden.rs` (with and without an OPK), `hybrid/golden.rs`, `core-storage/src/golden.rs` (subkey, key-name hash, key-name encryption subkey) and `durable/golden.rs` (`record_digest`, lengths around the block boundary); each also equals an independent recomputation with Python's `hmac`/`hashlib` (run once in the session, the script is not committed); RFC 4231, RFC 5869 and FIPS 180-4 vectors (`hash_contract.rs`); the earlier fixtures of previous implementations (a ratchet conversation with skipped keys and a DH step, checkpoints, the legacy databases of `legacy_upgrade`) still pass. **Storage:** a database written by the base commit with a fixed key (10 values, several namespaces) was opened by this tree — file bytes unchanged by the read, every value and namespace listing identical — then written to, and the base build read the result (RUNTIME_VERIFIED, scratch harness, not committed). **Pins:** `sha256_hasher_is_wiped_on_drop`, `keyed_hmac_parts_and_its_tag_are_wiped_on_drop` (compile only with the features), `the_hkdf_key_is_always_wiped_and_the_hmac_tag_is_never_copied` and `the_hkdf_key_is_always_wiped` (source text: spelled forms only), `tests/feature_graph.rs` (`cargo tree --offline`: the features and the lines per crate). Temporary controls: no `hmac/zeroize` — caught by `feature_graph` only (the type pins cannot see it, because `sha2/zeroize` enables the same `digest` feature); no `sha2/zeroize` — caught by the type pins and `feature_graph`; `Hkdf::new` restored, `into_bytes` added — caught by the source guards; a clone spelled `as_bytes().clone()` — **not caught**; a changed HKDF info, salt or HMAC tag — caught by the goldens. **Limits:** cleanup covers the named hash-state, buffer and `CtOutput` owners, not every secret-derived value; H-9 lists the remaining ordinary locals. Source-visible absence of cleanup does not establish physical recoverability after return. Green tests and a successful build do not show that memory is erased on a device. The old `hmac 0.12.1`, `hkdf 0.12.4` and `sha2 0.10.9` remain in the graph for third-party consumers (see H-9). *(Note 2026-11-24: `sha2` is 0.11.1 since PR #262, the cleanup cited above is unchanged in it, and `hkdf 0.12.4` has left the graph; see "Update 2026-11-24: arti 0.48 in core-transport". Status unchanged.)* |
| **A-3.6** | Hand-written Kotlin draft stringification (ARCIUM-H15-KOTLIN-DRAFT-STRINGIFICATION-HARDENING-A3.6): `ChatState`, a hand-written Kotlin `data class`, printed the user's unsent draft (`input: String`) from its generated `toString` and string templates (H-15). A-3 itself stays PARTIAL (H-9 residuals and others below); A-3.1…A-3.5 are unchanged by this stage. | **FIXED — merged** in PR #112 (merge commit `62fbf550f0973b77caf7303385a0a6e7a1ee398c`) — verified at code commit `43f196f` (the later commit in the PR, its final HEAD `e530ae9`, changed only this file) | **Observed before** (`main` @ `5cf2770`: the `ChatState` source text with the Kotlin that `uniffi-bindgen` 0.28.3 generates from that commit, compiled with Kotlin 2.0.21 and run on the JVM; RUNTIME_VERIFIED): `ChatState(input = canary).toString()` and `"$state"` both printed `input=<canary>`. **Change:** `ChatState` stays a `data class` and overrides `toString` to print `input=<redacted>` and the other fields as before (`android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:17-35`, override `:32-34`); a field added later is not printed until it is added there. `copy`, `equals`, `hashCode`, `componentN`, the `StateFlow` updates and the screen's reads of `input` are unchanged. The marker matches `Plaintext.kt`'s but is written out, because that constant is private to the `ffi` file and this stage does not change it. **Test:** `ChatStateStringificationTest` (JVM, `android/app/src/test/.../ui/chat/`): for an ASCII draft and a Unicode draft with a newline and a tab, the draft appears in no textual, byte, hex, per-line or escaped form in `toString`, `"$state"` or a list of states; empty and non-empty drafts render identically, so the length does not show; the other fields still appear; a state holding a `ChatEntry` and a `Conversation` with message plaintext prints neither the draft nor the plaintext (H-14 holds); copy, equality, hashing and destructuring behave as before. Run locally on the JVM against the generated Kotlin (5 tests, 0 failed; `GeneratedRecordStringificationTest` 4, 0 failed) and in CI by Android CI's `testDebugUnitTest`. Temporary controls (not committed): the override removed, `input` printed in it, the check reduced to `"$state"` with `input` printed, the draft's length printed, its last line printed — each caught by the test; `ChatState` made a plain `class` — caught at compile time. **Limits:** covers accidental formatting of `ChatState` only. The draft is an ordinary Kotlin `String`: nothing wipes it, and code that reads `input` (the screen does) can still log or send it; the Compose text field's own state is not covered. No production `Log.*`, `Timber`, `println` or `System.out` call exists in `android/app/src/main` or `src/debug`, and `ChatState` is read only field by field (`ChatScreen.kt`), so no leak was observed before either. `AddContactState` (`ui/contacts/AddContactViewModel.kt:17`) also has a generated `toString` over typed text — the pasted contact card and the contact's name, not message plaintext — and is recorded here, not changed. |
| **A-3.7** | Reproducible root Rust dependency graph (ARCIUM-H10-REPRODUCIBLE-RUST-DEPENDENCY-GRAPH-A3.7): the root workspace's `Cargo.lock` was git-ignored, so every CI run resolved the graph afresh (H-10). A-3 itself stays PARTIAL; A-3.1…A-3.6 are unchanged by this stage. | **FIXED — merged** in PR #114 (merge commit `8565875aec7809757e90da1ec95aab68272669de`) — verified at commits `3b1065c` and `635f3d0` (the later commits in the PR, up to its final HEAD `e266e29`, changed only this file) | **Observed before** (`main` @ `1028182`): `.gitignore` ignored `Cargo.lock` and none was tracked; Arcium CI ran `cargo test`/`clippy`/`audit` without a lockfile, and the UniFFI bridge action and the native artifact baseline ran `cargo generate-lockfile` before their `--locked` builds, locking a graph made during the run. A fresh resolution on 2026-10-04 differed from the one tested for A-3.5 on 2026-09-30 in `cc`, `lazy_static`, `libc`, `mio` and `tokio` (patch releases; no security-critical crate). **Policy:** the workspace builds an Android native library (`mobile-ffi`, cdylib/staticlib) and a relay binary; no crate is published and no workflow publishes one, so one tracked root lockfile is the conventional Cargo choice. **Change:** the root `Cargo.lock` is tracked (`.gitignore:2-6` keeps every other lockfile ignored); it is `cargo generate-lockfile` on the base manifests with nothing edited (502 packages, identical names, versions, features and dependency edges to the fresh base resolution). Arcium CI runs `cargo test`/`clippy` with `--locked`, `cargo audit --file Cargo.lock`, and a final step that fails if `Cargo.lock` is untracked or was rewritten (`.github/workflows/arcium-ci.yml:26-39`); the bridge action requires the tracked file, builds `--locked` and fails if it changed (`.github/actions/uniffi-android-bridge/action.yml:59-62, 116, 152, 159`); the native artifact baseline requires it and builds `--locked` (`native-artifact-baseline.yml:56-58, 125, 185`); the host relay and peer builds of the instrumentation and two-device workflows use `--locked`; the native bridge, instrumentation and two-device workflows also run when only `Cargo.lock` changes (their path filters list it next to `Cargo.toml`). The bindgen helper's `cargo generate-lockfile --manifest-path "${HELPER_DIR}/Cargo.toml"` (`action.yml:94`, `native-artifact-baseline.yml:103`) locks a scratch crate whose only dependency is `uniffi` at the version read from the root lock; it is not part of the root graph. `arcium-psi` is a separate workspace and keeps its own (ignored) lockfile. **Graph:** `hmac 0.13.0` (`zeroize`), `hkdf 0.13.0`, `sha2 0.11.0` (`alloc`, `default`, `oid`, `zeroize`), `digest 0.11.3` (`zeroize`), `block-buffer 0.12.1` (`zeroize`), `zeroize 1.9.0`, with the old 0.12/0.10 lines beside them — the A-3.5 basis. **Verified** (cargo 1.94.1): a fresh clone of the commit has the tracked file; `cargo test --workspace --locked` (including the A-3.5 golden, `hash_contract` and `feature_graph` tests and the storage fixtures) and `cargo clippy --workspace --locked -- -D warnings` pass and leave it unchanged; with a manifest requirement changed or the file removed, `--locked` fails; a different committed lock decides the versions built (`tokio 1.53.1` instead of the newest compatible `1.53.2`); `cargo audit` 0.22.2 scans this file (502 packages) and exits 0 with four `unmaintained` warnings — `bincode` 1.3.3 and 2.0.1, `paste`, `ring` 0.16 — under the two advisories `.cargo/audit.toml` already ignores. Temporary controls (not committed): the lockfile untracked again — caught (`--locked` cannot create it; the tracked check fails); a root `cargo generate-lockfile` restored after the registry moved — caught by the rewrite check (with no newer releases it leaves the file unchanged); a root command without `--locked` on a stale manifest — caught by the rewrite check; an `hmac` checksum edited in the lock, or an `hmac` requirement the lock cannot satisfy — `--locked` fails. **Limits:** pins the root Rust dependency graph only. The Rust toolchain (`stable`), `cargo-audit`, the GitHub actions, the NDK and the npm/Gradle graphs are not pinned by this; builds are not claimed to be bit-for-bit reproducible. A dependency update is now an explicit `Cargo.lock` diff and needs its own review. |

---

## H-series: memory-hygiene follow-ups (H-1, H-3, H-4, H-5 closed by A-3.1, H-11, H-12 by A-3.2, H-13 by A-3.3 and H-14 by A-3.4, merged; H-9 partially fixed by A-3.5, merged; H-15 by A-3.6, merged; H-10 by A-3.7, merged; the rest recorded, not fixed)

Surfaced while reviewing A-3 and while reconciling this file. Rows H-1, H-3, H-4 and H-5
describe the state of `main` @ `087b9c8` and are closed by A-3.1 (see that row), merged in PR #105
(`6266c0b`). Rows H-11 and H-12 are closed by A-3.2, merged in PR #106
(`e5331ed`). Row H-13 is closed by A-3.3, merged in PR #107 (`a96d72b`). Row H-14 is closed by
A-3.4, merged in PR #108 (`5d61d5a`). Row H-9 is **partially** fixed by A-3.5, merged in PR #110 (`f72043e`); its residuals stay open (see that row). Row H-15 is closed by A-3.6, merged in PR #112 (`62fbf55`). Row H-10 is closed by A-3.7, merged in PR #114 (`8565875`).
The other rows are **recorded only, and none of them is claimed fixed**. Severity is the reviewer's estimate;
each needs a local attacker who can later read process memory (a core dump, swapped pages,
a memory-disclosure bug). Labels: `SV` SOURCE_VERIFIED, `INF` INFERRED, `NV` NOT_VERIFIED.

| ID | Sev | Item | Anchor (`main` @ `087b9c8`) | Label |
|----|-----|------|-----------------------------|-------|
| **H-1** | LOW · **FIXED — merged (A-3.1, PR #105)** | `core-storage` subkeys are plain `[u8; 32]` wiped by a manual `zeroize()` call that an early `?` or a panic skips: `decrypt_key_name` (`?` at `:344`, wipe at `:345`), `encrypt` (`?` at `:369`, wipe at `:374`), `decrypt` (`?` at `:393`, wipe at `:395`). `subkey` and `key_name_encryption_subkey` return plain arrays (`:310-315`, `:349-354`). The master key itself is wiped in `Drop` (`:400-403`). | `crates/core-storage/src/lib.rs` | SV |
| **H-2** | LOW | `RescueCipher` keeps its key in a plain `[u8; 32]` with no `Drop`, and `from_shared_secret` copies it from the caller's array. This is the M-3 stub (`CLAUDE.md`, «Постоянные ограничения»); the real cipher would need its own review, and this row does not authorize replacing it. *(Note 2026-12-09: the same stub uses 12 of its 16 nonce bytes: R-42 in "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48".)* | `crates/core-crypto/src/rescue.rs:21-27` | SV |
| **H-3** | LOW · **FIXED — merged (A-3.1, PR #105)** | `AliceSession` derives `Debug` and holds `root_key: Zeroizing<[u8; 32]>`; `Zeroizing` derives `Debug` and prints its contents (zeroize 1.9.0 `src/lib.rs:602`), so formatting an `AliceSession` with `{:?}` prints the root key. No call that formats it was found in `mobile-ffi` or `x3dh.rs` (latent, not exploited). `BobSession` has no `Debug`. | `crates/core-crypto/src/x3dh.rs:103-106` | SV |
| **H-4** | LOW · **FIXED — merged (A-3.1, PR #105)** | `ArciumCore::new` wraps the caller's `Vec` in `Zeroizing`, but copies the key into a plain local `[u8; 32]` (`try_into`) and passes that array by value to `EncryptedStore::open`; the local is not wiped. | `crates/mobile-ffi/src/lib.rs:570-574`, `crates/core-storage/src/lib.rs:65` | SV |
| **H-5** | LOW · **FIXED — merged (A-3.1, PR #105)** | `StagedTransition<T>` wipes the ratchet and the record when dropped without commit, but `output: T` is not wrapped: for a staged receive, `T` is the decrypted plaintext as a plain `Vec<u8>`, so the plaintext of an abandoned transition is not wiped. | `crates/core-protocol/src/durable.rs:522-529, 723` | SV |
| **H-6** | LOW | The skipped-key store is an `IndexMap` of `Zeroizing` keys; `swap_remove`, `shift_remove_index` and growth move entries bitwise, so stale copies can remain in spare capacity or in a freed buffer. | `crates/core-crypto/src/ratchet.rs:108, 233, 342` | INF (from `indexmap`'s design; not observed) |
| **H-7** | LOW | Moves of secret arrays and `StaticSecret::from(*bytes)` copy the secret onto the stack (`x25519` takes the array by value); the source array is then wiped, the stack copy is not. | `crates/core-crypto/src/ratchet/checkpoint.rs:324`, `crates/core-crypto/src/hybrid.rs:120`, `crates/mobile-ffi/src/lib.rs:377, 387, 610` | SV (copy sites); INF (that the stack copies persist) |
| **H-8** | INFO | Wipes run on drop and on unwinding only. `abort`, `SIGKILL`, `mem::forget`, swap and core dumps are outside them. Root `Cargo.toml:28-32` (`[profile.release]`) sets no `panic` key, so the default (unwind) applies. Not checked: that the Android release `.so` retains `zeroize`'s volatile writes, and the memory of a real device. | root `Cargo.toml:28-32` | SV (profile); **NV** (release-`.so` behaviour, device memory — would need disassembly and memory forensics) |
| **H-9** | LOW · **PARTIALLY_FIXED** (A-3.5, merged in PR #110 (`f72043e`)) | Secret-derived state inside `hmac`, `hkdf` and `sha2`. **Before A-3.5** (`hmac 0.12.1`, `hkdf 0.12.4`, `sha2 0.10.9`) these crates provided no internal zeroization or drop cleanup. Arcium's `hmac_tag` already explicitly wiped its caller-owned output after copying it. **After A-3.5** (`hmac 0.13.0` and `sha2 0.11.0` with `zeroize`; `hkdf 0.13.0` benefits transitively and has no `zeroize` feature of its own; exact graph in A-3.5) the owned SHA state, block buffer and `CtOutput`-owned HMAC tag bytes wipe on drop, and Arcium explicitly wipes the caller-owned PRK returned by `Hkdf::extract` at every audited Arcium extract call site (`kdf_rk`, `derive_root`, `combine_secrets` and, new in A-3.5, the three storage KDF derivations). This covers that returned PRK buffer only: not internal HMAC/HKDF state, not other PRK-derived copies, not moved-from locations, and not HKDF's `T(n)`, `prev` and `output` locals (residuals below). **Source-visible residuals (SV, audited stock versions):** ordinary locals without cleanup: the normalised key block and its `⊕ ipad` / `⊕ opad` variants (`hmac-0.13.0/src/utils.rs:9-32`, `block_api.rs:53-69`); the inner digest `hash` in `finalize_fixed_core` (`block_api.rs:81-90`); the ordinary `CtOutWrapper::full_res` digest copy, copied into the final output without local cleanup (`digest-0.11.3/src/block_api/ct_variable.rs:103-116`); HKDF's `T(n)` blocks, `prev` and `output` in `expand_multi_info` (`hkdf-0.13.0/src/lib.rs:135-162`); compression message schedules and working locals in software/hardware backends (e.g. `sha2-0.11.0/src/sha256/soft/unroll.rs:46`, `x86_sha.rs:46`, `aarch64_sha2.rs:13`). Each HKDF expand HMAC context clone has cleanup of its owned SHA state and block buffer, not of these ordinary output locals. **Inferred persistence (INF):** moved-from stack slots, register spills and stale stack copies may retain material, including `Output` moved through `Mac::finalize` (`digest-0.11.3/src/mac.rs:97-99`) and out of `Hkdf::extract` (`hkdf-0.13.0/src/lib.rs:61-65, 117-121`). Arcium wipes the returned PRK owner; persistence in other locations after return is inferred, not observed. Source-visible absence of cleanup does not prove physical recoverability. **Not verified (NV):** actual post-operation Android/device memory contents, compiler/register erasure and physical RAM behaviour. Also: `hkdf` has no `zeroize` feature of its own and relies on `hmac`/`sha2` features Cargo unifies, and `hmac/zeroize` alone reaches only `digest`, so the hash-state wipe depends on `sha2/zeroize` (pinned by `feature_graph` and `hash_contract`, see A-3.5); before A-3.7 the untracked root lockfile allowed a fresh compatible resolution — patch releases within the declared semver ranges and changes to transitive versions — so the exact audited implementation source was not permanently pinned (H-10); since A-3.7 the root `Cargo.lock` is tracked, root CI and native builds use it with `--locked`, and a dependency-version change needs an explicit reviewed lockfile diff. This does not pin the toolchain or compiler, nor what a future dependency release would contain. **Old lines still in the graph, for other consumers:** `hmac 0.12.1` (`hkdf 0.12.4`, `rfc6979`, `tor-proto`), `hkdf 0.12.4` (`tor-proto`) and `sha2 0.10.9` (`ed25519-dalek`, `p256`/`p384`/`p521`, `rsa`, `ssh-encoding`, `ssh-key`, `tor-llcrypto`), with no `zeroize` feature. They are not among the audited call sites, but `ed25519-dalek` expands the Ed25519 signing key with `sha2` 0.10's `Sha512` (`ed25519-dalek-2.2.0/src/signing.rs:23, 318`), and Arcium generates that key (`crates/mobile-ffi/src/lib.rs:207`): recorded, not fixed. **Standalone production `Sha256` uses:** only `record_digest` (`core-protocol/src/durable.rs:309`) hashes secret-bearing input (the session checkpoint record) — its hasher is now wiped; the others hash public or non-key data (`spk_id`, `local_session_handle`, `message_id`, the handshake dedup key, the contact-card fingerprint, `hash_contact` over a phone number) and their outputs are intentionally kept. The stock upstream versions audited here leave the listed residuals. Complete safe-Rust source-level remediation has not been established and has not been proven impossible (**UNCERTAIN**); further work requires a separate owner-scoped investigation, with no technical solution selected here. See F-8. *(Note 2026-11-24: `sha2` is 0.11.1 since PR #262, two of the three `sha2` backend lines cited above moved, and the consumers of the old lines changed; see "Update 2026-11-24: arti 0.48 in core-transport". Status unchanged.)* *(Note 2026-12-05: since PR #286 `ed25519-dalek` is 3.0.0 and expands the signing key with `sha2` 0.11.1, whose hash state wipes on drop; the sentence on `sha2` 0.10's `Sha512` is stale and the residual is narrowed to ordinary locals; see "Update 2026-12-05: RUSTSEC-2026-0620, dalek 3 and arti 0.49". Status unchanged.)* | `Cargo.toml:20-22`; `crates/core-crypto/src/ratchet.rs:388-421`, `x3dh.rs:200-223`, `hybrid.rs:158-188`; `crates/core-storage/src/lib.rs:298-302` | SV (named owner cleanup and source-visible ordinary locals without cleanup in the resolved versions); INF (persistence of moved-from stack/register copies); RUNTIME_VERIFIED (byte compatibility, see A-3.5); NV (post-operation device memory, compiler/register erasure and physical RAM behaviour) |
| **H-10** | LOW (supply chain) · **FIXED — merged (A-3.7, PR #114)** | **Before A-3.7:** `Cargo.lock` was git-ignored (`.gitignore:2`), so the repository did not pin the versions of `hmac`, `hkdf`, `sha2`, `zeroize` or anything else; each CI run resolved afresh, and `cargo audit` audited whatever was resolved then. Any statement about a third-party crate version in this file is about the versions named in the evidence basis, not about what the repository guarantees. A-3.5's `tests/feature_graph.rs` validates the resolved build's dependency lines and features, not future upstream implementation semantics. The direct declarations `hmac = "0.13"`, `hkdf = "0.13"` and `sha2 = "0.11"` permit compatible patch releases within those semver ranges, not arbitrary new direct minor/major lines; transitive dependency versions may also change. The exact audited implementation source was therefore not permanently pinned. **After A-3.7** (see that row): the root `Cargo.lock` is tracked, every root CI and native build uses it with `--locked`, `cargo audit` reads it, and a rewritten or untracked lockfile fails CI; a dependency change is a reviewed `Cargo.lock` diff. The toolchain, `cargo-audit`, actions and non-Rust graphs are not pinned by it. | `.gitignore:2-6`; `Cargo.lock`; `.github/workflows/arcium-ci.yml:26-39` | SV; RUNTIME_VERIFIED (local, see A-3.7) |
| **H-11** | LOW · **FIXED — merged (A-3.2, PR #106)** | Recorded during A-3.1, not fixed: several types derive `Debug` over plaintext, so formatting them prints message text — `core_protocol::messaging::IncomingMessage` (`Zeroizing<Vec<u8>>`, whose `Debug` prints its contents), the FFI `IncomingMessage` and `ReceivedText` (plain `Vec<u8>`), and `Payload::Text`. No call that formats them was looked for beyond the A-3.1 scope. | `crates/core-protocol/src/messaging/types.rs:48`, `crates/mobile-ffi/src/messaging_api.rs:111`, `crates/mobile-ffi/src/network.rs:63`, `crates/mobile-ffi/src/network/wire.rs:89` | SV (derives); NV (whether any is formatted) |
| **H-12** | LOW · **FIXED — merged (A-3.2, PR #106)** | Recorded during A-3.1, not fixed: `DoubleRatchet::decrypt` returns the plaintext as a plain `Vec<u8>` to its caller (`crates/core-crypto/src/ratchet.rs:205`); the durable layer wraps it at once, but any other caller owns an unwiped buffer. | `crates/core-crypto/src/ratchet.rs:205-222` | SV |
| **H-13** | LOW · **FIXED — merged (A-3.3, PR #107)** | Recorded during A-3.2, not fixed: the outgoing text passes through ordinary `Vec<u8>` owners before `send_message` wraps it on entry — `Payload::Text(text).encode().to_vec()` in `send_text`, and `e.text.to_vec()` when a queued chat text is re-sent from `refresh`. The windows are short and hold no fallible step of their own, but they are ordinary owners of application plaintext. | `crates/mobile-ffi/src/network.rs:227`, `crates/mobile-ffi/src/network/chat.rs:828` | SV |
| **H-14** | LOW · **FIXED — merged (A-3.4, PR #108)** | Recorded during A-3.2; confirmed on the generated Kotlin (see A-3.4): the records UniFFI generates are `data class`es whose `toString` prints every property — `ChatEntry.text` (`String`) verbatim, `IncomingMessage.plaintext` and `ReceivedText.text` (`ByteArray`) as decimal bytes — and `ReceiveResult`, `Conversation` and lists that hold them print it too. No `Log.*`, `Timber`, `println` or `System.out` call exists in `android/app/src/main` or `src/debug`, so nothing formatted them: a type-level exposure, not an observed log leak. | `android/app/build/generated/rustBridge/kotlin/uniffi/arcium_core/arcium_core.kt` (build output, generated at `main` @ `a96d72b`) | RUNTIME_VERIFIED (JVM, Kotlin 2.0.21); Android runtime: see A-3.4 |
| **H-15** | LOW · **FIXED — merged (A-3.6, PR #112)** | Recorded during A-3.4; reproduced on the JVM and fixed by A-3.6 (see that row): `ChatState`, a hand-written Kotlin `data class`, holds the user's unsent draft in `input: String`, so its generated `toString` printed the draft. A-3.6 makes it print `input=<redacted>`; the draft is still an ordinary `String` and is not wiped. It also holds `List<ChatEntry>` and `Conversation`, which A-3.4 made print `<redacted>` for the message text. No `Log.*`, `Timber`, `println` or `System.out` call exists in `android/app/src/main`, so nothing formats it today. Not generated by UniFFI, so outside A-3.4's check. | `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:17-35` | SV; RUNTIME_VERIFIED (JVM, see A-3.6) |

---

## Scope notes (clarifications that are not findings)

**N-1 · Raw `DoubleRatchet` counters versus durable messaging bounds.** The two are
different things, and neither statement should be quoted without the other.

- *Raw ratchet.* `DoubleRatchet` increments its counters with an unchecked `+= 1`:
  `self.ns += 1` (`crates/core-crypto/src/ratchet.rs:192`) and `self.nr += 1` (`:255`,
  `:302`). The workspace sets no `overflow-checks` (`Cargo.toml:28-32`), so in a release
  build the counter wraps and in a debug build it panics. The raw type therefore has no
  bound of its own near `u32::MAX`.
- *Durable bound.* The durable path refuses states past the limit instead of persisting
  them: `check_state` (`crates/core-crypto/src/ratchet/checkpoint.rs:150-191`) returns
  `CounterExhausted` for `ns == u32::MAX` (`:184`) and for `nr > MAX_RESUMABLE_NR`
  (`:187`, `MAX_RESUMABLE_NR = u32::MAX - MAX_SKIP - 1`, `:115`), on encode and decode
  (doc `:64-80`). A receive that would move `nr` past the bound still succeeds inside the
  ratchet; it is the checkpoint of the resulting state that is refused, so a durable session
  rejects that transition rather than persisting it.
- *What is not established.* That every path which holds a `DoubleRatchet` goes through the
  durable layer (tests build raw ratchets directly, e.g. `core-protocol/src/checkpoint.rs:309`),
  and that a message that overflows a raw ratchet before authentication is harmless in a
  debug build — the checkpoint module's own doc says such a header could panic one
  (`crates/core-crypto/src/ratchet/checkpoint.rs:70-73`). This note records the distinction; it does not open or close a
  finding.

**N-2 · What the reviews may and may not do with this file.** `arcium-security-review` and
`engineering-code-review` are separate procedures and stay separate: this file is input to
the first as leads and as the record of accepted residuals, and it is never a substitute
for reading the diff. A documentation review of this file checks that the rows agree with
the source at the cited SHA; it is not evidence that the implementation is secure.

---

## Non-F-series items (surfaced during recent work)

| ID | Description | Status | Evidence (`main` @ `087b9c8`) |
|----|-------------|--------|-------------------------------|
| **X-1** | Identity-persistence silent key-loss (the Kotlin-side consequence of F-9: a `None` on wrong-key/`NotFound` leads onboarding to generate and overwrite a real identity) | **MERGED** *(corrected 2026-09-29; was «FIXED / UNMERGED»)* | PR #48 merged (`98ad3a2`). `ArciumCore.kt:309` now has a real `openEncryptedDb`; `ArciumApp.kt:20` calls it with the master key from `security/MasterKeyProvider.kt`. Read statically; the startup flow was not exercised here (the emulator manual test the old row waited for is not evidenced in this snapshot), and the Rust-side gap of F-9 is unchanged. **Cross-ref (F-9, 2026-10-06):** that Rust-side gap is closed by PR #120 (`e0e825c`): read errors no longer become "no identity", identity creation no longer overwrites a stored record, and Android no longer starts onboarding after a failed read. A wrong, lost or replaced master key still reads as "no identity", and onboarding then creates a new identity in a separate row (see F-9, scope). This row's status is unchanged. **Cross-ref (F-9, 2026-11-06):** the Kotlin start-up path no longer creates a new master key for an existing store whose blob is missing, and an unreadable blob blocks start-up instead of crashing (PR #133, `090bb17`; see "Update 2026-11-06: master-key loss at start-up"). This row's status is unchanged. |
| **X-2** | `require_identity()` — a private helper — was exported to Kotlin as callable `requireIdentity(): Identity` because it sat inside a `#[uniffi::export] impl` block | **FIXED / MERGED** | PR #50 (merge `492c5d1`). `require_identity` is defined at `crates/mobile-ffi/src/lib.rs:971`, inside a plain `impl ArciumCore` (`:932`) separate from the exported block (`:563-564`). (The 2026-07-19 row cited `:389-390`; the code has moved.) |
| **X-3** | **Lesson (guidance, not a bug):** `#[uniffi::export]` applies to an entire `impl` block — every method in it is exported regardless of Rust `pub`/private visibility. Private helpers must live in a separate non-exported `impl` block. | **N/A (standing guidance)** | Root cause of X-2. Applies to any future `#[uniffi::export] impl` in `crates/mobile-ffi`. |

---

## Reconciliation 2026-11-06 (`main` @ `7455da8`)

**TARGET_SHA: `7455da8440521a14bbb09baf8d646243a8b5d6c6`** (the merge of PR #130), resolved
from `origin/main` at the start of this pass and re-checked unchanged before it was written.
This pass covers the PRs merged since the last tracker update (PR #121, `620aea7`) and five
historical leads. Every other row keeps the SHA and evidence it cites; this pass did not
re-check them.

### Evidence basis

All commands ran on 2026-11-06 in a disposable clone of TARGET_SHA:

- `cargo test --workspace --locked`: exit 0. 443 passed, 0 failed, 3 ignored:
  - core-crypto: 105 unit tests and 2 `feature_graph` tests;
  - core-protocol: 117 unit tests and 4 doctests;
  - core-storage: 43 (+2 ignored);
  - core-transport: 5 (+1 ignored);
  - mobile-ffi (`arcium_core`): 150;
  - relay: 17.
- `cargo audit --file Cargo.lock` (cargo-audit 0.22.2, advisory-db `26fd2d43` of
  2026-11-05, 1409 advisories, 502 crates): exit 0, 0 vulnerabilities, 6 allowed warnings.
- Five temporary probe tests, run and then removed again. They are not part of the test suite:
  - three in core-storage, for D-009;
  - two in mobile-ffi, for D-007.
- One bounded run of the ignored test `new_fails_gracefully_without_tor` (D-008).
- A shell reproduction of the license pipeline (D-011).
- A Python re-computation of `hash_contact` (D-010).

Each item below states its exact command or outcome. The evidence labels are those of
`CLAUDE.md`.

The exact probe code, the commands to re-run every reproduction and their full output
are kept in [`RECONCILIATION-2026-11-06-PROBES.md`](./RECONCILIATION-2026-11-06-PROBES.md).
That file is documentation: nothing in it is compiled or run by `cargo test` or CI.

### Merged since the last tracker update

| PR | Merge | What changed (source read at the merge) | Tracker implication |
|----|-------|------------------------------------------|---------------------|
| #122 | `88e6957` | `Cargo.lock` only: rustls 0.23.45 → 0.23.46, plus one `tempfile` edge, `getrandom` 0.4.3 → 0.3.4 (`git diff 88e6957^1 88e6957`). | None for any row. The advisory IDs RUSTSEC-2026-0346…0349 come from the PR title; this pass did not look them up. The local `cargo audit` above reports no vulnerability at TARGET_SHA (RUNTIME_VERIFIED). |
| #125 | `2e09986` | `Cargo.lock`: ctutils 0.4.4, rustls-webpki 0.103.16, zstd 0.14.3, zstd-safe 8.2.0, zstd-sys 2.1.2. `.cargo/audit.toml` adds an ignore for RUSTSEC-2026-0387 (crypto-bigint 0.5.5), valid only together with the guard `.github/scripts/check_rustsec_2026_0387.py`. `arcium-ci.yml:48-51` runs the guard's self-test, then the guard, before `cargo audit` (`:54-58`). | None for an F/A/H row. The new ignore is a supply-chain residual alongside the two in `CLAUDE.md`. The guard's own result on TARGET_SHA was not run in this pass: it is a CI step (NOT_VERIFIED here). |
| #127 | `a075240` | Delivery consistency, recorded as **X-4** below. | New row X-4. |
| #123, #124, #128, #129, #130 | — | `.claude/` (hooks, QC, skills, agents, commands, settings), `CLAUDE.md`, a QC test-scope script and job in `arcium-ci.yml`, `docs/QC-V1-OPERATIONS.md` (`git diff --name-only` of each merge). | None. Agent tooling only; no runtime code changes. |

### Historical leads D-007 … D-011

These leads come from the `continuity` branch (`decisions.md`, recorded 2026-10-19 at
`fb9cf32`). That record is not stored on `main`. Here it was used as a lead only: each item
below was re-derived at TARGET_SHA. None of them is a new vulnerability class. Three refine
the stated scope of existing rows (F-9, F-10, F-15), and two are recorded here for the
first time.

**D-007 · Missing `master_key.blob` with an existing database → new identity.** Home:
**F-9 scope (unresolved residual)**. F-9's status is unchanged.
- *Source (SOURCE_VERIFIED).*
  - `MasterKeyProvider.getOrCreateMasterKey`
    (`android/app/src/main/kotlin/com/arcium/messenger/security/MasterKeyProvider.kt:42-68`)
    decides between unwrap and create only on `blobFile.exists()` (`:45`). It never looks at
    `arcium.db`.
  - `ArciumApp.onCreate` opens `arcium.db` with whatever key it gets (`ArciumApp.kt:18-20`).
  - Records are found under a master-key-derived name (`storage_key`,
    `crates/core-storage/src/lib.rs:330`; `get_row` `:450`). So under another key the
    identity read is `NotFound`, which `identity_from_record` maps to `Ok(None)`
    (`crates/mobile-ffi/src/lib.rs:243-246`).
  - `IdentityRepository.load` turns that into `Absent`
    (`android/.../data/IdentityRepository.kt:31-32`). `IdentityGate` routes `Absent` to
    onboarding (`ui/navigation/IdentityGate.kt:58`). Onboarding's `createOrLoadExisting`
    (`data/IdentityRepository.kt:44`, `ui/onboarding/OnboardingViewModel.kt:33`) reaches the
    create-only `save_identity` (`lib.rs:640`). Under the new key that finds no record, so it
    writes a second identity row.
- *The three cases are distinct:*
  1. **Missing blob:** a new random master key is created silently (`:51-58`). That is the
     path above.
  2. **Corrupted blob:** the version and length check (`:97-99`) or the GCM tag
     (`cipher.doFinal`, `:104`) throws. `ArciumApp.onCreate` does not catch it, so startup
     fails visibly (INFERRED from the source; not run on Android). Nothing is created.
  3. **Wrong key:** for example, the Keystore alias is gone and `getOrCreateWrapKey`
     (`:70-87`) generates a new wrap key. The existing blob then fails GCM authentication and
     throws as in case 2 (INFERRED from source). A wrong key that reaches Rust some other way
     behaves like case 1 (INFERRED from the storage lookup above).

  Separately, a corrupted identity *row* under the right key is `IdentityUnreadable`, not
  absence (probe 2 below; the F-9 tests).
- *Runtime (RUNTIME_VERIFIED, Rust level only).* Temporary probe
  `probe_new_master_key_on_existing_db_reads_as_no_identity_and_allows_a_second_identity`
  (mobile-ffi):
  - save an identity under key A, open the same file under key B;
  - `load_identity` → `Ok(None)`, and `save_identity` of a new identity → `Ok`;
  - reopen under key A → the original identity is still present.

  The old identity is orphaned, not deleted. Probe `probe_corrupted_identity_row_is_an_error`:
  a zeroed row under the right key gives `Err(IdentityUnreadable)`. The committed test
  `core_with_wrong_key_fails` (`lib.rs:1108`) passed in the workspace run and pins the
  `Ok(None)` half.
- *Not verified.* The Android path end to end: deleting the blob on a device or emulator
  and observing onboarding. Also cases 2 and 3 at runtime, which need the Android Keystore.
- *Smallest next task.* Task 1 below.

**D-008 · `TorTransport::new` has no bootstrap timeout.** Home: **F-15 scope**. F-15's
status is unchanged.
- *Source (SOURCE_VERIFIED).* `TorTransport::new` awaits
  `TorClient::create_bootstrapped(TorClientConfig::default())` with no timeout
  (`crates/core-transport/src/lib.rs:23-27`). It ignores `_state_dir` (`:23`; F-15(b)) and
  hard-codes `"TODO.onion"` (`:30`). *(Note 2026-11-24: `state_dir` is used since PR #265; see "Update 2026-11-24: Tor connector in core-transport".)*
- *Production caller.* None. *(Note 2026-11-27: `TorTransport::new` still has none, but since PR #275 the app's core calls `TorConnector::bootstrap`, which builds the client through `TorTransport::create` with the same bound, for a relay at an onion address; see "Update 2026-11-27: Tor for onion relays".)*
  - `mobile-ffi` lists `core-transport` as a dependency (`crates/mobile-ffi/Cargo.toml:16`),
    but nothing under `crates/mobile-ffi/src` names `core_transport` or `TorTransport`
    (`grep`, no match).
    *(Note 2026-11-20: no longer a dependency at all, PR #232; see "Update 2026-11-20: core-transport not a mobile-ffi dependency".)*
  - The Kotlin `startTorTransport` throws `NotImplementedError`
    (`android/.../ffi/ArciumCore.kt:263-269`). *(Note 2026-11-28: removed by PR #276; see "Update 2026-11-28: Tor route in Settings and core fixes".)*
  - Today the missing timeout cannot block any shipped path (SOURCE_VERIFIED by the absence
    of callers). *(Note 2026-11-27: since PR #275 the bound applies on a shipped path; see "Update 2026-11-27: Tor for onion relays".)*
- *Runtime (RUNTIME_VERIFIED, cause INFERRED).*
  `timeout 120 cargo test --locked -p core-transport new_fails_gracefully_without_tor -- --ignored`
  printed `has been running for over 60 seconds` and was killed by `timeout` (exit 124). The
  test binary ran about 99 s of the 120 s; the build took 21 s. So the call did not return
  an error within that bound in this sandbox. That the cause is the missing timeout, and not
  this sandbox's network policy, is inferred.
- *Smallest next task.* Task 3 below. It is not urgent while there is no caller.

**D-009 · Storage rollback.** Home: **F-10 scope** and `docs/S2-B2-DURABLE-MESSAGING.md`
§8. F-10's status is unchanged. Three different properties need to be kept apart.
- *Single-record rollback (RUNTIME_VERIFIED).* A row's value is AEAD-encrypted under a
  per-key subkey, with only the key name as AAD (`crates/core-storage/src/lib.rs:406-419`).
  No version or counter is bound into it. Probe `probe_single_record_rollback_is_accepted`:
  - write `session:bob` = v1 and keep the raw row;
  - write v2, then put the old ciphertext back into the same row with plain SQL;
  - `get` → v1, accepted without error.
- *Cross-record substitution is refused (RUNTIME_VERIFIED).* Probe
  `probe_cross_record_swap_is_refused` copies one record's ciphertext into another record's
  row. That read fails with `Decryption`; the untouched record still reads.
- *Whole-file rollback (RUNTIME_VERIFIED).* Probe `probe_whole_file_rollback_is_accepted`:
  - snapshot the file after v1, then write v2 and a new record;
  - copy the snapshot back and reopen;
  - result: v1, and the new record is `NotFound`.

  This is the case F-10 and S2-B2 §8 (`docs/S2-B2-DURABLE-MESSAGING.md:351`, "malicious
  rollback (older database file) — not provided; needs an external authority") already list
  as not covered. The single-record case is a narrower attack: it needs write access to one
  row, not a whole-file restore. It was not spelled out in the F-10 row before.
- *Crash consistency is a separate property.* It is covered by rollback-journal mode,
  `synchronous = EXTRA` and the transaction rules (`crates/core-storage/src/lib.rs:87-122`;
  S2-B2 §§3, 7, 8). None of the probes above concerns it. Passing crash tests says nothing
  about rollback resistance, and the reverse is also true.
- *Not established.* Whether a single-record rollback of a ratchet or outbox record can be
  turned into nonce or key reuse. This pass did not analyse it (NOT_VERIFIED); it belongs to
  the design decision in task 4. No witness or other trust mechanism is selected here.

**D-010 · No phone normalization before `hash_contact`.** Home: **scope note N-3** below.
This is a behaviour and compatibility fact, not a vulnerability.
- *Source (SOURCE_VERIFIED).*
  - `hash_contact` hashes the raw UTF-8 bytes it is given
    (`crates/core-crypto/src/contact_hash.rs:38-41`). The TS twin `hashPhoneWithTruncation`
    does the same (`arcium-psi/tests/src/utils.ts:8-11`).
  - There is no normalization step anywhere in Rust, TS or Kotlin (`grep` for
    `normaliz`/`E.164`, no match in source).
  - The only callers are tests and the TS test harness (`arcium-psi/tests/src/*.ts`). There
    is no production caller in `crates/` or `android/`.
- *Runtime (RUNTIME_VERIFIED).* A Python re-computation reproduces the canonical vector
  `+1234567890` → `5364562789390625858`. That vector also passes in the committed Rust test
  `matches_canonical_vector` (`contact_hash.rs:62`). The same computation gives six different
  values for `+1234567890`, ` +1234567890`, `1234567890`, `+1 234 567 890`, `+1-234-567-890`
  and the full-width digits form.
- *Compatibility (INFERRED).*
  - Normalization would be applied to the input before hashing, so the hash function, the
    truncation and the circuit's u64 comparison stay as they are.
  - Any normalization must be identical in every client. Otherwise equal contacts stop
    matching.
  - No hashes are stored today, because there is no caller, so nothing would need
    migrating.
  - This pass does not choose a format.
- *Smallest next task.* Task 5 below. It is a decision, needed before the first production
  caller.

**D-011 · SDK-license steps that mask failure.** Home: new row **A-4** below.
- *Source (SOURCE_VERIFIED).* Two steps end the license pipeline in `|| true`:
  - `.github/workflows/android-ci.yml:32`
    (`yes | $ANDROID_SDK_ROOT/cmdline-tools/latest/bin/sdkmanager --licenses || true`) runs
    in the default `bash -e` shell, without `pipefail`. The step has no `shell:` key and the
    file sets no `defaults:`.
  - `.github/workflows/android-two-device-e2e.yml:90` runs after `set -euo pipefail` (`:88`).
  - `.github/workflows/native-artifact-baseline.yml:38-42` already handles this correctly:
    `set +e`, then the pipeline, then `sdk_rc="${PIPESTATUS[1]}"`, `set -e`, and
    `test "${sdk_rc}" -eq 0`.
  - The other `|| true` uses in the workflows guard log printing and process cleanup, not a
    verdict. That includes `android-instrumentation.yml:155-158`,
    `android-two-device-e2e.yml:111-140` and `arcium-ci.yml:122-124, 225-240`.
- *Runtime (RUNTIME_VERIFIED, local shell, fake `sdkmanager` that reads 4 bytes and
  exits).*

  | Shell | Fake `sdkmanager` exits 0 | Fake `sdkmanager` exits 1 |
  |---|---|---|
  | `bash -e` | step exits 0 | step exits 1 |
  | `pipefail` | step exits **141**: `yes` gets SIGPIPE, so the step fails although sdkmanager succeeded | step exits 1 |
  | either, with `\|\| true` | step exits 0 | step exits **0** |

  In `android-ci.yml:32`, `yes`'s SIGPIPE never matters, so `|| true` only hides an
  sdkmanager failure. In `android-two-device-e2e.yml:90`, `|| true` hides the producer's
  SIGPIPE and an sdkmanager failure alike. The baseline pattern keeps the sdkmanager exit
  code and drops only the producer's.
- *Impact (INFERRED).* In the two-device job the next line, `sdkmanager --install` (`:91`),
  would most likely fail on an unaccepted license, so a later step probably fails closed. In
  `android-ci` a missing license would surface in Gradle only if a component had to be
  installed. The step's own green proves nothing either way (`CLAUDE.md`, "Границы
  доказательств").
- *Smallest next task.* Task 2 below.

### Rows added by this reconciliation

| ID | Description | Status | Evidence (`main` @ `7455da8`) |
|----|-------------|--------|-------------------------------|
| **A-4** | CI integrity: the Android SDK license step ends in `\|\| true`, so a failing `sdkmanager --licenses` cannot fail the step (D-011). | **NOT-FIXED** · LOW | `.github/workflows/android-ci.yml:32`; `.github/workflows/android-two-device-e2e.yml:90`. Shell reproduction and the existing correct pattern (`native-artifact-baseline.yml:38-42`) in D-011 above. |
| **X-4** | Delivery consistency (PR #127). (a) A text missing from the outbox was read as `Delivered`. (b) `acknowledge_outgoing` and `abandon_outgoing` were exported through UniFFI. (c) `read_prior_send` read the send record and the outbox in two queries, so another connection's abandonment could be read as an acknowledgement. (d) `send_text` and `chat_send` could collide on one client id. | **FIXED — merged (PR #127, `a075240`)**, scoped as below | Neither removal is exported: `acknowledge_outgoing`/`abandon_outgoing` are `pub(crate)` in the plain `impl` (`crates/mobile-ffi/src/messaging_api.rs:194`, `:281`, `:304`), separate from the exported block (`:317-318`; X-3). `Delivered` comes only from the durable send record (`docs/NET-MESSAGING.md` §5, `:182-191`). Tests passing in the workspace run at TARGET_SHA (RUNTIME_VERIFIED): `ack_probe::neither_outbox_removal_is_exported_through_uniffi`, `ack_probe::without_a_receipt_the_network_path_never_shows_delivered`, `delivery_consistency::concurrent_sends_and_a_resolution_never_show_delivered_without_a_receipt`, `messaging::tests::concurrent::an_abandonment_from_another_connection_is_never_read_as_an_acknowledgement`, `…::concurrent_abandonments_are_never_read_as_acknowledgements`. **Scope:** no stored record is repaired; an entry already shown `Delivered` under the old rule stays so (`docs/NET-MESSAGING.md:199-202`). Two-device qualification on the new rule is open (PR #126 predates it). Physical devices are not covered. |

**N-3 · Contact-hash input is not normalized (D-010).** `hash_contact` and its TS twin hash
the exact input bytes. Formatting variants of one number hash differently (D-010 above).
This is intended behaviour of the function as written, not a defect in it. Which canonical
input form the clients must produce is an open product and protocol decision, to be made
before the first production caller. Until then the canonical standard in `CLAUDE.md`
(`u64::from_le_bytes(sha256(phone.as_bytes())[0..8])`) describes the hash, not the input
form. This note opens no finding.

### Next engineering tasks (2026-11-06)

These five supersede the ordering of the 2026-09-29 list below for new work; that list is
kept as history. Every item still needs its own owner task and PR. A fix PR must add a
counterexample that fails on the unfixed baseline (TARGET_SHA or the then-current `main`)
and passes after the repair. The tracker row changes in a separate PR after the fix
(`repo-change-protocol` §9).

1. **Fail closed when the master key is missing but a database exists (D-007, F-9
   residual).**
   - *Scope:* `MasterKeyProvider` and `ArciumApp` startup on Android. When
     `master_key.blob` is absent and `arcium.db` exists, do not generate a new key. Surface
     a distinct, non-onboarding state. No recovery or reset flow, no change to key
     derivation or the storage format.
   - *Prerequisites:* an owner decision on what the user sees (error screen only).
     Security review (key lifecycle, durable identity).
   - *Acceptance:* an instrumentation test creates a store and an identity, deletes the
     blob, restarts the provider and app start-up, and asserts no onboarding and no second
     identity row. On the baseline it reaches onboarding or creates a second row, as the
     Rust probe above shows. After the fix it passes. The first-run path, with no blob and
     no database, still creates a key.
2. **Make the license step fail on an sdkmanager failure (D-011, A-4).**
   - *Scope:* `android-ci.yml:32` and `android-two-device-e2e.yml:90` only. Replace
     `|| true` with the `PIPESTATUS[1]` pattern of `native-artifact-baseline.yml:38-42`.
   - *Prerequisites:* an owner task that permits a workflow change. It is a CI-integrity
     change, so it gets security review.
   - *Acceptance:*
     - the pipeline shape the PR introduces, run with a fake `sdkmanager` that exits 1,
       fails the step on both files; the baseline form exits 0;
     - with a fake that exits 0 under `pipefail`, it passes; the bare `pipefail` form
       exits 141;
     - both workflows are green on the PR head.
3. **Bound Tor bootstrap (D-008).**
   - *Scope:* `TorTransport::new` returns a `Bootstrap` error within a fixed bound instead
     of waiting indefinitely. `state_dir` handling (F-15(b)) is a separate item.
   - *Prerequisites:* do it together with, or before, the first production caller. The
     bound is an owner choice.
   - *Acceptance:* with no reachable Tor network, a non-ignored test completes with
     `Err(TransportError::Bootstrap(_))` inside the bound. On the baseline the same test
     does not return within 120 s (this pass: killed after about 99 s of running).
4. **Rollback-resistance design decision (D-009, F-10).** Design only; no implementation
   in this task.
   - *Scope:* a written decision on which of the following, if any, the store must resist,
     and against which attacker:
     - single-record rollback within one file;
     - whole-file rollback;
     - and whether a single-record rollback of ratchet or outbox state is exploitable.

     Crash consistency is already specified and stays out of scope. Choosing a witness or
     another external trust mechanism is part of the decision, not of this tracker.
   - *Prerequisites:* the `mbr-integration` skill's evidence and an owner decision.
   - *Acceptance:* the decision is recorded in `docs/S2-B2-DURABLE-MESSAGING.md` §8. Any
     later fix PR adds the three probes above as tests: the two rollback probes fail after
     the fix where the decision requires it, and the cross-record probe keeps passing.
5. **Decide the canonical contact-hash input (D-010, N-3).** A decision, not a fix.
   - *Scope:* the input form both clients must produce before calling `hash_contact`.
   - *Prerequisites:* an owner decision before the first production caller. It is a
     protocol change: both clients must apply it identically.
   - *Acceptance:* the decision is recorded next to the canonical standard. A shared vector
     set (raw input → normalized input → u64) passes in Rust and in TS. The existing vector
     `+1234567890` → `5364562789390625858` is unchanged.

---

## Update 2026-11-06: master-key loss at start-up (PR #133)

**Snapshot:** `main` @ `090bb17b38c80ab0cf66a8de9ed22f0d92034336`, the merge commit of PR #133. Its parents are `7455da8` and the PR head `53409be`, and its tree `5e523cc` equals the PR head tree. This section updates one residual of **F-9**: the master-key-lifecycle path that the F-9 row's scope note called *unresolved*. The continuity record tracks the same path as lead D-007. F-9's status and its scoped FIXED meaning from PR #120 are unchanged. Everything below is about Android start-up.

### What the merged code does (SOURCE_VERIFIED at `090bb17`)

- **A key is created only on a first run.** `MasterKeyProvider.load(dir, store, alias)` (`android/app/src/main/kotlin/com/arcium/messenger/security/MasterKeyProvider.kt:76`) creates a key only when neither `master_key.blob` nor the store exists (`:78-80`). The store counts as present if `arcium.db` or `arcium.db-journal` exists (`:111-112`). This check runs before any Keystore access.
- **A missing blob with an existing store is reported, and nothing is created.** It returns `MissingForExistingStore` (`:79`). No wrapping key, blob or temporary blob is written.
- **An existing blob is never replaced.** The wrapping key is only looked up, never created (`:82-88`). If the Keystore cannot be read, the alias is missing, the blob is malformed or GCM fails, the result is `Unavailable(reason)` (`:85`, `:88`, `:92`). The reason holds an exception class name, never key material. The existing blob and store are left as they are.
- **Start-up is gated.**
  - `ArciumApp.onCreate` runs the check through `AppStartup` (`ArciumApp.kt:19-20`, `startup/AppStartup.kt:50`).
  - `StoreStartup.open` turns both results into a blocked start-up (`startup/StoreStartup.kt:29-30`) and zeroes the key after the open (`:40`).
  - `core` and `messenger` are set only once start-up is `Ready` (`ArciumApp.kt:33-34`).
  - `MainActivity` composes the navigation, and with it every ViewModel, only behind `StartupGate`. It starts the visible-sync loop only after `Ready` (`MainActivity.kt:26`, `:32`).
  - `StartupGate` shows an error screen with **Try again**, which runs the same check (`ui/startup/StartupGate.kt:42-44`).
  - Retries are serialized, and initialization happens once (`AppStartup.kt:50-52`). A check that throws blocks start-up instead of crashing (`:56`).
- **No reset, deletion or recovery flow exists.** The cryptography, protocol and storage format are unchanged.

### Runtime evidence

- **Baseline counterexamples** (RUNTIME_VERIFIED, on unfixed code, API 30 x86_64 emulator):
  - Android Instrumentation run 42240380410, on `a2a8df2` = `7455da8` plus one test: `startup created a replacement master key for an existing store: blobRecreated=true, identityState=Absent, startDestination=onboarding, onboardingCreatedSecondIdentity=true`.
  - Full-process two-device run 42253845506, on branch `test/d007-restart-baseline` @ `d282620` = `7455da8` plus test files only:
    - cold start with the blob deleted: onboarding was shown, the messenger started, a replacement blob was written;
    - cold start with a garbage blob: the process crashed with `IllegalStateException: unrecognized master key blob`.
- **On the merge commit `090bb17`** (RUNTIME_VERIFIED; push runs, all success):
  - Arcium CI 42275239981.
  - Android CI 42275239858.
  - Android Instrumentation 42275239778, job `connected-tests`. Its "Require executed, unskipped tests" step fails on any failed, errored or skipped test. The per-test count of this run was not read here. On the PR head the same suite reported `tests=37 failures=0` (run 42242885623).
  - Android two-device run 42275239864: `E2E steps=17 passed=17 failed=0`. Its step 9, `android/e2e/master_key_restart.py`, ran five cold starts of the real app process on an emulator verified by `android/e2e/emulator_guard.py`, and logged `MASTER-KEY RESTART steps=5 failures=0`:
    - blob deleted: `screen=startupBlocked`, `messengerStarted=false`, three retries still blocked, no blob or temp blob written, `arcium.db` SHA-256 unchanged before and after;
    - garbage blob: blocked through three retries, no crash, the blob and the store unchanged byte for byte;
    - first launch, intact restart, and restart after restoring the blob: the same identity, no onboarding.
- **Tests on `main`:**
  - `security/MasterKeyLossInstrumentationTest`;
  - `security/MasterKeyProviderInstrumentationTest`, with its own Keystore alias and directory: missing blob, empty store or journal only, malformed blob, tampered blob, deleted wrapping key;
  - `startup/StoreStartupInstrumentationTest`;
  - `ui/StartupGateInstrumentationTest`;
  - JVM `startup/AppStartupTest`;
  - `e2e/MasterKeyRestartTest`, driven by `android/e2e/master_key_restart.py`, with `android/e2e/test_emulator_guard.py` as the fake-adb guard check.
- A green run shows that these tests passed on an API 30 emulator. It is not proof that start-up is secure in general.

### What is fixed, and what stays open

- **Fixed — merged (PR #133, `090bb17`), scoped as follows:** on Android start-up, an existing store whose `master_key.blob` is missing, corrupted or unusable no longer gets a replacement key. It never reaches onboarding or a second identity, the app does not crash, and the existing blob and store are not changed.
- **Not established, or still open:**
  - **The Rust layer is unchanged.** A different master key that reaches `ArciumCore` by some other path still reads as "no identity" (`Ok(None)`), as the F-9 scope states. Only the Android start-up path above is closed.
  - **A deleted store with an intact blob** opens a new, empty store under the existing key. The data is already gone in that case; nothing recovers it.
  - **There is no recovery flow.** The user stays on the error screen until the original blob and key are available again.
  - **Backup, restore and device transfer were not tested.** `allowBackup="false"` alone does not rule them out. A restored blob without its Keystore key takes the `Unavailable` path, INFERRED from source.
  - **The deleted-wrapping-key case** was exercised only in-process, with a test alias, not with a cold start of the real app.
  - **Physical devices and Android versions other than API 30** are NOT_VERIFIED.
  - **The JVM `AppStartupTest` has no per-class line** in the Android CI log, so its execution is NOT_VERIFIED.
  - **The full-process test runs only inside the two-device workflow**, after its messaging scenario.
  - **Two processes racing on a first run** (the debug-only `:victim` provider) could each write a blob. This predates PR #133.

---

## Update 2026-11-12 (`main` @ `a4a8479`)

**Snapshot:** `main` @ `a4a847914cc4d65042e80e024872abe880f55de9`, the merge commit of
PR #141. This section adds rows and changes no row above it; every row above keeps its own
snapshot. Each `path:line` below was re-read at `a4a8479`. Labels: `SV`
SOURCE_VERIFIED, `RV` RUNTIME_VERIFIED, `INF` INFERRED, `NV` NOT_VERIFIED.

**Where the D-numbers come from.** D-007 … D-011 are the agent's lead records of
2026-10-19 on the `continuity` branch (`decisions.md`). They are leads, not tracker IDs;
PR #132 (open) proposes homes for them in this file. Only D-008 and D-010 are recorded
here, because their fixes have merged.

**Runtime evidence for this section**, run locally at `a4a8479` on 2026-11-12:
`cargo test -p core-transport bootstrap_within` (3 passed);
`cargo test -p core-crypto contact_hash` (4 passed, including `shared_e164_vectors`);
`npx mocha --require ts-node/register src/crypto.test.ts` in `arcium-psi/tests`
(18 passing, including "canonical E.164 input matches the shared vectors (D-010)").
The R-rows rest on probes run at `fe7f3b5` on 2026-11-09/10 (synthetic data, a local
relay, a debug build, probes not committed). PR #141, merged between `fe7f3b5` and
`a4a8479`, changed dependencies, `vendor/` and CI only (`git diff --stat fe7f3b5 a4a8479`),
so the probed code paths are the same; the probes were not re-run at `a4a8479` (`INF`).

### D-008 and D-010: fixed or decided

| ID | Item | Status | Evidence (`main` @ `a4a8479`) |
|----|------|--------|-------------------------------|
| **D-008** | `TorTransport::new` had no bootstrap bound: arti keeps retrying its directory download, so an unreachable Tor network made `new` wait for hours. | **FIXED — merged** in PR #137 (merge commit `04968d3`). Scope: the bootstrap only. | `BOOTSTRAP_TIMEOUT` = 120 s (`crates/core-transport/src/lib.rs:15`); `new` calls `new_within` with it (`:35-37`); `bootstrap_within` wraps the bootstrap in `tokio::time::timeout` and maps a timeout to `TransportError::Bootstrap` (`:59-71`). Tests `bootstrap_within_times_out_on_a_bootstrap_that_never_finishes`, `…_reports_a_bootstrap_error_as_bootstrap`, `…_returns_a_finished_bootstrap` pass (`RV`). **Not changed:** `state_dir` is still ignored (`_state_dir`, `:40`), so **F-15(b) stays open**; the transport is still not called by the app (`ArciumCore.kt:263-269`, F-15). `new_fails_gracefully_without_tor` stays `#[ignore]` (`:166`) and was not run here (`NV`). *(Note 2026-11-24: arti is 0.48 since PR #262; the bound, `new` and `bootstrap_within` are at the lines cited, and the test is now at `:192-193`; see "Update 2026-11-24: arti 0.48 in core-transport".)* *(Note 2026-11-24: since PR #265 `state_dir` is used, so F-15(b) is fixed, and the lines cited moved; see "Update 2026-11-24: Tor connector in core-transport".)* *(Note 2026-11-28: `ArciumCore.kt:263-269` was the Kotlin `startTorTransport`, removed by PR #276; since PR #275 the app's core calls the Tor transport for a relay at an onion address (see "Update 2026-11-27: Tor for onion relays"); see "Update 2026-11-28: Tor route in Settings and core fixes".)* |
| **D-010** | No phone-number normalization before `hash_contact`: formatting variants of one number hashed differently. | **DECIDED and implemented — merged** in PR #139 (merge commit `fe7f3b5`). **No production caller yet.** | Strict E.164 input: `normalize_e164` (`crates/core-crypto/src/contact_hash.rs:60`) accepts `+` then 2–15 ASCII digits with a non-zero first digit after removing listed separators, and refuses anything else (doc `:6-12`); `hash_contact_e164` hashes only the canonical form (`:74-75`); `hash_contact` itself is unchanged (`:47`), so the canonical hash rule in `CLAUDE.md` still holds. TS twin `normalizeE164` (`arcium-psi/tests/src/utils.ts:20`). Both sides check the same vector file `crates/core-crypto/tests/contact_hash_e164.tsv` (Rust test `shared_e164_vectors`, `contact_hash.rs:86`; TS `crypto.test.ts:62-72`) (`RV`). No caller outside tests: the only other mentions are comments (`crates/mobile-ffi/src/lib.rs:193`, `crates/core-crypto/src/session_handle.rs:9`, `MessageRepository.kt:57`) (`SV`). National-format input (no `+`) is refused, not guessed; a caller must format it as E.164 first. |

### R-series: architecture review of 2026-11-10 (open)

Found in the architecture review at `main` @ `fe7f3b5`. A fix for any of them needs its own
owner task; R-1, R-4, R-5 and R-6 need a design decision first. Severity is the reviewer's
estimate. (The review's own letters are kept in brackets; its finding B, the red
`cargo audit`, is closed by PR #141 and has no row.)

| ID | Sev | Item | Status | Evidence (`main` @ `a4a8479`) | Label |
|----|-----|------|--------|-------------------------------|-------|
| **R-1** (A) | MED | **Second first contact to an offline recipient is refused; one key order dead-ends.** Trigger: Bob is offline; Alice and Carol both write to him for the first time. His bundle holds one one-time prekey, and both handshakes name it. Consequence: Bob accepts Alice's first message, which consumes and replaces the prekey; Carol's handshake is refused on every round. Carol's text stays "sent to relay" for good. Neither side can restart: removal is refused while a text is pending. If Bob then writes to Carol, the two get a session conflict. When Carol's key is the greater, a manual resolve recovers and her first text is marked not delivered. When Bob's key is the greater, both sides are stuck: Bob waits for Carol's handshake, which is always refused, and `resolve_session_conflict` refuses both. | **OPEN** — needs a protocol decision | Refusal: `check_answerable` (`crates/mobile-ffi/src/lib.rs:885-900`), `OneTimePrekeyUnavailable` at `:894-896`; consume and replace at `:940-944`; the network layer flags `HANDSHAKE_REFUSED` and reports "handshake refused" (`crates/mobile-ffi/src/network.rs:638-649`). Removal refused with a pending text: `PendingOutgoing` (`crates/core-protocol/src/messaging/removal.rs:78-81`). Resolve refusals: `crates/mobile-ffi/src/network/chat.rs:536-545`. The refusal of a second initiator is documented (`docs/NET-MESSAGING.md:259-268`); how often it happens and the dead end are not. | `RV` at `fe7f3b5` (two-key-order probe); `SV` at `a4a8479` |
| **R-2** (C) | MED | **An unknown COMMIT outcome stalled the exchange for every contact.** Trigger: a COMMIT whose outcome is unknown (reproduced with `SQLITE_BUSY`) leaves a session unresolved. Consequence: `recover_session` runs only when a message is received on that session, but the round sends first, and a send on the unresolved session fails the whole round. No contact sends or receives until the app restarts; the envelopes stay on the relay. | **OPEN — fix in review** (PR #140, not merged) | Recovery only on the receive path: `crates/mobile-ffi/src/network.rs:651-652`; the error `SessionUnresolved` (`crates/mobile-ffi/src/lib.rs:98-99`); the contract that the network layer recovers (`docs/NET-MESSAGING.md:251`). Probe at `fe7f3b5`: six rounds with `fetched=0`, two envelopes left on the relay, everything delivered after a manual `recover_session`. PR #140's regression test fails on the base and passes with the fix. | `RV` at `fe7f3b5`; `SV` at `a4a8479` |
| **R-3** (D) | LOW | **Cost grows linearly with history length.** Every send, every sync round and every conversation-list refresh reads and decrypts the whole history of a conversation; listing entries is a full prefix scan of the table. There is no paged read in the API or the UI. Measured (debug build, server): idle round 87 ms at 50 messages, 498 ms at 500. A round runs every 1.5–4 s. | **OPEN** — needs a design decision (paging, index) | `entries` (`crates/mobile-ffi/src/network/chat.rs:727`), called per send (`:423`), per conversation (`:556`) and per round (`:867`); `list_keys_with_prefix` scans with `substr(k, …)` (`crates/core-storage/src/lib.rs:241-247`). | `RV` (debug, up to 500 entries, at `fe7f3b5`); phone `NV` |
| **R-4** (E) | LOW | **No time bound on a relay operation or a sync round.** `timeout_ms` is a per-syscall socket timeout, not a per-operation bound, while the doc comment promises one. A relay that trickles bytes keeps a round running indefinitely: with `timeout_ms = 300` and 1 byte per 100 ms, sync had not returned after 20 s; one 1 MiB frame would take about 29 hours. Sync runs on one thread, so changing the relay in settings does not help until a restart. | **OPEN** — needs limits chosen | `set_read_timeout` / `set_write_timeout` (`crates/relay/src/client.rs:45-46`); doc "Every network operation times out after `timeout_ms`" (`crates/mobile-ffi/src/network.rs:155`); one sync thread (`MessengerService.kt:76`). | `RV` (trickle probe at `fe7f3b5`); single-thread consequence `INF` |
| **R-5** (F) | LOW | **Retransmission without backoff.** Every unacknowledged message or handshake is sent again every 5 s while the app is open, with no limit and no backoff, including the refused handshake of R-1. Traffic and battery cost not measured. | **OPEN** — needs limits chosen | `due` compares against a fixed `retransmit_after` (`crates/mobile-ffi/src/network.rs:486-490`); default `retransmitAfterMs = 5_000u` (`android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:297`). | `SV`; cost `NV` |
| **R-6** (G) | LOW | **The signed prekey is never rotated.** Prekeys are created once, when none exist, and the signed prekey then stays for the life of the identity. Only the one-time prekey rotates. | **ACCEPTED (Owner decision 2026-11-12)** — not rotated for now; revisit together with X-6. Reason: every handshake on `main` uses a one-time prekey, whose secret is deleted on use (`crates/mobile-ffi/src/lib.rs:940-944`), so a later leak of the signed-prekey secret does not open past first messages; and that secret lives in the same encrypted store as the identity and every session, so a leak of it is a leak of all of them. Rotation without a grace period would rely on the handshake refusal of PR #144 (not merged) to restart first contacts in flight. | `put_bundle` calls `establish_prekeys` only when `PREKEYS_KEY` is absent (`crates/mobile-ffi/src/network.rs:323-340`); the only other production call is in the unused `MessageRepository` (`MessageRepository.kt:113`). | `SV` |
| **R-7** (H) | INFO | **Stubs and stale descriptions.** (a) `MessageRepository` is not used by the app and its "No transport" section is stale (`NetworkMessenger` exists). (b) The manifest requests Bluetooth permissions for the BLE stub. (c) `repo-map.md` does not list the `relay` crate. (d) `ChatViewModel` does not clear its error after a successful reload. | **OPEN** — text fixes are task T4; deletions and the permission change are owner decisions | (a) `android/app/src/main/kotlin/com/arcium/messenger/data/MessageRepository.kt:88`; (b) `android/app/src/main/AndroidManifest.xml:7-13`; (c) no `relay` in `.claude/skills/engineering-code-review/references/repo-map.md`; (d) `reload` sets `error` only in its `catch` and never clears it (`android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:66-77`); it is cleared only when a send starts (`:98`). | `SV` |

### X-5 and X-6: carried over from PR #82

PR #82 (closed unmerged on 2026-11-11) proposed these two rows as X-4 and X-5. They are
renumbered here because PR #132 (open) uses X-4 for a different item. Both were re-checked
at `a4a8479`; the code has changed since #82 was written, so the anchors are new.

| ID | Item | Status | Evidence (`main` @ `a4a8479`) | Label |
|----|------|--------|-------------------------------|-------|
| **X-5** | The responder used to read its prekey record under a store guard that was a temporary in an expression chain, so the guard was dropped at the end of the statement and X3DH ran unlocked. Any single-use prekey scheme built on that shape would let two concurrent handshakes consume the same one-time prekey. | **FIXED** (PR #81, `99c9f49`; the shape has changed again since) | `accept_first_message` takes `store: &mut EncryptedStore` (`crates/mobile-ffi/src/lib.rs:910-917`), so its caller holds the store for the whole read → check → rotate → write; the rotated record is written only if it is still byte-identical to the one read (doc `:902-909`). Concurrent handshakes were not exercised here. | `SV`; concurrency `NV` |
| **X-6** | **Residual replay on the SPK-only path.** The handshake format keeps a form without a one-time prekey, and the responder accepts it when it holds none. On that path nothing stops an exact replay: the root key re-derives identically and a recorded first message decrypts again. | **OPEN — currently unreachable** | Accepted when neither side has a one-time prekey: `(None, None) => Ok(())` (`crates/mobile-ffi/src/lib.rs:898`). No production writer makes a record without one: `establish_prekeys` always sets `opk: Some(…)` (`:683-697`), and the responder replaces a consumed one (`:940-944`). The residual becomes live as soon as anything produces a record without a one-time prekey, such as an exhaustion policy, or several one-time prekeys as considered for R-1. It must be closed together with such a change. | `SV` |

---

## Update 2026-11-13 (`main` @ `c2c967c`)

**Snapshot:** `main` @ `c2c967c3fc8f63d931dcdd4f46d35db72e02113b`, the merge commit of
PR #126. This section adds rows and records new statuses for rows above; it edits no row
above, so every row above keeps its own snapshot, and where a row above and a row here
disagree, the row here is the later one. Each `path:line` below was re-read at `c2c967c`.
Labels: `SV` SOURCE_VERIFIED, `RV` RUNTIME_VERIFIED, `INF` INFERRED, `NV` NOT_VERIFIED.

**Runtime evidence for this section.** `cargo test --workspace --locked` at `c2c967c`:
exit 0, 489 passed, 0 failed, 4 ignored. Push CI on the merge commits named below: Arcium CI, success on
each (run IDs in the rows). Probes named below were run locally on 2026-11-12/13
(synthetic data, a local relay, a debug build) and were not committed. CI and the local
runs use emulators and a local relay only; no phone, no production relay (`NV`).

### Status of the R-series and of rows above

| ID | Status at `c2c967c` | Evidence (`main` @ `c2c967c`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-1** (first contact) | **FIXED — merged** in PR #144 (merge `51a5f09`, Arcium CI run 43360735485). Owner decisions D1–D3, D1 revised by M1–M4: the responder sends `HANDSHAKE_REFUSAL_V1` and the initiator restarts. The refusal is authenticated by a MAC, not a signature (review finding F-144-1: a signature made an elicited refusal a transferable proof that the refuser has the initiator pinned). | Object and checks: `HANDSHAKE_REFUSAL_V1_LEN` (`crates/mobile-ffi/src/lib.rs:616`), `HandshakeRefusal::open` (`:674`), `make_handshake_refusal` (`:1150`), `open_handshake_refusal` (`:1178`). Tag: `refusal_tag` / `verify_refusal_tag` (`crates/core-crypto/src/refusal_mac.rs:80`, `:100`), info `"arcium/handshake-refusal-mac/v1" \|\| refuser \|\| initiator` (`:45`), low-order keys refused (`:62`). Queue, send and check: `queue_refusal`, `send_refusals`, `take_refusal` (`crates/mobile-ffi/src/network.rs:1013`, `:1051`, `:1111`); restart `restart_after_refusal` (`crates/mobile-ffi/src/network/chat.rs:460`). Tests: 11 in `tests::first_contact`, 4 in `core_crypto::refusal_mac` (one a byte-for-byte vector computed independently with Python `cryptography`). The F-144-2 fix (refusals not lost on a relay refusal or a broken SEND) is in the same merge. **Remaining:** key-compromise impersonation of refusals by whoever holds the initiator's own identity secret (documented, `docs/NET-MESSAGING.md` section 8); a refusal queued but not yet stored is lost if the responder's process ends; with k > 3 contenders the k-th may wait about 10 minutes per further refusal (D3). The static-DH MAC has not been reviewed by a cryptographer: **REVISIT AT SECURITY AUDIT.** | `SV`, tests `RV`; review `INF` (independent model review, not a proof) |
| **R-2** (unresolved session) | **FIXED — merged** in PR #140 (merge `287d54c`, run 43346528115). | `sync_round` calls `recover_if_unresolved` for every contact before anything else (`crates/mobile-ffi/src/network.rs:561`; `crates/mobile-ffi/src/messaging_api.rs:217`). Tests `tests::unresolved` (the regression test fails on the old base). **Remaining:** if `recover_session` itself fails, the round still stops for every contact. | `SV`, `RV` |
| **R-3** (history cost) | **FIXED for rounds and pages — merged** in PR #146 (merge `f369b2b`, run 43327602632) and PR #149 (UI, merge `89256af`, run 43348033092). | Open-entry record `open_entries` / `open_seqs` (`crates/mobile-ffi/src/network/chat.rs:903`, `:917`); paged read `chat_entries_page`, at most `MAX_PAGE` = 200 (`:559`, `:38`); the screen loads a window of pages, `loadWindow` (`android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:70`). Measured in a debug build on a server: idle round 14 ms at 50 entries and 74 ms at 5000 (was 96 ms at 50 and 608 ms at 500). **Remaining:** every namespace listing still scans the whole table (`list_keys_with_prefix`, `crates/core-storage/src/lib.rs:241-246`); the full `chat_entries` stays linear by design; cost on a phone `NV`. *(Note 2026-12-24, `2f92661`: since PR #404 a namespace listing searches the key's index for its range and no longer scans the table; see "Update 2026-12-24: other apps' screens and windows (R-87, R-88, R-89), what a contact can make a device spend (R-90), R-67 and R-3 narrowed".)* | `SV`, `RV` (debug, server) |
| **R-4** (no time bound) | **FIXED — merged** in PR #145 (merge `997c416`, run 43332361616). One relay request at most 30 s, one round at most 120 s of relay requests. | `REQUEST_DEADLINE` (`crates/relay/src/client.rs:35`), `ROUND_BUDGET` (`crates/mobile-ffi/src/network.rs:208`). A round cut by the budget reports `BUDGET_EXHAUSTED`, which is not a network error, and the next round continues where the passes stopped (`:243`, `Resume` `:154`) (review findings F-145-1 and F-145-2, fixed before the merge). **Remaining:** the DNS lookup in `Connection::connect` (`crates/relay/src/client.rs:87`) is not bounded; below about 35 KiB/s a full page cannot arrive within 30 s (no adaptive paging). *(Note 2026-11-24: since PR #264 that lookup is in `TcpConnector::connect`, the relay client's default connector; see "Update 2026-11-24: Tor connector in core-transport". Status unchanged.)* | `SV`, `RV` |
| **R-5** (no backoff) | **FIXED — merged** in PR #145. Retransmission waits `retransmit_after`, doubling with each send, capped at 5 minutes. | `due`, `retransmit_wait` (`crates/mobile-ffi/src/network.rs:743`, `:751`), `RETRANSMIT_CAP` (`:212`). Scaled test: 7 sends instead of 101 over 10 simulated minutes. Battery and traffic on a phone `NV`. | `SV`, `RV` |
| **R-6** (signed prekey not rotated) | **ACCEPTED** (unchanged). R-1's fix exists now, so rotation without a grace period could rely on refusals; the Owner's decision to revisit with X-6 stands. | — | — |
| **R-7** (stubs, stale text) | (a), (c) **FIXED — merged** in PR #143: `MessageRepository` says it is not the app's messaging path (`android/app/src/main/kotlin/com/arcium/messenger/data/MessageRepository.kt:88`); `repo-map.md` lists the `relay` crate (`.claude/skills/engineering-code-review/references/repo-map.md:66`). (d) **FIXED — merged** in PR #148 (merge `132d48c`, run 43354216240): a successful reload clears the read error, `afterReload` (`ChatViewModel.kt:52`). (b) **OPEN**: the manifest still requests Bluetooth permissions for the BLE stub (`android/app/src/main/AndroidManifest.xml:7-13`); an Owner decision. | as named | `SV` |
| **A-4** (D-011, `\|\| true` on the SDK-license step) | **FIXED — merged** in PR #135 (merge `9d9b002`). Only `sdkmanager`'s own status decides the step. | `.github/workflows/android-ci.yml:35-39`; `.github/workflows/android-two-device-e2e.yml:94-98`. Both workflows passed on the merge commit (Android CI run 43366662057, two-device run 43366662065). The `\|\| true` left in the two-device workflow guard diagnostic log dumps only (`:119`, `:145`, `:147-148`). | `SV`, `RV` |
| **D-009** (single-record rollback) | **DECIDED** — the Owner's decision is recorded in `docs/S2-B2-DURABLE-MESSAGING.md` section "Rollback decision (D-009, 2026-11-08)" (PR #138). The F-10 scope is unchanged. | `docs/S2-B2-DURABLE-MESSAGING.md:360` | `SV` |
| **X-5** | **FIXED** (unchanged); the anchor moved: `accept_first_message` (`crates/mobile-ffi/src/lib.rs:1028`), byte-identical replace (`:1026`, `:1085`). | as named | `SV` |
| **X-6** | **OPEN — still unreachable.** PR #144 added no SPK-only acceptance and no record without a one-time prekey. | `(None, None) => Ok(())` (`crates/mobile-ffi/src/lib.rs:1016`); `establish_prekeys` always sets one (`:801`, `:814`). | `SV` |

### New rows

Found in the adversarial review of PR #144–#147 on 2026-11-12 and later this week.

| ID | Sev | Item | Status | Evidence (`main` @ `c2c967c`) | Label |
|----|-----|------|--------|-------------------------------|-------|
| **R-8** | MED | **One contact's full mailbox stopped every round.** The first relay refusal of a SEND ended the round before the device's own mailbox was read, so filling one contact's mailbox (the relay has no sender authentication) stopped sending and receiving for every contact. | **FIXED — merged** in PR #151 (merge `96bb487`, run 43344190502). A refused recipient waits, the round goes on for everyone else, and the report line does not start with `network:`. | `send_to`, `held`, `publish_pending` (`crates/mobile-ffi/src/network.rs:785`, `:766`, `:812`). Tests `tests::send_refusal` (all three fail on the old base). **Remaining:** delivery to the full mailbox's owner stays blocked until it has room; closing that needs relay authentication. | `SV`, `RV` |
| **R-9** | LOW | **A reader of a mailbox learns whom its owner has pinned.** A message "from X" that its owner cannot yet decrypt stays in the mailbox when X is a pinned contact without a session and is deleted when X is a stranger; a refusal answers a forged handshake only when X is pinned. Anyone can read a mailbox on the development relay. The refusal is no longer a proof of it (R-1), but the yes/no answer remains. | **OPEN** — needs relay authentication; a protocol decision | Keep versus delete: a message from a pinned sender without a session is kept (`NoSession` → `Fate::Keep`, `crates/mobile-ffi/src/network.rs:973`), one from a stranger is dropped (`:880`); refusals go only to pinned senders (`queue_refusal`, `:1013`). Documented in `docs/NET-MESSAGING.md` section 8. | `RV` (probe at `0231352`, not committed); `SV` |
| **R-10** | LOW | **A missing history entry now fails more.** History paging and the open-entry record assume entries numbered without gaps (true for every version of `chat.rs`). A missing entry, which only a damaged store can produce, makes `chat_entries_page` fail, and makes the one-time build of the open-entry record fail, so `sync_conversations` fails for every contact until it is fixed. | **OPEN** — optional hardening: skip missing numbers in the build | `entries_in` and the build in `open_seqs` read every number with `?` (`crates/mobile-ffi/src/network/chat.rs:892-896`, `:931-936`). | `RV` (probe on PR #146's head, not committed); `SV` at `c2c967c` |
| **R-11** | LOW | **Relay descriptor leak.** The development relay kept a descriptor per connection after the connection ended, and an accept error spun the accept loop. | **FIXED — merged** in PR #147 (merge `c7ad480`, run 43306682803). | Connections tracked in a map (`crates/relay/src/server.rs:85`, `:175`) and removed when they end (`:183`), `stop` closes the rest (`:117-120`); `ACCEPT_RETRY` pause (`:166`). | `SV`, `RV` |
| **R-12** | LOW | **A replayed receipt is answered, though the document says it changes nothing.** `docs/NET-MESSAGING.md` section 5 says "a replayed receipt is a duplicate and changes nothing" (`:193-194`). In the code every duplicate, of any kind, is answered with a receipt (`receipt_again`). For a replayed RECEIPT that answer is a "receipt of a receipt", which the peer accepts (one ratchet step on each side) and ignores. It is sent for the first replay, then at most once per minute per replayed message. The answer also shows whoever replays an envelope that the device is online and still holds the session. Raised in PR #126 as an open question. | **OPEN** at `c2c967c` — Owner decision: change the document, or answer only duplicates that were answered the first time. *(2026-11-13, `main` @ `c07bf36`: the Owner chose the code change; **FIXED — merged** in PR #154. See "Update 2026-11-13: R-12 fixed" below.)* | `Received::Duplicate` → `receipt_again` (`crates/mobile-ffi/src/network.rs:968`, `:1215`). Probe at `c2c967c` (not committed): three replays of one receipt gave one, one and zero answers; starting from settled devices, the peer accepted each answer and published nothing in reply. | `RV` (probe); `SV` |

---

## Update 2026-11-13: R-12 fixed (`main` @ `c07bf36`)

**Snapshot:** `main` @ `c07bf36636e1c8fbf29a5d4f693cff232196183f`, the merge commit of
PR #154. Only R-12 changes; every other row keeps the snapshot it cites. Each `path:line`
below was re-read at `c07bf36`. Labels as in "Update 2026-11-13" above.

**Runtime evidence.** At `c07bf36`, `cargo test --workspace --locked`: exit 0, 491 passed,
0 failed, 4 ignored; `cargo clippy --workspace --locked --all-targets -- -D warnings`: exit 0.
Both new tests were re-run on 2026-11-13 against the merged code with one part of the fix put
back. The replay test fails with `network.rs` of `c2c967c` (`published: 1`). The crash test
fails with only the old `mark_read` (`Transmitted`, not `Delivered`). Both pass at `c07bf36`. Push CI on `c07bf36`: success on
all four workflows (Arcium CI run 43514569716, Android Native Bridge 43514569876, Android
Instrumentation 43514569691, two-device messaging 43514569662). CI and the local runs use
emulators and a local relay only; no phone, no production relay (`NV`).

| ID | Status at `c07bf36` | Evidence (`main` @ `c07bf36`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-12** (replayed receipt answered) | **FIXED — merged** in PR #154 (merge `c07bf36`). The Owner chose to change the code so that `docs/NET-MESSAGING.md` section 5 holds. A duplicate is now answered only if the original was: a text or an OPEN, whose receipt was committed when it was accepted. A replayed receipt, or a duplicate of a payload this build does not know, gets no answer. `mark_read` first commits a text's receipt if it is missing. That closes the crash window the first change opened: a text accepted, then the process killed before its receipt was committed, then marked read before any sync round. *(Note 2026-12-26, `03eba91`: since PR #419 `mark_read` without room for a receipt commits none, marks nothing and returns `false`, and the chat marks a text read only once its receipt is committed; see "Update 2026-12-26: what one contact can make a device send (R-97 partial, R-98)".)* | The `Duplicate` arm calls `receipt_again` (`crates/mobile-ffi/src/network.rs:987-989`). `receipt_again` answers only when `prior_send` finds the receipt `client_id::receipt(id, 0)` (`:1242`, `:1244`). Send-id records are never deleted (`crates/core-protocol/src/messaging/removal.rs:49`). `mark_read` (`network.rs:433`, `:438-445`). Specification: `docs/NET-MESSAGING.md:199-202`. Tests: `tests::network::a_replayed_receipt_is_not_answered` (`crates/mobile-ffi/src/tests/network.rs:442`; fails with `network.rs` of `c2c967c`: `published: 1`); `tests::network_crash::a_recipient_killed_before_its_receipt_still_confirms_the_text` (`crates/mobile-ffi/src/tests/network_crash.rs:226`; fails with the old `mark_read`: the text stays `Transmitted`); the unchanged `a_lost_receipt_is_answered_again_when_the_text_is_repeated` (`tests/network.rs:481`). **Remaining:** a replayed text or OPEN is still answered, by design, since its sender may have lost the receipt: at most once per message per minute. Whoever replays one still learns that the device is online (`INF`). A receipt abandoned by `resolve_session_conflict` counts as answered: no new receipt, as before the change. Phones and a production relay `NV`. | `SV`, tests `RV` |

---

## Update 2026-11-14 (`main` @ `de328a1`)

**Snapshot:** `main` @ `de328a1b910dcad482775e153d3a8179eabeb10e`, the merge commit of
PR #156. This section adds rows and notes; it edits no row above. Each `path:line` below was
re-read at `de328a1`. Labels: `SV` SOURCE_VERIFIED, `RV` RUNTIME_VERIFIED, `INF` INFERRED,
`NV` NOT_VERIFIED.

**Runtime evidence for this section.** `cargo test --workspace --locked` at `de328a1`
(2026-11-13): exit 0, 491 passed, 0 failed, 4 ignored. R-13 and R-14 rest on two temporary
tests (`probe_forged_conflict_then_resolve`, `probe_many_lost_receipts`) added to
`crates/mobile-ffi/src/tests/chat.rs` in a disposable clone of `de328a1` and run once with
`cargo test -p mobile-ffi --locked probe_ -- --nocapture --test-threads=1` (2 passed,
1307 s; debug build, a local relay from `net_harness`, synthetic data). They were not
committed. No phone and no production relay (`NV`). The other rows come from reading source.

### Notes on rows above

| ID | Note at `de328a1` |
|----|-------------------|
| **R-7 (b)** | Still **OPEN**. Fix in review: PR #157 (removes the Bluetooth permissions and the unused BLE, Solana and PSI-discovery stubs; not merged). |
| **R-10** | Still **OPEN**. Fix in review: PR #158 (a missing history number is skipped by the record build, pages and the summary; not merged). |

### New rows

| ID | Sev | Item | Status | Evidence (`main` @ `de328a1`) | Label |
|----|-----|------|--------|-------------------------------|-------|
| **R-13** | HIGH (needs the user to resolve the conflict) | **A false session conflict dead-ends the conversation.** Trigger: Alice, whose identity key is the greater one, starts a session with Bob while Bob is offline. Anyone who can write to Alice's mailbox stores an 84-byte handshake naming Bob. It is built from public bytes only, and today anyone who reaches the relay can do this. Alice's device flags a conflict, and her user resolves it, which removes Alice's session and sets accept-only. Bob then comes online and accepts Alice's original handshake and first message, so he holds an established session. Consequence: Alice waits for a handshake from Bob that never comes. Bob's messages stay undecrypted in her mailbox. Her first text shows `NotDelivered` although Bob received it, her later texts stay `Queued`, and Bob's texts stay `Transmitted`. Restarting either device does not help, and a second resolve is refused on both sides. With the keys the other way round the conflict clears by itself once Bob confirms the session, because only the greater key may resolve. `docs/NET-MESSAGING.md` section 10 said resolving a false conflict "only delays the conversation"; corrected in this PR. | **OPEN**: needs a design decision; options in PR #159 (`docs/SESSION-RECOVERY-OPTIONS.md`) | Conflict flagged for any handshake from a peer whose session here is an unconfirmed start of our own: `crates/mobile-ffi/src/network.rs:921-931`. Resolve removes the session and sets accept-only: `crates/mobile-ffi/src/network/chat.rs:675-696`. An accept-only device never starts a session (`:778`); only a confirmed session clears the flag (`:768-773`). A message without a session is kept: `network.rs:992`. Bob's established session cannot be removed: `crates/core-protocol/src/messaging/removal.rs:75-77`. Probe `probe_forged_conflict_then_resolve`: the final states above; unchanged after both devices restart; `resolve_session_conflict` refused on both with "no session conflict with this contact". | `RV` (probe); `SV` |
| **R-14** | HIGH (on this skill's scale: a remote party permanently desynchronises one direction; needs more than 1000 consecutive losses) | **More than `MAX_SKIP` lost messages in one sending chain stop that direction for good.** A receipt is a ratchet message, and it leaves the outbox as soon as the relay accepts it. If the relay then loses it (it keeps mailboxes in memory, so a restart is enough) or anyone deletes it (DELETE is unauthenticated, R-9), that chain position is gone. A few losses only delay delivery: the text is sent again and gets a new receipt. But once more than 1000 consecutive messages of one sending chain are lost, the receiver refuses every later message of that chain (`SkipLimit`, read as `Crypto`, dropped and deleted). The chain does not restart: the sender moves to a new chain only after receiving the peer's next ratchet key, and the peer sends that only in a message it can no longer get through. | **OPEN**: needs a design decision; options in PR #159 | `MAX_SKIP = 1000` (`crates/core-crypto/src/ratchet.rs:41`), the check (`:296-299`). A receipt leaves the outbox on relay acceptance (`crates/mobile-ffi/src/network.rs:881-883`). An undecryptable message is dropped (`:993-996`). Probe `probe_many_lost_receipts`, run in 1002 rounds: Alice sends a text, Bob syncs twice, and a third party deletes everything stored for Alice (3355 envelopes in all). Afterwards Alice dropped every message from Bob in each round (6 to 14 per round). Her texts stayed `Transmitted` and Bob's new text never arrived. After both devices restarted the same held (986 dropped in one round). | `RV` (probe); `SV` |
| **R-15** | LOW | **A text that is never acknowledged stays `Transmitted` for good.** It is sent again at most every 5 minutes for as long as the app is open, with no limit. There is no failed state: `NotDelivered` is reached only through a conflict resolution or a restart after a refusal. There is also no user action to give the text up. R-13 and R-14 are cases of this. | **OPEN**: needs a product decision (PR #159, section 4) | States (`crates/mobile-ffi/src/network/chat.rs:54-71`); `NotDelivered` set by `resolve_session_conflict` (`:675`) and `restart_after_refusal` (`:460`); `retransmit_wait`, capped at `RETRANSMIT_CAP` (`crates/mobile-ffi/src/network.rs:770-776`, `:212`); `abandon_outgoing` is `pub(crate)` and not exported (`crates/mobile-ffi/src/messaging_api.rs:320`). | `SV` |
| **R-16** | LOW | **A refusal lost after the relay stored it is not repeated until the responder restarts.** A responder refuses each refused handshake at most once per process. The initiator retransmits the same handshake, so a refusal the relay lost, or that someone deleted, leaves the initiator waiting in `AwaitingPeer` until the responder's process restarts. Its texts are pending, so the initiator cannot remove the session, and there is no conflict to resolve. `docs/NET-MESSAGING.md` section 6 states the code's rule. Section 8 said such a refusal is "sent again only after 10 minutes"; corrected in this PR. | **OPEN**: a liveness fix in the network layer (for example, refuse again once `REFUSAL_INTERVAL` has passed) | `sent_for` checked (`crates/mobile-ffi/src/network.rs:1046`) and recorded on a stored refusal (`:1103`); `REFUSAL_INTERVAL` (`:201`). That the initiator has no way out is read from `removal.rs:78-81` and `chat.rs:678-680`. | `SV`; no way out `INF`; not exercised (`NV`) |
| **R-17** | LOW | **Android shows "Connected" while rounds fail on the device.** The link state counts only report errors that start with `network:`. Any other error in a round's report leaves the banner at "Connected to the development relay" and is shown nowhere: a storage error such as R-10's, a refused handshake, a session error. | **OPEN**: an Android task | `reachedRelay` (`android/app/src/main/kotlin/com/arcium/messenger/messaging/MessengerService.kt:182`), used at `:165-171`; the banner (`android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/ContactsScreen.kt:115`). | `SV` |
| **R-18** | INFO | **Android hardening not present.** (a) No `FLAG_SECURE`, so screenshots and the recent-apps preview show the chat. (b) The Keystore key that wraps the master key is created without StrongBox, unlocked-device or user-authentication requirements. (c) `allowBackup="false"` without `dataExtractionRules`, so device-to-device transfer on Android 12 and later is not excluded; this is already listed as untested in "Update 2026-11-06". Each item is a choice with costs: StrongBox is not on every device, and user authentication would block a future background sync. | **OPEN**: an Owner choice per item | (a) no `FLAG_SECURE` under `android/app/src/main`; (b) `KeyGenParameterSpec.Builder` (`android/app/src/main/kotlin/com/arcium/messenger/security/MasterKeyProvider.kt:150-157`); (c) `android/app/src/main/AndroidManifest.xml:17`, no `dataExtractionRules` attribute. | `SV`; device behaviour `NV` |
| **R-19** | INFO (pre-deploy; cost and rule conformance, no secrecy impact: the circuit is public) | **The PSI circuit is registered as on-chain, not off-chain.** `init_psi_intersect_comp_def` passes no circuit source (`None`), and the localnet test asserts that the stored source is `OnChain` and uploads the circuit into raw circuit accounts. The doc comments on the same instruction say OffChainCircuitSource with only the 32-byte hash on chain, and so does `CLAUDE.md` («OffChainCircuitSource»: "НИКОГДА не встраивай circuit в смарт-контракт"). A devnet deploy as the code stands would store the whole circuit on chain. Found while aligning `docs/HOME-DEPLOY.md` (PR #161). | **OPEN** — Owner decision before any deploy: switch to an off-chain source (URL plus hash) or restate the rule | `init_computation_def(&*ctx.accounts, None)` (`arcium-psi/programs/arcium-psi/src/lib.rs:42`) under comments claiming OffChainCircuitSource (`:37-38`, `:186`); the test expects `circuitSource.onChain` (`arcium-psi/tests/src/localnet/psi.localnet.ts:166-167`) and exercises `uploadCircuit` (`:181-188`). The `arcium-test` CI job runs that test (log not read for this row). | `SV`; CI `NV` |

---

## Update 2026-11-14: R-7 (b), R-10 and R-17 fixed (`main` @ `63b606d`)

**Snapshot:** `main` @ `63b606d2941b327c94e2635eaaf1f7ba9152a1d2`, the merge commit of
PR #163. Only the rows named here change; every other row keeps the snapshot it cites.
Each `path:line` below was re-read at `63b606d`. Labels as in "Update 2026-11-13".

**Runtime evidence.** At `0a8dbd4` (the merge of PR #160), `cargo test --workspace --locked`:
exit 0, 493 passed, 0 failed, 4 ignored; `cargo clippy --workspace --locked -- -D warnings`:
exit 0 (run locally on 2026-11-14). `0a8dbd4` → `63b606d` changes only files under
`android/` (`git diff --stat`), so no Rust source differs. Every check run on the PR heads was
success before each merge: PR #157 head `bdb194a` (19 check runs, including Android CI
`build`, `connected-tests` and `two-devices`), PR #158 head `c3ca851` (18), PR #163 head
`25f416a` (18, including `build`, which runs the JVM tests, `connected-tests` and
`two-devices`). Push CI on the merge commits `3e4e0c3`, `ddca7cc` and `0a8dbd4`: every run
success. The merges were made on the Owner's instructions of 2026-11-14. Emulators and a
local relay only; no phone (`NV`).

| ID | Status at `0a8dbd4` | Evidence (`main` @ `0a8dbd4`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-7 (b)** (Bluetooth permissions for the BLE stub) | **FIXED — merged** in PR #157 (merge `3e4e0c3`). The manifest requests only `INTERNET` and `ACCESS_NETWORK_STATE`. The unused stubs `BluetoothMeshManager`, `SolanaClient` (with the `SOLANA_RPC_URL` build field and Gradle property) and `ContactRepository` are deleted. `MessageRepository` is kept because two tests use it. With R-7 (a), (c) and (d) fixed earlier, every part of R-7 is now fixed. | `android/app/src/main/AndroidManifest.xml:4`, `:6`; the three files are absent under `android/app/src/main/kotlin/com/arcium/messenger/`. Independent review (`engineering-code-review` and `arcium-security-review`, full coverage): no security findings. | `SV`; CI `RV`; install-time behaviour on a phone `NV` |
| **R-10** (a missing history entry fails more) | **FIXED — merged** in PR #158 (merge `ddca7cc`). A missing entry number is skipped by every history read. Pages walk back over a gap and still hold up to `limit` entries; an empty page still means the beginning. An entry that exists but cannot be read is still an error. Without gaps, every read returns what it returned before. | `entries_in` (`crates/mobile-ffi/src/network/chat.rs:898`), `newest_before` (`:913`), the summary's last entry (`:527`), `open_entries` (`:931`, skip at `:936`), the record build in `open_seqs` (`:949`, skip at `:964`). Tests: `tests::history_paging::a_missing_entry_is_skipped_rather_than_failing_every_read` (`crates/mobile-ffi/src/tests/history_paging.rs:262`) and `…::an_open_entry_missing_from_the_store_is_skipped_by_rounds` (`:311`). Both fail on `de328a1`'s `chat.rs` with "storage error: key not found" and pass here. Specification: `docs/NET-MESSAGING.md:495`. **Remaining:** a damaged store is neither detected nor repaired, and the user is not told that an entry is gone (D-009 / F-10: the store claims no row-set integrity). A record number whose entry went missing stays in the open-entry record, harmlessly. | `SV`, tests `RV` |
| **R-17** (Android shows "Connected" while rounds fail) | **FIXED — merged** in PR #163 (merge `63b606d`). A round that reached the relay but reported another error is `RelayLink.Online` with that error as `problem`. The round-budget notice is not counted, since it is not an error (`docs/NET-MESSAGING.md` section 7). The banner on the contacts and chat screens then reads "Connected to the development relay, but the last sync reported: …" in the error colour. A network error is still `Offline`, with the same reason as before. | `RelayLink.Online` (`android/app/src/main/kotlin/com/arcium/messenger/messaging/MessengerService.kt:41`), `BUDGET_NOTICE` (`:55`), `linkAfterRound` (`:62`), used at `:197`; the banner (`android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/ContactsScreen.kt:117`). JVM test `RelayLinkTest` (`android/app/src/test/kotlin/com/arcium/messenger/messaging/RelayLinkTest.kt`: a clean round, the notice alone, local errors with and without it, network errors with others). **Remaining:** the banner shows Rust's error text as it is, without advice. The notice is matched by a text prefix that copies the Rust constant `BUDGET_EXHAUSTED`. There was no independent review of this PR. | `SV`; CI `RV`; phone `NV` |
| **F-15 (a)** (Solana RPC path bypasses Tor) | Cross-reference only; the status is unchanged. The cited `SolanaClient.kt` was deleted by PR #157, so the app now has no Solana RPC path at all. The design concern returns when PSI is wired into the app (F-4, F-14, R-19). | `android/app/src/main/kotlin/com/arcium/messenger/network/SolanaClient.kt` absent at `0a8dbd4` | `SV` |

---

## Update 2026-11-14: delete a contact (`main` @ `6714921`)

**Snapshot:** `main` @ `67149214cb2da6084b4ea4f6181deb03d6287e7f`, the merge commit of PR #165
(session recovery option C of `docs/SESSION-RECOVERY-OPTIONS.md`, chosen under the Owner's
delegation of 2026-11-14). Only the notes below are added; every row keeps its snapshot and
status. Each `path:line` was re-read at `6714921`.

**Runtime evidence.** At `6714921`, `cargo test --workspace --locked`: exit 0, 507 passed,
0 failed, 4 ignored (local run, 2026-11-14). Every check run on PR #165's head `826d2b5` was
success (20 runs; `two-devices` passed on one re-run after an Android SDK download failure
that happened before any test ran). An independent review (`engineering-code-review`,
`arcium-security-review`, full coverage) found nothing a remote party can trigger. Its MEDIUM
finding (writes outside rounds re-creating a deleted contact's records) and LOW finding (a
damaged outbox record read as delivered) were fixed in the PR. Emulators and a local relay
only; no phone (`NV`).

| ID | Note at `6714921` | Evidence | Label |
|----|-------------------|----------|-------|
| **R-13** (false conflict dead end) | Still **OPEN**. Its cause is unchanged: a handshake alone still raises the conflict. A **way out now exists**: both users delete each other (`delete_contact`) and exchange cards again, and the next texts are delivered both ways. Undelivered texts are lost, and the peer is told nothing. Options A and B of `docs/SESSION-RECOVERY-OPTIONS.md` remain for removing the cause and for recovering without both users acting. | `Messenger::forget_peer` (`crates/core-protocol/src/messaging/removal.rs:154`, one transaction in `forget_listed`, `:204`); `NetworkMessenger::delete_contact` (`crates/mobile-ffi/src/network/chat.rs:737`); every chat write checks the card in its own transaction (`pinned_in`, `:438`). Test `tests::delete_contact::deleting_each_other_ends_the_dead_end_of_a_false_conflict` (`crates/mobile-ffi/src/tests/delete_contact.rs:141`) reproduces the dead end and then the recovery. Specification: `docs/S2-B2-DURABLE-MESSAGING.md:294`, `docs/NET-MESSAGING.md:492`. | `SV`, tests `RV` |
| **R-14** (more than `MAX_SKIP` lost messages) | Still **OPEN**, with the same way out as R-13. It was not reproduced end to end with a delete (`NV`); the mechanism is the same, since a delete removes the session in any state. | as for R-13 | `SV`; recovery `INF` |
| **R-15** (no failed state, no give-up) | Still **OPEN**. Deleting the contact now gives up every pending text, which is marked abandoned and never shown as delivered. A per-text cancel and a failed state are still missing. | `tests::delete_contact::a_text_without_a_receipt_is_abandoned_by_the_delete_not_delivered` (`delete_contact.rs:270`) | `SV`, test `RV` |
| **X-4** (delivery consistency) | Cross-reference only. A third exported path now takes texts out of the outbox: `delete_contact`. It marks them abandoned, also when an outbox record cannot be decoded (abandoned by the id in its key). The export guard allows exactly `resolve_session_conflict` and `delete_contact`. | `crates/mobile-ffi/src/tests/ack_probe.rs` (`neither_outbox_removal_is_exported_through_uniffi`); `core_protocol` test `forgetting_marks_an_undecodable_outbox_message_abandoned` | `SV`, tests `RV` |

**Limits.** Both users must delete. A sync round that runs at the same time as
`delete_contact` can start a new session for the deleted peer; the Android app runs both on
its one sync thread (`MessengerService.callBetweenRounds`), and the Rust doc states the
requirement for any other caller. Deleting the contact also removes the identity pin, so a
re-add trusts whatever card the user enters, as a first add does.

---

## Update 2026-11-14: R-16 fixed (`main` @ `6d6acea`)

**Snapshot:** `main` @ `6d6aceaf236e01f20580a2c18c2d36064f3e918d`, the merge commit of PR #167.
Only the row named here changes; every other row keeps the snapshot it cites. Each
`path:line` was re-read at `6d6acea`.

**Runtime evidence.** On PR #167's head `fa7a0c9` (based on `6714921`),
`cargo test --workspace --locked`: exit 0, 508 passed, 0 failed;
`cargo clippy --workspace --locked --all-targets -- -D warnings`: exit 0 (local run,
2026-11-14). `6714921` → `6d6acea` changes no Rust source except PR #167's (`git diff --stat`:
only `crates/mobile-ffi/src/network.rs` and `crates/mobile-ffi/src/tests/first_contact.rs`
under `crates/`). Every check run on the head was success (18 runs, including `two-devices`
and `connected-tests`). An independent review found no findings. The merge was made on the
Owner's instruction of 2026-11-14 ("мёрдж #167"). Local test relay only; a real relay restart
and a phone are `NV`.

| ID | Status at `6d6acea` | Evidence (`main` @ `6d6acea`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-16** (a lost refusal is not repeated until the responder restarts) | **FIXED — merged** in PR #167 (merge `6d6acea`). The per-process record of refused handshakes (`sent_for`) is gone. A retransmitted handshake is refused again once `REFUSAL_INTERVAL` (10 minutes) has passed since the last refusal to that contact; the per-contact limit is unchanged (at most one refusal per contact per interval). A repeated refusal cannot disturb a newer session: only the current unconfirmed session whose handshake hash matches is restarted. No wire or record format changed. **Remaining:** after a loss the initiator can wait up to the interval for the repeat; the limit is in memory, so a restart may send one more (as before). | `queue_refusal` (`crates/mobile-ffi/src/network.rs:1032`, the per-contact check `:1040-1047`, recorded `:1100`); `REFUSAL_INTERVAL` (`:200`). Tests: `tests::first_contact::a_lost_refusal_is_sent_again_once_the_interval_has_passed` (`crates/mobile-ffi/src/tests/first_contact.rs:326`; fails on `6714921`'s `network.rs`, passes here), `…::a_retransmitted_handshake_is_refused_once_per_interval` (`:294`), `…::a_second_refusal_to_one_contact_waits_for_the_interval` (`:250`). Specification: `docs/NET-MESSAGING.md:299-304`. | `SV`, tests `RV`; real relay restart `NV` |

---

## Update 2026-11-14: R-15 fixed (`main` @ `2cc79ff`)

**Snapshot:** `main` @ `2cc79ff4fff37d525bdb2240640149870b8a5079`, the merge commit of PR #169.
Only the rows named here change; every other row keeps the snapshot it cites. Each
`path:line` was re-read at `2cc79ff`.

**Runtime evidence.** On `6d6acea` plus PR #169 (its head `5632ab6`; `6d6acea` → `2cc79ff`
differs from that only by tracker PR #168, docs only), `cargo test --workspace --locked`:
exit 0, 515 passed, 0 failed, 4 ignored; `cargo clippy --workspace --locked --all-targets --
-D warnings`: exit 0 (local run, 2026-11-14). Every check run on the head was success (20
runs, including Android CI `build`, which runs the JVM tests, `connected-tests` and
`two-devices`). An independent review (`engineering-code-review`, `arcium-security-review`,
every changed file read in full) found no way for a text to read `Delivered` without the
peer's receipt; its MEDIUM finding (a text committed by a concurrent `refresh` published
once after the cancel) and a JVM-test import error were fixed in the PR. The merge was made
on the Owner's instruction of 2026-11-14 ("мёрдж #169"). Emulators and a local relay only;
no phone (`NV`).

| ID | Status at `2cc79ff` | Evidence (`main` @ `2cc79ff`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-15** (an unacknowledged text stays `Transmitted` for good; no give-up) | **FIXED — merged** in PR #169 (merge `2cc79ff`), as a per-text user cancel (the product decision taken under D-026/D-027 of the continuity records). `cancel_text` marks an own `Queued`, `Pending` or `Transmitted` text `Cancelled` in one transaction, then abandons its committed message; `publish_pending` abandons, instead of sending, any text whose entry reads `Cancelled` (a crash between the two steps, or a text another thread commits after the mark). A receipt already taken makes the entry `Delivered`; `Cancelled` → `Delivered` is the only move out of `Cancelled`. `Cancelled` claims nothing about the peer: a copy the relay already accepted may still be accepted there. Android offers "Cancel" (with a confirmation) on texts not yet final, run between rounds, and "Send again" (a new message) on cancelled ones. No wire, protocol or crypto change. **Remaining:** there is still no automatic give-up: a text the user does not cancel is retransmitted for as long as the app runs (by choice; "Not in this package" of the work plan). A crash inside a cancel that a receipt races can leave a delivered text `Cancelled`. A build without the new state code (6) reads such an entry as corrupt (downgrade). A round already past the publish check may send the text once more (Android cancels between rounds). | State and code (`crates/mobile-ffi/src/network/chat.rs:77`, `:89`, `:101`); the transitions (`:470`); `cancel_text` (`:751`); `cancelled_text` (`:1240`), checked in `publish_pending` (`crates/mobile-ffi/src/network.rs:867`). Tests `tests::cancel_text::*` (`crates/mobile-ffi/src/tests/cancel_text.rs:86`, `:122`, `:147`, `:180`, `:198`, `:229`) and `tests::network_crash::a_sender_killed_while_cancelling_never_sends_the_text` (`network_crash.rs:300`; with the `publish_pending` check disabled it fails). Android: `ChatScreen.kt:287`, `:291`; `ChatViewModel.kt:194`; JVM test `CancelActionsTest`. Specification: `docs/NET-MESSAGING.md:517`. | `SV`, tests `RV`; phone `NV` |
| **X-4** (delivery consistency) | Cross-reference only. A third exported caller of `abandon_outgoing` exists, `cancel_text`; the export guard lists it explicitly (`ALLOWED`, three names) and still checks every other exported method. `Delivered` still comes only from an acknowledged send record. | `crates/mobile-ffi/src/tests/ack_probe.rs:230`, `:253` | `SV`, test `RV` |

---

## Update 2026-11-14: R-18 (a) and (c) fixed (`main` @ `92ad8eb`)

**Snapshot:** `main` @ `92ad8eb4ac7e3c50579eab462562882012f7243f`, the merge commit of PR #171.
Only the row named here changes; every other row keeps the snapshot it cites. Each
`path:line` was re-read at `92ad8eb`.

**Runtime evidence.** Every check run on PR #171's head `bd596d0` was success (18 runs,
including Android CI `build`, which runs the JVM tests, Android Instrumentation
`connected-tests` on an API 30 emulator, and `two-devices`). No Rust source changed. There
was no local Android build (no SDK in the session). The merge was made on the Owner's
instruction of 2026-11-14 ("мёрдж #171"); the choice of items followed the Owner's
delegation of the same day (continuity record D-029). Emulators only; no phone (`NV`).

| ID | Status at `92ad8eb` | Evidence (`main` @ `92ad8eb`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-18** (Android hardening not present) | **PARTIAL — (a) and (c) fixed, merged** in PR #171 (merge `92ad8eb`); **(b) deferred**. (a) `MainActivity` sets `FLAG_SECURE`, so the system keeps the window out of screenshots, screen recordings and the recent-apps preview; the user cannot screenshot their own chats either. (c) `android:dataExtractionRules` excludes every domain, device-protected storage included, from cloud backup and device-to-device transfer on Android 12 and later; `allowBackup="false"` covers older versions. (b) StrongBox and Keystore key flags stay as they were: emulators have no StrongBox, so a fallback could not be verified, and a failing key creation would block start-up; an unlocked-device or user-authentication requirement would also block the planned background receive. It waits for a phone test. | (a) `android/app/src/main/kotlin/com/arcium/messenger/MainActivity.kt:24`; instrumentation test `ui/SecureWindowInstrumentationTest` (`android/app/src/androidTest/kotlin/com/arcium/messenger/ui/SecureWindowInstrumentationTest.kt:25`). (c) `android/app/src/main/AndroidManifest.xml:10-11`, `android/app/src/main/res/xml/data_extraction_rules.xml`; JVM test `security/BackupRulesTest` (`android/app/src/test/kotlin/com/arcium/messenger/security/BackupRulesTest.kt:25`, `:32`). (b) unchanged: `KeyGenParameterSpec.Builder` (`android/app/src/main/kotlin/com/arcium/messenger/security/MasterKeyProvider.kt:150`). | `SV`, CI `RV`; phone behaviour `NV` |

---

## Update 2026-11-14: option A (R-13), R-19 and background receive (`main` @ `efd4c0e`)

**Snapshot:** `main` @ `efd4c0edee678710107a4f532907048145767064`, the merge commit of PR #174.
Only the rows named here change; every other row keeps the snapshot it cites. Each
`path:line` was re-read at `efd4c0e`. The three PRs were merged on the Owner's instruction
of 2026-11-14 ("173, 175, 174 … Исполняй"); the designs follow the Owner's decisions of the
same day (continuity record D-029).

**Runtime evidence.**
- PR #174 (head `0a75fa7`): `cargo test --workspace --locked` 532 passed, 0 failed, and
  `cargo clippy --workspace --locked --all-targets -- -D warnings` exit 0 at its review fix
  `b2d1088`; the merge after it brought in Android and docs only. 19 check runs success on
  the head.
- PR #175 (head `361d5d1`): 12 check runs success (Arcium CI, two runs).
- PR #173 (head `cb38d45`): 18 check runs success, including Android CI `build` (JVM tests),
  `connected-tests` and `two-devices`.
- Each PR had an independent review (`engineering-code-review`, `arcium-security-review`)
  before the merge, and its findings were fixed in the PR. #175 was reviewed by the session
  agent, not a separate one.
- Emulators, a local relay and localnet only: no phone, no production relay, no devnet
  (`NV`).

| ID | Status at `efd4c0e` | Evidence (`main` @ `efd4c0e`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-13** (a false conflict dead-ends the conversation) | **PARTIAL — the forgeable trigger is removed** (option A, PR #174, merge `efd4c0e`). A handshake that arrives beside this device's own unconfirmed session is recorded there and raises nothing; the conflict is raised only when the contact's first message under that handshake authenticates (in memory: nothing written, no one-time prekey consumed, our session untouched). A forged handshake or message therefore no longer leads to the dead end. **Remaining:** a genuine handshake and first message replayed later can still raise a conflict when this device never accepted that handshake and its one-time prekey is still current; a dead end then also needs the contact to have given that session up, its messages withheld until the resolve, and the user to resolve (S2-B2 section 4c). The way out stays deleting the contact on both devices. Option B is still open. Two steps beyond the option A outline, approved with the merge: an unanswerable handshake beside our session queues the R-1 refusal, and the conflict flag moved to a new bit (the old one, raised by a handshake alone, is no longer read). *(Note 2026-12-17, `e37c4c2`: a dead end of a resolved conflict is also reached with no replay and no attacker: ordinary timing, a reset on the contact's side and the user resolving reach it (`docs/PRE-CONFIRMATION-DESIGN.md` section 3); since PR #349 a withdrawal notice ends it, with residuals; see "Update 2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count".)* | `Messenger::record_handshake_beside` (`crates/core-protocol/src/messaging/beside.rs:56`), `first_message_authenticates` (`:130`), `discard_beside` (`:169`); `responder_session` (`crates/mobile-ffi/src/lib.rs:1028`), `beside_authenticates` (`:1217`); the message branch (`crates/mobile-ffi/src/network.rs:1028`), `record_beside` (`:1089`); `FLAG_CONFLICT` (`crates/mobile-ffi/src/network/chat.rs:47`). Tests `tests::false_conflict::*` (`crates/mobile-ffi/src/tests/false_conflict.rs:176`, `:227`, `:269`, `:341`, `:417`, `:462`, `:495`; the first seven fail on `4266537`), `messaging::tests::beside`, two crash tests. Specification: `docs/S2-B2-DURABLE-MESSAGING.md:200`. | `SV`, tests `RV`; replay residual `INF` |
| **R-19** (PSI circuit registered on chain) | **FIXED in code — merged** in PR #175 (merge `fcabf55`); **not yet deployable**. `init_psi_intersect_comp_def` registers an off-chain source: a release URL and the SHA-256 of the compiled `build/psi_intersect.arcis`, both program constants, so no caller chooses them. The arcium-build CI job fails if the constant, `build/psi_intersect.hash` and the URL disagree, or if the built program lacks the URL. The localnet MPC scenarios run on a build with `ARCIUM_PSI_LOCALNET_ONCHAIN_CIRCUIT` set (the localnet Arx nodes refuse private-address URLs); the deploy build is checked for its registration only. **Remaining:** the circuit file is not published (that needs the Owner's approval, `docs/HOME-DEPLOY.md` Step 1b); no computation has run against the off-chain source; whether the Arx nodes follow GitHub's redirect is unknown. | `PSI_INTERSECT_CIRCUIT_HASH` (`arcium-psi/programs/arcium-psi/src/lib.rs:18`), `PSI_INTERSECT_CIRCUIT_URL` (`:29`), `psi_intersect_circuit_source` (`:39`), used at `:88`; the "Verify build artifacts" step and the `off-chain-registration` scenario in `.github/workflows/arcium-ci.yml`. | `SV`, CI `RV`; fetch by Arx nodes `NV` |
| **R-18** (Android hardening) | Note only; status unchanged (PARTIAL). With background receive on, the store stays open with its key in memory while the service runs, also on a locked device; an unlocked-device or user-authentication key flag (item b) would bear on starting the process without the user, which the service does not do. *(Note 2027-01-02, `82b8916`: since PR #431 it does, after a reboot; see "Update 2027-01-02: background receive after a reboot (R-100, 1.2 A-6)".)* | `android/README.md:77` ("Background receive") | `SV` |
| **R-5** (retransmission) | Note only; status unchanged. Retransmission now also runs while the app is closed if the user turned background receive on (PR #173, merge `d36a95e`): an idle round every 30 s instead of 4 s on screen; the backoff is unchanged. Battery and data cost not measured. | `BACKGROUND_IDLE_DELAY_MS` and `idleDelayMs` (`android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundRules.kt:58`, `:61`); `BackgroundReceiveService` (`android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundReceiveService.kt:44`) | `SV`; cost `NV` |

---

## Update 2026-11-14: production relay (`main` @ `bd5dfed`)

**Snapshot:** `main` @ `bd5dfed0206e796ae8ea6793ac0f42df5ee709ca`. The relay work is the
merges of PRs #179 (`9c36cf0`), #180 (`9b3f54f`), #181 (`b41050d`) and #182 (`bc0dc19`); the
merge after them, PR #183, changed instruction files only. Only the rows named here change;
every other row keeps the snapshot it cites. Each `path:line` was re-read at `bd5dfed`. The
four PRs were merged on the Owner's instruction of 2026-11-14 ("мёрдж #179, #180, #181,
#182"); the Owner delegated the relay design (continuity record D-032).

**Runtime evidence.**
- PR #179 (head `e3a0578`): 18 check runs success; `cargo test --workspace --locked` 543
  passed locally.
- PR #180 (head `a830d99`): 18 check runs success; 572 passed locally (stable 1.100).
- PR #181 (head `9385596`): 19 check runs success, including Android CI `build`,
  `connected-tests` and `two-devices`; 580 passed locally.
- PR #182 (head `95498de`, docs only): 12 check runs success.
- Each code PR had an independent review (`engineering-code-review`,
  `arcium-security-review`), and its findings were fixed in the PR. The review of #181
  found the R-9 residual below with a probe (not committed).
- Loopback only. No real server, no phone and no release build ran (`NV`).

| ID | Status at `bd5dfed` | Evidence (`main` @ `bd5dfed`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-9** (a reader of a mailbox learns whom its owner has pinned) | **OPEN — narrowed.** On a `RELAY_PROTOCOL_V2` relay a stranger can no longer read, delete or replace a mailbox: FETCH, FETCH_AFTER, DELETE and PUT_BUNDLE are answered only for the owner who authenticated on that connection, over TLS 1.3 to the pinned relay key. Release builds of the app accept only V2. **Remaining:** anyone may SEND (first contact needs it), and the SENDs accepted before FULL count a mailbox's free places. Planting forged messages that name X, waiting for the owner's round and counting again shows whether they were kept, that is, whether X is pinned (probe in the #181 review: with a cap of 10, 7 places left after forged messages from a pinned X against 10 from a stranger). The attack fills the mailbox, so it is visible. The relay's operator reads everything; V1 (development builds) is unchanged. The keep-versus-delete rule itself is unchanged. | `Session::screen` (`crates/relay/src/server.rs:539`); `NetworkMessenger::connect_owner` (`crates/mobile-ffi/src/network.rs:570`); keep on `NoSession` (`:1092`); `relayChoice` (`android/app/src/main/kotlin/com/arcium/messenger/messaging/RelayRules.kt:30`, V1 refused at `:35`); `docs/NET-MESSAGING.md:131`, `:489`. Tests `tests::relay_v2::only_a_mailboxs_owner_can_read_or_delete_it_or_publish_its_bundle` (`crates/mobile-ffi/src/tests/relay_v2.rs:85`), `v2_tests::without_auth_only_send_and_get_bundle_are_answered` (`crates/relay/src/v2_tests.rs:151`), `v2_tests::after_auth_another_owners_mailbox_and_bundle_are_unauthorized` (`:125`). | `SV`, tests `RV`; residual `RV` (probe, not committed) |
| **R-14** (more than `MAX_SKIP` lost messages stop a direction) | **OPEN — narrowed.** Two of its causes are closed for a relay run as `docs/RELAY-DEPLOY.md` describes (V2 with `--db`). A restart no longer loses accepted envelopes: SEND, DELETE and a changed bundle are committed to SQLite (WAL, `synchronous=FULL`) before the answer. And strangers can no longer delete receipts (DELETE needs the owner's AUTH, as for R-9). **Remaining:** the relay's operator can still delete or withhold; a relay without `--db`, and any V1 relay, keep the old behaviour; more than 1000 consecutive losses in one sending chain still stop that direction, and the way out is still deleting the contact on both devices. | write-through in `handle` (`crates/relay/src/server.rs:642`, `:699`, `:734`); `Disk::store_envelope` (`crates/relay/src/disk.rs:243`), `synchronous` set at `:124`; `MAX_SKIP` unchanged. Tests `a_relay_with_a_database_keeps_mailboxes_and_bundles_across_restarts` (`crates/relay/src/lib.rs:118`), `v2_tests::persistence_works_under_v2` (`crates/relay/src/v2_tests.rs:220`). | `SV`, tests `RV`; power loss `NV` |
| **R-8** (one full mailbox stopped every round) | Note only; status unchanged (FIXED, with its remaining item). The remaining item — delivery to a full mailbox's owner stays blocked until it has room — is not closed by V2: V2 authenticates owners, not senders, so anyone can still fill a mailbox. New for every relay: the envelope bytes of all mailboxes together are capped (default 1 GiB, refused with FULL beyond it). | `RelayConfig::max_total_bytes` (`crates/relay/src/server.rs:98`), default at `:107`; `Session::screen` lets SEND through unauthenticated (`:542`). | `SV` |

---

## Update 2026-11-15: R-20 … R-22 and status words (`main` @ `3f104e9`)

**Snapshot:** `main` @ `3f104e941147d52a5f9e59ac65ea622a640fe6ad` (the merge of PR #187).
Three new rows, found by the project classification pass of 2026-11-15 and each re-read in
source at `3f104e9` for this update; a note on H-7's anchors; and the status words used from
here on. No earlier row is changed. Nothing here was reproduced at runtime: the labels say
what was read and what is inferred.

### New rows

| ID | Sev | Item | Anchor (`main` @ `3f104e9`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-20** | LOW | **Cancelling texts that were already encrypted leaves a hole in the sending chain.** `send` encrypts at once and commits the new chain state with the outbox record, so the message number is used up (`ns += 1`). `cancel_text` then abandons the pending message: it leaves the outbox and is never sent, and nothing gives the number back. The receiver sees a gap; each gap stores skipped keys (see R-21), and a gap of more than `MAX_SKIP` (1000) in one chain makes the receiver refuse every later message of that chain — the same dead end as R-14. **Status: OPEN.** | `crates/core-protocol/src/messaging.rs:426-462` (`send`, encrypt then commit); `crates/core-crypto/src/ratchet.rs:182-194` (`encrypt`, `ns += 1`); `crates/mobile-ffi/src/network/chat.rs:764-800` (`cancel_text` → `abandon_outgoing`); `crates/core-protocol/src/messaging/removal.rs:22-45` (`abandon_outgoing`, no chain change); `ratchet.rs:41, 297` (`MAX_SKIP`) | `SV` (mechanism); `INF` (reachability: needs the local user to cancel more than 1000 encrypted texts in a row with none delivered after them; no remote party causes it) |
| **R-21** | LOW | **A late message whose skipped key was evicted is lost for good, and its sender keeps resending it.** The ratchet keeps at most 2000 skipped keys and drops the oldest first. When a message arrives after its key was dropped, decryption fails, and the round deletes it like any message that does not decrypt (`CoreError::Crypto` → `Fate::Delete`). The sender's outbox holds the same ciphertext and retransmits it until a receipt that cannot come, so the text stays `Transmitted` until the user cancels it (R-15). **Status: OPEN.** | `crates/core-crypto/src/ratchet.rs:131, 148` (`max_skipped: 2000`), `:345-352` (`trim_skipped`, FIFO); `crates/core-crypto/src/ratchet/checkpoint.rs:102` (`MAX_SKIPPED_KEYS = 2000`); `crates/mobile-ffi/src/network.rs:1093-1132` (the `Crypto` branch deletes) | `SV` (mechanism); `INF` (reachability: more than 2000 messages must be missing at once and the evicted one delivered later — loss, or a relay operator that withholds and then releases; R-20's holes count too) |
| **R-22** | INFO | **`last_sent` only grows for the life of the process.** It records each message and handshake the relay accepted (32-byte id, time, count) and is read for retransmission backoff. Entries are inserted and updated, never removed, also not when a message is acknowledged or a contact is forgotten (`forget_peer` says so). Memory only, so a restart clears it; with the foreground receive service the process can live for days. Roughly tens of bytes plus map overhead per message sent. **Status: OPEN.** | `crates/mobile-ffi/src/network.rs:143` (field), `:379` (created), `:869-873` (`mark_sent`, insert only); `crates/mobile-ffi/src/network/chat.rs:906-907` (comment: entries of a forgotten contact stay) | `SV` (no removal: `grep` finds no `remove` or `retain` on `last_sent`); `INF` (size; not measured) |

### Notes on rows above

| ID | Note | Label |
|----|------|-------|
| **H-7** | Anchors drifted, status unchanged (OPEN). The `mobile-ffi` copy sites are now `crates/mobile-ffi/src/lib.rs:266, 422, 432` (the row names `377, 387, 610`); `ratchet/checkpoint.rs:324` and `hybrid.rs:120` still match. The same by-value pattern exists at `crates/relay/src/auth.rs:150, 206`, outside the row. | `SV` |
| **F-17 record** | The closure record cites `CLAUDE.md` sections by older names («Правила работы», «Что за проект»). Since PR #186 (`6f3a5e6`) the file has no such headings; the rule against inventories is in its opening section. The record keeps the snapshot it cites. | `SV` |

### Status words from here on

Earlier rows use several words for the same states (`NOT-FIXED`, `PARTIALLY_FIXED`,
`NEEDS-HOME`, rows with no status word). They keep them; read them by this table. Rows and
updates from this one on use only the five words on the left.

| Word | Meaning | Earlier words read as it |
|------|---------|--------------------------|
| **OPEN** | The defect is present at the cited SHA. "OPEN — narrowed" says part of it was closed. | `NOT-FIXED`; `NOT-FIXED (design)`; an H-row with no status word (H-2, H-6, H-7, H-8: the H-series introduction says the rest are recorded and not fixed) |
| **PARTIAL** | Named parts are fixed; the row lists what is not. | `PARTIALLY_FIXED`; `PARTIAL` |
| **FIXED** | Fixed by a merged PR named in the row. A "remaining item" in a FIXED row is a limit of the fix, not an open defect, unless a later row opens it. | `FIXED — merged`; `FIXED` |
| **ACCEPTED** | The Owner accepted the residual; the row names the decision. | `ACCEPTED` |
| **NOT A DEFECT** | Checked and found harmless as used. | `VERIFIED-BENIGN` |

Severity (`CRITICAL` … `INFO`) is a separate column and never a status. What a row waits for
(home deploy, a phone, an Owner decision) is written in the row, not as a status:
`NEEDS-HOME` is such a blocker, attached to an OPEN row.

---

## Update 2026-11-15: H-7 narrowed (`main` @ `79be252`)

**Snapshot:** `main` @ `79be252` (the merge of PR #190). The H-7 change is PR #189, merged
as `14e77a0` on the Owner's instruction of 2026-11-15. Only the H-7 row changes; every other
row keeps the snapshot it cites. Each `path:line` was re-read at `79be252`.

**Runtime evidence.** PR #189 (head `62ffde8`): 18 check runs success, including
`core-rust`, `connected-tests` and `two-devices`; `cargo test --workspace --locked` 580
passed, 0 failed locally. Its local `arcium-security-review` reported no finding at full
coverage of `hybrid.rs`. Analysis, not proof; compiled code and device memory were not
examined.

| ID | Status at `79be252` | Evidence (`main` @ `79be252`) | Label |
|----|---------------------|-------------------------------|-------|
| **H-7** (copies of secret arrays are not wiped) | **OPEN — narrowed.** `HybridSecretKey` now holds the X25519 secret as a `StaticSecret`, which wipes itself on drop, and `hybrid_decaps` borrows it: the per-decapsulation copy (`StaticSecret::from(sk.x25519)`) is gone. Keygen still leaves one moved-from location, as before. **Remaining:** the four sites that load a secret from stored bytes, where the bytes are already in `Zeroizing` and the unwiped copy is the by-value argument of `StaticSecret::from([u8; 32])`, x25519-dalek 2.0.1's only constructor from bytes. Removing it needs an upstream API or `unsafe`; neither is proposed. The same pattern at `crates/relay/src/auth.rs:150, 206` stays outside the row. Whether any copy persists in memory remains inferred (see H-8). *(Note 2026-12-05: since PR #286 the constructor is `x25519-dalek` 3.0.0's, unchanged in kind, and the test pins `ZeroizeOnDrop` instead of `Zeroize`; see "Update 2026-12-05: RUSTSEC-2026-0620, dalek 3 and arti 0.49". Status unchanged.)* | `crates/core-crypto/src/hybrid.rs:38` (field), `:123` (borrowed in decaps), `:377-380` (test pins `Zeroize` and drop); remaining: `crates/core-crypto/src/ratchet/checkpoint.rs:324`, `crates/mobile-ffi/src/lib.rs:266, 422, 432` *(Note 2026-11-21: the `lib.rs` anchors here moved in PR #241; see "Update 2026-11-21: code locations after the split". Status unchanged.)* | `SV` (code); `RUNTIME_VERIFIED` (tests, PR #189); `INF` (persistence of copies) |

---

## Update 2026-11-16: R-23 and R-24 (C004 NEW-1, NEW-2) (`main` @ `b142ed7`)

**Snapshot:** `main` @ `b142ed732596fce3ea9373750094131e4ebbe798` (the merge of PR #193).
Two findings from the experimental C004 pass of 2026-10-30 (named NEW-1 and NEW-2 there,
found with a harness that was never committed) were not in this tracker. The code they
describe has not changed since. Each is re-read at `b142ed7` and reproduced for this
update with a probe test in a disposable clone; the probes are not committed. Recorded on
the Owner's instruction of 2026-11-16 ("Занеси NEW-1 и NEW-2 в трекер"). No earlier row is
changed.

### New rows

| ID | Sev | Item | Anchor (`main` @ `b142ed7`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-23** (C004 NEW-1) | LOW (availability) | **Skipped-key eviction is not oldest-first once a late message has been read.** A late message's key is taken out with `IndexMap::swap_remove`, which moves the newest stored key into the freed slot. `trim_skipped` evicts from index 0 and assumes that index order is insertion order. After a `swap_remove` at or near the front, the cap evicts a recent key while older ones stay, and the message that key belongs to is lost for good (it fails to decrypt and is deleted, as in R-21). Confidentiality is not affected. The existing FIFO tests insert keys directly and never call `swap_remove`, so they do not see this. **Status: OPEN.** | `crates/core-crypto/src/ratchet.rs:240` (`swap_remove`), `:345-352` (`trim_skipped`), test `trim_skipped_fifo_oldest_evicted_newest_retained` (`:473`) | `SV`; `RUNTIME_VERIFIED` (probe: cap 3; Bob reads m3, then m0 late, then m6; afterwards the older m1 still decrypts and the newer m2 does not) |
| **R-24** (C004 NEW-2) | INFO (defence in depth) | **X3DH accepts low-order X25519 keys from the peer.** Neither `x3dh_respond` nor `x3dh_initiate` checks that a DH output is contributory, and a contact card's DH key is not checked either. With a low-order identity and ephemeral key from the initiator, every DH output is all-zero, so the root key is the same whatever the responder's identity, signed-prekey and one-time-prekey secrets are: anyone can compute it, not only the two parties. Only the party whose keys these are can cause it (the contact itself, or whoever supplied the pinned card), so it cannot reveal more than that party could leak anyway (`INF`). The refusal MAC already makes this check (`was_contributory`); the Ed25519 signing key already rejects small-order points (`verify_strict`). **Status: OPEN.** A fix changes the handshake and needs its own Owner task. | `crates/core-crypto/src/x3dh.rs:125-160` (`x3dh_initiate`), `:169-197` (`x3dh_respond`); `crates/mobile-ffi/src/contacts.rs:38-50` (`Card::decode`); the existing check at `crates/core-crypto/src/refusal_mac.rs:62` | `SV`; `RUNTIME_VERIFIED` at the `x3dh_respond` level (probe: two runs with different responder secrets and peer keys at u = 0 gave the same root key, with and without a one-time prekey); app level `NV` |

### Notes on rows above

| ID | Note | Label |
|----|------|-------|
| **R-21** | Its row says the ratchet drops "the oldest first". R-23 refines that: after a late message has been read, the dropped key need not be the oldest. The loss and its consequence are as R-21 describes. | `SV` |

---

## Update 2026-11-17: R-23 fixed (`main` @ `b1257df`)

**Snapshot:** `main` @ `b1257df0f7cd0b3759e30e3b480a27ffcfc1ccd8` (the merge of PR #196). The fix
was asked for by the Owner on 2026-11-17 ("Делай R-23") and merged on the Owner's
instruction ("мёрдж #196"). Each `path:line` below was re-read at `b1257df`.

**Runtime evidence.** PR #196 (head `dfc0c96`): 18 check runs success, including
`core-rust`, `connected-tests` and `two-devices`. Locally `cargo test --workspace --locked`:
581 passed, 0 failed. The new test fails with the old call put back (`left: [2, 1]`) and
passes with the fix. An independent review with a fresh context (`engineering-code-review`,
`arcium-security-review`, `mbr-integration`) reported only INFO items. A review is analysis,
not proof.

| ID | Status at `b1257df` | Evidence (`main` @ `b1257df`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-23** (skipped-key eviction not oldest-first after a late read) | **FIXED.** A late message's key is now removed with `shift_remove`, which keeps insertion order, so `trim_skipped` evicts the oldest key. **Remaining:** a checkpoint written by the old code keeps the order it had. Keys it reordered stay in that order until each is used or evicted; at most one key is out of place per late read made before the update. The order cannot be rebuilt from the record, so no code change is proposed. | `crates/core-crypto/src/ratchet.rs:242` (`shift_remove`), `:347-355` (`trim_skipped`), test `late_read_keeps_skipped_keys_in_insertion_order` (`:531`); the checkpoint writes the map in order (`crates/core-crypto/src/ratchet/checkpoint.rs:43, 244`) | `SV`; `RUNTIME_VERIFIED` (test; CI on `dfc0c96`); remaining part `INF` (from the code; not observed on real data) |
| **R-21** (late message lost when its skipped key is evicted) | Note only; status unchanged (OPEN). After the fix the evicted key is the oldest, as the row says; the loss itself remains. | as R-23 | `SV` |
| **H-6** (stale key copies in the `IndexMap`) | Note only; status unchanged (still listed under remaining work, item 5). The row names `swap_remove` and `ratchet.rs:108, 233, 342`; the late-read removal is now `shift_remove` at `ratchet.rs:242`. The review found that both calls leave the same single stale entry at the old last slot, so the exposure is unchanged. | `crates/core-crypto/src/ratchet.rs:242`; indexmap 2.14.2 `inner.rs:564-571` (`shift_remove`), `:587-602` (`swap_remove`) | `INF` (from the indexmap source; memory not observed) |

**Not established:** behaviour on a phone; any effect on stored data beyond what the code
shows; the cost of eviction under a forged header (the review's item 4, outside this fix).

---

## Update 2026-11-17: R-25 fixed, H-6 narrowed (`main` @ `e4e2313`)

**Snapshot:** `main` @ `e4e2313bed54e44e6f34e694c6480c28eacf8fa3` (the merge of PR #200). The work was
asked for by the Owner on 2026-11-17 ("вытесняй ключи", "1 вариант делай", "сразу
резервировать место под 2000 ключей при загрузке … закрой и всё остальное мерж"). Each
`path:line` below was re-read at `e4e2313`.

**Runtime evidence.**
- PR #199 (merged as `5061041`): 18 check runs success on head `d662ee0`. Locally `cargo test --workspace --locked` → 584 passed, 0 failed.
- PR #200 (merged as `e4e2313`): 18 check runs success on head `e95cd3f`. Locally → 586 passed, 0 failed.
- Fresh-context reviews (`engineering-code-review`, `arcium-security-review`, `mbr-integration`): three rounds on #199 and two on #200, each round on the version that fixed the previous round's findings. The last round on each PR found nothing at LOW or above. Reviews are analysis, not proof.

| ID | Status at `e4e2313` | Evidence (`main` @ `e4e2313`) | Label |
|----|---------------------|-------------------------------|-------|
| **H-6** (stale key copies in the skipped-key `IndexMap`) | **OPEN — narrowed.** Closed: (a) eviction no longer shifts the kept keys once per evicted key, and the new keys are written over the slots the eviction freed, so a full store leaves no copies of kept keys behind on the forged-header, repeated-DH and checkpoint paths (#199); (b) the entries buffer of a new or restored store, and of every copy (`staged_copy`, the rollback snapshot), has room for `MAX_SKIPPED_KEYS`, so it is never reallocated while it holds keys (#200). **Remaining:** the late-read `shift_remove` leaves one stale entry in spare capacity, freed unwiped with the map; copies of key bytes outside the map (stack, AEAD) are untouched. The row's anchors (`ratchet.rs:108, 233, 342`, `swap_remove`, `shift_remove_index`) are stale. | `crates/core-crypto/src/ratchet.rs:62-74` (`copy_skipped`), `:153, 172` (constructors), `:267` (late read), `:305` (snapshot), `:323` (`skip_message_keys`), `:384-387` (`trim_skipped`), `:405` (`make_room`); `crates/core-crypto/src/ratchet/checkpoint.rs:336, 382`; tests `skipping_into_a_full_store_does_not_grow_it` (`ratchet.rs:1420`), `a_new_or_restored_store_never_grows` (`:1477`), `copies_of_a_store_have_room_for_every_key` (`:1510`) | `SV`; `RUNTIME_VERIFIED` (tests; probes counting slots beyond `len` and entries reallocations, x86, uncommitted); freed memory not read (`NV`) |
| **R-21** (late message lost when its skipped key is evicted) | Note only; status unchanged (OPEN). Eviction order is unchanged by #199 (equal to the old code on random traces, repeated DH keys included). The row's anchor `ratchet.rs:345-352` is now `:384-387` and `:405`. | as above | `SV`; `RUNTIME_VERIFIED` (equivalence probes) |

### New rows

| ID | Sev | Item | Anchor (`main` @ `e4e2313`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-25** | LOW (availability) | **A forged header with a new DH key and a large skip was expensive to reject.** Against a full skipped-key store (2,000 keys), a header with a new DH key, `pn = nr + 1000` and `n = 1000` made the receiver derive about 2,000 message keys and evict about 1,000 keys twice **one at a time**, each eviction an O(n) shift, before AEAD failed and the state was rolled back. Found by the review of #196 (item 4). **Status: FIXED** by #199: `make_room` evicts the excess in one `drain` before the new keys are inserted; the resulting store equals the old one in every case checked (random-trace comparison, repeated DH keys included). Release probe on x86 (counting `Zeroizing` stand-in): about 17 ms → about 1.2–1.3 ms per forged header; an ordinary forgery about 30 µs either way. **Remaining:** the up to 2 × 1,000 key derivations `MAX_SKIP` allows (by design); a phone was not measured. | `crates/core-crypto/src/ratchet.rs:323` (`skip_message_keys`), `:405` (`make_room`), `:384-387` (`trim_skipped`); `MAX_SKIP` (`:42`); tests `skipping_past_a_full_store_evicts_the_oldest_keys_once_each` (`:1373`), `a_repeated_dh_key_is_stored_and_evicted_as_before` (`:1440`) | `SV`; `RUNTIME_VERIFIED` (tests; probe, x86 release, uncommitted); phone `NV` |

**Cost of #200 (review, production `Zeroizing`, x86 glibc).** Each received message now
allocates and frees about 0.6–0.85 MB of short-lived buffers (the reserved store and its
copies), where a small store used to allocate a few KB. Time per in-order message rose from
about 3–4 µs to about 3.5–5.7 µs. Bounded; nothing accumulates. Android (scudo, arm64):
NOT_VERIFIED.

**Not established:** behaviour, time and memory on a phone; the contents of freed memory
(the probes count copies in live buffers and reallocations; they do not read freed memory).

---

## Update 2026-11-17: R-24 fixed (`main` @ `3767d94`)

**Snapshot:** `main` @ `3767d94a11c2a19abe41ca4a0b35307c531e307b` (the merge of PR #203). The fix was
asked for by the Owner on 2026-11-17 ("Делай R-24") and merged on the Owner's instruction
("мёрдж #203"). Each `path:line` below was re-read at `3767d94`.

**Runtime evidence.** PR #203: 18 check runs success on head `8a9f268`, including
`core-rust`, `connected-tests` and `two-devices`. Locally `cargo test --workspace --locked` →
591 passed, 0 failed on `8b2f8e4`; `cargo test -p mobile-ffi --locked --lib` → 210 passed,
0 failed on `8a9f268`. The two new mobile-ffi tests fail on the unfixed code (clean
build). A fresh-context review (`engineering-code-review`, `arcium-security-review`) found
nothing above INFO; a review is analysis, not proof.

| ID | Status at `3767d94` | Evidence (`main` @ `3767d94`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-24** (C004 NEW-2; X3DH accepts low-order X25519 peer keys) | **FIXED.** `x3dh_initiate` and `x3dh_respond` refuse the handshake (`X3dhError::LowOrderKey`) if any DH output is not contributory, so no root key is derived from a low-order identity, signed prekey, one-time prekey or ephemeral key. In the app, an initiator handshake with a low-order identity or ephemeral key is refused when decoded (`InvalidHandshake`), after every structural check: it is dropped on receipt, never recorded, and no refusal is sent. A key made from a secret never has low order, so honest peers are unaffected. **Remaining (INFO):** (a) a contact card's DH key is still not checked (`Card::decode`); a session with such a card now fails both ways, so nothing leaks; (b) a provisional handshake with a low-order key recorded by an older build makes its first message wait on the relay, with an error each round, until the contact's next handshake replaces the record (review probe; only possible if such a handshake arrived before this build). | `crates/core-crypto/src/x3dh.rs:32` (`LowOrderKey`), `:150, 190` (checks in `x3dh_initiate` / `x3dh_respond`), `:216` (`check_contributory`); `crates/mobile-ffi/src/lib.rs:587` (decode check), `:607` (`has_low_order`), `:1051` (`responder_session`); tests `x3dh.rs:608, 628, 661`, `mobile-ffi/src/lib.rs:2173, 2198`; `crates/mobile-ffi/src/contacts.rs:38` (`Card::decode`, unchanged) | `SV`; `RUNTIME_VERIFIED` (tests; CI on `8a9f268`); phone `NV` |

**Not established:** behaviour on a phone; a cryptographer's review; data from older builds.
The Double Ratchet DH step with `header.dh` is unchanged (its root key also mixes in the
previous root key; only the peer can choose that key) and is outside R-24.

---

## Update 2026-11-17: R-22 fixed (`main` @ `3f0cf9f`)

**Snapshot:** `main` @ `3f0cf9fa943b33b566bd42bd26ff956abd6aee1e` (the merge of PR #205). The fix was
asked for by the Owner on 2026-11-17 ("Делай R-22") and merged on the Owner's instruction
("Мерж"). Each `path:line` below was re-read at `3f0cf9f`.

**Runtime evidence.** PR #205: 18 check runs success on head `5977f8b` (one `two-devices`
run failed before any test ran, when the emulator refused the APK install with a broken
pipe; it passed on its one re-run, and the other `two-devices` run on the same head
passed). Locally `cargo test --workspace --locked` → 594 passed, 0 failed. Three new tests,
each failing when the behaviour it guards is removed. Two fresh-context reviews
(`engineering-code-review`, `arcium-security-review`); the second found nothing above LOW.
A review is analysis, not proof.

| ID | Status at `3f0cf9f` | Evidence (`main` @ `3f0cf9f`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-22** (`last_sent` only grows for the life of the process) | **FIXED.** After every sync round, also one that failed part way, `prune_sent` keeps an entry only while its key is the id of a pending outgoing message or the hash of a session's initiator handshake, or it was written after the pass began. Its two readers (`due`, `was_sent`) ask about nothing else. Delivered and abandoned messages, receipts and everything of a deleted contact are dropped, so the map is bounded by the pending messages plus one handshake hash per session. **Remaining (LOW, cost):** each `sync()` now reads and decrypts every session's outbox once more, also when the relay is unreachable; the review measured about 0.65 s per `sync()` with 500 pending 4 KB texts in a debug build (release and phone not measured; usual outboxes are small). **INFO:** the same store error can be reported twice; a corrupt stored handshake of a confirmed session would make the prune fail each round (it then drops nothing); the guard for parallel rounds has no test (the app runs rounds on one thread). | `crates/mobile-ffi/src/network.rs:144` (field), `:517` (call after every round), `:886` (`prune_sent`), `:851` (`was_sent`), `:861` (`due`), `:906` (`mark_sent`); tests `crates/mobile-ffi/src/tests/net_limits.rs:249, 286, 311` | `SV`; `RUNTIME_VERIFIED` (tests, mutations; CI on `5977f8b`); memory and time on a phone `NV` |

---

## Update 2026-11-18: R-21 partial (`main` @ `6e00a7f`)

**Snapshot:** `main` @ `6e00a7f680e4bcb0b47c6d28055d0aba058438e0` (the merge of PR #207). The fix was
asked for by the Owner on 2026-11-17 ("Делай R-21"), who chose the notification option
("Уведомление"), and merged on the Owner's "Ok" to "мёрдж #207". Each `path:line` below was
re-read at `6e00a7f`.

**Runtime evidence.** PR #207: 20 check runs success on head `de11751`, the Android
emulator jobs included. Locally `cargo test --workspace --locked` → 600 passed, 0 failed.
Six new tests (one in `core-crypto`, five in `mobile-ffi`) and extended wire tests; seven
mutations, each removing one guarded behaviour, each failed the test that guards it. Two
fresh-context reviews (`engineering-code-review`, `arcium-security-review`): the first found
one MEDIUM (a GONE lost on the relay was never sent again), fixed in the PR; the second
found nothing above LOW. A review is analysis, not proof.

| ID | Status at `6e00a7f` | Evidence (`main` @ `6e00a7f`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-21** (a late message whose skipped key was evicted is lost, and its sender keeps resending it) | **PARTIAL.** **Fixed for the current receiving chain:** a message of an existing session that does not decrypt, whose header names a position of the current receiving chain behind the next expected one with no skipped key stored for it, is named back to its sender in a new in-session payload, GONE (`PAYLOAD_V1` type 4, 1–256 message ids). The sender abandons each named id that is a text still pending: it is not sent again and its history entry reads `NotDelivered`. Any other id changes nothing. A GONE leaves the outbox once the relay accepted it; when the sender repeats a named message, a later GONE is committed at once, then at most once a minute. At most one GONE per session per round (the first 256 ids in id order); the in-memory collection is emptied after every round. The message itself stays lost: its key is gone. **Remains:** a late message of an older receiving chain (after a DH ratchet step) is only deleted, as before, and its sender keeps resending it until the user cancels it: the receiver does not keep old peer ratchet keys, and covering that chain was left out by the Owner's choice. **Residual (LOW, as R-12 for receipts):** a sender that does not act on a GONE (a build before GONE, or a pending message that is not a text) draws a later GONE at most once a minute for as long as it repeats, each leaving a send-id record (growth read from source, not measured). **INFO:** whoever saw a header of the current chain and can write to the mailbox (the relay operator; anyone on V1) can make altered copies that draw at most one GONE per session per round, naming ids the peer never sent (they change nothing there), or crowd the 256 places so that a genuine late message is never named; a relay can withhold the GONE anyway. A GONE's length shows how many ids it names. `sync_conversations` may run `sync()` twice, so up to two GONE per session per app round. *(Note 2026-12-25, `73edde3`: since PR #409 a repeated GONE comes ever further apart, up to an hour, and up to 1,024 messages wait for the next one; still PARTIAL; see "Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96)".)* | `crates/core-crypto/src/ratchet.rs:301` (`is_beyond_recall`), test `:1558`; `crates/core-protocol/src/durable.rs:669`; `crates/core-protocol/src/messaging.rs:414` (`beyond_recall`); `crates/mobile-ffi/src/messaging_api.rs:248`; `crates/mobile-ffi/src/network/wire.rs:40` (`TYPE_GONE`), `:229` (`client_id::gone`); `crates/mobile-ffi/src/network.rs:164` (collection), `:536` (emptied after every round), `:1040` (acknowledged once sent), `:1202` (check in the `Crypto` branch), `:1502` (sender abandons pending texts), `:1540` (`commit_gone`), `:1552` (`name_gone`), `:1595` (`this_minute`); tests `crates/mobile-ffi/src/tests/beyond_recall.rs:21, 140, 215, 233`; `docs/NET-MESSAGING.md:260` (section 4), `:531-547` (section 8) | `SV`; `RUNTIME_VERIFIED` (tests, mutations; CI on `de11751`); an older build receiving GONE and phones `NV` |

---

## Update 2026-11-18: R-14 and R-20 partial (`main` @ `7755efd`)

**Snapshot:** `main` @ `7755efdb4d2b71cbc9786c884c90e54010e8b5a6` (the merge of PR #209). The fix was
asked for by the Owner on 2026-11-18 ("Делай R-14"), who chose the far-skip option ("Дальний
прыжок"), and merged on the Owner's "Ок продолжай" to "мёрдж #209". Each `path:line` below was
re-read at `7755efd`.

**Runtime evidence.** PR #209: 18 check runs success on head `0392a57`, the Android emulator
jobs included. Locally `cargo test --workspace --locked` → 620 passed, 0 failed. Two network
tests reproduce R-14 and fail on `main`'s code; with the fix they pass. More than twenty
mutations, each removing one guarded behaviour, each failed its test. Five fresh-context
reviews (`engineering-code-review`, `arcium-security-review`). Review 2 found that skipping at
once turned a delay into a loss (probe: 1301 of 1501 texts delivered, 200 given up, where
`main` delivered all 1501), which led to the wait and the end-of-pass rule. The last review
found nothing above LOW. A review is analysis, not proof.

| ID | Status at `7755efd` | Evidence (`main` @ `7755efd`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-14** (more than `MAX_SKIP` lost messages in one sending chain stop that direction for good) | **PARTIAL.** **Fixed up to 100,000:** `DoubleRatchet::decrypt_far` skips up to `MAX_FAR_SKIP` (100,000) positions per chain, keeps the keys of only the last `MAX_SKIP` (1,000) it skips (the earlier ones are derived and wiped), and never ends past `MAX_RESUMABLE_NR` (the F-1 overflow bound); `decrypt` and commit-on-success are unchanged. The network layer tries it only for a gap nothing fills: once the session has seen far messages of that chain for `FAR_SKIP_WAIT` (10 minutes, twice the longest wait between retransmissions, counted from the chain's first arrival) without accepting a message, at the end of a message pass in which it accepted none; one try per session and four per round. Any other far message is deleted like one that does not decrypt (nothing kept on the relay, R-9), and read when it comes again. A lost text of the current chain from before the kept keys is named back with GONE (R-21) and reads `NotDelivered`. **Remains:** more than 100,000 consecutive losses in one chain still stop the direction (way out: delete the contact on both devices); a real gap heals only after the 10-minute wait, counted in one process lifetime (a restart starts it again). **Residual (MEDIUM in review, documented):** a relay that withholds the start of a run of more than 1,000 texts for longer than the wait can make them skipped: on the current chain they read `NotDelivered` once they arrive, on a chain the skip left they stay pending until cancelled; no code can tell this from a gap nothing fills (before, such a relay could stop the direction for good). **LOW:** forged far messages (anyone who can write to the mailbox; no session header needed) can hold a far skip back while the writer keeps doing it and up to the wait after; with the genuine chain's key (the relay's operator; anyone on V1) one can start that chain's wait early; a far try costs tens of milliseconds under the store lock (47–90 ms on one Xeon core, release; phones not measured), a timing hint next to R-9. **INFO:** a lost text of a chain a far skip left is not recognised; a crash between deleting a far candidate and its try loses that copy (sent again); three paths have no test (wait reset on session retire, continuing after a settle error, dropped on a non-Crypto far error). *(Note 2026-11-28: the Owner accepted this MEDIUM and LOW as documented (D-213); see "Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14".)* *(Note 2026-12-09: the crypto chat's debug-build measurement of one forged far header, up to 1.69 s; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48". Status unchanged.)* | `crates/core-crypto/src/ratchet.rs:51` (`MAX_FAR_SKIP`), `:264` (`decrypt_far`), `:277` (`needs_far_skip`), `:397` (`skip_message_keys`); `crates/core-crypto/src/ratchet/checkpoint.rs:766` (test, `MAX_RESUMABLE_NR`); `crates/core-protocol/src/durable.rs:752`; `crates/core-protocol/src/messaging.rs:437`, `:550`; `crates/mobile-ffi/src/messaging_api.rs:259`, `:273`; `crates/mobile-ffi/src/network.rs:304` (`FAR_TRIES_PER_ROUND`), `:315` (`FAR_SKIP_WAIT`), `:325` (`FAR_CHAINS_PER_SESSION`), `:1642` (`far_candidate`), `:1713` (`far_progress`), `:1730` (`far_pass`), `:819` (called after the message pass); ratchet tests `crates/core-crypto/src/ratchet.rs:1658, 1689, 1708, 1730, 1749, 1771, 1787`; network tests `crates/mobile-ffi/src/tests/far_skip.rs:50, 81, 124, 169, 236, 269, 300, 329, 383, 420, 444, 489`; `docs/NET-MESSAGING.md:212` (section 3), `:586-640` (section 8) | `SV`; `RUNTIME_VERIFIED` (tests on `main`'s code and with the fix, mutations; CI on `0392a57`); phones `NV` |
| **R-20** (cancelling more than `MAX_SKIP` encrypted texts in a row leaves a gap that stops the chain) | **PARTIAL.** The positions of cancelled texts are never sent, so their gap is one nothing fills: after the wait of R-14, a far skip crosses it, up to 100,000 positions (test `a_gap_of_more_than_max_skip_in_one_chain_is_crossed`, which fails on `main`'s code). **Remains:** a gap of more than 100,000 cancelled texts in a row; the first message after the gap arrives only after the wait. | as R-14; `crates/mobile-ffi/src/tests/far_skip.rs:50` | `SV`; `RUNTIME_VERIFIED` |

---

## Update 2026-11-18: X-6 fixed (`main` @ `f452eb3`)

**Snapshot:** `main` @ `f452eb3bf110022b7e4c8cd5aa586533774493ec` (the merge of PR #211). The fix was
asked for by the Owner on 2026-11-18 ("X-6") and merged on the Owner's instruction ("мёрдж #211").
Each `path:line` below was re-read at `f452eb3`.

**Runtime evidence.** PR #211: 18 check runs success on head `eaffc0c`. Two emulator jobs
first failed before any test ran, one on a Maven Central `429 Too Many Requests`, one on a
corrupt emulator package download; each passed on its single re-run. Locally `cargo test
--workspace --locked` → 620 passed, 0 failed. The new test fails with `main`'s rule restored.
One fresh-context review (`engineering-code-review`, `arcium-security-review`): no security
finding; its INFO notes were fixed in the PR. A review is analysis, not proof.

| ID | Status at `f452eb3` | Evidence (`main` @ `f452eb3`) | Label |
|----|---------------------|-------------------------------|-------|
| **X-6** (residual replay on the SPK-only path) | **FIXED.** A handshake that names no one-time prekey is refused with `OneTimePrekeyRequired` whether or not this device holds one, so the path without replay protection is closed. Every path that records a handshake or derives a session from one goes through `check_answerable` first (recording a provisional handshake, promotion on the first message, the record beside an own session, `beside_authenticates`), and the network layer answers the error with an R-1 refusal, so an initiator starts again. The path was unreachable in production (no record without a one-time prekey). **Scope:** the wire format keeps the form, and an initiator still builds it from a bundle without a one-time prekey (refused by the responder); `responder_session` still takes an optional one-time prekey, so a future caller that skipped `check_answerable` would reopen the path (INFO). | `crates/mobile-ffi/src/lib.rs:1031` (`check_answerable`), `:1046` (the refusal), `:964` (doc table), `:654` (refusal reason); test `crates/mobile-ffi/src/lib.rs:2402`; `docs/S2-B2-DURABLE-MESSAGING.md:280-289` (replay) | `SV`; `RUNTIME_VERIFIED` (test; CI on `eaffc0c`) |
| **R-6** (signed prekey never rotated) | Note only; status unchanged (**ACCEPTED**). The Owner's decision was to revisit it together with X-6; X-6 is now closed, so the revisit is due. Nothing was changed. | the R-6 row | `SV` |

---

## Update 2026-11-18: R-6 revisited (`main` @ `9b95493`)

**Snapshot:** `main` @ `9b9549390c32f8f0f699e36f0ef828a3ae0d7122` (the merge of PR #213). The
revisit was asked for by the Owner on 2026-11-18 ("R6"). The Owner decided to keep the signed
prekey unrotated and record why ("Не менять, записать"). A fresh review then found a case where
that was unsafe, and the Owner chose to replace the one-time prekey there ("Заменять одноразовый
ключ"). PR #213 was merged on the Owner's "Ok" to the request "мёрдж #213". Each `path:line`
below was re-read at `9b95493`.

**Runtime evidence.** PR #213: 18 check runs success on head `0947d82`, the Android emulator
jobs included. Locally `cargo test --workspace --locked` at `2abb1c5` → 625 passed, 0 failed;
the later commits changed one test line, docs and a doc comment. Six mutations, each removing
one guarded behaviour, each failed a test. Two fresh-context reviews (`engineering-code-review`,
`arcium-security-review`): the first found the simultaneous-start case (MEDIUM, confirmed at
runtime by a probe), which the PR fixes; the second found nothing above LOW. A review is
analysis, not proof.

| ID | Status at `9b95493` | Evidence (`main` @ `9b95493`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-6** (signed prekey never rotated) | **ACCEPTED (Owner decision reaffirmed 2026-11-18); one case fixed.** The signed prekey is still made once and kept for the life of the identity. Every answered handshake uses a one-time prekey (X-6); once that prekey is replaced, the identity, the signed prekey and the prekey record this device keeps no longer derive the keys of a first message under it, and the session stops using the signed prekey as its ratchet key at the first message. **Fixed:** at a simultaneous start, the contact's first message authenticates beside this device's own session with the one-time prekey only read; when the contact gave its session up and this device's session was confirmed, the prekey stayed, so a later leak of the store read the contact's given-up first messages. Now the confirming receive replaces that prekey in the same transaction that deletes the handshake beside the session, if the prekey record can still answer it. **Remains (documented, not fixed):** after a store leak, the next first contact under the one-time prekey held then can be read passively, however late it comes; so can first messages never accepted here while their one-time prekey stays published (withheld by the relay, from a contact deleted before they arrived or while a conflict was shown, beside a session this device gave up whose contact never sent them again). Rotating the signed prekey would bound that time. Whoever holds the identity secret can sign a signed prekey of their own; rotation does not stop that. **LOW (new, documented):** anyone who can write to the mailbox can put a handshake "from" a contact beside this device's own unconfirmed session; when the contact confirms it, the one-time prekey is replaced, so a third contact's first contact in flight under it is refused and its texts read `NotDelivered`; at most once per confirmation of an own session (before, consuming a prekey took a pinned contact's identity secret). **INFO:** no test covers a crash or an unknown commit outcome with the replacement installed, nor a two-process race on the prekey record (a generic stand-in hook is tested). | `crates/mobile-ffi/src/lib.rs:822-832` (reason on `establish_prekeys`), `:1189` (`replace_beside_prekey`), `:762` (installed), `:1042` (`check_answerable`); `crates/mobile-ffi/src/network.rs:741-743` (prekeys made only when absent); `crates/core-protocol/src/messaging.rs:101` (`with_beside_discard`), `:607-619` (committed with the discard); `crates/core-protocol/src/messaging/types.rs:127`; `crates/core-protocol/src/messaging/beside.rs:172`; tests `crates/mobile-ffi/src/lib.rs:2564, 2661, 2693`, `crates/core-protocol/src/messaging/tests/beside.rs:266, 328`, `crates/mobile-ffi/src/tests/chat.rs:394`; `docs/NET-MESSAGING.md:644` (mailbox writer), `:654` (rotation and what remains), `:796` (section 10); `docs/S2-B2-DURABLE-MESSAGING.md:251` | `SV`; `RUNTIME_VERIFIED` (tests, mutations; CI on `0947d82`); remains `INFERRED` |

---

## Update 2026-11-18: R-9 narrowed further (`main` @ `c2acfb6`)

**Snapshot:** `main` @ `c2acfb6957e17e2905c05c82a7877e4d19f823e1` (the merge of PR #215). The
fix was asked for by the Owner on 2026-11-18 ("R9"), who chose that the relay checks the sender
("Сервер проверяет отправителя"), and merged on the Owner's "Мерж" to the request "мёрдж #215".
Each `path:line` below was re-read at `c2acfb6`.

**Runtime evidence.** PR #215: 18 check runs success on head `3e6f184`, the Android emulator
jobs (`connected-tests`, `two-devices`, which run over a V2 relay) included. Locally `cargo test
--workspace --locked` at `168c5e2` → 628 passed, 0 failed; at `3e6f184` the relay tests →
`test result: ok. 62 passed; 0 failed` and `tests::relay_v2` → `test result: ok. 8 passed; 0
failed`. Three mutations of the SEND rule (open as before, AUTH without the sender check, SEND
without AUTH), each failed relay and app tests. One fresh-context review
(`engineering-code-review`, `arcium-security-review`): nothing above LOW; its LOW items (stale
comments and texts) were fixed in the PR. A review is analysis, not proof.

| ID | Status at `c2acfb6` | Evidence (`main` @ `c2acfb6`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-9** (a reader of a mailbox learns whom its owner has pinned) | **OPEN — narrowed further.** **Closed for everyone but the relay's operator on V2:** a V2 relay stores a SEND only on a connection with a valid AUTH, and only for an envelope whose sender field (bytes 5..37, the sender of `ENVELOPE_V1`) is the authenticated owner; anything else is answered UNAUTHORIZED before the mailbox is looked at (no FULL, no duplicate sequence number), and nothing is stored. So no one else can plant messages or handshakes "from" a pinned contact X to count the places they take, or to draw a refusal that shows X is pinned (the probe of the #181 review). The app already sent every envelope as itself on its authenticated round connection; first contact is unchanged (the initiator authenticates as itself). **Remains:** the relay's operator reads every mailbox and can store an envelope naming any sender; V1 (development builds) checks nothing; any key may authenticate as itself and count a mailbox's free places (how many envelopes wait, visible because it fills the mailbox) or send one stored envelope again (its stored sequence number while it is there: whether the owner kept that sender's own message, and when the owner's rounds run) — that shows whether the owner pinned that sender and has no session with it yet, which a real handshake shows as well. Keep-versus-delete itself is unchanged. The relay is not deployed yet; one built before this change accepts unauthenticated SENDs. **Also narrowed:** findings and residuals that assumed anyone can write "from" a contact (forged handshakes of R-13, the mailbox-writer LOW of R-6, forged far messages of R-14) now need, on V2, the relay's operator or the contact's identity secret (`docs/NET-MESSAGING.md` section 3, "mailbox writer"). | `Session::screen` (`crates/relay/src/server.rs:544`, SEND at `:548`); `ENVELOPE_SENDER` (`crates/relay/src/protocol.rs:102`, rule `:80`); app sends only on `connect_owner` (`crates/mobile-ffi/src/network.rs:668`; `connect` `:653`; `send_to` `:1037`); tests `crates/relay/src/v2_tests.rs:167` (`without_auth_only_get_bundle_is_answered`), `:190` (`a_send_is_stored_only_for_an_envelope_naming_the_authenticated_owner`), `crates/mobile-ffi/src/tests/relay_v2.rs:147` (`a_v2_relay_refuses_an_envelope_that_names_another_sender`), `crates/mobile-ffi/src/network/wire.rs:255` (envelope layout tied to `ENVELOPE_SENDER`); `docs/NET-MESSAGING.md:111-116` (V2 rule), `:150` (mailbox writer), `:552` (section 8); `docs/RELAY-PRODUCTION-DESIGN.md:81` (amended design) *(Note 2026-11-21: the `network.rs` anchors here moved in PR #242; see "Update 2026-11-21: code locations after the split". Status unchanged.)* *(Note 2026-12-06: since PR #294 sending a stored envelope again no longer returns its stored sequence number: a resent stored envelope gets the same one-byte OK as new bytes; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM". Status unchanged.)* | `SV`; `RUNTIME_VERIFIED` (tests, mutations; CI on `3e6f184`); remains `INFERRED` |

---

## Update 2026-11-19: option B, R-21, H-6, R-24, R-22 (`main` @ `8bac3f3`)

**Snapshot:** `main` @ `8bac3f3c982f611e818960546d4aba68f718ab86` (the merge of PR #220). Asked for by the Owner on 2026-11-18
("Делаем всё попорядку": option B, R-21 older chains, then R-24, R-22, H-6/H-7). The Owner
answered the design questions on 2026-11-18 (only the user starts a reset; both resetting at once is
the existing conflict; remember four older chains, checkpoint V2) and on 2026-11-19 chose to merge
all four PRs in order ("Все четыре по порядку") and to rotate the signed prekey as a separate task
("Да, отдельной задачей"). Merged with normal merge commits pinned with `expectedHeadSha`: #217 as
`1cca4b8`, #218 as `d983e8e`, #219 as `d1d2cde`, #220 as `8bac3f3`. Each `path:line` below was re-read
at `8bac3f3`.

**Runtime evidence.** Locally, on the tree of `8bac3f3`: `cargo test --workspace --locked` →
660 passed, 0 failed (`core-crypto`: `test result: ok. 135 passed; 0 failed`; `core-protocol`: `test result: ok. 149 passed; 0 failed`; `mobile-ffi`: `test result: ok. 257 passed; 0 failed; 1 ignored`), and `cargo clippy --workspace --locked -- -D warnings` passes. CI: every check run success on each PR's merged head (#217 `068d207`, 19 runs; #218
`10667b2`; #219 `a1dda2f`, 19 runs; #220 `2fb7b14`, 19 runs, after one re-run: Maven Central answered the Android dependency download with HTTP 429). Mutations, each caught by a test: about 25 for
#217 across five rounds, 7 for #218, 1 for #219, 3 for #220. Fresh-context reviews: five rounds for
#217 (two HIGHs and two MEDIUMs found and fixed, the key-compromise MEDIUM documented, the last
round nothing above INFO), two for #218 and one for #219/#220 (nothing above LOW; LOWs fixed). A
review is analysis, not proof.

| ID | Status at `8bac3f3` | Evidence (`main` @ `8bac3f3`) | Label |
|----|-------------------|-----------------------------|-------|
| **R-13** (a false conflict dead-ends the conversation) | **PARTIAL — a way out by a reset (option B).** The dead end that remains after resolving a false conflict is ended by a reset on the waiting device, the one that resolved (`reset_session`, works offline, also with no session): it gives its texts up (`NotDelivered`) and starts a new session, and the other device replaces its established session once the first message under the new handshake authenticates there. A reset on the other device should end it as well, since the waiting device accepts the contact's next handshake (`INFERRED`, no test). With option B on both devices no out-of-band coordination is needed; deleting the contact on both devices stays a way out too. The replay residual is narrowed further: every confirmation of an own session now replaces the one-time prekey, and a store written before option B replaces it once on the first round, so a captured genuine handshake can be answered only until the prekey next changes. **Remains:** a replayed genuine handshake and first message can still raise a false conflict while this device's own session is unconfirmed and the one-time prekey they name is still the published one; nothing ends a dead end by itself (the user resets); the contact's device must run a build with option B, or the restart waits until it updates (`docs/NET-MESSAGING.md:905`); after a reset `NotDelivered` means "given up", not "never read" (`:955`). Both users resetting at once is the conflict of option A, resolved by the greater key. | `reset_session` (`crates/mobile-ffi/src/network/chat.rs:921`), `accept_restart` (`:1156`); the restart check (`crates/mobile-ffi/src/network.rs:1254`); `replace_prekey_on_confirm` (`crates/mobile-ffi/src/lib.rs:1272`), `replace_prekey_once` (`:1379`); tests `tests::restart` (`a_reset_ends_the_dead_end_of_a_false_conflict`, `both_resetting_at_once_is_a_conflict_the_greater_key_resolves`, `a_handshake_from_before_the_upgrade_is_refused_in_the_first_upgraded_round`); `docs/NET-MESSAGING.md:898` *(Note 2026-11-21: the `lib.rs` and `network.rs` anchors here moved in PRs #241 and #242; see "Update 2026-11-21: code locations after the split". Status unchanged.)* *(Note 2026-12-09: the first session after the switch to version 2 can raise a conflict of both devices starting (R-44), and since PR #309 a reset's start is repeated until the contact holds a session; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48". Status unchanged.)* *(Note 2026-12-17, `e37c4c2`: its "Remains" ties the dead end to a replay, which is one way to it, not the only one; since PR #349 a withdrawal notice ends the dead end of a resolved conflict, with residuals; see "Update 2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count".)* | `SV`; `RUNTIME_VERIFIED` (tests, mutations, CI) |
| **R-6** (signed prekey never rotated) | **OPEN — reopened (Owner decision 2026-11-19).** Option B accepts a restart authenticated by X3DH alone, so this device's signed-prekey secret, which is never rotated and lives in its store, lets whoever copied the store and can write the mailbox (on V2 the relay's operator, on V1 anyone) replace any established session at any later time and then read and write it as the contact (key-compromise impersonation: X3DH's first DH is `DH(signed prekey, contact's identity key)`). The contact's identity secret does the same. Before option B such a compromise could not replace an existing session and healed with the ratchet; now the only sign is the `peer_reset` notice. Confirmed at runtime by a review probe (not committed). The reason R-6 was accepted ("a leak of it is a leak of all of them") no longer bounds how long the damage lasts. The Owner chose rotation as a separate task. Severity: MEDIUM in review (the LOW of the 2026-11-12 row predates option B). The LOW of the 2026-11-18 row no longer needs a mailbox writer: every confirmation of an own session now replaces the one-time prekey (`replace_prekey_on_confirm`, `crates/mobile-ffi/src/lib.rs:1272`), so another contact's first contact or a contact's restart in flight under it is refused once and made again, its texts `NotDelivered` (`docs/NET-MESSAGING.md:702`). | the restart check (`crates/mobile-ffi/src/network.rs:1254`); `x3dh_respond` DH1 (`crates/core-crypto/src/x3dh.rs:186`); `docs/NET-MESSAGING.md:708`; `docs/SESSION-RECOVERY-OPTIONS.md` (option B) | `SV`; `RUNTIME_VERIFIED` (review probe); rotation `NOT_VERIFIED` (not built) |
| **R-21** (a late message whose skipped key was evicted is lost, and its sender keeps resending it) | **PARTIAL — narrowed further.** The ratchet remembers the last `MAX_PREV_CHAINS` (4) receiving chains it left (the peer's ratchet key and the position the chain ended at, `header.pn` at the DH step), rolled back with the rest of the state on a failed decrypt and kept in `RATCHET_STATE_V2` (V1 still read, as no history). A late message of one of those chains whose key is gone is named back with GONE, as for the current chain, and a header of a remembered chain never takes a far try. **Remains:** a late message of a chain left more than four steps ago is deleted silently and its sender keeps it pending until the user cancels it; a session stored as V1 starts with no history; an older build refuses a V2 record, so going back is not supported. | `MAX_PREV_CHAINS` (`crates/core-crypto/src/ratchet.rs:58`), `needs_far_skip` (`:315`), `is_beyond_recall` (`:399`), `leave_chain` (`:416`); `check_chains` (`crates/core-crypto/src/ratchet/checkpoint.rs:459`); tests `ratchet.rs:1804`, `crates/mobile-ffi/src/tests/beyond_recall.rs:141` | `SV`; `RUNTIME_VERIFIED` (tests, mutations, CI) |
| **R-14** (more than `MAX_SKIP` lost messages stop a direction) | Note only; status unchanged (**PARTIAL**). With R-21 above, both its MEDIUM residual (texts a withholding relay made skipped on a chain the skip left stay pending until cancelled) and its INFO (a lost text of a chain a far skip left is not recognised) now hold only for a chain left more than four steps ago; on one of the last four such texts are named back and read `NotDelivered` (`docs/NET-MESSAGING.md:671-678`). | as R-21 | `SV` |
| **R-22** (`last_sent` only grows) | **FIXED — the remaining cost too.** `prune_sent` lists the outbox's key names once (`Messenger::pending_outgoing_ids`) instead of reading and decrypting every session's outbox records each round; the set it keeps contains every id the old code kept. **INFO** as before (the same store error can be reported twice; a corrupt stored handshake of a confirmed session makes the prune fail each round; the guard for parallel rounds has no test). | `prune_sent` (`crates/mobile-ffi/src/network.rs:992`); `pending_outgoing_ids` (`crates/core-protocol/src/messaging.rs:688`); test `crates/core-protocol/src/messaging/tests.rs:208`; the `net_limits` prune tests | `SV`; `RUNTIME_VERIFIED` (tests, mutations); cost on a phone `NV` |
| **R-24** (X3DH accepted low-order peer keys) | **FIXED — remainder (a) too.** `add_contact` refuses a card whose X25519 identity key has low order (`InvalidContactCard`); a card an older build pinned still decodes, but adding it again is refused. **Remains (INFO):** (b) a provisional handshake with a low-order key recorded by an older build, unchanged. | `crates/mobile-ffi/src/contacts.rs:109`; `has_low_order` (`crates/mobile-ffi/src/lib.rs:680`); test `lib.rs:2405` | `SV`; `RUNTIME_VERIFIED` (tests, mutation) |
| **H-6** (stale key copies in the skipped-key `IndexMap`) | **OPEN — narrowed further.** After a late read takes a key with `shift_remove`, a placeholder entry is pushed and popped over the slot past the last entry, so it no longer holds a copy of the last key (best effort: skipped when the placeholder's key is stored or the map reports no room; the index table can run out of growth first). A probe reading that slot (not committed: it reads past the map's length) showed the last key there before and zeroes after, in debug and release. **Remaining:** copies of key bytes outside the map (stack, AEAD); the overwrite relies on indexmap 2.x internals that no test pins. | `overwrite_spare_slot` (`crates/core-crypto/src/ratchet.rs:87`); test `ratchet.rs:1506` | `SV`; `RUNTIME_VERIFIED` (probe, tests, mutation); freed memory on a phone `NV` |
| **H-7** (copies of secret arrays are not wiped) | Note only; status unchanged (**OPEN — narrowed**). No code change: the remaining by-value copy in `StaticSecret::from([u8; 32])` cannot be removed without `unsafe` or an upstream API, and `StaticSecret::random_from_rng` fills an unwiped local array that it moves into the secret (source; whether a copy is left in memory is `INFERRED`, see H-8). | as in the 2026-11-15 update | `SV` |

**Also merged with #217:** `ArciumCore::retire_session` had been inside a `uniffi::export` block, which
exported it to Kotlin although documented as internal; it was moved before the merge, and the source
check of exported outbox removals now covers it (`crates/mobile-ffi/src/tests/ack_probe.rs:223`).

---

## Update 2026-11-19: R-6 signed prekey rotated (`main` @ `553c3ba`)

**Snapshot:** `main` @ `553c3ba59434ae9ecd9c4c8fb0495bc0b9a88f8d` (the merge of PR #222, head `b6c96cb`).
The Owner reopened R-6 as a separate task on 2026-11-19 ("Да, отдельной задачей"), approved the
design as written ("Одобряю как есть"), chose the period ("7 дней") and accepted the device-clock
risk, to be documented and reconsidered at the security audit ("Принять и описать"); the merge was
on the Owner's answer "Мёрдж #222". Normal merge commit pinned with `expectedHeadSha`. Each
`path:line` below was re-read at `553c3ba`.

**Runtime evidence.** Locally, on `a38f1ce` (the head's last commit `b6c96cb` changes only comments and
documentation): `cargo test --workspace --locked` → `core-crypto`: `test result: ok. 135 passed; 0 failed`;
`core-protocol`: `test result: ok. 149 passed; 0 failed`; `mobile-ffi`: `test result: ok. 284 passed; 0 failed; 1 ignored`;
`cargo clippy --workspace --locked -- -D warnings` passes (also with `-p mobile-ffi --all-targets` on
`b6c96cb`). CI on `b6c96cb`: 18 check runs, all success, including the emulator jobs. 18 mutations, each
caught by a test. Three fresh-context review rounds (crypto/protocol, durable state, network,
engineering; findings adversarially verified): nothing above LOW; every LOW fixed before the merge. A
review is analysis, not proof.

| ID | Status at `553c3ba` | Evidence (`main` @ `553c3ba`) | Label |
|----|-------------------|-----------------------------|-------|
| **R-6** (signed prekey never rotated) | **PARTIAL — rotated; the key-compromise route bounded.** **Fixed:** the signed prekey is checked at the start of every round, before the bundle is published and before the mailbox is read, and rotated when due: (E) at the first round after the one-time prekey changed, with no previous key kept; (T) 7 days after the relay first accepted it, by this device's clock in either direction, with the old one kept as the previous key for one more period. A key the relay never accepted does not age. The previous key answers a handshake only together with the one-time prekey it was published with, and every write that replaces the one-time prekey drops it. So a copy of the store replaces an established session (option B), or makes a first contact "from" a pinned contact, only while the copied signed prekey is still held: until the first round after a one-time-prekey change, at the latest about two periods (14 days) of rounds that publish the bundle; and, with one instance on the database, at most once (the accepted forgery consumes the one-time prekey and the previous key, and the next round rotates before a new one-time prekey is published). A conflict beside an own unconfirmed session can still be raised within that time, more than once (that check only reads). Passive reading of later first messages from a copy is bounded the same way. A V2 record (138 bytes) is read in place and rotated at the first round; the record is written as V3 (186 bytes) under the same key. **Remains:** the identity secret is in the same store, and its holder can sign signed prekeys of its own, impersonate this device to its contacts and restart its sessions there, for as long as the identity is used (rotation does not stop that); malware with lasting access gets every new key; a rollback of the store (D-009) brings old keys back until they are rotated out (a restored key due by time stays about one more period as the previous key); a relay that refuses or cuts the bundle's publication delays the removal of the copied key (a key ages only once the relay accepted it) for as long as it does so, while every round of the device fails before the mailbox; the device clock (**ACCEPTED**, Owner 2026-11-19: a frozen or attacker-held clock stops rotation by time; a step back delays it, which lengthens the window of a copy; a jump of a period rotates early and drops the older previous key early); on disk, whether `secure_delete` overwrites the old cell on an update and what the rollback journal leaves are not shown; a replaced secret is wiped on drop, read from source and not observed on a device (H-8), and moves of secrets can leave stack copies (H-7); a responder session an older build stored at generation 0 keeps the signed prekey of its time in its ratchet until its first message (it no longer answers a handshake). **INFO:** the bundle now changes about once a week while the device is online, and `GET_BUNDLE` needs no authentication, so whoever knows the device's key can learn roughly when it ran its first round after each 7-day mark. **INFO:** with two instances on one database, a promotion that commits between one instance's maintenance read and its export makes the published bundle pair the current signed prekey with the new one-time prekey: until the next round rotates, a handshake under that pair is answered (so a copy holding the current key could replace a second session), and one read after that rotation is refused once and made again. Production runs one sync loop; the tests use two instances in one process for creation and rotation only, and none runs this interleaving. **Cost (documented):** an initiator delayed by more than about one period between fetching the bundle and this device reading its handshake, or a conflict left unresolved that long, is refused and starts again, and its texts read `NotDelivered`. Going back to an earlier build is not supported (it fails closed at the bundle export). | the record and the rule: `PREKEY_RECORD_V3_LEN` (`crates/mobile-ffi/src/lib.rs:429`), `SIGNED_PREKEY_PERIOD_SECS` (`:444`), `renew_one_time_prekey` (`:546`), `unpack_prekeys` (`:593`), `plan_rotation` (`:695`), `rotate_signed_prekey` (`:713`), `check_answerable` (`:1339`), `accept_first_message` (`:1415`), `replace_prekey_on_confirm` (`:1521`), `maintain_prekeys` (`:1672`), `note_prekeys_published` (`:1716`); the round: `put_bundle` (`crates/mobile-ffi/src/network.rs:748`), called before the mailbox at `:806`, the clock `this_second` (`:1971`); tests `crates/mobile-ffi/src/tests/prekey_record.rs` (16), `crates/mobile-ffi/src/tests/spk_rotation.rs` (9; the regression `a_copied_store_cannot_replace_a_session_once_its_signed_prekey_is_gone` `:402`, `a_copied_store_replaces_at_most_one_session` `:465`, the round guard `:361`, `:513`), `tests::legacy_upgrade::a_v2_prekey_record_is_rotated_on_the_first_round`, `tests::network_crash::a_device_killed_around_a_rotation_rotates_once_and_answers_the_served_bundle`; `docs/NET-MESSAGING.md:437` (section 6), `:738` (the bounded route), `:794` (rotation and what remains), `:836` (clocks), `:857` (the weekly bundle change) *(Note 2026-11-21: the `lib.rs` and `network.rs` anchors here moved in PRs #241 and #242; see "Update 2026-11-21: code locations after the split". Status unchanged.)* | `SV`; `RUNTIME_VERIFIED` (tests, mutations, CI); the bounds `INFERRED` from the code and the regression test; two processes, device clocks and on-disk remnants `NOT_VERIFIED` |

The review checklist (`.claude/skills/arcium-security-review/references/threat-checklist.md`) no longer
says the signed prekey is not rotated; its X3DH and option-B items now ask for the rotation rules.

---

## Update 2026-11-19: R-21 32 chains, R-14 wait kept across restarts (`main` @ `2a6074f`)

**Snapshot:** `main` @ `2a6074fd39e33a0f814a49a7118ee8b5f2abe3e6` (the merge of PR #227, head `a4a9ebc`;
PR #226 merged before it as `b476035`, head `0100df0`). Asked for by the Owner on 2026-11-19 ("Давай
остатки протокола: R-9, R-14, R-21"), who chose to remember 32 earlier receiving chains ("32 цепочки"),
to keep the far-skip wait in the store by the device clock ("Хранить в базе"), and first to delete a
message with no session whatever its sender, then to defer that change ("Отложить R-9"). The merges
were on the Owner's messages "Мёрдж #226" and "Мёрдж #227". Normal merge commits pinned with
`expectedHeadSha`. Each `path:line` below was re-read at `2a6074f`.

**Runtime evidence.** Locally, on `a4a9ebc` (the same tree as `2a6074f`): `cargo test --workspace --locked`
→ `core-crypto`: `test result: ok. 135 passed; 0 failed`; `core-protocol`: `test result: ok. 149 passed; 0 failed`;
`mobile-ffi`: `test result: ok. 300 passed; 0 failed; 1 ignored`; `relay`: `test result: ok. 62 passed; 0 failed`; every other test binary `0 failed`;
`cargo clippy --workspace --locked -- -D warnings` passes (also `-p mobile-ffi -p core-crypto --all-targets`).
CI: 18 check runs, all success, on each merged head (#226 `0100df0`, #227 `a4a9ebc`), including the
emulator jobs. Mutations, each caught by a named test: 3 for #226, 21 for #227. Fresh-context reviews:
one for #226 (nothing at LOW or above), two for #227 (nothing at MEDIUM or above; two LOW kept as
documented residuals, below). A review is analysis, not proof.

| ID | Status at `2a6074f` | Evidence (`main` @ `2a6074f`) | Label |
|----|-------------------|-----------------------------|-------|
| **R-21** (a late message whose skipped key was evicted is lost, and its sender keeps resending it) | **PARTIAL — narrowed further.** The ratchet now remembers the last `MAX_PREV_CHAINS` = 32 receiving chains it left (4 before). One is left per exchange, so a late message of about the last 32 exchanges whose key is gone is named back with GONE and its text reads `NotDelivered` at the sender (a text still pending there, on a build that acts on GONE). Each remembered chain is 36 bytes of public data; `RATCHET_CHECKPOINT_MAX_LEN` is now 137,335 bytes. The record format is unchanged (`RATCHET_STATE_V2`); only its limit moved. **Remains:** a late message of a chain left more than 32 steps ago is deleted silently and its sender keeps it pending until the user cancels it; a session stored as V1 starts with no history. Going back is not supported: a build that remembers at most 4 refuses a record holding more (`TooManyChains`), so after about five exchanges in any session its rounds fail for every contact. | `MAX_PREV_CHAINS` (`crates/core-crypto/src/ratchet.rs:62`), `is_beyond_recall` (`:403`), `leave_chain` (`:420`); `RATCHET_CHECKPOINT_MAX_LEN` (`crates/core-crypto/src/ratchet/checkpoint.rs:130`), `check_chains` (`:459`); tests `ratchet.rs:1808`, `checkpoint.rs:551`, `:637`, `:791`, `crates/mobile-ffi/src/tests/beyond_recall.rs:348` (uses the literal 32); `docs/S2-B2-DURABLE-MESSAGING.md:630` (going back) | `SV`; `RUNTIME_VERIFIED` (tests, mutations, CI); going back `INFERRED` from the earlier build's code (not run) |
| **R-14** (more than `MAX_SKIP` lost messages stop a direction) | **PARTIAL — narrowed.** **Fixed:** the wait before a far skip no longer starts again when the app restarts, unless the write of its start failed (reported; that chain then waits again after a restart). It is kept in the local record `farwait:v1/<handle>` (per chain, the ratchet key a far message named and when one was first and last seen, in milliseconds of this device's clock; at most `FAR_CHAINS_PER_SESSION` (4) chains), and read back by a new process (the tests stand in with a new instance on the same database in one process). The record is deleted when the session accepts a message, when the network layer gives the session up (a reset, a restart by the contact, an own unconfirmed session given up), and with the contact in the forget transaction. A record that does not parse or decrypt is read as no wait and replaced; if the store cannot be read, that session tries no far skip in the round and the error is reported. The three paths the review of PR #209 found untested now have tests (the wait forgotten on a reset; a far try failing other than by not decrypting; a failed settle after a far skip). **Remains:** more than 100,000 consecutive losses in one chain still stop the direction; the way out is now a reset of the session on either device, with option B in both devices' builds (`INFERRED` from the reset path, which does not depend on the gap; no test resets a session after more than 100,000 losses: the ratchet test `a_far_skip_reaches_max_far_skip_and_no_further`, `crates/core-crypto/src/ratchet.rs:1914`, shows only that a far skip of 100,000 works and one more is refused), or deleting the contact on both devices. The wait follows the device's wall clock (Owner, 2026-11-19, as for R-6): a step forward shortens it (so does a clock set back before the first sighting and then corrected), a step back lengthens it, a reading before the first sighting starts it again, a frozen or attacker-held clock holds the far skip back for as long as it stays so, and it also counts while the app is not running. The MEDIUM residual of the 2026-11-18 row (a relay that withholds the start of a run for longer than the wait) is unchanged in kind; since the wait now goes on across restarts, the withholding no longer has to last through one lifetime of the receiving process (`INFERRED`). With R-21 above, texts it made skipped on a chain the skip left stay pending only for a chain left more than 32 steps ago; likewise its INFO (a lost text of a chain a far skip left is not recognised) now holds only for a chain left more than 32 steps ago. **LOW (new, documented):** the record is deleted in its own write after an accepted message and after the session is given up, not in the same transaction; a process death just before that write, or a failed delete (reported in the round's errors only after an accepted message; after a give-up it is ignored), leaves the record, so a later far message of a chain it names may be tried without the full wait (after a give-up it names only the old session's chains, and the next session's first accepted message deletes it); the exported `remove_session` does not delete it either, nor does a build before this change, so going back and forward again can leave one too (`docs/S2-B2-DURABLE-MESSAGING.md:653`). **LOW (new, documented, next to R-9):** the first far message of a chain costs a store write in that round, which a far message "from" a stranger does not, so a mailbox writer who can time the round (on V2 the relay's operator) can tell a contact with a session from a stranger in the first round, without the wait. **Not tested:** store faults (a failed read, write or delete, a poisoned lock), a record that fails to decrypt, a process death between an accepted message and the delete, and the delete when a restart by the contact or an own unconfirmed session given up retires the session (only a reset is tested; all three go through `retire_session_texts`). *(Note 2026-11-28: PR #283 tests a reset after more than 100,000 positions on either device and the death at `after_delete`; the Owner accepted the MEDIUM residual and the two LOWs here as documented; see "Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14".)* | `far_wait_key` (`crates/mobile-ffi/src/network.rs:295`), `pack_far_waits` (`:310`), `unpack_far_waits` (`:324`), `note_far_sighting` (`:361`), `FAR_SKIP_WAIT` (`:430`), `FAR_CHAINS_PER_SESSION` (`:440`), `far_candidate` (`:1883`), `forget_far_waits` (`:1941`), `stored_far_waits` (`:1962`), `store_far_waits` (`:1991`), `far_progress` (`:2026`), `far_pass` (`:2047`), `this_millis` (`:2170`); the deletes in `crates/mobile-ffi/src/network/chat.rs:988` (`delete_contact`) and `:1250` (`retire_session_texts`); tests `crates/mobile-ffi/src/tests/far_skip.rs:553` (`the_wait_goes_on_across_a_restart`), `:588`, `:636`, `:657`, `:693`, `:737`, `:776`, `:450`, and the unit tests in `network.rs:2281`; `docs/NET-MESSAGING.md:261` (the way out), `:265` (the record), `:727` (the timing signal), `:742` (the clock); `docs/S2-B2-DURABLE-MESSAGING.md:651` *(Note 2026-11-21: the `network.rs` anchors here moved in PR #242; see "Update 2026-11-21: code locations after the split". Status unchanged.)* *(Note 2026-11-22: a process death in the far pass now has a test; see "Update 2026-11-22: process-kill tests inside a round". Status unchanged.)* | `SV`; `RUNTIME_VERIFIED` (tests, mutations, CI); the way out past 100,000 `INFERRED`; store faults, device clocks, a real process restart and phones `NOT_VERIFIED` |
| **R-20** (cancelling more than `MAX_SKIP` encrypted texts in a row leaves a gap that stops the chain) | **PARTIAL — narrowed with R-14.** The first message after a gap of cancelled texts is read once the wait of R-14 has passed since its chain was first seen, now also across restarts of the receiving app. **Remains:** a gap of more than 100,000 cancelled texts in a row (way out as for R-14). *(Note 2026-11-28: the reset past `MAX_FAR_SKIP` is tested, with the gap made in the session record, not by cancelling texts (PR #283); see "Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14".)* | as R-14 *(Note 2026-11-21: R-14's anchors, its evidence, moved in PR #242; see "Update 2026-11-21: code locations after the split". Status unchanged.)* | `SV`; `RUNTIME_VERIFIED` |
| **R-9** (a reader of a mailbox learns whom its owner has pinned) | Note only; status unchanged (**OPEN — narrowed further**). The Owner first chose (2026-11-19) to delete a message with no session whatever its sender, so that keeping or deleting it no longer shows whom the owner pinned, and then deferred that change ("Отложить R-9"), to be reconsidered with the relay deployment: a probe (not committed) showed that it fails 11 existing tests, the mailbox-paging tests build their scenarios from those kept messages, and a message ahead of a late handshake would then wait for the sender's retransmission. Keep-versus-delete is unchanged. A new timing signal next to R-9 is recorded under R-14 above (LOW). *(Note 2026-11-28: the Owner kept this deferral, tied to a relay that serves anyone but the Owner; see "Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14".)* | `docs/NET-MESSAGING.md:727`; the decision: continuity record D-064 | `SV` (no code change); the probe `RUNTIME_VERIFIED` by the author, not committed |

---

## Update 2026-11-20: R-21 beyond 32 chains (`main` @ `7b6677f`)

**Snapshot:** `main` @ `7b6677f7d62eb2eefd5f0bf17ef9522253cee61d` (the merge of PR #230, head `f4aa1ad`). Asked for by the Owner on
2026-11-20 ("А вот это можно сделать"), who chose, of three designs, to name a late message of a chain
the session no longer knows ("Незнакомая цепочка → GONE"). The merge was on the Owner's message
"Мёрдж #230". Normal merge commit pinned with `expectedHeadSha`. Each `path:line` below was re-read
at `7b6677f`.

**Runtime evidence.** Locally, on `f4aa1ad` (the same tree as `7b6677f`): `cargo test --workspace --locked`
→ `core-crypto`: `test result: ok. 136 passed; 0 failed`; `core-protocol`: `test result: ok. 149 passed; 0 failed`;
`mobile-ffi`: `test result: ok. 306 passed; 0 failed; 1 ignored`; `relay`: `test result: ok. 62 passed; 0 failed`; every other test binary `0 failed`;
`cargo clippy --workspace --locked -- -D warnings` passes (also `-p mobile-ffi -p core-crypto -p core-protocol --all-targets`).
CI: 18 check runs, all success, on the merged head `f4aa1ad`, including the emulator jobs. Mutations: 23
across the PR's three commits, each caught by a named test. Fresh-context reviews: two (nothing above
LOW; the three LOW they found were fixed before the merge). A review is analysis, not proof.

| ID | Status at `7b6677f` | Evidence (`main` @ `7b6677f`) | Label |
|----|-------------------|-----------------------------|-------|
| **R-21** (a late message whose skipped key was evicted is lost, and its sender keeps resending it) | **PARTIAL — narrowed further.** **Fixed:** once a session has received from the contact, a message that does not decrypt and whose header names a chain the session no longer knows (neither the current one nor one of the 32 remembered), with no key stored for its position and no far skip needed to reach it, is named back with GONE on its second arrival, and its text reads `NotDelivered` at the sender (a text still pending there, on a build that acts on GONE). A message of the contact's next chain decrypts unless the two sessions diverged (a rollback, a copied store), so a genuine message of that kind belongs to a chain left more than 32 exchanges ago, to a time before the session kept a history (`RATCHET_STATE_V1`), to another session of the contact, or to a session state that diverged from this one; none can be read here. Before, it was deleted silently. First arrivals are noted in memory, at most `FORGOTTEN_SEEN_PER_SESSION` (256) per session, the least recently seen dropped first; a named message stays noted, so its next arrival is named again (at most one GONE a minute per set of ids, as before); the notes are cleared when the contact is deleted or the session given up, and a restart of this device forgets them. The second-arrival rule is meant to keep two devices whose sessions diverged from naming each other's GONE messages round after round (`INFERRED` from the source; the test stands in with forged messages, no test uses two diverged devices). No record, wire, key or KDF change. **Remains:** a late message more than `MAX_SKIP` (1,000) positions into a forgotten chain, or with a `pn` more than 1,000 past the current chain's position, still needs a far skip, is not named, and its sender keeps it pending until the user cancels it; after a restart of this device a message of a forgotten chain needs two arrivals again (the notes are in memory only); a mailbox writer who sends 256 or more forged messages of that kind between two arrivals of a genuine one pushes its note out, and can fill the 256 places of a round's GONE, now without having seen a header of the session (an unknown key sent twice is enough), on V2 also with the contact's identity secret; before the session has received from the contact nothing of this kind is named. Going back to a build that remembers at most 4 chains is unchanged (not supported, as in the 2026-11-19 row). **Not tested:** a round that fails between noting and committing a GONE (the note survives it, `SV`); the `pn`-far branch of the exclusion on a forgotten chain; the rule on a session stored as V1; two diverged devices; a restart forgetting the notes. *(Note 2026-12-25, `73edde3`: since PR #409 a repeated GONE comes ever further apart, up to an hour, counted per session; still PARTIAL; see "Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96)".)* | `names_forgotten_chain` (`crates/core-crypto/src/ratchet.rs:434`), `is_beyond_recall` (`:407`), `MAX_PREV_CHAINS` (`:65`); `Recall` (`crates/core-protocol/src/messaging/types.rs:86`), `beyond_recall` (`crates/core-protocol/src/messaging.rs:435`), `DurableSession::names_forgotten_chain` (`crates/core-protocol/src/durable.rs:705`); `FORGOTTEN_SEEN_PER_SESSION` (`crates/mobile-ffi/src/network.rs:460`), the decision (`:1504`), `seen_again` (`:1669`), `forget_forgotten_notes` (`:1691`), `name_gone` (`:2170`); the clears in `crates/mobile-ffi/src/network/chat.rs:1013` (`delete_contact`) and `:1252` (`retire_session_texts`); tests `ratchet.rs:1898` (`a_header_of_a_forgotten_chain_is_named`), `crates/mobile-ffi/src/tests/beyond_recall.rs:350` (32 turns, then `ForgottenChain`), `:391` (end to end), `:479` (not before the session received), `:531` (256 notes), `crates/mobile-ffi/src/tests/restart.rs:868`, `crates/mobile-ffi/src/tests/delete_contact.rs:400`, `crates/mobile-ffi/src/tests/far_skip.rs:800` (a far message in its wait draws no GONE); `docs/NET-MESSAGING.md:341` (the rule), `:682` (what remains); going back `docs/S2-B2-DURABLE-MESSAGING.md:630` *(Note 2026-11-21: the `network.rs` anchors here moved in PR #242; see "Update 2026-11-21: code locations after the split". Status unchanged.)* *(Note 2026-11-22: the sender's side of a GONE message now has a process-kill test; see "Update 2026-11-22: process-kill tests inside a round". Status unchanged.)* | `SV`; `RUNTIME_VERIFIED` (tests, mutations, CI); the diverged-devices claim `INFERRED`; the untested paths `SV` only; phones `NOT_VERIFIED` |
| **R-14** (more than `MAX_SKIP` lost messages stop a direction) | Note only; status unchanged (**PARTIAL**). Its MEDIUM residual (texts a withholding relay made skipped on a chain the far skip left) and its INFO (a lost text of a chain a far skip left) narrow with R-21 above: such texts are now named back also once that chain is no longer among the last 32, on their second arrival, unless reaching them would need a far skip (then they stay pending until the user cancels them). | `docs/NET-MESSAGING.md:768` (a relay that withholds), `:796` (a text lost before a far skip's kept keys) | `SV` (docs and the R-21 code above) |
| **R-9** (a reader of a mailbox learns whom its owner has pinned) | Note only; status unchanged (**OPEN — narrowed further**). An accepted exception (Owner, 2026-11-20, with R-21 above): a message whose header names a chain a session that has received no longer knows draws a GONE on its second arrival, so whoever can put a forged message of that kind in the mailbox twice (on V2 the relay's operator or whoever holds the contact's identity secret; anyone on V1) learns that this device has a confirmed session with that contact. On V2 the relay's operator sees that session's envelopes anyway. | `docs/NET-MESSAGING.md:699` ("Naming against a mailbox writer"); `.claude/skills/arcium-security-review/references/threat-checklist.md:252`; test `crates/mobile-ffi/src/tests/beyond_recall.rs:479` (a forged one named on its second arrival once the session is confirmed, not before) | `SV`; `RUNTIME_VERIFIED` (the test) |

---

## Update 2026-11-20: core-transport not a mobile-ffi dependency (`main` @ `6dd93b2`)

**Snapshot:** `main` @ `6dd93b28af19234655cff041ee97298cbdebdd39` (the merge of PR #235). The change
is PR #232 (head `61e6643`), merged as `a777c87` on the Owner's message "Мёрдж #232", step 1 of the
optimization plan the Owner approved on 2026-11-20. It removed the line
`core-transport = { path = "../core-transport" }` from `crates/mobile-ffi/Cargo.toml` and that edge
from `Cargo.lock`; no package version changed. No status changes here: this section records what
the merge made stale in two earlier entries. Each `path:line` below was re-read at `6dd93b2`.

**Runtime evidence** at `6dd93b2`: `cargo tree --locked -p mobile-ffi -e normal,build --target
aarch64-linux-android` lists 131 packages (distinct name and version, `mobile-ffi` itself included; 390 at `ec6e00e`, before #232) and `--target
x86_64-linux-android` 132 (391 before); neither lists `core-transport`, `arti-client`, a `tor-*` crate,
`ring` 0.16 or `rsa`. `grep -rn "core_transport\|TorTransport" crates/mobile-ffi/` → no match, and no package in `Cargo.lock`
lists `core-transport` as a dependency.

| ID | Status at `6dd93b2` | Evidence (`main` @ `6dd93b2`) | Label |
|----|-------------------|-----------------------------|-------|
| **F-15** (Solana RPC path bypasses Tor by design; `core-transport` ignores `state_dir`) | Note only; status unchanged (**NOT-FIXED (design)** · `NEEDS-HOME`). The scope text "`core-transport` is a `mobile-ffi` dependency in `Cargo.toml` but no source in `crates/` calls it" is stale in its first half: `mobile-ffi` no longer depends on `core-transport`, so arti is not compiled into the Android library. Its second half still holds: nothing outside `crates/core-transport` calls it. #232 changes neither (a) nor (b): (a) has had no code since PR #157 deleted `SolanaClient.kt` (see "Update 2026-11-14: R-7 (b), R-10 and R-17 fixed"); (b) still holds, now at `crates/core-transport/src/lib.rs:40` (`_state_dir`) and `:43` (`TorClientConfig::default()`). *(Note 2026-11-24: (b) is fixed by PR #265; see "Update 2026-11-24: Tor connector in core-transport".)* *(Note 2026-11-27: since PR #275 `mobile-ffi` depends on `core-transport` again and calls it, for a relay at an onion address; see "Update 2026-11-27: Tor for onion relays".)* | `crates/mobile-ffi/Cargo.toml:11-23` (the dependency list, no `core-transport`); `mobile-ffi`'s `Cargo.lock` entry lists none; the `cargo tree` and `grep` above | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` |
| **D-008** (lead of 2026-11-06; FIXED by PR #137, see "D-008 and D-010: fixed or decided") | Note only. Its sub-bullet "`mobile-ffi` lists `core-transport` as a dependency (`crates/mobile-ffi/Cargo.toml:16`)" is stale; the rest of that bullet still holds: no source names it, and the Kotlin `startTorTransport` throws, now at `android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:266-272` (the lead cites `:263-269`). *(Note 2026-11-27: since PR #275 `mobile-ffi` names `core_transport` (`network/tor.rs`); see "Update 2026-11-27: Tor for onion relays".)* *(Note 2026-11-28: the Kotlin `startTorTransport` was removed by PR #276; see "Update 2026-11-28: Tor route in Settings and core fixes".)* | as above | `SOURCE_VERIFIED` |

Not a row: the `.cargo/audit.toml` ignores of RUSTSEC-2025-0009 (`ring` 0.16) and RUSTSEC-2023-0071
(`rsa` 0.9) concern crates that stay in `Cargo.lock` through `core-transport`; they are no longer in the
`mobile-ffi` build for either Android target (the `cargo tree` above). The ignores stay as they are
(`CLAUDE.md`, «Постоянные ограничения»). *(Note 2026-11-24: PR #262 removed the RUSTSEC-2025-0009 ignore: `ring` 0.16 has left `Cargo.lock`; see "Update 2026-11-24: arti 0.48 in core-transport".)* *(Note 2026-11-27: since PR #275 `rsa` is in the `mobile-ffi` build again, through `core-transport`; the RUSTSEC-2023-0071 entry gives the reasoning; see "Update 2026-11-27: Tor for onion relays".)*

---

## Update 2026-11-21: code locations after the split (`main` @ `43a5ae1`)

**Snapshot:** `main` @ `43a5ae185fdfb29d8894aefcd1e15317c0849f91` (the merge of PR #244). Step 7 of the
optimization plan the Owner approved on 2026-11-20 moved code out of `crates/mobile-ffi/src/lib.rs` and
`crates/mobile-ffi/src/network.rs` without changing it:

- PR #240 (merged as `bfad8c0`) moved `lib.rs`'s inline tests to `src/tests/mod.rs`;
- PR #241 (`ed0cad6`) moved its code into `error.rs`, `identity.rs`, `prekeys.rs`, `handshake.rs` and `responder.rs`;
- PR #242 (`5a32f0c`) moved `network.rs`'s internals into `network/far_skip.rs`, `inbox.rs`, `mailbox.rs`,
  `outbox.rs`, `refusals.rs` and `tests.rs`.

Each was a pure move: every moved line equals an old one apart from added visibility qualifiers (and a
four-space dedent of the two moved test modules, `src/tests/mod.rs` and `network/tests.rs`), the test
names are the same 307, and the generated Kotlin bindings are byte-identical (see each PR).

**No status changes here.** This section gives, for the live rows whose newest code evidence cites those
two files, where each cited item is now. Each `path:line` below was re-read at `43a5ae1`. The anchor in
brackets is the one the cited row gives, at that row's commit. `network/chat.rs` was not part of the
split. Older rows keep the snapshot they cite (the F-, H- and A-series of 2026-09-29, and anchors in
FIXED rows): their line numbers had moved before the split too, and their items are found by name.

| ID | Status at `43a5ae1` | Where the cited items are now (`main` @ `43a5ae1`; the row's anchor in brackets) | Label |
|----|---------------------|-------------------------------------------------------------------------------|-------|
| **R-21** (row of 2026-11-20, `main` @ `7b6677f`) | Unchanged (**PARTIAL — narrowed further**). | `FORGOTTEN_SEEN_PER_SESSION` `crates/mobile-ffi/src/network.rs:288` (`:460`); the decision (a message of a forgotten chain is named on its second arrival) `crates/mobile-ffi/src/network/inbox.rs:224` (`network.rs:1504`), `seen_again` `inbox.rs:365` (`:1669`), `forget_forgotten_notes` `inbox.rs:387` (`:1691`), `name_gone` `inbox.rs:502` (`:2170`) | `SOURCE_VERIFIED` |
| **R-14** (row of 2026-11-19, `main` @ `2a6074f`) | Unchanged (**PARTIAL**). | `far_wait_key` `crates/mobile-ffi/src/network/far_skip.rs:27` (`network.rs:295`), `pack_far_waits` `far_skip.rs:42` (`:310`), `unpack_far_waits` `far_skip.rs:56` (`:324`), `note_far_sighting` `far_skip.rs:93` (`:361`), `far_candidate` `far_skip.rs:163` (`:1883`), `forget_far_waits` `far_skip.rs:221` (`:1941`), `stored_far_waits` `far_skip.rs:242` (`:1962`), `store_far_waits` `far_skip.rs:271` (`:1991`), `far_progress` `far_skip.rs:306` (`:2026`), `far_pass` `far_skip.rs:327` (`:2047`), the unit tests `crates/mobile-ffi/src/network/tests.rs` (`network.rs:2281`; declared at `network.rs:959`); still in `network.rs`: `FAR_SKIP_WAIT` `crates/mobile-ffi/src/network.rs:272` (`:430`), `FAR_CHAINS_PER_SESSION` `network.rs:282` (`:440`), `this_millis` `network.rs:848` (`:2170`) | `SOURCE_VERIFIED` |
| **R-20** (row of 2026-11-19, `main` @ `2a6074f`) | Unchanged (**PARTIAL — narrowed with R-14**). | Its evidence is R-14's ("as R-14"): see the row above. | `SOURCE_VERIFIED` |
| **R-9** (row of 2026-11-18, `main` @ `c2acfb6`) | Unchanged (**OPEN — narrowed further**). | still in `network.rs`: `connect_owner` `crates/mobile-ffi/src/network.rs:639` (`:668`), `connect` `network.rs:624` (`:653`); `send_to` `crates/mobile-ffi/src/network/outbox.rs:100` (`network.rs:1037`) | `SOURCE_VERIFIED` |
| **R-6** (row of 2026-11-19, `main` @ `553c3ba`) | Unchanged (**PARTIAL — rotated; the key-compromise route bounded**). | the record and the rule: `PREKEY_RECORD_V3_LEN` `crates/mobile-ffi/src/prekeys.rs:125` (`lib.rs:429`), `SIGNED_PREKEY_PERIOD_SECS` `prekeys.rs:140` (`:444`), `renew_one_time_prekey` `prekeys.rs:242` (`:546`), `unpack_prekeys` `prekeys.rs:289` (`:593`), `plan_rotation` `prekeys.rs:391` (`:695`), `rotate_signed_prekey` `prekeys.rs:409` (`:713`); `check_answerable` `crates/mobile-ffi/src/responder.rs:17` (`:1339`), `accept_first_message` `responder.rs:93` (`:1415`), `replace_prekey_on_confirm` `responder.rs:199` (`:1521`); still in `lib.rs`: `maintain_prekeys` `crates/mobile-ffi/src/lib.rs:489` (`:1672`), `note_prekeys_published` `lib.rs:533` (`:1716`); the round, still in `network.rs`: `put_bundle` `crates/mobile-ffi/src/network.rs:711` (`network.rs:748`), called before the mailbox at `network.rs:769` (`:806`), the clock `this_second` `network.rs:860` (`:1971`) | `SOURCE_VERIFIED` |
| **R-13** (row of 2026-11-19, `main` @ `8bac3f3`) | Unchanged (**PARTIAL — a way out by a reset (option B)**). | the restart check `crates/mobile-ffi/src/network/inbox.rs:127` (`network.rs:1254`); `replace_prekey_on_confirm` `crates/mobile-ffi/src/responder.rs:199` (`lib.rs:1272`); still in `lib.rs`: `replace_prekey_once` `crates/mobile-ffi/src/lib.rs:448` (`:1379`) | `SOURCE_VERIFIED` |
| **H-7** (row of 2026-11-15, `main` @ `79be252`) | Unchanged (**OPEN — narrowed**). | Of the three `mobile-ffi` sites the row names (`lib.rs:266, 422, 432`), the identity secret's copy is now `crates/mobile-ffi/src/identity.rs:90` (`:266`). The one-time and signed prekey secrets (`:422`, `:432`) have been read by one closure, `secret_at` in `unpack_prekeys`, since PR #222 changed the prekey record (two sites in `lib.rs` at `553c3ba`, before the split); it is now `crates/mobile-ffi/src/prekeys.rs:323`. The by-value copy in `StaticSecret::from([u8; 32])` is the same at both. | `SOURCE_VERIFIED` |

---

## Update 2026-11-22: process-kill tests inside a round (`main` @ `4ad3337`)

**Snapshot:** `main` @ `4ad3337655fa14db7d652a4bc90d7b6767dd4905` (the merge of PR #251, head `a6548e8`; the same tree
as that head). Steps 0 to 1.3 of the reliability plan the Owner approved on 2026-11-22 ("Утверждаю этот
план"; continuity record D-080). PRs #248 (merged as `cb3e5b3`), #249 (`c3f1c1b`), #250 (`031da1c`) and
#251 (`4ad3337`) add tests that kill the process at a named point of a network round, and four crash
points; the body of `crash_point` is compiled into tests only (`crates/mobile-ffi/src/network.rs:874`),
and #251 changes test files only. PR #247 (`74aece2`) changes two doc comments. The merges were on the
Owner's messages "Мёрдж #247 и #248", "Мерж 249", and "Мерж" for #250 and for #251 (the agent had asked
for each by its number, and it was the only open PR at the time). Normal merge commits pinned with `expectedHeadSha`.
Each `path:line` below was re-read at `4ad3337`.

**No status changes here.** A process death is not one of the tracker's findings; this section records
which points now have a test, for the rows that name such a point as untested, and what is still not
tested.

**What each test kills, and what it asserts after the restart.** The child is the test binary run as a
second OS process on the device's database; it dies by `abort()` (`run_child`,
`crates/mobile-ffi/src/tests/network_crash.rs:75`).

| Point (crash point) | Where | Test | Asserted after the restart |
|---|---|---|---|
| a receipt applied, the receipt message not yet acknowledged (`receipt_applied`) | `settle`, `crates/mobile-ffi/src/network/inbox.rs:446` | `network_crash.rs:199` | the delivery is stored; the receipt message is still in the inbox; the next round settles it and counts no second delivery |
| the text a GONE message names abandoned, the GONE message not yet acknowledged (`gone_applied`) | `settle`, `inbox.rs:467` | `network_crash.rs:239` | the text is abandoned; the GONE message is still in the inbox; the next round settles it |
| the receipt for an OPEN message committed, the OPEN message not yet acknowledged (`open_receipted`) | `settle`, `inbox.rs:435` | `network_crash.rs:306` | the session exists; one receipt for the OPEN message is in the outbox; the OPEN message is still in the inbox; after the next rounds the initiator's OPEN message is confirmed |
| the relay accepted a receipt, the receipt not yet removed from the outbox (`receipt_published`) | `publish_pending`, `crates/mobile-ffi/src/network/outbox.rs:191` | `network_crash.rs:364` | the receipt is still in the outbox; the sender's next round counts the delivery (the relay had accepted the receipt); the receipt is then sent again and the delivery is not counted again |
| a far skip committed a message (`after_accept` in `far_pass`), and its receipt committed too (`after_settle` there; the message pass uses the same two names, `inbox.rs:155`, `:157`) | `far_pass`, `crates/mobile-ffi/src/network/far_skip.rs:346`, `:354` | `crates/mobile-ffi/src/tests/far_skip.rs:113` | the text is shown once; the relay holds no message for the recipient; the stored wait is gone; no receipt (first point) or one committed and unsent (second point); after the next rounds the sender has the text delivered |

**Runtime evidence.** Locally, on `4ad3337`: `cargo test --workspace --locked` → exit 0;
`core-crypto`: `test result: ok. 136 passed; 0 failed`; `core-protocol`: `test result: ok. 149 passed; 0 failed`;
`mobile-ffi`: `test result: ok. 311 passed; 0 failed; 1 ignored`; `relay`: `test result: ok. 62 passed; 0 failed`; every other test binary `0 failed`;
`cargo clippy --workspace --locked -- -D warnings` → exit 0.
CI: 9 check runs, all success, on each merged head (#247 `d34eb7a`, #248 `48fd19f`, #249 `316da2b`,
#250 `43f3509`, #251 `a6548e8`), including the emulator jobs; the push runs on `main` were not read.
Mutations (scratch edits, reverted), each failing the named test: the two steps swapped in the receipt
and GONE arms (#248, both tests), in the OPEN arm (#249), the acknowledge before the send (#250), and
for #251 three: no `settle` in `far_pass`, no `settle_inbox` at the start of a round, and a crash
point that never fires. Fresh-context reviews: one each for #248 to #251, nothing blocking; what they
found was applied before the commit (in #251: at `after_accept` the first version of the test passed
even if the crash point never fired), except one LOW point in #249 that its description states.
The reviewers did not run the tests. A review is analysis, not proof.

| ID | Status at `4ad3337` | Evidence (`main` @ `4ad3337`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-14** (more than `MAX_SKIP` lost messages stop a direction) | Note only; status unchanged (**PARTIAL — narrowed**). A message read with a far skip is deleted from the relay in the message pass, before the far pass reads it, so once the far skip committed it, on the recipient's side only its store holds it. A death of the process in the far pass, after the far skip committed the message and after its receipt was committed, now has a test: a second OS process makes the commit and dies, and the restarted device shows the text once and confirms it. **Still not tested** (the 2026-11-19 row's list is unchanged): a process death after the message pass deleted the far message from the relay and before the far skip committed it (the message is then held only in that process's memory; `far_pass`'s comment says it is read only when it comes again); a process death between the far skip's commit and the delete of the stored wait (`far_progress` runs before the first crash point, so the test dies after that delete); the stored wait read back by another OS process (the child sets the wait to zero and writes and deletes the record itself); store faults. *(Note 2026-11-28: the death at `after_delete` is tested (PR #283); the rest of this list stays untested; see "Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14".)* | `far_pass` (`crates/mobile-ffi/src/network/far_skip.rs:327`), `far_progress` called at `:345`, the crash points `:346`, `:354`; the scenario `far_sync` (`crates/mobile-ffi/src/tests/network_crash.rs:40`); test `crates/mobile-ffi/src/tests/far_skip.rs:113` | `SV`; `RUNTIME_VERIFIED` (the test, three mutations, CI) |
| **R-20** (cancelling more than `MAX_SKIP` encrypted texts in a row leaves a gap that stops the chain) | Note only; status unchanged (**PARTIAL — narrowed with R-14**). | as R-14 | `SV` |
| **R-21** (a late message whose skipped key was evicted is lost, and its sender keeps resending it) | Note only; status unchanged (**PARTIAL — narrowed further**). The sender's side of a GONE message now has a process-kill test: a death after the named text was abandoned and before the GONE message was acknowledged leaves the text abandoned, and the next round settles the GONE message. **Not tested:** a death of the device that sends a GONE message between the relay accepting it and its leaving the outbox (the crash point `receipt_published` fires for a GONE message too; only a receipt is tested there). | `settle` (`crates/mobile-ffi/src/network/inbox.rs:421`), the GONE arm's crash point `:467`; `crates/mobile-ffi/src/network/outbox.rs:191`; test `crates/mobile-ffi/src/tests/network_crash.rs:239` | `SV`; `RUNTIME_VERIFIED` (the test, one mutation, CI) |

Not rows:

- Every test here kills a process. None cuts power or makes a storage write fail, so none shows what a
  commit that the operating system had not yet written to the device survives (stages 2 and 3 of the
  plan; `NOT_VERIFIED`).
- PR #247 corrected the doc comments of `Recovery::artifact_committed`
  (`crates/core-protocol/src/messaging/types.rs:191`) and `RecoveryReport::artifact_committed`
  (`crates/mobile-ffi/src/messaging_api.rs:154`): the field says that the store, as read now, holds a
  record under one of the keys the unresolved transition writes, not that this transition wrote it
  (another instance on the same database may have). Comments only: no code changed.

---

## Update 2026-11-24: arti 0.48 in core-transport (`main` @ `c73bbbe`)

**Snapshot:** `main` @ `c73bbbe419c88169eb113fea7c83032e0553b2ae`, the merge of PR #262 (a normal merge
commit, parents `b1f6a37` and the head `c5960b3`; the same tree as that head). Step 2.1 of the Tor plan the
Owner approved on 2026-11-24 (continuity record D-102). PR #262 raised `arti-client` and `tor-rtcompat` in
`crates/core-transport` from 0.21 to 0.48, changed one line of `crates/core-transport/src/lib.rs` and added a
test there, re-vendored `vendor/tor-dirmgr` at 0.48.0, and changed `Cargo.lock`, `.cargo/audit.toml`, the
RUSTSEC-2026-0387 guard, `arcium-ci.yml`, `CLAUDE.md` and `vendor/README.md`, and comments in the root
`Cargo.toml` and in `crates/core-crypto/tests/feature_graph.rs`. The merge
was on the Owner's message "ША-2 принимаю. Мерши 262.". This section covers #262 only. Each `path:line`
below was re-read at `c73bbbe`.

**No status changes here.** Tor is still not wired into the app: `crates/mobile-ffi/Cargo.toml` does not
name `core-transport`, and the Kotlin `startTorTransport` still throws
(`android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:266-272`). This section records what
the upgrade made stale in earlier entries and what it changed in the graph the app is built from. *(Note 2026-11-27: since PR #275 the app's core uses Tor for a relay at an onion address; see "Update 2026-11-27: Tor for onion relays".)* *(Note 2026-11-28: the Kotlin `startTorTransport` was removed by PR #276; see "Update 2026-11-28: Tor route in Settings and core fixes".)*

**What the Android library is built from.** `cargo tree --locked -p mobile-ffi -e normal,build --target
aarch64-linux-android` lists 131 packages (distinct name and version) at `c73bbbe` and at `b1f6a37`, before
#262; `--target x86_64-linux-android` lists 132 at both. Between the two commits exactly two versions
differ, on both targets: `sha2` 0.11.0 → 0.11.1 and `serde_json` 1.0.151 → 1.0.154 (PR #262's description
names `tor-llcrypto` 0.48 and `tor-persist` 0.48 as what forced them). Neither list contains
`core-transport`, `arti-client`, a `tor-*` crate or `rsa`, and the only `ring` in them is 0.17.14. With the
enabled features listed too (the same command with `-f '{p} [{f}]'`), the same two lines differ and nothing
else: `serde_json` keeps `default`, `std` and `unbounded_depth`, and `sha2` keeps `alloc`, `default`, `oid`
and `zeroize`.

**`sha2` 0.11.1.** Its changelog (`sha2-0.11.1/CHANGELOG.md:8-20`) lists the removal of a workaround for
unaligned loads in the `riscv-zknh` backend, `riscv-zknh` no longer requiring `zbkb` or `zbb`, MSRV 1.88,
and one fix: "Loading of round constants in AArch64 backends to satisfy the Stacked Borrows model". The
sources of 0.11.0 and 0.11.1 also differ in `block_api.rs` (the loops that write the output and serialize
and deserialize the state), `consts.rs`, `sha256.rs`, `sha512.rs` and the AArch64, x86, wasm32 and riscv backends (`diff
-r` of the two crate sources). The drop cleanup A-3.5 cites at `sha2-0.11.0/src/block_api.rs:89-101` reads
the same in 0.11.1, at `block_api.rs:92-104`. `sha2` 0.11.1 has the features `alloc`, `default`, `oid` and
`zeroize` (`cargo tree -e features -i sha2@0.11.1`), and core-crypto's `tests/feature_graph.rs` passes.
Only the workspace's own crates turn on `zeroize` of `sha2` 0.11.1 (`core-crypto`, `core-protocol`,
`core-storage`, `mobile-ffi`, `relay`) and of `hmac` 0.13.0 (`core-crypto`, `relay`); `digest` 0.11.3's
`zeroize` is turned on only through those two; no Tor crate turns on any of the three (`cargo tree
--workspace -e features -i <crate> --depth 2`). So the Tor crates do not hide a missing feature from
A-3.5's type pins in a workspace run. The hashes themselves: core-crypto's golden vectors, the contact hash
among them, pass on x86_64 with 0.11.1 (below), and under `qemu-aarch64-static -cpu max` for
`aarch64-unknown-linux-gnu` they passed with 0.11.0 and with 0.11.1 (`136 passed; 0 failed` each; `sha2`'s
own tests `14 passed; 0 failed` each; recorded in PR #262's description, which also records `is_aarch64_feature_detected!("sha2")` = true under
that emulator; that `sha2` then chose its AArch64 hardware backend, where the 0.11.1 fix is, is `INFERRED`,
not observed). QEMU emulates the SHA instructions; no phone was used (`NOT_VERIFIED` on a device). H-9 cites `sha2` backend lines in 0.11.0
(`x86_sha.rs:46`, `aarch64_sha2.rs:13`); in 0.11.1 those backends' `compress` is at `x86_sha.rs:75` and
`aarch64_sha2.rs:10`, and `soft/unroll.rs` is unchanged. The residuals H-9 lists were not re-read in 0.11.1
(`NOT_VERIFIED`), and A-3.5's temporary controls were not re-run.

**The rest of the graph** (`Cargo.lock`). `ring` 0.16.20 has left it; only `ring` 0.17.14 remains, used by
`rustls` and `rustls-webpki`. `.cargo/audit.toml` no longer ignores RUSTSEC-2025-0009 and says why
(`:7-8`), and `CLAUDE.md` no longer names it. `hkdf` 0.12.4 has left it too. `hmac` 0.12.1 is now used only
by `rfc6979`; `sha2` 0.10.9 by `ed25519-dalek` 2.2.0, `p256`, `p384`, `p521`, `rsa`,
`ssh-encoding-fork-arti` and `ssh-key-fork-arti`; `tor-proto` uses `hmac` 0.13.0 and `hkdf` 0.13.0, and
`tor-llcrypto` uses `sha2` 0.11.1 and `ed25519-dalek` 3.0.0. `core-crypto` and `mobile-ffi` still use
`ed25519-dalek` 2.2.0 over `sha2` 0.10.9, so H-9's sentence on the Ed25519 signing key still holds (the key is now generated at
`crates/mobile-ffi/src/identity.rs:46`; H-9's anchor `lib.rs:207` predates the split of PRs #240–#242). *(Note 2026-12-05: since PR #286 both use `ed25519-dalek` 3.0.0 over `sha2` 0.11.1; see "Update 2026-12-05: RUSTSEC-2026-0620, dalek 3 and arti 0.49".)* The
other two ignores stay: `rsa` 0.9.10 (RUSTSEC-2023-0071) is used by `tor-llcrypto`, `tor-key-forge` and
`ssh-key-fork-arti`, and `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387) by `elliptic-curve`; their entries
give this provenance (`.cargo/audit.toml:12-46`), and `CLAUDE.md:174-177` now also asks for the `rsa`
ignore to be reviewed before Tor enters the app. The RUSTSEC-2026-0387 guard now looks for
`ssh-key-fork-arti`, arti 0.48's fork of `ssh-key` (`.github/scripts/check_rustsec_2026_0387.py:50`).

**Runtime evidence.** Locally, on `c73bbbe`: `cargo test --workspace --locked` → exit 0; `core-crypto`: `test result: ok. 136 passed; 0 failed`;
its `tests/feature_graph.rs`: `test result: ok. 2 passed; 0 failed`; `core-protocol`: `test result: ok. 169 passed; 0 failed`;
`core-storage`: `test result: ok. 64 passed; 0 failed; 2 ignored`; `core-transport`: `test result: ok. 9 passed; 0 failed; 1 ignored`;
`mobile-ffi`: `test result: ok. 313 passed; 0 failed; 1 ignored`; `relay`: `test result: ok. 62 passed; 0 failed`; every other test binary `0 failed`;
`cargo clippy --workspace --locked -- -D warnings` → exit 0. CI: all 9 check runs success on the merged
head `c5960b3`; on `main` @ `c73bbbe` the push runs of Arcium CI, Android Native Bridge, Android
Instrumentation and Android two-device messaging all concluded success (Arcium CI run 45385121946).

| ID | Status at `c73bbbe` | Evidence (`main` @ `c73bbbe`) | Label |
|----|---------------------|-------------------------------|-------|
| **F-15** (Solana RPC path bypasses Tor by design; `core-transport` ignores `state_dir`) | Note only; status unchanged (**NOT-FIXED (design)** · `NEEDS-HOME`). arti is 0.48 now. (b) still holds: `new_within` ignores its directory (`_state_dir`) and builds `TorClientConfig::default()`. Nothing outside `crates/core-transport` calls it: `git grep -n 'core_transport\|TorTransport\|core-transport' c73bbbe -- crates android ':!crates/core-transport'` finds only comments, `android/README.md`, and the Kotlin stub's name and error text. *(Note 2026-11-24: (b) is fixed by PR #265; see "Update 2026-11-24: Tor connector in core-transport".)* *(Note 2026-11-27: the Tor transport now has a caller in the app's core, for a relay at an onion address only (PR #275); see "Update 2026-11-27: Tor for onion relays".)* *(Note 2026-11-28: the Kotlin stub was removed by PR #276; see "Update 2026-11-28: Tor route in Settings and core fixes".)* | `crates/core-transport/src/lib.rs:40`, `:43`; `crates/core-transport/Cargo.toml:13`, `:20` | `SOURCE_VERIFIED` |
| **D-008** (lead of 2026-11-06; FIXED by PR #137) | Note only. The bootstrap bound is unchanged: `BOOTSTRAP_TIMEOUT` = 120 s, `new` calls `new_within` with it, and `bootstrap_within` wraps the bootstrap in `tokio::time::timeout`. The ignored test `new_fails_gracefully_without_tor` moved (`#[ignore]` at `:192`, the function at `:193`); it was not run here (`NOT_VERIFIED`), so nothing here shows arti 0.48 bootstrapping or failing within the bound against a real network. *(Note 2026-11-24: these lines moved in PR #265; see "Update 2026-11-24: Tor connector in core-transport".)* | `crates/core-transport/src/lib.rs:15`, `:35-37`, `:59-71`, `:192-193` | `SOURCE_VERIFIED` |
| **A-3.5** (upstream-supported partial hardening of `hmac`, `hkdf`, `sha2`) | Note only; status unchanged (**FIXED — merged** in PR #110). `sha2` is 0.11.1 with `zeroize`; the `Sha256VarCore` drop cleanup it cites reads the same, at new lines; `hkdf 0.12.4` is gone, so its last sentence now holds for `hmac 0.12.1` and `sha2 0.10.9` only. | `sha2-0.11.1/src/block_api.rs:92-104`; `Cargo.lock`; core-crypto `tests/feature_graph.rs` | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` (`feature_graph`, golden vectors) |
| **H-9** (secret-derived state inside `hmac`, `hkdf`, `sha2`) | Note only; status unchanged (**PARTIALLY_FIXED**). `sha2` is 0.11.1; the backend lines it cites moved (above), and the residuals were not re-read in 0.11.1. Its list of old lines is stale: `hkdf 0.12.4` is gone; `hmac 0.12.1` serves `rfc6979` only; `sha2 0.10.9` serves `ed25519-dalek` 2.2.0, `p256`/`p384`/`p521`, `rsa`, `ssh-encoding-fork-arti` and `ssh-key-fork-arti`, not `tor-llcrypto`. The Ed25519 sentence still holds (the key is generated at `crates/mobile-ffi/src/identity.rs:46`). *(Note 2026-12-05: it no longer holds as written since PR #286 (`ed25519-dalek` 3.0.0 over `sha2` 0.11.1); see "Update 2026-12-05: RUSTSEC-2026-0620, dalek 3 and arti 0.49".)* | `Cargo.lock`; `sha2-0.11.1/src/sha256/x86_sha.rs:75`, `aarch64_sha2.rs:10` | `SOURCE_VERIFIED`; residuals `NOT_VERIFIED` |

Not rows:

- Other places that name `sha2 0.11.0` or `ring` 0.16 (F-8, A-3.7 and the history list under "Prioritized
  remaining work") record the state at the commits they cite and keep that snapshot.
- For the step that wires Tor into the app (not findings; recorded so that step can check them):
  arti 0.48 can end the process with `std::process::exit(1)` (`arti-client-0.48.0/src/client.rs:1321`),
  in the callback it passes to `enforce_protocol_recommendations` (`:1301`), which prints "Shutting down
  because of unsupported software version" (`:1312`). core-transport turns on `rustls`'s `ring` feature
  (`crates/core-transport/Cargo.toml:29`) and installs no provider itself; the test
  `a_tor_client_can_be_created_from_this_crate_alone` (`crates/core-transport/src/lib.rs:169`) asserts that
  a process-level provider exists once a client has been created (`:179-182`). Wiring Tor in puts `rsa` in
  the Android library (`.cargo/audit.toml`, the RUSTSEC-2023-0071 entry). *(Note 2026-11-24: since PR #265 that test is at `crates/core-transport/src/lib.rs:205` and its assertion at `:215-218`; see "Update 2026-11-24: Tor connector in core-transport".)* *(Note 2026-11-27: answered by PR #275 and recorded in "Update 2026-11-27: Tor for onion relays".)*

---

## Update 2026-11-24: Tor connector in core-transport (`main` @ `e690168`)

**Snapshot:** `main` @ `e690168457c54907a0757739bea1a71f4a4a2849`, the merge of PR #265 (a normal merge
commit, parents `3840efc` and the head `9724da9`; the same tree as that head), on the Owner's message "265,
а потом трекер.". Steps 3.1 and 3.2 of the Tor plan the Owner approved on 2026-11-24 (continuity record
D-102). PR #264 (head `ae661ae`, merged as `3840efc`) gave the relay client a connector seam: it opens its
stream through a `Connector` (`crates/relay/src/client.rs:195`) and runs over any `RelayStream` (`:169`);
`Connection::connect` and `connect_v2` use `TcpConnector` (`:204`), so the app still connects over direct
TCP (TLS for V2), not Tor (`crates/mobile-ffi/src/network.rs:626-627`). PR #265 added a Tor connector to `crates/core-transport`
(`TorConnector`, `TorStream`, `crates/core-transport/src/connector.rs`) and made the Tor client use the
directory it is given. This section covers #264 and #265 only. Each `path:line` below was re-read at
`e690168`.

**One status change:** F-15(b) is fixed in code. The Tor transport still has no caller in the app: wiring it
in is step 4.1. *(Note 2026-11-27: step 4.1's Rust part is merged, PR #275; see "Update 2026-11-27: Tor for onion relays".)*

**F-15(b), the fix.** `builder` (`crates/core-transport/src/lib.rs:89`) builds arti's configuration with
`TorClientConfigBuilder::from_directories(state_dir.join("state"), state_dir.join("cache"))` (`:91`).
`TorTransport::create` (`:54`) builds every client with it, whether it bootstraps (`Start::Bootstrap`) or
not (`Start::Unbootstrapped`, compiled into tests only: the variant at `:81-82`, its arm at `:58-62`); `new` and `new_within` go through `create`
(`:40-48`), and so does `TorConnector::bootstrap` (`connector.rs:43`, `:47-49`). The test
`the_client_keeps_its_state_and_cache_under_the_given_directory` (`lib.rs:227`) creates a client through
`create` without bootstrapping and finds its state lock, its key store and its cache lock under the given
directory (`RUNTIME_VERIFIED`); a mutation that moves both directories elsewhere fails it (PR #265's
description). **Not verified:** the bootstrap itself (`Start::Bootstrap`) runs only in the ignored test
`new_fails_gracefully_without_tor` (`:243-248`), which needs the network and was not run, so what arti
writes while and after it bootstraps was not observed (`NOT_VERIFIED`); a revert of that branch alone to
arti's default directories passes the tests and only raises rustc's unused-variable warning, which CI's
`cargo clippy -- -D warnings` turns into an error (the reviewer's mutation, PR #265's description); arti's permission checks on these directories on Android
were not run (`NOT_VERIFIED`).

**The connector, for R-4.** `TorConnector::connect` (`connector.rs:61`) passes `host:port` to arti as
written, so no name is looked up on the device (`SOURCE_VERIFIED`: the `&str` goes to `client.connect`,
`:64`, and arti-client 0.48 looks no name up locally; no test observes it), and returns within its timeout
(`open`, `:70-76`); a zero timeout is refused. Local and private addresses are refused by arti before anything is sent (test
`a_local_address_is_refused`, `:372`). `TorStream` (`:101`) bounds a read and a write by the timeouts the
relay client sets before each (`:122`, `:127`), and a flush by the write timeout set last, counted from
when it was set (`:130`, `:150`). The relay client sets those timeouts before every read and write on any
connector's stream (`crates/relay/src/client.rs:98`, `:106`; test
`a_connection_bounds_each_read_and_write_on_a_connectors_stream`, `:743`). Tests, all offline and over stand-in streams (an in-memory pipe, a writer whose flush never ends) or a
connect that never finishes, not arti's stream:
`a_read_fails_at_the_read_timeout` (`connector.rs:243`), `a_write_fails_at_the_write_timeout` (`:256`),
`a_flush_fails_when_the_write_timeout_set_last_runs_out` (`:287`), `a_connect_returns_within_its_timeout`
(`:320`), `a_stream_outlives_its_connector` (`:388`). The unbounded name lookup R-4 lists as remaining is
unchanged and is now in `TcpConnector::connect` (`crates/relay/src/client.rs:206-209`), which the app still
uses. *(Note 2026-11-25: since PR #268 the relay client also sets the write timeout before every flush, to what is left of the request deadline; see "Update 2026-11-25: flush bounded by the request deadline".)*

**Runtime evidence.** Locally, on `e690168`: `cargo test --workspace --locked` → exit 0; `core-crypto`: `test result: ok. 136 passed; 0 failed`;
`core-protocol`: `test result: ok. 169 passed; 0 failed`; `core-storage`: `test result: ok. 64 passed; 0 failed; 2 ignored`;
`core-transport`: `test result: ok. 23 passed; 0 failed; 1 ignored`; `mobile-ffi`: `test result: ok. 313 passed; 0 failed; 1 ignored`;
`relay`: `test result: ok. 65 passed; 0 failed`; every other test binary `0 failed`;
`cargo clippy --workspace --locked --all-targets -- -D warnings` → exit 0. CI: all 9 check runs success
on the merged heads of #264 (`ae661ae`) and #265 (`9724da9`); on `main` @ `3840efc` the push runs of all
four workflows concluded success. On `e690168` Arcium CI, Android Native Bridge and Android two-device
messaging concluded success; Android Instrumentation failed on its first attempt before any test ran (the
runner could not install the emulator package: "Error reading Zip content from a SeekableByteChannel"; run
45462509921) and succeeded on its one re-run. Nothing here was run over the
Tor network or on a phone.

| ID | Status at `e690168` | Evidence (`main` @ `e690168`) | Label |
|----|---------------------|-------------------------------|-------|
| **F-15** (Solana RPC path bypasses Tor by design; `core-transport` ignores `state_dir`) | (b) **FIXED** in PR #265 (merge `e690168`): the Tor client keeps its state and cache under the directory it is given. (a) unchanged (**NOT-FIXED (design)**; no code since PR #157) and `NEEDS-HOME` unchanged. The row's status is given per part. The transport still has no caller in the app (step 4.1). *(Note 2026-11-27: the caller came with PR #275; see "Update 2026-11-27: Tor for onion relays".)* | `crates/core-transport/src/lib.rs:54`, `:89-91`; `connector.rs:43-49`; test `lib.rs:227` | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` (test, mutation); bootstrap path and Android `NOT_VERIFIED` |
| **D-008** (lead of 2026-11-06; FIXED by PR #137) | Note only. The bound is unchanged: `BOOTSTRAP_TIMEOUT` = 120 s (`lib.rs:20`); `new` → `new_within` → `create`, which wraps the bootstrap in `bootstrap_within` (`:40-48`, `:54`, `:100`); `TorConnector::bootstrap` uses the same bound. `state_dir` is used now (F-15 above). The ignored test `new_fails_gracefully_without_tor` is at `:243-244` and was not run (`NOT_VERIFIED`). | `crates/core-transport/src/lib.rs:20`, `:40-54`, `:100`, `:243-244`; `connector.rs:43` | `SOURCE_VERIFIED` |
| **R-4** (no time bound on a relay operation or a sync round; FIXED by PR #145, with remainders) | Note only; status unchanged. The remainder "the DNS lookup in `Connection::connect` … is not bounded" now lies in `TcpConnector::connect`, the relay client's default connector (PR #264). `TorConnector::connect` looks no name up and is bounded by its timeout, but the app does not use it yet. After `connect`, the request deadline (`REQUEST_DEADLINE`, `client.rs:56`) applies to any connector's stream that keeps `RelayStream`'s contract on timeouts and flush (`:154-168`). *(Note 2026-11-25: that contract changed in PR #268, which bounds a flush in code; see "Update 2026-11-25: flush bounded by the request deadline".)* *(Note 2026-11-27: since PR #275 the app uses `TorConnector` for a relay at an onion address; see "Update 2026-11-27: Tor for onion relays".)* | `crates/relay/src/client.rs:56`, `:98`, `:106`, `:206-209`; `crates/core-transport/src/connector.rs:61-76`; tests named above | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` (tests over stand-in streams; arti's stream not exercised) |

Not rows:

- Earlier rows and sections that say F-15(b) still holds keep their snapshots: the F-15 row, D-008's lead
  and row, and the 2026-11-20 and "arti 0.48 in core-transport" sections; each has a dated note pointing
  here. The task list of 2026-11-06 ("`state_dir` handling (F-15(b)) is a separate item") is history.
- Older anchors in `crates/relay/src/client.rs` that predate #264 (for example `:35`, `:45-46`, `:87`, `:99`)
  keep the snapshots they cite.
- For step 4.1 (not findings): the app joins `TorConnector`/`TorStream` to the relay client with a newtype
  wrapper (core-transport does not depend on `relay`); it should never fall back to `TcpConnector` for an onion host,
  nor after a Tor error (the Owner's choice T3 as recorded, В; to be confirmed before 4.1); a connect and I/O timeout suited to Tor is still to be chosen (the
  Android default is 10 s); authenticated and anonymous relay connections would share Tor's default stream
  isolation (PR #265's description). *(Note 2026-11-27: answered by PR #275 and recorded in "Update 2026-11-27: Tor for onion relays".)*

## Update 2026-11-25: flush bounded by the request deadline (`main` @ `fb34eba`)

**Snapshot:** `main` @ `fb34ebaae0931a9b25b1194b4d1fbb2a9d13b326`, the merge of PR #268 (a normal merge commit,
parents `4f290cb` and the head `3908696`; the same tree as that head), on the Owner's messages "Мерш." and
"268.". The point came from the first pilot of the Reliability System's review flow: its finding R267-1 on a
replay of #264 (PR #267, closed unmerged). This section covers #268 only. Each `path:line` below was re-read at
`fb34eba`.

**No status change.** A note on R-4.

**What changed.** `Socket::flush` (`crates/relay/src/client.rs:110-114`) now sets the write timeout to what is
left of the request deadline before it flushes, as `Socket::write` does before every write (`:104-108`).
`remaining` (`:86-92`) gives the smaller of what is left and the connection's timeout, and `TimedOut` once
nothing is left. Before #268 the connection set no timeout before a flush, and the bound on a flush rested on
`RelayStream`'s doc contract: a stream had to finish a flush within the write timeout set last, counted from when
it was set. The contract now says that before every write and every flush the connection sets the write timeout
to what is left of the deadline (`:156-162`). The `idle` field and `REQUEST_DEADLINE` docs say a flush is bounded
too (`:79`, `:53-55`). The plain path reaches `Socket::flush` through `Transport::flush` (`:148-153`) from
`write_frame` (`crates/relay/src/protocol.rs:198`). Under TLS, rustls flushes the same socket (`Transport::Tls`,
`client.rs:119`): in rustls 0.23.46 (the crate whose sha256 `48e13bd8…` is the one `Cargo.lock` pins),
`StreamOwned::flush` calls `Stream::flush` (`src/stream.rs:279-281`), which calls `self.sock.flush()` (`:170`).

**Tests.**
- `a_connection_bounds_each_read_and_write_on_a_connectors_stream` (`:741`) now also requires a
  `set_write_timeout` right before every flush.
- `a_flush_waits_at_most_for_what_is_left_of_the_request_deadline` (`:775`): with a 5 s connection timeout and
  a 300 ms request deadline, the timeout set before every flush is at most 300 ms.
- Mutations (PR #268's description): no timeout before a flush fails the first test; bounding the flush by the
  connection's timeout instead of the remaining deadline fails the second.
- Both tests run over a stand-in stream on the plain path.

**R-4.** Status unchanged. After `connect`, the request deadline now bounds a flush on any connector's stream
whose flush honours the write timeout set just before it; it no longer relies on the stream counting from the
last write's timeout. `TorStream` counts a flush from its last `set_write_timeout`
(`crates/core-transport/src/connector.rs:127-131`, `:150-154`), which would now be the one set just before the
flush, so its documented behaviour still fits (by reading: `TorStream` is not yet joined to the relay client,
that is step 4.1; `INFERRED`). The unbounded name lookup R-4 lists as remaining is unchanged in
`TcpConnector::connect` (`crates/relay/src/client.rs:206-209`). *(Note 2026-11-27: since PR #275 `TorStream` is joined to the relay client, for a relay at an onion address; see "Update 2026-11-27: Tor for onion relays".)*

**Runtime evidence.**
- Locally, on the head `3908696` (the same tree as `fb34eba`): `cargo test --workspace --locked` → exit 0, 14
  result lines all `ok`, 779 passed, 0 failed; `relay`: `test result: ok. 66 passed; 0 failed; 0 ignored; 0
  measured; 0 filtered out`; `cargo clippy --workspace --locked -- -D warnings` → exit 0.
- CI: all 9 check runs success on the head `3908696`. On `main` @ `fb34eba` the push runs of all four workflows
  (Arcium CI, Android Native Bridge, Android Instrumentation, Android two-device messaging) concluded success.
- Reviews of #268:
  - a fresh-context agent (`engineering-code-review` and `arcium-security-review`): SHOULD-FIX, both points
    fixed before the merge, no security regression;
  - the Reliability System review: report APPROVE; it could not build in its sandbox and pointed to CI.
- Not run: anything over Tor or on a phone; a stalled flush through the relay client on either path (the tests
  check the timeout set before a flush, not that a stalled flush ends).

| ID | Status at `fb34eba` | Evidence (`main` @ `fb34eba`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-4** (no time bound on a relay operation or a sync round; FIXED by PR #145, with remainders) | Note only; status unchanged. The request deadline bounds a flush in code, not by the `RelayStream` contract alone (PR #268). The name lookup in `TcpConnector::connect` is still unbounded. | `crates/relay/src/client.rs:86-92`, `:110-114`, `:156-162`, `:206-209`; tests `:741`, `:775` | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` (the timeout set before each flush, over a stand-in stream; no stalled flush) |

Not rows:

- The 2026-11-24 "Tor connector in core-transport" section (its paragraph "The connector, for R-4") and its R-4
  row describe the relay client's flush contract before #268; each has a dated note pointing here.
- Doc comments that bound every read and write and do not mention a flush are incomplete but not false:
  `crates/relay/src/client.rs:199-200`, `:218-219`, `:243-244`, `:264-265`, `crates/mobile-ffi/src/network.rs:407`,
  `docs/NET-MESSAGING.md:596`, `crates/core-transport/src/connector.rs:3-5`, `:80-82`.

---

## Update 2026-11-27: Tor for onion relays (`main` @ `2578962`)

**Snapshot:** `main` @ `2578962fdc1a9a63aaa9dbcf3443a62ed915e6a5`, the merge of PR #275 (a normal merge
commit, parents `ff31f93` and the head `79aba81`; the same tree as that head), on the Owner's message
"Мерж 275". It also covers PR #274 (head `a1feeef`, merged as `ff31f93`, parents `cec9242` and `a1feeef`), on
"Мерж 274". Step 4.1 of the Tor plan, the Rust part; the Owner's decisions for it are recorded on the
`continuity` branch (D-189, D-192 to D-195, D-199; D-190 was replaced by D-199, and D-191 belongs to the
release-build stage). This section covers #274 and #275 only. Each `path:line` below was
re-read at `2578962`.

**No status change.** Notes on F-15, D-008 and R-4.

**What changed.**
- **A caller for the Tor transport.** A relay whose host is an onion name (its last label `onion`, any case,
  final dots dropped: `is_onion`, `crates/mobile-ffi/src/network/tor.rs:45`; for a development `host:port`,
  `v1_host`, `:54`) is reached only through the process's one Tor client: `NetworkMessenger::connect`
  (`crates/mobile-ffi/src/network.rs:679`) sends it to `self.onion.connector()?` for V1 (`:682`) and V2
  (`:684`), and an error there ends the connection; nothing is tried directly. The production path is
  `ProcessTor` (`tor.rs:201`, its `OnionPath` impl at `:205`), which starts `TorConnector::bootstrap`
  (`:213`; it builds the client through `TorTransport::create`) once per process
  (`PROCESS_TOR`, `:197`) in `tor/` next to the store (`crates/mobile-ffi/src/lib.rs:95`). A relay at any
  other host is reached directly, as before (D-189). *(Note 2026-11-28: since PR #277 a development address that is not a well-formed `host:port` is reached by no path; see "Update 2026-11-28: Tor route in Settings and core fixes".)*
- **Bounds.** For an onion relay: 60 s to open the stream, or the connection's timeout if that is longer
  (`ONION_CONNECT_TIMEOUT`, `tor.rs:31`, used at `:257`), and 60 s per request (`ONION_REQUEST_DEADLINE`,
  `:35`; chosen in `network.rs:699`, set at `:689`); after a failed start, connections fail at once for 60 s
  (`RETRY_AFTER`, `tor.rs:40`), except after a start that panics, which skips that pause at this snapshot
  (`tor.rs:111-121`, `:186-188`; Arcium 2's R275-1, below). *(Note 2026-11-28: since PR #277 a start that panics pauses too; see "Update 2026-11-28: Tor route in Settings and core fixes".)* The first start waits up to `BOOTSTRAP_TIMEOUT`
  (120 s, `crates/core-transport/src/lib.rs:20`). A sync round's budget now counts from when its connection
  is open (`network.rs:838`).
- **The process exit (#274).** arti 0.48 ends the process once from a running client when the Tor network
  requires a protocol it lacks. If its directory cache is writable it has saved the requirement there
  before that, so while the cache is kept every later bootstrap fails with kind `SoftwareDeprecated`, which
  is now `TransportError::NeedsUpdate` (`crates/core-transport/src/lib.rs:32-39`, `:118`) and the state
  `NeedsUpdate` of the app's client (`tor.rs:172`). The exit itself stays (the Owner's choice "Р19 б",
  D-199): the app can close once, and once more if arti's directory cache is lost. The exit was not
  observed (PR #274: not run); the mapping to `NeedsUpdate` is tested (`lib.rs:172-236`).
- **Provider, isolation, dependencies.** ring is installed as the process's rustls provider once, first in
  `ArciumCore::new` (`crates/mobile-ffi/src/lib.rs:49`, `:88`). Every stream a `TorConnector` opens is in
  one isolation group of its own (`crates/core-transport/src/connector.rs:58`, `:77`). arti's
  `onion-service-service` feature is off (`crates/core-transport/Cargo.toml:16`). `mobile-ffi` depends on
  `core-transport` again, so arti and `rsa` are in the Android library; the RUSTSEC-2023-0071 entry gives the
  reasoning the Owner accepted (D-192) and a grep-level check that the client side uses RSA public keys only
  (`.cargo/audit.toml:13-42`).
- **State for the app.** `tor_state()` (`tor.rs:88`, `TorState` at `:66`) answers at once: not started,
  starting, running, needs an update, or failed.

**Tests.** `tests::relay_onion` (5) and `network::tor::tests` (10) in `mobile-ffi`, over stand-ins for the
Tor client and its stream, and `connector::tests::each_connector_has_an_isolation_group_of_its_own` in
`core-transport`; #274's tests in `core-transport/src/lib.rs` (`:172-236`). PR #275's description lists the
mutations each catches (24 in all).

**Runtime evidence.**
- PR #275's description, at its head `79aba81`: `cargo test --workspace --locked` → exit 0, `mobile-ffi`
  `test result: ok. 328 passed; 0 failed; 1 ignored`, every binary `0 failed`; `cargo clippy --workspace
  --locked -- -D warnings` → exit 0.
- CI (GitHub check runs of #275): all 9 check runs success on the head `79aba81`.
- Reviews of #275: two rounds, each by one fresh-context agent with both `engineering-code-review` and
  `arcium-security-review`: no CRITICAL or HIGH; one MEDIUM and one LOW in the first round, both fixed before
  the merge. The Reliability System review (Arcium 2): report APPROVE with three nits, R275-1 to R275-3, on
  reliability-system branch `review/pr-275` (`workspace/reviews/PR-275-79aba81.md`), as the Builder read it
  from the review chat (continuity D-205; not on this repository's GitHub). It ran no test: its build failed
  in its sandbox. R275-1 and R275-2 are addressed by PR #277, an open draft at this snapshot. *(Note 2026-11-28: PR #277 is merged; see "Update 2026-11-28: Tor route in Settings and core fixes".)*
- Not run anywhere: a real Tor network (no test or CI job bootstraps arti), arti's process exit, Tor on
  Android (bootstrap time, battery, arti's permission check of `filesDir/tor`), the library's size.

| ID | Status at `2578962` | Evidence (`main` @ `2578962`) | Label |
|----|---------------------|-------------------------------|-------|
| **F-15** (Solana RPC path bypasses Tor by design; `core-transport` ignores `state_dir`) | Note only; status unchanged: (a) **NOT-FIXED (design)**, no code since PR #157; (b) **FIXED** (PR #265); `NEEDS-HOME`. The Tor transport now has a caller in the app's core: a relay at an onion address goes only through it, with no direct fallback (PR #275). The Kotlin stub `ArciumCore.startTorTransport()` still throws at this snapshot (PR #276, open, removes it). *(Note 2026-11-28: removed by PR #276; see "Update 2026-11-28: Tor route in Settings and core fixes".)* | `crates/mobile-ffi/src/network.rs:679-686`; `network/tor.rs:197`, `:205-213` | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` (stand-in tests); a real Tor network and Android `NOT_VERIFIED` |
| **D-008** (lead of 2026-11-06; FIXED by PR #137) | Note only. The bound is unchanged (`BOOTSTRAP_TIMEOUT` = 120 s) and is now on a production path: the first connection to an onion relay waits for it (`TorConnector::bootstrap`; `TorTransport::new` still has no caller). A start that fails is not retried for 60 s, except one that panics (R275-1). *(Note 2026-11-28: since PR #277 a start that panics is not retried for 60 s either; see "Update 2026-11-28: Tor route in Settings and core fixes".)* | `crates/core-transport/src/lib.rs:20`; `crates/mobile-ffi/src/network/tor.rs:40`, `:213` | `SOURCE_VERIFIED` |
| **R-4** (no time bound on a relay operation or a sync round; FIXED by PR #145, with remainders) | Note only; status unchanged. The unbounded name lookup lies in `TcpConnector::connect`, which an onion relay never uses (no lookup on that path); a relay at an ordinary address still has it. | `crates/relay/src/client.rs:205-211`; `crates/mobile-ffi/src/network.rs:682-685` | `SOURCE_VERIFIED` |

Not rows:

- The step-4.1 notes of the "arti 0.48 in core-transport" and "Tor connector in core-transport" sections
  (the process exit, the provider, `rsa`, no `TcpConnector` for an onion host, a timeout suited to Tor,
  stream isolation) are answered above; each has a dated note pointing here.
- Places that say the Tor transport has no caller or is not wired (the F-15 row, the D-008 lead, the
  2026-11-20 F-15 and D-008 rows and its paragraph on `rsa`, the 2026-11-24 sections and their F-15 and R-4
  rows, the 2026-11-25 R-4 paragraph, item 6 of "Prioritized remaining work") keep their snapshots; each has
  a dated note pointing here.
- The places that cite the Kotlin `startTorTransport` (the F-12 row, the D-008 lead, the 2026-11-20 D-008
  row and the "arti 0.48 in core-transport" section) stay true at this snapshot in what they say (the stub
  throws, `android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:266-272`; F-12's own anchors
  predate later edits of that file); PR #276, open, removes the stub, and they get notes once it lands.
  *(Note 2026-11-28: PR #276 is merged and the notes are in place; see "Update 2026-11-28: Tor route in Settings and core fixes".)*
- Arcium 2's R275-1 (a start that panics skips the 60 s pause) and R275-2 (a malformed development address
  goes the direct way) are review notes, not rows here; PR #277, an open draft, addresses both.
  *(Note 2026-11-28: PR #277 is merged; see "Update 2026-11-28: Tor route in Settings and core fixes".)*

---

## Update 2026-11-28: Tor route in Settings and core fixes (`main` @ `cdbf9d3`)

**Snapshot:** `main` @ `cdbf9d3e08d5233b71eec8ad4bbd24407b3f45ed`. The code is in the merges of PR #276 (head
`cdad62d`, merged as `df33691`, parents `2578962` and `cdad62d`) and PR #277 (head `14a1cef`, merged as
`a7166fe`, parents `df33691` and `14a1cef`), on the Owner's choice "Мерж 276", "Мерж 277" (continuity D-209).
`df33691` has the tree of #276's head; `a7166fe` has the tree of #277's head plus #276's files, so #277's own
evidence below was taken on `2578962`, without #276. The merges after them, PR #278 (the 2026-11-27 section
of this file) and PR #279 (the security-review checklist under `.claude/`), change no code. This section
covers #276 and #277 only. Each `path:line` below was re-read at `cdbf9d3`.

**No status change.** Notes on F-12, F-15 and D-008.

**What changed.**
- **What Settings says (#276).** Under the saved relay, Settings says "Without Tor: the relay sees your IP
  address." or "Through Tor: the relay does not see your IP address.", the latter followed by the state of the
  process's Tor client once it has been read (`routeStatus` and `torStatus`,
  `android/app/src/main/kotlin/com/arcium/messenger/ui/settings/RouteText.kt:13-31`, the state at `:15-16`;
  the line at `ui/settings/SettingsScreen.kt:165-169`). Which one is chosen by `relayGoesThroughTor`
  (`android/app/src/main/kotlin/com/arcium/messenger/messaging/RelayRules.kt:54-74`): the core's onion rule
  (`is_onion`, `v1_host`, `crates/mobile-ffi/src/network/tor.rs:45`, `:54`; for V2 the host of
  `RelayAddress::parse`, `crates/relay/src/address.rs:66-70`) written again in Kotlin, for the label only; it
  does not repeat `check_v1` (below). The core alone decides the route, as at `2578962`. While the saved relay
  goes through Tor, the screen reads `tor_state()` every second on `Dispatchers.IO` inside
  `repeatOnLifecycle(STARTED)` (`SettingsScreen.kt:88-98`), so not while the app is in the background.
- **The Kotlin Tor stub is gone (#276).** `ArciumCore.startTorTransport()`, which threw `NotImplementedError`
  and had no caller, is removed. `torState()`
  (`android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:269`) passes the core's state through;
  `submitPsiQuery` (`:255-261`) still throws.
- **A start that panics pauses too (#277; Arcium 2's R275-1).** `Shared::get_or_start` catches a panic in the
  start as `TransportError::Bootstrap("the start panicked")` (`crates/mobile-ffi/src/network/tor.rs:153-154`):
  the state is `Failed`, and connections fail at once for `RETRY_AFTER` (60 s, `:40`), as after any failed
  start (`:147-151`, `:176-178`).
- **A malformed development address is tried nowhere (#277; R275-2).** A V1 string is a relay only when
  `check_v1` accepts it (`crates/mobile-ffi/src/network.rs:172-203`, applied in `Relay::parse`, `:150-155`): a
  decimal port from 1 to 65535, and a host that is an IPv6 address in brackets or a DNS name of ASCII labels.
  Anything else is `Relay::Invalid` (`:134`): every connection fails with "invalid relay address: …" (`:734`)
  and nothing is tried, neither Tor nor the direct path. So a name such as `x.onion:1:7700` or
  `x.onion-:7700`, which a debug build saves, no longer reaches this device's resolver (`x.onion :7700` the
  app already refused, `RelayRules.kt:148`). The app accepts a V1 string in a debug build only
  (`RelayRules.kt:35`; `BuildConfig.DEV_RELAY_ALLOWED`, true only in `debug`,
  `android/app/build.gradle.kts:28-33`, read at `messaging/RelaySettings.kt:26`, `:37`).
- **The relay's start (#277).** `restrict` (`crates/relay/src/disk.rs:71-91`) sets owner-only permissions on
  the database's `-wal` and `-shm` files and treats one that is already gone as nothing to do (`:85-86`).
  Before, it checked that each existed and then set its permissions, and a file removed in between by another
  connection's close failed the relay's start: the cause of a rare failure of
  `a_relay_with_a_database_keeps_mailboxes_and_bundles_across_restarts`, shown in PR #277 by widening that gap
  with a sleep.

**Tests.**
- #276: `RelayRulesTest.onlyARelayAtAnOnionAddressGoesThroughTor` and `RouteTextTest` (3) on the JVM;
  `TwoDeviceMessengerTest.switchesToTheEncryptedRelay` reads the direct label on the emulator
  (`android/app/src/androidTest/kotlin/com/arcium/messenger/e2e/TwoDeviceMessengerTest.kt:202`).
- #277: `network::tor::tests::a_start_that_panics_fails_and_pauses_like_any_failed_start` (`tor.rs:418`),
  `network::tests::a_development_relay_address_is_tried_only_when_well_formed`
  (`crates/mobile-ffi/src/network/tests.rs:147`),
  `tests::relay_onion::a_malformed_development_address_is_tried_on_no_path`
  (`crates/mobile-ffi/src/tests/relay_onion.rs:251`), and in the relay
  `disk::tests::a_side_file_left_open_is_restricted_and_a_missing_one_is_no_error`
  (`crates/relay/src/disk.rs:366`), which checks the permissions and a missing file and passes on the old code
  too: no test holds the race fix (PR #277's mutation D3). Each PR's description lists the mutations its tests
  catch.

**Runtime evidence.**
- PR #276's description, at its head `cdad62d`: the two JVM test classes, run outside the app's Gradle build
  with Kotlin bindings generated from the head's library (no Android SDK in the Builder's sandbox):
  `RelayRulesTest` `tests="9" skipped="0" failures="0" errors="0"`, `RouteTextTest`
  `tests="3" skipped="0" failures="0" errors="0"`.
- PR #277's description, at its head `14a1cef`: `cargo test --workspace --locked` → exit 0, `mobile-ffi`
  `test result: ok. 330 passed; 0 failed; 1 ignored`, `relay` `68 passed; 0 failed`, every binary `0 failed`;
  `cargo clippy --workspace --locked -- -D warnings` → exit 0.
- CI (GitHub check runs): all 9 success on #276's head `cdad62d`, all 9 on #277's head `14a1cef`. After the
  merges, all 10 push runs on `df33691`, `a7166fe`, `705057a` and `cdbf9d3` success, among them Android CI on
  `df33691` and the emulator instrumentation and two-emulator runs on `df33691` and `a7166fe`; those on
  `a7166fe` are the first CI of #276 and #277 together.
- Reviews. #276: one fresh-context agent with `engineering-code-review`, `arcium-security-review` and
  `android-uniffi-bridge`, at `c563453`: the security review found nothing above INFO; the engineering review
  graded one item a warning: test gaps (three mutations survived) and polling tied to the composition rather
  than to the app being visible, so Tor's state would be read in the background (INFERRED by the reviewer).
  Its items were fixed in `cdad62d`, except the security checklist's "no Tor" line, which needed the Owner's
  word and was changed by PR #279; no fresh agent read `cdad62d` again (continuity D-207). #277: one
  fresh-context agent with both review skills, at `fcc274e`: no security defect; one warning (the pause was
  not pinned) and INFO items. In `14a1cef` the pause test was pinned, `check_v1`'s host rule was narrowed to
  DNS labels and comments were fixed; neither PR #277's description nor continuity D-208 records a fresh
  review of `14a1cef`. Two items stay in PR #277's Limits: strings the core refuses but the app saves (below),
  and that `restrict` ignores only `NotFound`, which no test pins. Neither had a Reliability System (Arcium 2)
  review: the Owner chose to merge without one (continuity D-209).
- Not run anywhere: a real Tor network, Tor on a phone, the Settings screen with a relay at an onion address
  (no test drives it), and that the polling stops in the background.

| ID | Status at `cdbf9d3` | Evidence (`main` @ `cdbf9d3`) | Label |
|----|---------------------|-------------------------------|-------|
| **F-12** (Kotlin crypto stubs return plaintext as "ciphertext"; FIXED) | Note only; status unchanged. `startTorTransport` is removed (PR #276), so the row's anchor for it is stale. The property the row records still holds: `submitPsiQuery` throws, and the new `torState()` returns the core's state, not a stand-in value. | `android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:255-261`, `:269` | `SOURCE_VERIFIED` |
| **F-15** (Solana RPC path bypasses Tor by design; `core-transport` ignores `state_dir`) | Note only; status unchanged: (a) **NOT-FIXED (design)**; (b) **FIXED** (PR #265); `NEEDS-HOME`. Settings now labels whether the saved relay is reached through Tor, by a Kotlin copy of the core's rule, and shows Tor's state (PR #276); the route is the core's, unchanged. The Kotlin stub is gone. A start that panics now pauses like any failed start, and a malformed development address is tried on no path (PR #277). | `RouteText.kt:13-31`; `RelayRules.kt:54`; `crates/mobile-ffi/src/network/tor.rs:153-154`; `crates/mobile-ffi/src/network.rs:150-155` | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` (JVM and stand-in tests; the direct label on the emulator); a real Tor network, Tor on Android and the screen with an onion relay `NOT_VERIFIED` |
| **D-008** (lead of 2026-11-06; FIXED by PR #137) | Note only. The 60 s pause after a failed start now also follows a start that panics (PR #277): the exception in the 2026-11-27 section no longer holds. | `crates/mobile-ffi/src/network/tor.rs:40`, `:153-154` | `SOURCE_VERIFIED`, `RUNTIME_VERIFIED` (stand-in test) |

Not rows:

- The places that cite the Kotlin `startTorTransport` (the F-12 row, the D-008 lead, the D-008 row of "D-008
  and D-010: fixed or decided", the 2026-11-20 D-008 row, the "No status changes here" paragraph and the F-15
  row of "arti 0.48 in core-transport", the 2026-11-27 F-15 row and its paragraph on these places) keep their
  snapshots; each has a dated note pointing here.
- The places in the 2026-11-27 section that say a start that panics skips the pause, that a relay at any host
  other than an onion name is reached directly, or that #277 is open (its "Bounds" item, its routing sentence,
  its review item, its D-008 row and its paragraph on R275-1 and R275-2), keep their snapshot; each has a
  dated note pointing here. Arcium 2's R275-3 (the isolation test reads arti's `Debug` text) is left as it is.
- One rule in two places: `relayGoesThroughTor` repeats the core's onion rule for the label. A later change to
  one must be made in both; `RelayRulesTest.onlyARelayAtAnOnionAddressGoesThroughTor` holds the Kotlin copy to
  the core's host cases, not to the core itself.
- `check_v1` refuses some development strings that the app's own check (`devHostPort`,
  `RelayRules.kt:143-150`) saves, such as `x.onion:1:7700`, a host with `_` or a scoped IPv6 address: such a
  relay is saved, and Settings labels it by the Kotlin rule, which knows nothing of `check_v1`, either way:
  `x.onion:1:7700` reads "Without Tor", `[x.onion]:7700` "Through Tor" (`RelayRulesTest.kt:145` pins it as
  Tor, `crates/mobile-ffi/src/network/tests.rs:175` as refused). Every round then fails with "invalid relay
  address" (debug builds only; nothing is sent).
- The relay's `restrict` change (above) is not a finding.

---

## Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14 (`main` @ `d6b93cf`)

**Snapshot:** `main` @ `d6b93cff914e33ff7463f4a89c530be3c6a0a584`, the merge of PR #283 (head `3b5ec78`,
parents `b786133` and `3b5ec78`, the head's tree), on the Owner's message "Мерж 283". The Owner's decisions
below were given as «Р23 а» on the Builder's plan for R-9 and R-14 (continuity D-212, D-213). Each `path:line`
below was re-read at `d6b93cf`.

**No status change.** R-14 stays **PARTIAL — narrowed**, R-20 **PARTIAL — narrowed with R-14**, R-9 **OPEN —
narrowed further**.

**What PR #283 shows (tests only, no behaviour change).**
- `tests::far_skip::a_reset_by_the_recipient_ends_a_direction_stopped_beyond_max_far_skip` and
  `…a_reset_by_the_sender_…` (`crates/mobile-ffi/src/tests/far_skip.rs`): a text `MAX_FAR_SKIP + 1`
  positions ahead is tried with a far skip and refused in each of three rounds, and a reset on either device
  (option B) ends the stop: the text is given up, the other device is told, and new texts go both ways. The
  gap is made by moving the sender's chain on in an in-memory copy of its session record
  (`advance_sending_chain`), so the 100,001 positions have no outbox or history records; a reset over a
  real history of that size is not exercised.
- `tests::far_skip::a_recipient_killed_before_the_far_pass_reads_the_message_when_it_comes_again`: the
  recipient dies at the crash point `after_delete` (`crates/mobile-ffi/src/network/mailbox.rs:133`), after
  the relay deleted a far message and before the far pass; the restarted device holds the far wait but not
  the message, and reads it once with a far skip when the sender sends it again.
- Evidence (PR #283's description): `cargo test --workspace --locked` every binary `0 failed`, mobile-ffi
  `test result: ok. 333 passed; 0 failed; 1 ignored`; five mutations and one of the reviewer's caught (at the first version
  `e03f5d2`; not re-run at `3b5ec78`); all 9 check runs success on `3b5ec78`. Two fresh-context reviews at
  `e03f5d2` (one per skill): nothing above LOW.

**The Owner's decisions (D-213).**
- R-9: keep-versus-delete stays as it is until before a relay serves anyone but the Owner, and only a relay
  built at or after `c2acfb6` (the V2 sender check, PR #215) may serve; "delete for everyone" (the Owner's
  2026-11-19 choice, deferred) is the candidate then. *(Note 2026-12-15, `963b24b`: this "delete for everyone" is a
  rule for the app's mailbox, not the messaging feature of the same name designed later; see "Update 2026-12-15: G-2 tests and a design for delete for everyone".)*
- R-14: the MEDIUM residual (a relay that withholds the start of a run for longer than the wait makes those
  texts unreadable) and the LOWs (the far-wait record outliving an accepted message; the first far write as a
  timing signal; forged far messages holding a far skip back or starting a chain's wait early) are accepted
  as documented. The MEDIUM is to be looked at again before a release. The far-wait record fix is not done.

**Analysis behind the plan** (the Builder's, continuity D-212; not an Owner decision; `SOURCE_VERIFIED` at
`d6b93cf`):
- "Delete for everyone" would not close R-9 against the relay's operator: a forged handshake naming a pinned
  contact draws a refusal (`crates/mobile-ffi/src/network/inbox.rs:80-86`; `docs/NET-MESSAGING.md` section
  6), and the operator sees the traffic itself (section 3).
- Fixing R-14's MEDIUM needs a wire change, or keeping keys for the whole skipped range (a crypto and
  stored-format change): a separate task.

| ID | Status at `d6b93cf` | Evidence (`main` @ `d6b93cf`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-14** (more than `MAX_SKIP` lost messages stop a direction) | Note only; status unchanged (**PARTIAL — narrowed**). The way out past `MAX_FAR_SKIP` (a reset on either device) is now tested, with the gap made in an in-memory copy of the session record (no outbox or history records for the 100,001 positions); the death at `after_delete` is tested. The Owner accepted the MEDIUM and LOW residuals as documented (D-213). Still untested: everything else in the 2026-11-19 and 2026-11-22 lists, including the far-wait delete when a restart by the contact or an own unconfirmed session given up retires the session, a record that fails to decrypt, a process death between an accepted message and the delete, a process death between the far skip's commit and the delete of the stored wait, the stored wait read back across OS processes with a nonzero wait, and store faults. | `crates/mobile-ffi/src/tests/far_skip.rs` (the three tests above) | `RUNTIME_VERIFIED` (tests, CI; mutations at `e03f5d2`); a reset over a real history and phones `NOT_VERIFIED` |
| **R-20** (cancelling more than `MAX_SKIP` encrypted texts in a row leaves a gap that stops the chain) | Note only; status unchanged. The reset past `MAX_FAR_SKIP` is tested with the gap made in the session record, not by cancelling texts. | as R-14 | `RUNTIME_VERIFIED` (gap made in the session record) |
| **R-9** (a reader of a mailbox learns whom its owner has pinned) | Note only; status unchanged (**OPEN — narrowed further**). The Owner kept the deferral (D-064), tied to a relay that serves anyone but the Owner (D-213). | `crates/mobile-ffi/src/network/inbox.rs:165` (a no-session message kept), `:80-86` (a refusal) | `SOURCE_VERIFIED` |

---

## Update 2026-12-05: RUSTSEC-2026-0620, dalek 3 and arti 0.49 (`main` @ `fa153a1`)

**Snapshot:** `main` @ `fa153a15a690cc45343abc225bfdc38779ae9c84`, the merge of PR #287 (parents `08114ce` and
the head `0fefe2c`, the head's tree), on the Owner's message «Мерж 287». `08114ce` is the merge of PR #286
(parents `7b45cda` and the head `ec58d0b`, the head's tree), on «Мерж 286». Both PRs answer the Owner's order
«Исправь уязвимость RUSTSEC-2026-0620 … Если нужно обновить Tor-библиотеки, предложи вариант и сделай PR»
(continuity D-226). Each `path:line` below was re-read at `fa153a1`; dependency sources were read from the
crates.io copies Cargo fetched for this `Cargo.lock`.

**No status change.** H-7 stays **OPEN — narrowed**, H-9 **PARTIALLY_FIXED**.

**RUSTSEC-2026-0620 (not a row).** The advisory ("Scalar Multiplication Arithmetic Bug in AVX-512 Backend",
`curve25519-dalek` 1.1.0 to 5.0.0, patched `>= 5.1.0`, dated 2026-11-29) makes `cargo audit` fail on the lockfile of
`main` at `7b45cda` (cargo-audit 0.22.2, run on 2026-12-04; CI's `cargo audit` step went red on PR #285's run;
`core-rust` on `7b45cda` itself ran on 2026-11-28, before the advisory). That lock had `curve25519-dalek` 4.1.3, through `x25519-dalek` 2.0.1 and `ed25519-dalek` 2.2.0,
and 5.0.0, through arti's `tor-llcrypto` 0.48. PR #286 moved the workspace to `x25519-dalek` and
`ed25519-dalek` 3 (`Cargo.toml:17-18`) and `curve25519-dalek` to 5.1.0, the first patched version. At
`fa153a1` the lock has one version of each: `curve25519-dalek` 5.1.0, `ed25519-dalek` 3.0.0, `x25519-dalek`
3.0.0; on that lock cargo-audit 0.22.2 (run here, and in CI's `core-rust` job 145460702096 on `fa153a1`)
finds no vulnerability: `Scanning Cargo.lock for vulnerabilities (546 crate dependencies)`, `warning: 8
allowed warnings found`. The bug is in the
AVX-512 backend only. `curve25519-dalek` picks that backend by itself only on x86_64 when the build enables the
`avx512ifma` and `avx512vl` target features (on rustc 1.89 or later, or nightly), or when a cfg asks for it
(`curve25519-dalek-5.1.0/build.rs:80-115`); this repository sets no target feature or target CPU (no
`.cargo/config*`, no `RUSTFLAGS`, no `rust-toolchain` file), and the Android library is built for arm64-v8a
and x86_64 without them. So this is a fix of a dependency, not of an observed fault (`INFERRED` for builds
made elsewhere). Arti 2.9.0 (`arti-client` 0.49, PR #287) is reported
to fix a medium issue that affects only builds with custom build flags (TROVE-2026-078); that it is this
advisory is `INFERRED` from secondary reports (the Tor Project's sites are outside this environment's
network). `tor-llcrypto` 0.49.0 still asks for `curve25519-dalek = "5.0"` (`tor-llcrypto-0.49.0/Cargo.toml:109-110`),
so 5.1.0 comes from this repository's own lockfile.

**What PR #286 changed around keys.**
- The dalek 3 key APIs take a rand_core 0.10 generator. `core_crypto::rng::os_rng()` returns getrandom 0.4's
  `SysRng` inside `UnwrapErr`, which panics if the operating system gives no random bytes, as rand_core 0.6's
  `OsRng::fill_bytes` did (`crates/core-crypto/src/rng.rs:8-15`). The identity signing key is generated with
  it at `crates/mobile-ffi/src/identity.rs:46`. rand_core 0.6 stays for nonces and other random bytes.
- New known-answer tests in `crates/core-crypto/src/known_answers.rs`: RFC 7748 §5.2 (both vectors) and §6.1,
  RFC 8032 tests 1 and 2 with `verify_strict`, a malleable signature (test 1 with s + ℓ) that `verify_strict`
  must refuse, and distinct keys from `os_rng`. All seven pass with the new versions in CI on `ec58d0b` and on
  `fa153a1` (`RUNTIME_VERIFIED`). PR #286's description reports that four of them
  (`x25519_matches_rfc7748_section_5_2`, `x25519_matches_rfc7748_section_6_1`, `ed25519_matches_rfc8032_test_1`,
  `ed25519_matches_rfc8032_test_2`) also passed with the old versions, so the libraries give the same bytes
  for stored keys and signatures (`NOT_VERIFIED` here for the old versions).
- X3DH checks the signed prekey with `verify_strict` (`crates/core-crypto/src/x3dh.rs:106`). `ed25519-dalek`
  3.0.0 is now one crate shared with arti (`tor-llcrypto-0.49.0/Cargo.toml:126-131` asks for `batch` and
  `hazmat`, plus the default features). No crate turns on `legacy_compatibility`: `cargo tree --locked
  --workspace -e features -i ed25519-dalek@3.0.0` lists `alloc`, `batch`, `default`, `fast`, `hazmat`,
  `rand_core`, `signature`, `strobe-rs` and `zeroize`, and the same query for `curve25519-dalek@5.1.0` lists no
  such feature either. The malleable-signature test passes in the whole-workspace build on `fa153a1`.

**H-7 under `x25519-dalek` 3.0.0.** `StaticSecret::from([u8; 32])` is still the only constructor from bytes
and takes the array by value (`x25519-dalek-3.0.0/src/x25519.rs:247-252`), and `random_from_rng` still fills
a plain local array that it moves into the secret (`:217-222`). So the remaining sites of the 2026-11-15 row
(`crates/core-crypto/src/ratchet/checkpoint.rs:390`, `crates/mobile-ffi/src/identity.rs:90`,
`crates/mobile-ffi/src/prekeys.rs:323`, at their current lines) and the same pattern in the relay (`crates/relay/src/auth.rs:150`, `:206`) are unchanged in kind. What changed:
`StaticSecret` no longer implements `Zeroize`. It wipes its array in a `Drop` that zeroizes only with the
crate's `zeroize` feature, and implements the `ZeroizeOnDrop` marker only then (`x25519.rs:272-280`). The
workspace asks for `features = ["static_secrets", "zeroize"]` (`Cargo.toml:17`), and the two H-7 test pins
now bound on `ZeroizeOnDrop` (`crates/core-crypto/src/hybrid.rs:374-382`;
`crates/mobile-ffi/src/tests/prekey_record.rs:203-219`). `zeroize` is also one of `x25519-dalek`'s
default features (`x25519-dalek-3.0.0/Cargo.toml:65-69`), which the workspace does not turn off and
`tor-llcrypto` takes too (`tor-llcrypto-0.49.0/Cargo.toml:208-210`); `cargo tree --locked -p core-crypto -e
features -i x25519-dalek@3.0.0` shows `core-crypto` turning on both `default` and `zeroize`. So the pins would
catch a missing `zeroize` only if the default features were off as well; what PR #286's mutation of this
feature changed is recorded only in its description (`NOT_VERIFIED` here).

**H-9's Ed25519 sentence.** It said that `ed25519-dalek` expands the signing key with `sha2` 0.10's `Sha512`,
which has no `zeroize` feature. `ed25519-dalek` 3.0.0 expands it with `sha2` 0.11
(`ed25519-dalek-3.0.0/Cargo.toml:154-156`; `src/signing.rs:863-869`,
`Sha512::default().chain_update(secret_key).finalize()`), which resolves to `sha2` 0.11.1. The workspace's
own crates turn on that version's `zeroize` feature, in `mobile-ffi`'s Android graph too (`cargo tree --locked
-p mobile-ffi -e features -i sha2@0.11.1 --target aarch64-linux-android`: `core-crypto`, `core-protocol`,
`core-storage`, `mobile-ffi`, `relay`). With it, `Sha512VarCore` wipes its state on drop
(`sha2-0.11.1/src/block_api.rs:217-228`), and `ExpandedSecretKey` wipes its scalar and hash prefix on drop
(`ed25519-dalek-3.0.0/src/hazmat.rs:67-76`). Not wiped: the 64-byte digest `hash` that `finalize` returns
(`signing.rs:866`) and the arrays `ExpandedSecretKey::from_bytes` copies it into before building the key
(`hazmat.rs:84-99`) are ordinary locals, the same kind of residual H-9 lists for `hmac` and `hkdf`. The
sentence is narrowed, not closed. `sha2` 0.10.9 is now listed in `Cargo.lock` by `p256`, `p384`, `p521`,
`rsa`, `ssh-encoding-fork-arti` and `ssh-key-fork-arti`, no longer by `ed25519-dalek`; in the build graph
(`cargo tree --locked -i sha2@0.10.9 -e normal,build`) only `rsa`, `ssh-encoding-fork-arti` and
`ssh-key-fork-arti` use it.

**Arti 0.49 (PR #287).** `arti-client` and `tor-rtcompat` are 0.49 (`crates/core-transport/Cargo.toml:16`,
`:22`), and every `tor-*` crate is 0.49.0. `arti-client`'s sources differ from 0.48.0 only in `src/config.rs`,
`src/lib.rs` and `src/release_date.rs` (`diff -rq` of the two crate sources). `src/address.rs` and
`src/client.rs` are the same, so the process exit (`client.rs:1321`, see "Update 2026-11-27: Tor for onion
relays") is unchanged, and the hostname still goes to arti as written (2026-11-24, "The connector, for R-4");
that the lower `tor-*` crates, which did change, look no name up on the device is `INFERRED`. In `crates/`, PR #287
changed two version numbers in `crates/core-transport/Cargo.toml` and comments, each one line for one line,
so the anchors of the 2026-11-27 and 2026-11-28 sections did not move. `vendor/tor-dirmgr` and its `[patch.crates-io]` entry are gone: `tor-dirmgr` 0.49.0
from crates.io accepts `rusqlite` `>=0.36.0, <0.43.0` (`tor-dirmgr-0.49.0/Cargo.toml:185-187`), and the lock
keeps `rusqlite` 0.41.1 and `libsqlite3-sys` 0.39.1. `rsa` 0.9.10 (RUSTSEC-2023-0071, ignored) is used by
`ssh-key-fork-arti` 0.6.7, `tor-key-forge` 0.49.0 and `tor-llcrypto` 0.49.0 (`cargo tree --locked -i
rsa@0.9.10`); `.cargo/audit.toml:39-46` records that the ignore's reasoning was re-checked for 0.49. The
RUSTSEC-2026-0387 guard prints `crypto-bigint ['0.5.5'] is in Cargo.lock and in none of 12 build graphs`.

**Runtime evidence.** CI `core-rust` on #286's head `ec58d0b` (job 145403716724): `cargo test --workspace
--locked`, 14 `test result` lines, all `0 failed`; core-crypto `test result: ok. 143 passed; 0 failed; 0
ignored`, among them the seven `known_answers::*` tests; mobile-ffi `test result: ok. 333 passed; 0 failed; 1
ignored`; `cargo clippy --workspace --locked -- -D warnings` passed; all 9 check runs success on `ec58d0b` and
on #287's head `0fefe2c`. On `main` @ `fa153a1`: all 9 check runs success; `core-rust` (job 145460702096)
again shows the seven `known_answers::*` tests `... ok`, core-crypto `143 passed; 0 failed`, mobile-ffi `333
passed; 0 failed; 1 ignored`, and 16 `test result` lines in the job (14 from `--workspace`), all `0 failed`; the push runs of Arcium CI
(47453414424), Android Native Bridge (47453414519), Android Instrumentation (47453414565) and Android
two-device messaging (47453414443) concluded success. Not run here: a phone, a real Tor network, a build with the AVX-512
backend (`NOT_VERIFIED`).

| ID | Status at `fa153a1` | Evidence (`main` @ `fa153a1`) | Label |
|----|---------------------|-------------------------------|-------|
| **H-7** (copies of secret arrays are not wiped) | Note only; status unchanged (**OPEN — narrowed**). `x25519-dalek` is 3.0.0: the by-value constructor and the unwiped local in `random_from_rng` are unchanged; `StaticSecret` wipes in `Drop` with the `ZeroizeOnDrop` marker instead of implementing `Zeroize`, and the two test pins bound on `ZeroizeOnDrop`. | `x25519-dalek-3.0.0/src/x25519.rs:217-222`, `:247-252`, `:272-280`; `crates/core-crypto/src/hybrid.rs:374-382`; `crates/mobile-ffi/src/tests/prekey_record.rs:203-219` | `SOURCE_VERIFIED`; the pins `RUNTIME_VERIFIED` (CI); copies left in memory `INFERRED` (see H-8) |
| **H-9** (secret-derived state inside `hmac`, `hkdf`, `sha2`) | Note only; status unchanged (**PARTIALLY_FIXED**). The Ed25519 key expansion uses `sha2` 0.11.1 with `zeroize` now: the hash state and the expanded key wipe on drop; the digest and the arrays copied from it are ordinary locals. `ed25519-dalek` no longer uses `sha2` 0.10.9. | `ed25519-dalek-3.0.0/src/signing.rs:863-869`, `src/hazmat.rs:67-76`, `:84-99`; `sha2-0.11.1/src/block_api.rs:217-228`; `Cargo.lock` | `SOURCE_VERIFIED`; memory after use `NOT_VERIFIED` |

Not rows:

- Rows and sections that name `x25519-dalek` 2.0.1, `ed25519-dalek` 2.2.0, `curve25519-dalek` 4.1.3 or 5.0.0,
  arti 0.48 or `vendor/tor-dirmgr` keep the snapshot they cite. Dated notes point here from the H-7 row of
  2026-11-15, the H-9 row in the table of findings, and the H-9 row and paragraph of "Update 2026-11-24: arti
  0.48 in core-transport".
- The re-check of the Arcium 1.2 findings (continuity D-226) is not recorded here. *(Note 2026-12-06: recorded in
  "Update 2026-12-06: the «Arcium 1.2» expert pass, re-verified".)*

---

## Update 2026-12-06: the «Arcium 1.2» expert pass, re-verified (`main` @ `1d82c03`)

**Snapshot:** `main` @ `1d82c033488964a462f0d5ea06894b346fb3174e`, the merge of PR #285 (parents `777e884` and
`7e47b85`). The «Arcium 1.2» chat made a read-only expert pass over `main` @ `7b45cda`. Its report (in Russian,
with probes that were never committed) is not stored in this repository, so it is cited here as the pass's report,
not as evidence. Recorded on the Owner's order to re-check the 1.2 findings (continuity D-226, «Потом перепроверь
находки Arcium 1.2») and go-ahead «делаем по порядку … все по плану» (stage 0 of the development plan). Every claim
below was re-read in source at `1d82c03`, and every `path:line` is at that SHA. Between `7b45cda` and `1d82c03` the
code cited here changed only in random-number plumbing, a new test module (`#[cfg(test)] mod known_answers;`,
`crates/core-crypto/src/lib.rs:15-16`) and a test pin (PR #286), and in comments (`crates/mobile-ffi/src/network/tor.rs`,
PR #287) (`git diff 7b45cda 1d82c03`), so the pass's probes ran against the same code
paths (`INFERRED`). Nothing was run for this section beyond reading and `grep`: where the pass reports a run, the row
says so, and its label stays `SOURCE_VERIFIED`.

**The pass's labels.** The pass numbers its items D-1 … D-9 (delivery), K-1 … K-12 (content and keys), C-1 … C-12
(who talks to whom) and A-1 … A-7 (installation). This file already uses D-numbers (D-007 … D-011) and A-numbers
(A-1 … A-4, A-3.x) for other items, and the MBR research (`.claude/skills/mbr-integration/`, outside this file) uses
C-01 … C-03, so the pass's labels appear only in brackets
with the prefix "1.2" (for example "1.2 D-1"). The new rows continue the R-series.

**Severity** is the pass's estimate in this file's words (высокая HIGH, средняя MEDIUM, низкая LOW, справка INFO),
not re-assessed. Where `arcium-security-review`'s scale, which rates security impact, reads a row differently, the
Sev cell gives both.

**No status change.** No earlier row changes status. Dated notes are added to the F-15 row and to the last "Not rows"
item of "Update 2026-12-05: RUSTSEC-2026-0620, dalek 3 and arti 0.49".

### New rows

| ID | Sev | Item | Anchor (`main` @ `1d82c03`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-26** (1.2 D-1) | MEDIUM | **A text longer than the relay stores, committed through `send_text` or `send_message`, never leaves the outbox and holds up every later message to that contact; above 1,048,425 bytes it ends every round before the mailbox is read.** Neither exported call bounds the text; only `chat_send` refuses more than 16 KiB. The relay refuses an envelope over 64 KiB (a text over 65,418 bytes: the envelope adds 118) with TOO_LARGE, which the round treats like FULL: the contact waits and is refused again on every later try, and the outbox loop stops at that message, so the ones behind it wait too. A SEND frame is the text plus 151 bytes (opcode 1, recipient 32, envelope 118); over the 1 MiB frame limit, that is a text over 1,048,425 bytes, it fails the client's own frame check, an error that ends the round; the round sends before it reads, so nothing is received from any contact. The outbox is durable, so a restart does not help; `cancel_text` refuses an id with no history entry, and `remove_session` refuses while a message is pending. Way out: `delete_contact` abandons the pending texts (`INFERRED` from its doc comment; not run). Not reachable from the app's screens (`INFERRED`): in `android/app/src/main` the chat screen calls only `chatSend`; `sendMessage` is called by the wrapper `ArciumCoreWrapper.sendMessage` and by `MessageRepository.sendToPeer`, which nothing in `main` calls (an instrumentation test does); `sendText` and `sendMessage` are also called from the debug source set and from tests. **Status: OPEN.** *(Note 2026-12-06: FIXED by PRs #292 and #293; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM".)* | `crates/mobile-ffi/src/network.rs:551-564` (`send_text`, no length check); `crates/mobile-ffi/src/messaging_api.rs:453-463` (`send_message`), `:475-476` (`remove_session` refuses `PendingOutgoing`); `crates/mobile-ffi/src/network/chat.rs:38`, `:717-719` (`MAX_TEXT_LEN`, checked only in `chat_send`), `:819-821` (`cancel_text`), `:950-955` (`delete_contact` doc); `crates/relay/src/server.rs:675-677` (TOO_LARGE); `crates/relay/src/protocol.rs:105`, `:107`, `:192-195`, `:278-285` (`MAX_FRAME`, `MAX_ENVELOPE`, `write_frame`, the SEND encoding); `crates/relay/src/client.rs:319`; `crates/mobile-ffi/src/network/outbox.rs:112-119` (a refusal holds the contact; any other error ends the round), `:180-181` (`break`); `crates/mobile-ffi/src/network.rs:893`, `:903` (send before the scan); `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:174`; `android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:164`; `android/app/src/main/kotlin/com/arcium/messenger/data/MessageRepository.kt:201`; `android/app/src/debug/kotlin/com/arcium/messenger/debug/CrashVictimProvider.kt:46`, `:68` | `SOURCE_VERIFIED`; the pass reports running it at `7b45cda` (70 KiB: `relay refused 1 recipient: TooLarge`; 2 MiB: `frame of 2097303 bytes exceeds the limit` in every round, `fetched=0`), not re-run here; unreachable from the screens `INFERRED` (`grep`) |
| **R-27** (1.2 D-2) | LOW | **`chat_send` can return an error for a text it has already queued; the screen then says "Not saved", and an edited resend delivers both texts.** `chat_send` commits the history entry (state Queued) and then calls `refresh`, whose errors it returns, among them those of committing the text to the outbox (for example a commit whose outcome is unknown). The screen shows "Not saved: … Send again to retry." The entry stays: a later `refresh` commits it, and the next round sends it. Sending the unchanged text again reuses its id and sends nothing new; editing it first gives a new id, so the contact receives both. The doc comment tells callers to repeat with the same id; the message suggests that nothing was kept. **Status: OPEN.** *(Note 2026-12-06: FIXED by PR #290; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM".)* | `crates/mobile-ffi/src/network/chat.rs:701-702` (doc), `:705` (`chat_send`), `:768` (commit), `:774` (`refresh` after it), `:1584` (`refresh` commits a queued text, `?`); `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:159` (id reused only for unchanged text), `:180-184` (the message) | `SOURCE_VERIFIED`; the pass reports running it with an injected fault (`CommitOutcomeUnknown`; the recipient got `"first wording"` and `"second wording"`), not re-run here |
| **R-28** (1.2 D-8) | LOW | **Each SEND makes the relay compare the envelope with every envelope stored for that recipient, before the FULL check and under the one lock that every request reaching `handle` takes.** (AUTH and refused requests are answered in `Session::screen`, without it.) A match answers with the stored sequence number. Byte comparison runs only for envelopes of equal length; one mailbox holds up to 4096 envelopes of up to 64 KiB, so one SEND can compare up to about 256 MiB while every other connection waits (`INFERRED`). On V2 any key that authenticates as itself may SEND to any mailbox (R-9). The order may be deliberate (a repeat into a full mailbox still gets its stored number; `INFERRED`). **Status: OPEN.** *(Note 2026-12-06: PARTIAL: since PR #294 a SEND finds stored bytes by their SHA-256, not by comparing them with every stored envelope; the one lock remains; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM".)* | `crates/relay/src/server.rs:636-637` (one `Mutex<State>` per request `handle` answers), `:544-569` (`Session::screen`), `:689` (the search), `:698-702` (FULL); `crates/relay/src/protocol.rs:107`, `:120` (`MAX_ENVELOPE`, `DEFAULT_MAX_MAILBOX`) | `SOURCE_VERIFIED`; cost `INFERRED`, not measured (the pass did not measure it either) |
| **R-29** (1.2 K-5) | LOW | **Skipped message keys are kept with no age limit.** A key stored for a message that has not arrived stays in the session record until that message arrives, the count cap (2000) evicts it, or the session goes; an entry has no time. A relay that withholds a message (on V2 its operator) keeps that message's key on the recipient's device, and whoever later obtains the store with its master key (R-18) can decrypt the withheld message. R-14 and R-21 cover these keys for availability; this row is about confidentiality. A time per key changes the ratchet record and needs its own Owner task. **Status: OPEN.** | `crates/core-crypto/src/ratchet.rs:178` (map `(dh, n)` → key), `:369` (removed on use), `:568-571` (`trim_skipped`, by count only); `crates/core-crypto/src/ratchet/checkpoint.rs:44` (entry `dh n mk`, no time), `:113` (`MAX_SKIPPED_KEYS`) | `SOURCE_VERIFIED`; the attack `INFERRED` |
| **R-30** (1.2 K-7) | LOW | **Two store reads drop a decrypted record without wiping it.** `EncryptedStore::get` and `Transaction::get` return a plain `Vec<u8>`. `record_provisional_handshake` reads the peer's session record, which holds its ratchet secrets, only to see that it exists; `recover` reads each record an unresolved commit may have written, among them the inbox record, which holds an accepted message's plaintext. Both drop the bytes unwiped (`Ok(_)`). The same class as F-8 and A-3 (PARTIAL); these two sites are not named there. **Status: OPEN.** | `crates/core-protocol/src/messaging.rs:242-243`, `:843-845`, `:382` (the inbox record among the artifacts); `crates/core-protocol/src/messaging/records.rs:179-193` (`INBOX_RECORD_V1` holds the plaintext); `crates/core-storage/src/lib.rs:145`, `:527` (`get` returns `Vec<u8>`) | `SOURCE_VERIFIED`; copies left in memory `INFERRED` (H-8) |
| **R-31** (1.2 K-1, C-5) | MEDIUM | **No padding: the relay learns the exact length of every text.** A text's envelope is exactly 118 bytes plus the text: "ARN1" (4), kind (1), sender key (32), ratchet header (40), nonce (24), the AEAD's 16-byte tag and a 1-byte payload type. The kind (handshake, message, refusal) is in the clear, and among messages an OPEN (118 bytes) and a receipt or GONE (120 plus 32 per id) can be told from most texts by size. `docs/NET-MESSAGING.md` says the relay sees "envelope sizes" and no plaintext; no relay document says that a size gives a text's exact length (the 2026-06 review says it of stored ciphertext, `docs/SECURITY-REVIEW-2026-06-deep.md:292`). With a relay at an ordinary address, a network observer sees TLS records whose sizes follow it (`INFERRED`; no TLS padding was looked for). Padding changes the payload format and needs its own Owner task. **Status: OPEN.** *(Note 2026-12-06: PARTIAL: since PR #292 every handshake and refusal, and every message this build commits itself (texts through `chat_send` or `send_text`, receipts, OPEN, GONE), is exactly one of eight sizes; the size class, the kind byte and two unpadded paths remain; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM".)* | `crates/mobile-ffi/src/network/wire.rs:4-11` (layouts), `:138-140` (TEXT = type then text); `crates/core-crypto/src/ratchet.rs:68`, `:70` (`HEADER_SIZE`, `NONCE_SIZE`), `:674-685` (nonce then AEAD output); `docs/NET-MESSAGING.md:310-317` | `SOURCE_VERIFIED` (layout); the pass reports `text_len=2 envelope_len=120` and `text_len=27 envelope_len=145` (run at `7b45cda`), not re-run here; the network observer `INFERRED` |
| **R-32** (1.2 C-6) | LOW | **The ratchet header travels in the clear.** Every message carries the sender's current ratchet public key, the length of its previous sending chain and the message number (40 bytes), authenticated as associated data but not encrypted. Whoever reads envelopes (on V2 the relay's operator; on V1 anyone) sees each turn of the conversation (a new ratchet key) and how many messages each side sent per turn, beyond what timing shows. This is the Double Ratchet without header encryption; changing it is a protocol change. **Status: OPEN.** | `crates/core-crypto/src/ratchet.rs:137-150` (`Header`, `to_bytes`), `:266-272` (built and used as associated data); `crates/mobile-ffi/src/network/wire.rs:9` (body = header then ciphertext) | `SOURCE_VERIFIED`; what an observer infers `INFERRED` |
| **R-33** (1.2 C-9) | LOW | **One sequence counter for the whole relay, visible to every client.** Each stored envelope takes the next number of one relay-wide counter (kept across restarts with `--db`); the number goes back to the sender in ACCEPTED and to the owner with each fetched envelope. A client that sends twice, to any mailbox (its own included, `INFERRED`), learns how many envelopes the relay stored in between, so whether anyone sent anything; on a relay with few users that shows their activity. **Status: OPEN.** *(Note 2026-12-06: OPEN — narrowed: since PRs #294 and #295 numbers are a random origin plus the relay's microseconds and a SEND answer carries none; timing residuals remain; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM".)* | `crates/relay/src/server.rs:134` (`next_seq`), `:684`, `:722-723` (assigned, answered), `:625` (returned with fetched envelopes), `:299` (loaded from the database) | `SOURCE_VERIFIED`; the inference `INFERRED` (not run by the pass either) |
| **R-34** (1.2 A-1) | HIGH for installation (the pass) / MEDIUM as a security finding (needs local access) | **Only a debug APK is built; it is debuggable and accepts a development relay.** Every workflow that builds an APK runs `assembleDebug`; none builds a release APK, and the release build type has no signing configuration. The APK CI uploads as an artifact is `app-debug.apk`. A debug build is debuggable (the Android Gradle plugin's default; the emulator driver `master_key_restart.py` relies on it with `run-as`), so with USB debugging authorised a debugger can attach to the process, whose memory holds the store's master key while it runs (R-18). A debug build also accepts a V1 relay (no TLS, no authentication): "Release builds of the app accept only V2" (R-9, "Update 2026-11-14: production relay") holds for a build nobody makes yet. The release signing key is an open Owner question (continuity `decisions.md`). **Status: OPEN.** | `android/app/build.gradle.kts:24-38` (build types, no `signingConfig`); `.github/workflows/android-ci.yml:67`, `:118-119`; `android-build-baseline.yml:43`; `android-native-bridge.yml:61`; `android-instrumentation.yml:73`; `android-two-device-e2e.yml:72`; `android/e2e/master_key_restart.py:8-9`; `android/app/src/main/kotlin/com/arcium/messenger/messaging/RelayRules.kt:35` (V1 only when `DEV_RELAY_ALLOWED`) | `SOURCE_VERIFIED` (build configuration); debuggable `INFERRED` (plugin default and the driver; not run here); memory access `NOT_VERIFIED` (no device) |
| **R-35** (1.2 A-2) | MEDIUM for availability (the pass) / no attack path (INFO on the security scale) | **The native library is built only for arm64-v8a and x86_64.** A phone that runs only 32-bit code (armeabi-v7a) gets no `libarcium_core.so`, so the app cannot load its core there; whether it installs at all depends on the other native libraries packaged (`INFERRED`). **Status: OPEN.** | `.github/actions/uniffi-android-bridge/action.yml:62-65` (`ABI_TARGETS`); `.github/workflows/android-native-bridge.yml:1`, `:52-53`, `:72` | `SOURCE_VERIFIED`; behaviour on such a phone and how many there are `NOT_VERIFIED` (no device) |
| **R-36** (1.2 A-3) | MEDIUM for availability, later (the pass) / no attack path (INFO on the security scale) | **Whether the native libraries load on devices with 16 KB memory pages is not checked.** Such devices (Android 15 and later) need `.so` files whose load segments are 16 KB-aligned (from Android's published requirement, not read here). `libarcium_core.so` is linked by NDK 27.2's clang with no page-size flag from this repository; JNA is 5.12.0; no workflow checks alignment. A check: `readelf -lW` on each packaged `.so` (LOAD alignment `0x4000`) and `zipalign -c -P 16 -v 4` on the APK. **Status: OPEN.** | `.github/actions/uniffi-android-bridge/action.yml:60` (`NDK_VERSION`), `:180`, `:186-187` (linker, build); `android/app/build.gradle.kts:82` (JNA 5.12.0); `android/gradle/libs.versions.toml:2` (AGP 8.6.1); no `max-page-size` anywhere in the repository (`grep`) | `SOURCE_VERIFIED` (configuration); alignment `NOT_VERIFIED` (no APK or NDK here) |
| **R-37** (1.2 D-3) | LOW | **A relay that replays texts it already delivered makes the recipient's store and ratchet grow for as long as the replay lasts.** Each repeat of a text or an OPEN that was answered draws a new receipt, at most once a minute per message (`receipt_again`). Each receipt is a new ratchet message: one ratchet step and one send-id record, and send-id records are never deleted. On V2 only the relay's operator or the original sender can store such a repeat (R-9); on V1 anyone can. The growth is bounded by the replay rate, not by a cap. Next to R-12 (FIXED: only answered messages are answered again) and R-21. **Status: OPEN.** *(Note 2026-12-25, `73edde3`: PARTIAL since PR #409: one receipt a round for up to 256 repeated messages, ever further apart, up to an hour; the growth is slowed, not ended; see "Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96)".)* | `crates/mobile-ffi/src/network/inbox.rs:524-544` (`receipt_again`, at most once a minute), `:533` ("Send-id records are never deleted") | `SOURCE_VERIFIED`; the pass reports 5 envelopes replayed for 20 minutes: `sendid records: before=12 after=112`, `generation 18 -> 118` (run at `7b45cda`), not re-run here |
| **R-38** (1.2 D-7) | LOW | **One contact whose session cannot be read or recovered stops the exchange with every contact, and a bundle the relay cannot store stops all receiving.** A round first recovers, lists and settles every contact's session and returns at the first error (`?`), and the conversation round refreshes every contact before it syncs, so one bad record ends the round for all (`INFERRED` that an unreadable record fails there; not run). Publishing the bundle comes before anything is read and any failure of it ends the round, by design (the comment): a relay that cannot write a changed bundle (for example with a full disk) closes the connection, so no round reads the mailbox while that lasts. The pass found no remote way to cause the first. R-2 (FIXED) was one case of this pattern. **Status: OPEN.** | `crates/mobile-ffi/src/network.rs:871-878` (per-contact `?`), `:887-892` (the bundle first, fatal), `:844-845`; `crates/mobile-ffi/src/network/chat.rs:1074-1076`; `crates/relay/src/server.rs:654-658` (only a changed bundle is written), `:500-505` (a failed write closes the connection) | `SOURCE_VERIFIED` (the returns, the comment, the relay's handling); reachability `INFERRED` |
| **R-39** (1.2 K-10) | LOW | **The message field lets the keyboard learn what is typed.** The chat input sets no keyboard options, and nothing asks for `IME_FLAG_NO_PERSONALIZED_LEARNING` (incognito typing), so a keyboard app may add typed words to its dictionary or send them to its cloud. **Status: OPEN.** *(Note 2026-12-09: FIXED by PR #302; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48".)* | `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatScreen.kt:112-117`; no `keyboardOptions` or `IME_FLAG_NO_PERSONALIZED_LEARNING` in the repository (`grep`) | `SOURCE_VERIFIED`; keyboard behaviour `INFERRED` |

### Pass items already recorded

| Pass item | Where it is recorded | Evidence (`main` @ `1d82c03`) | Label |
|-----------|----------------------|-------------------------------|-------|
| **1.2 C-4** (anyone with a key learns when a device is online) | **R-9**, in its row of "Update 2026-11-18: R-9 narrowed further": any key may authenticate as itself and "send one stored envelope again (its stored sequence number while it is there: … and when the owner's rounds run)". Not new; the pass reproduced it at the relay. Its second part, that an unauthenticated GET_BUNDLE shows whether a device published a bundle on the relay, is the first-contact design (`docs/RELAY-PRODUCTION-DESIGN.md:80`; `docs/NET-MESSAGING.md:122`); the INFO on GET_BUNDLE in "Update 2026-11-19: R-6 signed prekey rotated" records a related timing leak (when a device refreshes its bundle). | a repeat answered with its stored number (`crates/relay/src/server.rs:689-695`); a stranger's envelope deleted in the owner's round (`crates/mobile-ffi/src/network/inbox.rs:17-19`); GET_BUNDLE passes without AUTH (`server.rs:547`) *(Note 2026-12-06: since PR #294 a repeat is answered with the one byte OK and no number; see "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM".)* | `SOURCE_VERIFIED`; the pass reports a relay-level probe (`probe 2 … seq=1` / `probe 3 … seq=2`), not re-run here |
| **1.2 K-2** (the master key stays in memory while the process runs, also on a locked phone) | **R-18** (b) and its note in "Update 2026-11-14: option A (R-13), R-19 and background receive". | — | `SOURCE_VERIFIED` (the rows) |
| **1.2 D-4** (messages held past the ratchet's windows become unreadable) | **R-14** and **R-21**; R-14's MEDIUM residual accepted by the Owner (D-213). | `crates/core-crypto/src/ratchet.rs:45`, `:52`, `:66`; `crates/core-crypto/src/ratchet/checkpoint.rs:113` | `SOURCE_VERIFIED` |
| **1.2 D-5** (after a refused handshake, a reset or a restart of a session, sent texts read NotDelivered and are not sent again; sending one again by hand can duplicate it) | Documented in `docs/NET-MESSAGING.md`: for a refused handshake `:654-659`; for a reset `:1189-1247`, where texts committed to the current session are marked `NotDelivered` and abandoned (`:1202-1204`), and `:1245-1247` says a text given up at a reset may already have been read, so `NotDelivered` there means "given up", not "never read": sending it again by hand can deliver it twice, as the pass says. | `crates/mobile-ffi/src/network/chat.rs:909-910` (`reset_session`'s doc) | `SOURCE_VERIFIED` (the documents) |
| **1.2 D-6** (a rolled-back local database) | **D-009** (DECIDED) and F-10 in this file. The pass also points to the MBR research's rollback findings (C-01 under sender rollback, C-02 under receiver rollback), which live outside this file in `.claude/skills/mbr-integration/references/evidence-ledger.md:21`, `:37`. Backup and device transfer are off. | `android/app/src/main/AndroidManifest.xml:18-19` (`allowBackup="false"`, `dataExtractionRules`); `android/app/src/main/res/xml/data_extraction_rules.xml` | `SOURCE_VERIFIED` (the rows, the manifest, the ledger's headings); the MBR findings themselves not re-checked here |
| **1.2 K-8** (the rollback journal is not covered by `secure_delete`) | The R-6 row of "Update 2026-11-19: R-6 signed prekey rotated" ("what the rollback journal leaves are not shown"); F-10. | `crates/core-storage/src/lib.rs:116`, `:125` (`journal_mode = DELETE`, `secure_delete = ON`) | `SOURCE_VERIFIED` (the settings); that the deleted journal keeps old pages `INFERRED` (SQLite behaviour, not read here; the pass marked it a guess); on a device `NOT_VERIFIED` |
| **1.2 K-11** (stack copies when a key is created) | **H-7**, at the sites the 2026-12-05 section lists. | `crates/mobile-ffi/src/identity.rs:90`; `crates/mobile-ffi/src/prekeys.rs:323` | `SOURCE_VERIFIED` |

### Notes: items without a row

| Pass item | Sev (the pass) | Note | Anchor (`main` @ `1d82c03`) | Label |
|-----------|----------------|------|-----------------------------|-------|
| **1.2 D-9** | INFO | A payload type this build does not know is acknowledged and dropped without a receipt, and its repeats get none, so a newer sender keeps retransmitting it with the usual backoff (R-5; `INFERRED`). By design since R-12's fix; a cost for forward compatibility. | `crates/mobile-ffi/src/network/inbox.rs:472-477`, `:528-531` | `SOURCE_VERIFIED` |
| **1.2 K-3** | MEDIUM (needs the device) | The history is kept with no limit: no entry is ever deleted, there is no per-message delete and no expiry; only deleting the contact removes it. It lives inside the encrypted store (F-10). A retention choice for the Owner rather than a defect; no row. | `crates/mobile-ffi/src/network/chat.rs:219-221`, `:950-955` | `SOURCE_VERIFIED` |
| **1.2 K-4** | LOW | `uniffi_core` 0.28.3 lifts a `Vec<u8>` argument by reading it out of the buffer the caller passed and then drops that buffer without wiping it, so each `Vec<u8>` argument (and a `String` nested in a compound argument) leaves an unwiped copy; the master key given to `ArciumCore::new` is a `Vec<u8>`. A top-level `String` argument takes over the buffer itself, without a copy. The A-3.3 row already lists UniFFI lifting as not covered. H-14 and H-15 cover Kotlin stringification; that a Kotlin `String` cannot be wiped is not recorded as a row (H-15 says it of the draft only). | `uniffi_core-0.28.3/src/ffi_converter_impls.rs:139-146` (`String`, no copy), `:330-345` (`Vec<T>`), `src/ffi_converter_traits.rs:213-221`, `src/ffi/rustbuffer.rs:162-191` (no `zeroize` in the crate); `crates/mobile-ffi/src/lib.rs:83`, `:87` | lifting `INFERRED` (read in the `uniffi_core` sources; the bindings were not built here); memory `NOT_VERIFIED` (H-8) |
| **1.2 K-6** | INFO | No session uses the ML-KEM hybrid: nothing outside its module calls it (the caveat of the F-7 row), so sessions rest on X25519 alone, and recorded traffic is open to a future quantum computer. *(Note 2026-12-09: no longer holds for a session's start: since PR #309 every session starts from version 2 with ML-KEM-1024; what remains is R-41 and the other limits listed there; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48".)* | `crates/core-crypto/src/lib.rs:6`; `grep` of `crates/` | `SOURCE_VERIFIED` |
| **1.2 K-9** | INFO | Matching fingerprints is confirmed by the user with a checkbox; there is no QR code. A user who ticks it without comparing pins whatever card was pasted. The screen asks for a comparison in person or on a call. | `android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/AddContactViewModel.kt:27`, `:34-35`; `AddContactScreen.kt:122-133` | `SOURCE_VERIFIED` |
| **1.2 K-12** | INFO | The ratchet's DH step does not check that the peer's new ratchet key is contributory. Only the peer can send one, and it sees the plaintext anyway. R-24 was about X3DH only. | `crates/core-crypto/src/ratchet.rs:541-561` | `SOURCE_VERIFIED` |
| **1.2 C-12** | INFO now; MEDIUM once PSI is in the app | The contact hash is 8 bytes of an unsalted SHA-256 of an E.164 number, so whoever sees a hash, or holds the server's set in clear, finds the number by trying the numbering plan (the pass measured 2.1 million hashes a second in Python on one core: the +79 mobile range in minutes). Each query is also signed by a Solana wallet, so the wallet is linked to every request on chain. The app does not call PSI. The rule is fixed in `CLAUDE.md`; changing it is a protocol change. Next to F-4 and F-14. | `crates/core-crypto/src/contact_hash.rs:47-51`; `android/app/src/main/kotlin/com/arcium/messenger/ffi/ArciumCore.kt:255-260`; `arcium-psi/encrypted-ixs/src/lib.rs:23`; `arcium-psi/programs/arcium-psi/src/lib.rs:261-263` (`user: Signer`) | `SOURCE_VERIFIED`; the rate reported by the pass; the arithmetic `INFERRED` |

### Notes on rows above

| ID | Note | Label |
|----|------|-------|
| **F-15** | The pass reported that (a) names a file that does not exist. Not a discrepancy: the row is a 2026-09-29 snapshot, and the deletion of `SolanaClient.kt` by PR #157 is recorded in "Update 2026-11-14: R-7 (b), R-10 and R-17 fixed" (R-7 (b), and the cross-reference on F-15 (a)). The row had no pointer to it; a dated note now points here. Status unchanged. | `SOURCE_VERIFIED` |
| **"Update 2026-12-05"** | Its last "Not rows" item said the 1.2 re-check was not recorded; a dated note points here. | `SOURCE_VERIFIED` |

Not rows:

- Design limits the documents already state (no row, as for the relay path in the F-15 row), with the pass's rating:
  **1.2 C-1** (HIGH for the goal of hiding who talks to whom) and **1.2 C-2** (MEDIUM): the relay sees the sender,
  recipient, time and size of every envelope (on V2 the sender field must be the authenticated owner) and keeps the
  recipient, a millisecond time and the bytes, sender included, on disk until the owner deletes them or they expire
  (7 days by default, checked when that mailbox is next used) (`crates/relay/src/server.rs:548-555`, `:120`,
  `:148-156`; `crates/relay/src/disk.rs:132-137`; `docs/NET-MESSAGING.md:310-319`, `:741-743`;
  `docs/RELAY-DEPLOY.md:9-12`); **1.2 C-3** (MEDIUM, by design): a mailbox is addressed by its owner's long-term
  identity key, which the contact card carries (`docs/RELAY-PRODUCTION-DESIGN.md:54`;
  `crates/mobile-ffi/src/contacts.rs:17`); **1.2 C-7** (MEDIUM): a relay at an ordinary address sees the device's IP
  address (F-15; `docs/NET-MESSAGING.md:320-323`); **1.2 C-8** (LOW–MEDIUM): the relay sees when each device connects
  and fetches (`docs/NET-MESSAGING.md:311`); **1.2 C-10** (INFO): the relay's `--log`, off by default, writes key
  prefixes (`crates/relay/src/server.rs:93`, `:122`); **1.2 C-11** (INFO): all relay streams share one Tor isolation
  group (decision D-195; `crates/core-transport/src/connector.rs:37-40`, `:58`). The pass reproduced C-1 and C-2 on a
  relay. `SOURCE_VERIFIED`.
- At `1d82c03`, `CLAUDE.md:3` calls the messenger «Анонимный»; the code and the documents above say the relay can
  link sender and recipient. PR #289 (merged as `61fdded`, after this section's SHA) has since changed that line to
  say that anonymity towards the relay is a goal not yet provided. Changing `CLAUDE.md` is outside this file.
- Installation and usability items outside this file's security scope, with the pass's rating: **1.2 A-4** (MEDIUM,
  later): `targetSdk` 34 with a `dataSync` foreground service (`android/app/build.gradle.kts:14`;
  `android/app/src/main/AndroidManifest.xml:35`); the pass's statements on Google Play's target rule and Android 15's
  limit on `dataSync` services come from memory (`NOT_VERIFIED`: outside this environment's network). *(Note
  2027-01-02, `82b8916`: the Android 15 limit was since read in Android's documentation, Google Play's rule was not; see
  "Update 2027-01-02: background receive after a reboot (R-100, 1.2 A-6)".)* **1.2 A-5**
  (MEDIUM, usability): a V2 connection string typed by hand, no default relay, cards exchanged by copy and paste
  (`messaging/RelayRules.kt:19`, `:30`). **1.2 A-6** (LOW–MEDIUM): background receive is `START_NOT_STICKY` and does
  not start after a reboot, by design (`messaging/BackgroundReceiveService.kt:73`). *(Note 2027-01-02,
  `82b8916`: it starts after a reboot since PR #431; see "Update 2027-01-02: background receive after a reboot (R-100, 1.2 A-6)".)* **1.2 A-7** (INFO): start-up opens
  the store on the main thread in `Application.onCreate` (`android/app/src/main/kotlin/com/arcium/messenger/ArciumApp.kt:20-21`;
  `startup/AppStartup.kt:47-50`, blocking). `SOURCE_VERIFIED`; behaviour on phones `NOT_VERIFIED`.
- Not re-run: the pass's probes and its `cargo test --workspace --locked` (804 passed, 0 failed, 4 ignored at
  `7b45cda`). Not checked by anyone: a phone, a real Tor network, a production V2 relay with `--db`, TLS record sizes
  on the network.

---

## Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM (`main` @ `cf416af`)

**Snapshot:** `main` @ `cf416afe2fb80fc5582eb0c1e807a0aaffe56ff9`, the merge of PR #298 (parents `88b04b5` and the head
`d76c994`). After the previous section's SHA `1d82c03`, `main` merged #289 (`61fdded`) and #291 (`d95baaf`, the previous
section itself), then, in this order (`git log --first-parent`): #290 (`7d18265`), #292 (`f0c1c60`), #293 (`9162a0a`),
#294 (`e3ad4cd`), #295 (`d1cfd0a`), #296 (`ca58332`), #297 (`345d273`), #299 (`88b04b5`) and #298 (`cf416af`). They
carry out items 2 to 7 of the Owner's plan of 2026-12-06 (continuity D-239): length padding, identical SEND answers
and clock-based sequence numbers (stage A); the 1.2 pass's D-2 and D-1; and «Р39 а» (ml-kem 0.3.4, ML-KEM vectors and
an X25519 low-order check in `hybrid.rs`, a version check before the length and an answer to a later build's
handshake). #299, merged before #298 (`88b04b5`), is its companion UI change. This section records their effect on R-9, R-26, R-27, R-28,
R-31 and R-33. Each `path:line` below was re-read at `cf416af`. Nothing was run for this section beyond reading,
`grep`, `git` and reading CI logs.

**Runtime evidence.** On `main` @ `cf416af` all 9 check runs succeeded. `core-rust` (job 146280056216) ran `cargo test
--workspace --locked` with 14 `test result` lines (16 in the job, with the separate `core-transport` run), all `0
failed`: core-crypto `test result: ok. 150 passed; 0 failed; 0 ignored`, mobile-ffi `test result: ok. 357 passed; 0
failed; 1 ignored`, relay `test result: ok. 82 passed; 0 failed; 2 ignored`. Every Rust test named below shows `... ok` in
that log, except the two relay timing measurements (`tests::send_answer_times_new_versus_duplicate`,
`tests::send_answer_times_still_stored_versus_deleted`), which are `ignored` by design: they print their numbers and
assert nothing about time. The push runs of Arcium CI (47712138573), Android Native Bridge (47712138622), Android
Instrumentation (47712138537) and Android two-device messaging (47712138595) on `cf416af` concluded success. Android
CI, which runs the JVM tests (`testDebugUnitTest`), did not run on `cf416af` (its paths filter,
`.github/workflows/android-ci.yml:6-14`); its `build` job succeeded on #290's head `d90d617` (job 145923852167) and on
#299's head `f711cc4` (job 146245649059). The PRs' own reviews are neither restated nor re-checked here.
Not run here: a phone, a real Tor network, a relay over a real network, a production V2 relay with `--db`, and any of
the timing measurements quoted below (they come from `docs/NET-MESSAGING.md`, which reports each as measured once on
loopback in a review).

**Status changes.** R-26 and R-27 **FIXED**; R-28 and R-31 **PARTIAL**; R-33 **OPEN — narrowed**; R-9 narrowed and still
**OPEN — narrowed further**. Dated notes point here from those rows (for R-9, its row of 2026-11-18), from F-6 and F-7,
and from the 1.2 C-4 item of the previous section. No other row changes status.

| ID | Status at `cf416af` | Evidence (`main` @ `cf416af`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-26** (1.2 D-1: an over-long text never leaves the outbox and holds up the contact, or every round) | **FIXED** by #292 and #293. Every exported way to commit a message is bounded by `wire::MAX_CONTENT` (32,648 bytes, so the largest envelope, 32,768 bytes, is half the relay's 64 KiB limit): `send_text` refuses a longer text before its id is taken (#292); the raw `send_message` refuses a longer plaintext before the stored record is read, also on a repeated call (#293). A message already in the outbox (committed by an earlier build) whose envelope is longer than `relay::protocol::MAX_ENVELOPE` is abandoned before it is sent: the report carries `gave up a pending message too large for the relay` (not a network error), the messages after it to that contact go out in the same round, and its send record reads `Abandoned`. So with this build's relay neither TOO_LARGE nor the 1 MiB frame limit is reached. **Remaining (limits of the fix):** a relay whose limit is below 64 KiB (but at least 32,768) still answers TOO_LARGE for an earlier build's message whose envelope is 32,769 to 65,536 bytes, which is handled like FULL, so that contact's queue waits behind it as before. A message given up this way (envelope over 64 KiB) has its state read with its id and a plaintext of at most 32,648 bytes (`Abandoned`); its original plaintext is refused with `InvalidArgument`. | `crates/mobile-ffi/src/network.rs:570-574` (`send_text`), `:393` (`TOO_LARGE_GIVEN_UP`); `crates/mobile-ffi/src/messaging_api.rs:478-485` (`send_message`); `crates/mobile-ffi/src/network/wire.rs:84-86`, `:99` (`BUCKETS`, `MAX_CONTENT`); `crates/mobile-ffi/src/network/outbox.rs:193-197` (given up before `send_to`); `crates/relay/src/protocol.rs:135` (`MAX_ENVELOPE`); `docs/NET-MESSAGING.md:1022`; tests `tests::overlong_outbox::an_over_long_raw_send_message_is_refused`, `…::a_stored_text_the_relay_refuses_as_too_large_is_given_up_and_the_next_goes_out`, `…::a_stored_message_past_the_frame_limit_no_longer_stops_the_round`, `…::a_stored_text_at_the_relay_limit_is_still_sent`, `tests::padding::a_refused_over_long_send_text_takes_no_id` | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `cf416af`); the relay with a smaller limit `INFERRED` (from the code and the docs; no such relay was run) |
| **R-27** (1.2 D-2: `chat_send` errors for a text it has queued; "Not saved"; an edited resend delivers both) | **FIXED** by #290. Once the history entry is committed, `chat_send` returns it even if the `refresh` after it fails: that error is dropped, and the entry stays `Queued` until a later refresh commits it. A failed `COMMIT` of the entry (which may have taken effect) and a failed read-back of it are `RepeatableOutcomeUnknown`, not a storage error; any other error means the call recorded nothing. The screen says "Not saved: … Send again to retry." only for those other errors; after `RepeatableOutcomeUnknown`, and after any later error for the same id, it says "The message may already be saved: if it shows in the conversation, it will be sent. If it does not, send it again." **Remaining (limit of the fix):** after that message an edited text still gets a new id, so if the first was recorded the contact receives both; the screen no longer says the first was not saved. | `crates/mobile-ffi/src/network/chat.rs:727-736` (doc), `:803-805` (a failed commit is `RepeatableOutcomeUnknown`), `:813-821` (the refresh's error not returned); `crates/mobile-ffi/src/error.rs:102`; `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:66` (`mayHaveRecorded`), `:74-79` (`sendErrorText`), `:185` (id reused only for an unchanged text), `:210-214`; tests `tests::unresolved::a_text_recorded_before_an_unknown_outbox_commit_is_returned_queued_and_sent_once` (`crates/mobile-ffi/src/tests/unresolved.rs:209`), `…::a_failed_commit_of_the_record_is_an_unknown_outcome_and_the_same_id_repeats_it_once` (`:258`); JVM `ui.chat.SendErrorTextTest` | `SOURCE_VERIFIED`; Rust tests `RUNTIME_VERIFIED` (CI on `cf416af`); the JVM test only through the Android CI job's success on `d90d617` (its per-test lines not read); on a phone `NOT_VERIFIED` |
| **R-28** (1.2 D-8: each SEND compares the envelope with every stored one, under the one lock) | **PARTIAL.** **Fixed (#294):** a SEND no longer compares the envelope with every envelope stored for the recipient. Each mailbox keeps an index from the SHA-256 of each stored envelope to its number, kept on store, DELETE, expiry and load; a SEND hashes its envelope once (at most 64 KiB) and makes one lookup, so the up to about 256 MiB of comparison per SEND is gone. **Unchanged:** the lookup still comes before the FULL check (a duplicate into a full mailbox is answered OK), and every request that reaches `handle` still takes the one `Mutex<State>`, the hash included; the per-SEND expiry pass over the mailbox's entries and the canary scan (only with a canary set) run under it too. **Remaining:** with `--db` the lock is now also held while a duplicate's row is written again (`Disk::rewrite_envelope`, so that it is answered after a commit, as a new one is), and, as before, while a new envelope or a DELETE commits. `docs/NET-MESSAGING.md` records that the owner's DELETE holds the lock until its commit is on disk, so a stranger who stored junk can time the owner's round with any request, even an unauthenticated GET_BUNDLE (at most 261 µs before, 441,093 µs during one DELETE of 1000 envelopes of 64 KiB, with `--db`), and leaves shortening that wait to this row. Also with `--db` the first commit after a large DELETE is slower (1339 µs, measured once on loopback), so the first SEND after the owner's round can show that a large DELETE has just happened (`docs/NET-MESSAGING.md:179-182`). | `crates/relay/src/server.rs:141-186` (`Stored`, `Mailbox`, `find`), `:807` (the lock), `:848-853` (canary), `:855` (hash), `:857` (expiry), `:860-873` (duplicate: rewrite, then OK), `:874-879` (FULL after it), `:892-894` (a new envelope's commit), `:927-929` (DELETE's commit), `:665-667` (`Session::screen` first, then `handle`); `docs/NET-MESSAGING.md:169-170`, `:179-182`, `:192-201`; tests `server::tests::a_duplicate_is_found_through_the_digest_index` (`:1389`), `server::tests::the_digest_index_follows_every_change` (`:1424`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `cf416af`); the lock wait as reported in the docs, not re-run here |
| **R-31** (1.2 K-1, C-5: no padding, the relay learns every text's exact length) | **PARTIAL.** **Fixed (#292):** every handshake and refusal, and every message this build commits itself (texts through `chat_send` or `send_text`, receipts, OPEN, GONE), is exactly one of eight sizes (256, 512, 1024, 2048, 4096, 8192, 16384 or 32768 bytes), the smallest that holds it. A message is filled with zeros inside its ciphertext (`PAYLOAD_V2`: type, a 2-byte length, content, fill); a handshake or a refusal with zeros after its fixed-length body; a receiver refuses any other length and any fill that is not zero. A text of up to 136 bytes, OPEN, a receipt or GONE naming up to 4 ids, a handshake and a refusal are all 256 bytes, so the relay no longer learns a text's exact length or tells these apart by size. `docs/NET-MESSAGING.md` now says what padding hides and what it does not. **Remaining:** which of the eight sizes a text has (for example 137 to 392 bytes for 512); the kind byte in the clear (a handshake or a refusal is still seen as one); the clear ratchet header (R-32), timing and the number of envelopes; and two unpadded paths: messages committed through the raw `send_message`, which the app's screens do not call (`INFERRED` from `grep`), and messages an earlier build committed (`PAYLOAD_V1`, sent again as stored). A network observer sees TLS records whose sizes follow the padded envelopes (`INFERRED`; TLS padding not looked for). *(Note 2026-12-09: since PR #309 a handshake is 2048 bytes, not 256; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48". Status unchanged.)* *(Note 2026-12-15: since PR #321 a text of up to 135 bytes makes 256 bytes (not 136), the largest content is 32,647 bytes, carriers are 2048 bytes, the size is checked on the envelope before decryption, and no message an earlier build committed is sent again. Status unchanged (PARTIAL); see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `crates/mobile-ffi/src/network/wire.rs:4-43` (layouts), `:84` (`BUCKETS`), `:156-173` (`Envelope::encode`; a message is not filled here, `:164-165`), `:266-294` (`Payload::encode`); `crates/mobile-ffi/src/network/outbox.rs:178-198` (a stored message sent as it is); `docs/NET-MESSAGING.md:497-531`; tests `network::wire::tests::every_message_and_envelope_is_a_bucket_long`, `network::wire::tests::padded_bytes_are_decoded_strictly`, `tests::padding::every_stored_envelope_is_a_bucket_long_and_a_resend_is_stored_once` | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `cf416af`); the network observer `INFERRED` |
| **R-33** (1.2 C-9: one sequence counter for the whole relay, visible to every client) | **OPEN — narrowed** (#294, #295). **Closed:** the relay-wide counter. A new envelope's number is the larger of one above the last number given and an origin plus the relay's monotonic microseconds since it started; the wall clock is never read for a number. The origin is drawn at random from [2^52, 2^53) µs for a relay without `--db`, a fresh database or one an earlier build numbered; a database already in that range goes on from its stored next number. So the gap between two numbers is time, not the envelopes stored for anyone in between: the test stores 0, 1, 7, 100 or 999 envelopes for others (and once 100 within one microsecond) between two own SENDs 1,000 µs apart and finds the gap 1,000 each time. Since #294 a SEND answer carries no number at all, so a client sees numbers only in what it fetches (on V2, its own mailbox). **Remains, or new with #295 ((c) and (d))** (`docs/NET-MESSAGING.md` section 3; (c) `:250-266`, (d) `:216-224`): (a) a client that floods its own mailbox can still mark individual stores by others, though not read their count exactly, because the number is taken under the relay's one lock (R-28) and a gap that contains another store is longer (with `--db`, medians 551–575 µs against 219–243 µs); (b) a burst of more than one envelope per microsecond gets consecutive numbers, which count it; (c) gaps are the host's monotonic time, so a long observation can estimate the host's clock rate, a weak fingerprint that could help link a relay at an onion address, and numbers from both sides of a `--db` restart show roughly when it was; (d) the mailbox's reader learns when each envelope in it was stored, to the microsecond from the origin, and, with one SEND of its own timed on its own clock, on that clock: on V2 the owner (also for the time it was offline) and the relay's operator, on V1 (development) anyone. Only numbers kept per mailbox would remove (a) and (b); not done. | `crates/relay/src/server.rs:210` (`ORIGINS`), `:220-230` (`origin`), `:305-308` (`State::number`), `:465`, `:475` (loaded next number, origin), `:882` (a new envelope's number), `:795` (numbers in FETCH results); `crates/relay/src/protocol.rs:13` (SEND answered `0 OK`); `crates/relay/src/client.rs:392-403`; `docs/NET-MESSAGING.md:204-271`; tests `server::tests::another_users_traffic_does_not_show_in_the_gap_between_own_numbers` (`:1097`), `server::tests::numbers_count_from_a_random_origin_not_the_wall_clock` (`:1140`), `server::tests::a_wall_clock_step_while_running_changes_no_number` (`:1172`), `server::tests::origins_drawn_back_to_back_are_unrelated` (`:1294`), `server::tests::a_new_and_a_duplicate_send_get_byte_identical_answers` (`:1337`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `cf416af`); (a) and (b) as measured in review (the docs), not re-run here; (c) `INFERRED` |
| **R-9** (a reader of a mailbox learns whom its owner has pinned) | Narrowed; status word unchanged (**OPEN — narrowed further**). **Closed by #294:** the stored sequence number in the answer to a resent envelope (the 2026-11-18 row's "send one stored envelope again"). What it showed (whether the owner kept that sender's own message, and when the owner's rounds run) still shows, less directly, through the items under **Remains**. A SEND of new bytes and a SEND of bytes still stored both get the one byte OK, with no number, and with `--db` both only after a commit; stored bytes are found through the SHA-256 index, not by a search whose time grew with the mailbox (R-28). **Remains:** filling the mailbox (a full mailbox answers new bytes FULL and stored bytes OK, so a sender who fills it still learns when the owner deletes); answer time, close but not equal (stored against deleted, medians 681 and 725 µs with `--db`, loopback only); with `--db` the first commit after a large DELETE is slower (1339 µs, measured once on loopback), so the first SEND after the owner's round can show that a large DELETE has just happened (`docs/NET-MESSAGING.md:179-182`); the wait on the relay's one lock during the owner's DELETE, seen by any request, GET_BUNDLE included (R-28); the relay's operator; V1, which checks nothing; keep-versus-delete itself; and the accepted GONE exception of 2026-11-20. #298 adds one more answer that only a pinned contact gets: a handshake of a version or suite this build does not support is refused with reason 4 when its sender is pinned, and a stranger's gets nothing; on V2 only the relay's operator or the holder of that contact's identity secret can store a handshake naming it, as for the other refusals. *(Note 2026-12-09: three related items with PR #309, among them first messages that wear out a contact's count of failed first messages; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48". Status unchanged.)* | `crates/relay/src/server.rs:860-873` (a duplicate answered OK after a commit), `:874-879` (FULL); `crates/relay/src/protocol.rs:13`; `crates/mobile-ffi/src/network/inbox.rs:17-20` (a stranger's envelope deleted), `:178` (`NoSession`: kept), `:80-86` (a refusal), `:92-103` (reason 4, pinned contacts only); `docs/NET-MESSAGING.md:150-201`; tests `v2_tests::resending_junk_does_not_show_whether_the_owner_has_synced` (`crates/relay/src/v2_tests.rs:258`), `tests::a_new_and_a_duplicate_send_get_the_same_frame_over_tcp` (`crates/relay/src/lib.rs:450`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `cf416af`); the answer times as reported in the docs, not re-run here |

### Notes on rows above

| ID | Note | Evidence (`main` @ `cf416af`) | Label |
|----|------|-------------------------------|-------|
| **F-6** | The row quotes the peer-input conversions as `.map_err(\|_\| HybridError)?` (`hybrid.rs:85-90`) and `hybrid_encaps` at `:78`. Since #297 `HybridError` is an enum with two variants, `Malformed` (a wrong length, an invalid ML-KEM encapsulation key) and `LowOrderKey` (below); those conversions are `.map_err(\|_\| HybridError::Malformed)?`, and `hybrid_encaps` is at `:111`. Peer input still causes no panic, and the row's three tests pass. Status unchanged (FIXED). | `crates/core-crypto/src/hybrid.rs:32-41`, `:111`, `:121-126`; tests `hybrid::tests::encaps_rejects_wrong_length_ml_kem_key` (`:348`), `…::encaps_rejects_empty_ml_kem_key` (`:362`), `…::encaps_rejects_right_length_but_invalid_ml_kem_key` (`:372`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `cf416af`) |
| **F-7** | `combine_secrets` is now at `hybrid.rs:196-226` (the row: `:158-188`), unchanged in what it binds. #297 added beside it a refusal of low-order X25519 keys, `HybridError::LowOrderKey`, when encapsulating to a recipient key and when decapsulating a ciphertext's ephemeral key, before any key is derived (`SharedSecret::was_contributory`, as in X3DH), tested with 14 encodings; and 26 Wycheproof ML-KEM-768 cases (18 known answers: 3 key generation, 7 encapsulation, 8 decapsulation, implicit rejection included, run through the `ml_kem` calls `hybrid.rs` makes; 8 invalid inputs refused by `hybrid_encaps`/`hybrid_decaps`, `ml_kem_vectors.rs:124-141`, `:179-197`). #296 moved `ml-kem` to 0.3.4 in `Cargo.lock`; the manifest still asks for `0.3.2`. The caveat stands: `hybrid_encaps` and `hybrid_decaps` still have no caller outside `core-crypto` (`grep` of `crates/`), so the module stays dormant and sessions rest on X25519 alone (1.2 K-6). Status unchanged (FIXED, dormant). *(Note 2026-12-09: "sessions rest on X25519 alone" no longer holds since PR #309; see "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48".)* | `crates/core-crypto/src/hybrid.rs:116-118`, `:158-160` (the low-order checks), `:196-226`; `crates/core-crypto/src/hybrid/ml_kem_vectors.rs:90`, `:105`, `:124`, `:147`, `:179`; `crates/core-crypto/tests/data/README.md`; `Cargo.lock:2348-2349`; `crates/core-crypto/Cargo.toml:19`; tests `hybrid::tests::encaps_refuses_a_low_order_recipient_key` (`:426`), `hybrid::tests::decaps_refuses_a_low_order_ephemeral_key` (`:441`), the five `hybrid::ml_kem_vectors::*` tests | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `cf416af`) |
| **1.2 C-4** (in "Pass items already recorded" of the previous section) | Its evidence "a repeat answered with its stored number (`crates/relay/src/server.rs:689-695`)" no longer holds: since #294 a repeat gets the one byte OK and no number. The item stays recorded under R-9 (above). | `crates/relay/src/server.rs:860-873`; `crates/relay/src/protocol.rs:13` | `SOURCE_VERIFIED` |

Not rows:

- #298 beyond R-9: a bundle's and a handshake's version and suite are checked before their length, so a later
  version of any length is `UnsupportedProtocolVersion` and a version-1 one of a wrong length is still invalid; the
  initiator acts on refusal reason 4 like reasons 1 to 3, under the same checks, and starts a new session
  (`crates/mobile-ffi/src/network/refusals.rs:131-137`); a newer bundle leaves texts queued with an "update this app"
  note. Reason 4 tells whoever reads the initiator's mailbox (the relay's operator; anyone on V1) that the refuser
  runs an older build, which `docs/NET-MESSAGING.md:539-541` states (`crates/mobile-ffi/src/handshake.rs:76-79`,
  `:164-165` (version and suite before the length), `:246-248`, `:266-275` (reason 4);
  `crates/mobile-ffi/src/network/inbox.rs:92-103`; `crates/mobile-ffi/src/network/chat.rs:590-591`, `:603-604` (the
  note)). The version byte is not authenticated, so the relay's operator (anyone on V1) can make a device show
  "update this app" for a pinned contact and draw a reason-4 refusal that takes that contact's refusal slot for 10
  minutes (`docs/NET-MESSAGING.md:1091-1104`). `SOURCE_VERIFIED`.
- #299: the chat banner heads a contact's note with "Messages are queued:" only when the conversation the screen holds
  has an own text in Queued (`android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatScreen.kt:356`, `:364`). UI
  text only. `SOURCE_VERIFIED`.
- Compatibility, documented: since #292 a padded text sent to a peer still on a build before padding is discarded
  there and never shown, also after that peer updates, so both devices must update before texting
  (`docs/NET-MESSAGING.md:657-667`; the docs mark it `SOURCE_VERIFIED` against the build before padding, not run
  against a real old build). Since #294 an old app cannot decode a new relay's SEND answer and a new app cannot decode
  an old relay's (the message of commit `bee0c84`). Not checked here beyond reading.
- Rows that cite lines in files these PRs changed (among them `crates/relay/src/server.rs`, `protocol.rs`, `client.rs`,
  `crates/mobile-ffi/src/network/wire.rs`, `chat.rs`, `outbox.rs`, `inbox.rs`, `network.rs`, `messaging_api.rs`,
  `handshake.rs`, `crates/core-crypto/src/hybrid.rs`) keep the lines of the snapshot they cite (rule 1 above); for
  example H-7's test pin in `hybrid.rs` (2026-12-05: `:374-382`) is now `:485-493`.
- Not established: behaviour on a phone; any timing over a real network or Tor; a production V2 relay with `--db`; a
  real build from before padding talking to this one.

---

## Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48 (`main` @ `7c42668`)

**Snapshot:** `main` @ `7c4266825cfb25e75f16f15dffa9a4a9ad97ce05`, the merge of PR #310 (parents `e634781` and
`a35ae19`). After the previous section's SHA `cf416af`, `main` merged, in this order (`git log --first-parent
cf416af..7c42668`): #300 (`6e7e599`, a doc comment in `chat.rs` and `docs/NET-MESSAGING.md`), #301 (`5b5218b`, the
previous section itself), #303 (`cb841b6`, `serde_json` 1.0.157 in `Cargo.lock`), #302 (`11ddf03`, the keyboard is
asked not to learn, and `FLAG_SECURE` on the chat dialogs), #304 (`aff9836`, the design of version 2 of the first
contact, `docs/PQ-HANDSHAKE-V2-DESIGN.md`), #305 (`ba5da77`, the relay's `MAX_BUNDLE` 2048), #307 (`c5a67e6`, the
design's findings N1 to N7 and ProVerif models beside it), #306 (`af8f1c1`, X3DH version 2 with ML-KEM-1024 in
`core-crypto`, with no caller yet), #308 (`6fd7e5c`, the core's session entry points refuse a peer that is not
pinned), #309 (`e634781`, parents `6fd7e5c` and the head `8642c58`: the switch to version 2 of the first contact, with
the one-time migration of every store) and #310 (`7c42668`, `CLAUDE.md` only). This section records their effect on
R-39, the 1.2 K-6 item, F-2, F-7, H-2, H-7, R-9, R-13, R-14, R-18, R-31 and R-38, and nine new rows, among them N5 of
the design (R-40) and the items PR #309 lists as "Deferred (owed to the findings tracker, separate PR)". Every
`path:line` below was re-read at `e634781`, whose tree differs from `7c42668`'s only in `CLAUDE.md` (`git diff --stat
e634781 7c42668`); the `CLAUDE.md` lines cited were read at `7c42668`. Nothing was run for this section beyond
reading, `grep`, `git`, one `cargo tree --locked --offline -e features -i serde_json`, and reading CI logs and PR
descriptions.

**Sources other than the code.** These are cited as reports, not as evidence, and none is stored in this
repository: PR #309's description (its claim limits and its deferred list); two pages of the crypto chat for the
Owner, a stress review against `6fd7e5c` (its items A1 and A3) and a second opinion on #309 at `eda55d3` with a
second look at `eda55d3..8642c58` (its items G1 to G3, a note on the switch's marker, and a note that the sighting
does not check the signature, relayed again by the Owner); Arcium 2's review of #309 at `eda55d3` (R309-1 to
R309-3); and the Owner's page of 2026-12-08 (against `6fd7e5c`) with the text of R-41. Each claim taken from them
was re-read in source; where it rests on their runs, the row says so. `crates/core-crypto` is unchanged from
`6fd7e5c` to `7c42668`, and the tree of `e634781` equals that of #309's head `8642c58` (`git diff`).

**R-41 is the Owner's text as written**, with its number filled in and one sentence adapted: written before #309,
it said that until the version 2 switch is merged, sessions are version 1 and have no post-quantum protection at
all; the switch is merged now, and the sentence says so. Nothing else in the row was changed, including its
anchor and its label.

**Runtime evidence.** On `e634781` all 10 check runs succeeded (read on 2026-12-09 at 07:17 UTC; at a first read
three were still running): the push runs of Arcium CI (48247978961: `core-rust`, `arcium-build`, `arcium-test`,
`ts-crypto`, `qc-unit`, `action-pins`), Android CI (48247979082, `build`), Android Native Bridge (48247979029),
Android Instrumentation (48247978929, `connected-tests`: `INSTRUMENTATION tests=51 failures=0 errors=0 skipped=0`)
and Android two-device messaging (48247978966). `core-rust` (job 148111099220) ran `cargo test --workspace --locked`
with 14 `test result` lines (16 in the job, with the separate `core-transport` run), all `0 failed`: core-crypto
`test result: ok. 205 passed; 0 failed; 0 ignored`, core-protocol `test result: ok. 179 passed; 0 failed; 0
ignored`, mobile-ffi `test result: ok. 399 passed; 0 failed; 1 ignored`, relay `test result: ok. 82 passed; 0 failed;
2 ignored`. Every Rust test named below shows `... ok` in that log. PR #309's head `8642c58` had all ten check runs
success too. `7c42668` changes only `CLAUDE.md`, which starts Arcium CI alone; its runs are not cited for any row.
Not run here: any test, a phone, a release build, a real network or Tor, a relay over a real network, and the
uncommitted tests and models of the crypto chat and of the Owner's page.

**Status changes.** R-39 **FIXED** (#302). New rows: R-40 added as **FIXED** (#309: N5 of the design), R-41 to R-48
**OPEN** (R-41 with the Owner's acceptance until version 3, in the Owner's words). The 1.2 K-6 item (an item without
a row) no longer holds for the start of a session; what remains is R-41 and the other limits listed there. In short, for #309: **fixed**, N5 (R-40);
**narrowed**, 1.2 K-6; **remaining**, R-41 and R-44 to R-48, and the notes below; **unchanged**, F-7's dormant
module. Dated notes point here from F-2, F-7 (its row and its note in the previous section), H-2, R-13 (its row of
2026-11-19), R-14 (its row of 2026-11-18), R-31 and R-9 (their rows in the previous section), R-39 and the 1.2 K-6
item. No other row changes status.

| ID | Status at `7c42668` | Evidence (`main` @ `7c42668`) | Label |
|----|---------------------|-------------------------------|-------|
| **1.2 K-6** (in "Notes: items without a row" of "Update 2026-12-06: the «Arcium 1.2» expert pass, re-verified": no session uses the ML-KEM hybrid, so sessions rest on X25519 alone) | **Narrowed** (an item without a row, so no status word). **Closed for a session's start (#306, #309):** every session this build makes starts from a version-2 handshake, whose root key takes the ML-KEM-1024 shared secret as one more HKDF input beside the four X25519 terms. That the root key stays secret if either part does rests on an assumption about HKDF (design section 5), not on anything the code shows. A bundle or handshake of version 1 is refused as `UnsupportedProtocolVersion` whatever its length from 2 bytes up (a shorter input is `InvalidPrekeyBundle` or `InvalidHandshake`, `crates/mobile-ffi/src/handshake.rs:102-107`, `:185-190`), and the switch deletes every session record (with its handles, handshakes and outgoing ciphertexts) before any call that syncs, sends or receives runs. **Remains:** the ratchet renews keys with X25519 only, so a session whose state is stolen once stays open to a later quantum computer until it is replaced (R-41); the PQ prekey is reusable, so whoever obtains its seed during its life and has the recorded traffic and a quantum computer reads every session started under it (design section 6, N3); authentication stays classical (design section 9); the `hybrid` module (ML-KEM-768) is still not called (F-7). *(Note 2026-12-15: its first remain no longer holds as written: since PR #321 a session mixes a fresh ML-KEM-1024 secret into the root key at each completed rekey (R-41); see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `crates/mobile-ffi/src/lib.rs:418-427` (`x3dh_initiate_v2`, then the ratchet); `crates/mobile-ffi/src/responder.rs:82-90`; `crates/core-crypto/src/x3dh_v2.rs:438` (encapsulation), `:518-519` (decapsulation), `:583-590` (`SS` in the IKM); `crates/mobile-ffi/src/handshake.rs:1-6`, `:63-68`; `crates/mobile-ffi/src/switch.rs:111-122` (namespaces deleted), `:150-162` (the gate); `docs/PQ-HANDSHAKE-V2-DESIGN.md:232-246` (N3), `:483-490`; tests `tests::switch::the_switch_deletes_what_exists_for_a_session_and_keeps_the_rest` (`crates/mobile-ffi/src/tests/switch.rs:265`), `tests::switch::send_and_receive_before_the_marker_are_refused` (`:326`), `messaging::tests::switch::every_session_record_goes_and_every_message_record_stays` (`crates/core-protocol/src/messaging/tests/switch.rs:84`), `tests::another_protocol_version_or_suite_is_reported_as_unsupported` (`crates/mobile-ffi/src/tests/mod.rs:833`), `tests::version_is_checked_before_length` (`:864`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `e634781`); the HKDF property `NOT_VERIFIED` (an assumption of the design, not something code or tests show) |
| **R-39** (1.2 K-10: the message field lets the keyboard learn what is typed) | **FIXED** by #302. Every screen of `MainActivity`, the only activity in the manifest, is composed inside `NoPersonalizedLearning`, which adds `IME_FLAG_NO_PERSONALIZED_LEARNING` to the `EditorInfo` of each text field inside it, after the field has filled it in; the app's four text fields (`OutlinedTextField`, in the chat, add-contact and settings screens) are in those screens (`grep`), none in a dialog. **Limit of the fix:** the flag is a request; a keyboard may ignore it, and it still sees every key typed (the composable's doc comment). | `android/app/src/main/kotlin/com/arcium/messenger/ui/NoPersonalizedLearning.kt:10-37`; `android/app/src/main/kotlin/com/arcium/messenger/MainActivity.kt:44-48`; `android/app/src/main/AndroidManifest.xml:23-26`; `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatScreen.kt:113`; instrumented tests `ui.KeyboardNoLearningInstrumentationTest.aFieldInsideTheWrapperAsksTheKeyboardNotToLearn` and its control `…theSameFieldWithoutTheWrapperDoesNotSetTheFlag` (`android/app/src/androidTest/kotlin/com/arcium/messenger/ui/KeyboardNoLearningInstrumentationTest.kt:43-57`) | `SOURCE_VERIFIED`; the instrumented tests `RUNTIME_VERIFIED` only through the `connected-tests` summary on `e634781`, which lists both (an emulator); a keyboard's behaviour and a phone `NOT_VERIFIED` |

### New rows

| ID | Sev | Item | Anchor (`main` @ `7c42668`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-40** (N5 of `docs/PQ-HANDSHAKE-V2-DESIGN.md`) | LOW (this file's estimate; the design does not rate N5) | **Version 1 of the first contact bound the initiator's signing key to nothing.** The responder derived the session from X25519 keys alone: `x3dh_respond` takes the initiator's X25519 identity key and no signing key, and the derivation of the root key takes no public value. So a responder that had pinned a card with the initiator's X25519 key and someone else's signing key still made the session from the initiator's genuine handshake, attributing it to a card that names another signer (the design: `INFERRED` by the research chat from the version-1 formats, not reproduced). **Status: FIXED** by #309, with #306 and #308. Version 1 is no longer parsed. Version 2 puts both pinned cards, each card's X25519 identity key and signing key as this device's store holds them (not as the bundle or the handshake carries them), into the transcript whose SHA-256 is part of the root key's HKDF `info`; the initiator also refuses a bundle whose identity or signing key differs from the pinned card before any key is derived. With another signing key pinned for the initiator, the responder's transcript differs, so the first message does not authenticate and no session is made; with the genuine card the same handshake and message make the session (the test's control). **Limits of the fix:** the protection rests on the user verifying the whole card (the fingerprint covers both keys; N7, design section 9); the version-1 code stays in `core-crypto` (`crates/core-crypto/src/x3dh.rs`), with no caller outside it (`grep` of `crates/`). | `crates/core-crypto/src/x3dh.rs:178-208` (`x3dh_respond`, no signing key), `:224-247` (`derive_root`, info `"X3DH/v1"`); `crates/core-crypto/src/x3dh_v2.rs:415-466` (`x3dh_initiate_v2`; card check `:422-426`; transcript `:440-452`), `:500-548` (`x3dh_respond_v2`; transcript `:524-536`), `:576-606` (`derive_root_v2`; `SHA-256(T)` in `info` `:592-597`); `crates/mobile-ffi/src/lib.rs:412-421` (card looked up, signing key compared, both cards passed); `crates/mobile-ffi/src/responder.rs:42-51`, `:65-90`; `crates/mobile-ffi/src/handshake.rs:63-68`, `:108`, `:191` (version 2 only); `docs/PQ-HANDSHAKE-V2-DESIGN.md:554-559`; tests `tests::pinned_card::a_responder_that_pinned_another_signing_key_for_the_initiator_makes_no_session` (`crates/mobile-ffi/src/tests/pinned_card.rs:130`), `tests::pinned_card::the_initiator_refuses_a_bundle_whose_signing_key_differs_from_the_pinned_card` (`:31`), `x3dh_v2::tests::a_different_pinned_card_or_opk_id_gives_a_different_root` (`crates/core-crypto/src/x3dh_v2/tests.rs:547`), `tests::another_protocol_version_or_suite_is_reported_as_unsupported` (`crates/mobile-ffi/src/tests/mod.rs:833`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `e634781`); the version-1 attribution `INFERRED` (the design's, not reproduced) |
| **R-41** | LOW (accepted until version 3) | **A session's keys, once stolen, stay open to a recording adversary who later has a quantum computer.** The version 2 handshake makes the first root key post-quantum and every later root key descends from it, so a session whose state was never stolen keeps its "harvest now, decrypt later" protection for its whole life. But the ratchet renews keys with X25519 only, and the ratchet public keys travel in the clear header. An adversary who copies a session's state once (root key and chain keys), afterwards only records the traffic, and later can compute X25519 shared secrets from public keys, derives every later root key and reads every message sent after the theft, until the session is replaced (a reset, or a new handshake). The theft needs no quantum computer on the day it happens. Against a classical adversary the same theft heals after one exchange of messages; messages sent before the theft are not affected either way. Since the version 2 switch was merged (PR #309, `e634781`), sessions are version 2; the version 1 sessions, which had no post-quantum protection at all (1.2 K-6), were retired at the switch; this row describes what remains after it. **Status: OPEN, accepted by the Owner on 2026-12-08 ("T1 b", "T2 a") until a post-quantum rekey inside the ratchet (the version 3 draft) is built: after the version 2 switch and the stored contact floor, before the first installation by anyone but the Owner.** Until then the only remedy is replacing the session, which starts it again from a fresh version 2 handshake. *(Note 2026-12-15: PARTIAL since PR #321: version 3 mixes a fresh ML-KEM-1024 secret into the root key at each completed rekey; the window until a rekey completes and a relay that blocks rekeys remain; see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `crates/core-crypto/src/ratchet.rs` (`kdf_rk`, `dh_ratchet_step`: the root step takes the old root key and an X25519 output only; `Header`: the ratchet key is sent in the clear); report https://claude.ai/artifact/Lv5XtZv2DvtWhAum4Ghyzq (ProVerif models `b2_control_no_kem`: state stolen, no KEM, later message derivable; `b6_not_stolen_no_kem_quantum`: state not stolen, not derivable; `b1_stolen_passive_quantum`: with a KEM rekey, not derivable) | `SOURCE_VERIFIED` (key schedule); `RUNTIME_VERIFIED` (symbolic model of one rekey and one DH step); the step from that model to a whole conversation is `INFERRED` |
| **R-42** (the crypto chat's A1) | LOW | **The `RescueCipher` stub uses only 12 of the 16 nonce bytes it takes.** `encrypt` and `decrypt` take a `&[u8; 16]` nonce and pass only `nonce[..12]` to ChaCha20-Poly1305, so two nonces that differ only in their last four bytes are the same nonce: under one key, the same keystream and the same Poly1305 key (nonce reuse, a published class). The stub's own test `different_nonces_produce_different_ciphertexts` uses nonces that already differ in the first byte. Nothing calls the stub outside its file (`grep` of `crates/`: only doc comments in `contact_hash.rs`). `CLAUDE.md` forbids replacing it with the real Rescue before the circuit is deployed on Arcium testnet, and presenting it as production-ready. Recorded only, on the Owner's word as relayed from the crypto chat («Только запись; заглушку не менять и на настоящий Rescue не заменять»): the stub is not to be changed or replaced for this row; whoever replaces it takes this row and H-2 (the same stub's key handling) into account. **Status: OPEN.** | `crates/core-crypto/src/rescue.rs:1-3` (the stub's comment), `:30-35` (`encrypt`; the 12 bytes `:32-33`), `:37-41` (`decrypt`; `:39`), `:45-47` (`psi_pack_contact`), `:65-72` (the test); `crates/core-crypto/src/contact_hash.rs:31`, `:36`; `CLAUDE.md:102-105`, `:111-112` | `SOURCE_VERIFIED`, including the equal outputs (`encrypt` and `decrypt` both use `nonce[..12]` and the cipher is deterministic); the crypto chat reports that its uncommitted test `rescue::review_tmp::nonces_differing_in_the_last_four_bytes_give_different_ciphertexts` failed with `assertion left != right failed` at `6fd7e5c`; not re-run here |
| **R-43** | LOW (pre-existing; #305 doubled the bytes per key) | **The relay's bundle store has no cap on the number of owners, no expiry, and is outside `max_total_bytes`.** A PUT_BUNDLE is refused only above `MAX_BUNDLE` (2048 bytes since #305, 1024 before). Bundles are kept in a map by owner key and, with `--db`, in a table that is loaded whole at start; nothing in the relay removes one. `max_total_bytes` counts stored envelopes only, and the expiry (`ttl`) applies to mailbox entries only. On V2 a PUT_BUNDLE needs AUTH as its owner, but any key whose secret the client holds authenticates as itself (R-9), so a client that makes keys can store one bundle of up to 2048 bytes per key, in memory and on disk, for good, until the relay's memory or disk runs out (`INFERRED`; the relay's connection limits per address slow it; not measured). On V1 anyone can write any owner's bundle. A full disk then also stops envelope commits and changed bundles (the second part of R-38; `INFERRED`). Noted in the review of #305. **Status: OPEN.** *(Note 2026-12-24, `32e283a`: PARTIAL since PR #406: all bundles together are capped, and past the cap the ones put longest ago are dropped; whoever makes keys can still push out the bundles of devices that are away; see "Update 2026-12-24: relay bounds (R-54 narrowed, R-43 partial, R-91 … R-93)".)* | `crates/relay/src/server.rs:288` (`bundles`), `:290-291` (`total_bytes`: envelopes only), `:815-833` (PUT_BUNDLE: size check `:816-818`, insert `:826-831`), `:834-840` (GET_BUNDLE), `:874-879` (`max_total_bytes` checked for a SEND), `:326-334` (`expire`: mailbox entries), `:728`, `:733-735` (PUT_BUNDLE needs its owner's AUTH), `:746-748` (any key with a valid tag), `:556-560` (connection limits), `:41-43` (V1: anyone replaces any bundle); `crates/relay/src/protocol.rs:146` (`MAX_BUNDLE`); `crates/relay/src/disk.rs:140` (`bundles` table), `:231-239` (all loaded), `:328-336` (`put_bundle`); no removal of a bundle in `crates/relay/src` (`grep`) | `SOURCE_VERIFIED`; growth and its effect `INFERRED` (not run) |
| **R-44** | LOW | **The first session after the switch to version 2 can still conflict, and the wait that prevents it can be ended early by a relay.** After the switch the device with the greater identity key starts the first version-2 session with each contact it had pinned at its switch (`FLAG_RESTART`), at once and with no text needed; the other device waits (`FLAG_ACCEPT_ONLY` with `FLAG_SWITCH_WAIT`) and, at each round with a text queued, fetches the contact's bundle until it sees one of version 2 carrying both keys of the pinned card; at a round with a text queued a day or more after that sighting (by its clock, in either direction), it lifts the wait and starts a session itself (owner's decisions Р58 а, Р63 б, Р64 б; Arcium 2's R309-1 led to the expiry). **Remains:** (a) both devices start, which is a session conflict the user resolves (R-13), when the greater device's start does not reach the waiting device within a day of the sighting: its start committed but not sent for a day, a relay that withholds it, a clock step of a day, or (b). (b) The sighting checks the bundle's version and both keys against the card but not the signature over the prekeys (as `start_session` does not before X3DH), so a relay can serve a version-2 bundle built from the card's public keys before the contact has updated and so end the wait early (on V2 its operator; on V1 anyone, who can replace any bundle); the crypto chat's second look at `eda55d3..8642c58` notes the same, and the worst case is (a). (c) The mirror case, older than the wait: a device with the smaller key that deletes and pins the contact again after its own switch has no wait, and can race the greater device's start (`INFERRED`, the PR's; not tested). (d) While waiting with a text queued and no sighting, the device sends one GET_BUNDLE per round on a connection without AUTH; the greater device likewise fetches the contact's bundle in every round while the contact is still on version 1, since `FLAG_RESTART` stays until the contact holds a session (Arcium 2's R309-3: traffic, not correctness). Each fetch names the contact's key to the relay (`INFERRED`; the relay already sees sender and recipient of every envelope, 1.2 C-1). (e) A sighting is made only at a round with a text queued, so a contact that updated long before still means up to a day of waiting; a pinned card whose signing key differs from the contact's never gives a sighting, so the waiting device keeps waiting and the mismatch shows only after a reset. Way out of (a) and (e): a reset, which lifts the wait (R-13's way out). **Status: OPEN.** *(Note 2026-12-15: holds for the switch to version 3 (PR #321), which reuses this design. Status unchanged; see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `crates/mobile-ffi/src/network/chat.rs:61-102` (the flags), `:103-107` (`SWITCH_WAIT_SECS`), `:111-120` (the sighting record), `:707-731` (`switch_meta_writes`' doc; the conflict case `:724-731`), `:759-763` (who gets which flag), `:1342-1358` (the lift, then the start), `:1373-1375` (a version-1 bundle: a note, nothing cleared), `:1324-1331` (cleared once the contact holds a session), `:1893-1939` (`switch_wait_over`; no signature check `:1923-1930`), `:536-543` (a reset lifts the wait); `crates/mobile-ffi/src/network.rs:526-540` (`start_session`: GET_BUNDLE without AUTH), `:759-768`, `:791-797` (`connect`, `connect_owner`); `crates/relay/src/server.rs:716` (GET_BUNDLE answered without AUTH), `:41-43` (V1: anyone replaces any bundle); tests `tests::switch::after_the_switch_one_device_starts_one_session_and_nothing_conflicts` (`crates/mobile-ffi/src/tests/switch.rs:577`), `…::a_contact_that_updates_more_than_a_day_later_starts_the_only_session` (`:685`), `…::the_switch_wait_expires_a_day_after_the_contact_is_seen_updated` (`:734`), `…::a_bundle_with_another_signing_key_is_not_a_sighting` (`:785`), `…::with_no_text_queued_the_switch_wait_fetches_nothing` (`:868`), `…::a_wait_a_conflict_resolution_set_does_not_expire` (`:956`), `…::the_first_start_waits_for_a_version_2_bundle_and_a_reset_lifts_the_wait` (`:1040`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `e634781`); (a) and (b) from the code and its doc comments, not run; (c) and the relay's view of the fetches `INFERRED` |
| **R-45** | LOW | **A damaged key name in a namespace the switch lists (one it deletes, or `contact:`) keeps the start-up gate closed for good.** Until the switch's marker exists, every call that syncs, sends or receives, and `add_contact`, `delete_contact` and `reset_session`, runs the switch first and fails while it fails. The switch lists `contact:` and every namespace it deletes with `list_keys_with_prefix`, which decrypts each key name of the namespace and fails at the first one that does not decrypt; the switch returns that error and writes no marker, so the next call fails the same way. Nothing in the app removes such a record; a fix needs `core-storage` (PR #309's deferred list). Who can cause it: damage to the store file, or a writer of that file (outside F-10). It can bite only at the switch, since the gate lists nothing once the marker exists (`INFERRED`). The pattern of R-38 (one bad record stops everything). **Status: OPEN.** *(Note 2026-12-15: holds for the switch to version 3 (PR #321), which can bite once more per store at that update. Status unchanged; see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `crates/mobile-ffi/src/switch.rs:150-162` (`require_switched`), `:187` (`contact:` listed, `?`), `:205-210` (the retirement's error returned, no marker), `:141-147` (`deleted_here`), `:111-122`; `crates/core-protocol/src/messaging/switch.rs:74-97` (`retire_for_switch`), `:101-111` (`retired_keys`, `?`); `crates/core-storage/src/lib.rs:259-278` (`list_keys_with_prefix`: one `decrypt_key_name` per row, `?` `:272-275`), `:386-397` (`Decryption`); `crates/mobile-ffi/src/contacts.rs:121`; `crates/mobile-ffi/src/network/chat.rs:1148`, `:1205` (gated) | `SOURCE_VERIFIED`; no test covers it; reachability `INFERRED` |
| **R-46** | LOW | **Three writes of a contact's chat record in the message pass still end the pass when that record cannot be decoded.** `process` returns an error, which ends the round with everything not yet deleted left on the relay, when `chat::set_flag(…, HANDSHAKE_REFUSED)?` fails (for a refused handshake at `:80`, and at `:276` for a first message whose recorded handshake can no longer be answered) or `chat::set_note(…)?` fails for a handshake of another version; both read the record first and fail on one that does not decode. For the two `set_flag` writes, while such a record and such an envelope from that contact remain, every round ends there, for every contact (`INFERRED`: the envelope is not deleted, so it comes back). The `set_note` write costs one round per process start, not every round: it runs only when `queue_refusal` has just queued a refusal (`:103-104`); in the next round a refusal for that peer is already queued, so `queue_refusal` returns false, `set_note` is skipped and the envelope is deleted (`crates/mobile-ffi/src/network/refusals.rs:56-57`, `inbox.rs:106-107`; `SOURCE_VERIFIED`, not run). Only damage to the store, or a writer of its file, makes a record undecodable (`INFERRED`); the envelope can be stored by the contact, by the relay's operator on V2, or by anyone on V1 (R-9). (The conversation round reads the same record with `?` as well, `chat.rs:1337`.) PR #309 made the conflict path's read and write non-fatal, with tests, and lists the two `set_flag` calls as pre-existing; the `set_note` call predates #309 as well (at `6fd7e5c`, `inbox.rs:101`). The pattern of R-38. **Status: OPEN.** *(Note 2026-12-19, `9632749`: PR #364 removed the two `set_flag` writes; the `set_note` write remains, and a fourth write of the same pattern, added after this row, is noted; see "Update 2026-12-19: R-55 partial, R-61 and R-57 fixed".)* | `crates/mobile-ffi/src/network/inbox.rs:7-9` (an error aborts the round), `:80` (`set_flag`, a refused handshake), `:102-104` (`set_note`, a handshake of another version), `:276` (`set_flag`, a handshake that can no longer be answered), `:225-228` (the conflict path, non-fatal); `crates/mobile-ffi/src/network/chat.rs:629-635` (`set_flag`), `:780-782` (`set_note`), `:1563-1581` (`write_meta`: `Meta::decode(&m)?` `:1570`), `:1538-1544` (`meta`); tests `tests::failed_first::an_unreadable_chat_record_does_not_end_the_message_pass` (`crates/mobile-ffi/src/tests/failed_first.rs:537`), `…::an_unreadable_chat_record_does_not_end_the_pass_when_a_conflict_is_found` (`:561`) | `SOURCE_VERIFIED`; no test covers the three writes; the stalled rounds `INFERRED` |
| **R-47** | INFO | **`add_contact` pins a card whose signing key is not a valid Ed25519 key.** It refuses a card of the wrong length or version, a low-order X25519 key and this device's own card, but never parses the signing key, so a card that no device can hold is pinned without complaint. Every session with that contact then fails: as initiator, the bundle's signing key (parsed as a valid key with the bundle) cannot equal the card's, so `PeerIdentityMismatch`; as responder, the card does not convert (`Handshake`: "the pinned card's signing key is not a valid Ed25519 key"), and the message pass reports that and keeps the message (`INFERRED` from its catch-all arm; not run). Comparing fingerprints catches such a card, since the fingerprint covers the card's bytes; the way out is deleting the contact. Nothing leaks. **Status: OPEN.** | `crates/mobile-ffi/src/contacts.rs:111-150` (`add_contact`; its checks `:122-135`), `:52-64` (`Card::decode`: length and version only), `:40-50` (`pinned_identity`), `:81-97` (the fingerprint); `crates/mobile-ffi/src/lib.rs:414-416`; `crates/mobile-ffi/src/handshake.rs:130-131`; `crates/mobile-ffi/src/responder.rs:42-44`, `:202`; `crates/mobile-ffi/src/network/inbox.rs:285-288` | `SOURCE_VERIFIED`; the responder's round `INFERRED`; no test |
| **R-48** | INFO | **A received text not yet in the history at the switch shows only once a new session with that contact exists.** The switch keeps the inbox (`inbox:`), but the history takes received texts in only while the contact has a session, and the switch deletes every session. A text the version-1 build received and had not yet taken into the history (`INFERRED`: one received in the last round before the update, with no refresh after it) waits, kept, until the first version-2 session with that contact, which on the device with the smaller key can take a day or more (R-44). Nothing is lost (`INFERRED`). PR #309 lists it as deferred. **Status: OPEN.** *(Note 2026-12-15: holds for the switch to version 3 (PR #321). Status unchanged; see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `crates/mobile-ffi/src/switch.rs:102-105` (`inbox:` kept), `:111` (`session:` deleted); `crates/mobile-ffi/src/network/chat.rs:1812-1820` (texts into the history only `if has_session`) | `SOURCE_VERIFIED`; when such a text exists `INFERRED`; no test |

### Notes: items without a row

| Item | Sev | Note | Anchor (`main` @ `7c42668`) | Label |
|------|-----|------|-----------------------------|-------|
| **G1** (the crypto chat) | INFO | A version-1 handshake of a pinned contact, stored on the relay before that contact updated and fetched after this device's switch, is a handshake of another version: it draws a reason-4 refusal and the note "this contact uses an older version of the app: they have to update it before you can talk to them", although the contact may have updated meanwhile. The note goes once a session with the contact exists or this device starts one. Transient; a test with a pre-update handshake left on the relay would pin it (the crypto chat's suggestion). | `crates/mobile-ffi/src/network/inbox.rs:102-107`; `crates/mobile-ffi/src/network/chat.rs:688-689`, `:698-705`, `:1330`, `:1365` | the path `SOURCE_VERIFIED`; the scenario `INFERRED` (the crypto chat's; not run) |
| **G3** (the crypto chat) | INFO | The crypto chat's N1 (design section 8: texts sent on a session started below one's own version, before the peer confirms) cannot arise while a build parses one version; it returns with any version 3 and belongs to the stored per-contact floor, step 4 of the design's section 10, not done. A note, not a fix. *(Note 2026-12-15: the floor and the hold are built (PRs #318, #321) and guard nothing in a build of one version; see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `docs/PQ-HANDSHAKE-V2-DESIGN.md:432-445`, `:568-570`; `crates/mobile-ffi/src/handshake.rs:63-68` | `SOURCE_VERIFIED` (one version parsed); the rest `INFERRED` |
| **The switch's marker** (the crypto chat) | INFO | A marker that cannot be decrypted counts as written, so the gate opens. By design: the doc comment says the marker is written only after the switch completed and must not hold every call back. A record under the marker's key can only be made with the store's master key, from which every lookup key derives, so an unreadable marker is a damaged marker of a completed switch (`INFERRED`); damage to the store is outside F-10. | `crates/mobile-ffi/src/switch.rs:236-245`; `crates/core-storage/src/lib.rs:338-357` | `SOURCE_VERIFIED`; reachability `INFERRED` |
| **`serde_json` `unbounded_depth`** (PR #303's review) | INFO (not a defect as used, at these versions) | `cargo_metadata` 0.15.4 turns on `serde_json`'s feature `unbounded_depth`. It is a normal dependency of uniffi through uniffi's default `cargo-metadata` feature, which `mobile-ffi` keeps, and features unify, so `serde_json` is built with it for the whole graph, arti included: `cargo tree --locked --offline -e features -i serde_json` at `7c42668` shows one `serde_json v1.0.157` node and `serde_json feature "unbounded_depth"` enabled by `cargo_metadata v0.15.4`. The feature only adds `Deserializer::disable_recursion_limit()`; the limit of 128 levels stays unless a caller turns it off. In the local registry sources only `cargo_metadata` calls it (its parsing of build messages); `tor-dirmgr` 0.49.0 and `tor-persist` 0.49.0 parse with `serde_json::from_str`, with the limit (`grep`). So unification reaches arti's parsing but changes nothing there. Recheck on a bump of uniffi, `cargo_metadata`, `serde_json` or arti. | `Cargo.lock:487-488`, `:3439-3440`; `crates/mobile-ffi/Cargo.toml:12`; `uniffi-0.28.3/Cargo.toml:35-37`, `:72-75`, `:81`; `cargo_metadata-0.15.4/Cargo.toml:46-48`, `src/messages.rs:157-158`; `serde_json-1.0.157/src/de.rs:59-69` (limit 128, not disabled), `:213-217`, `:1474-1497`; `tor-dirmgr-0.49.0/src/storage/sqlite.rs:1035`; `tor-persist-0.49.0/src/load_store.rs:53` | `RUNTIME_VERIFIED` (`cargo tree`); `SOURCE_VERIFIED` (crate sources, `grep` of the local registry sources for `disable_recursion_limit`) |
| **A flaky test** (PR #309's deferred list) | — | Not a row: a property of a test, not of the app. `tests::send_refusal::a_refused_receipt_stays_pending_and_is_sent_later` does not fix the minute, `this_minute` reads the wall clock unless a test sets it, and a repeated text draws a receipt again at most once a minute, so a minute boundary between two of the test's rounds can change what it counts (the cause as PR #309 states it; `INFERRED`, not reproduced). It passed in CI on `e634781`. | `crates/mobile-ffi/src/tests/send_refusal.rs:148-179`; `crates/mobile-ffi/src/network.rs:986-994`; `crates/mobile-ffi/src/network/inbox.rs:574-583` | `SOURCE_VERIFIED`; the cause `INFERRED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `7c42668`) | Label |
|----|------|-------------------------------|-------|
| **F-2** | Its anchors are version 1 (`crates/core-crypto/src/x3dh.rs`), which since #309 makes no session (no caller outside `core-crypto`, `grep`). Version 2 signs the identity key, the signing key, the signed prekey and the PQ prekey in one object of domain `arcium/x3dh-spk/v2`, checked with `verify_strict`, and binds both pinned cards in the transcript as well (R-40); a bundle whose identity or signing key differs from the pinned card is refused before any key is derived, since #308 also by the core's own entry points. Status unchanged (FIXED). *(Note 2026-12-15: its anchors and its version-2 text are stale: the version-2 entry points are removed (Р75 а), and version 3 does the same with its own domain. Status unchanged; see "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53".)* | `crates/core-crypto/src/x3dh_v2.rs:259-279`, `:319-330`, `:422-426`; `crates/mobile-ffi/src/lib.rs:412-416`; test `x3dh_v2::tests::a_bundle_that_differs_from_the_pinned_card_is_refused` (`crates/core-crypto/src/x3dh_v2/tests.rs:722`) | `SOURCE_VERIFIED`; the test `RUNTIME_VERIFIED` (CI on `e634781`) |
| **F-7** (its row, and its note in "Update 2026-12-06: stage A, R-26, R-27 and the hybrid KEM") | The note's "sessions rest on X25519 alone (1.2 K-6)" no longer holds since #309 (1.2 K-6 above). The caveat itself stands: `hybrid_encaps` and `hybrid_decaps` (ML-KEM-768) still have no caller outside `core-crypto` (`grep` of `crates/`); version 2 uses ML-KEM-1024 through `ml_kem` directly in `x3dh_v2.rs`, not through `hybrid.rs`. Status unchanged (FIXED, dormant). | `crates/core-crypto/src/x3dh_v2.rs:26-29`, `:155-166`, `:206-215`; `crates/core-crypto/src/lib.rs:6`, `:14` | `SOURCE_VERIFIED` |
| **H-2** | The same stub uses 12 of its 16 nonce bytes: R-42. Status unchanged (OPEN). | `crates/core-crypto/src/rescue.rs:21-28`, `:32-33` | `SOURCE_VERIFIED` |
| **H-7** | One more by-value copy of a secret, in code #309 put into use: the 64-byte PQ prekey seed is passed by value to `DecapsulationKey1024::from_seed`, a copy that is not wiped there (its doc comment says so, as in `hybrid.rs`). Status unchanged (OPEN — narrowed). | `crates/core-crypto/src/x3dh_v2.rs:129-136` | `SOURCE_VERIFIED`; the copy left in memory `INFERRED` (H-8) |
| **R-9** (its row in the previous section) | Status unchanged (**OPEN — narrowed further**). Three items with #309, each needing what R-9's residuals already need (on V2 the relay's operator or the contact's identity secret; on V1 anyone). (G2, the crypto chat) First messages stored naming a pinned contact wear that contact's count of failed first messages (`FAILED_FIRST_BOUND`, 8 per contact and prekey pair): its handshakes are then refused (reason 3) and its first messages not tried until the pair rotates, early at most once per 7-day period, so at worst about one period after an early rotation was used; a denial of service only, documented in `failed_first.rs`. A version-2 bundle built from a pinned card's public keys ends the switch's wait early (R-44 (b)). The waiting device's GET_BUNDLE in each round shows the relay whose bundle it waits for (R-44 (d), `INFERRED`). | `crates/mobile-ffi/src/failed_first.rs:24-48`, `:74`; `crates/mobile-ffi/src/prekeys.rs:125`; `crates/mobile-ffi/src/network/chat.rs:1923-1930`; tests `tests::failed_first::a_mailbox_writer_forging_first_messages_gets_one_early_rotation_per_period` (`crates/mobile-ffi/src/tests/failed_first.rs:274`), `…::failed_first_messages_wear_a_pair_out_for_their_contact` (`:83`) | `SOURCE_VERIFIED`; tests `RUNTIME_VERIFIED` (CI on `e634781`); the relay's view `INFERRED` |
| **R-13** (its row of 2026-11-19) | Status unchanged (**PARTIAL — a way out by a reset (option B)**). The first session after the switch can raise a conflict of both devices starting, not a forged one: R-44. Since #309 `FLAG_RESTART`, which a reset sets, is cleared only once the contact holds a session, so after a reset a failed start, or a started session the contact refuses, is followed by a new start at the next round. | `crates/mobile-ffi/src/network/chat.rs:77-88`, `:536-543`, `:1324-1331` | `SOURCE_VERIFIED` |
| **R-14** (its row of 2026-11-18) | The crypto chat's stress review (against `6fd7e5c`; its uncommitted test `ratchet::fuzz_tmp::extreme_headers_cost_bounded_work`, 320 forged headers with `pn` and `n` at 0, 999 to 1001, 100,000 and `u32::MAX`) measured up to 1.69 s for `decrypt` plus `decrypt_far` on one forged far header, in the dev (debug) profile on x86-64 Linux with stable rustc. That is a number for the row's LOW residual that the Owner accepted (a far try under the store lock, D-213), not a new path, and it is not comparable with the row's 47–90 ms (release, one Xeon core). The network layer tries a far skip only after `FAR_SKIP_WAIT` (10 minutes), at most `FAR_TRIES_PER_ROUND` (4) per round, and the ratchet skips at most `MAX_FAR_SKIP` (100,000) positions. Status unchanged (**PARTIAL — narrowed**). | `crates/mobile-ffi/src/network.rs:329`, `:340`; `crates/core-crypto/src/ratchet.rs:52`, `:289` (`decrypt`), `:307` (`decrypt_far`) | the limits `SOURCE_VERIFIED`; the time: the crypto chat reports it from its own run, not re-run here; a phone and a release build `NOT_VERIFIED` |
| **R-18** | #302 sets `FLAG_SECURE` on the own windows of the three chat dialogs (`SecureFlagPolicy.SecureOn`; the default copied the parent's flag). Its emulator test checks only the shared properties value on a dialog in a plain activity; that the three dialogs in `ChatScreen.kt` use it is read in source only (#302's own claim limits say no test checks it). (a) was already fixed by `MainActivity`'s flag. Status unchanged (PARTIAL). | `android/app/src/main/kotlin/com/arcium/messenger/ui/SecureDialog.kt:11`; `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatScreen.kt:207`, `:235`, `:266`; `android/app/src/main/kotlin/com/arcium/messenger/MainActivity.kt:26`; instrumented test `ui.SecureDialogInstrumentationTest` (listed in the `connected-tests` summary on `e634781`) | `SOURCE_VERIFIED` (the dialogs' wiring); the emulator test of the properties value `RUNTIME_VERIFIED` (CI); a phone `NOT_VERIFIED` |
| **R-31** (its row in the previous section) | "A handshake and a refusal are all 256 bytes" no longer holds for a handshake: since #309 a handshake envelope is the 2048-byte size (`INITIATOR_HANDSHAKE_V2` is 1652 bytes), so a handshake is told by its size too, which its clear kind byte already showed. Status unchanged (**PARTIAL**). | `crates/mobile-ffi/src/network/wire.rs:8`, `:16-18`, `:85`; `crates/mobile-ffi/src/handshake.rs:51-52` | `SOURCE_VERIFIED` |
| **R-38** | Two more cases of its pattern: R-45 and R-46. Status unchanged (OPEN). | as R-45 and R-46 | `SOURCE_VERIFIED` |

Not rows:

- #300 changed a doc comment and `docs/NET-MESSAGING.md` (every sender-side note can show with nothing queued);
  #310 changed only `CLAUDE.md`. Neither bears on a row.
- #303 moved `serde_json` from 1.0.154 to 1.0.157 in `Cargo.lock` only, for RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650; its review found both under `serde_json`'s `raw_value` feature, which no crate here enables, so
  probably unreachable here (the PR's `INFERRED`). The `core-rust` job on `e634781`, which runs `cargo audit`,
  succeeded. Its `unbounded_depth` observation is the note above.
- #304 and #307 are the version 2 design and its findings N1 to N7 with the ProVerif models
  (`docs/PQ-HANDSHAKE-V2-DESIGN.md`, `docs/pq-handshake-v2-proverif/`), documentation only. N5 is R-40; N2 is in the
  R-9 note (G2); N1 is G3; N3 and N7 are limits the design states, recorded here only through 1.2 K-6's remains
  and R-40's limits; N4 (key-compromise impersonation needs only the signed-prekey secret) and N6 (type bytes name
  the algorithm, roles are positional) are design text. The models' results were not re-run here.
  *(Note 2026-12-17: they were run again on 2026-12-15 and 2026-12-16 (PR #344), and N7 has a row since: R-84, in
  "Update 2026-12-17: ProVerif re-run, R-84".)*
- Text outside this file that is out of date at `7c42668`: the module comment of `crates/core-crypto/src/x3dh_v2.rs:5-8`
  still says that nothing outside `core-crypto` calls it; `crates/relay/src/protocol.rs:143` still calls the
  204-byte version-1 bundle today's; `docs/NET-MESSAGING.md` still describes version 1 for the first contact, as
  the design says (`docs/PQ-HANDSHAKE-V2-DESIGN.md:3-7`, step 5); and the design's step 3 says "version-1 parsing and
  derivation are removed" (`:553`), while the version-1 derivation (`crates/core-crypto/src/x3dh.rs`) stays in
  `core-crypto` with no caller outside it (#309 did not change `core-crypto`). Rows that cite `docs/NET-MESSAGING.md`
  for the first contact describe version 1.
- PR #309's other claim limits, not made rows, as the PR states them and not checked here: a session made with the
  exported `establish_session_initiator` alone has no OPEN, so if its first text is cancelled before it is sent the
  contact cannot form that session (the PR says no release Android path calls it; `MessageRepository.kt:156` calls
  the Kotlin wrapper, and whether anything in `android/app/src/main` reaches that was not traced: `NOT_VERIFIED`);
  there is no one-time "the app was updated" notice after the switch; and a symmetric change to the version-2
  derivation is caught only by the `core-crypto` vectors, not by the integrated tests (the PR's mutation M1).
- Rows that cite lines in files these PRs changed (among them `crates/mobile-ffi/src/lib.rs`, `responder.rs`,
  `handshake.rs`, `prekeys.rs`, `network/chat.rs`, `network/inbox.rs`, `network/wire.rs`,
  `crates/core-protocol/src/messaging/records.rs` and `crates/relay/src/protocol.rs`) keep the lines of the snapshot
  they cite (rule 1 above).
- Not established: behaviour on a phone or in a release build; a real version-1 build meeting a version-2 build
  over a relay (the switch's tests use stores the version-1 build `6fd7e5c` wrote,
  `crates/mobile-ffi/fixtures/v1-6fd7e5c/`); any timing on a real network or Tor; the runs and models of the crypto
  chat and of the Owner's page; the version 3 draft named in R-41, which is not in this repository.

## Update 2026-12-15: version 3, R-41 partial, R-49 … R-53 (`main` @ `fb8416e`)

**Snapshot:** `main` @ `fb8416eefacd56a49878a9fa5af3bda1e0e7021a`, the merge of PR #321 (parents `287eebe` and
`ad37301`). After the previous section's SHA `7c42668`, `main` merged, in this order (`git log --first-parent
7c42668..fb8416e`): #311 (`f85553c`, the previous section itself), #312 (`ee2571e`, `docs/PQ-VERSION-FLOOR-DESIGN.md`
and two paragraphs of `docs/PQ-HANDSHAKE-V2-DESIGN.md`), #313 (`dc1c43d`) and #314 (`77a5d14`, rules: `CLAUDE.md` and
skills, agents and a command under `.claude/`), #315 (`3d6dc86`, the QC loop removed: `.claude/qc` reduced to the risk
classifier, its hooks, four skills, three agents, four test files and `docs/QC-V1-OPERATIONS.md` deleted, the other tests reduced, and comment lines only in
`.github/workflows/arcium-ci.yml`), #316 (`409d89b`, QC tests and `.github/scripts/check_qc_test_scope.py`), #317
(`92d4c93`, the design of version 3, `docs/PQ-REKEY-V3-DESIGN.md`, with the research chat's ProVerif models and sketch
in `docs/pq-rekey-v3-models/`), #318 (`6fe40d2`, the per-contact version floor and the hold,
`crates/mobile-ffi/src/version_floor.rs`), #319 (`23747b5`, the first contact of version 3 in `core-crypto`, with no
caller yet), #320 (`287eebe`, the post-quantum rekey inside the ratchet in `core-crypto`, with no caller yet) and #321
(`fb8416e`, parents `287eebe` and the head `ad37301`: the switch to version 3, with the version-2 entry points removed by
the Owner's decision Р75 а and the one-time migration of every store). This section records their effect on R-41,
R-31, R-44, R-45, R-48, F-2 (its note in the previous section), H-7, R-14, R-21, the 1.2 K-6 item and G3, and five new
rows from the reviews of #320 and #321. Every `path:line` below was read at `fb8416e`, whose tree equals that of
`ad37301` (`git diff --stat ad37301 fb8416e` prints nothing). Nothing was run for this section beyond reading, `grep`,
`git`, and reading the conclusions of check runs through the GitHub REST API; no CI log was read.

**Sources other than the code.** These are cited as reports, not as evidence, and none is stored in this repository
except the design: the descriptions of PRs #317 to #321 (#321's claim limits, its review findings and its questions
for the Owner; #320's reviews, with its "nit 1" and "info 2"); Arcium 2's reviews of #320 (on `8a8cd68`) and #321 (on
`ad37301`) as those descriptions relay them (the reports are on `reliability-system` and were not read here); and the
Owner's decisions of 2026-12-15 on N-1, S-3, G-2 and two files under `.claude/`: the Owner's «Да» to the Builder chat's plan
with those recommendations, recorded in journal entry D-379 on the `continuity` branch (not in this repository's tree). Each claim taken from them was re-read in source; where it rests on
their runs or their word, the row says so.

**Runtime evidence.** On `ad37301` (#321's head) all 10 check runs concluded `success`, read on 2026-12-15 with `gh
api repos/…/commits/ad37301…/check-runs`: `core-rust`, `arcium-build`, `arcium-test`, `ts-crypto`, `qc-unit`,
`action-pins`, `build`, `bridge-compile-package`, `connected-tests` and `two-devices`; the same 10 concluded `success`
on `fb8416e`. Only the conclusions were read: which tests ran, and each test's own result, are not established here.
#321's description reports, from a run in its work copy at `ad37301` (the PR's report; `NOT_VERIFIED` by this
section): `core-crypto test result: ok. 288 passed; 0 failed; 0 ignored`, `core-protocol test result: ok. 195 passed;
0 failed; 0 ignored`, `mobile-ffi test result: ok. 446 passed; 0 failed; 1 ignored`, `cargo clippy --workspace
--locked -- -D warnings` `Finished`, and a mutation table of 27 mutations (`mutate.py`), 26 caught and one missed (the description's summary line says 27 caught) (a defensive second
check of the version that the parser makes unreachable). #320's description reports `test result: ok. 295 passed; 0
failed` for the `core-crypto` lib in CI on `8a8cd68`, before #321 removed the version-2 tests. In the tables below a
test is cited as present in source at `fb8416e`; "CI on `ad37301`" means only that the job that runs it succeeded.
Not run here: any test, a phone, a release build, a real network or Tor, ProVerif, and the design's sketch.

**Status changes.** R-41 **PARTIAL** (it was OPEN, accepted by the Owner until version 3). R-31 stays **PARTIAL**,
narrowed. New rows R-49 to R-53, all **OPEN**. The 1.2 K-6 item (an item without a row) narrows further, since the
remains it lists begin with R-41. In short, for #317 to #321: **fixed**, the part of R-41 that version 3 was built for,
and R-31's resending of messages an earlier build committed (closed already by #309's switch, recorded here);
**remaining**, R-41's window and the relay that blocks rekeys, R-31's other residuals, R-44, R-45 and R-48 for the
version-3 switch, R-49 to R-53 and the notes below; **unchanged**, every other row. Dated notes point here from R-41,
R-44, R-45, R-48, the 1.2 K-6 item and the F-2 and G3 notes (in the previous section) and from R-31 (its row of
2026-12-06). No other row changes status.

| ID | Status at `fb8416e` | Evidence (`main` @ `fb8416e`) | Label |
|----|---------------------|-------------------------------|-------|
| **R-41** (a session's keys, once stolen, stay open to a recording adversary who later has a quantum computer) | **PARTIAL.** **Fixed (#320, #321), for the case the design was built for (its section 1, "Goal"):** every session this build makes is a version-3 session, and a session record of another protocol version is refused when read. The session's initiator offers a fresh ML-KEM-1024 encapsulation key when an offer is due; the responder encapsulates to it and answers; at the initiator's next DH ratchet step the shared secret `SS` goes into the root step that makes its new sending chain (`kdf_rk_pq`: `ikm = dh_out ‖ SS`, `info` with the new `pq_epoch` and the transcript hash `th`), and the responder tries the first message of each new chain with that mixing step first. Every later root key descends from `SS`. So a state stolen by an adversary who from then on only records becomes secret again, also against that adversary with a quantum computer later, at the first rekey completed after the theft whose offer was made after the theft and whose seed or pending secret was not in the stolen state; with one of those stolen, at the next rekey (design section 6, "What a theft can find"). The test `a_theft_before_the_offer_does_not_open_messages_after_the_switch` follows the initiator's root steps with ordinary steps from the stolen root key and every X25519 secret of the conversation: that opens the message before the switch and not the one after it, and the same computation with `SS` opens it. That test covers one case (the initiator's state, stolen before an offer); the other rows of the design's theft table (a stolen responder state, a stolen seed or pending secret) rest on the key schedule and the research chat's models, not on a test. **Remains:** (a) **the window until a rekey completes.** An offer is due only once the session has received, after 50 ratchet messages sent or received since the last switch, or after one such message and 7 days (either direction of the clock) since the last offer or the session's start; an outstanding offer is made again after 24 hours; the switch then needs the answer and one more exchange, and the responder's sending chain of that moment stays exposed until its next DH step (design 5); offers are made only in a network round, so a device that makes no rounds makes none; while a conversation is silent the window stays open (design 14, "How long a theft stays open"). (b) **A relay can keep every rekey from completing** while texts flow, by dropping or holding back the carriers (2048-byte envelopes in a visible rhythm, design 8.5 and 11). Only the initiator's overdue note shows it, after three unanswered offers with the contact heard since the last; that note can be missed on a phone that syncs rarely (R-49), and does not show for a relay that only slows rekeys or holds back everything of the contact (design 8.5, "What it misses"). The remedy is the user's reset. (c) No healing against an adversary who holds the stolen state and keeps interfering (design 1 and 14; the research chat's model `t5`). (d) That the new root key is secret when `SS` is rests on an assumption about HKDF (design section 5, "Assumptions"; the module comment says the code does not show it) and on ML-KEM-1024; the ProVerif results and the sketch are the research chat's runs (design 12), and the network-layer parts (carriers, schedule, overdue note) are in no model (design 14). **Why PARTIAL:** the Owner's acceptance of 2026-12-08 ran "until a post-quantum rekey inside the ratchet (the version 3 draft) is built"; that rekey is built, the row's named defect is closed for the passive case, and (a) to (d) remain, with no Owner decision on them recorded here; so neither FIXED nor ACCEPTED. *(Note 2026-12-25, `73edde3`: since PR #410 the note of item (b) also shows on a phone that syncs rarely and when a relay cuts or breaks every round; still PARTIAL; see "Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96)".)* | `crates/core-crypto/src/ratchet/rekey.rs:38-47` (the schedule's constants), `:182-206` (`kdf_rk_pq`), `:303-324` (`offer_due`), `:346-349` (`rekey_overdue`), `:409-410`, `:559-561`, `:632` (the count of unanswered offers and "heard"), `:510-540` (the responder's two attempts), `:21-22` (HKDF; not shown by the code); `crates/core-crypto/src/ratchet.rs:583-612` (`dh_ratchet_step_with`: the mixing step on either side), `:699-710` (`kdf_rk`, the ordinary step, X25519 only); `crates/mobile-ffi/src/lib.rs:465` (`init_alice_v3`); `crates/mobile-ffi/src/responder.rs:107` (`init_bob_v3`); `crates/core-protocol/src/checkpoint.rs:69`, `:74`, `:324-325`, `:335` (record format and protocol version checked); `crates/mobile-ffi/src/network/rekey.rs:51-90` (the carriers, once per round); `crates/mobile-ffi/src/network.rs:969`; `docs/PQ-REKEY-V3-DESIGN.md:76-97` (goal and non-goals), `:358-366` (assumptions), `:527-533` (what a theft finds), `:732-776` (8.5), `:1044-1092` (section 14); tests `ratchet::rekey_tests::a_theft_before_the_offer_does_not_open_messages_after_the_switch` (`crates/core-crypto/src/ratchet/rekey_tests.rs:515`), `ratchet::rekey_tests::the_sketchs_network_on_the_real_ratchet` (`:1825`), `tests::rekey::an_offer_an_answer_and_the_switch_run_by_rounds_alone` (`crates/mobile-ffi/src/tests/rekey.rs:152`) | `SOURCE_VERIFIED` (key schedule, schedule, both attempts, the version check); tests in source, run only as far as CI's conclusion on `ad37301` shows; the healing `INFERRED` from the key schedule and that test, resting on the HKDF and ML-KEM assumptions (`NOT_VERIFIED`: not something code or tests show); the models `NOT_VERIFIED` here (the research chat's runs) |
| **R-31** (1.2 K-1, C-5: no padding, the relay learns every text's exact length; its row of 2026-12-06) | **PARTIAL — narrowed.** Since #321 every message carries a control prefix inside the AEAD (1 byte for an ordinary message), so a message costs 118 bytes besides its payload: a text of up to 135 bytes makes a 256-byte envelope (136 before), and the largest content of one message is 32,647 bytes (32,648 before); `chat_send`'s 16 KiB limit is unchanged. A rekey carrier (an offer or an answer) is a 2048-byte envelope, as long as that of a text of 904 to 1,927 bytes; their rhythm (a 2048-byte message from the initiator, then a receipt and a 2048-byte message from the responder, about every 50 messages or 7 days) shows carriers to the relay (design 11; `INFERRED`). The size rule moved to the envelope: a message envelope that is not one of the eight sizes is dropped as malformed before decryption, and `Payload::decode` checks no length. **Narrowed:** of the row's two unpadded paths, messages an earlier build committed (`PAYLOAD_V1`, sent again as stored) are no longer sent: the switch deletes every outbox record (`outbox:`; #309's switch already did, which the previous section did not note for this row). **Remaining:** the size class, the kind byte, the clear ratchet header (R-32), timing and the number of envelopes, as before; the raw `send_message` still commits the caller's bytes unfilled, so such an envelope reaches the relay at its exact length (`INFERRED`: sent as stored) and the contact's network layer now deletes it undecrypted; a record given to the raw `receive_message` has no size check at all (design 4.3); received `PAYLOAD_V1` records are still read without a size check. | `crates/mobile-ffi/src/network/wire.rs:94` (`BUCKETS`), `:105` (`MESSAGE_OVERHEAD`), `:110` (`MAX_CONTENT`), `:112-119` (118, 32,647, 1694 and 1693 asserted at compile time), `:233`, `:253` (`Envelope::decode`: the size rule), `:371-389` (`Payload::decode`, no length check), `:394` (`decode_v1`); `crates/mobile-ffi/src/switch.rs:139` (`outbox:` deleted); `crates/core-protocol/src/messaging/switch.rs:30`; `crates/mobile-ffi/src/messaging_api.rs:572-578` (raw `send_message`: no fill), `:663` (`receive_message`); `docs/PQ-REKEY-V3-DESIGN.md:245-303` (4.3), `:874-889` (11); tests `tests::padding::every_stored_envelope_is_a_bucket_long_and_a_resend_is_stored_once` (`crates/mobile-ffi/src/tests/padding.rs:45`; its expected size `121 + n`, `:34-36`), `tests::padding::an_envelope_that_is_not_a_bucket_long_is_dropped_before_decryption` (`:320`), `tests::padding::a_message_given_to_receive_message_has_no_size_rule` (`:358`), `tests::rekey::an_offer_an_answer_and_the_switch_run_by_rounds_alone` (`crates/mobile-ffi/src/tests/rekey.rs:152`; a carrier stored at 2048 bytes, `:176`) | `SOURCE_VERIFIED`; tests in source, run only as far as CI's conclusion on `ad37301` shows; the relay's view of the rhythm and of an unfilled envelope `INFERRED` |

### New rows

| ID | Sev | Item | Anchor (`main` @ `fb8416e`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-49** (#321's N-1) | LOW | **The overdue note can be missed on a phone that syncs rarely.** A round of `sync_conversations` first runs `sync`, which reads the mailbox (each accepted message of the contact sets "heard" on the initiator) and then makes the rekey pass, in which an offer outstanding for 24 hours or more is made again (only in a round that read its mailbox to the end); making an offer clears "heard" and adds one to the count of unanswered offers. Only after `sync` does the round read whether the rekey is overdue and set or clear the note. So when every round that accepts the contact's messages also re-offers, as on a phone that makes a round about once a day or less, the note is never set although three offers went unanswered with the contact heard: a relay that withholds the answers is then not flagged (R-41 (b)). On a phone that makes rounds more often the note is set in a round without a re-offer and goes at the next re-offer. #321 confirmed the order by reading and lists options O1 to O5. **Status: OPEN**; by the Owner's decision of 2026-12-15 (its «Да» to the Builder's plan, journal D-379 on the `continuity` branch), documented now and fixed in code later. *(Note 2026-12-25, `73edde3`: FIXED since PR #410, with remaining items; see "Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96)".)* | `crates/mobile-ffi/src/network/chat.rs:1352` (`sync` first), `:1368-1370` (the note read after it), `:699-710` (`NOTE_REKEY_OVERDUE`); `crates/mobile-ffi/src/network.rs:662`, `:898`, `:969` (the rekey pass inside `sync`, after the mailbox); `crates/mobile-ffi/src/network/rekey.rs:84-88` (the re-offer); `crates/core-crypto/src/ratchet/rekey.rs:316-318` (due again after 24 hours), `:409-410` (an offer clears "heard"), `:559-561` (an accepted message sets it), `:346-349` (`rekey_overdue`); test `tests::rekey::three_unanswered_offers_with_the_peer_heard_set_the_note_and_an_answer_clears_it` (`crates/mobile-ffi/src/tests/rekey.rs:553`), which pins the note, not this order | `SOURCE_VERIFIED` (the order); the missed note on a phone `INFERRED`; no test |
| **R-50** (#321's S-3) | LOW | **No notice after the update, though the design promises one.** Design section 10 counts among the switch's costs that "each contact's chat shows a notice once"; the switch clears every chat note and writes none, and the design's status line says the notice is not implemented. After the update, texts in flight show `NotDelivered` with "Send again" (Р71 а), and the device with the smaller identity key waits up to a day after it sees the contact updated (R-44), with nothing that says why (#321's claim limits; Arcium 2's review of #321 put the question to the Owner). Nothing leaks; a user may take it for a fault. **Status: OPEN**; by the Owner's decision of 2026-12-15 (its «Да» to the Builder's plan, journal D-379 on the `continuity` branch), to be built with the release preparation. | `docs/PQ-REKEY-V3-DESIGN.md:848-851` (the notice), `:17-19` (not implemented); `crates/mobile-ffi/src/network/chat.rs:805-806` (flags set, note cleared); `crates/mobile-ffi/src/switch.rs:41-44`, `:63-66` | `SOURCE_VERIFIED` (no notice is written); what a user sees `NOT_VERIFIED` (no phone) |
| **R-51** (#321's G-7) | INFO | **Installing an older build over this one breaks the sessions until a reset.** The prekey record keeps its format, but its signature now covers a version-3 object; a session record has format byte 2 and protocol version 3. As #321 states it (`INFERRED` there, not tested): a version-2 build on this store would publish a bundle whose signature its contacts refuse and could not load its sessions; and this build, installed again on a store a version-2 build wrote to since, does not switch again (its marker exists) and refuses the sessions that build made. Chats then need a reset; contacts and history stay. #321 adds that Android refuses a downgrade install unless forced; the app's `versionCode` is 1 at `fb8416e` and has not changed since the Android skeleton `8e10da2` added it (GitHub commits API for `android/app/build.gradle.kts`; the local clone is shallow), and Android's downgrade check compares `versionCode`, so an older build of this app would not count as a downgrade (`INFERRED`; Android's rule from memory, not checked). Only whoever installs software on the phone causes it. **Status: OPEN.** | `crates/mobile-ffi/src/prekeys.rs:310-318` (the signature over the `WIRE_VERSION` object); `crates/core-protocol/src/checkpoint.rs:69`, `:74`, `:324-325`, `:335`; `crates/mobile-ffi/src/switch.rs:84`, `:212-214` (a store with the marker is not switched again); `android/app/build.gradle.kts:15` (`versionCode = 1`) | `SOURCE_VERIFIED` (formats, marker, `versionCode`); the effect `INFERRED` (#321's; not tested); Android's install rule `NOT_VERIFIED` |
| **R-52** (#321's A-2) | INFO | **A switch that fails leaves the app running with every action failing and no explanation.** `ArciumCore::new` runs the switch and drops its result (`let _ = core.require_switched()`); until the marker exists, every call that syncs, sends or receives, and `add_contact`, runs the switch again first and returns its error. What the Android app shows for that error was not traced (#321: "the user sees failed actions with no explanation", `INFERRED` there). Causes: a damaged key name in a namespace the switch lists, for good (R-45), or a fault of the store, until it clears. **Status: OPEN.** | `crates/mobile-ffi/src/lib.rs:126-130`; `crates/mobile-ffi/src/switch.rs:192-199` (`require_switched`); `crates/mobile-ffi/src/contacts.rs:121`; `crates/mobile-ffi/src/network.rs:660-665`, `:899`; test `tests::switch::send_and_receive_before_the_marker_are_refused` (`crates/mobile-ffi/src/tests/switch.rs:388`) | `SOURCE_VERIFIED` (the dropped result, the gate); what a user sees `INFERRED`, the Android side not traced |
| **R-53** (Arcium 2's note on #320) | INFO | **While a responder holds an unused rekey secret, a forged message under a new ratchet key costs it two attempts instead of one.** A version-3 responder that holds a pending secret tries the first message of a new chain with the mixing root step and, when that fails, again with the ordinary step, each a DH ratchet step and the skips its header asks for; a forgery fails both and the state is put back whole after each. A far try (R-14) may likewise run twice, within the same limits (one far try per session, four per round). Nothing is learned or changed; the cost is work, and whoever can time a round may see the second attempt (design 11). The design states it (section 9); Arcium 2's review of #320 called it minor, with no effect on security (as #320's description relays it). Who can send one: whoever can store an envelope in the mailbox (on V2 the relay's operator or the contact; on V1 anyone, R-9). **Status: OPEN** (a cost the design states; no Owner decision on it recorded here). | `crates/core-crypto/src/ratchet/rekey.rs:510-540` (two attempts, each put back), `:461` (`tries_mixing_first`), `:14-17`; `crates/core-crypto/src/ratchet.rs:386-391` (`decrypt_inner`, `mix_receiving`); `crates/mobile-ffi/src/network.rs:331` (`FAR_TRIES_PER_ROUND`); `docs/PQ-REKEY-V3-DESIGN.md:790-791` (forgery, far message), `:885-889` (timing) | `SOURCE_VERIFIED`; the cost `INFERRED` (not measured) |

### Notes: items without a row

| Item | Sev | Note | Anchor (`main` @ `fb8416e`) | Label |
|------|-----|------|-----------------------------|-------|
| **S-4** (#321's review) | LOW (#321's) | A mailbox scan stopped at its caps counts as read to the end, so in such a round an outstanding offer may be made again although its answer waits in the part not read: one early re-offer (two carriers), the cost of a relay that withholds the answer (design 8.5). The caps equal a whole mailbox of this relay. Stated in #321, not changed. Not made a row here. | `crates/mobile-ffi/src/network/mailbox.rs:122`; `crates/mobile-ffi/src/network.rs:453`; `crates/mobile-ffi/src/network/rekey.rs:84` | the stop `SOURCE_VERIFIED`; the effect `INFERRED` (#321's) |

### Notes on rows above

| ID | Note | Evidence (`main` @ `fb8416e`) | Label |
|----|------|-------------------------------|-------|
| **1.2 K-6** (its row in the previous section) | Its first remain, "the ratchet renews keys with X25519 only (R-41)", no longer holds as written: a version-3 session mixes a fresh ML-KEM-1024 secret into the root key at each completed rekey (R-41 above, with what remains). Its other remains stand: the PQ prekey of the first contact is reusable (N3), authentication is classical, and the `hybrid` module (ML-KEM-768) has no caller outside `core-crypto` (F-7; `grep` of `crates/`). Version 3's first contact is version 2's with its own bytes and labels (design 4.1). | `crates/core-crypto/src/ratchet.rs:583-612`; `crates/core-crypto/src/x3dh_v2.rs:1-9`, `:24-31` | `SOURCE_VERIFIED` |
| **F-2** (its note in the previous section) | The note's anchors (`x3dh_v2.rs:259-279`, `:319-330`, `:422-426`, `lib.rs:412-416`) and its "version 2 signs" are stale: the version-2 entry points are removed (Р75 а), and version 2's bytes and labels exist only under `#[cfg(test)]`. What the note says holds for version 3: one signed object of domain `arcium/x3dh-spk/v3` covers both identity keys and both prekeys, checked with `verify_strict`, both pinned cards are in the transcript, and a bundle whose identity or signing key differs from the pinned card is refused before any key is derived. Status unchanged (FIXED). | `crates/core-crypto/src/x3dh_v2.rs:47-52`, `:81-89` (version 2, tests only), `:92` (the domain), `:462-477` (`verify_signed_prekey_for`, `verify_strict` `:475`), `:565-579` (`x3dh_initiate_for`; the card check `:574-578`); tests `x3dh_v2::tests::a_bundle_that_differs_from_the_pinned_card_is_refused` (`crates/core-crypto/src/x3dh_v2/tests.rs:706`), `tests::pinned_card::a_responder_that_pinned_another_signing_key_for_the_initiator_makes_no_session` (`crates/mobile-ffi/src/tests/pinned_card.rs:130`) | `SOURCE_VERIFIED`; tests in source, run only as far as CI's conclusion on `ad37301` shows |
| **G3** (in "Notes: items without a row" of the previous section) | "Not done" no longer holds: the per-contact floor and the hold are built (#318), and #321 made them read the session's version from its record and refuse a handshake below the floor on every path that answers one (the limit #318 stated). In this build, which knows one version, they guard nothing: every contact's floor is 3, no floor record is written and no session is held; their behaviour is tested only on a core set to act as a build of versions 4 and 3 (design section 10 names this weak point). The crypto chat's N1 still cannot arise while a build parses one version. | `crates/mobile-ffi/src/version_floor.rs:12-18`, `:195` (`check_answer`); `crates/mobile-ffi/src/lib.rs:371`, `:618`, `:870`, `:576` (`set_versions_for_test`); `crates/mobile-ffi/src/responder.rs:199`; `crates/mobile-ffi/src/handshake.rs:37`, `:84-90` (one version); `docs/PQ-REKEY-V3-DESIGN.md:855-857` | `SOURCE_VERIFIED`; the two-version behaviour `NOT_VERIFIED` beyond those tests |
| **H-7** (copies of secret arrays are not wiped) | Status unchanged (**OPEN — narrowed**). Version 3 adds secrets to the ratchet state (the initiator's 64-byte ML-KEM seed of an outstanding offer, the 32-byte pending secret `SS`), held in wiping containers. Open items #321 lists as G-2 (from #320's reviews; not taken; by the Owner's decision of 2026-12-15, journal D-379, a separate tests-only PR after step 5): (1) three wipes the code does are pinned by no test: the pseudorandom key in `kdf_rk_pq`, the joined plaintext buffer, the version-3 decoder's buffer of the version-2 part (the wipes read in source; that no test pins them is #320's statement, not checked here); (2) after a failed decrypt, `restore` moves the snapshot's fields back and the moved-from copy is not wiped; with version 3 the snapshot holds a clone of the rekey state, so that copy can hold the seed or `SS` (`INFERRED`; memory not scanned). The by-value seed copy into `DecapsulationKey1024::from_seed` (the previous section's note) now also runs at each offer the initiator makes and each answer it accepts. *(Note 2026-12-15, `963b24b`: item (1) narrowed, two of its three wipes pinned by tests; see "Update 2026-12-15: G-2 tests and a design for delete for everyone".)* | `crates/core-crypto/src/ratchet/rekey.rs:198`, `:360`, `:222-224`, `:623`; `crates/core-crypto/src/ratchet/checkpoint/v3.rs:279`; `crates/core-crypto/src/ratchet.rs:496-510` (`snapshot`, `rekey` cloned `:508`), `:514-526` (`restore`); `crates/core-crypto/src/x3dh_v2.rs:226-233` | `SOURCE_VERIFIED`; the copies left in memory `INFERRED` (H-8) |
| **R-14** (its row of 2026-11-18) | While a responder holds a pending rekey secret, a far try may run twice, once per attempt (R-53), within the same limits (`FAR_TRIES_PER_ROUND` 4, one per session, `MAX_FAR_SKIP`). Status unchanged (**PARTIAL — narrowed**). | `crates/core-crypto/src/ratchet/rekey.rs:510-540`; `crates/mobile-ffi/src/network.rs:331`; `docs/PQ-REKEY-V3-DESIGN.md:791` | `SOURCE_VERIFIED`; the cost `INFERRED` |
| **R-21** (its row of 2026-11-20) | A GONE now also abandons a rekey carrier it names, as it abandons a text; an abandoned offer stays outstanding and is made again after a day. Within the row's residual. Status unchanged (**PARTIAL — narrowed further**). | `crates/mobile-ffi/src/network/inbox.rs:496-520` (`:511`); `crates/mobile-ffi/src/network/rekey.rs:24-29`; test `tests::rekey::gone_abandons_an_answer_carrier_and_nothing_else` (`crates/mobile-ffi/src/tests/rekey.rs:349`) | `SOURCE_VERIFIED` |
| **R-44** | Holds for the switch to version 3, which reuses the design of the switch to version 2 (owner's decisions Р71 а, Р72 а, Р73 а as Р57 а, Р58 а, Р63 б, Р64 б): the device with the greater identity key gets `FLAG_RESTART`, the other `FLAG_ACCEPT_ONLY` with `FLAG_SWITCH_WAIT`; the sighting is a bundle of version 3 carrying both keys of the pinned card, its signature still not checked, so (a) to (e) apply as written with "version 3" for "version 2". The switch deletes a sighting the version-2 wait left (`switchseen:`), so a store still waiting from the version-2 switch starts a new wait. Every store goes through this once more at the update to version 3. Status unchanged (OPEN). | `crates/mobile-ffi/src/network/chat.rs:61-107` (the flags, `SWITCH_WAIT_SECS`), `:779-818` (`switch_meta_writes`; who gets which flag `:800-804`), `:1392-1404` (the lift), `:1971-2004` (`switch_wait_over`; no signature check `:1987-1995`); `crates/mobile-ffi/src/switch.rs:41-50`, `:158`; tests `tests::switch::after_the_switch_one_device_starts_one_session_and_nothing_conflicts` (`crates/mobile-ffi/src/tests/switch.rs:686`), `…::the_switch_wait_expires_a_day_after_the_contact_is_seen_updated` (`:854`), `…::a_bundle_with_another_signing_key_is_not_a_sighting` (`:905`), `…::the_first_start_waits_for_a_version_3_bundle_and_a_reset_lifts_the_wait` (`:1160`), `…::a_sighting_of_the_version_2_wait_is_not_carried_over` (`:1250`) | `SOURCE_VERIFIED`; tests in source, run only as far as CI's conclusion on `ad37301` shows |
| **R-45** | Holds for the switch to version 3: it lists `contact:` with `?` and every namespace it deletes, now also `switchseen:` and `hsfail:`, through `list_keys_with_prefix`, which still fails at the first key name that does not decrypt (`core-storage` is unchanged since `7c42668`), and returns that error with no marker. A damaged card value, as opposed to a key name, is now skipped, and a store fault reading a card ends the switch before it changes anything (#321's S-1). The gate lists nothing once the marker `switch/v3` exists, so it can bite at this update again, once per store. Status unchanged (OPEN). | `crates/mobile-ffi/src/switch.rs:224` (`contact:` listed, `?`), `:235-242` (a card's value), `:257-262`, `:158-159`, `:178-184`; `crates/core-protocol/src/messaging/switch.rs:84-99`, `:104-114` (`retired_keys`, `?`); `crates/core-storage/src/lib.rs:259-278`; test `tests::switch::a_failed_read_of_a_card_stops_the_switch_before_it_changes_anything` (`crates/mobile-ffi/src/tests/switch.rs:1315`) | `SOURCE_VERIFIED`; no test covers a damaged key name; reachability `INFERRED` |
| **R-48** | Holds for the switch to version 3: `inbox:` is kept, every session deleted, and received texts go into the history only while the contact has a session. Status unchanged (OPEN). | `crates/mobile-ffi/src/switch.rs:129`, `:135`; `crates/mobile-ffi/src/network/chat.rs:1865-1873` | `SOURCE_VERIFIED`; when such a text exists `INFERRED` |

Not rows:

- #311 is the previous section. #312 is the floor design (documentation). #313 and #314 changed rules (`CLAUDE.md`,
  skills, agents, a command). #315 removed the QC loop (`.claude/qc/hooks.py`, its tests, four skills,
  `docs/QC-V1-OPERATIONS.md`) and changed only comment lines of `.github/workflows/arcium-ci.yml` (`git diff 77a5d14
  3d6dc86 -- .github/workflows/arcium-ci.yml`). #316 added QC tests and dropped from
  `.github/scripts/check_qc_test_scope.py` the checks for the two files #315 deleted. None bears on a row.
- #317 is the version-3 design with the research chat's models (`docs/PQ-REKEY-V3-DESIGN.md`,
  `docs/pq-rekey-v3-models/`), documentation only; its non-goals are recorded here through R-41's remains. The models
  and the sketch were not re-run here.
- PR #321's other claim limits, as it states them and not checked further here: the session's version taken from the
  parsed handshake rather than written as the literal 3 cannot be told apart by any test in a one-version build; a
  raw `send_message` without fill is no longer decrypted by the contact's network layer (R-31 above); clippy with
  `--all-targets` stops on two warnings in `crates/mobile-ffi/src/network/tor.rs`, a file it did not change; Android
  was not built or run by its author (its CI jobs succeeded); its fresh reviewer's LOW (a restart's handshake recorded
  beside a session could retire it below a floor raised since, two-version builds only) is fixed with the test
  `tests::version_floor::a_restart_below_a_floor_raised_after_its_handshake_leaves_the_session`.
- Text outside this file that is out of date at `fb8416e`: `docs/NET-MESSAGING.md` (version 2 for the first contact,
  the largest message one byte too large, no payload type 9) and `docs/S2-B2-DURABLE-MESSAGING.md` are brought in line
  by PRs #322 and #323 (both open at writing); `.claude/skills/arcium-security-review/references/threat-checklist.md:19-20`
  names `PREKEY_BUNDLE_V2` and `INITIATOR_HANDSHAKE_V2` (now `PREKEY_BUNDLE_LEN` and `INITIATOR_HANDSHAKE_LEN`,
  `crates/mobile-ffi/src/handshake.rs:56`, `:71`) and `.claude/qc/qc.py:73-74` calls `switch.rs` the switch to version 2:
  the Owner decided on 2026-12-15 (its «Да» to the Builder's plan, journal D-379 on the `continuity` branch) to fix both in a small separate PR after step 5, with the Owner's word asked before it starts; `crates/relay/src/protocol.rs:141-143`
  still calls the bundle a version-2 one and the 204-byte version-1 bundle today's. The previous section's stale
  module comment of `crates/core-crypto/src/x3dh_v2.rs` is current now (`:1-31`: version 3, version 2 removed).
  *(Note 2026-12-15, `963b24b`: all of these were brought in line since, by #322, #323, #325 and #327; see "Update 2026-12-15: G-2 tests and a design for delete for everyone".)*
- Rows that cite lines in files these PRs changed (among them `crates/core-crypto/src/x3dh_v2.rs`, `ratchet.rs`,
  `crates/core-protocol/src/checkpoint.rs`, `crates/mobile-ffi/src/lib.rs`, `responder.rs`, `handshake.rs`,
  `prekeys.rs`, `switch.rs`, `network.rs`, `network/chat.rs`, `network/inbox.rs` and `network/wire.rs`) keep the lines
  of the snapshot they cite (rule 1 above).
- Not established: behaviour on a phone or in a release build; a real version-2 build meeting a version-3 build over a
  relay (the switch's tests use stores the version-2 build `287eebe` wrote, `crates/mobile-ffi/fixtures/v2-287eebe/`,
  whose provenance #321's fresh reviewer checked by checksum only); any timing on a real network or Tor; ML-KEM-1024's
  cost on a phone; the models and the sketch of the design.

## Update 2026-12-15: G-2 tests and a design for delete for everyone (`main` @ `963b24b`)

**Snapshot:** `main` @ `963b24b9777e434e9791c653b977dad6cf450b8a`, the merge of PR #328 (parents `3469552` and
`f7c182f`). After the previous section's SHA `fb8416e`, `main` merged, in this order (`git log --first-parent
fb8416e..963b24b`): #322 (`b9bbfe1`, `docs/NET-MESSAGING.md` brought in line with version 3), #323 (`e01aee1`,
`docs/S2-B2-DURABLE-MESSAGING.md`, the status line and a dated note of `docs/PQ-REKEY-V3-DESIGN.md`, and a dated note
of `docs/PQ-VERSION-FLOOR-DESIGN.md`), #324 (`73da608`, the previous section itself), #325 (`03cf590`, version-3 names in
`.claude/skills/arcium-security-review/references/threat-checklist.md` and a comment of `.claude/qc/qc.py`), #326
(`a1c9da2`, one new test file, `crates/core-crypto/tests/heap_wipes.rs`), #327 (`3469552`, two comments) and #328
(`963b24b`, `docs/DELETE-AND-EXPIRY-DESIGN.md`, a design with nothing implemented). This section records #326's effect
on H-7 (its G-2 item), names apart the two meanings of "delete for everyone" (R-9's and #328's), and closes the
previous section's list of stale texts. Every `path:line` below was read at `963b24b`. Nothing was run for this
section beyond reading, `grep`, `git`, and reading the conclusions of check runs through the GitHub REST API.

**Sources other than the code.** The descriptions of PRs #326 to #328 (reports, not evidence) and the Owner's
decisions Р76 to Р85 on the design of #328 (journal entries D-398 and D-400 on the `continuity` branch, not in this
repository's tree).

**Runtime evidence.** On #326's head `b06147f` all 9 check runs concluded `success` (`core-rust`, `arcium-build`,
`arcium-test`, `ts-crypto`, `qc-unit`, `action-pins`, `bridge-compile-package`, `connected-tests`, `two-devices`),
read with `gh api repos/…/commits/b06147f…/check-runs`; only the conclusions were read. #326's description reports,
from runs in its work copy (the PR's report; `NOT_VERIFIED` by this section; its evidence list names no commit):
`cargo test --workspace --locked` with 15 `test result: ok.` lines, 1112 passed and 0 failed; `cargo test -p
core-crypto --locked --test heap_wipes` `test result: ok. 3 passed; 0 failed`; and two mutations, each caught: without
the `Zeroizing` at `rekey.rs:360`, `encrypt_wipes_the_joined_plaintext` fails; without the one at
`checkpoint/v3.rs:279`, `from_checkpoint_v3_wipes_its_copy_of_the_version_2_part` fails. After its review fix in
`b06147f` it reports the three tests and both mutations run again with the same results. Its fresh reviewer reports
re-running the tests, also with `--release`, and both mutations. Not run here: any test, a phone, a release build of
the app.

**Status changes.** None. H-7 stays **OPEN — narrowed**: its G-2 item (1) narrows, item (2) is unchanged. R-9 is
unchanged (a note). Dated notes point here from the H-7 note of the previous section, from the paragraph on R-9 in
"Update 2026-11-28: R-14 tests and the Owner's decisions on R-9 and R-14", and from the previous section's list of
stale texts. No other row changes.

### Notes on rows above

| ID | Note | Evidence (`main` @ `963b24b`) | Label |
|----|------|-------------------------------|-------|
| **H-7** (its note in the previous section: G-2) | Item (1), three wipes pinned by no test: **two are pinned now.** A test binary installs its own global allocator, which zeroes each block it hands out and, while a thread has armed it, searches every block that thread frees for a chosen 64-byte string before it returns the block to the system allocator; the library in that binary is built as it ships, with the real `zeroize::Zeroizing` (the unit tests' counting stand-in records only `[u8; 32]` and `[u8; 64]` containers, and `rekey.rs:360` names `zeroize::Zeroizing` directly, so the stand-in never covered these buffers). Pinned: the joined plaintext of `encrypt_with_prefix` and the copy of the version-2 part in `from_checkpoint_v3`; a third test checks the search itself (an unwiped `Vec` is found, a `Zeroizing<Vec>` is not). **Not pinned:** the pseudorandom key of `kdf_rk_pq`, a local array on the stack and not a `Zeroizing` container, so neither the allocator nor the stand-in sees it; #326 claims no test for it. Item (2), the moved-from snapshot after a failed decrypt, is **unchanged**: `restore` moves each field back and the key fields and the rekey state are stored inline, so the moved-from bytes would stay in the caller's stack frame, which no safe test reads; closing it would change crypto code (a fix, not a test), a separate task on the Owner's word. The tests do not show anything about copies outside the heap, swapped pages, blocks not freed while armed, a release build of the app or a phone. | `crates/core-crypto/tests/heap_wipes.rs:64`, `:76`, `:94` (the allocator), `:142`, `:154`, `:175` (the tests); `crates/core-crypto/src/ratchet/rekey.rs:360`, `:198`; `crates/core-crypto/src/ratchet/checkpoint/v3.rs:279`; `crates/core-crypto/src/ratchet/probe.rs:117`, `:131`; `crates/core-crypto/src/ratchet.rs:496-526` | the wipes and the tests `SOURCE_VERIFIED`; their results #326's report and CI on `b06147f`; item (2) `INFERRED` (memory not scanned) |
| **R-9** (the Owner's decisions D-213, in "Update 2026-11-28") | "Delete for everyone" there is a rule for the app's mailbox, the Owner's deferred choice of 2026-11-19: delete every message that has no session, whatever its sender, so that keeping or deleting it no longer shows whom the owner pinned. It is unrelated to the messaging feature of the same name that #328 designs, in which a sender asks the contact's app to remove a text it sent. Status unchanged (**OPEN — narrowed further**). | `docs/SECURITY-FINDINGS.md:1371`, `:1994-1996`, `:2004-2006` (lines at `963b24b`, before the notes this section adds); `docs/DELETE-AND-EXPIRY-DESIGN.md:89-95` | `SOURCE_VERIFIED` |

Not rows:

- #322 and #323 brought `docs/NET-MESSAGING.md` and `docs/S2-B2-DURABLE-MESSAGING.md` in line with version 3. #325
  replaced the version-2 names in `threat-checklist.md` and the comment at `.claude/qc/qc.py:73-74`. #327 fixed the
  comment on the relay's bundle limit (`crates/relay/src/protocol.rs:141-146`, now naming `PREKEY_BUNDLE_V3`, 1773
  bytes) and the module text of `crates/mobile-ffi/src/tests/legacy_upgrade.rs:1-12` (the switch to version 3). That
  closes the previous section's list of stale texts. Documentation and comments only; none bears on a row. Version-2
  names that were never on that list remain in comments: `crates/core-protocol/src/messaging/records.rs:79`, `:283`
  (`INITIATOR_HANDSHAKE_V2`, 1652 bytes, the length version 3's handshake has too) and
  `crates/mobile-ffi/src/tests/mod.rs:755` (`PREKEY_BUNDLE_V2` and `INITIATOR_HANDSHAKE_V2` for the layouts version 3
  shares).
- #328 is a design and nothing in it is implemented, so it adds no row. The limits it states (its sections 2 and 12;
  among them, a relay that withholds both a text and every request to delete it until the sender gives up, after
  8 days, can then deliver the text) become rows when code exists. Its section 1 cites this file at `:2002-2003` for
  the line that is at `:2004-2006` (both at `963b24b`).
- Not established: anything on a phone or in a release build of the app; whether the bytes of the two pinned buffers
  remain elsewhere in memory; any behaviour of the design (nothing is built).

## Update 2026-12-15: attack-surface review, R-54 … R-81 (`main` @ `78e6f0d`)

**Snapshot:** `main` @ `78e6f0dddb0966b0981c23f6c17b1edaf93ddd01`, the merge of PR #337 (parents `aa0308f` and
`79e432d`). After the previous section's SHA `963b24b`, `main` merged, in this order (`git log --first-parent
963b24b..78e6f0d`): #329 (`40bab7c`, the previous section itself), #330 to #335 (`2b51d03`, `8d36afc`, `e95b8c8`,
`75d96bb`, `7ca7385`, `aa0308f`: tests only) and #337 (`78e6f0d`, `docs/SECURITY-REVIEW-2026-12-15-attack-surface.md`,
a read-only review at `aa0308f`). `git diff --stat aa0308f 78e6f0d` names that document only, so every `path:line` the
review cites at `aa0308f` holds at `78e6f0d`. This section turns the review's 28 items AS-1 to AS-28 into rows R-54 to
R-81 (AS-n is R-(n+53)), records the Owner's answers to the review's four questions, re-confirms R-43, and adds the
Owner's dated note to F-4. Every `path:line` below was read at `78e6f0d`. Nothing was run for this section beyond
reading, `grep`, `git`, and reading the conclusions of check runs through the GitHub REST API.

**Sources other than the code.** The review document (#337) and how it was made: the Claude Security plugin's
attack-surface analysis and eight area reviews by `arcium-security-review`, each candidate checked by a separate
fresh agent that saw only the claim and its coordinates; where finder and checker rated an item differently, the
checker's rating is used. The Owner's decisions of 2026-12-15 on the review's questions (journal entry D-410 on the
`continuity` branch, not in this repository's tree). Each row was re-read in source for this section, and three
fresh agents checked every row, note and anchor against `78e6f0d`; where a row rests on library or platform behaviour
it says so. Where a row is narrower than the review's item (R-54, R-56, R-60, R-61, R-62, R-63, R-79), the row is the
corrected reading and the review document is left as merged.

**Runtime evidence.** None. The review built and ran nothing. On #337's head `79e432d` all 6 check runs concluded
`success` (`core-rust`, `arcium-build`, `arcium-test`, `ts-crypto`, `qc-unit`, `action-pins`), which says nothing
about these rows: #337 changed one document.

**Status changes.** New rows R-54 to R-81, all **OPEN**. By the Owner's decisions of 2026-12-15: R-58 (V1 needs an
explicit flag), R-61 (no warning for a handshake nothing authenticated) and R-56 (a V2 relay does not take over a
database a V1 relay served) are to be fixed in code, each later as a separate task on the Owner's word; R-68 is
recorded in `docs/NET-MESSAGING.md` section 8 by the PR that adds this section, with no code change for now. R-43 is
re-confirmed, status unchanged. F-4 gains a dated note with the Owner's decision on deployment; its status is
unchanged. No other row changes.

`android/...` below stands for `android/app/src/main/kotlin/com/arcium/messenger/`.

### New rows

| ID | Sev | Item | Anchor (`main` @ `78e6f0d`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-54** (AS-1) | MEDIUM | **One client can fill the relay-wide envelope cap, and it stays full past the TTL.** A client that authenticates with keys it made itself (AUTH accepts any X25519 key that is not low-order and has its top bit clear; the relay's auth key is in the connection string every user enters) can fill `max_total_bytes` (1 GiB by default) with about 16,384 SENDs of 64 KiB over at least four recipient keys: `Session::screen` checks the envelope's sender, not its recipient. Then every SEND of new bytes is refused with FULL, unless expiry in that recipient's own mailbox frees room (a SEND of bytes already stored is answered OK). Expired envelopes are removed only when that mailbox is written or fetched again, recipient keys nobody owns are never fetched, and the accept loop runs no cleanup, so the cap stays full after the 7-day TTL until an operator restart (without `--db`, or with `--db` after the TTL). Senders keep and retransmit their texts; availability only. Denial of service is a stated non-goal (`docs/NET-MESSAGING.md:1592-1593`), but the specification's 7-day retention is not provided once the cap is full. **Status: OPEN.** *(Note 2026-12-18, `e7cfabb`: PARTIAL since PR #360: the cap no longer stays full past the TTL (at most about a minute more); it can still be filled; see "Update 2026-12-18: relay fixes, R-56 and R-58 fixed, R-54 partial".)* *(Note 2026-12-24, `32e283a`: since PR #406 one sender key holds at most 64 MiB of the cap on V2; sixteen keys or more still fill it; still PARTIAL; see "Update 2026-12-24: relay bounds (R-54 narrowed, R-43 partial, R-91 … R-93)".)* | `crates/relay/src/server.rs:874-879` (FULL), `:855-858` (expiry for the mailbox written), `:860-873` (a stored duplicate answered OK), `:783-784` (`fetch_after`), `:485-530` (accept loop), `:717-722` (`screen`), `:119-139` (defaults); `crates/relay/src/auth.rs:105-122` (top bit `:112-114`); `crates/relay/src/disk.rs:192-196`; `docs/NET-MESSAGING.md:410-411`, `:1592-1593` | `SOURCE_VERIFIED`; not run |
| **R-55** (AS-2) | MEDIUM | **A crash inside `reset_session` sends texts the history already shows `NotDelivered`, and their status never corrects.** The reset marks each of the session's unacknowledged texts `NotDelivered` (one transaction per entry), then abandons them in the outbox, then removes the session. If the process dies after the marks and before the abandon pass (crash point `{stage}_after_mark`), the next round's `publish_pending` sends those texts on the session the contact still holds, since it skips only texts marked `Cancelled`; the contact can read and acknowledge them, but a receipt only acknowledges the outbox and no transition leaves `NotDelivered`, so this device shows them `NotDelivered` for good, and the reset the user asked for has not happened. A manual "send again" then duplicates the text. This contradicts the doc comment "Texts marked `NotDelivered` are not sent again" and the 1.2 D-5 item's reading; the same window was closed for `Cancelled` (R-15). On Android only the user's tap resets, while a round runs every few seconds on screen. **Status: OPEN.** *(Note 2026-12-19, `9632749`: since PR #362 a text whose entry reads `NotDelivered` is no longer sent by a later round, so a death in this window sends none of the marked texts; a reset or resolution it cut still completes only when called again; see "Update 2026-12-19: R-55 partial, R-61 and R-57 fixed".)* *(Note 2026-12-29, `53c2ee2`: since PR #426 the next round of `sync_conversations` completes most cut resets that left this device's own unconfirmed session with its first message abandoned; no round completes any other cut reset or a cut resolution; exceptions and details in "Update 2026-12-29: a reset cut off by a process death (R-99 fixed, R-55 narrowed)".)* | `crates/mobile-ffi/src/network/chat.rs:1504-1523` (marks), `:1526` (crash point), `:1527-1529` (abandon pass), `:1540-1549`, `:1215` (removal and `FLAG_RESTART`), `:1176-1177` (the comment), `:371-377` (`NotDelivered` not open), `:587-593` (`advance_in`: no transition leaves `NotDelivered`), `:1787-1798` (`cancelled_text`); `crates/mobile-ffi/src/network/outbox.rs:174-183`; `crates/mobile-ffi/src/network.rs:929`; `crates/mobile-ffi/src/network/inbox.rs:485-490`; `android/.../ui/chat/ChatScreen.kt:170`, `android/.../ui/chat/ChatViewModel.kt:247-256`; test gap: `process_death_at_each_restart_step_repeats_safely` (`crates/mobile-ffi/src/tests/restart.rs:842-847`) resets again before any round | `SOURCE_VERIFIED`; the same pattern for `resolve_after_mark` and `refusal_after_mark` `INFERRED` (judged harmless there); not run |
| **R-56** (AS-3) | MEDIUM | **A V2 relay started on a database a V1 relay served serves the unauthenticated V1 rows.** `arcium-relay --keys KEYS --db FILE`, where FILE was served before without `--keys`, starts with no error or warning, marks FILE as V2 and loads every unexpired envelope and every bundle the V1 relay stored; so authenticated owners receive envelopes whose sender was never checked, and GET_BUNDLE answers with bundles anyone could write, while `crates/relay/src/protocol.rs` and `docs/RELAY-DEPLOY.md` say that under V2 only the operator can plant an envelope naming another sender. The phone refuses a planted bundle unless both identity keys equal the pinned card and its signed prekey verifies; within the TTL a writer can wear down a contact's handshakes (the failed-first bound), re-open the R-9 probe, use mailbox space, and until the owner's first PUT_BUNDLE make starts fail with misleading notes or end the version-switch wait early (R-44 (b)). No plaintext, key or forgery. A V1-served file is detectable: it has no `protocol` marker but holds data (a `next_seq` row after any SEND, envelopes or bundles), but nothing checks it. The opposite direction is refused and tested. **Status: OPEN**; the Owner answered no on 2026-12-15 (journal D-410) to the review's question whether V1-to-V2 on one database is meant to be a migration; read here as: a V2 relay is not to take over such a database, in code later as a separate task on the Owner's word. *(Note 2026-12-18, `e7cfabb`: FIXED by PR #358; see "Update 2026-12-18: relay fixes, R-56 and R-58 fixed, R-54 partial".)* | `crates/relay/src/server.rs:451-472` (`mark_v2` then `load`); `crates/relay/src/disk.rs:167-176`, `:191-245`, `:263-267`; `crates/relay/src/protocol.rs:111-114`; `docs/RELAY-DEPLOY.md:120-122`; `crates/mobile-ffi/src/network.rs:542-547`; test of the opposite direction `crates/relay/src/v2_tests.rs:496-510` | `SOURCE_VERIFIED`; not run |
| **R-57** (AS-4) | MEDIUM | **Another app on the phone can crash the messenger through navigation extras on the launcher intent.** `MainActivity` is exported (the launcher) and never reads or cleans its intent; an app with no permission can start it with the Navigation extras `android-support-nav:controller:deepLinkIds` and `…:deepLinkArgs`, so the NavController opens `chat/{peer}` with the attacker's `peer`, and a malformed or missing `peer` throws in `ChatViewModel`'s constructor and ends the process, `BackgroundReceiveService` with it (same process). A valid `peer` of a pinned contact only marks it seen locally. On Android 10 and later the attacking app must be in the foreground (minSdk 26: on 8 and 9 also from the background). No data is exposed and nothing is sent. **Status: OPEN.** *(Note 2026-12-19, `9632749`: fixed by PR #363 (the launch intent is replaced before the navigation library reads it; a missing or malformed key shows an error instead of ending the process), checked in the CI emulator only, not on a phone; see "Update 2026-12-19: R-55 partial, R-61 and R-57 fixed".)* | `android/app/src/main/AndroidManifest.xml:23-31`; `android/.../MainActivity.kt:20-51`; `android/.../ui/navigation/AppNavigation.kt:36-37`, `:64-72`; `android/.../ui/chat/ChatViewModel.kt:126`; `android/.../ui/Hex.kt:6-9`; `android/gradle/libs.versions.toml:8` (Navigation Compose 2.8.2) | the app's side `SOURCE_VERIFIED`; that Navigation 2.8.2 handles these extras from an external intent `INFERRED` (library not in the repository); not run on a device |
| **R-58** (AS-5) | LOW | **Without `--keys` the relay serves V1 on any `--listen` address, with a warning only.** V1 has no TLS and no authentication (FETCH, DELETE, PUT_BUNDLE and SEND act on any key); only a startup line says "development only". A database a V2 relay served is refused without `--keys`; release builds of the app accept only V2. **Status: OPEN**; the Owner answered yes on 2026-12-15 (journal D-410) to the review's question whether V1 should need an explicit flag, in code later as a separate task on the Owner's word; read here as: the relay refuses to start with neither `--keys` nor that flag, and the two Android CI workflows that start a V1 relay (`.github/workflows/android-instrumentation.yml:88`, `.github/workflows/android-two-device-e2e.yml:85`) then pass it. *(Note 2026-12-18, `e7cfabb`: FIXED by PR #359; see "Update 2026-12-18: relay fixes, R-56 and R-58 fixed, R-54 partial".)* | `crates/relay/src/bin/arcium-relay.rs:87-90`, `:104` (the warning); `crates/relay/src/server.rs:457-461` (the V2-database guard), `:600`, `:665-667`, `:815-833`, `:841-902`, `:903-945` (V1 handling) | `SOURCE_VERIFIED` |
| **R-59** (AS-6) | LOW | **Before AUTH a V2 relay reads and decodes frames of up to 1 MiB.** `read_frame` allocates the announced length up to `MAX_FRAME`, and `Request::decode` decodes any operation (copying SEND and PUT_BUNDLE bodies and DELETE lists); `Session::screen` refuses them only afterwards. Before AUTH the app sends only 33-byte GET_BUNDLE and 65-byte AUTH frames. With a 60 s idle timeout per read a trickling client holds about 1 MiB per connection: up to 32 MiB per address and about 1 GiB at the default 1,024 connections. Bounded; no connection string needed. **Status: OPEN.** *(Note 2026-12-19, `784b2f9`: PARTIAL since PR #367: until a valid AUTH the relay keeps at most the first 65 bytes of a frame; after one, which any key of its own can make with the connection string, frames of up to 1 MiB are still read whole; see "Update 2026-12-19: R-59 and R-67 partial, R-60 fixed".)* *(Note 2026-12-24, `139de63`: since PR #399 a V2 connection without a valid AUTH is closed 60 s after its TLS handshake, and one request after a valid AUTH has at most 120 s; a client with a valid AUTH can still trickle one frame after another; status unchanged; see "Update 2026-12-24: relay limits (R-60's remaining item, R-85) and the session handle (R-86)".)* | `crates/relay/src/server.rs:659-665`; `crates/relay/src/protocol.rs:237-251`, `:351-386` | `SOURCE_VERIFIED`; memory figures `INFERRED` |
| **R-60** (AS-7) | LOW | **Relay mailbox-map entries are created by any SEND that passes the size check, even one then refused with FULL, and never removed.** `mailboxes.entry(recipient).or_default()` runs before the duplicate and FULL checks, and no code removes an entry, so memory grows with the number of distinct recipient keys, contrary to the module doc ("cannot exhaust its memory"). Empty mailboxes are not written to disk, so a restart clears them; on V2 the sender needs AUTH (its own keys) and `screen` refuses a SEND from another sender first; tens of millions of requests. **Status: OPEN.** *(Note 2026-12-19, `784b2f9`: FIXED by PR #368: a refused SEND adds no mailbox and an emptied one is removed; the memory a stored envelope costs, which the cap does not count, remains (predates the fix); see "Update 2026-12-19: R-59 and R-67 partial, R-60 fixed".)* *(Note 2026-12-24, `139de63`: since PR #399 the cap counts the memory a stored envelope and its mailbox cost, in the cases measured; status unchanged; see "Update 2026-12-24: relay limits (R-60's remaining item, R-85) and the session handle (R-86)".)* | `crates/relay/src/server.rs:856`, `:845-847` (the size check), `:17-19` (the module doc) | `SOURCE_VERIFIED`; the request count `INFERRED` |
| **R-61** (AS-8) | LOW | **A handshake nothing has authenticated sets a pinned contact's persistent "could not be accepted" warning.** An envelope naming a pinned contact as sender whose handshake `establish_session_responder` rejects with a non-transient error (for example a nonzero flag byte) sets the stored `HANDSHAKE_REFUSED` flag with no authentication and before the per-contact refusal limit; the warning stays until a session with the contact exists, a reset, or the version-3 switch. Only while no session with the contact exists (with a legacy unconfirmed one the refusal is dropped without the flag); it does not block sending. On V2 only the relay's operator can send it (SEND needs AUTH as the sender); on V1 (debug builds) anyone. By contrast `FLAG_CONFLICT` is deliberately not set by a forgeable handshake. **Status: OPEN**; by the Owner's decision of 2026-12-15 (journal D-410), the warning is not to appear for a handshake nothing authenticated, in code later as a separate task. *(Note 2026-12-19, `9632749`: fixed by PR #364: neither place that set the flag sets it any more; a flag an earlier build stored is still shown until cleared; see "Update 2026-12-19: R-55 partial, R-61 and R-57 fixed".)* | `crates/mobile-ffi/src/network/inbox.rs:79-80`, `:75-78` (legacy: dropped), `:274`, `:31-60`; `crates/mobile-ffi/src/handshake.rs:242`; `crates/mobile-ffi/src/network/chat.rs:47-58` (`FLAG_CONFLICT`), `:1358`, `:1372-1373` (cleared by a session), `:541-544` (by a reset), `:121-130` (by the switch); `android/.../ui/chat/ChatScreen.kt:301-302` | `SOURCE_VERIFIED` |
| **R-62** (AS-9) | INFO | **The relay's V2 database marker is checked by equality and overwritten on start.** `mark_v2` writes 2 over any value and `is_v2` is `== Some(2)` (schema 1), so a database whose marker holds any other integer opens as V1 without `--keys`, and a start with `--keys` rewrites a higher marker to 2; a non-integer value fails closed without `--keys` and is overwritten with it. Nothing writes another value today; it becomes LOW if a later build writes another value under schema 1. Whether an older relay build without the marker could open a V2 database is `INFERRED` possible in principle and `NOT_VERIFIED` (that code is not in the shallow clone; the relay is not deployed). **Status: OPEN.** *(Note 2026-12-18, `e7cfabb`: since PR #358 a start with `--keys` reads the marker first: a file with data under another integer is refused, a non-integer fails closed; see "Update 2026-12-18: relay fixes, R-56 and R-58 fixed, R-54 partial".)* | `crates/relay/src/disk.rs:41`, `:133`, `:167-176`, `:179-186`; `crates/relay/src/server.rs:451-462` | `SOURCE_VERIFIED`; the older build `NOT_VERIFIED` |
| **R-63** (AS-10) | INFO | **On the sync loop and the chat screen Kotlin catches only `CoreException`; any other exception from the bridge there ends the process.** A Rust panic reaches Kotlin as UniFFI's `InternalException` (UniFFI 0.28.3; the release profile unwinds), which nothing there catches (start-up and onboarding catch `Exception`); and `ChatViewModel.reload` makes several calls on one messenger object outside `messenger()`'s lock, so a relay change during a reload can make the next call throw `IllegalStateException` (object closed) and crash. No panic reachable from mailbox content was found; `sync_conversations` returns its errors in a report. **Status: OPEN.** | `android/.../messaging/MessengerService.kt:263-267`, `:275-281`, `:286-289`; `android/.../ui/chat/ChatViewModel.kt:158-167`; `android/.../startup/AppStartup.kt:56`, `android/.../ui/onboarding/OnboardingViewModel.kt:37`; `Cargo.toml:31-35` | `SOURCE_VERIFIED`; UniFFI's mapping `INFERRED` (generated code not in the repository) |
| **R-64** (AS-11) | INFO | **The only code that fetches the MXE encryption key trusts the RPC's answer.** Localnet test code only; a production client built the same way would let a malicious RPC read the contact hashes it encrypts. How the real client gets the key is not designed yet. **Status: OPEN.** | `arcium-psi/tests/src/localnet/psi.localnet.ts:462-472`, used at `:276-278` | `SOURCE_VERIFIED`; the consequence for a production client `INFERRED` |
| **R-65** (AS-12) | INFO | **`psi_pack_contact` takes a 32-byte hash, while the circuit compares u64 contact hashes.** The project rule is the u64 contact hash. Moot while the function is the M-3 stub with no caller outside its own unit test (`crates/core-crypto/src/rescue.rs:83-91`); to be fixed with the stub. **Status: OPEN.** | `crates/core-crypto/src/rescue.rs:44-47`, `:83-91`; `arcium-psi/encrypted-ixs/src/lib.rs:31`, `:37` | `SOURCE_VERIFIED` |
| **R-66** (AS-13) | INFO | **A checkpoint refusal after a message authenticates is reported as an authentication failure.** `Checkpoint` and `GenerationExhausted` map to `CoreError::Crypto`, as an AEAD failure does, so a message that authenticates but whose new state `check_state` refuses (`nr > MAX_RESUMABLE_NR`) is deleted as undecryptable. The documented design; reaching it needs a peer that stays about 2^32 positions in one chain while ignoring every receipt; nothing persists, `nr` cannot wrap, the next DH step recovers. Recorded only because the two cases cannot be told apart. **Status: OPEN.** | `crates/mobile-ffi/src/messaging_api.rs:47-50`; `crates/core-crypto/src/ratchet/checkpoint.rs:94-99` | `SOURCE_VERIFIED` |
| **R-67** (AS-14) | LOW | **The app's round has no overall time bound.** Besides its two `sync()` calls, one `sync_conversations` round opens a fresh connection for each contact with no session that has queued texts or a requested restart and is not accept-only, or, with texts queued, is in the version-3 switch wait with no sighting yet, each bounded only by its own limits (a 10 s connection timeout on Android, a 30 s deadline per request): about 70 s direct and about 150 s over Tor. A relay that answers slowly makes the round last about N times that for N such contacts; a network error is recorded and the loop goes on; `PeerBundleUnavailable` only sets a note and is tried again every round. The round budget exists only inside `sync_round`, and the Kotlin caller adds no timeout. This contradicts `docs/NET-MESSAGING.md` section 7 ("a relay that trickles bytes cannot hold a round open"). Delay only, by a party that can refuse service anyway (the relay's operator; on the direct path also an on-path party); the blocked loop also delays work queued between rounds. **Status: OPEN.** *(Note 2026-12-19, `784b2f9`: PARTIAL since PR #370: a `sync_conversations` round has one budget, its first `sync`'s; a start a refusal causes inside a `sync` is still outside it; see "Update 2026-12-19: R-59 and R-67 partial, R-60 fixed".)* *(Note 2026-12-24, `2f92661`: since PR #404 a start a refusal causes inside a `sync` is checked against the budget too; still PARTIAL; see "Update 2026-12-24: other apps' screens and windows (R-87, R-88, R-89), what a contact can make a device spend (R-90), R-67 and R-3 narrowed".)* | `crates/mobile-ffi/src/network/chat.rs:1299-1305`, `:1341-1449` (`:1352`, `:1405-1408`, `:1418-1422`, `:1434`, `:1443`), `:1392`, `:1405`, `:1982-1984`, `:2001`; `crates/mobile-ffi/src/network.rs:537-541`, `:898`, `:922`; `crates/relay/src/client.rs:56`, `:221-227`, `:282-289`, `:318`; `crates/mobile-ffi/src/network/tor.rs:31`, `:35`, `:247`; `android/.../messaging/MessengerService.kt:170-171`, `:286-289`; `android/.../ffi/ArciumCore.kt:307`; `docs/NET-MESSAGING.md:160`, `:1136-1137` | path `SOURCE_VERIFIED`; timings `INFERRED` (not run) |
| **R-68** (AS-15) | LOW | **The relay decides the order of received texts in the history.** A TEXT payload carries no sender sequence number or time; texts are handled in relay order and listed in acceptance order, and `record_incoming` numbers them in that order with this device's clock, the history sorted by that number. So a relay that serves two texts of one sending chain in swapped order makes the history show them swapped, with no sign (both are accepted through skipped keys); each text is still authentic. The authenticated ratchet header carries the chain counter, but nothing uses it for order. The reordering test sorts before comparing, so it does not check order. On V2 the relay's operator; on V1 anyone who reaches the relay. **Status: OPEN — documented**: by the Owner's decision of 2026-12-15 (journal D-410), recorded in `docs/NET-MESSAGING.md` section 8 by the PR that adds this section, with no code change for now. | `crates/mobile-ffi/src/network/wire.rs:31`, `:382`; `crates/mobile-ffi/src/network/mailbox.rs:78-90`; `crates/core-protocol/src/messaging.rs:862`; `crates/mobile-ffi/src/network/inbox.rs:442-449`; `crates/mobile-ffi/src/network/chat.rs:1820`, `:1825`, `:1652`; `docs/RELAY-DEPLOY.md:124-126`; test `replayed_reordered_and_malformed_envelopes_advance_nothing_wrongly` (`crates/mobile-ffi/src/tests/network.rs:262-300`) | `SOURCE_VERIFIED` (acceptance of the reordered texts asserted at `crates/mobile-ffi/src/tests/network.rs:292`; not run) |
| **R-69** (AS-16) | LOW | **Android CI build steps run with a `pull-requests: write` token.** The `build` job of `android-ci.yml` holds `pull-requests: write` for the whole job, its checkout keeps the default credential persistence, and the Rust, UniFFI and Gradle builds run in the same job, so on push to `main`, `workflow_dispatch` and same-repository pull requests third-party build code can read that token; only the PR-comment step needs it (and runs only on pull requests). The token cannot push (`contents: read`). The attacker is a compromised crate, Gradle plugin or Maven dependency. **Status: OPEN.** *(Note 2026-12-19, `f1336e7`: FIXED by PR #374: the `build` job holds `contents: read` only, its checkout does not persist the token, and a job that runs no build code posts the comment; see "Update 2026-12-19: R-69, R-70 and R-74 fixed, R-72 partial".)* | `.github/workflows/android-ci.yml:6-15` (triggers), `:20-22` (permissions), `:24` (checkout), `:50-51`, `:62`, `:67`, `:76` (builds), `:93-112` (the comment step) | configuration `SOURCE_VERIFIED`; the token in `.git/config` and a fork's read-only token `INFERRED` (platform behaviour); whether the token could approve depends on a repository setting not checked |
| **R-70** (AS-17) | LOW | **The UniFFI bindgen helper's transitive dependencies are resolved fresh on every run.** The bridge action pins the direct `uniffi` exactly from the root `Cargo.lock`, then runs `cargo generate-lockfile` and `cargo install --locked` against that fresh lockfile, so every transitive crate floats to its newest compatible release, its build or macro code runs in CI, and the helper writes the Kotlin compiled into the APK; its target directory is cached on pushes to `main`. The root `cargo audit` covers some of these crates only at the root's versions; crates only the helper brings in (for example `clap`) are never audited. A-3.7 describes the scratch crate as outside the root graph, not this gap. **Status: OPEN.** *(Note 2026-12-19, `f1336e7`: FIXED by PR #376: the helper is a tracked package with a tracked lockfile, built `--locked`, its `uniffi` held to the root lockfile's, and its lockfile is audited; see "Update 2026-12-19: R-69, R-70 and R-74 fixed, R-72 partial".)* | `.github/actions/uniffi-android-bridge/action.yml:101-107`, `:126`, `:129`, `:130-132`, `:155`, `:198-209`; `android/app/build.gradle.kts:58`; `.github/workflows/native-artifact-baseline.yml:103-111` | `SOURCE_VERIFIED`; how `uniffi` pins its own sub-crates `INFERRED` |
| **R-71** (AS-18) | LOW | **The `arcium-psi` workspace is not locked or audited.** Only the root `Cargo.lock` is tracked; `arcis`, `arcium-anchor` and `arcium-client` are required as `"0.10.4"` (Cargo reads `>=0.10.4, <0.11`; only `anchor-lang` is exact); CI's `cargo test` steps there run without `--locked`; `cargo audit` reads the root lockfile only. So every CI build of the program and circuit, and the home deploy build, resolves the newest 0.10.x Arcium crates and their Solana/Anchor graph at build time, unscanned. The circuit-hash checks fail if a new `arcis` changes the compiled circuit; nothing catches drift in the program's other dependencies. Whether the `arcium` CLI locks internally is not visible here. A-3.7 notes the ignored lockfile as a scope limit, not as a finding. **Status: OPEN.** *(Note 2026-12-19, `f1336e7`: since PR #376 a second lockfile is tracked and audited, that of the bridge action's uniffi-bindgen helper, so "Only the root `Cargo.lock` is tracked" and "`cargo audit` reads the root lockfile only" no longer hold as written; the `arcium-psi` workspace is still not locked or audited, and the status is unchanged; see "Update 2026-12-19: R-69, R-70 and R-74 fixed, R-72 partial".)* | `.gitignore:5-6`; `arcium-psi/encrypted-ixs/Cargo.toml:7`; `arcium-psi/programs/arcium-psi/Cargo.toml:18`, `:19`, `:24`; `.github/workflows/arcium-ci.yml:130`, `:209`, `:221-254`, `:263`, `:272`, `:351-352` | `SOURCE_VERIFIED`; Cargo's reading of the requirement from its documented rule |
| **R-72** (AS-19) | LOW | **The Gradle wrapper and Gradle dependencies are not verified.** `gradle-wrapper.properties` has no `distributionSha256Sum` (`validateDistributionUrl=true` checks the URL only); no workflow validates the wrapper jar; there is no Gradle dependency verification or locking; `./gradlew` runs in every Android workflow and on developers' machines. A replaced `gradle-wrapper.jar` (a binary a diff review cannot read), distribution or Maven artifact runs unchecked. F-5 and A-3.7 say the Gradle graph is not pinned; the wrapper is not mentioned. **Status: OPEN.** *(Note 2026-12-19, `f1336e7`: PARTIAL since PR #377: the wrapper half is fixed (`distributionSha256Sum` is set, and a required check compares it and the wrapper jar with the checksums Gradle publishes); Gradle dependencies are still not verified or locked; see "Update 2026-12-19: R-69, R-70 and R-74 fixed, R-72 partial".)* | `android/gradle/wrapper/gradle-wrapper.properties:3`, `:5`; `.github/workflows/android-ci.yml:62`, `:67`, `:76`; `.github/workflows/android-build-baseline.yml:43`; `.github/workflows/android-instrumentation.yml:73`, `:119`; `.github/workflows/android-native-bridge.yml:61`; `.github/workflows/android-two-device-e2e.yml:72` | absence of the guards `SOURCE_VERIFIED`; whether the tracked jar matches Gradle's published one `NOT_VERIFIED` (no network) |
| **R-73** (AS-20) | LOW | **The devcontainer setup runs downloads without checksums and falls back to unpinned tool versions.** `postCreateCommand` runs `setup.sh`, which runs the Solana installer fetched with `curl`, downloads `arcup` without a checksum, installs `avm` with no version (and again without `--locked` if that fails), and falls back from `arcium@0.10.4` to an unpinned `arcium`, contrary to `CLAUDE.md` «Версии»; the base image and features use movable tags. Needs a developer to open the devcontainer and an upstream or network compromise. **Status: OPEN.** | `.devcontainer/devcontainer.json:3`, `:6`, `:10`, `:15`; `.devcontainer/setup.sh:19`, `:29`, `:40-43`, `:44-45` | `SOURCE_VERIFIED` |
| **R-74** (AS-21) | LOW | **The action-pin check checks only the form of a pin.** Any lowercase 40-hex SHA with a `# vX.Y.Z` comment passes; nothing ties the SHA to the action's repository or to the tag in the comment. GitHub also resolves `owner/repo@<sha>` for a commit that exists only in a fork (the published "impostor commit" class), so a workflow edit that swaps a pin for fork code under the upstream name passes the `action-pins` job; it needs such a change to pass review. F-5 does not mention fork commits. **Status: OPEN.** *(Note 2026-12-19, `f1336e7`: FIXED by PR #373: every pinned SHA must be the commit of the tag in its comment in the action's own repository, asked of the GitHub API, failing closed; see "Update 2026-12-19: R-69, R-70 and R-74 fixed, R-72 partial".)* | `.github/scripts/check_action_pins.py:34`, `:65-79` | the check `SOURCE_VERIFIED`; the platform behaviour `INFERRED` |
| **R-75** (AS-22) | INFO | **Relay TLS uses X25519 only, and the specification does not state the consequence for metadata.** The server and client providers offer only X25519; `docs/NET-MESSAGING.md` says so, and also says, without qualification, that V2 keeps the network from seeing keys and envelopes. The published "record now, decrypt later" class applies to relay metadata: someone who records a direct V2 session today and can later break X25519 learns who connects, sends and fetches, and to whom; message contents keep their end-to-end layers, and identity public keys are public anyway. `docs/PQ-HANDSHAKE-V2-DESIGN.md` already says version 2 provides nothing about metadata. **Status: OPEN.** | `crates/relay/src/tls.rs:49`, `:90`; `docs/NET-MESSAGING.md:141-142`, `:177`; `docs/PQ-HANDSHAKE-V2-DESIGN.md:46` | configuration `SOURCE_VERIFIED`; that a hybrid group needs another TLS provider `INFERRED` (rustls 0.23.46) |
| **R-76** (AS-23) | INFO | **The phone reserves memory from the relay's item count before checking it.** The response decoder calls `Vec::with_capacity(n)` for a u16 count the relay chooses; the `MAX_FETCH` check comes after decoding. A 3-byte answer makes the phone reserve about 2 MiB before the decode fails; a full frame peaks at a few MiB. Transient and bounded; it breaks only the letter of the checklist rule against allocating from an attacker's length. On V2 only the pinned relay can. **Status: OPEN.** | `crates/relay/src/protocol.rs:429-430`; `crates/mobile-ffi/src/network/mailbox.rs:79` | `SOURCE_VERIFIED` |
| **R-77** (AS-24) | INFO | **A relay host named exactly `onion` goes through Tor as an exit stream.** The bare name `onion` counts as an onion address for the app (Rust and Kotlin) and is sent through Tor, but arti treats a name as an onion address only with the `.onion` suffix, so it opens an exit stream to the hostname `onion`, which most likely fails to resolve. Nothing goes direct, no onion name leaks, and the pinned TLS key blocks impersonation. The specification speaks of `*.onion`. **Status: OPEN.** | `crates/mobile-ffi/src/network/tor.rs:45-49` (test `:292`); `android/.../messaging/RelayRules.kt:71-73`; `crates/relay/src/address.rs:158-168`; `crates/core-transport/src/connector.rs:74-78`; `docs/NET-MESSAGING.md:604` | the app's side `SOURCE_VERIFIED`; arti's rule `INFERRED` |
| **R-78** (AS-25) | INFO | **Section 3a does not state Tor's end-to-end correlation limit.** "The relay does not learn this device's IP" holds against each party alone; someone who sees both the device's side and the relay can link them by timing (a known limit of Tor, not a code bug). The app's rounds follow a rhythm without jitter (4 s on screen, `BACKGROUND_IDLE_DELAY_MS` 30 s in the background), which helps linking over time. Section 8 says timing is not hidden from the relay; neither place states the correlation limit. **Status: OPEN.** | `docs/NET-MESSAGING.md:597-600` (section 3), `:667-669` (section 3a), `:1188-1192` (section 8 at `78e6f0d`); `android/.../messaging/BackgroundRules.kt:50`, `:58`, `:61-62`; `android/.../messaging/MessengerService.kt:245-254`, `:312-313` | `INFERRED` (a property of Tor); the rhythm `SOURCE_VERIFIED` |
| **R-79** (AS-26) | INFO | **The exported `establish_session_initiator` does not check that the handle and the bundle name the same contact.** It looks up the pinned card from the bundle's own identity key and stores the session under the caller's `session_id`, and the durable layer refuses only a handle already taken or a peer that already has a session; so a caller passing contact A's free handle with the bundle of contact B, who has no session yet, gets B's session under A's handle. The network path checks the fetched bundle against A's pinned card; the only Kotlin callers are a pass-through and `MessageRepository`, which checks first and is not the app's messaging path (R-7). Not reachable remotely; no production caller passes mismatched arguments. **Status: OPEN.** | `crates/mobile-ffi/src/lib.rs:430-434`, `:505-506`; `crates/core-protocol/src/messaging.rs:116-117`, `:156-158`; `crates/mobile-ffi/src/network.rs:542-545`; `crates/mobile-ffi/src/network/chat.rs:1987`; `android/.../ffi/ArciumCore.kt:120-121`; `android/.../data/MessageRepository.kt:91-101`, `:155-156`, `:261-271` | `SOURCE_VERIFIED` |
| **R-80** (AS-27) | INFO | **A change to the bridge action alone does not run the two-ABI packaging check.** The `paths` filter of `android-native-bridge.yml` lacks `.github/actions/uniffi-android-bridge/**` (the two emulator workflows have it), so a change limited to the action (for example dropping `arm64-v8a` from `ABI_TARGETS`) runs no check that both ABIs are packaged: the emulator jobs use x86_64 only and the action's own `test -s` checks only the listed ABIs. The next `crates/**` change or a manual run catches it. Already stated in `.claude/skills/engineering-code-review/references/delivery-checklist.md:74-76`. **Status: OPEN.** | `.github/workflows/android-native-bridge.yml:8-22`, `:47-54`, `:63-83`; `.github/workflows/android-instrumentation.yml:31`, `:40`; `.github/workflows/android-two-device-e2e.yml:26`, `:35`; `.github/actions/uniffi-android-bridge/action.yml:62-65`, `:189` | `SOURCE_VERIFIED` |
| **R-81** (AS-28) | INFO | **Two test steps would pass with zero tests, and one test script never runs.** `ts-crypto` and the Android JVM unit tests have no check that tests actually ran, unlike `qc-unit`, the circuit and borsh tests and `arcium-test`; mocha without `--fail-zero` and Gradle do not fail on zero tests. `.github/scripts/test_sdk_license_steps.py` is invoked by no workflow. Today `arcium-psi/tests/src/crypto.test.ts` has 18 `it(` call sites and no `.skip`. **Status: OPEN.** | `.github/workflows/arcium-ci.yml:158-162`, `:184`, `:264`, `:274`, `:371-378`; `.github/workflows/android-ci.yml:60-62`; `.github/scripts/test_sdk_license_steps.py` | `SOURCE_VERIFIED`; the tools' behaviour on zero tests `INFERRED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `78e6f0d`) | Label |
|----|------|-------------------------------|-------|
| **R-43** (the relay's bundle store has no cap and no expiry) | Re-confirmed by the review of #337: a PUT_BUNDLE is checked only for length, bundles are kept by owner key, counted outside `max_total_bytes`, never removed, and loaded whole from `--db` at start. The row is accurate. Status unchanged (**OPEN**). | `crates/relay/src/server.rs:288`, `:290-291` (`total_bytes`: envelopes only), `:815-833`; `crates/relay/src/disk.rs:231-239`; no code in `crates/relay/src` removes a bundle (`grep`) | `SOURCE_VERIFIED` |

Not rows:

- #330 to #335 added tests only (the Owner's testing task, journal D-405, merged on the Owner's word, D-407, on the
  `continuity` branch) and bear on no row. #337 is the review this section records.
- The review's section 5 and its "Third wave: checked, nothing new found" list what was read and found sound; they
  add no row.
- Not established: anything at runtime (no test, fuzzer or device run); library internals not in the repository
  (arti, androidx Navigation, arcium-anchor, `@arcium-hq/client`, rustls); the generated UniFFI bindings; GitHub's
  repository settings; relay builds older than `d6b93cf` (shallow clone).

---

## Update 2026-12-15: PSI query integrity, R-82 and R-83 (`main` @ `96cefa8`)

**Snapshot:** `main` @ `96cefa822f46b36b807dd5d9ebe92d433b92f942`, the merge of PR #339 (the previous section). `git
diff --stat 78e6f0d 96cefa8` names `docs/SECURITY-FINDINGS.md` and `docs/NET-MESSAGING.md` only, so every
`arcium-psi/` anchor read for PR #340 at `78e6f0d` holds here. This section adds two rows for weaknesses of the
contact-discovery program that the Builder chat "Arcium 1.14" reported in chat on 2026-12-15 and that the design in
draft PR #340 (`docs/PSI-QUERY-INTEGRITY-DESIGN.md` at its head `66035d1`, based on `78e6f0d`, not on `main` at
`96cefa8`; there called D1 and D2) confirmed by reading; records the Owner's choice of that design's fix; and adds a
dated note to F-4. Every repository `path:line` below was read at `96cefa8`; the library anchors are copied from PR
#340 (next paragraph). Nothing was run for this section beyond reading, `grep` and `git`.

**Sources other than the code.** The Arcium libraries as published (crates `arcis`, `arcis-compiler`,
`arcis-interpreter`, `arcium-anchor`, `arcium-client`, `arcium-macros` at 0.10.4, 0.16.0 and 0.20.0-rc.2; npm
`@arcium-hq/client` 0.10.4 and 0.20.0-rc.2), read for PR #340, whose section 2 cites package, version and path for each
library fact used below; the library anchors below are copied from there, not re-read for this section. One
fresh-context review of that design (PR #340's body). The Owner's answers of 2026-12-15 to the design's questions:
Р86 а to Р91 а (journal entry D-413 on the `continuity` branch, not in this repository's tree). Р91 а puts D1 and D2
in the tracker, which the Owner's decision of 2026-12-15 on items reported in chat only (journal D-410, item 8) had
left out.

**Runtime evidence.** None. D1 and D2 were not demonstrated; no build, test or computation was run for them.

**Status changes.** New rows R-82 and R-83, both **OPEN**. Exposure today: none known. By the Owner's decision of
2026-12-15 (journal D-410, item 7) the PSI program is not to be deployed anywhere, devnet included, until a separate
fix; its program ID is still a placeholder (F-14); whether any earlier build was ever deployed is `NOT_VERIFIED` (F-3,
limit 6); and the app does not call PSI (1.2 C-12). The severity is the one the rows would have once the program is
deployed. The Owner chose, on 2026-12-15, the fix that PR #340 designs, for F-4, R-82 and R-83 together: the server set
is kept by the program, encrypted to the Arcium cluster, and written only through a circuit called by one operator
wallet, from entries under one operator encryption key with a growing nonce, both fixed in the program (Р86 а; ten
entries, Р87 а); the signer is recorded with the query, no stricter binding (Р88 а); each answer is encrypted under a nonce drawn inside the computation and
each client key is accepted once (Р89 а); on arcium 0.10.4 (Р90 а). The code is a separate task, not started. F-4 gains
a dated note; its status is unchanged. No other row changes.

### New rows

| ID | Sev | Item | Anchor (`main` @ `96cefa8`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-82** (D1 of PR #340) | HIGH once deployed; none known today | **`submit_psi_query` accepts anyone's encrypted list in the server position (role confusion).** Both lists are instruction arguments, checked only for a non-zero key, and packed the same way; the two circuit inputs have the same shape; the Arcium libraries bind an encrypted input to nothing but its X25519 key and nonce, not to a role or a circuit; the answer is encrypted to the first list's key. Every submitted list is public as transaction data. So a list someone else submitted can be used as the second list of another caller's query, and that caller learns which of the numbers it chose are in it. Same root as F-4 (the server set is supplied by the caller). **Status: OPEN.** | `arcium-psi/programs/arcium-psi/src/lib.rs:105-120` (arguments and the only checks), `:127-157` (packing); `arcium-psi/encrypted-ixs/src/lib.rs:30-39` (same shape), `:99` (answer to `client_data.owner`); libraries: `arcis-compiler 0.10.4 src/utils/crypto/rescue_cipher.rs:58-85` (key derivation: no role), `arcium-anchor 0.10.4 src/arg_match_param.rs:66-101` (argument check by kind only) | `SOURCE_VERIFIED` for each step; the end-to-end behaviour and the publicity of transaction data `INFERRED`; not run |
| **R-83** (D2 of PR #340) | HIGH once deployed; none known today | **An answer's keystream can be reused, because the program accepts the same first input again (nonce reuse through replay).** The answer is encrypted under the first input's key with that input's nonce + 1, in counter mode without an authentication tag; the program keeps no record of keys or nonces used by `submit_psi_query` (only the legacy `submit_query` checks a nonce, a per-wallet increasing counter, `:73-74`; the MPC path has no such check); the second list is the caller's choice; answers are public as callback data. So a resubmission of a user's first list yields a second answer under the same keystream, with content its submitter can predict, which exposes the user's real answer and lets the resubmitter compare the user's contacts against lists of its choice. The user's client cannot prevent it with a fresh key and nonce. **Status: OPEN.** | `arcium-psi/programs/arcium-psi/src/lib.rs:93-178` (no record), `:253-297` (`SubmitPsiQuery`: no user state), `:73-74` (the legacy nonce check); `arcium-psi/encrypted-ixs/src/lib.rs:99`; `arcium-psi/tests/src/client.ts:82-97` (`resultNonceFor`: + 1), `:125-128` (the check); `arcium-psi/tests/src/localnet/psi.localnet.ts:501-549` (the localnet test reads answers from the callback instruction's data); libraries: `arcis-interpreter 0.10.4 src/mock-library/cipher.rs:26-33` (`from_arcis`: nonce + 1), `arcis-compiler 0.10.4 src/utils/crypto/rescue_cipher.rs:94-148` (counter mode) | each code and library step `SOURCE_VERIFIED`; that the submitter can predict the second answer (from the circuit's logic, `arcium-psi/encrypted-ixs/src/lib.rs:78-99`), the publicity of answers as callback data, and the end-to-end behaviour `INFERRED`; whether the Arcium on-chain program refuses a replayed input `NOT_VERIFIED` (its source is not in the packages read; its IDL's `queue_computation` has no field for it); not run |

Not rows:

- PR #340's notes N1 (a future client must use one fresh key per query) and N2 (the transaction-size margin) are design
  inputs, not weaknesses of code on `main`. Its note N3 (F-3's row says six mock-MPC tests; `encrypted-ixs/src/lib.rs`
  has five `#[test]` functions) is left for a later update.
  *(Note 2026-12-17, `e37c4c2`: taken up: the circuit's test binary runs six, the five written and `circuits::tests::generated_test_psi_intersect`, so F-3's number stands; see "Update 2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count".)*
- Not established: anything at runtime; the on-chain Arcium program and node software beyond the published client
  libraries and IDL; arcium 0.20, which was a release candidate (0.20.0-rc.2) when read.

## Update 2026-12-17: ProVerif re-run, R-84 (`main` @ `0db50bf`)

**Snapshot:** `main` @ `0db50bf87e84184415a281f2be97f6905e1845d7`, the merge of PR #344. This section records one
thing: what the ProVerif re-run of PR #344 showed about finding N7 of `docs/PQ-HANDSHAKE-V2-DESIGN.md` (section 9),
as one new row, R-84, and a dated note where the 2026-12-09 section says the models were not re-run. It is not a
reconciliation: the other PRs merged after the previous section's snapshot `96cefa8` (#341, which added that section;
#336, #338, #340, #342, #343) were not read for it.
Every `path:line` below was read at `0db50bf`. Nothing was run for this section beyond reading, `grep` and `git`.

**Sources other than the code.** The "Re-run" sections of `docs/pq-handshake-v2-proverif/README.md` and
`docs/pq-rekey-v3-models/README.md` (PR #344): the Builder chat "Arcium 1.16" ran the 27 and the 10 `.pv` files
again with ProVerif 2.05 on 2026-12-15 and 2026-12-16. The Owner's decision Р92 а of 2026-12-16, to record the
`s_fs.pv` result as a new result (journal entry D-422 on the `continuity` branch, not in this repository's tree), and
the Owner's instruction of 2026-12-17 to record it here, the severity being the Builder's proposal. PR #345 (open
when this was written) rewrites the design's item N7 by the same results; this section cites the design as it
stands at `0db50bf` and does not rely on that PR.

**Runtime evidence.** That re-run only, `RUNTIME_VERIFIED` by that chat and restated here from the README, not run
again: `s_fs.pv` and `s_hndl.pv` each finished with `RESULT not attacker_p1(secretI[]) is false.` and
`RESULT not attacker_p1(secretR[]) is true.`; the research chat's runs of both had not finished (`RESULTS.txt` has no
line for them). The tool's raw output, with the attack it printed, is not in the repository: the README gives the
`RESULT` lines and the Builder's reading of the attack. These are results in a symbolic model with perfect
primitives, and the models are of the design, not of the code.

**What else the re-run showed** (no row): every `RESULT` line that the two `RESULTS.txt` files record came out
again, so the 2026-12-09 section's "The models' results were not re-run here" no longer holds. Seven files of the
version-2 set still give no result within an hour each, among them the full-shape form of "the responder accepts
only a session the initiator started" (`a_q2.pv`). `n_ctrl.pv`, a control, finished and broke nothing.

**Status changes.** New row R-84, **OPEN**. It opens the limit that R-40's "Limits of the fix" names (N7); R-40 stays
FIXED. No other row changes.

### New rows

| ID | Sev | Item | Anchor (`main` @ `0db50bf`) | Label |
|----|-----|------|-----------------------------|-------|
| **R-84** (N7 of `docs/PQ-HANDSHAKE-V2-DESIGN.md`, with what the re-run adds) | LOW (this file's estimate; the design does not rate N7) | **With a pinned card whose signing key is not the contact's, every text the user sends to that contact before the session is confirmed can be read later: with a quantum computer, or, without one, after a theft of the contact's identity secret.** A device that has pinned a card with the contact's X25519 key and someone else's Ed25519 key accepts a prekey bundle signed by that someone: the bundle's two identity keys equal the pinned card and its signature verifies under the pinned key. The bundle's signed prekey, one-time prekey and PQ prekey can then all be the attacker's. The device stores the session and sends its handshake and its texts under the root key it derives. No confirmed session results (`a_q3.pv`) and the texts cannot be read then (`m1_base.pv`). They can be read later by whoever made the bundle and kept the traffic: (a) with a quantum computer, which the design stated as an inference and ProVerif now reports (`s_hndl.pv`: every classical secret published later, not the PQ seed); (b) new, without one, once the contact's X25519 identity secret is stolen (`s_fs.pv`: the identity and signing secrets of both sides published later, no prekey or ephemeral secret). With prekeys of the attacker's own in the bundle, three of the root key's four X25519 terms and the KEM secret come from the attacker's secrets, and the fourth is the device's ephemeral key with the contact's identity key (in the attack ProVerif printed, the bundle's two X25519 prekeys are the contact's identity key itself, and every term can be computed from that one secret). So for these texts the handshake gives no forward secrecy against that attacker. **Bounds:** only what the user sends while that session is unconfirmed. That is not a fixed number of texts: this build holds no session before confirmation and sends every pending text of an unconfirmed session, the contact never confirms this one, and a relay that drops the handshake or the contact's refusal, which need (2) already supposes, keeps it unconfirmed until the user gives the session up. The contact's own data stays secret in both files, and with genuine cards pinned both sides' data stays secret under the same later publications (`l_fs.pv`, `l_hndl.pv`). **It needs all of:** (1) the wrong card pinned; (2) the attacker's bundle handed to the device in place of the contact's, which takes the relay (its operator, or whoever holds its TLS key), because a production connection is pinned to the relay's key and a bundle is stored only from a connection authenticated as its owner (a development relay without keys, which only debug builds accept, has no authentication); (3) later, a quantum computer or the contact's identity secret. **Why LOW:** comparing fingerprints prevents (1): the fingerprint is a hash of the whole card, the application pins a card only after the user marks the fingerprints as matching (it cannot check that they were compared), and while the genuine card is pinned, until the user deletes the contact, a card with another signing key is refused. A card has no signature and nothing else that ties its two keys together, so whoever can do (1) can replace both keys instead (any key publishes a bundle for itself), and then holds the sessions the user starts with that card and reads them at once, without (2) or (3): this route gives that attacker less, and later. And the contact never accepts the session (`a_q3.pv`), so no conversation results and nothing the contact writes is exposed. **Status: OPEN.** The design calls it a condition (a card has to be verified whole) and proposes no change; no fix is designed, and no Owner decision to accept it is recorded. *(Note 2026-12-17, `952d4de`: the Owner accepted it later the same day (Р94 в: no hold before confirmation; journal D-428); status **ACCEPTED**, see "Update 2026-12-17: R-84 accepted by the Owner".)* The application speaks version 3, whose first contact is version 2's with its own version bytes and labels (`docs/PQ-REKEY-V3-DESIGN.md`, section 4.1; `crates/mobile-ffi/src/handshake.rs:37`); the code anchors are the path version 3 uses. | `crates/mobile-ffi/src/lib.rs:430-434` (the card is looked up by the bundle's X25519 key, its signing key compared), `:457` (`x3dh_initiate_for`); `crates/mobile-ffi/src/network/outbox.rs:146-185` (an unconfirmed session: the handshake, then every pending text; the hold `:174`, `:184`), `docs/NET-MESSAGING.md:17-20` (no session is held in this build); `crates/core-crypto/src/x3dh_v2.rs:565-590` (`x3dh_initiate_for`: both keys against the pinned card `:574-578`, the signature `:579`, the four terms `:584-587`, encapsulation to the bundle's PQ prekey `:590`); `crates/mobile-ffi/src/contacts.rs:19`, `:52-65` (a card: a version byte and two keys), `:85-90` (the fingerprint hashes the whole card), `:139-143` (another card for a pinned X25519 key refused); `android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/AddContactViewModel.kt:34-35`, `:101` (pinned only after the user's confirmation), `:105` (the application's only call that pins a card); `docs/NET-MESSAGING.md:143-144` (PUT_BUNDLE needs AUTH for the owner), `:44-45` (TLS to the relay's pinned key), `:49-52` (the development relay: no TLS, no authentication, debug builds only); `crates/mobile-ffi/src/network/chat.rs:1245-1255` (`delete_contact` removes the card); `docs/pq-handshake-v2-proverif/s_fs.pv:71`, `s_hndl.pv:41`, `:57`, `:71` (what each publishes in phase 1), `README.md` ("Re-run"; the `Results` table for `a_q3.pv`, `m1_base.pv`, `l_fs.pv`, `l_hndl.pv`); `docs/PQ-HANDSHAKE-V2-DESIGN.md:497-508` (N7 as it stands) | `RUNTIME_VERIFIED` (the two results, in the symbolic model, by the run of PR #344; also `a_q3.pv`, `m1_base.pv` (its first query), `l_fs.pv`, `l_hndl.pv`, as `RESULTS.txt` records and that run repeated); `SOURCE_VERIFIED` (the code's checks, the card, the fingerprint, the refusal, what an unconfirmed session sends); `INFERRED`: that the printed attack is this card and needs the contact's identity secret alone (the Builder's reading of the attack in the tool's output, which is not in the repository; the fresh-context check of this section read that output and agrees; `s_fs.pv` publishes four secrets), that the code behaves as the model (no test pins such a card on an initiator), need (2) (read in `docs/NET-MESSAGING.md`, not in the relay's code), and the comparison with a card whose keys are both replaced *(Note 2026-12-17, `e37c4c2`: "no test pins such a card on an initiator" no longer holds: since PR #351 two tests in `crates/mobile-ffi/src/tests/pinned_card.rs` pin it; see "Update 2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count".)* |

Not rows:

- The other results of the re-run change no row: they repeat what was recorded, or are controls.
- Not established: anything on a device or against the code; the models stop at the first contact (the README's
  "What these models do not show").

---

## Update 2026-12-17: R-84 accepted by the Owner (`main` @ `952d4de`)

**Snapshot:** `main` @ `952d4de7967596ac6e3484bb3dbcd9645af773bc`, the merge of PR #347 (head `b594b53`, parents
`c195997` and `b594b53`), on the Owner's message «Мерж 347» (journal D-429). This section records one thing: the
Owner's decision on R-84. It is not a reconciliation. Between the previous section's snapshot `0db50bf` and this one
only documentation changed (PRs #345, #346 and #347; `git diff --stat 0db50bf 952d4de` names five files, all under
`docs/`), so the code anchors of the R-84 row stand as written. Each `path:line` below was read at `952d4de`. Nothing
was run for this section beyond reading, `grep` and `git`.

**The Owner's decision.** `docs/PRE-CONFIRMATION-DESIGN.md` (PR #347) set out, as a way to narrow R-84 (`:12-15`), a
hold of every new session until the contact confirms it, in two variants, and the option of not building it. Its
question Р94 (section 10, `:681-697`) asked which. On 2026-12-17, in the Builder chat "Arcium 1.18", the Owner answered
«Р94 в»: no hold, and R-84 accepted as a known limitation, to be recorded in this file by a separate PR (the answer is
recorded in the design at `:19-24` and `:659-660`, and in journal entry D-428 on the `continuity` branch, not in this
repository's tree). The Owner ordered this section the same day in that chat, after the merge (to be recorded in
journal entry D-430).

**Status change.** R-84: OPEN → **ACCEPTED**. Its severity stays LOW (this file's estimate). No other row changes.

| ID | Status at `952d4de` | Evidence | Label |
|----|---------------------|----------|-------|
| **R-84** | **ACCEPTED** (was OPEN); LOW | The Owner's answer «Р94 в» of 2026-12-17: no hold before confirmation, R-84 accepted as a known limitation (`docs/PRE-CONFIRMATION-DESIGN.md:19-24`, `:659-660`, the option at `:691-697`; journal D-428) | `SOURCE_VERIFIED` (the decision as the design and the journal record it) |

**What is accepted.** The residual as the R-84 row states it, with its three needs and its bounds: with a pinned card
whose signing key is not the contact's, what the user sends to that contact before the session is confirmed can be read
later by whoever made the bundle and kept the traffic, with a quantum computer or after a theft of the contact's
identity secret. No code changed and no fix is planned. This build still holds no session before confirmation:
`ArciumCore::hold` returns at once in a build that knows one version (`crates/mobile-ffi/src/messaging_api.rs:264-268`;
`BUILD_VERSIONS`, `crates/mobile-ffi/src/version_floor.rs:50-53`; `held`, `:215-217`), so the outbox's hold filter
(`crates/mobile-ffi/src/network/outbox.rs:174`, `:184`) lets every pending message of an unconfirmed session through
(`SOURCE_VERIFIED` at `952d4de`). The protection stays the one the row names: comparing fingerprints before a card is
pinned, and the refusal of a card with another signing key while the genuine card is pinned.

**What the decision rests on** (the design's analysis, its section 5, `:539-561`; the Builder's, not the Owner's text):

- Whoever can get the wrong signing key pinned can replace both keys of the card instead and read every session at
  once, without the relay and without a later theft (the R-84 row, "Why LOW"). A hold does nothing against that: the
  session is confirmed (section 4.4, `:493-497`). So the hold would remove the slower and weaker of two routes open to
  the same attacker.
- The hold's price would be paid by every user at every new session (first contact, after each reset, after a refusal,
  after the switch to version 3). The design measured it in a test harness, with code that is not committed (section
  4.2, `:442-475`; `RUNTIME_VERIFIED` by that chat in a disposable copy, restated here and not run again): the first
  text needs one more round of each phone before it is shown (sender 1 + receiver 1 rounds now, 2 + 2 with either
  variant), later texts are unchanged, and when the sender closes the app before the contact has answered, the text
  stays on the sender's phone until the sender's next round, where today the contact receives it alone. These are
  rounds of a harness, not times on a phone.
- The hold would also not protect a session still held when the secret is stolen or a quantum computer is at hand: the
  attacker could forge the contact's confirmation and receive the held texts (section 4.4, `:498-505`; `INFERRED`, and
  `NOT_VERIFIED` by ProVerif, whose run for it did not finish).

**When to look at it again** (the design's condition, `INFERRED`; section 5, `:553-558`, and the weak point of Р94 в,
`:691-697`): if a contact's X25519 key is one day checked by a route that does not cover the signing key (a key
directory, for example), that check would catch a card with both keys replaced but not R-84's card, which keeps the
contact's X25519 key. R-84 would then be the main route left, and the hold should be considered again.

**What this section does not change or establish.**

- The hold stays in the code for what it was written for, a session started below the build's own version
  (`docs/PQ-VERSION-FLOOR-DESIGN.md`, section 5, from `:280`), and stays inert in this build. A test pins that a
  session at the build's own version is not held (`a_session_at_the_own_version_is_not_held`,
  `crates/mobile-ffi/src/tests/version_floor.rs:706`).
- Nothing new about R-84 itself: its evidence is the R-84 row's, in a symbolic model and by reading; nothing was tried
  on a device or against the code.
- The design's other topic, the message dead end, and the correction it proposes to R-13's preconditions are not
  recorded here: by the design's section 8 (`:636-639`), that tracker change comes in a separate tracker PR after the
  fix's code. *(Note 2026-12-17, `e37c4c2`: recorded since; see "Update 2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count".)*

### Notes on rows above

| ID | Note | Evidence (`main` @ `952d4de`) | Label |
|----|------|-------------------------------|-------|
| **R-84** | Dated note added to the row (status ACCEPTED, this section). One anchor of the row has moved since its snapshot: PR #345 rewrote item N7 of `docs/PQ-HANDSHAKE-V2-DESIGN.md`, which the row cites at `:497-508` "as it stands"; the row's text is not changed. | `docs/PQ-HANDSHAKE-V2-DESIGN.md:497-587` (item N7 at `952d4de`) | `SOURCE_VERIFIED` |

---

## Update 2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count (`main` @ `e37c4c2`)

**Snapshot:** `main` @ `e37c4c237c2fd4bd2123ceac0c50a5e061289ae0`, the merge of PR #349 (parents `3d643b6` and
`8c93c70`), on the Owner's message «Принимаю три пункта проверки. Мерж 349» (journal D-438). This section records
three things: what PR #349 changes for R-13, with R-13's preconditions corrected; that R-84's "no test pins such a
card" no longer holds since PR #351; and a check of the test count in F-3's row. It is not a reconciliation: the
other PRs merged after the previous section's snapshot `952d4de` (#348, which added that section; #350 and #352,
tests only) were not read for it. Every `path:line` below was read at `e37c4c2`. Nothing was run for this section
beyond reading, `grep`, `git` and reading two CI job logs.

**Sources other than the code.** `docs/PRE-CONFIRMATION-DESIGN.md` (PR #347), section 3, which traced the dead end, and
its option D1, which PR #349 builds on the Owner's word (journal D-432, not in this repository's tree). The review of
PR #349 in the Reliability System ("Arcium 2", report `workspace/reviews/PR-349-8c93c70.md` in the private
`reliability-system` repository, not read here beyond the review chat's own summary): verdict NEEDS_DISCUSSION, no code
defect, three points for the Owner; the Owner accepted all three with the merge (journal D-437, D-438).

**Runtime evidence.** Restated from PR #349's description, by the Builder chat "Arcium 1.20", not run again: on
`477c0ff` (before the fix) all ten dead-end seeds of the long test end `A: AwaitingPeerSession`, `B: Established`;
at `8c93c70`, whose tree equals `e37c4c2`'s (`git diff --quiet`), all ten and four more that a run of the long test by the Builder chat "Arcium 1.19" found (32369, 32700,
34186, 37530; journal D-433) pass, `cargo test --workspace --locked` passes (mobile-ffi: `test result: ok. 470
passed; 0 failed; 3 ignored`), and a 2.5-hour run of the long test from seed 30000 ends
`SOAK DONE 9767 scenarios (400 steps each) in 9002 s; 0 failed, 0 hung, 0 panics off the scenarios' threads`, with
677 conflicts resolved during it. The long test is a model of two phones and a relay on one machine, not phones.

**Status changes.** R-13: **PARTIAL — narrowed** (was PARTIAL — a way out by a reset (option B)); its severity stays
HIGH, as its first row ("Update 2026-11-14", `main` @ `de328a1`) gives it. R-84 and F-3: status unchanged; R-84's evidence noted. No other row changes. Dated notes were added to R-13's option A row of
2026-11-14 and its row of 2026-11-19, to R-84's row, to note N3 in "Update 2026-12-15: PSI query integrity, R-82 and R-83", and to the item of "Update 2026-12-17: R-84
accepted by the Owner" that left this correction for a later PR.

| ID | Status at `e37c4c2` | Evidence | Label |
|----|---------------------|----------|-------|
| **R-13** (a false conflict dead-ends the conversation) | **PARTIAL — narrowed.** **Preconditions corrected:** the dead end of a resolved conflict needs no replay and no attacker. Ordinary timing (a message waits for the other device's next round), a reset on the contact's side and the user resolving the conflict reach it: the resolving device waits for the contact's session, while the contact accepts the handshake of the session the device gave up and holds it, established, and no text is read. The option A row of 2026-11-14 ("a dead end then also needs the contact to have given that session up, its messages withheld until the resolve …") and the row of 2026-11-19 ("Remains: a replayed genuine handshake …") tied it to a replay; a replay stays one way to raise a false conflict, not the only way to this dead end. **Narrowed by PR #349 (option D1, the withdrawal notice), which ends the case section 3 of the design traced:** when the device resolves, it records a withdrawal owed to the contact in the transaction that sets the wait, and while it waits and holds no session, its rounds send the contact a notice before they read the mailbox, on the retransmission schedule (the wait between sends doubles, up to 5 minutes): a `HANDSHAKE_REFUSAL_V1` envelope with reason 5, tagged with the same key as a refusal, naming the given-up handshake. The contact acts on it only if its session with the device is a responder session made from exactly that handshake: it gives that session up as a reset does and starts again, and the device accepts the new session. **Remains** (as `docs/NET-MESSAGING.md` section 8 states them): two given-up sessions held crosswise (the device accepts a late copy of a session the contact gave up by a reset, the contact accepts the device's given-up handshake, and the notice does not reach the contact meanwhile; both then show the session established and no text is read, and the notice is no longer owed); a relay that withholds the notice for good (the dead end stays as before the fix); a contact on a build without the notice (it drops reason 5); also a dead end reached before the resolving device ran a build with the notice (no withdrawal was recorded). The way out of each of these dead ends stays a reset on either device, or deleting the contact on both devices. Also, a notice the relay held back and delivers just before the new handshake of a reset on the resolving device can still make the contact start a session of its own: a conflict, which the users resolve again. **Cost, accepted by the Owner with the merge:** the notice repeats while the device waits, also to a contact on an old build or one that deleted this device, and the relay reads reason 5 in the clear, so it learns that the sender gave up a session with the recipient, and when. *(Note 2026-12-25, `73edde3`: since PR #408 a reset within ten minutes of the same contact's earlier restart or withdrawal takes effect late and can end in a conflict; still PARTIAL; see "Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96)".)* | resolve: `crates/mobile-ffi/src/network/chat.rs:1162` (`resolve_session_conflict`), the record with the wait `:1189`, crash point `:1191`; the record `withdrawal_key` `:138` (namespace `:123`); sending only while waiting `withdrawal_to_send` `:1753-1758`; deleted once this device holds a session the contact authenticated a message on `:1423-1427`; deleted with the contact `:1298`; the receiver `accept_withdrawal` `:1536`. `crates/mobile-ffi/src/network/refusals.rs:172` (`send_withdrawals`), `:197` (no notice while a session is held), `:233` (`take_withdrawal`), `:245` (its checks), `:279` (reason 5 goes there and only there); `crates/mobile-ffi/src/network.rs:951` (sent before the mailbox); `crates/mobile-ffi/src/handshake.rs:342`, `:371` (reason 5); `crates/mobile-ffi/src/lib.rs:821` (`accepted_handshake_is`), `:937` (`make_withdrawal_notice`), `:948` (`seal_refusal`, shared with the refusal). Tests `tests::dead_end::*` (15; among them `the_dead_end_of_seed_2729_ends_with_both_established` `crates/mobile-ffi/src/tests/dead_end.rs:211`, `five_dead_end_seeds_pass` `:235`, `a_forged_notice_changes_nothing` `:442`, `a_withdrawal_and_a_refusal_cannot_pass_for_each_other` `:496`, `a_build_that_drops_the_notice_stays_in_the_dead_end_until_a_reset` `:587`, `process_death_at_each_new_step_repeats_safely` `:678`, and the residual `two_given_up_sessions_held_crosswise_still_need_a_reset` `:367`). Specification: `docs/NET-MESSAGING.md:1128` (section 6, "Withdrawal notice (reason 5)"), `:1669-1676` (section 8, the dead end and what ends it), `:1677-1697` (what it does not end), `:1698-1701` (what the relay learns), `:1830-1841` (section 10). Cause traced: `docs/PRE-CONFIRMATION-DESIGN.md:209-289`. Symbolic model of the notice: `docs/withdrawal-notice-proverif/`. | `SOURCE_VERIFIED` (the code paths); `RUNTIME_VERIFIED` (the tests and the long test, by PR #349's runs, restated); the corrected preconditions `RUNTIME_VERIFIED` in the long test only, by the design's traces (`docs/PRE-CONFIRMATION-DESIGN.md:228-288`; seed 2729's six events with no duplicate and no replay, `:281-285`), restated; the ten seeds on `477c0ff` show the dead end reached (PR #349's runs, restated); the residuals: that the specification states them `SOURCE_VERIFIED` (`docs/NET-MESSAGING.md:1677-1697`), that the code behaves so `INFERRED`, except the crosswise case and the old build as its test models it, each pinned by a test (`dead_end.rs:367`, `:587`; `RUNTIME_VERIFIED` by PR #349's runs, restated); behaviour on phones `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `e37c4c2`) | Label |
|----|------|-------------------------------|-------|
| **R-84** | The parenthesis of the row's `INFERRED` item "that the code behaves as the model (no test pins such a card on an initiator)" no longer holds: since PR #351 three tests cover it, two pin such a card on an initiator (`:234`, `:321`) and one shows it refused while the genuine card is pinned (`:282`). For what these tests assert, the code behaving as the model is now `RUNTIME_VERIFIED`; the rest of that item beyond what the tests assert, and the row's other `INFERRED` entries (the printed attack, need (2), the comparison with a card whose keys are both replaced), stay `INFERRED`. A device that pinned a card with the contact's X25519 key and another signing key accepts a bundle signed by that key whose prekeys are all the signer's, stores the session and encrypts texts under it; the real contact cannot answer the handshake (`StaleSignedPrekey`); with the contact's X25519 identity secret, the signer's device reads the texts (need (3) by route (b), the theft). With the genuine card pinned, the other card is refused (`ContactIdentityChanged`), the genuine card stays, and the other bundle makes no session (`PeerIdentityMismatch`). Through the network layer and a test relay, the device's round sends the handshake, the session's first message and every pending text, and the session stays `AwaitingPeer`. Not covered by them: need (2) (the test relay has no keys, so publishing under the contact's key needs no authentication there; a production relay requires it; and the test's attacker device holds the contact's X25519 secret from the start (`:332-342`), which would pass a production relay's authentication, so the test does not separate (2) from the theft), need (3) by route (a), a quantum computer, and anything on a device. Status unchanged (**ACCEPTED**, LOW). Dated note added to the row. | `crates/mobile-ffi/src/tests/pinned_card.rs:234` (`r84_a_card_with_another_signing_key_accepts_its_bundle_and_the_texts_are_read_after_a_theft`), `:282` (`r84_with_the_genuine_card_pinned_the_other_card_and_its_bundle_are_refused`), `:321` (`r84_over_a_relay_the_device_sends_every_pending_text_and_after_a_theft_they_are_read`); the attacker as one device `:186-204`, the bundle's signature from public values only `:206-223` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the three tests passed in `cargo test --workspace --locked` at `8c93c70`, tree equal to `e37c4c2`, by the Builder chat "Arcium 1.20", for what they assert; that run's log names them, PR #349's description gives only the counts) |
| **F-3** | The row says the compiled circuit "passes 6 tests"; PR #340's note N3, left for a later update by "Update 2026-12-15: PSI query integrity, R-82 and R-83", observed that the source has five `#[test]` functions. Both hold: the circuit's test binary runs six tests, the five written ones and `circuits::tests::generated_test_psi_intersect`, which is not in the source (that the `#[encrypted]` module generates it is `INFERRED` from its name; the `arcis` macro's source was not read). The CI logs show it at the row's snapshot `ed5737c` (the merge of PR #118) and now. `arcium-psi/encrypted-ixs/` is the same at `ed5737c` and `e37c4c2` (`git diff --stat` empty). The row's number stands and is not changed; no dated note was added to it, one was added to N3. | `arcium-psi/encrypted-ixs/src/lib.rs:180`, `:196`, `:207`, `:221`, `:244` (the five `#[test]`), `:13`, `:69` (`#[encrypted]`, `#[instruction]`); Arcium CI run 37400401705, job `arcium-build` (id 112066081669) on `ed5737c`: `running 6 tests`, `test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 68.68s`; check run `arcium-build` (id 154399334575) on `8c93c70` (run on the PR's merge ref `a630152`, the same tree): `running 6 tests`, `test circuits::tests::generated_test_psi_intersect ... ok`, `test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.51s` | `RUNTIME_VERIFIED` (the two CI logs); `SOURCE_VERIFIED` (the five functions) |

**What this section does not change or establish.**

- No new row: the relay's view of a resolved conflict and the notice's repetition are recorded under R-13 as the cost
  the Owner accepted, and in `docs/NET-MESSAGING.md` sections 6 and 8. Nor for the notice's key-compromise
  impersonation (`docs/NET-MESSAGING.md:1369-1373`): whoever holds a device's identity secret can forge a notice to it
  that ends a responder session it holds, as it already can a refusal or a reset.
- R-13's other anchors in earlier rows are not re-read here; the rows keep the snapshots they cite.
- Nothing about phones: what was run (the notice's tests, two residuals' tests, R-84's tests) ran in test harnesses
  only; the other residuals were not run.

---

## Update 2026-12-18: relay fixes, R-56 and R-58 fixed, R-54 partial (`main` @ `e7cfabb`)

**Snapshot:** `main` @ `e7cfabb484c2b890583402b82c990666e19268ce`, the merge of PR #360 (parents `fbf8de0` and
`b7e4444`). This section records what three merged PRs change for R-56, R-58 and R-54, the three tasks the Owner gave
the Builder chat "Arcium 1.22" on 2026-12-18 (journal D-443): #358 (R-56, merged as `488e0a9`, parents `2703529` and
`c9bb18f`), #359 (R-58, merged as `fbf8de0`, parents `488e0a9` and `410dce2`) and #360 (R-54, on the Owner's answer
«Р99 а» to the options for R-54, merged as `e7cfabb`). `git diff --name-only 2703529 e7cfabb` names these PRs' 11
files only. It is not a reconciliation: the other PRs merged after the previous section's snapshot `e37c4c2` (#353,
which added that section; #354 to #357, documents and tests) were not read for it. Every `path:line` below was read at
`e7cfabb`. Nothing was run for this section beyond reading, `grep`, `git`, and reading through the GitHub REST API the
check runs of the PRs' heads and the log of one failed job.

**Sources other than the code.** The three PRs' descriptions. Each PR was checked at its first head (`51c85a2`,
`94b966c`, `c74fbd3`) by a separate fresh-context agent (model Opus, read-only) that ran mutations of its own: #358
and #359 APPROVE; #360 REQUEST CHANGES for tests and wording only ("The code logic itself needs no change"), its
findings applied in `bd09f30` before the merge except one NIT, which #360's description records. No agent read the
later commits (`c9bb18f`, `9ac5c07`, `bd09f30`, and the merges of `main` into #359 and #360). The Owner's words: the
three tasks and the flag in the two Android workflows (journal D-443), «Р99 а» and «Мерж 358», «Мерж 359», «Мерж 360»
(journal D-444, D-445; the journal is on the `continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PRs' descriptions, by the Builder chat "Arcium 1.22", not run again: `cargo
test --workspace --locked` with every result line `test result: ok` and 0 failed, on the head each description reports
(#358 at `c9bb18f` and #360 at `b7e4444`, their final heads, `b7e4444`'s tree equal to `e7cfabb`'s; #359 at `9ac5c07`,
before the update from `main` that made its final head `410dce2`): relay `96 passed` at `c9bb18f`; the binary's tests
`4 passed` at `9ac5c07`; at `b7e4444` relay `test result: ok. 101 passed; 0 failed; 2 ignored`, the binary's tests `4
passed`, mobile-ffi `486 passed`. `cargo clippy --workspace --locked -- -D warnings` without a warning. Each fix
broken on purpose by hand, and a new test failing for each such change (#358: 7, #359: 5, #360: 9). The fresh check of
#360 also timed the sweep once (release build, in its sandbox, temporary tests since removed): 117 ms through
1,000,000 envelopes in 1,000,000 mailboxes none of which had expired, 679 ms when all had, 28 ms through 1,000,000
empty mailboxes, and `delete_rows` of 500,000 rows 412 ms, the database's write-ahead log growing to about the
database's size.

Check runs, read through the GitHub REST API for this section (`filter=all`): on `c9bb18f` 9 of 9 `success`; on
`410dce2` 11 runs, `two-devices` failed once and its re-run succeeded, so the latest 10 are all `success` (the failed
run's cause, from its job log, job 155336050572, and as journal D-444 records it: Gradle's dependency download, HTTP
429 from `repo.maven.apache.org`); on `b7e4444` 9 of 9 `success`. The `connected-tests` and `two-devices` jobs start
their V1 relay with `--insecure-dev-only`. All of this ran on Linux (the relay's tests over loopback, the timings
in-process, the Android jobs in emulators in CI); no relay is deployed.

**Status changes.** R-56: **FIXED** (was OPEN). R-58: **FIXED** (was OPEN). R-54: **PARTIAL** (was OPEN); its severity
stays MEDIUM, as its row gives it. R-62: status unchanged (OPEN, INFO); part of its description no longer holds. R-28
and R-60: notes only, their descriptions still hold. Dated notes were added to the rows of R-54, R-56, R-58 and R-62
in "Update 2026-12-15: attack-surface review, R-54 … R-81".

| ID | Status at `e7cfabb` | Evidence | Label |
|----|---------------------|----------|-------|
| **R-56** (a V2 relay started on a database a V1 relay served serves the unauthenticated V1 rows) | **FIXED** (was OPEN), PR #358. A relay started with keys refuses a file that holds an envelope, a bundle or the `next_seq` row (which the first accepted SEND leaves, and which stays when every envelope is gone) and has no V2 mark: the start fails with `InvalidInput` and "this database was served by a relay without keys (V1: nothing in it was authenticated), and a relay with keys does not take it over: start with a new database file". The check comes before the mark is written and before anything is loaded, so no row of a refused file is changed. A file that holds nothing, or one with the mark, is taken as before; the opposite direction is unchanged; the database layout is unchanged. **Remaining items (limits of the fix):** a file a relay with keys of an earlier build already took over carries the mark and is not detected; a V1 and a V2 process on one file at once could both pass their checks before either writes (check and mark are not one transaction, as in the opposite direction; one process per file is the documented deployment); a file written by a build of `fad921b25e` (PR #180: V2 serving before the mark existed) holds data without the mark and is now refused. | `crates/relay/src/server.rs:508-523` (the check and its comment), before `mark_v2` `:524` and `load` `:531`; `crates/relay/src/disk.rs:188-202` (`holds_data`); tests `crates/relay/src/v2_tests.rs:518` (`a_v2_relay_refuses_a_database_a_v1_relay_stored_in`: an envelope, a bundle, an envelope deleted since; the file's rows as they were: no V2 mark, no envelope dropped), `:572` (`a_v2_relay_takes_a_database_that_holds_nothing_and_keeps_it`), `crates/relay/src/disk.rs:410` (`holds_data_sees_each_kind_of_stored_row`); the opposite direction `crates/relay/src/v2_tests.rs:499`; `docs/RELAY-DEPLOY.md:110-117` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #358's runs, restated); the remaining items `INFERRED`; a deployed relay `NOT_VERIFIED` (none is deployed) |
| **R-58** (without `--keys` the relay serves V1 on any `--listen` address, with a warning only) | **FIXED** (was OPEN), PR #359, as the Owner's answer of 2026-12-15 reads it. The binary `arcium-relay` starts only with `--keys FILE` (V2) or with the new flag `--insecure-dev-only` (V1: no TLS, no authentication); with neither, or with both, it prints why and exits with status 2 before it reads a key file, binds the port or opens a database. The two Android CI workflows that start a V1 relay pass the flag, and nothing else in them changed (the Owner's word). **Remaining items (limits of the fix):** the library function `relay::server::serve`, with which tests start a V1 relay (in `crates/relay` and in `crates/mobile-ffi/src/tests/`), is not guarded: the Owner's task required that starting the relay from tests through the library must not break (journal D-443), and the library was left unchanged; with the flag the binary still serves V1 on any `--listen` address, with only the start line "development only"; the debug builds' Settings text still says "arcium-relay without --keys" (app code, not changed). | `crates/relay/src/bin/arcium-relay.rs:42` (the flag), `:59`, `:86-106` (the refusal), before `RelayKeys::read` `:108` and `bind` `:113`; `:134` (the V1 start line); `crates/relay/src/server.rs:454` (`serve`); tests `crates/relay/tests/binary.rs:94`, `:114`, `:130`, `:158` (each runs the built binary); `.github/workflows/android-instrumentation.yml:88`, `.github/workflows/android-two-device-e2e.yml:85`; `docs/RELAY-DEPLOY.md:69-72`, `docs/NET-MESSAGING.md:49-52`, `android/README.md:89-94`; `android/app/src/main/kotlin/com/arcium/messenger/ui/settings/SettingsScreen.kt:134` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the binary's tests by #359's runs, restated, and the two Android jobs' check runs on `410dce2`); a deployed relay `NOT_VERIFIED` (none is deployed) |
| **R-54** (one client can fill the relay-wide envelope cap, and it stays full past the TTL) | **PARTIAL** (was OPEN), PR #360, on the Owner's answer «Р99 а»; severity MEDIUM, unchanged. **Fixed: "it stays full past the TTL".** When a SEND to a mailbox that is not full would pass `max_total_bytes`, the relay first drops the expired envelopes of every mailbox, from memory and in one transaction from the database, then checks the cap again; it does so at most once a minute (`SWEEP_INTERVAL`), also when it finds nothing expired. So envelopes for keys nobody reads hold the cap at most about a minute past their 7 days, without an operator restart. No request, answer or database layout changed. **Not fixed:** a client with keys it made itself can still fill the cap, so that every SEND of new bytes that would pass the cap is refused with FULL (unless expiry in that recipient's own mailbox frees room) until its envelopes are 7 days old, and fill it again; denial of service stays a stated non-goal. **New cost:** the sweep holds the relay's one state lock (R-28) while it walks every mailbox, R-60's entries included, and deletes, in one transaction, every envelope expired by then; every request that reaches the relay's state waits meanwhile (on V2, all but AUTH and refused requests). It was timed once (see "Runtime evidence"); the fresh check's linear extrapolation to a 1 GiB cap of 37-byte envelopes, about 3.4 s a minute while the cap is full and about 44 s once at expiry (about 20 s in memory and 24 s on disk), is `INFERRED`. `docs/NET-MESSAGING.md` section 3 and `docs/RELAY-DEPLOY.md` section 8 state it. | `crates/relay/src/server.rs:330-367` (`sweep_expired`), `:371` (`SWEEP_INTERVAL`), `:300` (`last_sweep`), `:944-950` (the call, before the FULL check `:951-955`), `:16-23` (module doc); `crates/relay/src/disk.rs:344-361` (`delete_rows`), `:211` (`load` deletes expired rows in one statement); tests `crates/relay/src/server.rs:1762` (`at_the_cap_expired_envelopes_of_every_mailbox_are_dropped`), `:1823` (`the_sweep_runs_at_most_once_per_interval`), `:1862` (`a_sweep_that_finds_nothing_expired_still_uses_the_interval`), `crates/relay/src/lib.rs:114` (`expired_envelopes_nobody_reads_free_the_relay_wide_cap`, over TCP with a database and a restart), `crates/relay/src/disk.rs:523` (`delete_rows_deletes_exactly_the_named_rows`); `docs/NET-MESSAGING.md:220-235` (the state lock), `:417-430` (Retention), `:1723-1724` (the non-goal), `:2012` (section 9); `docs/RELAY-DEPLOY.md:132-141` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #360's runs, restated; the timing by the fresh check, one run, restated); the extrapolation `INFERRED`; a deployed relay `NOT_VERIFIED` (none is deployed) |

### Notes on rows above

| ID | Note | Evidence (`main` @ `e7cfabb`) | Label |
|----|------|-------------------------------|-------|
| **R-62** | Part of the row no longer holds since PR #358: a start with `--keys` now reads the marker before it writes it. A marker that holds another integer is still rewritten to 2 when the file holds nothing, and the start is refused by R-56's check when the file holds data; a marker that is not an integer now fails closed with `--keys` too (it was overwritten). Without `--keys` the binary now also needs `--insecure-dev-only` (R-58); with that flag, a file whose marker holds another integer opens as V1 as before. Status unchanged (OPEN, INFO). Dated note added to the row. | `crates/relay/src/server.rs:515-524`; `crates/relay/src/disk.rs:167-186` (`mark_v2`, `is_v2`: `Option<i64>`, `== Some(2)`) | `SOURCE_VERIFIED`; the non-integer case not run |
| **R-28** | The sweep of R-54 is a new holder of the relay's one state lock: at most once a minute, and only when a SEND to a mailbox that is not full would pass the relay-wide cap; its time grows with the envelopes stored and the mailboxes sent to since the relay started. A bystander's request latency can show when a sweep ran, and so that the cap was reached (`INFERRED`, #360's fresh check). Status unchanged (PARTIAL). | `crates/relay/src/server.rs:330-371`, `:944-950`; `docs/NET-MESSAGING.md:229-235` | `SOURCE_VERIFIED`; the timing `RUNTIME_VERIFIED` once by #360's fresh check, restated; the latency signal `INFERRED` |
| **R-60** | The sweep of R-54 walks R-60's never-removed mailbox entries too, under the lock (28 ms per 1,000,000 empty entries in the fresh check's release-build timing, restated). It removes no entry. Status unchanged (OPEN). | `crates/relay/src/server.rs:351-356` | `SOURCE_VERIFIED`; the timing `RUNTIME_VERIFIED` once, restated |

**What this section does not change or establish.**

- No new row: the sweep's lock time is recorded under R-54 as a cost and under R-28 as a note.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite.
- Nothing about a deployed relay or a phone: none is deployed, and every run above was on Linux over loopback or in
  an Android emulator in CI.

---

## Update 2026-12-19: R-55 partial, R-61 and R-57 fixed (`main` @ `9632749`)

**Snapshot:** `main` @ `96327497f525b04ffcfb62c81c9b7851995a077e`, the merge of PR #365 (parents `fd3bea1` and
`bdee451`). This section records what three merged PRs change for R-55, R-61 and R-57, tasks the Owner gave the
Builder chat "Arcium 1.23" (journal D-448): #362 (R-55, merged as `8e523a9`, parents `976114c` and `ce00ca0`), #364 (R-61, merged as `df69115`,
parents `8e523a9` and `830300e`) and #363 (R-57, merged as `fd3bea1`, parents `df69115` and `c3f1436`). #365 (the
debug builds' Settings text now names `--insecure-dev-only`, one of the remaining items R-58's row lists) merged
after them and is not recorded here: the Owner named R-55, R-57 and R-61 for this update. `git diff --name-only
976114c 9632749` names these four PRs' 20 files only. It is not a reconciliation: the one other PR merged after the
previous section's snapshot `e7cfabb` (#361, `976114c`, which added that section) was not read for it. Every
`path:line` below was read at `9632749`. Nothing was run for this section beyond reading, `grep`, `git`, and reading
the check runs of the PRs' heads through the GitHub REST API.

**Sources other than the code.** The three PRs' descriptions. Each PR was checked by a separate fresh-context agent
(model Opus) given its diff and the review skills. For #362 and #364 the agent also ran the tests and mutations of
its own: #362 APPROVE; #364 REQUEST CHANGES (tests, comments and docs), applied in `3359785`. #363's agent read the
code and the CI results: one blocking item (its launch test failed on CI), fixed in `2904f9a`, and nits, applied in
`42229cd`. Each found no change of protocol behaviour. By the Builder's record (journal D-448, D-449), the agents
read the first heads (`75117a6`, `f844a1b`, `db405b8`) and none read the later commits (`ce00ca0`, `3359785`,
`2904f9a`, `42229cd`) or the merges of `main` into #364 and #363. The Owner's words: the tasks (journal D-448), «Мерж 362», «Мерж 364», «Мерж
363», «Мерж 365» and this update (journal D-449; the journal is on the `continuity` branch, not in this repository's
tree).

**Runtime evidence.** Restated from the PRs' descriptions, by the Builder chat "Arcium 1.23", not run again:

- `cargo test --workspace --locked` with every result line `test result: ok` and 0 failed, on #362's final head
  `ce00ca0` (mobile-ffi `489 passed; 0 failed; 3 ignored`) and on #364's `3359785` (mobile-ffi `488 passed; 0 failed;
  3 ignored`); `cargo clippy --workspace --locked -- -D warnings` without a warning on both.
- Each fix broken on purpose by hand, a new test failing for it: #362, `NotDelivered` dropped from the check, all
  three new tests fail; #364, each of the two writes put back, a new or changed assertion fails; #363, three test-only
  branches whose instrumentation ran on CI (`workflow_dispatch`): the intent cleaning removed (run 50423377528), the
  old key parse put back (run 50423379782), and the code of `main` with the new tests (run 50423381990), each failing.
- The harm of R-55 seen before the fix: with #362's tests on the code of `976114c`, all three failed at "a text
  marked NotDelivered was sent", and in the reset case the contact received the text.
- The harm of R-57 seen before the fix: in run 50422371475 (the first version of #363's tests, at `db405b8`, with the
  extras and the data in one launch intent, against the code of `main`) the instrumentation ended in "Process
  crashed", `java.lang.NumberFormatException: For input string: "zz"` from `ChatViewModel.<init>`, reached through
  `androidx.navigation.compose.NavHost`; run 50423381990 (the final tests on the code of `main`) crashed the same
  way. Both launches were started by the test instrumentation with an intent built as another app would send it.
- A one-hour soak on the merge of `75117a6` and `f844a1b` (its code equal to `df69115`'s, and so to #364's final head
  `830300e`'s, apart from tests, comments and docs): `SOAK DONE 1831 scenarios (400 steps each) in 3603 s; 0 failed, 0 hung,
  0 panics off the scenarios' threads`. Its crash points do not include `{stage}_after_mark`, the R-55 window.

Check runs, read through the GitHub REST API for this section: on #362's final head `ce00ca0` 9 of 9 `success`; on #364's `3359785` and on its final head `830300e` (its merge with `main`, whose `core-rust` job ran the workspace's tests on the code of R-55 and R-61 together) 9 of 9 each; on #363's `42229cd` and on its final head `c3f1436` 9 of 9 each, `connected-tests` (the instrumentation) among them; on #365's final head `bdee451`, whose tree is `9632749`'s, 9 of 9. All of this ran on Linux (the Rust tests over
loopback; the Android instrumentation in an emulator in CI: x86_64, Android 11, API 30; `PeerKeyTest` as a JVM unit
test, no emulator); nothing ran on a phone.

**Status changes.** R-55: **PARTIAL** (was OPEN); its severity stays MEDIUM, as its row gives it. R-61: **FIXED**
(was OPEN). R-57: **FIXED** (was OPEN). R-46: status unchanged (OPEN, LOW); two of its three writes are gone, and a fourth of the same pattern is
noted. Dated
notes were added to the rows of R-55, R-57 and R-61 in "Update 2026-12-15: attack-surface review, R-54 … R-81" and to
the row of R-46 in "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48".

`android/...` below stands for `android/app/src/main/kotlin/com/arcium/messenger/`.

| ID | Status at `9632749` | Evidence | Label |
|----|------------------|----------|-------|
| **R-55** (a crash inside `reset_session` sends texts the history already shows `NotDelivered`) | **PARTIAL** (was OPEN), PR #362; severity MEDIUM, unchanged. **Fixed: the sending.** Before sending each text, `publish_pending` reads its history entry and abandons, instead of sending, a text whose entry reads `NotDelivered`, as it already did for `Cancelled` (R-15); the check is renamed `given_up_text`. So after a process death between the marks and the abandoning of `retire_session_texts` (crash point `{stage}_after_mark`), the next round sends none of the marked texts and abandons them: no copy of a marked text leaves this device after the death. This holds for every stage that uses that function: a reset, a conflict resolution, the restart after a refusal, the contact's restart and its withdrawal. The row's inferred reading that the pattern was harmless for `resolve_after_mark` and `refusal_after_mark` was only half right: before the fix those texts were sent again, though the contact did not show them (`RUNTIME_VERIFIED`, #362's tests on the old code). **Not fixed: a cut reset or resolution is not completed by a round.** After a death in `reset_session` or `resolve_session_conflict` the session stays, and for a reset no restart is requested, until the call is repeated (on Android, the user's tap); so the row's "the reset the user asked for has not happened" still holds until the user resets again. The other three stages complete in the next round, which sends the outbox first and then handles again the message that started the step, still on the relay (the refusal, the contact's first message under a new handshake, its withdrawal notice): for the refusal `RUNTIME_VERIFIED` (#362's test, restated), for the contact's restart and withdrawal `INFERRED`. A text sent before the marks may still have reached the contact while it reads `NotDelivered` here, as for any given-up text (documented). A round already past the check on another thread may still send once (as for `Cancelled`, R-15). No message, envelope or stored record changed. *(Note 2026-12-29, `53c2ee2`: since PR #426 the next round of `sync_conversations` completes most cut resets that left this device's own unconfirmed session with its first message abandoned; no round completes any other cut reset or a cut resolution; exceptions and details in "Update 2026-12-29: a reset cut off by a process death (R-99 fixed, R-55 narrowed)".)* | `crates/mobile-ffi/src/network/outbox.rs:185-195` (the check in `publish_pending`); `crates/mobile-ffi/src/network/chat.rs:1943-1968` (`given_up_text`), `:1563` (`retire_session_texts`), `:1580-1598` (the marks), `:1602` (the crash point), `:1603-1605` (the abandoning); callers `:1247-1249` (reset), `:1195` (resolve) and `:680` (refusal, both through `retire_unconfirmed_session` `:1507-1508`), `:1524` (restart), `:1547` (withdrawn); the round's order `crates/mobile-ffi/src/network.rs:946` (`publish_pending`) before the mailbox `:961-969`; tests `crates/mobile-ffi/src/tests/restart.rs:888` (`a_reset_killed_after_its_marks_never_sends_a_marked_text`), `crates/mobile-ffi/src/tests/delivery_consistency.rs:197` (`a_resolution_killed_after_its_marks_never_sends_the_marked_text`), `crates/mobile-ffi/src/tests/first_contact.rs:788` (`a_restart_killed_after_its_marks_never_sends_the_marked_text`), each a death at the crash point, then a round without repeating the call, a send log (`crates/mobile-ffi/src/tests/net_harness.rs:319`) showing no copy sent; R-15's test still pinned, `crates/mobile-ffi/src/tests/network_crash.rs:583`; `docs/NET-MESSAGING.md:1962-1985` (section 10), `:1757` (the `NotDelivered` row) | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #362's runs and CI, restated); the stages `restart` and `withdrawn` without a test of their own `INFERRED`; a phone `NOT_VERIFIED` |
| **R-61** (a handshake nothing has authenticated sets a pinned contact's persistent "could not be accepted" warning) | **FIXED** (was OPEN), PR #364, as the Owner's decision of 2026-12-15 (journal D-410) reads: no warning for a handshake nothing authenticated. Neither place that set the stored `HANDSHAKE_REFUSED` flag sets it any more: the refusal of `establish_session_responder` with no session held, and a first message whose recorded handshake can no longer be answered (its prekeys rotated or consumed). The constant is gone; `set_flag` is now used only for a conflict, set after `beside_authenticates`. Unchanged: whether and with which reason a refusal is sent to the contact, the round's `dropped` count and its `handshake refused: …` error. **Remaining items (limits of the fix):** a flag an earlier build stored is still read and shown until a round runs while a session with the contact exists, a reset, deleting the contact, or the switch to version 3 (on a store not yet switched); for a refusal without a reason (a contact build sending a nonzero flag or reserved byte; no such build exists) the banner was the responder's only lasting sign, and now only the per-round line on the contacts screen remains (`INFERRED`); the version notes remain the one stored text an unauthenticated handshake can change: for a handshake of another version, and for a refusal of reason 4 (`refuse_handshake`, reached from the responder's refusal), outside R-61 (the first: tracker G1; the second: the R-46 note below). | `crates/mobile-ffi/src/network/inbox.rs:79-92` (the responder's refusal: refused, counted, reported, nothing stored except the version note for a refusal of reason 4, `crates/mobile-ffi/src/network/refusals.rs:93-95`), `:272-288` (a handshake that can no longer be answered: counted, reported, nothing stored, no refusal queued), `:228` (`set_flag`, a conflict only); `crates/mobile-ffi/src/network/chat.rs:75` (`FLAG_HANDSHAKE_REFUSED` still defined), `:908` (shown), `:566-570` (cleared by a reset), `:1416` (by a round with a session), `:1286`, `:1297` (`delete_contact` removes the record), `:145-154` (by the switch); `docs/NET-MESSAGING.md:1002-1004`; tests `crates/mobile-ffi/src/tests/false_conflict.rs:613` (`a_refused_handshake_leaves_no_stored_warning`: a forged handshake two ways, no flag, refusals unchanged), `:664` (`a_refusal_flag_an_earlier_build_stored_is_cleared_by_a_reset`), `crates/mobile-ffi/src/tests/spk_rotation.rs:197`, `:265`, `crates/mobile-ffi/src/tests/first_contact.rs:94` (`offline_recipient`), `:120`; `docs/NET-MESSAGING.md:990-1004` (section 6), `:1298` (section 7, two instances) | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #364's runs and CI, restated); the user's loss `INFERRED` |
| **R-57** (another app on the phone can crash the messenger through navigation extras on the launcher intent) | **FIXED** (was OPEN), PR #363; not checked on a phone. Two layers. `MainActivity.onCreate` replaces its intent with the launcher's own (action `MAIN`, category `LAUNCHER`, no data, no extras) before `super.onCreate`, so the navigation library never sees another app's extras or data; it runs on every creation. `ChatViewModel` reads the key with the new strict `peerKeyOrNull` (exactly 64 hex digits); without a key the screen shows an error, reads and sends nothing, and every action that would call the messenger returns at once. Nothing the app itself sends is dropped (no app code reads the intent; the notification's intent is `MAIN` + `LAUNCHER` with no data or extras). The row's inferred reading that Navigation 2.8.2 acts on these fields from another app's launch is now `RUNTIME_VERIFIED` on the emulator, for a launch intent built as another app would send it and started by the test instrumentation (runs 50422371475 and 50423381990, the crash through `NavHost`); which of the two fields (the extras or the data) caused that crash first is not separated. **Remaining items (limits of the fix):** only the CI emulator ran it (x86_64, API 30): other Android versions, vendors' builds and the background launch Android 8 and 9 still allow (minSdk 26) were not run; components libraries add to the merged manifest were not listed; a later intent reaches `onNewIntent`, which is not overridden, so no app code reads it (`SOURCE_VERIFIED`; that neither the navigation library nor androidx.activity reads it is `INFERRED`, the libraries not being in the repository), and a future `handleDeepLink` there would reopen R-57 (said in the comment); the chat screen without a key keeps its buttons visible (they do nothing). | `android/.../MainActivity.kt:24-36` (the cleaning and its comment), `:72-75` (`launcherIntent`); `android/.../ui/Hex.kt:19-23` (`peerKeyOrNull`); `android/.../ui/chat/ChatViewModel.kt:41` (`NO_CONTACT_ERROR`), `:137` (the key read), `:160-161` (no key: the error), the guards `:172`, `:214`, `:246`, `:267`, `:279`, `:300`; `android/app/src/main/AndroidManifest.xml:23-31` (exported); `android/.../messaging/BackgroundReceiveService.kt:220-225` (the notification's intent); tests `android/app/src/androidTest/kotlin/com/arcium/messenger/ui/ForeignLaunchInstrumentationTest.kt:67` (`foreignNavigationFieldsAreDroppedAndTheAppStaysUp`: the extras, then the data, each as another app would start it), `:118` (`aChatScreenGivenNoKeyShowsAnErrorInsteadOfEndingTheProcess`), `android/app/src/test/kotlin/com/arcium/messenger/ui/PeerKeyTest.kt:17`, `:24` | the app's side `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` on the CI emulator (#363's instrumentation runs, restated); a phone `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `9632749`) | Label |
|----|------|----------------------------|-------|
| **R-46** | PR #364 removed two of the row's three writes: the two `set_flag(…, HANDSHAKE_REFUSED)?` calls (the row's `inbox.rs:80` and `:276`). For a handshake that can no longer be answered, a chat record that cannot be decoded no longer ends the pass: nothing reads or writes it there. The `set_note(…)?` for a handshake of another version remains, as the row describes it. The row does not list a fourth write of the same pattern, added after its snapshot (commit `e310b82`): the responder's refusal calls `refuse_handshake(…)?`, which for a refusal of reason 4 (the contact's stored version floor above this build's version) writes `set_note(…, NOTE_PEER_NEWER_RESPONDER)?`, and `set_note` decodes the record first; so for that refusal an undecodable record still ends the pass, in the round that queues the refusal (one round per process start, as for the row's `set_note`; `INFERRED`). No test covers the remaining two writes. Status unchanged (OPEN, LOW). | `crates/mobile-ffi/src/network/inbox.rs:272-288` (no chat write), `:106-108` (`set_note`, remaining), `:88` (`refuse_handshake`); `crates/mobile-ffi/src/network/refusals.rs:93-95` (the fourth write); `crates/mobile-ffi/src/network/chat.rs:1723` (`Meta::decode(&m)?`) | `SOURCE_VERIFIED`; the damaged-record case not run |

**What this section does not change or establish.**

- No new row.
- `docs/NET-MESSAGING.md:1978-1983` says "That round does not complete the step that was cut"; for the restart after a
  refusal, the contact's restart and its withdrawal, that round does complete it when it handles their message again
  (R-55 above). The document is not changed here.
- #365 (R-58's Settings-text item) is merged but not recorded; R-58's row is unchanged.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite (R-1's
  2026-11-12 row, which names the `HANDSHAKE_REFUSED` flag, included).
- Nothing about a phone: every run above was on Linux or in an Android emulator in CI.

---

## Update 2026-12-19: R-59 and R-67 partial, R-60 fixed (`main` @ `784b2f9`)

**Snapshot:** `main` @ `784b2f9ec03bb9df3c02408e5e902d7750113db4`, the merge of PR #371 (parents `9ffe4ea` and `3558183`).
This section records what three merged PRs change for R-59, R-60 and R-67, tasks the Owner gave the Builder chat "Arcium 1.24" (journal
D-451): #367 (R-59, merged as `c6ff9e6`, parents `67b7ed2` and `cae16b3`), #368 (R-60, merged as `a7164a8`, parents
`c6ff9e6` and `23ea83f`) and #370 (R-67, merged as `4a86963`, parents `a7164a8` and `36b4d6b`). #369 (documents:
the sentence of `docs/NET-MESSAGING.md` section 10 that the previous section's last list names, and the doc comment of
`sync_conversations`) and #371 (tests only) merged after them and are not recorded here: the Owner named R-59, R-60
and R-67 for this update. `git diff --name-only 67b7ed2 784b2f9` names these five PRs' 14 files only. It
is not a reconciliation: the one other PR merged after the previous section's snapshot `9632749` (#366, `67b7ed2`, which
added that section) was not read for it. Every `path:line` below was read at `784b2f9`. Nothing was run for this section beyond reading,
`grep`, `git`, and reading the check runs of the PRs' heads through the GitHub REST API.

**Sources other than the code.** The three PRs' descriptions. Each PR was checked by a separate fresh-context agent
(model Opus) given its diff and the review skills, which ran tests and mutations of its own: #367 APPROVE on its final
head `cae16b3` (after follow-ups for an untested close and wording); #368 APPROVE at `865d42e` with two test gaps and
wording, fixed in `9d444a1`, which it re-read: APPROVE; #370 REQUEST CHANGES at `c634fcd` (docs claiming more than
held, three weak tests; no code defect), fixed in `c91d992`, which it re-read: APPROVE. Each found no change of
protocol behaviour. No agent read #368's `a0fecf7` (a move of its new tests within the tests module, so that it and
#367 merge without a conflict; the same lines, checked by script) or the merges of `main` into #368 (`23ea83f`) and
#370 (`36b4d6b`). The Owner's words: the tasks (journal D-451), «Мерж 367», «Мерж 368», «Мерж 370», «Мерж 369»,
«Мерж 371» and this update (journal D-452; the journal is on the `continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PRs' descriptions and, for the soak, journal D-451, by the Builder chat
"Arcium 1.24", not run again:

- `cargo test --workspace --locked` with every result line `test result: ok` and 0 failed: #367 at `cae16b3` (relay
  `109 passed; 0 failed; 2 ignored`, mobile-ffi `492 passed; 0 failed; 3 ignored`); #368 at `9d444a1` (relay `103
  passed`, mobile-ffi `491 passed`; `a0fecf7` has the same program code, relay `103 passed` there); #370 at `c91d992`
  (mobile-ffi `498 passed; 0 failed; 3 ignored`, relay `101 passed`). `cargo clippy --workspace --locked -- -D
  warnings` without a warning on each.
- Each fix broken on purpose, a new test failing for it: #367, 12 mutants caught and one not (Mn below); #368, 10
  caught and one equivalent (N1: an entry created before the checks is removed again by the expiry step before
  anything reads it); #370, 10 caught.
- A one-hour soak on a local merge of `cae16b3`, `9d444a1` and `c91d992` (`ab720f8`, not pushed; its program code is
  that of the three fixes together), `SOAK_FROM=60000 SOAK_MINUTES=60 SOAK_THREADS=4`, release build: `SOAK DONE 3326
  scenarios (400 steps each) in 3604 s; 0 failed, 0 hung, 0 panics off the scenarios' threads`.

Check runs, read through the GitHub REST API for this section: on #367's head `cae16b3` 9 of 9 `success`; on #368's `a0fecf7` and on its final head `23ea83f` (its merge with `main`, whose `core-rust` job ran the workspace's tests on the code of R-59 and R-60 together) 9 of 9 each; on #370's `c91d992` 10 runs, `two-devices` failed once and its re-run succeeded, so the latest 9 are all `success` (the failed run's cause, as journal D-451 records it: Gradle's dependency download, HTTP 429 from Maven Central), and on its final head `36b4d6b` (its merge with `main`: the code of the three fixes together) 9 of 9; on #371's final head `3558183`, whose tree is `784b2f9`'s, 9 of 9. All of this ran on Linux (the Rust tests
over loopback; the Android jobs in an emulator in CI); no relay is deployed, and nothing ran on a phone.

**Status changes.** R-59: **PARTIAL** (was OPEN); its severity stays LOW. R-60: **FIXED** (was OPEN). R-67:
**PARTIAL** (was OPEN); its severity stays LOW. R-54 and R-28: notes only, their status unchanged. Dated notes were
added to the rows of R-59, R-60 and R-67 in "Update 2026-12-15: attack-surface review, R-54 … R-81".

| ID | Status at `784b2f9` | Evidence | Label |
|----|------------------|----------|-------|
| **R-59** (before AUTH a V2 relay reads and decodes frames of up to 1 MiB) | **PARTIAL** (was OPEN), PR #367; severity LOW, unchanged. **Fixed: before a valid AUTH.** Until a V2 connection holds a valid AUTH (none yet, or a refused one), the relay keeps at most the first 65 bytes of a request frame (`PRE_AUTH_FRAME`, the length of AUTH: operation byte 1, owner 32, tag 32; GET_BUNDLE, the only other request answered then, is 33). The rest of a longer frame is read through a fixed 4 KiB buffer and dropped, and the frame gets the answer it got when the relay decoded it whole: UNAUTHORIZED for a PUT_BUNDLE, a SEND and a well-formed DELETE, BAD_REQUEST otherwise (pinned against `Request::decode` and `Session::screen` for every operation, bytes 0 to 8 and 255, and several lengths); the next request is read where it starts. A frame announcing more than `MAX_FRAME` (1 MiB) still closes the connection unanswered. After a valid AUTH, and on V1, every frame is read whole, as before. The client, every wire format and every answer are unchanged; the app sends nothing longer than 65 bytes before its AUTH, and its first contact and its largest text work over V2 with the limit (test). **Not fixed: after a valid AUTH.** AUTH accepts any X25519 key that is not low-order and has its top bit clear (R-54), so anyone who holds the relay's connection string, which carries the auth public key a valid tag needs, can still make the relay hold frames of up to 1 MiB, with the row's figures (up to 32 connections per address, 1,024 in all). The row's "no connection string needed" no longer holds. The tests bound the size of one read, not the bytes the relay keeps (a change that kept the dropped bytes would pass them: mutant Mn). Memory per connection was not measured. | `crates/relay/src/server.rs:751` (`PRE_AUTH_FRAME`), `:754` (`DROPPED_AT_A_TIME`), `:757-763` (`Frame`), `:772-798` (`read_unauthenticated`), `:810-822` (`refuse_unread`), `:831-866` (`requests`: the reader chosen at `:839-842`), `:896` (`screen`), `:71-78` (module doc); `crates/relay/src/protocol.rs:237` (`read_frame`, used after AUTH and on V1); `crates/relay/src/auth.rs:1-25` (what a valid tag needs), `:112-114` (the top bit); tests `crates/relay/src/server.rs:2263` (`the_frame_limit_before_auth_is_the_length_of_auth`), `:2278` (`without_a_valid_auth_a_long_frame_is_refused_unread`), `:2323` (`a_frame_announcing_more_than_max_frame_closes_the_connection`: no AUTH, a refused AUTH, a valid AUTH, V1), `:2365` (`a_frame_refused_unread_gets_the_answer_it_got_when_read_whole`), `:2412` (`after_a_valid_auth_long_frames_are_read_whole_and_handled`), `:2452` (`a_v1_connection_reads_every_frame_whole`), `crates/relay/src/v2_tests.rs:200` (`long_frames_before_auth_are_refused_and_the_connection_goes_on`, over TLS), `crates/relay/src/lib.rs:55` (`a_v1_relay_takes_long_frames_from_a_fresh_connection`), `crates/mobile-ffi/src/tests/relay_v2.rs:89` (`the_app_works_with_the_frame_limit_before_auth`); `docs/NET-MESSAGING.md:144-155` (section 3), the section 9 row | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #367's runs and CI, restated); memory per connection `NOT_VERIFIED` (not measured); a deployed relay `NOT_VERIFIED` (none is deployed) |
| **R-60** (relay mailbox-map entries are created by any SEND that passes the size check, even one then refused with FULL, and never removed) | **FIXED** (was OPEN), PR #368. A mailbox exists in the relay's memory only while it holds an envelope. A SEND reads the recipient's mailbox without creating it, and adds it only after the envelope is committed (with `--db`) and stored, so a SEND refused as too large, by the mailbox or relay-wide cap or for want of a sequence number, or one whose commit fails, adds none. A mailbox whose last envelope goes is removed: by expiry when it is next sent to or fetched from, by DELETE and by the relay-wide sweep (R-54). So there are at most as many mailboxes as envelopes stored, not as keys ever sent to, and the map holds no empty entries (the sweep's time still follows the map's capacity, R-28 note below). Answers, disk writes, the start-up load and every wire format are unchanged. **Remaining items, which predate the fix and are not the row's mechanism:** the relay-wide cap counts envelope bytes, not the memory each stored envelope and its mailbox cost (about 1.3 KB for a mailbox holding one small envelope, `INFERRED` by #368's fresh check, not measured); at the default 1 GiB cap that allows up to about 29 million envelopes of 37 bytes in as many mailboxes, roughly 38 GB of memory (`INFERRED`, not run), reached by about as many SENDs as the row's "tens of millions of requests", so the module doc's "cannot exhaust its memory" does not hold at the default settings on a host with less memory than that (`INFERRED`); on V2 every envelope holds its sender (at least 37 bytes), so the number of mailboxes is bounded through the cap, while V1 (development only, R-58) stores an empty envelope, which adds nothing to the cap, so mailboxes holding empty envelopes are bounded on V1 only by expiry when read and by a sweep, which runs only at the cap (`RUNTIME_VERIFIED` by a probe of #368's fresh check, restated); the map's capacity does not shrink after a peak (`INFERRED`). | `crates/relay/src/server.rs:1043-1048` (the SEND reads the mailbox without creating it), `:1064` (`mailbox_len`), `:1065-1076` (the caps), `:1079-1081` (out of sequence numbers), `:1089-1091` (the commit), `:1093-1096` (the mailbox added after it); `:338-347` (`forget_expired` → `remove_if_empty`), `:349-354` (`remove_if_empty`), `:963-971` (`fetch_after`: no items once the mailbox is gone), `:1122-1135` (DELETE), `:378-384` (the sweep's `retain`), `:17-21` (module doc); tests `crates/relay/src/server.rs:1968` (`a_refused_send_adds_no_mailbox`: TOO_LARGE, 10,000 SENDs to new keys refused at the relay-wide cap, out of numbers), `:2026` (`a_mailbox_whose_last_envelope_goes_is_removed`), and the extended `:1695` (`a_change_that_cannot_be_stored_is_neither_answered_nor_made`: a SEND to a new key on a read-only database adds no mailbox), `:1155` (`sequence_numbers_never_wrap`), `:1897` (`at_the_cap_expired_envelopes_of_every_mailbox_are_dropped`); `docs/NET-MESSAGING.md:447-453` (Retention), `:242-245` (the state lock), the section 9 row | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #368's runs and CI, restated); the memory figure `INFERRED`; a deployed relay `NOT_VERIFIED` (none is deployed) |
| **R-67** (the app's round has no overall time bound) | **PARTIAL** (was OPEN), PR #370; severity LOW, unchanged. **Fixed: the conversation pass and the second `sync`.** A `sync_conversations` round now has one budget (`ROUND_BUDGET`, 120 s), that of its first `sync`, counted from when that `sync`'s connection is open (so Tor's first start does not use it up), or from the round's start if it opened none. After the first `sync` the budget is checked before every relay request the round would start for a contact (a session's start; the switch wait's bundle fetch) and before the second `sync`, whose own budget ends with the round's; once it has passed, none of these starts, and the report carries the existing line `round budget exhausted: the rest follows in the next round` once. A contact not reached keeps its queued texts and flags and is tried again in a later round whose first `sync` leaves budget; a text committed in the round is sent by a later round's `sync`; the round's local work goes on for every contact. So the conversation pass's starts and fetches no longer lengthen a round by the number of contacts that need a session: a cut round ends within the first `sync`'s bound, plus the one contact request in flight with its connection, plus, if the second `sync` started in time, that `sync`'s connection and the few request deadlines a cut round takes (a test: eight starts due over a relay answering in 300 ms with a 1 s budget open at most five connections, two measured; the code before would open ten, from the source, not run). No wire format, stored record or exported function changed (`sync_until` and `Budget::until` are crate-private). **Not fixed:** a session start that a refusal causes inside a `sync` (`restart_after_refusal`) is not checked against the budget, so each refusal handled in one page can still add a connection and its request (no test); the Kotlin caller still adds no timeout. **New cost:** a first `sync` that uses the whole budget in every round (a long backlog, a slow link, a mailbox someone keeps full) holds back session starts and switch-wait fetches for as long as it does: delayed, not lost (`INFERRED`, no test). An option the PR names and did not take, for the Owner: always allow a round's first start. | `crates/mobile-ffi/src/network.rs:379-384` (`Budget::until`), `:672-673` (`sync`), `:682-700` (`sync_until`), `:960-965` (a `sync`'s budget capped by `until`, its deadline returned), `:399` (`BUDGET_EXHAUSTED`); `crates/mobile-ffi/src/network/chat.rs:1414-1420` (the round's budget), `:1482-1485` (before a session's start), `:1466` and `:2191-2193` (before the switch wait's fetch, in `switch_wait_over`), `:1524-1529` (the second `sync`), `:1530-1532` (the line once), `:1346-1359` (the doc comment); `:675` (`restart_after_refusal`), reached from `crates/mobile-ffi/src/network/refusals.rs:306`; tests `crates/mobile-ffi/src/tests/net_limits.rs:430`, `:456`, `:503`, `:566`, `:594`, `crates/mobile-ffi/src/tests/switch.rs:1029`, `crates/mobile-ffi/src/tests/relay_onion.rs:253`; `docs/NET-MESSAGING.md:1291-1315` (section 7), the section 9 row | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #370's runs and CI, restated, with scaled-down budgets: the connection counts, not the times, tell the code before from after); the refusal path and the held-back starts `INFERRED`; Android, real Tor and a phone `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `784b2f9`) | Label |
|----|------|----------------------------|-------|
| **R-54**, **R-28** | The sweep (R-54) now removes each mailbox it empties, and since R-60's fix the map holds no empty entries, so its cost under the state lock (R-28) grows with the envelopes stored and with the map's capacity, the most mailboxes held at once since the relay started (the map does not shrink; `INFERRED`, #368), not with the keys ever sent to. The note on R-60 in "Update 2026-12-18" ("It removes no entry") no longer holds. Status unchanged (R-54 PARTIAL, R-28 PARTIAL). | `crates/relay/src/server.rs:378-384` (the sweep's `retain`), `:361-363` (its cost, in its comment); `docs/NET-MESSAGING.md:242-245` | `SOURCE_VERIFIED`; the capacity `INFERRED`; not timed again |

**What this section does not change or establish.**

- No new row. The memory a stored envelope costs, which the relay-wide cap does not count (up to roughly 38 GB at the
  default cap, `INFERRED`), is recorded under R-60 as a remaining item; it predates R-60's fix and has no row or
  status of its own. Whether it gets one is the Owner's decision.
- #369 and #371 are merged but not recorded; the rows of R-55 and of the previous section are unchanged.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite.
- Nothing about a deployed relay or a phone: none is deployed, and every run above was on Linux over loopback or in
  an Android emulator in CI.

---

## Update 2026-12-19: R-69, R-70 and R-74 fixed, R-72 partial (`main` @ `f1336e7`)

**Snapshot:** `main` @ `f1336e70ba4881bc5b9973252b3b07a768022b99`, the merge of PR #377 (parents `1906a97` and `57211a3`).
This section records what four merged PRs change for R-69, R-70, R-72 and R-74, a task the Owner gave the Builder chat
"Arcium 1.25" (journal D-454): #373 (R-74, merged as `b6bfca7`, parents `107d464` and `f7ee093`), #374 (R-69, merged as
`9efc855`, parents `b6bfca7` and `e1b8e36`), #376 (R-70, merged as `1906a97`, parents `9efc855` and `9b8c08d`) and #377
(R-72, the wrapper only, merged as `f1336e7`). `git diff --name-only 107d464 f1336e7` names these four PRs' 12 files
only. It is not a reconciliation: the one other PR merged after the previous section's snapshot `784b2f9` (#372,
`107d464`, which added that section) was not read for it. Every `path:line` below was read at `f1336e7`. Run for this
section, in a worktree of `f1336e7`: the three checkers' self-tests and the helper-lockfile check (first list item
below). Everything else is reading, `grep`, `git`, and reading check runs and their logs through the GitHub REST API.
Only CI workflows, CI scripts, the bridge action and its helper package, `.gitignore` and
`gradle-wrapper.properties` changed: no crate, no app code, not the root `Cargo.lock`.

**Sources other than the code.** The four PRs' descriptions. Each PR was read twice by a fresh-context agent (model
Opus) given its diff, the old text on `main` and the review skills, to compare the new version with the old one for a
weakened check: once on its first commit and once, by a new agent, on its last own commit (`f7ee093`, `013c724`,
`888a119`, `37b8e81`). Final verdicts: APPROVE and
"weakened: no" on all four. On #377 the first review was REQUEST CHANGES with two MEDIUM ways round the new check (the
script read `gradle-wrapper.properties` differently from the Java wrapper; the place the distribution is unpacked was
free), fixed in `37b8e81` and re-read. No agent read the merges of `main` into #374 (`e1b8e36`), #376 (`9b8c08d`) and
#377 (`57211a3`), which became those PRs' final heads; each such head's difference from `main` was that PR's own files only (checked with `git diff`,
journal D-455 and D-456). The Owner's words: the task (journal D-454), «Мерж 373» (D-455), «Мерж 374, Мерж 376, Мерж
377» (D-456) and this update (D-457; the journal is on the `continuity` branch, not in this repository's tree).

**Runtime evidence.**

- Run for this section at `f1336e7`: `python3 .github/scripts/check_action_pins.py --self-test` → `self-test: 40 line
  cases + 3 pin cases + 6 tree cases + 51 repository cases, 0 failed`; `python3
  .github/scripts/check_gradle_wrapper.py --self-test` → `self-test: 105 cases, 0 failed`; `python3
  .github/actions/uniffi-android-bridge/check_helper_lock.py --self-test` → `self-test: 39 cases, 0 failed`; the same
  script without arguments → `uniffi-bindgen helper lockfile: uniffi 0.28.3 as in the root Cargo.lock; 82 packages`.
  The two checkers that need the network were not run in full here: the sandbox's proxy refuses `api.github.com` for
  other repositories and `downloads.gradle.org`, so their passing paths are known from GitHub's runs only.
- Check runs on `f1336e7` itself (the push to `main`), read through the GitHub REST API: 10 of 10 `success`. From
  their logs: job `action-pins` (155913726233) printed `9 files: 37 pinned external (8 distinct pins, each the commit
  of its tag in its own repository), 5 local, 0 docker; 0 errors` and `Gradle wrapper: gradle-wrapper.jar and
  distributionSha256Sum are the SHA-256 values Gradle publishes (wrapper jar of release 8.14.3)`; job `core-rust`
  (155913726249) printed the helper line above, `Scanning Cargo.lock for vulnerabilities (545 crate dependencies)`
  with `warning: 11 allowed warnings found`, and the same scan of the helper's lockfile `(82 crate dependencies)` with
  `warning: 6 allowed warnings found` (three crates marked unmaintained, RUSTSEC-2026-0374, RUSTSEC-2025-0141 and
  RUSTSEC-2024-0436, and three yanked: `serde`, `serde_core`, `serde_derive` 1.0.229; the root's 11 were not read); job `build` of
  `android-ci.yml` (155913726082) started with `Contents: read` and `Metadata: read` as its token's permissions, and
  its checkout, given `persist-credentials: false`, ended with the group `Removing auth`, which unset
  `http.https://github.com/.extraheader`, printed ``Installed package `arcium-uniffi-bindgen-helper v0.1.0 …`
  (executable `uniffi-bindgen`)``, then `Downloading https://services.gradle.org/distributions/gradle-8.9-bin.zip` and
  `Welcome to Gradle 8.9!`; job `pr-comment` (155916534402) had `Metadata: read` and `PullRequests: write`; its job record
  shows the step `Post build error to PR` skipped and the job `success`.
- Check runs on the PRs' final heads, read the same way: #373 `f7ee093` 6 of 6 `success`; #374 `e1b8e36` 8 of 8; #376
  `9b8c08d` 8 of 8 (with `connected-tests` and `two-devices`, which build the helper); #377 `57211a3` 10 of 10.
- Restated from the PRs' descriptions and journal D-454, by the Builder chat "Arcium 1.25", not run again. Each new
  check was broken or fed wrong data on a test-only branch (never to be merged) and failed on GitHub: for #373 a
  version comment changed to another real tag and to a tag that does not exist gave two `ERROR` lines and exit 1; for
  #374 (test-only PR #375, closed unmerged) a step inside `build` that tried to post a comment got HTTP 403, counted
  0 persisted credential lines, and the comment of a build made to fail was posted by `pr-comment` with its backticks
  made inert; for #376 the helper's manifest set to another `uniffi` version failed `core-rust` with the checker's
  `ERROR` line; for #377 a wrong checksum and a wrong jar gave two `ERROR` lines and exit 1, and a properties line
  written with a `\u` escape was refused as not a `key=value` line. Code mutations of the checkers, by the author and
  by the reviewing agents, are in the PR descriptions. For #377 a fuzz compared the script's reading of the properties
  file with `java.util.Properties` on 328,543 files: no difference among the files the script accepts.

All of this ran on GitHub's Linux runners or in the Builder's sandbox; nothing ran on a developer's machine or a phone.

**Status changes.** R-69: **FIXED** (was OPEN). R-70: **FIXED** (was OPEN). R-74: **FIXED** (was OPEN). R-72:
**PARTIAL** (was OPEN); its severity stays LOW. Dated notes were added to the rows of R-69, R-70, R-71, R-72 and R-74
in "Update 2026-12-15: attack-surface review, R-54 … R-81". R-71: a note only, its status unchanged (OPEN): two
clauses of its description no longer hold since #376 (the note on R-71 below). R-73 was not part of the task and is
unchanged.

| ID | Status at `f1336e7` | Evidence | Label |
|----|------------------|----------|-------|
| **R-69** (Android CI build steps run with a `pull-requests: write` token) | **FIXED** (was OPEN), PR #374. The `build` job of `android-ci.yml`, which runs the crates' build scripts, the UniFFI helper, Gradle plugins and Maven dependencies, holds `contents: read` only, and its checkout has `persist-credentials: false`, so the token is not left in `.git/config` for those steps. The right to write to pull requests is held by a new job `pr-comment` alone, which checks nothing out and runs no build code: its one step posts the excerpt of the build log that `build` hands over as job outputs. That text reaches the script through environment variables, not as script text, and every run of three or more backticks becomes apostrophes, so it cannot close the code block it is shown in. `pr-comment` runs unless the run is cancelled and only its step is conditional, so it reports `success`, not "skipped", when there is nothing to post. No step of `build` that builds or tests was changed. **Remaining, none of them the row's mechanism:** code in `build` still writes the log, so it decides what the comment says or whether an excerpt exists; it can still read the read-only token and the runner's cache and artifact credentials (`INFERRED`); the two inline scripts have no test in the repository (a reviewing agent exercised them with node); on a pull request from a fork, whose token cannot write, a failing build now also shows `pr-comment` red (`INFERRED`, not run); the other four Android workflows keep the default credential persistence on their checkouts, with a `contents: read` token (the row named `android-ci.yml` only). | `.github/workflows/android-ci.yml:18-22` (comment), `:23-30` (`build`: permissions `:25-26`, outputs `:27-30`), `:32-34` (checkout), `:108-126` (the excerpt step; `cut` `:123`), `:146-153` (comment), `:154-178` (`pr-comment`: `needs` `:155`, `if` `:156`, permissions `:158-159`, the step's condition `:162`, `env` `:164-166`, `inert` `:169`); the other workflows' checkouts `.github/workflows/android-build-baseline.yml:16`, `android-instrumentation.yml:53`, `android-native-bridge.yml:35`, `android-two-device-e2e.yml:52` and their `permissions` (`:6-7`, `:43-44`, `:25-26`, `:38-39`) | configuration `SOURCE_VERIFIED`; the token's permissions, the unpersisted credential and the skipped step `RUNTIME_VERIFIED` (the logs of the runs on `f1336e7`); the refused comment (HTTP 403) and the posted comment `RUNTIME_VERIFIED` by #374's test runs, restated; a fork's pull request `NOT_VERIFIED` (none was opened) |
| **R-70** (the UniFFI bindgen helper's transitive dependencies are resolved fresh on every run) | **FIXED** (was OPEN), PR #376. The helper is a tracked package, `bindgen-helper/` beside the bridge action: a manifest that requires `uniffi` `=0.28.3` with the `cli` feature and is its own workspace root, one source file, and a tracked `Cargo.lock` of 82 packages. `cargo generate-lockfile` is gone; the action and `native-artifact-baseline.yml` build it with `cargo install --locked --path`, after checking that the three files are tracked and running `check_helper_lock.py`, which exits 0 only if: the root `Cargo.lock` lists `uniffi` once; the helper's manifest requires exactly that version; the helper's lockfile has `uniffi` once at that version; every `uniffi*` package of the helper is in the root lockfile at the same version; a package both lockfiles list at one version has the same source and checksum; every package but the helper comes from crates.io with a checksum; and `uniffi` is the helper's only dependency, by `version` and `features` alone. A missing or unparseable file fails. The required job `core-rust` runs the checker and its self-test on every pull request, audits the helper's lockfile with `cargo audit` beside the workspace's, from a directory that has no `.cargo/audit.toml` (the step first checks that), so the workspace's two ignores do not apply to it, and checks that the helper's lockfile is tracked and was not rewritten; the action checks the latter too. The action's cache key covers `bindgen-helper/**`. So when `uniffi` changes in the root lockfile, `core-rust` is red until the helper's manifest and lockfile follow. **Remaining:** a lockfile fixes which crates are built, not that they are harmless, and `cargo audit` knows published advisories only; the changed part of `native-artifact-baseline.yml`, which starts only by hand, was not run; `android-ci.yml` and `android-native-bridge.yml` do not start on a change to the helper alone (their path filters; for the latter, R-80), while `core-rust` and the two emulator workflows do; cargo-audit also reads `$CARGO_HOME/audit.toml`, which the step's guard does not check, so code run earlier in the job could plant ignores for both audits (nothing writes that file today; #376's final review, LOW); the target directory is still cached on pushes to `main`, as the row says; the skill reference `.claude/skills/android-uniffi-bridge/references/bridge-topology.md:39` still describes a throwaway helper (not changed: skills were outside the task). | `.github/actions/uniffi-android-bridge/bindgen-helper/Cargo.toml:12-27` (`uniffi` `:23`, `[workspace]` `:27`), `bindgen-helper/src/main.rs`, `bindgen-helper/Cargo.lock`; `.github/actions/uniffi-android-bridge/check_helper_lock.py:11-27` (the rules), `:62-117` (`check`), `:120-211` (self-test), `:214-223` (`run`); `.github/actions/uniffi-android-bridge/action.yml:30` (cache key), `:100-110` (tracked files and the checker), `:112-114` (`cargo install --locked --path`), `:176` (lockfiles not rewritten); `.github/workflows/native-artifact-baseline.yml:72-81`, `:87-92`, `:186-188`; `.github/workflows/arcium-ci.yml:146-153` (checker in `core-rust`), `:154-167` (audit: the helper's at `:166-167`), `:168-173` (tracked and not rewritten); `.gitignore:8-9` | `SOURCE_VERIFIED`; the checker, the locked build and the two audits `RUNTIME_VERIFIED` (the self-test run here and the logs of the runs on `f1336e7`); the failing case `RUNTIME_VERIFIED` by #376's test run, restated; `native-artifact-baseline.yml` `NOT_VERIFIED` (not started) |
| **R-72** (the Gradle wrapper and Gradle dependencies are not verified) | **PARTIAL** (was OPEN), PR #377, the wrapper half only, as the Owner asked; severity LOW, unchanged. **Fixed: the wrapper.** `gradle-wrapper.properties` carries `distributionSha256Sum` for the Gradle 8.9 `-bin` distribution, so the wrapper refuses a download with another SHA-256. `check_gradle_wrapper.py`, in the required job `action-pins`, exits 0 only if: the file is ASCII `key=value` lines with no comment, blank line, other separator, control character or repeated key, and no escape in a key, so that it reads the same to the script as to the Java wrapper (the values are fixed or held to fixed forms, so the only escape left is the `\:` of the URL); its keys are exactly the eight the wrapper knows, six with fixed values, so this file never makes the wrapper unpack the distribution inside the checkout (`gradlew`, not checked, could still point the Gradle home elsewhere); `distributionUrl` is `https\://services.gradle.org/distributions/gradle-<version>-<bin or all>.zip`; `distributionSha256Sum` is the SHA-256 Gradle publishes for that file; and the SHA-256 of the tracked `gradle-wrapper.jar` is the one Gradle publishes for the wrapper jar of release `WRAPPER_JAR_RELEASE` (8.14.3). The checksums are read over HTTPS from `services.gradle.org`; a redirect is followed only to an https address on that host or `downloads.gradle.org`, at most three times; no usable answer is tried four times in all and then fails; the step has a 10-minute limit. This settles the row's `NOT_VERIFIED` item: the tracked jar is a wrapper jar Gradle publishes (the run on `f1336e7`). **Not fixed:** there is no Gradle dependency verification or locking, so plugins and Maven artifacts the build downloads still run unchecked (the row's other half, and F-5 and A-3.7's "the Gradle graph is not pinned"). **Remaining in the wrapper half:** the wrapper checks the checksum when it downloads, so a distribution already unpacked in the Gradle home runs without a new check, and four Android workflows restore that home from GitHub's cache (`cache: gradle`); it predates the change (`INFERRED` from how the wrapper works, not run); the tracked jar is the wrapper of Gradle 8.14.x while the distribution is 8.9, which is permitted and was not changed; in a pull request's own run the Android jobs execute the committed jar in parallel with the check, which gates the merge, not that run; `android/gradlew` and `android/gradle.properties` are text and not checked by the script; a file replaced on Gradle's site together with its published checksum is not detected; the required job now needs Gradle's site and fails closed during an outage; nothing checks the wrapper on a developer's machine beyond the wrapper's own checksum of a download. | `android/gradle/wrapper/gradle-wrapper.properties:3` (the sum), `:4` (the URL), `:1-8`; `.github/scripts/check_gradle_wrapper.py:65-74` (constants: `WRAPPER_JAR_RELEASE` `:67`, hosts `:69`, redirects `:70`, attempts `:71`), `:78-87` (`EXPECTED`), `:88` (`LINE_RE`), `:89-91` (the URL's form), `:104-116` (redirects and `allowed`), `:119-140` (`http_get`), `:143-153` (retries), `:156-161` (`published_sha256`), `:164-173` (`read_properties`), `:176-219` (`check`), `:260-541` (self-test); `.github/workflows/arcium-ci.yml:53-64` (the two steps; the limit `:63`); `cache: gradle` at `.github/workflows/android-build-baseline.yml:23`, `android-instrumentation.yml:60`, `android-native-bridge.yml:42`, `android-two-device-e2e.yml:59` | the file, the script and the absence of dependency verification `SOURCE_VERIFIED`; the published checksums matching, and Gradle 8.9 downloaded and started under the new line, `RUNTIME_VERIFIED` (the logs of the runs on `f1336e7`; not reproducible in the sandbox); the failing cases `RUNTIME_VERIFIED` by #377's test runs, restated; the cached distribution `INFERRED` |
| **R-74** (the action-pin check checks only the form of a pin) | **FIXED** (was OPEN), PR #373. `check_action_pins.py` keeps its form checks and, for every `uses: owner/repo[/path]@<40-hex SHA> # vX.Y.Z`, now asks the GitHub API for the tag named in the comment in the action's own repository (`/repos/{owner}/{repo}/git/ref/tags/{tag}`; a tag object is followed through `git/tags/{sha}`, at most four in a row) and fails unless its commit is the pinned SHA. A tag that does not exist, an answer of another shape, a redirect (never followed) and any other HTTP error fail at once; no connection, a timeout, HTTP 403, 429 or 5xx and an answer that is not JSON are tried four times in all (waits of 2, 4 and 8 s, 10 s a request) and then fail. Nothing is skipped and nothing is cached between runs. The step gets the workflow's read-only token, which only raises the request limit, and the job a 15-minute limit. So a commit that exists only in a fork no longer passes under the upstream name: the row's "impostor commit" case. **Limits:** a pin whose `owner/repo` is itself changed to another repository that has such a tag passes (the name change is in the diff for review, as the script's docstring says); the check believes the action's own repository and the API's answer at the time of the run, so a tag moved upstream to the pinned commit passes, as does an upstream project that publishes bad code under a real tag; a pull request that edits the checker runs its own edited copy, so such an edit needs review, as before; the required job now needs `api.github.com` and fails closed during an outage; the one line of `main` that reads `GITHUB_TOKEN` is not under the self-test (without a token the requests fall under the lower limit for requests without one; reaching it fails the check, never passes it). | `.github/scripts/check_action_pins.py:39-42` (what it does not cover), `:78-83` (constants), `:94-142` (the form checks), `:145-149` (no redirect), `:152-174` (`github_get`: retried answers `:162-163`, `:167-168`, `:172-174`), `:177-187` (`get_retrying`), `:190-204` (`tag_commit`), `:207-223` (`verify_pins`), `:272-282` (`run`), `:334-472` (the network self-test), `:598-604` (`main`); `.github/workflows/arcium-ci.yml:20-30` (comment), `:33` (the limit), `:36-41` (the two steps; the token `:39-40`) | `SOURCE_VERIFIED`; the passing run against the real API `RUNTIME_VERIFIED` (the log of the run on `f1336e7`; refused by the sandbox's proxy, where the script fails closed); the failing cases `RUNTIME_VERIFIED` by #373's test run, restated; GitHub resolving a fork's commit under the upstream name `INFERRED` (platform behaviour, as in the row) |

### Notes on rows above

| ID | Note | Evidence (`main` @ `f1336e7`) | Label |
|----|------|----------------------------|-------|
| **R-71** | Two clauses of the row's description no longer hold as written: "Only the root `Cargo.lock` is tracked" (since #376 the lockfile of the bridge action's uniffi-bindgen helper is tracked too) and "`cargo audit` reads the root lockfile only" (`core-rust` audits the helper's lockfile as well). The row's finding is the `arcium-psi` workspace, which is still not locked or audited. Status unchanged (OPEN). | `.gitignore:8`; `.github/workflows/arcium-ci.yml:165-167` | `SOURCE_VERIFIED` |

**What this section does not change or establish.**

- No new row. Four things noticed in this work have no row of their own and are recorded above as remaining items:
  the unpacked Gradle distribution restored from cache, the wrapper jar being of a later Gradle release than the
  distribution, the default credential persistence in the other Android workflows, and the stale skill reference.
  Whether any gets a row is the Owner's decision.
- R-71 (the `arcium-psi` workspace) and R-73 (the devcontainer setup) were left out by the Owner; R-71 gets a note
  only, R-73 nothing.
- A green check run is not a proof of correctness, and the reviews are analysis, not proof. The new checks compare
  with what GitHub and Gradle publish; they do not establish that an action, a crate or a Gradle release is harmless.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite.
- Nothing about a release build, a developer's machine or a phone.

---

## Update 2026-12-24: relay limits (R-60's remaining item, R-85) and the session handle (R-86) (`main` @ `139de63`)

**Snapshot:** `main` @ `139de637cde075ad84eab51726a55f55d8ca4cc6`, the merge of PR #400 (parents `1af9480` and `005fe6b`).
This section records what two merged PRs change: #399 (the relay's limits, merged as `1b6f5a1`, parents `c97a489` and
`5191ca5`) and #400 (the session handle, merged as `139de63`). Both were tasks the Owner gave the Builder chat "Arcium
1.36" on a scan of the code (journal D-502; the scan's report is with the Owner, not in this repository, and was not
read for this section). It is not a reconciliation: the other PRs merged after the previous section's snapshot
`f1336e7` (#378 to #398 and #401) were not read for it and get no row or note here. Every `path:line` below was read
at `139de63`. Nothing was run for this section beyond reading, `grep`, `git`, and reading the check runs of the PRs'
heads through the GitHub REST API.

**Sources other than the code.** The two PRs' descriptions. Each PR was checked by a separate fresh-context agent
(model Opus) given its diff and the review skills, which ran tests and mutations of its own (as the descriptions
report it): #399 on `050c8a0`, one LOW finding (the room the map of mailboxes kept after a peak) and one stale
sentence, both fixed, then `050c8a0..6a9459c`, one more LOW finding (a map that doubled for places it cannot use),
answered in `d0faac4`, which no fresh agent read; #400 on `a07e255`, a regression in `delete_contact` and a wrong
document row, both fixed, then `a07e255..b1eeddc`. #400 was also reviewed by Arcium 2 on `921d628`: NEEDS_DISCUSSION,
no defect found in the code; it ran no test, read `921d628` and not the final head `005fe6b` (GitHub's merge of `main` on top, nothing else), and withheld approval until the Owner had seen the tests green (journal D-507). The Owner's words: «Р110 а» (journal D-502), «Мерж 399»
(D-505), «Мерж 400» (D-508), and this update (2026-12-24, in the Builder chat "Arcium 1.37"; the journal is on the
`continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PRs' descriptions, by the Builder chat "Arcium 1.36", not run again:

- #399, on its final head `5191ca5`: `cargo test -p relay --locked`: `141 passed; 0 failed; 2 ignored` (the library),
  `9 passed` (the binary), `1 passed` (`tests/memory.rs`); `cargo test --workspace --locked` with every result line
  `ok` on `050c8a0`. 27 mutations of the fix, each caught by a test (on `6a9459c`; the last commit, `d0faac4`, changes
  no program code but the two costs).
- #400, on `b1eeddc`: `cargo test --workspace --locked` with every result line `ok`, mobile-ffi `562 passed; 0 failed;
  3 ignored`, core-protocol `206 passed; 0 failed`. 29 mutations, each caught by a test in the end (M1 to M27 run on `a07e255`, where two survived and were closed in `2919e3d`; the last three on `b1eeddc`).
- `cargo clippy --workspace --locked -- -D warnings` without a warning: #399 on `050c8a0` (on its final head `cargo clippy
  -p relay --locked --all-targets -- -D warnings`), #400 on `b1eeddc`.

Check runs, read through the GitHub REST API for this section: 9 of 9 `success` on #399's final head `5191ca5` and on
#400's final head `005fe6b`, whose tree is `139de63`'s (journal D-508). All of this ran on Linux (the Rust tests over
loopback; the Android jobs in an emulator in CI); no relay is deployed, and nothing ran on a phone.

**Status changes.** R-60: still **FIXED**; the remaining item its row leaves (the memory the cap does not count) is
closed in the cases measured. R-28, R-54 and R-59: notes only, their status unchanged. New rows R-85 (**PARTIAL**)
and R-86 (**FIXED**, with remaining items). Dated notes were added to the rows of R-59 and R-60 in "Update
2026-12-15: attack-surface review, R-54 … R-81".

### New rows

| ID | Sev | Item and status at `139de63` | Anchor (`main` @ `139de63`) | Label |
|----|-----|------------------------------|---------------------------|-------|
| **R-85** | LOW (this file's estimate) | **A connection could hold one of the relay's places for as long as it liked.** Before #399 (as its description gives it; the code before was not re-read for this row): each read waited at most 60 s, but nothing bounded a request as a whole or a V2 connection that never made AUTH, so one byte a minute kept a place, and the 10 s deadline of the TLS handshake was looked at only between calls of rustls that each read many times. With the default limits, 32 addresses can hold all 1,024 places (`INFERRED` from the two defaults). Availability only. **Status: PARTIAL** (#399). **Fixed:** the socket is wrapped (`Timed`): before every read and every write it takes the smaller of 60 s and the time left of the current step, so a deadline holds however the bytes are spread. The steps: the TLS handshake (`handshake_timeout`, 10 s); then, without a valid AUTH, `auth_timeout` (60 s) for the connection, whatever it sends or asks meanwhile (GET_BUNDLE is still answered without AUTH); on V1, and on V2 after a valid AUTH, `request_timeout` (120 s) for each request, the wait for it included. A connection that sends nothing for 60 s is closed, as before. **Not fixed:** a client that connects again, or one that makes AUTH with a key of its own (anyone who holds the connection string can, R-54), sends something at least once a minute and completes a request within every 120 s, still holds a place; there is no rate limit. The documents say so. The tests use times of hundreds of milliseconds over loopback; the default 60 s and 120 s were not waited out. | `crates/relay/src/server.rs:165-173` (the three times), `:208-215` (their defaults), `:193-195` (1,024 and 32), `:788` (`IDLE_TIMEOUT`), `:862-894` (`Timed`), `:906-907` (the handshake's deadline), `:930` (`auth_timeout` once the handshake is done), `:1046-1050` (`request_timeout`, on V1 and after a valid AUTH); tests `crates/relay/src/server.rs:3229` (`a_connection_reads_and_writes_only_until_its_deadline`), `crates/relay/src/lib.rs:871` (`a_trickled_request_is_closed_at_its_deadline`), `crates/relay/src/v2_tests.rs:514` (`a_trickled_handshake_is_closed_at_the_deadline`), `:541` (`a_connection_without_auth_is_closed_at_its_deadline`), `:578` (`an_authenticated_connection_is_closed_when_a_request_takes_too_long`); `docs/NET-MESSAGING.md:163-174`, `docs/RELAY-DEPLOY.md:151-155` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #399's runs and CI, restated, with scaled times); the state before #399 restated from its description; a deployed relay and Tor `NOT_VERIFIED` |
| **R-86** | LOW (this file's estimate) | **For two pinned contacts whose keys share a session handle, the app acted on one contact's session in the other's name.** A session is stored under a handle, 8 bytes of a hash of the contact's X25519 key, and the record under a handle names one key. Before #400 (as its description gives it; the code before was not re-read for this row) the core compared that record with the peer only where a session or a recorded handshake is made, and the network layer took the session under the contact's handle without asking whose it is: a text for the second contact was encrypted on the first one's session and sent to the first one, the first one's texts were read as the second one's, a reset, a refusal or a withdrawal in the second one's name gave up the first one's session, and deleting the second contact failed. Two given keys share a handle by chance with probability 2^-64; a pair made on purpose costs about 2^32 tries (both keys are then their maker's), a key made to match a given contact's handle about 2^64 (the generic costs for a 64-bit value, `INFERRED`, not measured). The user must also pin both cards. **Status: FIXED** (#400), with remaining items. `add_contact` refuses a card whose handle a pinned contact has (`SessionIdCollision`) and pins nothing. For two such contacts pinned before that check, or by two processes on one database at the same moment, the network layer compares the handle record with the contact's key before it acts on a session (`has_session_with`, `handle_for`), except in two calls left on the handle alone on purpose: `recover_if_unresolved` (it settles an unresolved commit for whoever holds the handle) and `cancel_text`'s `abandon_outgoing` (the message id is not in the other session's outbox). For the contact the record does not name there is no session: nothing is sent, read, marked or given up on the other one's session in its name, its chat texts stay queued (`send_text`, `received_texts`, `mark_read` and `undelivered` answer `NoSession`), `start_session` answers `SessionIdCollision` before the relay is asked, its handshake is dropped and deleted from the relay without a refusal (so its device goes on resending), and its messages are kept on the relay. `delete_contact` works for either: a handle record that names another peer is left, with what is stored by the handle, and the deleted contact's records go, except the `seen:` and `sendid:` records, which stay as for any deleted contact (`forget_listed` in `core-protocol` skips such a handle record where it refused before). A handle record that cannot be read goes with whichever contact is deleted, even if it was the other one's, whose session then cannot be used or started until that contact is deleted and added again (#400's review point N1, LOW, as before #400). No wire format, key use, KDF label, stored record or exported signature changed. **Remaining items, as #400's description states them:** the check is made before the call it guards, not in that call's transaction; the core's own session calls exported with a `session_id` still take the handle alone (the running Android app reaches sessions through the network layer; the one Kotlin wrapper of those calls, `MessageRepository`, was found used only by tests); while no session holds a shared handle, the handshake recorded under it is the last one from either contact; for such a pair the user is not told why one contact has no session, and its messages wait on the relay until they expire. Sessions stored by the whole key would close these and were not built (stored records would change; a design task of its own). The tests share handles through a mask compiled only for tests, not through real colliding keys. | `crates/mobile-ffi/src/contacts.rs:163-168`, `:176-178` (`add_contact`); `crates/mobile-ffi/src/network.rs:483-488` (`handle_of`), `:988-990` (`has_session_with`), `:1002-1008` (`handle_for`), `:624-630` (`start_session`), `:1042-1051` (`sessions`), `:722`, `:740`, `:847` (calls through `handle_for`); `crates/mobile-ffi/src/messaging_api.rs:208-213` (`session_peer`); `crates/mobile-ffi/src/network/inbox.rs:34`, `:135-143` (a handshake and a message), `:469` (`pending_texts`); `crates/mobile-ffi/src/network/refusals.rs:197`, `:245`, `:285`; `crates/mobile-ffi/src/network/chat.rs:1180`, `:1242`, `:1450`, `:2097`, `:2276`, `:1291-1350` (`delete_contact`: `:1304-1308`, `:1320-1322`, `:1347-1350`); `crates/core-protocol/src/messaging/removal.rs:326-333` (`forget_listed`); tests `crates/mobile-ffi/src/tests/shared_handle.rs:89`, `:120`, `:164`, `:198`, `:241`, `:268`, `:303`, `:328`, `:361`, `:407`, `:432`, `crates/mobile-ffi/src/tests/delete_contact.rs:436` (`a_contact_whose_handle_record_cannot_be_read_can_be_deleted`), `crates/core-protocol/src/messaging/tests/lifecycle.rs:674` (`forgetting_a_peer_leaves_a_handle_that_belongs_to_another_peer`); `docs/NET-MESSAGING.md:77-100` (section 2) | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #400's runs and CI, restated; with the mask, not with real colliding keys); the state before #400 restated from its description; the costs `INFERRED`; two processes on one database and a phone `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `139de63`) | Label |
|----|------|----------------------------|-------|
| **R-60** | Status unchanged (FIXED). Three of the remaining items in the row of "Update 2026-12-19: R-59 and R-67 partial, R-60 fixed" no longer hold since #399. (1) The relay-wide cap now counts, beside an envelope's bytes, 640 for each stored envelope (`ENVELOPE_COST`) and 1,792 for each mailbox that holds one (`MAILBOX_COST`): on SEND, DELETE, expiry, the sweep and the load from `--db`. A 37-byte envelope to a key of its own counts 2,469, so the default 1 GiB cap admits about 435,000 of them, not about 29 million (`INFERRED`, arithmetic). `tests/memory.rs` compares the bytes the allocator hands out (16 added for each block) with what is counted, for eleven fill and deletion patterns (chosen as the worst for a hash map); in each the count is at least what is taken. That is a debug build on Linux x86-64 with the system allocator: allocator bytes, not the process's resident memory; another allocator or target can differ. (2) An empty envelope, which V1 stores, counts 640 too, and its mailbox 1,792, so the cap bounds their number as well. (3) The map of mailboxes, and each mailbox's index, give room back once they hold fewer than half of the most they held since they last did (`give_back_room`). The smallest cap is now 67,968 (`MIN_TOTAL_BYTES`): a relay configured with less does not start. Still outside the cap: prekey bundles (R-43, unchanged). | `crates/relay/src/server.rs:183`, `:188`, `:191` (the constants), `:258-263` (`give_back_room`), `:266-280` (a mailbox's index), `:293-295` (`charge`), `:418-420` (`used`), `:454`, `:491` (the map of mailboxes on expiry and the sweep), `:637-644` (the smallest cap), `:695-699` (the load), `:1282-1295` (the SEND's check), `:1311-1316` (what a SEND adds), `:1351-1359` (DELETE), `:17-22` (module doc); `crates/relay/tests/memory.rs:128`; tests `crates/relay/src/server.rs:2985`, `:3026`, `:3093`, `:3114`, `:3170`, `:3205`, `crates/relay/src/lib.rs:842`; `docs/NET-MESSAGING.md:488-494` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests and the memory figures, by #399's runs and CI, restated); resident memory, another allocator and a deployed relay `NOT_VERIFIED` |
| **R-54** | Status unchanged (PARTIAL). Since #399 the cap is reached with far less traffic than its size: about 435,000 SENDs of 37 bytes to different keys (`INFERRED`, arithmetic) beside the row's about 16,384 SENDs of 64 KiB. Who can fill it, and that it empties about a minute past the TTL, are unchanged. The note on R-54 and R-28 in "Update 2026-12-19: R-59 and R-67 partial, R-60 fixed" ("the map does not shrink") no longer holds: the map gives room back once fewer than half of the most mailboxes it held remain (on DELETE, expiry and the sweep), so the sweep's cost follows the mailboxes held (at most about nine places for each), not the peak since the relay started. | `crates/relay/src/server.rs:1282-1295`, `:471-499` (the sweep); `docs/RELAY-DEPLOY.md:145-150` | `SOURCE_VERIFIED`; the figure `INFERRED` |
| **R-28** | Status unchanged (PARTIAL). Since #399 a DELETE that names more than 4,096 numbers (`MAX_DELETE`, as many as a mailbox holds and as one pass of the app deletes) is answered TOO_LARGE before anything is deleted; one frame could name 65,535 before (as #399's description gives it), deleted one by one under the lock. A DELETE of up to 4,096 rows still holds the relay's one lock until its commit. New work under the lock: `shrink_to_fit` when a removal leaves a mailbox's index, or the map of mailboxes, with fewer than half of the most it held (the largest rebuild #399's fresh check could make took about 42 ms for 514,000 entries, a standalone map in a release build, restated). | `crates/relay/src/protocol.rs:154-157` (`MAX_DELETE`); `crates/relay/src/server.rs:1342-1346` (the refusal), `:1347-1350` (the commit under the lock), `:258-263`; `crates/mobile-ffi/src/network.rs:534` (`MAX_SCAN_ENVELOPES`); test `crates/relay/src/server.rs:3053` (`a_delete_names_at_most_as_many_envelopes_as_a_mailbox_holds`); `docs/NET-MESSAGING.md:174-176` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the test, by #399's runs and CI, restated); the rebuild's time restated, not timed again |
| **R-59** | Status unchanged (PARTIAL). The original row's "with a 60 s idle timeout per read a trickling client holds about 1 MiB per connection" is narrowed in time by R-85's fix (the memory held before AUTH was already cut to 65 bytes by #367): without a valid AUTH a V2 connection is closed 60 s after its TLS handshake, whatever it sends, and after a valid AUTH a request that is not answered within 120 s closes it; the next request has that time anew, so a client that trickles one frame after another still holds its place and about 1 MiB. What the row leaves open (after a valid AUTH, which a key of the client's own can make, frames of up to 1 MiB are read whole) is unchanged. | `crates/relay/src/server.rs:930`, `:1046-1050`, `:862-894` | `SOURCE_VERIFIED` |

**What this section does not change or establish.**

- PRs #378 to #398 and #401 are merged and not recorded here: the Owner named #399 and #400 for this update.
- The scan's other findings have no row. Whether any gets one is the Owner's decision; the report is with the Owner.
- The severities of R-85 and R-86 are this file's estimates, not the scan's, and are the Owner's to change.
- The state of the code before #399 and #400 is restated from their descriptions, not re-read.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite.
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a deployed relay or a phone: none is deployed, and every run above was on Linux over loopback or in
  an Android emulator in CI.

---

## Update 2026-12-24: other apps' screens and windows (R-87, R-88, R-89), what a contact can make a device spend (R-90), R-67 and R-3 narrowed (`main` @ `2f92661`)

**Snapshot:** `main` @ `2f92661bbc330641a1e1864ad8a0ffc3a54e5326`, the merge of PR #404 (parents `f851af9` and `e15e3c7`).
This section records what two merged PRs change: #403 (Android: other apps' screens and windows, merged as `f851af9`,
parents `52e7ec4` and `0a1b1a7`) and #404 (what a contact can make a device spend, merged as `2f92661`). Both were
tasks the Owner gave the Builder chat "Arcium 1.37" on a scan of the code (journal D-509; the scan's report is with
the Owner, not in this repository, and was not read for this section). It is not a reconciliation: the PRs merged
between the snapshot `f1336e7` and #399 (#378 to #398) and #401 get no row or note here, as in the section before.
Every `path:line` below was read at `2f92661`. Nothing was run for this section beyond reading, `grep`, `git`, and
reading the check runs of the PRs' heads through the GitHub REST API.

**Sources other than the code.** The two PRs' descriptions. Each PR was checked by a separate fresh-context agent
(model Opus) given its diff and the review skills (as the descriptions report it): #403 on `85b0150` and again on
`720f08b`, nothing blocking at the second read, two wording points fixed in `51adf38`, which it did not read; #404 on
`cd8976c` and again on `fd58cc8`, with mutations and scratch tests of its own, nothing blocking at the second read
(its two blocks say `complete: no`: one test file and `docs/NET-MESSAGING.md` were read in part), one leftover record
and wording fixed in `ca4115b`, which it did not read. Neither PR was reviewed by Arcium 2. The Owner's words:
«Р113 а» (journal D-509: rung 3 for both, #404 without Arcium 2 although the path rules name CRYPTO and PROTOCOL),
«Мерж 403» (D-511), «Мерж 404» (D-512), and «Р114 а» for this update (2026-12-24, in the Builder chat "Arcium 1.38";
the journal is on the `continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PRs' descriptions, by the Builder chat "Arcium 1.37", not run again:

- #403, on `720f08b` (the later commits change comments, then take in `main`): `INSTRUMENTATION tests=70 failures=0
  errors=0 skipped=0` on an Android 11 emulator in CI. Nine mutations, run in CI in two batches on two throwaway
  branches, each caught by a test. Nothing Android was built outside CI.
- #404, on `ca4115b`: `cargo test --workspace --locked` with every result line `ok`, mobile-ffi `578 passed; 0 failed;
  3 ignored`, core-protocol `207 passed; 0 failed`, core-storage `67 passed; 0 failed; 2 ignored`; `cargo clippy
  --workspace --locked -- -D warnings` without a warning. Mutations one at a time, each caught by a test in the end
  (two survived a first run on `cd8976c` and were closed by tests added since). The final head adds GitHub's merge of
  `main` and one line of a Kotlin test.

Check runs, read through the GitHub REST API for this section: 10 of 10 `success` on #403's final head `0a1b1a7`,
11 of 11 `success` on #404's final head `e15e3c7`. All of this ran on Linux (the Rust tests over loopback; the Android
jobs in an Android 11 emulator in CI); nothing ran on a phone, on Android 8 to 10 or on Android 12 and later.

**Status changes.** New rows R-87 (**PARTIAL**), R-88 (**PARTIAL**), R-89 (**FIXED**, with a remaining item) and R-90
(**FIXED**, with remaining items). R-67: still **PARTIAL**, narrowed. R-3: one of the three remaining items of its row (the
whole-table listing) no longer holds; its status word is unchanged. Dated notes were added to the row of R-3 in
"Update 2026-11-13" and to the row of R-67 in "Update 2026-12-15: attack-surface review, R-54 … R-81".

### New rows

| ID | Sev | Item and status at `2f92661` | Anchor (`main` @ `2f92661`) | Label |
|----|-----|------------------------------|---------------------------|-------|
| **R-87** | LOW (this file's estimate) | **Another app could put its screen into this app's task.** Before #403 (as its description gives it; the code before was not re-read for this row) `MainActivity` had the default task affinity, the package name, which another app may name as its own; on Android 8 to 10 the launcher could then show that app's screen as ours (`INFERRED`: not run on those versions). **Status: PARTIAL** (#403). **Fixed in the manifest:** `MainActivity` has `taskAffinity=""` and `launchMode="singleTask"`, so no other app's activity shares its affinity, and it is one instance at the root of its own task. **Not established:** the effect on Android 8 to 10, where the attack applies: CI runs Android 11, which keeps the tasks of different apps apart by itself, so `aTaskAnotherAppPreparedIsNotUsed` and `aNotificationReturnsToTheSameScreen` pass there without the fix too (as the description says); the empty affinity is pinned only by the manifest check, the single instance also by `anotherAppStartingItAgainMakesNoSecondOne`. A related attack that starts several activities at once (CVE-2020-0096), on phones without that system patch, may not be stopped by a manifest setting (the description's statement, not examined here). **What a user may notice:** returning to the app by its icon or a notification closes a half-finished share screen (`singleTask`; the description's statement). | `android/app/src/main/AndroidManifest.xml:26-37`; tests `android/app/src/androidTest/kotlin/com/arcium/messenger/ui/TaskHijackInstrumentationTest.kt:68` (`theActivityHasNoAffinityAndOneInstance`), `:117`, `:129`, `:147` (`anotherAppStartingItAgainMakesNoSecondOne`), `:94` (`aForeignStartOfTheRunningAppLeavesItsIntentAlone`, R-57); `android/app/build.gradle.kts:13` (`minSdk = 26`, Android 8) | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` on Android 11 only (the tests, by #403's CI, restated); Android 8 to 10 and a phone `NOT_VERIFIED` |
| **R-88** | LOW (this file's estimate) | **Nothing looked at whether another app's window covered this app's when a touch arrived.** An app allowed to draw over others could hide what is pressed or show something else in its place: lure a touch into "Delete", or cover a fingerprint while a contact is added (`INFERRED`; no such window was drawn in any test). **Status: PARTIAL** (#403). **Fixed:** (1) on Android 12 and later the activity's window asks the system to hide other apps' ordinary floating windows and toasts while it is visible (`setHideOverlayWindows`, with the permission `HIDE_OVERLAY_WINDOWS`); (2) on every version, `RefuseCoveredTouches` drops a gesture that carries the system's mark "a window covers the touched point", cancels what the window had seen of it, and says so, in the three confirmation dialogs (delete contact, reset session, stop sending) and on the add-contact screen; the mark "a window covers ours somewhere else" counts too in a dialog, and on the add-contact screen from Android 11 on. **Not fixed:** every other screen has no touch guard, on purpose, so below Android 12 nothing protects it (there an app that dims the whole display covers ours too, and a guard everywhere would leave the messenger unusable); among them "Resolve" in a chat with a session conflict, which at once marks the messages committed to this device's session as not delivered (they can be sent again), with no dialog and no guard; on Android 8 to 10 a window that covers the fingerprint but not the touched point is not seen on the add-contact screen (there the app's own text handles set the same mark), and the frame of the app's own text toolbar can set the mark for the touched point, so a tap in its empty part is refused; a window of an accessibility service, one that goes away just before the touch and one that comes up after the press set no mark and are not seen. **Not established:** the call of Android 12 is not tested and was not run; the tests set the marks on events themselves, on Android 11 (`addingAContact` checks that the covered tap is noticed, not that "Add contact" stays unpressed); whether a phone sets the marks as assumed. *(Note 2026-12-25, `f88302e`: since PR #412 "Resolve" and "Add contact" ask again in a guarded dialog; still PARTIAL; see "Update 2026-12-25: small leftovers (R-96 fixed, R-88 narrowed)".)* | `android/app/src/main/kotlin/com/arcium/messenger/MainActivity.kt:47`; `android/app/src/main/AndroidManifest.xml:17`; `android/app/src/main/kotlin/com/arcium/messenger/ui/CoveredTouches.kt:47` (`RefuseCoveredTouches`), `:96` (`usesPartialMark`), `:102` (`isCovered`), `:118` (`CoveredTouchGuard`); its uses `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatScreen.kt:216`, `:248`, `:286`, `android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/AddContactScreen.kt:145`; "Resolve" `ChatScreen.kt:346-348`, `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:354`; tests `android/app/src/androidTest/kotlin/com/arcium/messenger/ui/CoveredTouchesInstrumentationTest.kt:105`, `:108`, `:111`, `:114`, `:136`, `:152`, `:181` (`thePartialMarkCountsInDialogsAndFromAndroid11`), `TaskHijackInstrumentationTest.kt:82` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` on Android 11 with marks the tests set (by #403's CI, restated); the attack `INFERRED`; Android 8 to 10, Android 12 and later and a phone `NOT_VERIFIED` |
| **R-89** | LOW (this file's estimate) | **In the contact list a contact's text could look like the app's own words.** Before #403 (as its description gives it; the code before was not re-read) the list drew the last message in the same text element as the app's "⚠ Session conflict", "⚠ Keys on the relay…" and "You: ", so a contact could send a text that read as one of them. **Status: FIXED** (#403), with a remaining item. The second line of a contact is now one of three cases: a warning of the app (an icon and the error colour), the last message's text as it is with nothing of the app's in it (the "You" label an element of its own), or "No messages yet"; which case it is follows from the conversation's state, never from the text. **Remaining:** for a screen reader the difference is only words: a contact can send "Warning from the app" (what is read for the icon), "You" or "No messages yet" (`INFERRED`); on the screen the last differs from the app's line only by its italics. | `android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/ContactPreview.kt:11-27`; `android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/ContactsScreen.kt:110-136` (`PreviewLine`, to `:139`; the icon's description `:116`); tests `android/app/src/test/kotlin/com/arcium/messenger/ui/contacts/ContactPreviewTest.kt:30` (`aContactsTextIsNeverAWarningWhateverItSays`: which case is chosen), `android/app/src/androidTest/kotlin/com/arcium/messenger/ui/ContactPreviewInstrumentationTest.kt:28`, `:40` (how each is drawn) | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #403's CI, restated); a phone `NOT_VERIFIED` |
| **R-90** | LOW (this file's estimate) | **A contact could make the device read much for little: every unread text for the contact list, and the whole outbox for each GONE message.** Before #404 (as its description gives it; the code before was not re-read for this row): `conversation()` decrypted each entry after the last one seen to count the received ones, so the list's cost followed what a contact had piled up; each GONE message read the whole outbox, however few ids it named; and the round's budget was looked at only between pages of up to 256 envelopes, so a page of costly envelopes was worked through whatever it took. Availability and battery only; the contact must be pinned. **Status: FIXED** (#404), with remaining items. **Fixed:** the unread count stops at 100 (`MAX_UNREAD`) and reads nothing further (this device's own texts in between are read too, and not counted; the list shows "99+"; `Conversation` gained `seen_seq`, by which the app marks a chat seen only once its window holds every unread text); each id a GONE names is looked up by itself, one record read; a page is worked through until the round's budget ends or, if later, until 10 s after the page was read (`PAGE_GRACE`), in each of the two passes; at least one envelope per pass is processed, one in progress is finished, and the next round goes on behind what was processed. No wire format, key use, KDF label or stored record format changed (the description's statement; the reviews found none by source). **Remaining (the description's list):** no time was measured on a phone (the tests count reads, queries and envelopes); one envelope is never interrupted, and the work on local state after the passes has no time bound; the outbox and the inbox are one namespace each for all contacts, so listing them still grows with everyone's pending messages; a flood of unread texts still has to be received and stored. **What behaves differently:** a GONE fails only on the damaged record it names, not on any damaged record of the outbox; in a damaged store that holds no entry up to the first unread one, with 100 or more unread, the badge stays. | `crates/mobile-ffi/src/network/chat.rs:320` (`MAX_UNREAD`), `:1913-1924` (`unread`), `:313` (`seen_seq`); `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:131-136` (`showsAllUnread`), `:142-143` (`unreadLabel`); `crates/mobile-ffi/src/network/inbox.rs:530-532`, `crates/mobile-ffi/src/messaging_api.rs:312`, `crates/core-protocol/src/messaging.rs:784-796` (`pending_outgoing_one`); `crates/mobile-ffi/src/network.rs:375` (`PAGE_GRACE`), `:445-447` (`page_end`), `crates/mobile-ffi/src/network/mailbox.rs:96` (the page's end), `:107-110` (the cut); tests `crates/mobile-ffi/src/tests/contact_cost.rs:26`, `:100`, `:110`, `:157`, `:192`, `:241`, `crates/mobile-ffi/src/network/tests.rs:287`, `crates/mobile-ffi/src/tests/beyond_recall.rs:232`; `docs/NET-MESSAGING.md:1380-1398` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #404's runs and CI, restated); times on a phone `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `2f92661`) | Label |
|----|------|----------------------------|-------|
| **R-67** (the app's round has no overall time bound) | Status unchanged (**PARTIAL**), narrowed by #404. The first "Not fixed" item of the row in "Update 2026-12-19: R-59 and R-67 partial, R-60 fixed" no longer holds: a session start that a refusal causes inside a `sync` (`restart_after_refusal`) is now checked against that `sync`'s budget. Past it the refused session is still given up, no connection is opened, and the chat record gets `FLAG_RESTART` (an existing flag, set in one more case), by which a later conversation round whose first `sync` leaves budget makes the start, also with no text queued. New behaviour with it: while that start fails it is tried once in every such round (one connection and one GET_BUNDLE a round for a contact that sent a valid refusal read late and then publishes no usable bundle; #404's fresh check, LOW, `SOURCE_VERIFIED` there, restated); once it succeeds the round passes the contact over, and `FLAG_RESTART` stays set until the contact holds the session, so a session given up again is started again. A failed start after a refusal read within the budget still waits for the next text, unless a restart was already asked for. Past the budget the same branch also ends a conflict, the wait for the contact's session and the switch wait, and deletes the switch's sighting record (#404's review ties this to R-13, whose status is not examined here). Also since #404 a page of the mailbox is cut once the budget is over and 10 s have passed since it was read (R-90). **Still not fixed:** the Kotlin caller adds no timeout around `syncConversations()`; one envelope is never interrupted and the work on local state after the passes has no time bound (R-90); the row's "New cost" (a first `sync` that uses the whole budget in every round holds starts back) is unchanged. | `crates/mobile-ffi/src/network/chat.rs:700-714` (`restart_after_refusal`: the budget check `:708`, the flags `:709-712`), `:1529` (a later round starts by the flag), `:1404-1407` (the doc comment), `:1477` and `:1509` (a contact with a session is passed over), reached from `crates/mobile-ffi/src/network/refusals.rs:308`; test `crates/mobile-ffi/src/tests/contact_cost.rs:262` (`a_refusal_read_past_the_budget_leaves_the_new_start_to_the_next_round`); `android/app/src/main/kotlin/com/arcium/messenger/messaging/MessengerService.kt:353-356`; `docs/NET-MESSAGING.md:1416-1421` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the test, by #404's runs and CI, restated); the retry cost restated from #404's fresh check |
| **R-3** (cost grows linearly with history length) | Status word unchanged (**FIXED for rounds and pages**). The first remaining item of its row in "Update 2026-11-13" ("every namespace listing still scans the whole table") no longer holds since #404: `list_keys_with_prefix` asks the key's index for the range of the namespace's hash, and two tests pin the query plan (`SEARCH kv USING INDEX sqlite_autoindex_kv_1 (k>? AND k<?)`) and the two ends of the range. A listing still reads and decrypts every key name of its own namespace, and the outbox and the inbox are one namespace each for all contacts (R-90). The row's other remaining items are unchanged: the full `chat_entries` stays linear by design; cost on a phone is not measured. | `crates/core-storage/src/lib.rs:259-277` (`list_keys_with_prefix`), `:455` (`LIST_SQL`), `:460-463` (`namespace_range`); tests `:841` (`a_listing_searches_the_key_index_and_does_not_scan_it`), `:859` (`the_range_of_a_namespace_is_every_key_that_begins_with_its_hash`) | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #404's runs and CI, restated) |

**What this section does not change or establish.**

- PRs #378 to #398 and #401 are merged and not recorded here: the Owner named #403 and #404 for this update (#402 is
  the previous section's own PR).
- The scan's other findings have no row. Whether any gets one is the Owner's decision; the report is with the Owner.
- The severities of R-87 to R-90 are this file's estimates, not the scan's, and are the Owner's to change.
- The state of the code before #403 and #404 is restated from their descriptions, not re-read.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite.
- R-18 and R-57 are not re-examined. With `singleTask` a later start of the running app reaches `onNewIntent`, which
  is still not overridden; a new test (`aForeignStartOfTheRunningAppLeavesItsIntentAlone`) shows on Android 11 that
  the activity's stored intent stays the launcher's. That the libraries do not read the new intent stays `INFERRED`,
  as in R-57's row.
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a phone, Android 8 to 10 or Android 12 and later: every Android run above was in an Android 11
  emulator in CI.

---

## Update 2026-12-24: relay bounds (R-54 narrowed, R-43 partial, R-91 … R-93) (`main` @ `32e283a`)

**Snapshot:** `main` @ `32e283a76458974fdf3eb095561bb8c1f41ab9cc`, the merge of PR #406 (parents `9085a45` and `e34dd39`).
This section records what one merged PR changes: #406 (the relay: a cap for one sender, a cap for the bundles,
connections counted per IPv6 /64, the write-ahead log cut after deletions). It was a task the Owner gave the Builder
chat "Arcium 1.38" on a scan of the code (journal D-513; the scan's report is with the Owner, not in this repository,
and was not read for this section). It is not a reconciliation: PRs #378 to #398 and #401 get no row or note here, as
in the two sections before. Every `path:line` below was read at `32e283a`. Nothing was run for this section beyond
reading, `grep`, `git`, and reading the check runs of the PR's head through the GitHub REST API.

**Sources other than the code.** The PR's description. The PR was checked by a separate fresh-context agent (model
Opus) given its diff and the review skills, on `8b074ba`, with tests, 16 mutations, a fuzz of the accounting and
scratch tests of its own (as the description reports it): no critical or high finding; three MEDIUM: two defects (a
start quadratic in the bundles it dropped; a 5 s wait under the state lock while another process reads the database),
fixed after it, and one overstated statement in the documents (a deleted envelope "is taken out of both files"),
reworded; four LOW items documented, and one (misplaced and stale test comments) fixed. Its two blocks say `complete:
no`: parts of some files were not read. **What came after `8b074ba` (those fixes, four more tests, the reworded
documents) was not read by a fresh agent.** The PR was not reviewed by Arcium 2. The Owner's words: «Р114 а» (journal
D-513: rung 3, without Arcium 2, although the path rule names PROTOCOL), «Мерж 406» (D-516), and «Да» to this update
(2026-12-24, in the Builder chat "Arcium 1.38"; the journal is on the `continuity` branch, not in this repository's
tree).

**Runtime evidence.** Restated from the PR's description, by the Builder chat "Arcium 1.38", not run again:

- `cargo test --workspace --locked` with every result line `ok` on `707011a` (the tree before two test-only commits
  in `disk.rs`); `cargo test -p relay --locked` on the final tree: `163 passed; 0 failed; 2 ignored` (the library),
  `10 passed` (the binary), `1 passed` (`tests/memory.rs`). `cargo clippy --workspace --locked -- -D warnings` without
  a warning.
- 55 mutations of the fix by the author, each caught by a test in the end (six survived their first run and were
  closed by tests added since); the six survivors of the fresh agent's 16 are caught too.
- Timings, one run each on a server VM, release build, not a deployed relay: a SEND and a DELETE of one envelope with
  20,000 stored took 0.84 to 0.87 ms with the cut of the log and 0.15 to 0.56 ms without; a start on a file with
  80,000 bundles under the smallest cap took 0.23 s.
- By the fresh agent, in scratch tests (not in the repository): whole deleted envelopes of 150 bytes found in
  `relay.db` after their DELETE was answered (16 of 29 looks under random SENDs and DELETEs; not with envelopes of
  60 bytes, or of 300 to 2,500); the sender-cap probe of R-93 against the request handler.

Check runs, read through the GitHub REST API for this section: 9 of 9 `success` on the merged head `e34dd39` (GitHub's
merge of `main` on top of `fef8f11`; the merge adds only #405's change to this file), whose tree is `32e283a`'s (the
same tree object in `git`). All of this ran on Linux over loopback; no relay is deployed, no IPv6 connection was made,
and nothing ran on a phone.

**Status changes.** R-43: **PARTIAL** (was OPEN). R-54: still **PARTIAL**, narrowed. New rows R-91 (**PARTIAL**), R-92
(**PARTIAL**) and R-93 (**OPEN**). R-28, R-9 and R-85: notes only, their status unchanged. Dated notes were added to
the rows of R-43 in "Update 2026-12-09: version 2 of the first contact, R-39 fixed, R-40 … R-48" and of R-54 in
"Update 2026-12-15: attack-surface review, R-54 … R-81".

### New rows

| ID | Sev | Item and status at `32e283a` | Anchor (`main` @ `32e283a`) | Label |
|----|-----|------------------------------|---------------------------|-------|
| **R-91** | LOW (this file's estimate; #406's fresh check rated the copies left in the database file, against what the documents then said, MEDIUM) | **A deleted or expired envelope stayed in the relay database's write-ahead log.** The database runs in WAL mode with `secure_delete`, which overwrites a deleted row in the database file and does not reach the log: the pages written when the envelope was stored stayed there until SQLite wrote over them (seen before the fix: after a DELETE the `-wal` file still held the envelope's bytes), while the module's comment said deleted rows are overwritten. Whoever reads the relay's disk found ciphertext envelopes with their sender and recipient keys past their deletion. **Status: PARTIAL** (#406). **Fixed:** after every deletion of a stored envelope (DELETE, expiry in a mailbox sent to or fetched from, the relay-wide sweep) the log is checkpointed and cut to nothing (`wal_checkpoint(TRUNCATE)`) before the request is answered, and once at a start, which covers a log left by a relay that was killed. A deletion that names nothing stored causes no cut of its own (it can carry out one that failed earlier and is due again). **Not fixed:** the database file can still hold a copy: SQLite keeps what it moved within a page in unused space that `secure_delete` does not overwrite (found by #406's fresh check in a scratch run, restated; the cause `INFERRED`, SQLite's source not read; predates #406); the log is cut, not overwritten, so the file system's free blocks may keep its bytes; a cut does not wait for another connection that reads the file, and one that fails is said on stderr and tried again a minute later at the earliest (`CUT_RETRY`), the deletion standing meanwhile; a replaced or dropped bundle may stay in the log until the next cut. **New cost:** the cut holds the relay's one state lock (R-28). *(Note 2026-12-25, `39d2aec`: since PR #417 a deletion leaves a row with the sender's key, the length and the time of arrival for up to about two days; see "Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97)".)* | `crates/relay/src/disk.rs:421-440` (`truncate_log`), `:61-72` (the two flags, `BUSY_TIMEOUT`, `CUT_RETRY`), `:367-384` and `:389-406` (the deletions set the flag), `:241` (`load`), `:16-29` (the module's statement of what is cut and what remains); `crates/relay/src/server.rs:629-635` (`State::truncate_log`), `:654-664` (expiry), `:687-717` (the sweep), `:1649` (DELETE), `:959` (the start); tests `crates/relay/src/disk.rs:659`, `:694`, `:719`, `:760`, `crates/relay/src/server.rs:3406`, `:3450`; `docs/NET-MESSAGING.md:553-578`; `docs/RELAY-DEPLOY.md:127-141` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, on files of a few rows, by #406's runs and CI, restated); the copies in the database file `RUNTIME_VERIFIED` once by #406's fresh check, restated; a deployed relay `NOT_VERIFIED` |
| **R-92** | LOW (this file's estimate) | **The relay's limit of connections per address counted exact addresses, so one IPv6 host could take every place.** A host is given at least a /64 and can connect from any address in it; with 32 places per address and 1,024 in all, 32 of its addresses held them all (`INFERRED` from the limits; no IPv6 connection was made). Only on a relay that listens on IPv6: the unit in `docs/RELAY-DEPLOY.md:54` listens on IPv4 only, and the guide calls listening on IPv6 untested. Availability only. **Status: PARTIAL** (#406). **Fixed:** a connection counts under its IPv4 address, also when it arrives as an IPv4-mapped IPv6 address, or under its IPv6 /64 network (`counted_as`), on admission and on release alike. **Not fixed:** a host that was given more than a /64 (a /56 or a /48 is common) still takes every place from 32 of its networks; clients behind one IPv4 address, in one /64 or behind one NAT64 prefix share 32 places; a relay reached through a forwarder on its own host (an onion service, a local proxy) sees every client as one local address, so its limit tells nobody apart (not handled; `docs/RELAY-DEPLOY.md` says so). | `crates/relay/src/server.rs:1056-1068` (`counted_as`), `:1079-1104` (`Open::admit`, `release`); tests `:3536`, `:3553`; `docs/NET-MESSAGING.md:163-172`; `docs/RELAY-DEPLOY.md:167-176` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the two unit tests of the counting, by #406's runs and CI, restated); a real IPv6 connection `NOT_VERIFIED` |
| **R-93** | LOW (this file's estimate; LOW in #406's fresh check) | **The cap for one sender shows a stranger when an owner's round deleted the stranger's envelope.** New with #406, on V2 (V1 has no such cap). A stranger with a key of its own leaves one envelope in the owner's mailbox, fills the rest of its own cap (R-54) with envelopes to a mailbox of its own, and then sends itself new bytes from time to time: the answer is FULL until the owner's device deletes that one envelope, and OK after it. That is when the owner's round deleted it, to within the time between two of the stranger's probes (unless the relay-wide cap is full, which answers FULL too, or the envelope expired, which answers OK too), without filling the owner's mailbox or sending the owner anything more; it tells nothing about anyone else's envelopes. (`docs/NET-MESSAGING.md` says "exactly"; the probes' spacing is the limit.) The same knowledge was already to be had by filling the owner's mailbox (R-9's residual) and by timing GET_BUNDLE during the owner's DELETE (R-28). **Status: OPEN.** Documented, not closed: closing it means giving a sender its room back late or in coarse steps, a design decision for the Owner. *(Note 2026-12-25, `39d2aec`: PARTIAL since PR #417: room comes back at daily marks common to all senders, so in which 24-hour period an owner deletes still shows, not when in it if there is a round in every period; see "Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97)".)* | `crates/relay/src/server.rs:1578-1592` (the two caps, one answer), `:609-623` (`uncharge`), `:1663` (its call at the DELETE: the room is given back then); `docs/NET-MESSAGING.md:262-271` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` once by #406's fresh check against the request handler (a scratch run, restated); over TLS against a running relay `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `32e283a`) | Label |
|----|------|----------------------------|-------|
| **R-54** (one client can fill the relay-wide envelope cap) | Status unchanged (**PARTIAL**), narrowed by #406; severity MEDIUM, unchanged. **Fixed for one key:** on a V2 relay the stored envelopes of one authenticated sender count at most `max_sender_bytes` (64 MiB by default, `--max-sender-bytes`), whatever mailboxes they are in, each one its bytes and 2,432 more (`ENVELOPE_COST` and `MAILBOX_COST`, as if it had a mailbox of its own); a SEND of new bytes past it is answered FULL, bytes already stored are answered OK as before. The sender is the key the connection authenticated with, which the stored envelope names, so a restart counts again from the database. The relay-wide cap also counts 448 for each sender that holds an envelope (`SENDER_COST`), and `MIN_TOTAL_BYTES` grew from 67,968 to 68,416. So one key holds at most a sixteenth of the default cap, and its own 448 beside. The about 435,000 SENDs of 37 bytes that fill the default cap (the note on R-54 in the section on #399, whose "who can fill it … unchanged" no longer holds on V2) now take at least sixteen sender keys. **Not fixed:** a key costs nothing: sixteen keys of the client's own, each on connections of its own, still fill the default cap until their envelopes are 7 days old, and fill it again; the two caps are set apart, so a relay whose `--max-total-bytes` is 64 MiB or less needs `--max-sender-bytes` lowered with it, and nothing warns; V1 knows no sender and has no such cap. **New:** a device at its own cap is refused for every contact, its receipts included, until recipients delete or its envelopes expire (the app then holds each such contact as it does for a full mailbox: by source, no test with the app at the cap); a sender at its cap causes the relay-wide sweep, at most once a minute (R-28); the oracle of R-93. `SENDER_COST` is argued from the map's worst fill, not measured by itself (the memory test's totals hold with and without it, as the description says). *(Note 2026-12-25, `39d2aec`: since PR #417 what a sender's deleted envelopes counted goes on counting for up to about two days; see "Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97)", with R-97.)* | `crates/relay/src/server.rs:187` (`max_sender_bytes`), `:227-236` (the constants), `:361-363` (`sender_charge`), `:369-371` (`sender_field`), `:590-623` (`used`, `sender_of`, `charge_sender`, `uncharge`), `:1578-1592` (the check, and the sweep before the refusal), `:906` and `:940` (V2 only; the load), `:871-879` (the least value); `crates/mobile-ffi/src/network/outbox.rs:109-130`; tests `crates/relay/src/server.rs:3104`, `:3143`, `:3159`, `:3181`, `:3198`, `:3228`, `:3246`, `:3498`, `crates/relay/src/v2_tests.rs:424` (over TLS, with a database and a restart), `crates/relay/tests/binary.rs:224`, `crates/relay/tests/memory.rs:214` (its V2 senders `:159`); `docs/NET-MESSAGING.md:518-531`; `docs/RELAY-DEPLOY.md:177-181`, `:200-210` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #406's runs and CI, restated); the app at the cap `INFERRED` |
| **R-43** (the relay's bundle store has no cap and no expiry) | **PARTIAL** (was OPEN), #406; severity LOW, unchanged. **Fixed: the store is bounded.** All bundles together take at most `max_bundle_bytes` (256 MiB by default, `--max-bundle-bytes`), each its bytes and 768 more (`BUNDLE_COST`). A PUT_BUNDLE that would pass it is still stored, and the bundles put longest ago are dropped for it, from memory and in the same commit from the database, never the putter's own; putting the stored bundle again, which a device does in every round, counts as a put. A start with more bundles than the cap admits drops the first stored. The new bundle is not refused instead, because the app publishes its bundle first in every round and ends the round on a refusal. A bundle still has no lifetime of its own. **Not fixed, and new:** whoever makes keys can push out the bundles of devices that are away (about 95,000 puts of the largest size replace the default store, on V2 each on a connection of its own: one AUTH per connection), and between two rounds of a device that syncs, that device's too, until its next round; until a device whose bundle was dropped syncs again, GET_BUNDLE for it answers NOT_FOUND and nobody can start a conversation with it. Which bundles are gone shows, by GET_BUNDLE, the order in which their owners last put one, also an unchanged one (`INFERRED`, #406's fresh check). The order is kept in memory only: after a restart it is the order first stored, until owners put again. On V1 anyone can still write any owner's bundle. | `crates/relay/src/server.rs:192` (`max_bundle_bytes`), `:242-247` (the constants), `:383-457` (`Bundles`: `put_again` `:414`, `to_drop` `:426`, `insert` `:441`), `:1509-1527` (PUT_BUNDLE), `:945-956` (the start), `:880-888` (the least value); `crates/relay/src/disk.rs:444-472` (`put_bundle`, `delete_bundles`), `:284` (the order loaded); tests `crates/relay/src/server.rs:3302`, `:3334`, `:3352`, `:3471`, `:3498`, `crates/relay/src/disk.rs:784`, `crates/relay/tests/memory.rs:214` (its bundles `:130`), and for the least value `crates/relay/src/server.rs:3246`, `crates/relay/tests/binary.rs:224`; `docs/NET-MESSAGING.md:580-606`; `docs/RELAY-DEPLOY.md:182-187` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #406's runs and CI, restated); the attacker's cost `INFERRED` (arithmetic); the order shown `INFERRED` |
| **R-28** | Status unchanged (PARTIAL). Two new holders of the relay's one state lock since #406. (1) With `--db`, the cut of the write-ahead log after every deletion of a stored envelope (R-91): a checkpoint with its syncs, under the lock, so an authenticated client that sends and deletes makes every request wait for it each time (timed once, see "Runtime evidence"; a disk that is slow to sync takes longer; a deletion of nothing causes no cut of its own, and a cut blocked by another reader fails at once and is not tried again for a minute). (2) The relay-wide sweep now also runs when a sender is at its own cap (R-54), still at most once a minute. A bystander's request latency can show either (`INFERRED`). *(Note 2026-12-25, `39d2aec`: since PR #417 a daily mark is one more holder of the lock, and lets the sweep run again at once; see "Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97)".)* | `crates/relay/src/server.rs:629-635`, `:1649`, `:1587-1589`; `crates/relay/src/disk.rs:421-440`; `docs/NET-MESSAGING.md:311-317` | `SOURCE_VERIFIED`; the timing restated, one run; the latency signal `INFERRED` |
| **R-9** | Status unchanged (**OPEN — narrowed further**). Its residual "a sender who fills the mailbox learns when the owner deletes" has a second, quieter way since #406: R-93. FULL now has one more cause, a sender's own cap, with the same byte. *(Note 2026-12-25, `39d2aec`: since PR #417 the second way shows only the 24-hour period; see "Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97)".)* | `docs/NET-MESSAGING.md:240-248`, `:262-271` | `SOURCE_VERIFIED` |
| **R-85** | Status unchanged (PARTIAL). Its "32 addresses can hold all 1,024 places" now reads "32 addresses, each an IPv4 address or an IPv6 /64 network": R-92. | `crates/relay/src/server.rs:1056-1068` | `SOURCE_VERIFIED` |

**What this section does not change or establish.**

- PRs #378 to #398 and #401 are merged and not recorded here: the Owner named #406 for this update (#405 is the
  previous section's own PR).
- The scan's other findings have no row. Whether any gets one is the Owner's decision; the report is with the Owner.
- The severities of R-91 to R-93 are this file's estimates, not the scan's, and are the Owner's to change.
- The state of the code before #406 is restated from its description, not re-read.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite.
- The scan's fifth item for the relay (GET_BUNDLE can be polled without AUTH, which R-28's and R-9's rows already
  name as a timing probe) was not changed by #406: a limit per connection is undone by a new connection.
- An upgrade edge #406's fresh check noted: a V2 database written by a build from before the sender check (R-9's fix)
  could hold forged sender fields, counted against the key they name until they expire (`INFERRED`; no relay is
  deployed).
- A comment in `crates/mobile-ffi/src/network/outbox.rs` still names only a full mailbox as the cause of FULL.
  *(Note 2026-12-25, `f88302e`: corrected by PR #413.)*
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a deployed relay, a real IPv6 connection or a phone: every run above was on Linux over loopback.

---

## Update 2026-12-25: restarts, answers to repeats, the rekey note (R-49 fixed, R-37 partial, R-41 narrowed, R-94 … R-96) (`main` @ `73edde3`)

**Snapshot:** `main` @ `73edde348d4d758a938eb8e8b209d8aa8074b6d4`, the merge of PR #410 (parents `0437d5c` and
`cea43bd`). This section records what three merged PRs change: #408 (at most one session restart per contact in ten
minutes), #409 (messages that arrive again are answered ever further apart) and #410 (the note of an overdue rekey can
no longer be held back in the ways named below). They were a task the Owner gave the Builder chat "Arcium 1.39" on a
scan of the code (journal D-519; the scan's report is with the Owner, not in this repository, and was not read for this
section). It is not a reconciliation: PRs #378 to #398 and #401 get no row or note here, as in the sections before.
Every `path:line` in the new rows and notes below was read at `73edde3`. Nothing was run for this section beyond
reading, `grep`, `git`, and reading the check runs of the three heads through the GitHub REST API.

**Sources other than the code.** The three PRs' descriptions. Each PR was checked by separate fresh-context agents
(model Opus) given its diff and the review skills, in two or three passes; as the descriptions report it, every MEDIUM
finding of theirs was fixed or documented before the merge, and the last pass on each found nothing above LOW. Their
blocks say `complete: no`: parts of some files were not read. **The last commit of each of the three PRs was not read
by a fresh agent** (#408: a comment and documents; #409: `06342a8`; #410: `cea43bd`). Arcium 2 then read each merged
head, without running a test: #408 NEEDS_DISCUSSION (no defect in the code; the price for users, which was put to the
Owner before the merge word), #409 APPROVE with three nits, #410 APPROVE with one low finding (R-96) and one nit, both
on condition of green CI, which it was; the check of its own report ended FAIL on #409 and
#410, for statements of the report it could not prove or worded too strongly (journal D-520, D-522, D-524; the reports
are in the private review repository). The Owner's words: «Да» to the plan (D-519: rung 4 with Arcium 2 for each),
«Мерж 408» (D-520), «Мерж 409» (D-522), «Мерж 410» (D-524), and «Да» to this update (2026-12-25, in the Builder chat
"Arcium 1.39"; the journal is on the `continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PRs' descriptions, by the Builder chat "Arcium 1.39", not run again:

- `cargo test --workspace --locked` with exit 0 on `80e6cdc` (#408, before a commit of one comment and documents and
  the merge of `main`), on `06342a8` (#409) and on `cea43bd` (#410; `mobile-ffi`: `607 passed; 0 failed; 3 ignored`,
  `core-crypto`: `299 passed; 0 failed`). `cargo clippy --workspace --locked -- -D warnings` with exit 0 on each.
- Mutations by the author: #408 ten, all caught; #409 twenty-five, one not caught (the removal of a guard that a later
  commit had made a second one); #410 nineteen, all caught.
- By #408's fresh agent, in a scratch test (not in the repository): a contact restarting and withdrawing at random, four
  seeds of 60 s each with the interval set to 6 s, consumed 15 or 16 one-time prekeys in ten intervals.

Check runs, read through the GitHub REST API for this section: 9 of 9 `success` on each merged head (`06671de`,
`06342a8`, `cea43bd`); each merge commit's tree is its head's (the same tree object in `git`). All of this ran on Linux
over loopback; no relay is deployed and nothing ran on a phone.

**Status changes.** R-49: **FIXED** (was OPEN), with remaining items. R-37: **PARTIAL** (was OPEN). R-41: still
**PARTIAL**, its item (b) narrowed. New rows R-94 (**PARTIAL**), R-95 (**PARTIAL**) and R-96 (**OPEN**). R-21,
R-14, R-13 and R-1: notes only, their status unchanged. Dated notes were added to the rows of R-37 in "Update 2026-12-06: the
«Arcium 1.2» expert pass, re-verified", of R-41 and R-49 in "Update 2026-12-15: version 3, R-41 partial, R-49 … R-53",
of R-21 in "Update 2026-11-18: R-21 partial" and "Update 2026-11-20: R-21 beyond 32 chains", and of R-13 in "Update
2026-12-17: R-13 after the withdrawal notice, R-84's tests, F-3's count".

### New rows

| ID | Sev | Item and status at `73edde3` | Anchor (`main` @ `73edde3`) | Label |
|----|-----|------------------------------|---------------------------|-------|
| **R-94** | LOW (this file's estimate) | **One contact could keep every other contact from starting or resetting a session, by restarting its own over and over.** A bundle holds one one-time prekey, and every accepted restart of an established session consumes it. A handshake another contact built from that bundle is then refused and has to be made again, and refusals go to one contact at most once in ten minutes. Nothing limited how often one pinned contact could restart, so one that fetched each new bundle and restarted at once could win every time. Found by the scan; that it works against a live relay was not shown. Availability only, and only by a contact the user added. **Status: PARTIAL** (#408). **Fixed:** within ten minutes (`RESTART_INTERVAL`) of the last restart accepted from a contact, or of its last withdrawal, no restart by it is accepted: its handshake stays recorded, its first message is dropped unchecked and comes again from the contact. A withdrawal with a new handshake behind it, which replaces a session without the restart path, counts as one restart; if the contact had already restarted or withdrawn within the interval, its first messages make no session and wait on the relay, and this device starts the next one. **Not fixed:** one contact can still take the prekey about twice per interval and three times in a burst; several contacts acting together each have their own interval; the times are in memory, so a new process accepts one restart per contact at once. Only a bundle with several one-time prekeys would end the contention, and that is another bundle format. **New cost:** a user's second reset within ten minutes takes effect only once the interval is over and the first message was sent again (at most 5 minutes later), or later still if another contact consumes the prekey meanwhile, since the restart is then refused and made again; and what the contact writes meanwhile on the old session reads `NotDelivered`; a restart followed by a withdrawal and a new start within the interval ends in a conflict a user has to resolve; on a phone the interval may last longer than ten minutes, since the clock it uses does not run in deep sleep (`INFERRED`, not measured). | `crates/mobile-ffi/src/network.rs:429` (`RESTART_INTERVAL`), `:277` (`restarts`); `crates/mobile-ffi/src/network/inbox.rs:168-187` (the check before a restart is tried), `:147-149` (first messages that wait), `:344-372` (`restart_due`, `must_wait_for_ours`, `note_restart`); `crates/mobile-ffi/src/network/refusals.rs:252-257` (a withdrawal counts); `crates/mobile-ffi/src/network/chat.rs:1374` (goes with the contact); `crates/mobile-ffi/src/responder.rs:225-230` (the prekey consumed); tests `crates/mobile-ffi/src/tests/restart.rs:1077`, `:1091`, `:1166`, `:1185`, `:1210`, `:1233`, `:1248`; `docs/NET-MESSAGING.md:2387-2416` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, over a local relay, by #408's runs and CI, restated); the attack before the fix `INFERRED` |
| **R-95** | LOW (this file's estimate) | **A relay that accepts the answers to repeated messages and drops them opens a gap in the answering device's sending chain.** An answer (a receipt or a GONE) leaves the outbox once the relay said it stored it, and is not sent again. Each one dropped is one position the contact never receives. Past `MAX_FAR_SKIP` (100,000) in one chain the contact reads nothing more of that chain, and needs a reset (R-14's remaining item); unlike a relay that only withholds, the harm outlasts the relay's interference. With an answer a minute for each repeated message (R-37), the operator of a V2 relay could bring that about as fast as it had old messages to repeat (`INFERRED`). Found by the scan. **Status: PARTIAL** (#409, by the same change as R-37). **Fixed: the pace.** While the contact sends nothing new, a session answers at most once an hour of each kind in the long run, so 100,000 positions take years (`INFERRED`, arithmetic). **Not fixed:** the answers never stop for good, a new message of the contact starts the waits again at one minute, and a new process answers at once; receipts for new messages that a relay accepts and drops open the same gap, one position each, as before. Sending a stored receipt again instead would need receipts kept after the relay accepted them, a change of what is stored. *(Note 2026-12-26, `03eba91`: since PR #419 a round commits one receipt for all new messages of a contact, and answers to repeats also need room; see "Update 2026-12-26: what one contact can make a device send (R-97 partial, R-98)".)* | `crates/mobile-ffi/src/network/inbox.rs:626-651` (`answer_due`, whose comment names the gap), `:672-685` (`contact_heard`), `:731-769` (`answer_session`); `crates/core-crypto/src/ratchet.rs:65` (`MAX_FAR_SKIP`); tests as for R-37; no test drops the answers to the limit; `docs/NET-MESSAGING.md:1115-1122` | `SOURCE_VERIFIED` (the mechanism, the waits); the stop past the limit rests on R-14's rows; the attack and its times `INFERRED` |
| **R-96** (A410-1, Arcium 2 on #410) | INFO (this file's estimate; low in Arcium 2's review) | **A note of an overdue rekey set by the clock can stay up too long.** The note text does not say which of the two rules set it, and `past && shown` (R-49 below) keeps any note that is up once a fourth offer in a row is out. So if a note set by the clock is up, a round makes the third offer and ends before it looks at the note again (a process death, an error, or a plain `sync`, which the app does not call), and the fourth offer, 24 hours or more later, is made before any round looks at the note again, with the contact silent since the third, then the note stays until the contact's answer is accepted or the session is another (or another note is written over it). A false warning, which can lead a user to a reset that was not needed; no key, text or session is affected. **Status: OPEN.** Told to the Owner before the merge; the fix is a task of its own. *(Note 2026-12-25, `f88302e`: FIXED by PR #413, and reproduced by a test first; see "Update 2026-12-25: small leftovers (R-96 fixed, R-88 narrowed)".)* | `crates/mobile-ffi/src/network/chat.rs:1515-1517` (the rules), `:1469` (the first `sync`, which can make the offer), `:1614-1628` (`drop_ended_rekey_note`, which covers the round's second `sync` only); `crates/mobile-ffi/src/network.rs:863-865` (`sync`) | `INFERRED` from the source; not reproduced by a test |

### Notes on rows above

| ID | Note | Evidence (`main` @ `73edde3`) | Label |
|----|------|----------------------------|-------|
| **R-49** (the overdue note can be missed on a phone that syncs rarely) | **FIXED** (was OPEN), #410; severity LOW, unchanged. **Fixed: the row's case.** Before a round makes the offer again it notes that the rekey was overdue until then (`overdue_seen`), and the round then sets the note from that too; once set by the count, the note stays until an answer is accepted or the session is another (or another note is written over it). A test runs a phone that syncs once a day. **Also fixed, not in the row:** a relay that cuts every round short, or breaks every round, kept offers from being made, so there was nothing to count. The note now also shows when an offer has been due by the clock for a day and was not made though the contact was heard: two days after an outstanding offer, eight days after the last one or the session's start. This one is set only in a round that accepted a new message (of any contact). **Remaining:** `overdue_seen` is in memory, so a process that dies between the offer and the note does not set it until the contact is heard again (a note already up stays); what R-41 (b) below lists as unflagged; false notes, which design 8.5 lists (a contact back after two days, until its answer arrives; a phone back after two days whose round breaks or is cut short, until one goes through; steps of the clock that make three offers within minutes; an old message of the contact that arrives late and counts as hearing it), and R-96. None of #321's options O1 to O5 is claimed here to be the one built. | `crates/mobile-ffi/src/network/rekey.rs:84-95` (noted before the offer); `crates/mobile-ffi/src/network.rs:272`; `crates/mobile-ffi/src/network/chat.rs:1492-1523` (the note), `:1597-1601` and `:1614-1628` (looked at again after the second `sync`); `crates/core-crypto/src/ratchet/rekey.rs:50`, `:349-376` (`rekey_overdue`, `offered_past_overdue`, `rekey_stalled`); tests `crates/mobile-ffi/src/tests/rekey.rs:553`, `:606` (once a day), `:645`, `:666`, `:702`, `:741`, `:787`, `:826`, `crates/core-crypto/src/ratchet/rekey_tests.rs:1210`, `:1238`; `docs/NET-MESSAGING.md:1048-1075`; `docs/PQ-REKEY-V3-DESIGN.md:771-843` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, with set clocks over a local relay, by #410's runs and CI, restated); a phone `NOT_VERIFIED` |
| **R-41** (a session's keys, once stolen, stay open to a recording adversary who later has a quantum computer) | Status unchanged (**PARTIAL**). Its item (b) narrowed by #410: a relay can still keep every rekey from completing, but the initiator's note now also shows on a phone that syncs rarely (R-49) and when the relay cuts or breaks every round. **Still not flagged:** a relay that also holds back all the contact's messages; one that slows each rekey to just under the limits (up to about twelve days each, design 8.5); one that passes an offer and its answer and then drops everything this device sends, whose texts then stay undelivered. An offer due by the message count alone and never made is flagged only on the eighth day. The rekey, its schedule and its stored record did not change: the ratchet gained two functions that only read. Items (a), (c) and (d) unchanged. | as for R-49; `docs/PQ-REKEY-V3-DESIGN.md:771-843` | `SOURCE_VERIFIED`; the twelve days restated (a scratch run of #410's fresh check) |
| **R-37** (a relay that replays texts it already delivered makes the recipient's store and ratchet grow) | **PARTIAL** (was OPEN), #409; severity LOW, unchanged. **Fixed: the pace, and the growth per message.** For each session, one receipt at the end of a round names up to 256 of the messages that arrived again, and the next ones wait 1, 2, 4, 8, 16 and 32 minutes and then 60 after the one before (`ANSWER_CAP_MINUTES`); GONE messages follow the same waits, counted apart. What arrives while a wait runs is noted, up to 1,024 messages per session and kind (`NOTED_PER_SESSION`), and named by the next answers. A text repeated every minute for about two hours draws 8 receipts, where it drew one a minute. The notes and waits belong to one session and are dropped with it. **Not fixed:** growth is slowed, not ended: about one answer an hour of each kind per session for as long as the repeats last, each still a ratchet message with a send-id record that is never deleted; each new text, OPEN or rekey carrier of the contact starts the waits again at one minute, so one that a relay lets through draws up to one more answer of each kind; a new process starts from nothing. **New, documented:** a receipt for more than four messages is larger than 256 bytes (up to 12 in 512, and so on), so its size shows roughly how many were repeated; "delivered" can reach a sender whose receipts were lost up to about an hour later than before, more if many messages are noted ahead of its own; with two processes on one database, messages found in a round in which the other process replaces the session can be named on the new one (the app runs one messenger). *(Note 2026-12-26, `03eba91`: since PR #419 answers to repeats also take from a room for answers per contact, and can wait longer for it; see "Update 2026-12-26: what one contact can make a device send (R-97 partial, R-98)".)* | `crates/mobile-ffi/src/network/inbox.rs:626-792` (`answer_due`, `note_answer`, `contact_heard`, `commit_answers`, `answer_session`, `name_gone`, `receipts_again`), `:839-854` (`receipt_again`, `answer_wait`); `crates/mobile-ffi/src/network.rs:418`, `:422`, `:1284-1285`; `crates/mobile-ffi/src/lib.rs:823` (`session_origin`); `crates/mobile-ffi/src/network/wire.rs:479` (`client_id::receipts`); tests `tests::repeats` (`crates/mobile-ffi/src/tests/repeats.rs:64`, `:100`, `:126`, `:162`, `:249`, `:311`, `:415`); `docs/NET-MESSAGING.md:1115-1143` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, the minute set by a test aid, by #409's runs and CI, restated); the pass's run of 20 minutes not repeated |
| **R-21** (a late message whose skipped key was evicted is lost, and its sender keeps resending it) | Status unchanged (**PARTIAL — narrowed further**). The LOW residual in its row of "Update 2026-11-18: R-21 partial" (a sender that does not act on a GONE draws a later one at most once a minute), and the same pace in its row of "Update 2026-11-20: R-21 beyond 32 chains", is slowed since #409 as R-37 is, and messages past the first 256 of a round are no longer left to arrive again: up to 1,024 are noted for the next GONE. Whoever writes the mailbox can crowd those places too, as the first of those rows says of the 256. **New cost:** a sender whose GONE was lost, or whose message is found while a wait runs, can see `NotDelivered` up to about an hour later than before, more if many messages are noted ahead of it. | `crates/mobile-ffi/src/network/inbox.rs:709-784`; tests `crates/mobile-ffi/src/tests/repeats.rs:126`, `:453`, `crates/mobile-ffi/src/tests/beyond_recall.rs:581` | `SOURCE_VERIFIED` |
| **R-14** | Status unchanged (**PARTIAL — narrowed**). One more way to its gap past `MAX_FAR_SKIP`, a relay that drops the answers it draws, is R-95. | as for R-95 | `SOURCE_VERIFIED` (the mechanism) |
| **R-13** (a false conflict dead-ends the conversation) | Status unchanged (**PARTIAL — narrowed**). The way out, a reset on either device, takes effect late since #408 if the same contact restarted or withdrew within the ten minutes before, and can then end in a conflict again (R-94). | as for R-94; `docs/NET-MESSAGING.md:2397-2408` | `SOURCE_VERIFIED` |
| **R-1** | Status unchanged (FIXED). Two contacts racing for the one one-time prekey is still settled by a refusal and a new start; one contact repeating that race is R-94. | as for R-94 | `SOURCE_VERIFIED` |

**What this section does not change or establish.**

- The scan's other findings have no row. Whether any gets one is the Owner's decision; the report is with the Owner.
- The severities of R-94 to R-96 are this file's estimates, not the scan's or a review's, and are the Owner's to change.
- The state of the code before the three PRs is restated from their descriptions, not re-read.
- The anchors these rows cite in earlier sections are not re-read; those rows keep the snapshots they cite.
- Three small inaccuracies are known and not fixed: the comment of `commit_answers` says a failure leaves the messages
  noted, which does not hold for those of the current round if reading the session's origin fails (they are found again
  when they arrive again); the comment of the test at `crates/core-crypto/src/ratchet/rekey_tests.rs:1210` counts from
  "a completed rekey" where the code counts from the last offer; a stray space in the test table of
  `docs/NET-MESSAGING.md`.
  *(Note 2026-12-25, `f88302e`: all three are gone since PR #413; see "Update 2026-12-25: small leftovers (R-96 fixed, R-88 narrowed)".)*
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a deployed relay, V2 over TLS, Tor or a phone: every run above was on Linux over loopback.

## Update 2026-12-25: small leftovers (R-96 fixed, R-88 narrowed) (`main` @ `f88302e`)

**Snapshot:** `main` @ `f88302e65e69287ccaeb9a39510b433c72310008`, the merge of PR #413 (parents `3f616ea`, the merge
of PR #412, and `dcb6ba3`). This section records what two merged PRs change: #412 (the chat's "Resolve" and "Add
contact" ask again in a dialog) and #413 (R-96, and messages to answer again that a failed read lost). They are the
small leftovers of earlier tasks, which the Owner told the Builder chat "Arcium 1.41" to finish (journal D-526). It is
not a reconciliation. Every `path:line` in the notes below was read at `f88302e`. Nothing was run for this section
beyond reading, `grep`, `git`, and reading check runs and job logs through the GitHub REST API.

**Sources other than the code.** The two PRs' descriptions. Each PR was read by a fresh-context agent (model Opus)
given its commit: REQUEST_CHANGES on the first version of both, APPROVE on the increment. On #413
it did not read the last commit (comments only) and calls its reviews incomplete, since it read large files in part.
Arcium 2 read #413 at `5acc77e`, without running a test: APPROVE on condition of green CI, which it was, with two low
findings (below); the check of its own report ended FAIL for wording and for a build it could not run again, without
refuting the verdict. The merged head `dcb6ba3` is `5acc77e` plus GitHub's merge of #412, which Arcium 2 did not read;
the PR's own diff is the same before and after it (`git diff`). Arcium 2 was not run on #412 (rung 3). The Owner's
words: «Да, делай все три PR по плану», «Мерж 412», «Мерж 413» (2026-12-25, in that chat; journal D-526 and D-527, on
the `continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PRs' descriptions, by the Builder chat "Arcium 1.41", not run again:

- #413: `cargo test --workspace --locked` at `8e7bcf2`, which differs from `5acc77e` in comments only: every result
  line ok, 0 failed (`mobile-ffi`: `613 passed; 0 failed; 3 ignored`). Eleven mutations, all caught; five of them ran
  on `7f6d242`, whose code they break has not changed since.
- #412: three mutations in one CI build, each caught by its own test.

Read through the GitHub REST API: 10 of 10 check runs `success` on #412's head `b3a9b3c`, 9 of 9 on `dcb6ba3`; each
merge commit's tree is its head's. The core's tests ran on Linux over loopback, the app's on an Android 11 emulator.

**Status changes.** R-96: **FIXED** (was OPEN), with remaining items. R-88: still **PARTIAL**, narrowed. R-49 and R-37:
notes only, their status unchanged. Dated notes were added to the rows of R-96 and R-88 to the last list of the
section before this one, and to the last list of "Update 2026-12-24: relay bounds (R-54 narrowed, R-43 partial, R-91
… R-93)".

### Notes on rows above

| ID | Note | Evidence (`main` @ `f88302e`) | Label |
|----|------|----------------------------|-------|
| **R-96** (a note of an overdue rekey set by the clock can stay up too long) | **FIXED** (was OPEN), #413; severity INFO, unchanged. The row's case was reproduced by a test before the fix. **Fixed:** an offer that is made while the count has not set the note (at most three offers unanswered, and the rekey not overdue) first drops a note that is up, in every kind of round, so a fourth offer finds none to keep unless the drop failed. If the drop fails, that is reported and the offer is made all the same. The session's state is read again after the drop: if another round heard the contact meanwhile and set the note by the count, `overdue_seen` brings it back at the next `sync_conversations` of the same messenger. **Remaining (Arcium 2's L1 and L2, both low there, not reproduced):** a process death after such a drop and before that update loses the note the other round had set, until the contact is heard again; an error or a process death between the drop and the stored offer leaves neither, and the note comes back only in a round that accepts a new message. Both are a missed or late warning. And if the drop before the fourth offer fails and the record can be written again later, the false note stays as before (`INFERRED`). No key, text or session is affected. The other order, the offer first, would leave the false note after a process death. | `crates/mobile-ffi/src/network/rekey.rs:84-111`; `crates/mobile-ffi/src/network/chat.rs:1499-1517` (the rules), `:1613` (`drop_ended_rekey_note`), `:1626` (`drop_rekey_note`); `crates/mobile-ffi/src/network.rs:273`; tests `crates/mobile-ffi/src/tests/rekey.rs:744`, `:800`, `:841`, `:881`; `docs/NET-MESSAGING.md:1069-1072`; `docs/PQ-REKEY-V3-DESIGN.md:807-809` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, with set clocks over a local relay, by #413's runs and CI, restated); the remaining items `INFERRED` |
| **R-88** (touches under another app's window) | Status unchanged (**PARTIAL**), narrowed by #412. Two items its row lists as not fixed no longer hold as written. **"Resolve"** now only opens a dialog that says what is given up; the dialog has the touch guard, on every Android version. The chat screen itself still has none, on purpose. **Adding a contact** asks again in a dialog that shows the name and the fingerprint; there the mark "a window covers ours somewhere else" counts on every version, so on Android 8 to 10 a window that covers the fingerprint and not the button is noticed there, if it covers part of the dialog and the system sets the mark as assumed. One that covered only the screen's fingerprint is not, and the user has to compare again in the dialog. The add-contact screen itself is as it was. **New cost:** one more touch for each; below Android 12, while another app's window covers any part of the dialog (one that dims the display, a floating bubble), a conflict cannot be resolved, and on Android 8 to 10 a contact cannot be added, until it is closed (`INFERRED` from the marks). **Still not fixed:** the other items of the row. **Not established:** as in the row (the tests set the marks themselves, on Android 11); how the dialogs look with a very large font, where in landscape the notice of a refused touch could squeeze the fingerprint's part, which scrolls (`INFERRED`). | `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatScreen.kt:326`, `:388-402`; `android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/AddContactScreen.kt:154-176`, `:187-206`; `android/app/src/main/kotlin/com/arcium/messenger/ui/CoveredTouches.kt:99`; tests `android/app/src/androidTest/kotlin/com/arcium/messenger/ui/CoveredTouchesInstrumentationTest.kt:119`, `:123`, `:149`, `android/app/src/androidTest/kotlin/com/arcium/messenger/e2e/TwoDeviceMessengerTest.kt:182-184` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` on Android 11 with marks the tests set (by #412's CI, restated); Android 8 to 10, 12 and later and a phone `NOT_VERIFIED` |
| **R-49** (the overdue note can be missed on a phone that syncs rarely) | Status unchanged (**FIXED**). R-96, which its row names among the remaining items, is fixed, with the remaining items above. | as for R-96 | `SOURCE_VERIFIED` |
| **R-37** (a relay that replays texts it already delivered makes the recipient's store and ratchet grow) | Status unchanged (**PARTIAL**). What a round found to answer again is no longer lost when the store cannot be read as it is noted (R409-1, Arcium 2 on #409), with two exceptions: a message beyond recall, if there are no earlier notes that name its session (a GONE on another session could make the contact give up a text that can still be read); and anything put beside earlier notes whose session turns out to have been replaced, which is dropped with them. Such a message is found again when the contact sends it again. The limit of 1,024 per session and kind still applies. | `crates/mobile-ffi/src/network/inbox.rs:732-742`, `:775-795` (`note_unplaced`); `crates/mobile-ffi/src/network.rs:413-433`; tests `crates/mobile-ffi/src/tests/repeats.rs:416`, `:456`; `docs/NET-MESSAGING.md:1147-1151` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #413's runs and CI, restated) |

**What this section does not change or establish.**

- #413 also corrects comments and documents, among them two files that called the relay's envelope lifetime a fixed 7
  days. Older design documents still do.
- #412 also makes the two-device test read the screen again when Compose refuses a read. The failure it answers came in
  2 of 100 runs (journal D-503), so green runs do not show that it is gone.
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a deployed relay or a phone.

## Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97) (`main` @ `39d2aec`)

**Snapshot:** `main` @ `39d2aecf3f0c2c85512d0776f5c36c2c738af77c`, the merge of PR #417 (parents `9a8d702` and
`3d21d80`). This section records what that one PR changes, at R-93. It is not a reconciliation. Every `path:line` in
the tables below was read at `39d2aec`. Nothing was run for this section beyond reading, `grep`, `git`, and reading
check runs through the GitHub REST API.

**Sources other than the code.** The PR's description. Two fresh-context agents (model Opus) read it, each given a
commit: the first read `ca0cce7` and found that spaced-out envelopes still showed the time of an owner's last round
(fixed by the second commit); the second read `e879d8a` and had five low findings, four fixed by the third commit,
one documented (below). Neither read that third commit. Figures marked as from a report are in the agents' reports to that chat, not in the PR's description. Arcium 2 read `3d21d80`, without running a test:
NEEDS_DISCUSSION, no defect found in the code, four points on the price of the change (R-97 and the remaining items
below); the check of its own report ended FAIL, since its second verification did not finish. The Owner's words in the
Builder chat "Arcium 1.43": «Да» to the design, a second yes to the longer wait, «Проверка 417», and «Мерж 417» after
those points were put to them (2026-12-25; journal D-530 and D-531, on the `continuity` branch, not in this
repository's tree).

**Runtime evidence.** Restated from the PR's description, by the Builder chat, not run again: `cargo test --workspace
--locked` at `3d21d80`, 1415 passed, 0 failed (`relay`: `180 passed; 0 failed; 2 ignored`); the attack test, put into
`9a8d702`, fails there at the answer after the owner's round; 50 mutations, each caught by a test in the end; the
second agent's 6,500 random scripts, in which only 7, all with the relay's clock set back by hours and a restart,
answered a sender differently for rounds at other times of the same days. Read through the GitHub REST API: 9 of 9
check runs `success` on `3d21d80`; the merge commit's tree is its tree. All on Linux, over loopback or against the
request handler.

**Status changes.** R-93: **PARTIAL** (was OPEN). New: R-97, **OPEN**. R-54, R-9, R-28 and R-91: notes only, their
status unchanged. Dated notes were added to the rows of R-93, R-54, R-28, R-9 and R-91 in "Update 2026-12-24: relay bounds (R-54
narrowed, R-43 partial, R-91 … R-93)".

### New finding

| ID | Severity | Finding and status | Evidence (`main` @ `39d2aec`) | Label |
|----|----------|--------------------|----------------------------|-------|
| **R-97** | MEDIUM (this file's estimate; LOW in #417's first fresh review) | **A contact can use up what a device may send, for up to about two days.** New in this form with #417, on V2. A device answers every text, OPEN and rekey carrier it accepts with a receipt of its own, one for each, and each receipt is an envelope that counts for the device under the relay's cap for one sender (64 MiB by default, about 24,900 of the smallest envelopes). Since #417 it goes on counting after the contact deleted it, until a daily mark (R-93). So a contact that sends such messages and deletes the receipts fills the device's cap; the device is then answered FULL for every contact, its receipts included, until room comes back. Its texts wait in the app and are sent again. It takes about 24,900 such messages, less what the device itself has sent in that time, and as much of the contact's own cap, so one contact can do nearly all of it and two are enough; it can be done again after each mark. Texts are seen by the user; OPENs and rekey carriers are not shown, so a modified client may do it unseen (by source; no limit on their number was found where they are settled, and the core was not searched for one). Deleting the contact gives no room back. **Before #417** a deleted receipt gave its room back at once, and receipts left undeleted took at most one mailbox for each contact (4,096 envelopes, about 11 MB), so it needed about six contacts. **Status: OPEN.** Told to the Owner before the merge. The Builder's proposal, not started: one receipt for everything a round accepts from a contact, OPENs and rekey carriers included (the message can already name 256), as a task of its own (`mobile-ffi`, rung 4) before a relay is deployed; it makes the attack dearer and does not end it. *(Note 2026-12-26, `03eba91`: PARTIAL since PR #419: one receipt for a round, and a room for answers per contact; the way through refused handshakes is R-98; see "Update 2026-12-26: what one contact can make a device send (R-97 partial, R-98)".)* | `crates/mobile-ffi/src/network/inbox.rs:556-578` and `:849-855` (one receipt for each); `crates/mobile-ffi/src/network/outbox.rs:109-130` (a refused contact waits); `crates/mobile-ffi/src/network/wire.rs:89` (`MAX_RECEIPT_IDS`); `crates/relay/src/server.rs:751-765` (`keep_room`), `:1817-1827` (the check); `docs/NET-MESSAGING.md:544-550` | `SOURCE_VERIFIED`; the relay's side `RUNTIME_VERIFIED` once by #417's first fresh agent against the request handler (24,966 receipts, then FULL to another contact; from its report); the numbers of contacts and the way without texts `INFERRED`; with the app `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `39d2aec`) | Label |
|----|------|----------------------------|-------|
| **R-93** (the cap for one sender shows a stranger when an owner's round deleted the stranger's envelope) | **PARTIAL** (was OPEN), #417; severity LOW, unchanged. **Fixed:** the room of an envelope its recipient deleted no longer comes back at the DELETE. It goes on counting for its sender until one of the relay's daily marks, the same for every sender and at a random distance from midnight UTC: the first after the deletion, but not before the second after the envelope was last sent; or until the envelope would have expired, once a sweep finds that. The same bytes sent again meanwhile go into that room, with the time they had while the envelope would still live, and are not refused for the sender's cap (a full mailbox or a full relay still answers FULL). So if the owner has a round in every one of these 24-hour periods, the answers under this cap do not show when in the period it is, also with spaced-out envelopes, resends and restarts. **Remaining:** (1) in which periods an owner deletes a stranger's envelopes still shows; (2) a period late, the time of an owner's last round before a whole period without one, to within the spacing of the envelopes sent before; a relay that was down for a period, or whose clock jumped over one, makes such a period for every owner; (3) after the relay's clock was set back by hours and it was restarted, answers can differ within a period; (4) the other ways to the same knowledge are as they were: a full mailbox (R-9), the time of answers during a DELETE (R-28), and the relay-wide cap, where a DELETE still makes room at once. **New costs:** R-97; a ceiling on what one device can send, about 12,400 of the smallest envelopes a day with its receipts, where there was none for deleted ones; and at rest, with `--db`, a row for each deleted envelope, for up to about two days and until the next request after the mark: the sender's key, the length, the time it was stored, the period in which the room comes back, and a hash of the recipient and the envelope without a secret, against which someone who has the envelope's bytes can test a recipient. An earlier build run on the file leaves these rows until this build opens it again. The table, and a column that keeps the period in which a stored envelope was last sent again, are added to a file of an earlier build, V1's too; the schema's version stays 1. | `crates/relay/src/server.rs:235-256` (the constants), `:435-442` (the hash), `:456-482` (`release_period`, `room_phase`), `:751-805` (`keep_room`, `new_period`), `:1798-1808` (a resend of stored bytes), `:1817-1874` (the check, and storing into kept room), `:1905-1935` (DELETE); `crates/relay/src/disk.rs:209-235` (the table and the column), `:420-516`, `:596-635`; tests `crates/relay/src/server.rs:3537`, `:3571`, `:3618`, `:3669`, `:3729`, `:3823`, `:3921`, `crates/relay/src/v2_tests.rs:491`, `:756`; `docs/NET-MESSAGING.md:262-283`, `:552-590` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #417's runs and CI, restated); a mark passing in real time on a running relay `NOT_VERIFIED`; item 3 `RUNTIME_VERIFIED` once by the second fresh agent (restated) |
| **R-54** (one client can fill the relay-wide envelope cap) | Status unchanged (**PARTIAL**). One key still holds at most 64 MiB of the relay-wide cap, now with what its deleted envelopes counted. The relay-wide cap counts 320 for each such room (`KEPT_COST`), less than any envelope counted, so a deletion still makes room there. **New:** room kept can fill it by itself, with nothing stored: about 3.3 million deleted envelopes, from about 122 keys, for up to about two days (arithmetic); that is dearer than filling it with stored envelopes (sixteen keys, for their lifetime). The 448 for a sender (`SENDER_COST`) now also counts one that has only room kept. "Until recipients delete" in its row of "Update 2026-12-24: relay bounds" no longer holds: a device at its own cap waits for a mark. | `crates/relay/src/server.rs:235-241`, `:716-721` (`used`); `crates/relay/tests/memory.rs:215` | `SOURCE_VERIFIED`; the memory by the test (restated); filling the cap `INFERRED` |
| **R-9** (a reader of a mailbox learns whom its owner has pinned) | Status unchanged (**OPEN — narrowed further**). Of the two ways a sender learns when the owner deletes, the quieter one (R-93) now shows only the 24-hour period, with R-93's remaining items; filling the mailbox still shows the moment. | `docs/NET-MESSAGING.md:240-283` | `SOURCE_VERIFIED` |
| **R-28** | Status unchanged (**PARTIAL**). A new holder of the relay's one state lock: the first request after a daily mark gives back all room due, in memory and in the database. In the first fresh agent's run (release build, synthetic rows) it took 0.2 s for 300,000 rooms and 2.26 s for 3,300,000, about as many as the default relay-wide cap admits; the second agent measured to 1,500,000 (0.67 s, from its report). A mark also lets the relay-wide sweep run again at once, inside the minute it otherwise waits. A DELETE also writes a row for each envelope, and a sweep reads the room kept as well; the cost of the rows in a large DELETE was not measured. | `crates/relay/src/server.rs:779-805`, `:902-951`, `:1725`, `:1905-1923`; `crates/relay/src/disk.rs:596-635`; `docs/NET-MESSAGING.md:575-577` | `SOURCE_VERIFIED`; times restated |
| **R-91** (a deleted envelope stayed in the relay database's log) | Status unchanged (**PARTIAL**). **New since #417:** a deletion itself leaves a row, with the sender's key, for up to about two days (R-93, new costs). Rows that go at a mark, in a sweep or at a start are cut from the log as deleted envelopes are; one that goes because its bytes were sent again causes no cut, and can stay in the log until the next one. | `crates/relay/src/disk.rs:459-485`, `:495-516` (no cut); `crates/relay/src/server.rs:804`; tests `crates/relay/src/disk.rs:796`, `crates/relay/src/server.rs:3921` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, restated) |

**What this section does not change or establish.**

- The severity of R-97 is this file's estimate, and the Owner's to change.
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a deployed relay, a phone, or the app at its sender cap.
- `docs/NET-MESSAGING.md:546-550` names only texts as a way to use up a device's cap; OPENs and rekey carriers are
  missing there, for a later change.

## Update 2026-12-26: what one contact can make a device send (R-97 partial, R-98) (`main` @ `03eba91`)

**Snapshot:** `main` @ `03eba913b3cc93835c9d69760f0642e118bc459d`, the merge of PR #419 (parents `0b93c09` and
`a3c7ec1`). This section records what that one PR changes, at R-97. It is not a reconciliation. Every `path:line` in
the tables below was read at `03eba91`. Nothing was run for this section beyond reading, `grep`, `git`, and reading
check runs through the GitHub REST API.

**Sources other than the code.** The PR's description. One fresh-context agent (model Opus) read `0a3b4ed`:
REQUEST_CHANGES, text only, eight findings, no way found to lose a receipt, show a text twice or mark one delivered
falsely; then the commit that answered them, `19967b1`: APPROVE. It did not read the last commit `a3c7ec1` (one
document and one comment). Arcium 2 read `a3c7ec1`, without running a test: NEEDS_DISCUSSION, no defect that blocks a
merge, three nits and the prices of the change; the check of its own report ended FAIL (the report explains wrongly
when its first nit can happen). The Owner's words in the Builder chat "Arcium 1.44": «Да, делай предел на ответы
каждому контакту», «Проверка 419», and «Мерж419» after those prices were put to them (journal D-533 and D-534, on the
`continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PR's description, by the Builder chat, not run again: `cargo test --workspace
--locked` at `19967b1`, 1431 passed, 0 failed (`mobile-ffi`: `626 passed; 0 failed; 3 ignored`); 27 mutations of the
new code, each caught by a test. Read through the GitHub REST API: 9 of 9 check runs `success` on `a3c7ec1`; the merge
commit's tree is its tree. The new tests of the room (`tests::answer_room`) run on Linux, over loopback, against a V1 relay,
with the room's clock set by a test aid; none of them fills the default cap.

**Status changes.** R-97: **PARTIAL** (was OPEN). New: R-98, **OPEN**. R-37 and R-95: notes only, their status
unchanged. Dated notes were added to the rows of R-97, R-37 and R-95 in the two sections of 2026-12-25 that
hold them, and to the row of R-12 in "Update 2026-11-13: R-12 fixed" (`mark_read`).

### New finding

| ID | Severity | Finding and status | Evidence (`main` @ `03eba91`) | Label |
|----|----------|--------------------|----------------------------|-------|
| **R-98** | MEDIUM (this file's estimate, as R-97) | **A contact that refuses every handshake can use up what a device may send.** Found while R-97 was fixed; with the same harm, since #417. When a contact refuses the handshake of a session this device started and nothing confirmed yet, the device gives that session up and, in the same round while its budget lasts, starts another from the contact's current bundle. Each start sends a new handshake and an OPEN, 7,168 bytes of the relay's cap for one sender as the relay counts, and they go on counting after the contact deleted them (R-93). No interval limits how often this happens: the 10 minutes of `REFUSAL_INTERVAL` are for the refusals this device sends, those of `RESTART_INTERVAL` for restarts accepted from the contact, and the room for answers (R-97, below) does not count handshakes. Only the pace of the rounds limits it, and that room comes back after up to about two days. About 9,400 refusals, one a round, within that time fill the default cap, and the device is then answered FULL for every contact until room comes back. By the app's waits between quiet rounds that is about 10 hours with the app on screen (4 s) and about 78 in the background (30 s), so in the background alone one contact's refusals take up to about 39 MiB, over half of the cap; a round that accepted something shortens the next wait to 1.5 s (arithmetic, by the waits alone). The 9,400 take about 24 MiB of the contact's own cap, so one contact can be enough. It needs a session that this device starts: the contact can bring one about by withdrawing its own, or wait for a text or a reset. Texts committed on each session given up read `NotDelivered`. **Status: OPEN.** Told to the Owner before the merge of #419. Limiting it changes when a session starts again after a refusal, so it is a task of its own (rung 4), before a relay is deployed. *(Note 2026-12-27, `83d2a2b`: FIXED since PR #421: a session this device starts takes from the contact's room for answers; see "Update 2026-12-27: sessions started for a contact that refuses them (R-98 fixed, R-97 narrowed)".)* | `crates/mobile-ffi/src/network/refusals.rs:272-315` (`take_refusal`); `crates/mobile-ffi/src/network/chat.rs:700-734` (`restart_after_refusal`); `crates/mobile-ffi/src/network.rs:539`, `:543` (the two intervals); `android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundRules.kt:50`, `:58`, `MessengerService.kt:315`, `:376` in the same directory (the waits); `docs/NET-MESSAGING.md:553-556`, `:1236-1239` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` once by the Builder chat in a scratch test, not kept (20 refusals drew 143,360 bytes, restated); filling the cap `INFERRED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `03eba91`) | Label |
|----|------|----------------------------|-------|
| **R-97** (a contact can use up what a device may send, for up to about two days) | **PARTIAL** (was OPEN), #419; severity MEDIUM, unchanged. Its row named one way, a receipt for each message. Two more were found by reading and are bounded with it: answers to messages that arrive again (R-37), up to 256 ids in 16,384 bytes about once a minute for receipts and as often for GONE while the contact also sends something new, which cost the contact almost no new room (about 30 hours for one contact against a device that is always connected, arithmetic, not run); and an answer of 2,048 bytes to a rekey offer, at most one a round, with no other limit found. **Fixed:** a round commits one receipt at each of its ends for all texts, OPENs and rekey carriers of a contact that have none, more only past 256; and receipts, answers to repeats and answers to rekey offers take from one room per contact, counted as the relay counts: 4 MiB come back in 48 hours, at most 512 KiB are saved up, and a new process starts at 64 KiB. What the room does not allow waits: messages in the inbox without a receipt (so a crash or a failed round loses none), repeats in the notes of R-37, a rekey answer as owed in the ratchet state. A receipt for 256 messages needs no room, since they cost the contact 36 times as much. **Remaining:** (1) R-98; (2) contacts together: with what lies outside the room (receipts for 256, this device's own rekey offers, its refusals) one contact draws at most about 9 MiB in two days, a seventh of the default cap, so about seven contacts fill it, fewer the more the device sends itself (arithmetic; not counting new processes, nor the sessions this device starts, R-98); (3) the room is in memory, so each new process gives a contact 64 KiB more; (4) the room is a fixed share of the default cap, so where a relay has a lower one, a contact can take a larger part of it. **New costs:** "delivered" shows late once a contact's room is used up, a few minutes as a rule, and in a new process after about 24 rounds with something to receipt; a sender whose receipts were lost can wait beyond the hour of R-37; a receipt withheld when the contact replaces the session reaches it on the new one, where its text already reads `NotDelivered`; and a receipt for more than four messages shows by its size roughly how many. *(Note 2026-12-27, `83d2a2b`: remaining item (1), R-98, is fixed by PR #421, and the estimate in item (2) now includes the sessions this device starts; the rest stands; see "Update 2026-12-27: sessions started for a contact that refuses them (R-98 fixed, R-97 narrowed)".)* | `crates/mobile-ffi/src/network.rs:478-521` (the constants), `:1338-1341`, `:1418-1420` (both ends of a round), `:1485-1540` (`room_clock`, `answer_room`, `spend_room`, `answer_ids`); `crates/mobile-ffi/src/network/inbox.rs:634-765` (`owe_receipt` to `receipts`), `:904-915` (answers to repeats); `crates/mobile-ffi/src/network/rekey.rs:79-90`; `crates/mobile-ffi/src/network/chat.rs:2194-2208`; `crates/core-protocol/src/messaging.rs:644` (`send_also_as`); tests `crates/mobile-ffi/src/tests/answer_room.rs:77-457`, `crates/core-protocol/src/messaging/tests.rs:169`, `:214`, `:238`; `docs/NET-MESSAGING.md:544-556`, `:1192-1242` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #419's runs and CI, restated); the totals and the numbers of contacts `INFERRED`; a full cap, a V2 relay and a phone `NOT_VERIFIED` |
| **R-37** (a relay that replays texts it already delivered makes the recipient's store and ratchet grow) | Status unchanged (**PARTIAL**). Answers to repeats now also need room (R-97), leave that of six first receipts, and do not go while a first receipt waits. So they can wait for room on top of the waits of its row: from an empty room about 13 minutes for up to 4 messages and about 18 for 125 or more, longer while new texts of the contact use the room as fast as it grows. The first receipts no longer grow by one message for each text: a round commits one for all, with a send-id record for each as before, in the same form, and one more for a receipt that names several. | `crates/mobile-ffi/src/network/inbox.rs:904-915`; `crates/mobile-ffi/src/network.rs:514-518`; `docs/NET-MESSAGING.md:1228-1232`; test `crates/mobile-ffi/src/tests/answer_room.rs:256` | `SOURCE_VERIFIED`; the minutes `INFERRED` (arithmetic) |
| **R-95** (a relay that accepts answers and drops them opens a gap in the sending chain) | Status unchanged (**PARTIAL**). Receipts for new messages open the gap more slowly: one position, or two, for a round's messages of a contact, not one each, and no more of them than the room allows, except receipts for 256. | `crates/mobile-ffi/src/network/inbox.rs:675-745` | `SOURCE_VERIFIED`; the pace `INFERRED` |

**What this section does not change or establish.**

- The severities of R-97 and R-98 are this file's estimates, and the Owner's to change.
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a deployed relay, a phone, or the app at its sender cap.
- Three nits of Arcium 2 were left as they are: a receipt can go without room for fewer than 256 messages if some were
  receipted during the round by `mark_read`, which the app's code does not call, or by another instance on the store;
  `mark_read` answers `false` both for "read before" and for "not marked yet"; and `Recovery.artifact_committed` can
  read true because of another instance's receipt, which nothing decides by.
- The last item of "Update 2026-12-25: the sender cap and deleted envelopes (R-93 partial, R-97)", that
  `docs/NET-MESSAGING.md` names only texts, no longer holds. But its lines 553-556 (R-98) do not say how long the about 9,400 rounds
  take, and `docs/PQ-REKEY-V3-DESIGN.md:984-985` does not say that a carrier can now share its receipt with other
  messages; both for a later change.

## Update 2026-12-27: sessions started for a contact that refuses them (R-98 fixed, R-97 narrowed) (`main` @ `83d2a2b`)

**Snapshot:** `main` @ `83d2a2baba3782c45205ee78350e02c050e65eae`, the merge of PR #421 (parents `615e3b8` and
`3221184`). This section records what that one PR changes, at R-98 and R-97. It is not a reconciliation. Every
`path:line` in this section was read at `83d2a2b`. Nothing was run for this section beyond reading, `grep`, `git`, and
reading check runs and one job log through the GitHub REST API.

**Sources other than the code.** The PR's description. One fresh-context agent (model Opus) read `0994a16`, the first
of the PR's two commits: APPROVE, no way past the room found and no lasting stuck state; two gaps in the tests and
stale comments, answered by `3221184`, which it did not read; it calls its review incomplete, since it read the large
files in part. Arcium 2 read `3221184`, without running a test (as the PR's description gives it; the report is in a
private repository): APPROVE on condition of the new tests green in CI, which they were, with no finding that blocks a
merge (its nit is below). The check of its own report ended FAIL; its last confirmed finding is about a sentence of
the report on that check, not about the code. The Owner's words in the Builder chat "Arcium 1.44": «Да, делай общий
запас», on a plan of three options, «Проверка 421. Давай, делай.», «Мерж 421» (journal D-536 and D-537, on the
`continuity` branch, not in this repository's tree).

**Runtime evidence.** Restated from the PR's description, by the Builder chat, not run again: `cargo test --workspace
--locked` at `3221184`, 1435 passed, 0 failed (`mobile-ffi`: `630 passed; 0 failed; 3 ignored`); ten mutations of the
new code, each caught by a test in the end (one after a test was extended). An earlier full run, on `0994a16` beside
two other builds, had one failure, `tests::far_skip::the_wait_counts_from_the_first_arrival`, a test with real waits
in code the PR does not touch; it passed 5 of 5 times by itself and in the run above. Read through the GitHub REST
API: 9 of 9 check runs `success` on `3221184`, the four new tests `ok` in the log of its `core-rust` job; the merge
commit's tree is its tree. The tests run on Linux, over loopback, against a V1 relay, with the room's clock set by a
test aid; none of them fills the default cap.

**Status changes.** R-98: **FIXED** (was OPEN), with remaining items. R-97: still **PARTIAL**, narrowed. Dated notes
were added to the rows of R-98 and R-97 in "Update 2026-12-26: what one contact can make a device send (R-97 partial,
R-98)".

### Notes on rows above

| ID | Note | Evidence (`main` @ `83d2a2b`) | Label |
|----|------|----------------------------|-------|
| **R-98** (a contact that refuses every handshake can use up what a device may send) | **FIXED** (was OPEN), #421; severity MEDIUM, unchanged. **Fixed:** a session the network layer starts takes 7,168 bytes, its handshake and its OPEN as the relay counts them, from the contact's room for answers (R-97), and none starts while that room holds less. The room is asked at both places that start one, so for every reason: a refusal, a withdrawal, a reset, a queued text. That allows nine starts without waiting in a new process, up to 73 from a full room, then one in about 5 minutes. A refused session is given up all the same; without room the request to start again is kept in the store, texts not yet committed stay queued, and a later round of `sync_conversations` starts the session. A start that fails takes no room. **Remaining:** (1) what R-97 leaves, items (2) to (4) of its note of 2026-12-26: several contacts together; 64 KiB more, nine starts, for each new process; a larger share where a relay's cap is lower than the default; (2) the room does not tell whose request a start was, so a user who resets a session many times in a row waits too, about 5 minutes for each start, and receipts and starts of one contact can make each other wait; and nothing on the screen says why a start waits (this last from the first agent's review); (3) the room is asked and charged under two takings of its lock, so a charge by another thread in between could let one start more through (Arcium 2, a nit, which did not check whether two rounds can run at once; the app runs its rounds one at a time, so this needs another caller of the library); (4) a start whose commit has an unknown outcome, which needs a storage fault, is not charged (from the PR's description); (5) the exported `start_session` does not ask for room; the app does not call it. | `crates/mobile-ffi/src/network.rs:523-527` (`SESSION_START_CHARGE`), `:1519-1535` (`room_to_start`, `spend_room_to_start`); `crates/mobile-ffi/src/network/wire.rs:166-170`; `crates/mobile-ffi/src/network/chat.rs:708-726` (`restart_after_refusal`), `:1564-1575` (the conversation pass); tests `crates/mobile-ffi/src/tests/answer_room.rs:528-686`; `android/app/src/main/kotlin/com/arcium/messenger/messaging/MessengerService.kt:168`, `:353-355` (rounds one at a time); `docs/NET-MESSAGING.md:1214-1224`, `:1246-1250` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, by #421's runs and CI, restated); the 73 and the 5 minutes `INFERRED` (arithmetic); items (3) and (4) read from the source, not reproduced; a V2 relay, a full cap and a phone `NOT_VERIFIED` |
| **R-97** (a contact can use up what a device may send, for up to about two days) | Status unchanged (**PARTIAL**), narrowed by #421: remaining item (1) of its note of 2026-12-26 is gone. The estimate there, at most about 9 MiB for one contact in two days, a seventh of the default cap, now includes the sessions this device starts, since they take from the same room; it still does not count new processes. Items (2) to (4) stand: about seven contacts together, the room in memory, the fixed share of the default cap. | `crates/mobile-ffi/src/network.rs:478-527`, `:1502-1544`; `docs/NET-MESSAGING.md:544-554`, `:1190-1230` | `SOURCE_VERIFIED`; the totals and the number of contacts `INFERRED` (arithmetic) |

**What this section does not change or establish.**

- The severities of R-97 and R-98 are this file's estimates, and the Owner's to change.
- A green check run is not a proof of correctness, and the reviews are analysis, not proof.
- Nothing about a deployed relay, a phone, or the app at its sender cap.
- Both items that the last list of "Update 2026-12-26: what one contact can make a device send (R-97 partial, R-98)"
  leaves for a later change no longer hold: #421 replaced the lines of `docs/NET-MESSAGING.md` about R-98, and
  `docs/PQ-REKEY-V3-DESIGN.md:984-986` now says that a carrier can share its receipt.

## Update 2026-12-29: a reset cut off by a process death (R-99 fixed, R-55 narrowed) (`main` @ `53c2ee2`)

**Snapshot:** `main` @ `53c2ee28df40cabf3f0ebf997e59a11ac2aad573`, the merge of PR #426 (parents `523ef48` and
`1d110d6`). This section records what that one PR changes: the new row R-99, and R-55. It is not a reconciliation.
Every `path:line` in this section was read at `53c2ee2`. Nothing was run for this section beyond reading, `grep`,
`git`, and reading check runs and one job log through the GitHub REST API.

**Sources other than the code.** The PR's description. R-99 was found by the Builder chat "Arcium 1.47" with an 8-hour
fuzzing run of the message-receive path in a temporary copy (journal D-548). One fresh-context agent (model Opus) read
`9ce8c25`, the first of the PR's three commits: changes needed, two defects of the fix itself (a damaged record of one
contact ended the round for every contact; a conflict resolution on another thread could be taken for a cut reset),
both answered in `639e91c`, which it then approved; it did not read the last commit, `1d110d6` (comments and one
document). Arcium 2 read `1d110d6`, without running a test (the report is in a private repository): APPROVE, three
nits. The check of its own report ended FAIL: four of its statements were wrong or unproven, none shown to be a defect
of the change; the PR's description says what the Builder found on each. The Owner's words in that chat: «Чини»,
«Зарускай» (the paid review), «Мерж 426» (journal D-549 and D-550 for the task and the reviews, on the `continuity` branch, not in this
repository's tree).

**Runtime evidence.** Restated from the PR's description, by the Builder chat, not run again: `cargo test --workspace
--locked` at `639e91c`, 0 failed (`mobile-ffi`: `638 passed; 0 failed; 3 ignored`); nine mutations of the new code,
each caught by a test; the fuzzing input that found R-99 ends in undelivered texts without the change and passes with
it; one more hour of the fuzzing harness on the fixed code, 62,419 runs without a finding. Read through the GitHub
REST API: 9 of 9 check runs `success` on `1d110d6`, the PR's eight new tests `ok` in the log of its `core-rust` job;
the merge commit's tree is its tree. The tests run on Linux, over loopback; a process death is an exit at one of the
program's named crash points, not a power loss.

**Status changes.** R-99: new, **FIXED**, with remaining items. R-55: still **PARTIAL**, narrowed; severity MEDIUM,
unchanged. Dated notes were added to the rows of R-55 in "Update 2026-12-15: attack-surface review, R-54 … R-81" and
"Update 2026-12-19: R-55 partial, R-61 and R-57 fixed".

| ID | Severity | Finding and status at `53c2ee2` | Evidence | Label |
|----|----------|------------------------------|----------|-------|
| **R-99** | LOW (this file's estimate) | **A reset cut off by a process death beside the contact's own start left the conversation stuck.** Both people start a session before either accepts the other's. On the device with the smaller identity key the user resets, and the app dies after the session's first message (the OPEN) was abandoned and before the session was removed. The contact makes a session from the OPEN alone, so it could never accept that one, unless it had accepted it before. The next round then recorded the conflict of the two starts, which this device may not resolve; a second reset was refused (`resolve the session conflict instead`); and the contact's device, resolving it, waited for an OPEN that never came. Texts written afterwards were not delivered. The user's only way out was to delete the contact on the resetting device and add it again, which loses the history there. Otherwise the state lasted until the contact's prekeys named in the old handshake were used up or rotated out (up to about two weeks): the contact then refuses that handshake, which the resetting device keeps sending, and the session starts again (`INFERRED`, not run). No attacker is needed and nothing is disclosed: availability only. **Status: FIXED**, PR #426. **Fixed:** a session of this device's own that nothing confirmed and whose OPEN's send record reads abandoned is recognised as a cut reset, from records that existed before; the next round of `sync_conversations` completes the reset before it reads the mailbox, and so does `reset_session`, also under a recorded conflict; the conflict flag goes with the session, and the new session starts as after any reset (within the limits of R-94 and R-98). A cut restart after a refusal leaves the same state and is completed the same way. A cut conflict resolution is told apart by the wait it records first. No message, envelope or stored format changed. **Remaining:** (1) a text written after the death and before the next round is committed to the unusable session and reads `NotDelivered`; (2) if the contact had accepted the session and its answer is read before the next round's check, the session is confirmed and the cut reset is not completed: the conversation works, but the restart the user asked for has not happened (this needs another caller of `sync`; the app calls only `sync_conversations`, which checks first); (3) a cut resolution, then a refusal, then a cut reset of the session made after it is completed only by a second call, or by resolving if a conflict shows; (4) no test of its own covers a cut restart after a refusal that a whole round completes (Arcium 2, a nit; one temporary run by the Builder passed). | `crates/mobile-ffi/src/network/chat.rs:1467-1484` (`reset_was_cut_off`), `:1487` (`give_up_and_restart`), `:1520-1533` (the round), `:1281-1289` (`reset_session`), `:584-592` (`restart_requested`), `:1814` (the crash point); `crates/mobile-ffi/src/network.rs:836-846` (the OPEN, the only message a session is made from); the old state's end: `crates/mobile-ffi/src/network/outbox.rs:190-205`, `crates/mobile-ffi/src/lib.rs:376-377`, `crates/mobile-ffi/src/network/inbox.rs:91`, `crates/mobile-ffi/src/network/refusals.rs:292-315`, `crates/mobile-ffi/src/network/chat.rs:719-730`, `crates/mobile-ffi/src/prekeys.rs:129`; tests `crates/mobile-ffi/src/tests/dead_end.rs:969`, `:983`, `:1016`, `:1033`, `:1062`, `:1087`, `:1125`, `:1151`; `docs/NET-MESSAGING.md:2503-2518`, `:2617-2630` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the finding, the fix and the tests, by the Builder's runs and CI, restated); how the old state ended by itself `INFERRED`; a phone and a power loss `NOT_VERIFIED` |

### Notes on rows above

| ID | Note | Evidence (`main` @ `53c2ee2`) | Label |
|----|------|----------------------------|-------|
| **R-55** (a crash inside `reset_session`) | Status unchanged (**PARTIAL**), narrowed by #426. "A cut reset or resolution is not completed by a round" no longer holds for a reset that left this device's own unconfirmed session with its OPEN abandoned, except as R-99's remaining item (3) says. It still holds for a reset cut before the OPEN was abandoned, for a reset of an established session, and for a resolution: no round completes them, only calling again does, and until then the old session stays. If a conflict was recorded meanwhile, a reset cut before the OPEN was abandoned cannot be called again (it is refused): the conflict is resolved instead. | `crates/mobile-ffi/src/network/chat.rs:1274-1281`, `:1285-1286` (the refusal), `:1467-1484`; `docs/NET-MESSAGING.md:2617-2630`; tests `crates/mobile-ffi/src/tests/dead_end.rs:1016`, `:1033`, `crates/mobile-ffi/src/tests/restart.rs:888` (`a_reset_killed_after_its_marks_never_sends_a_marked_text`) | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, restated) |
| **R-38** (one contact whose session cannot be read or recovered stops the exchange with every contact) | Status unchanged (OPEN, LOW). The check #426 adds to the start of a round reports an error and goes on, for a chat record or an OPEN's send record that cannot be decoded beside an unconfirmed session. The refresh of each contact on the line after it still ends the round for every contact at its first error, and a chat record that cannot be decoded still ends it after the mailbox was read, both as before the PR; the test shows only that another contact's text arrives. | `crates/mobile-ffi/src/network/chat.rs:1525-1532`, `:1574-1587`; test `crates/mobile-ffi/src/tests/dead_end.rs:1087` | `SOURCE_VERIFIED`; the refresh's error not run |

**What this section does not change or establish.**

- The severity of R-99 is this file's estimate, and the Owner's to change.
- A green check run is not a proof of correctness, a fuzzing run without a finding is not a proof of absence, and the
  reviews are analysis, not proof.
- The fuzzing harness and its inputs are not in this repository.
- `docs/NET-MESSAGING.md:2508` says the contact's device "would wait for the OPEN for good"; by R-99 above that wait ends
  once the prekeys of the old handshake are gone. The document is not changed here.
- Of PRs #422 to #425, merged since the previous section's snapshot, nothing is recorded here.

---

## Update 2027-01-02: background receive after a reboot (R-100, 1.2 A-6) (`main` @ `82b8916`)

**Snapshot:** `main` @ `82b891699250bba5e2928ecd24ca2fb16ce6eb73`, the merge of PR #431 (parents `84f8d01`, the merge
of PR #430, and `1a78465`). This section records what PR #431 changes for the 1.2 A-6 item, and the new row R-100. It
is not a reconciliation. Every `path:line` in this section was read at `82b8916`. Nothing was run for this section
beyond reading, `grep`, `git`, and reading check runs and job logs through the GitHub REST API.

**Sources other than the code.** The PR's description. The owner's first run on two real devices (a debug
build of `400a5e0`; journal D-557) showed that nothing arrived after a reboot until the app was opened, as the 1.2 A-6 item says. One
fresh-context agent (model Opus) read `b26db1b`, the first of the PR's commits, and then the follow-up `9bb58ad`; R-100
is its finding. The later head `1a78465` only merges the base. Arcium 2 was not run. Android's rules are from
developer.android.com, read through a fetching agent ("Behavior changes: Apps targeting Android 15 or higher",
"Restrictions on starting a foreground service from the background", "Support Direct Boot mode").

**Runtime evidence.** Read through the GitHub REST API: 10 of 10 check runs `success` on `1a78465`, whose tree is the
merge commit's. In its job logs: the two-device job restarts Bob's emulator with background receive on, and Alice's
next text is delivered with nobody opening his app (`bob: restarted (boot_count 1 -> 2); the service runs, the app is
not on screen`, `E2E steps=38 passed=38 failed=0`); the instrumentation tests, `tests=81 failures=0 errors=0
skipped=0`. Restated from the PR's description: eight mutations, each caught. All emulators are API 30 without a screen
lock. Nothing of this PR ran on a phone.

**Status changes.** The 1.2 A-6 item: its reboot half no longer holds; its other half (`START_NOT_STICKY`) is unchanged.
R-100: new, **OPEN**. Dated notes were added to the 1.2 A-4 and A-6 items and to the row of R-18 in "Update 2026-11-14: option A
(R-13), R-19 and background receive".

| ID | Severity | Finding and status at `82b8916` | Evidence | Label |
|----|----------|------------------------------|----------|-------|
| **R-100** | LOW (this file's estimate; #431's fresh review rated it MEDIUM; the PR then stated the limit in the texts and left the behaviour unchanged) | **On a phone with full-disk encryption, a reboot may start background receive before anyone unlocked it.** New with #431. The receiver relies on Android calling an app that is not `directBootAware` only after the first unlock. That stage exists with file-based encryption. Android's Direct Boot page speaks of phones with full-disk encryption (`ro.crypto.type=block`) running Android 7.0 through 12, and the app's `minSdk` is 26. On such a phone, unless it asks for the PIN or password before Android starts (`INFERRED`), with the switch on, someone who restarts it while it is locked may get the store opened, its key in the process's memory and the relay contacted with the lock screen never passed; before #431 the app had to be opened first. The store's contents are not shown, and neither notification appears on the lock screen. The identity is not at risk: a key is created only when neither the key blob nor the store exists. **Status: OPEN**, stated in `android/README.md` and the code's comments, not in Settings. A check of the lock state in the receiver would stop the relay contact only: `ArciumApp.onCreate` opens the store before any receiver runs. Closing it needs the check before the store is opened, and a later start once the phone is unlocked, as a separate task on the Owner's word. | `android/app/src/main/kotlin/com/arcium/messenger/messaging/BootReceiver.kt:9-12`, `:17`; `android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundReceiveService.kt:153-154`, `:162-181`, the lock-screen setting `:205`, `:216`, `:234`, `:251`; `android/app/src/main/kotlin/com/arcium/messenger/ArciumApp.kt:20-21`, `:25-29`; `android/app/src/main/AndroidManifest.xml:56-63`; `android/app/build.gradle.kts:13` (`minSdk`); `android/app/src/main/kotlin/com/arcium/messenger/security/MasterKeyProvider.kt:96-101` (`load`); `android/README.md:128-130`; `android/app/src/main/kotlin/com/arcium/messenger/ui/settings/SettingsScreen.kt:173-174` | `SOURCE_VERIFIED` (the code and texts); what such a phone does `INFERRED`, no such phone was tried |

### Notes on rows above

| ID | Note | Evidence (`main` @ `82b8916`) | Label |
|----|------|----------------------------|-------|
| **1.2 A-6** (background receive does not start after a reboot) | Closed for a reboot, by #431. While the user has background receive on, a `BOOT_COMPLETED` receiver starts the same service under the same conditions (the switch, a relay, notifications allowed, start-up Ready). The receiver is disabled in the manifest and enabled only with the switch, so with the switch off a reboot does not start the app (the component's state is tested, a reboot with the switch off is not). If the store cannot be opened then, nothing is started, created or retried until the user opens the app and, if it shows the error, taps "Try again". **Remaining:** after Android ends the process, nothing runs until the app is opened or the phone restarts; after the user forces the app to stop, nothing runs until the app is opened, a restart included; clearing the app's data erases the switch, and the receiver may stay enabled until the app next starts, so one reboot could start it (`INFERRED`, not tried); Android's "Restricted" battery setting or a manufacturer's settings can prevent the start. | `android/app/src/main/kotlin/com/arcium/messenger/messaging/BootReceiver.kt:17`; `android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundSettings.kt:31-50`; `android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundReceiveService.kt:74`, `:162-181`; `android/README.md:124-134`, `:169-178`; tests `android/app/src/test/kotlin/com/arcium/messenger/messaging/BootStartTest.kt:33`, `android/app/src/androidTest/kotlin/com/arcium/messenger/messaging/BootReceiveInstrumentationTest.kt:71`, `:81`, `:93`, `:102`; `android/e2e/two_devices.py:242`, `:388` | `SOURCE_VERIFIED`; `RUNTIME_VERIFIED` (the tests, API 30, job logs of `1a78465`); phones and battery settings `NOT_VERIFIED` |
| **R-18** (Android hardening) | Status unchanged (**PARTIAL**; (b) deferred). The note of 2026-11-14 said the service does not start the process without the user. Since #431 a reboot does, for a user who turned background receive on: from the first unlock the store is open, its key in memory, with the app not opened (Settings says so); on a phone with full-disk encryption possibly before the first unlock (R-100). The store is opened whenever the switch is on, also with no relay set or notifications off: only the service's start checks those. An unlocked-device or user-authentication requirement for the wrapping key, item (b), would now bear on that start. | `android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundReceiveService.kt:162-181`; `android/app/src/main/kotlin/com/arcium/messenger/ArciumApp.kt:14-22` (`onCreate`); `android/app/src/main/kotlin/com/arcium/messenger/ui/settings/SettingsScreen.kt:173-175`; `android/README.md:188-193` | `SOURCE_VERIFIED` |
| **1.2 A-4** (`targetSdk` 34 with a `dataSync` foreground service) | Unchanged. What the pass stated from memory about Android 15 is now read in Android's documentation: for an app that targets SDK 35 or later a `dataSync` service may run 6 hours in total in 24 in the background (reset when the user opens the app), and may not be started from `BOOT_COMPLETED`. `BootStartTest` fails if the target is raised while the service type is one barred at boot. Google Play's target rule is still `NOT_VERIFIED`. | `android/app/build.gradle.kts:14`; `android/app/src/test/kotlin/com/arcium/messenger/messaging/BootStartTest.kt:57` | `SOURCE_VERIFIED`; the rule from Android's documentation |

**What this section does not change or establish.**

- The severity of R-100 is this file's estimate, and the Owner's to change.
- A green check run is not a proof of correctness, and the review is analysis, not proof.
- Waiting for the first unlock was not run anywhere: the emulators have no screen lock.
- PR #430 (button colours, the message field above the navigation bar, no icon badge for the permanent notice) was
  merged between the snapshots; its review found no security finding, and nothing of it is recorded here. Of the other
  PRs merged since the previous section's snapshot (#427 to #429), nothing is recorded here either.

---

## Prioritized remaining work

For new work, see "Next engineering tasks (2026-11-06)" above; this list is kept as history. Regenerated 2026-09-29 from the tables above; the 2026-07-19 list is superseded. Order is
the reviewer's suggestion, not a commitment, and every item needs its own task, its own PR
and an explicit owner instruction (crypto and protocol changes are never bundled).

1. **F-3** (PSI padding convention) is done, merged in PR #118 (`ed5737c`); the circuit hash
   it set, `dd3bda7c…b919`, is what a devnet deploy would freeze (no deployment is
   established).
2. **F-4**, **F-14** server-set anchoring and the result-delivery gap — with the MXE deploy;
   behaviour is `NEEDS-HOME`.
3. **F-5** (pin actions by commit SHA, version `cargo-audit`, retire the archived release
   actions in `monthly-backup.yml`) is done, merged in PR #116 (`fbf7243`). **H-10** (pin
   `Cargo.lock`) is done by A-3.7, merged in PR #114.
4. **F-9** is done for the store's own master key, merged in PR #120 (`e0e825c`): identity
   load errors fail closed and identity creation is create-only. A wrong, lost or replaced
   master key still reads as "no identity" (`MasterKeyProvider` creates a new key when its
   blob is missing); that path needs its own owner-scoped task (see F-9, scope).
   *(Updated 2026-11-06.)* That task is done for Android start-up, merged in PR #133 (`090bb17`). A missing,
   corrupted or unusable blob with an existing store now blocks start-up without creating a key or an
   identity. Still open: a recovery flow (none exists), backup/transfer and physical-device verification,
   and the unchanged Rust-level `Ok(None)` for a different key (see "Update 2026-11-06: master-key loss at
   start-up").
5. **H-2, H-6, H-7** the remaining memory-hygiene items (H-1, H-3, H-4, H-5 were closed by A-3.1, merged in PR #105; H-11 and H-12 by A-3.2, merged in PR #106; H-13 by A-3.3, merged in PR #107; H-14 by A-3.4, merged in PR #108; H-15 by A-3.6, merged in PR #112), and **H-9**, whose upstream-supported partial hardening (`hmac 0.13.0` and `sha2 0.11.0` with `zeroize`; `hkdf 0.13.0` benefits transitively) is done by A-3.5, merged in PR #110 (`f72043e`); further H-9 work requires a separate owner-scoped investigation of the remaining upstream/local residuals listed in H-9, without selecting a technical solution here.
6. **F-15** and **F-16** at devnet integration: the Tor transport is unwired, and the PSI
   client's nonce and low-order-point handling need a production caller's decision. *(Updated 2026-11-27: the Tor transport is wired for a relay at an onion address, PR #275; see "Update 2026-11-27: Tor for onion relays".)*
7. **H-8** verify release-build wiping on a device, when a device is available.

---

*This tracker is a documentation artifact. Its statuses are a snapshot at `main` @ `087b9c8`
on 2026-09-29, plus the A-3.1 rows (H-1, H-3, H-4, H-5), which describe PR #105, merged into `main`
as `6266c0b`, the A-3.2 rows (H-11, H-12), which describe PR #106, merged as `e5331ed`, the
A-3.3 row (H-13), which describes PR #107, merged as `a96d72b`, the A-3.4 row (H-14), which
describes PR #108, merged as `5d61d5a`, and the A-3.5 row (and H-9's partial status), which describes PR #110, merged as
`f72043e`, and the A-3.6 row (H-15), which describes PR #112, merged as `62fbf55`, and the A-3.7 row (H-10), which describes PR #114, merged as `8565875`, and the F-5 row, which describes PR #116, merged as `fbf7243`, and the F-3 row, which describes PR #118, merged as `ed5737c`, and the F-9 row (with the cross-reference added to X-1), which describes PR #120, merged as `e0e825c` — except **F-17**, whose closure record dates from
`main` @ `1a7b1904` (2026-07-28) with the re-check note above. Re-verify a row against the
source at your own target SHA before relying on it, and do not read a `FIXED` here as a
statement about anything the row does not name. A-3 itself stays **PARTIAL** (see that row).*

*The "Reconciliation 2026-11-06" section, its rows A-4 and X-4, note N-3 and the cross-reference notes dated 2026-11-06 in F-9, F-10 and F-15 describe `main` @ `7455da8`.*
*The "Update 2026-11-06: master-key loss at start-up" section and the 2026-11-06 notes in F-9, X-1 and item 4 of the list below it describe `main` @ `090bb17`.*
