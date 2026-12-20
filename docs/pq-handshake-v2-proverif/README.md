# ProVerif models of the version-2 handshake

Symbolic models of the handshake of `../PQ-HANDSHAKE-V2-DESIGN.md`, written
and run by the research chat "Arcium · криптография" on 2026-12-07 against
the design at `main` `aff9836`, with ProVerif 2.05 (built from source with
OCaml 4.14, by that chat's report). They were copied here unchanged from the
report page (file names without the page's `.txt` suffix) on the owner's
instruction, so that the analysis can be repeated.

**Not re-run here.** The Builder did not run ProVerif (it is not installed
in the build sandbox, and CI does not run it). `RESULTS.txt` is the research
chat's own record of the `RESULT` lines; the table below restates it. Treat
every result as that chat's RUNTIME_VERIFIED and this repository's
NOT_VERIFIED until someone runs `proverif <file>.pv` again.
*(Note 2026-12-16: run again with ProVerif 2.05 in the build sandbox;
every recorded `RESULT` line came out again, and four files that had no
result now finish. See "Re-run" below.)*

## What is modelled

The bundle (one signature over the identity key, the signing key, the signed
prekey and the PQ prekey), the handshake, the root key with the transcript,
OPEN as key confirmation, one reply, and first-flight data. The KEM is weak
on purpose: its secret does not depend on the public key, so
re-encapsulation is possible in the model and any binding has to come from
the transcript.

Every responder session in the models publishes a fresh signed prekey, PQ
prekey and one-time prekey. Reuse of a PQ prekey across handshakes (design
section 6) and replay of a handshake are therefore not modelled, and the
injective result of `n_q2i.pv` holds under that simplification.

Two shapes of model:

- **full** (`procs.pvl` processes; files `m1_base`, `a_*`, `s_*`): honest A
  as initiator and honest B as responder, each taking the peer's card from
  the attacker; secret data is sent only when the peer's DH key is the
  honest one.
- **two-party** (`n_*`, `l_*`; `la_*` and `lq2*` add instances whose pinned
  signing key the attacker chooses): the peers' cards are fixed to the
  honest ones.

## Results (from `RESULTS.txt`)

| File | Model | Query | Result |
|---|---|---|---|
| `m1_base.pv` | full | secrecy of first-flight and responder data | true (its other queries gave no result) |
| `s_reencap.pv` | full, PQ seed published | secrecy | true |
| `a_q3.pv` | full | initiator's confirmation implies the responder accepted the same session | true |
| `a_q4.pv` | full | the PQ prekey an initiator uses was published by the peer, for any pinned signing key | **false**: a pinned card with the right DH key and the attacker's signing key (finding N7; design section 9) |
| `a_q4b.pv` | full | the same, pinned signing key = the peer's | true |
| `n_q2.pv`, `n_q2i.pv` | two-party | responder's acceptance implies the initiator started that session; injective form | true, true |
| `n_q2mis.pv` | two-party + a responder with an attacker-chosen pinned signing key | the same, non-injective | true |
| `n_q2re.pv` | two-party, PQ seed published | the same (agreement on PQ prekey and root under re-encapsulation) | true |
| `l_hndl.pv` | two-party; later, all identity, signing, signed-prekey, one-time and ephemeral secrets are published | secrecy ("harvest now, decrypt later") | true |
| `l_hndl_seed.pv` | the same, PQ seeds published too | secrecy | false (expected control) |
| `l_hndl_noss.pv` | as `l_hndl`, KEM secret left out of the derivation | secrecy | false (expected control: version 1's exposure) |
| `l_fs.pv` | two-party; later, identity and signing secrets are published | secrecy (forward secrecy) | true |
| `la_base.pv`, `la_ctrl_nobind.pv`, `la_reencap.pv` | two-party with both misbinding instances | secrecy | true (their authentication queries gave no result). `la_reencap` and `la_ctrl_nobind` also publish the PQ seed; `la_ctrl_nobind` drops the PQ prekey and the ciphertext from the transcript |
| `a_q2.pv`, `a_q2_reencap.pv`, `lq2.pv`, `lq2i.pv`, `lq2_reencap.pv`, `lq2_ctrl_nobind.pv`, `n_ctrl.pv`, `s_fs.pv`, `s_hndl.pv`, `s_hndl_seed.pv`, `base.pv` | various | | no result (timeouts of 4 to 27 minutes, by the report) |

`base.pv` is the first draft, which did not terminate; its header comment
"NOT RUN" was written before ProVerif was available and is kept as it was.
The `.pvl` files are the fragments the variants were assembled from
(`head.pvl` declarations, `procs.pvl` / `lean.pvl` / `leana.pvl` /
`leanq2.pvl` / `min.pvl` / `minmis.pvl` processes, `q*.pvl` queries,
`main_base.pvl` main process). Some hold placeholders (`LEAKPQ`, `LEAKI`,
`LEAKR`, `MAINLEAK`, `SEED`) that the research chat replaced when it built a
`.pv` file; they are not runnable by themselves.

## Re-run (2026-12-15 to 2026-12-16)

Run again by the Builder chat "Arcium 1.16" from 2026-12-15 23:41 to
2026-12-16 21:44 (UTC), with the 27 `.pv` files of this folder as they
are (unchanged since they were added in `74b636f`), RUNTIME_VERIFIED.
ProVerif 2.05 and the machine are those of the "Re-run" section of
`../pq-rekey-v3-models/README.md`: built from the source archive whose
SHA-256 is `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`
(the value `ocaml/opam-repository` gives for that release), with OCaml
4.14.1; 4 virtual CPUs, 15.7 GiB of memory, no swap.

How: `proverif <file>.pv` under `timeout 3600`, so at most one hour per
file; time (wall clock) and peak memory (resident set) as GNU `time`
reports them. Each run had a ceiling on its address space (`ulimit -v`),
so that runs side by side could not take the machine's memory from one
another; the long files grow by gigabytes. Three arrangements, in this
order:

- **3 at a time**, ceiling 4.2 GiB each: the first fifteen files. Two of
  them, `m1_base.pv` after 2,634 s and `la_ctrl_nobind.pv` after 1,354 s,
  stopped at the ceiling before the hour, with the same first-query lines
  as below, and were run again alone at the end.
- **alone**, ceiling 13.4 GiB: `a_q2.pv` and `la_reencap.pv`, after the
  first restart below; at the end `la_ctrl_nobind.pv` and `m1_base.pv`.
- **2 at a time**, ceiling 6.7 GiB each: the other ten, after the second
  restart, to halve the time. None reached its ceiling.

The sandbox's container was restarted twice during the runs and once
stopped for about eleven hours; each run this cut short was started
again from the beginning. The table holds the run that counts for each
file: one that finished, or that the hour stopped, or for the two files
above their run alone.

| File | Recorded | This run | Stopped by | Time (s) | Peak memory (MiB) | Run |
|---|---|---|---|---|---|---|
| `m1_base.pv` | 2 lines | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 4,377 | alone |
| `s_reencap.pv` | 2 lines | the same 2 lines | finished | 27.7 | 237 | 3 at a time |
| `a_q3.pv` | 1 line | the same line | finished | 41.2 | 373 | 3 at a time |
| `a_q4.pv` | 1 line | the same line | finished | 34.8 | 314 | 3 at a time |
| `a_q4b.pv` | 1 line | the same line | finished | 33.8 | 311 | 3 at a time |
| `n_q2.pv` | 1 line | the same line | finished | 13.4 | 118 | 3 at a time |
| `n_q2i.pv` | 1 line | the same line | finished | 17.1 | 135 | 3 at a time |
| `n_q2mis.pv` | 1 line | the same line | finished | 105 | 292 | 3 at a time |
| `n_q2re.pv` | 1 line | the same line | finished | 13.8 | 118 | 3 at a time |
| `l_hndl.pv` | 2 lines | the same 2 lines | finished | 1.4 | 54 | 3 at a time |
| `l_hndl_seed.pv` | 2 lines | the same 2 lines | finished | 1.5 | 52 | 3 at a time |
| `l_hndl_noss.pv` | 2 lines | the same 2 lines | finished | 2.0 | 56 | 3 at a time |
| `l_fs.pv` | 2 lines | the same 2 lines | finished | 1.5 | 52 | 3 at a time |
| `la_base.pv` | 2 lines | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 3,665 | 3 at a time |
| `la_ctrl_nobind.pv` | 2 lines | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 5,199 | alone |
| `la_reencap.pv` | 2 lines | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 3,668 | alone |
| `a_q2.pv` | no result | no result | the hour | 3,600 | 4,293 | alone |
| `a_q2_reencap.pv` | no result | no result | the hour | 3,600 | 3,868 | 2 at a time |
| `lq2.pv` | no result | no result | the hour | 3,600 | 3,440 | 2 at a time |
| `lq2i.pv` | no result | no result | the hour | 3,600 | 3,349 | 2 at a time |
| `lq2_reencap.pv` | no result | no result | the hour | 3,600 | 3,525 | 2 at a time |
| `lq2_ctrl_nobind.pv` | no result | no result | the hour | 3,600 | 1,926 | 2 at a time |
| `n_ctrl.pv` | no result | **new**: true | finished | 3,333 | 760 | 2 at a time |
| `s_fs.pv` | no result | **new**: initiator's data false, responder's true | finished | 1,132 | 1,260 | 2 at a time |
| `s_hndl.pv` | no result | **new**: initiator's data false, responder's true | finished | 1,617 | 1,429 | 2 at a time |
| `s_hndl_seed.pv` | no result | **new**: false, false (expected control) | finished | 1,603 | 1,449 | 2 at a time |
| `base.pv` | no result | no result | the hour | 3,600 | 3,900 | 2 at a time |

What it shows:

- **Every `RESULT` line that `RESULTS.txt` records came out again,
  identical and in the same order** (16 files; for `m1_base.pv` and the
  three `la_*.pv` the lines of their first query, as recorded).
- **Still no result after a full hour each**: `a_q2.pv`,
  `a_q2_reencap.pv`, `lq2.pv`, `lq2i.pv`, `lq2_reencap.pv`,
  `lq2_ctrl_nobind.pv`, `base.pv` (the research chat's runs had stopped
  after 4 to 27 minutes, by its report). Of `m1_base.pv` and the three
  `la_*.pv`, only the first query finished, as recorded; their other
  queries gave no result within the hour.
- **Four files that had no result now finished.**
  - `s_fs.pv` (full shape; later, the identity and signing secrets are
    published), in 1,132 s: `RESULT not attacker_p1(secretI[]) is false.`
    and `RESULT not attacker_p1(secretR[]) is true.` Read from the trace
    ProVerif printed (the reading is the Builder's, INFERRED): the
    attacker gives the honest initiator a card with B's identity key and
    the attacker's own signing key, and a bundle signed with that key,
    whose PQ prekey is the attacker's and whose signed and one-time
    prekeys are B's identity key. The initiator accepts it, since the
    signature verifies under the card's signing key, and, the DH key being
    B's, sends its first-flight data. Every X25519 term of that root
    involves B's identity key and the KEM secret is the attacker's, so once
    B's identity secret is published the attacker derives the root key and
    reads the data. This is the condition of finding N7
    (`../PQ-HANDSHAKE-V2-DESIGN.md`, section 9: a pinned card with the
    right DH key and someone else's signing key). The design says the
    first texts then become readable "with a quantum computer later"; this
    run shows that they also become readable without one, once the
    contact's identity secret is stolen later. The responder's data stays
    secret, and with both cards fixed to the honest ones (`l_fs.pv`) both
    stay secret. Neither the design nor `../SECURITY-FINDINGS.md` says this
    yet; that is a separate change, on the owner's word (owner's decision
    Р92 а, 2026-12-16).
    *(Note 2026-12-17: the design's section 9, item N7, says it now; the
    tracker is to be updated in a separate change.)*
  - `s_hndl.pv` (full shape; later, every classical secret is published),
    in 1,617 s: the initiator's data false, the responder's true, by the
    same trace. So the consequence of N7 that the design states (the
    first texts readable with a quantum computer later), and that its
    section 9 calls "inferred from that, not a result of the tool", is now
    a result of the tool. *(Note 2026-12-17: section 9 now gives it as the
    tool's result.)*
  - `s_hndl_seed.pv` (as `s_hndl.pv`, the PQ seeds published too), in
    1,603 s: both false, the expected control, as `l_hndl_seed.pv` in the
    two-party shape.
  - `n_ctrl.pv` (the control without the PQ prekey and the ciphertext in
    the transcript, the PQ seed published), in 3,333 s:
    `RESULT event(RAccept(exp(g,ikA[]),sa,exp(g,ikB[]),sb,p,k)) ==> event(IInit(exp(g,ikA[]),sa,exp(g,ikB[]),sb,p,k)) is true.`
    The control breaks nothing, so, as "What these models do not show"
    says of the controls, it does not confirm that the binding queries can
    fail.

### Do these models describe the first contact of version 3?

Read against `../PQ-HANDSHAKE-V2-DESIGN.md` and `../PQ-REKEY-V3-DESIGN.md`
only, not the code; no model was changed or run for this. INFERRED:

- **The first contact itself: yes, up to a renaming.** Version 3 keeps the
  bundle, the handshake, the signed object, the prekey id, the transcript
  and the root derivation of version 2 with their layouts and lengths; only
  the version and suite bytes (`0x03`, `0x03`) and the four labels change
  (version-3 design, section 4.1). In these models the version, the suite
  and the labels are one public constant, `v2` (`head.pvl`), in the signed
  object and in `T`, so a model of version 3 is the same file with that
  constant renamed. A build speaks one version only (version 3 by the
  owner's decision Р69 а, version-3 design section 10, as version 2 did),
  so no model needs two versions side by side, and renaming one public
  constant changes no result. Not confirmed by running a renamed copy.
  *(Note 2026-12-20: renamed copies, with the one-time prekey's id added to
  the transcript, were run since: `v3-opk-id/README.md`.)* The
  results above, the new ones included, therefore carry over to the first
  contact of version 3.
- **What follows the first contact is in neither set of models.** These
  stop at OPEN, one reply and the first-flight data, with message keys as
  functions of the root key; `../pq-rekey-v3-models` starts from a shared
  root key `rk0` that no first contact made. That the two compose (that the
  root key of a version-3 first contact can stand for `rk0`) is INFERRED.
  The rekey's binding to the version, the suite and the identity keys
  (owner's decision Р70 а, version-3 design section 5.1) is in no model;
  the control prefix that version 3 puts inside every ratchet plaintext
  (section 4.2) is inside the AEAD, which these models treat as opaque.
- "What these models do not show" holds for version 3 as written. The
  migration it names is now also the migration to version 3 (version-3
  design, section 10), and a version downgrade stays out of the models for
  the same reason: a version-3 build has no second version.
- They model the design, not the code. The description of PR #321, which
  made the switch to version 3, names no departure of the first contact
  from the design; that description was read, the code was not.
  *(Note 2026-12-19: read against the code since; see "Where the model
  differs from the code" below.)*

## What these models do not show

- They are symbolic (Dolev-Yao): perfect primitives, no lengths, no
  encodings, no type bytes (tuples are unambiguous by construction), no side
  channels. They say nothing about ML-KEM, X25519, HKDF or the `ml-kem`
  crate.
- Not modelled: the Double Ratchet, refusals, prekey rotation and the
  "previous" pair, X25519 low-order points, implicit rejection, the relay,
  the migration of design section 7, version downgrade (a version-2 build
  has no second version).
- That the responder accepts only a session the initiator started
  (`n_q2*`), and the two "later compromise" properties, were proved only in
  the two-party shape. In the full shape the first of these still gives no
  result within an hour (`a_q2.pv`), and the two "later compromise" files
  finish since the re-run above (`s_fs.pv`, `s_hndl.pv`): the responder's
  data stays secret, the initiator's does not (read from the printed
  attack: by the card of finding N7).
  The converse, the initiator's confirmation (`a_q3.pv`), was proved in the
  full shape.
- The control that should break without the PQ binding (`n_ctrl.pv`,
  `la_ctrl_nobind.pv`, `lq2_ctrl_nobind.pv`) did not finish or broke
  nothing, so it does not confirm that the binding queries can fail.
- They model the design, not the code in `crates/core-crypto/src/x3dh_v2.rs`.

## Where the model differs from the code

Read against the code at `main` `39f3357` on 2026-12-19 (the application
speaks version 3 there: `crates/mobile-ffi/src/handshake.rs:37`; version 2's
parameters are kept for tests only, `crates/core-crypto/src/x3dh_v2.rs:150-151`).
SOURCE_VERIFIED for what the code and the model files say; no model was
changed or run for this section. Six places where a result of these models
does not carry over to the code by itself:

1. **The one-time prekey's id is not in the model's transcript.** The
   model's `T` holds the one-time prekey and not its id (`procs.pvl:9`,
   `:35`). The code's `T` holds both, the id as 8 bytes before the key
   (`crates/core-crypto/src/x3dh_v2.rs:522`), as the design says
   (`../PQ-HANDSHAKE-V2-DESIGN.md:160`). The id is outside the bundle's
   signature; the responder answers only a handshake that names the id of
   the one-time prekey it holds (`crates/mobile-ffi/src/responder.rs:43-48`).
   The models have no id at all, so they say nothing about it.
2. **What makes the responder accept.** In the model the responder accepts
   (`RAccept`) only when the message it decrypts is the constant `open`,
   under a key made for it (`procs.pvl:38-39`). The code accepts the first
   message that authenticates and whose ratchet header reads `pn` = 0 and
   `n` = 0, whatever it holds
   (`crates/mobile-ffi/src/responder.rs:183`, and `:137-139`; the content is
   not looked at before the session is stored:
   `crates/core-protocol/src/messaging.rs:389-395`, `:431-444`). On a session made by
   `start_session` that message is the OPEN, committed with the session; on
   one made with `establish_session_initiator` alone it is whatever is sent
   first.
3. **What makes the initiator's session confirmed.** In the model the
   initiator confirms (`IConfirm`) only on the constant `receipt` under a
   key made for it (`procs.pvl:17-19`). The code counts a session as
   confirmed once any message of the peer has authenticated on it: the
   ratchet has a receiving chain
   (`crates/mobile-ffi/src/network/outbox.rs:9-15`,
   `crates/core-protocol/src/durable.rs:793-795`,
   `crates/core-crypto/src/ratchet.rs:273-275`).
4. **The pinned card and the bundle's keys are one variable in the model.**
   The model's bundle carries no identity keys: the signature is checked
   over, and under, the keys of the card (`procs.pvl:2-4`), so "the bundle's
   keys equal the card's" holds by construction. In the code the bundle
   has its own two keys, the signature is verified under the bundle's own
   signing key, and the equality is an explicit check made first
   (`crates/core-crypto/src/x3dh_v2.rs:574-579`). The models' results
   therefore assume that check; they cannot show what happens without it.
5. **One constant for the version, the suite and every label.** The model
   has one public constant, `v2` (`head.pvl:16`), in the signed object and
   in `T`. The code has two bytes and four different labels: of the signed
   object, of the prekey id, of the transcript and of the root key's `info`
   (`crates/core-crypto/src/x3dh_v2.rs:396`, `:430`, `:508`, `:754`). The
   prekey id is not modelled. In the control `l_hndl_noss.pv` the same
   constant also stands where the KEM secret was (`:34`, `:52`). So the
   models do not show that the four uses are kept apart by their labels; in
   the model, tuples of different shapes are different by construction.
6. **Between the handshake's root key and the rekey models' `rk0` the code
   makes one more step.** In these models the message keys are functions of
   the root key (`head.pvl:13`). In the code the root key goes into the
   Double Ratchet: the initiator at once derives a new root key and its
   sending chain from the root key and an X25519 of a fresh ratchet key with
   the responder's signed prekey (`crates/core-crypto/src/ratchet.rs:224`);
   the responder holds the handshake's root key (`:251`) until the first
   message, and then makes the same step. OPEN and every text are encrypted
   under keys of those chains, not under `kopen` and `kdataI` of the root.
   The rekey models (`../pq-rekey-v3-models`) start from a shared `rk0`;
   what it stands for in the code lies after that step. No model holds the
   handshake and the rekey together, so that the two compose stays
   INFERRED, as "Do these models describe the first contact of version 3?"
   says.
