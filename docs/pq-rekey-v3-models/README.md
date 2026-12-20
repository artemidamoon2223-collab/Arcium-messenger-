# Models of the version-3 rekey

Models of the rekey of `../PQ-REKEY-V3-DESIGN.md`, written and run by the
research chat "Arcium · криптография" on 2026-12-08 for the second edition
of its draft, against `main` `6fd7e5c`. They were copied here unchanged from
that chat's report page (file names without the page's `.txt` suffix), so
that the analysis can be repeated.

They model the draft, not the whole design: of what the design adds to the
draft (its section 13), only the schedule's time rules are in a model, the
variant below. *(Note 2026-12-20: the copies in `epoch-th/` also have the
design's whole `th`, Р70 а, and the epoch as an input of the mixing step.)*

## Files

- `gen.py` writes the ten ProVerif inputs; `*.pv` are its output as the
  research chat ran them; `RESULTS.txt` is that chat's record of the
  `RESULT` lines.
- `sim_v3.py` is an executable sketch in Python: a toy Double Ratchet with
  the rules of the draft, run over a network that delays, reorders, repeats,
  loses and forges. Its primitives are toys on purpose (a hash-based KDF, DH
  in a prime field, an ElGamal-style KEM): it checks the order of actions,
  not cryptography.
- `sim_v3_schedule_variant.py` is **not** the research chat's: the Builder's
  copy of `sim_v3.py` with two lines replaced by five (`diff sim_v3.py
  sim_v3_schedule_variant.py` shows them), for the schedule of the design's
  section 6. An outstanding offer is made again after `RE` ticks whatever
  the message count (default 40, the sketch's), and with `WEEK` set (default
  0, off) an offer is also due once that many ticks lie between now and the
  last offer, or the start, and one message was exchanged. The comparison is
  written for both directions of the clock, but the sketch's clock never
  steps, so that is not exercised. The rewritten line keeps the switch of
  `MUT=reoffer` (rule A), so all three mutations work in the variant too.
  In the first version of this file (before the Arcium 2 review of
  2026-12-10, note R317-1) it did not, and `MUT=reoffer` changed nothing
  there.
- `epoch-th/` (2026-12-20, the Builder): copies of the ten ProVerif inputs
  with the epoch as an input of the mixing step and every field of the
  design's `th`, the `gen.py` that writes them, their `RESULT` lines and a
  README; the files above are not changed.
- `sim_v3_schedule_variant_full_state.py` (2026-12-20, the Builder) is the
  variant with one line changed: `state()`, the record the sketch compares
  before and after a failed decrypt and a forgery, also holds `s.since`
  and `s.offered_at`, the two fields the schedule reads, which neither
  `sim_v3.py` nor the variant puts there (`sim_v3.py:44-47`). Its runs are
  under "What was run" below.

## What was run, and by whom

**ProVerif: not re-run here.** ProVerif is not installed in the build
sandbox, and CI does not run it. Treat every ProVerif result as the research
chat's RUNTIME_VERIFIED (ProVerif 2.05, by its report) and this repository's
NOT_VERIFIED until someone runs `proverif <file>.pv` again.
*(Note 2026-12-15: run again with ProVerif 2.05 in the build sandbox;
every `RESULT` line matched. See "Re-run" below.)*

**The sketch: run again by the Builder** on 2026-12-10, with the file as
copied (`python3 sim_v3.py 300`, `python3 sim_v3.py 1500`, and each mutation
as `MUT=<name> python3 sim_v3.py 30`, 30 seeds; the Arcium 2 review ran them
with 300 seeds and found the same first failing seeds):

```text
runs 300: {'sent': 67486, 'delivered': 65511, 'dup': 22924, 'lost': 1975, 'forged': 9946, 'offers': 3586, 'answers': 3216, 'epoch': 2581}; runs with no switch at all: 0
calm network, 50 runs: switches per run min 3 max 12
runs 1500: {'sent': 338719, 'delivered': 328903, 'dup': 115505, 'lost': 9816, 'forged': 49741, 'offers': 17988, 'answers': 16096, 'epoch': 12848}; runs with no switch at all: 0
calm network, 50 runs: switches per run min 3 max 12
MUT=reoffer     AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=nofallback  AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=stale       AssertionError: seed 8: a genuine message that was never delivered did not decrypt
```

The variant, 300 seeds each (`RE=<n> WEEK=<n> python3
sim_v3_schedule_variant.py 300`), run by the Builder on 2026-12-10; no
assertion failed:

```text
RE=40 WEEK=0   runs 300: {'sent': 67486, 'delivered': 65511, 'dup': 22924, 'lost': 1975, 'forged': 9946, 'offers': 3586, 'answers': 3216, 'epoch': 2581}; runs with no switch at all: 0
RE=40 WEEK=25  runs 300: {'sent': 67654, 'delivered': 65672, 'dup': 22819, 'lost': 1982, 'forged': 10051, 'offers': 4225, 'answers': 3850, 'epoch': 3161}; runs with no switch at all: 0
RE=3  WEEK=0   runs 300: {'sent': 67262, 'delivered': 65307, 'dup': 22959, 'lost': 1955, 'forged': 10069, 'offers': 17183, 'answers': 8049, 'epoch': 1796}; runs with no switch at all: 0
RE=1  WEEK=0   runs 300: {'sent': 67573, 'delivered': 65556, 'dup': 23111, 'lost': 2017, 'forged': 10018, 'offers': 23886, 'answers': 8897, 'epoch': 1694}; runs with no switch at all: 0
RE=1  WEEK=5   runs 300: {'sent': 67829, 'delivered': 65873, 'dup': 22932, 'lost': 1956, 'forged': 9964, 'offers': 26305, 'answers': 10005, 'epoch': 1944}; runs with no switch at all: 0
```

With its defaults the variant gives the sketch's own line (the first one).

The three mutations on the variant (`MUT=<name> [RE=<n> WEEK=<n>] python3
sim_v3_schedule_variant.py 300`), run by the Builder on 2026-12-10 after
the change for R317-1:

```text
MUT=reoffer                AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=reoffer  RE=1 WEEK=5   AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=nofallback             AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=stale                  AssertionError: seed 8: a genuine message that was never delivered did not decrypt
```

Both are seeded, so the same file gives the same lines. Neither is part of
any build or test run of this repository.

**The variant with the whole state** (`sim_v3_schedule_variant_full_state.py`),
run by the Builder on 2026-12-20 at the same settings, 300 seeds each, in the
same way (`python3 -I`). At the five settings no assertion failed, so no failed decrypt and no
forgery changed `since` or `offered_at` either; every line is identical to
the variant's line above, and the variant itself, run again beside it, gave
its lines above once more:

```text
RE=40 WEEK=0               runs 300: {'sent': 67486, 'delivered': 65511, 'dup': 22924, 'lost': 1975, 'forged': 9946, 'offers': 3586, 'answers': 3216, 'epoch': 2581}; runs with no switch at all: 0
RE=40 WEEK=25              runs 300: {'sent': 67654, 'delivered': 65672, 'dup': 22819, 'lost': 1982, 'forged': 10051, 'offers': 4225, 'answers': 3850, 'epoch': 3161}; runs with no switch at all: 0
RE=3 WEEK=0                runs 300: {'sent': 67262, 'delivered': 65307, 'dup': 22959, 'lost': 1955, 'forged': 10069, 'offers': 17183, 'answers': 8049, 'epoch': 1796}; runs with no switch at all: 0
RE=1 WEEK=0                runs 300: {'sent': 67573, 'delivered': 65556, 'dup': 23111, 'lost': 2017, 'forged': 10018, 'offers': 23886, 'answers': 8897, 'epoch': 1694}; runs with no switch at all: 0
RE=1 WEEK=5                runs 300: {'sent': 67829, 'delivered': 65873, 'dup': 22932, 'lost': 1956, 'forged': 9964, 'offers': 26305, 'answers': 10005, 'epoch': 1944}; runs with no switch at all: 0
MUT=reoffer                AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=reoffer RE=1 WEEK=5    AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=nofallback             AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=stale                  AssertionError: seed 8: a genuine message that was never delivered did not decrypt
```

So the check that a failed decrypt or a forgery leaves the state as it was
now also covers the two fields the schedule reads. That says nothing new
about the code, whose record holds both (`crates/core-crypto/src/ratchet/checkpoint/v3.rs:190-191`)
and is compared whole by the unit tests (`state()`, `crates/core-crypto/src/ratchet/rekey_tests.rs:93-95`).

A check that the copy sees what the variant does not (not committed): with
one line added to both files, after the state is put back in `decrypt`,
that lowers `offered_at` by one when it is set, and 30 seeds at the default
settings, the variant still passes (`calm network, 50 runs: switches per
run min 4 max 12`) and the copy stops with
`AssertionError: seed 1: a failed decrypt changed state`.

## What is modelled

**ProVerif.** Two rekeys in a row under root keys `rk0 → rk1 → rk2`; after
each switch the initiator and the responder each send one test message. The
control blocks travel under a key derived from the current root key; the
header (the ratchet key) is the AEAD's associated data; there is no
confirmation tag and no counter on the wire; the responder tries the mixing
step and falls back to the ordinary one (event `RPlain`). The KEM is weak on
purpose: its secret does not depend on the public key, so any binding has to
come from the transcript. "Passive" means a private channel with a published
copy of every message; "quantum later" means that a later phase publishes
every X25519 ratchet secret.

The models put the switch into the DH step of the message that carries the
answer. The ratchet's code completes a DH step before it decrypts the
message that caused it, so the design can only switch at the next step
(design section 5). The sketch follows the code's order.

Limits of the queries, read from `gen.py`: the agreement queries are
correspondences without injectivity (`==>`, no `inj-event`); in
`ISwitch(…) ⇒ RAnswered(id, ek, ss)` the encapsulation key is any key, not
tied to the initiator's own; and the initiator always switches at its first
message after the answer while the responder's fallback branch (`RPlain`)
ends the run, so the case the fallback exists for, an ordinary chain of the
initiator while the responder holds an unused secret and the conversation
going on, is not in these models. The sketch exercises it.

**The sketch.** Skipped keys, commit-on-success, the three rules of the
design's section 6 with thresholds of 6 messages and 40 ticks, and a network
that delivers in random order, delivers again, drops for good and forges
(bit flips, `n`, `pn`, the ratchet key). It asserts that a genuine message
never fails on first delivery and never decrypts twice, that a failed
decrypt and a forgery leave the state identical, and that after a flush both
sides hold the same `pq_epoch`.

## Results of the ProVerif models (from `RESULTS.txt`)

| File | Setting | Result |
|---|---|---|
| `a1_active_secrecy_quantum.pv` | no theft, active adversary, quantum later | all four test messages secret |
| `a2_active_agreement.pv` | no theft, active adversary | `RSwitch(e,ss,k) ⇒ ISwitch(e,ss,k)` true; `ISwitch(one/two,ss,k) ⇒ RAnswered(id1/id2,ek,ss)` true; `RPlain` unreachable; the second switch reachable |
| `a3_active_agreement_many_responders.pv` | the same with any number of responder runs | the same |
| `a4_active_secrecy_many_responders.pv` | as `a1` with any number of responder runs | all four secret |
| `t1_stolen_before_offer.pv` | `rk0` published, passive, quantum later | all four secret |
| `t1c_control_no_kem.pv` | the same with the ordinary root step | none proved (expected control) |
| `t2_stolen_with_initiator_seed.pv` | `rk0` and the first seed published | first pair not proved (expected); second pair secret |
| `t3_stolen_with_pending_secret.pv` | `rk0` and the first shared secret published | first pair not proved (expected); second pair secret |
| `t4_stolen_after_first_switch.pv` | `rk1` published | first pair exposed (expected); second pair secret |
| `t5_stolen_active.pv` | `rk0` published, public channel | all four exposed (expected: the limit of any scheme) |

## Re-run (2026-12-15)

Run again by the Builder chat "Arcium 1.16" on 2026-12-15 (UTC), with the
ten `.pv` files of this folder as they are (unchanged since they were
added in `f653c5b`), RUNTIME_VERIFIED:

- ProVerif 2.05, built from source in the build sandbox:
  `proverif2.05.tar.gz` from `https://bblanche.gitlabpages.inria.fr/proverif/`,
  SHA-256
  `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`, the
  value that `packages/proverif/proverif.2.05/opam` of `ocaml/opam-repository`
  gives for that release; OCaml 4.14.1 from Ubuntu's packages (`ocaml-nox`,
  `ocaml-findlib`); `./build`, which stops at the graphical interface for
  want of `lablgtk2` after it has made the `proverif` binary.
- Machine: 4 virtual CPUs (Intel Xeon, 2.30 GHz), 15.7 GiB of memory, no
  swap.
- Each file alone, one after the other: `proverif <file>.pv` under
  `timeout 3600`; time (wall clock) and peak memory (resident set) as GNU
  `time` reports them (`%e`, `%M`).

| File | Time (s) | Peak memory (MiB) | `RESULT` lines |
|---|---|---|---|
| `a1_active_secrecy_quantum.pv` | 0.38 | 24 | 4 |
| `a2_active_agreement.pv` | 2.19 | 32 | 5 |
| `a3_active_agreement_many_responders.pv` | 3.42 | 155 | 5 |
| `a4_active_secrecy_many_responders.pv` | 0.47 | 57 | 4 |
| `t1_stolen_before_offer.pv` | 0.61 | 37 | 4 |
| `t1c_control_no_kem.pv` | 0.43 | 29 | 4 |
| `t2_stolen_with_initiator_seed.pv` | 0.59 | 38 | 4 |
| `t3_stolen_with_pending_secret.pv` | 0.59 | 36 | 4 |
| `t4_stolen_after_first_switch.pv` | 0.58 | 35 | 4 |
| `t5_stolen_active.pv` | 14.84 | 313 | 4 |

Every file finished, 24.1 s in all. Its 42 `RESULT` lines, written in the
layout of `RESULTS.txt` (`== <name>.out`, then that file's `RESULT` lines),
are identical to `RESULTS.txt`: `diff` prints nothing. So every row of the
table in "Results of the ProVerif models" is now also this repository's
RUNTIME_VERIFIED, with ProVerif 2.05, not only the research chat's.

`python3 -I gen.py` (Python 3.13) in an empty directory writes the ten
files byte for byte as they are here (`cmp` of each pair), so the `.pv`
files are `gen.py`'s output, as "Files" says.

What the re-run does not change: what the results mean, and the limits in
"What is modelled" and "What this does not show". The binding that the
owner's decision Р70 а added to `th` (design section 5.1) is still in no
model. *(Note 2026-12-20: it is in the copies of `epoch-th/`, with the
epoch in the mixing step; every `RESULT` line is the same. See
`epoch-th/README.md`.)* The sketches were not run again for this section.

## What this does not show

- Security in any computational sense, or anything about an implementation.
- ProVerif: no chains, skipped keys, counters or far skips; the control keys
  are reusable there, which is why the runs with many responders stand in
  for replay.
- The design's `th` also names the version, the suite and the two identity
  keys (design section 5.1); the models and the sketch have the draft's
  `th`: the offer id, the encapsulation key and the ciphertext. *(Note
  2026-12-20: the copies in `epoch-th/` have the design's `th`; the ten
  models here and the sketches do not.)*
- The sketch and its variant: toy primitives, thresholds far below the
  design's, no crash, no store, no far skip, no eviction of skipped keys,
  one session; and none of the network layer's parts (carriers and their
  receipts, the single pending carrier, GONE, the overdue rekey, a relay
  that drops by size).
