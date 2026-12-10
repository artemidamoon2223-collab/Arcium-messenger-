# Models of the version-3 rekey

Models of the rekey of `../PQ-REKEY-V3-DESIGN.md`, written and run by the
research chat "Arcium · криптография" on 2026-12-08 for the second edition
of its draft, against `main` `6fd7e5c`. They were copied here unchanged from
that chat's report page (file names without the page's `.txt` suffix), so
that the analysis can be repeated.

They model the draft, not the whole design: what the design adds to the
draft (its section 13) is in no model.

## Files

- `gen.py` writes the ten ProVerif inputs; `*.pv` are its output as the
  research chat ran them; `RESULTS.txt` is that chat's record of the
  `RESULT` lines.
- `sim_v3.py` is an executable sketch in Python: a toy Double Ratchet with
  the rules of the draft, run over a network that delays, reorders, repeats,
  loses and forges. Its primitives are toys on purpose (a hash-based KDF, DH
  in a prime field, an ElGamal-style KEM): it checks the order of actions,
  not cryptography.

## What was run, and by whom

**ProVerif: not re-run here.** ProVerif is not installed in the build
sandbox, and CI does not run it. Treat every ProVerif result as the research
chat's RUNTIME_VERIFIED (ProVerif 2.05, by its report) and this repository's
NOT_VERIFIED until someone runs `proverif <file>.pv` again.

**The sketch: run again by the Builder** on 2026-12-10, with the file as
copied (`python3 sim_v3.py 300`, `python3 sim_v3.py 1500`, and each mutation
as `MUT=<name> python3 sim_v3.py 30`):

```text
runs 300: {'sent': 67486, 'delivered': 65511, 'dup': 22924, 'lost': 1975, 'forged': 9946, 'offers': 3586, 'answers': 3216, 'epoch': 2581}; runs with no switch at all: 0
calm network, 50 runs: switches per run min 3 max 12
runs 1500: {'sent': 338719, 'delivered': 328903, 'dup': 115505, 'lost': 9816, 'forged': 49741, 'offers': 17988, 'answers': 16096, 'epoch': 12848}; runs with no switch at all: 0
calm network, 50 runs: switches per run min 3 max 12
MUT=reoffer     AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=nofallback  AssertionError: seed 1: a genuine message that was never delivered did not decrypt
MUT=stale       AssertionError: seed 8: a genuine message that was never delivered did not decrypt
```

The sketch is seeded, so the same file gives the same lines. It is not part
of any build or test run of this repository.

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

## What this does not show

- Security in any computational sense, or anything about an implementation.
- ProVerif: no chains, skipped keys, counters or far skips; the control keys
  are reusable there, which is why the runs with many responders stand in
  for replay.
- The sketch: toy primitives, thresholds far below the design's, no crash,
  no store, no far skip, no eviction of skipped keys, one session; and none
  of the network layer's parts (carriers and their receipts, the single
  carrier in flight, GONE, the clock).
