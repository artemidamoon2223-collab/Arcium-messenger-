# Copies with the epoch in the mixing step and the whole transcript

Copies of the ten models one folder up, made on 2026-12-20 by the Builder
from `../gen.py` as it is at `main` `39f3357`. The originals are not
changed.

`gen.py` here is `../gen.py` with a header comment and two changes
(`diff ../gen.py gen.py` shows them), and `python3 -I gen.py` in this folder writes the ten `.pv`
files byte for byte as they are here.

1. **The epoch is an input of the mixing step:** `kroot(rk, dh_out, ss,
   pq_epoch_new, th)`, with the constant `ep1` at the first switch and `ep2`
   at the second, on both sides. The code puts `pq_epoch_new` into the
   step's `info` (`crates/core-crypto/src/ratchet/rekey.rs:192-195`); the
   originals' `kroot` has no epoch (`../gen.py:14`).
2. **`th` has every field of the design's section 5**
   (`../../PQ-REKEY-V3-DESIGN.md:318-320`; code `rekey.rs:152-170`): the
   label, the version, the suite, the key type and identity key of each
   side, the offer id, the KEM's key type, `ek` and `ct`. The label, the
   version, the suite and the key types are public constants; the two
   identity keys are public names (`free ikA, ikB: bitstring`), the same in
   every run, since a model is one session. The originals' `th` has the
   offer id, `ek` and `ct` (`../gen.py:16`).

In each `.pv` file four lines of the header and the four lines with a
mixing step differ from the original; in `t1c_control_no_kem.pv`, whose root
step is the ordinary one, only the four header lines. No line is added or
removed, so the line numbers are the original's.

## How they were run

As the re-run of `../README.md` ("Re-run (2026-12-15)"): ProVerif 2.05 built
from `proverif2.05.tar.gz` (SHA-256
`4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`, checked)
with OCaml 4.14.1 from Ubuntu's packages; each file alone, one after the
other, `proverif <file>.pv` under `timeout 3600`; time (wall clock) and peak
memory (resident set) as GNU `time` reports them. Machine: 4 virtual CPUs
(Intel Xeon, 2.10 GHz), 15.7 GiB of memory; run on 2026-12-20 at about
00:44 UTC. Three long ProVerif runs of another folder used three of the
CPUs at the same time, so the times are not comparable with the re-run's. RUNTIME_VERIFIED.

| File | Time (s) | Peak memory (MiB) | `RESULT` lines |
|---|---|---|---|
| `a1_active_secrecy_quantum.pv` | 0.52 | 26 | 4 |
| `a2_active_agreement.pv` | 2.74 | 33 | 5 |
| `a3_active_agreement_many_responders.pv` | 4.05 | 136 | 5 |
| `a4_active_secrecy_many_responders.pv` | 0.67 | 59 | 4 |
| `t1_stolen_before_offer.pv` | 0.73 | 39 | 4 |
| `t1c_control_no_kem.pv` | 0.50 | 27 | 4 |
| `t2_stolen_with_initiator_seed.pv` | 0.84 | 42 | 4 |
| `t3_stolen_with_pending_secret.pv` | 0.85 | 41 | 4 |
| `t4_stolen_after_first_switch.pv` | 0.78 | 39 | 4 |
| `t5_stolen_active.pv` | 20.97 | 397 | 4 |

Every file finished. `RESULTS.txt` holds the 42 `RESULT` lines in the
layout of `../RESULTS.txt`, and `diff ../RESULTS.txt RESULTS.txt` prints
nothing: **every line is the original's**. So the table of "Results of the
ProVerif models" in `../README.md` reads the same for the copies.

## Two controls (not committed)

To see that the two new inputs take part in the step, two more copies of
`a2_active_agreement.pv` were run, each with one change in the responder's
first mixing step: `ep2` in place of `ep1`, or `th` with `ikA` in place of
`ikB`. In both, the last line became

```text
RESULT not event(RSwitch(two,ss,k)) is true.
```

where the copy above gives `... is false.` (the second switch is reached).
The other four lines did not change. Run again with two more queries
(`query ss: bitstring, k: key; event(RSwitch(one, ss, k)).` and the same
with `ISwitch`), both controls added

```text
RESULT not event(RSwitch(one,ss,k)) is true.
RESULT not event(ISwitch(one,ss,k)) is false.
```

so the initiator reaches its first switch and the responder reaches
neither switch. A responder that counts the epoch differently, or puts
another identity key into `th`, does not switch in the model.

## What this shows, and what it does not

- In the symbolic model, putting the epoch into the mixing step and every
  field of the design into `th` changes no `RESULT` line of the ten files.
  The owner's decision Р70 а (design section 5.1), which added the version,
  the suite and the identity keys to `th`, is in these copies and in no
  other model.
- The epoch is one constant per switch on both sides: the models have two
  switches at fixed places, so the two sides never count differently in
  them. The controls show that a difference would stop the switch, not how
  the code keeps the two counts equal.
- The identity keys are public and fixed: a model is one session between
  one pair of identities. Whether `th` keeps apart two sessions with
  different identity keys is not modelled.
- Apart from the two inputs, the copies keep every simplification of the
  originals: offers and answers travel under one control key per root key,
  where the code seals each under its own message key; a run ends where the
  responder falls back to the ordinary step (event `RPlain`), where the code
  keeps the secret and goes on; the responder's root key in its switch event
  is the output of the mixing step, where the code keeps a root key one
  ordinary step further; the schedule, the counters' limits, the reading of
  the control prefix and the wiping of secrets are not modelled; and every
  run starts from a given root key `rk0`, not from a handshake. The limits
  in "What this does not show" of `../README.md` hold for the copies too,
  except the one about `th`.
