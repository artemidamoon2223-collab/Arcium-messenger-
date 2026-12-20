# Copies with the one-time prekey's id and the constant `v3`

Copies of the 27 models one folder up (`../*.pv`, as they are at `main`
`39f3357`, unchanged since `74b636f`), made by `make_copies.py` on
2026-12-19 by the Builder. The originals are not changed. Each copy differs from its original in two things and nothing
else; no line is added or removed, so its line numbers are the original's.

1. **The constant `v2` is renamed `v3`** wherever it stands (five places in
   each file; seven in `l_hndl_noss.pv`, where the control also puts it in
   place of the KEM secret). `../README.md` says a model of version 3's
   first contact is "the same file with that constant renamed" and that no
   renamed copy was run. These are the renamed copies.
2. **The one-time prekey has an id.** The code's transcript holds the id,
   8 bytes before the one-time prekey (`crates/core-crypto/src/x3dh_v2.rs:522`;
   design `../../PQ-HANDSHAKE-V2-DESIGN.md:160`); the originals' transcript
   does not. In the copies:
   - the responder makes a fresh id (`new oid`) for each one-time prekey and
     publishes it with its bundle, outside the signature, as the code does;
   - the initiator takes the id from the bundle it is given (`oidB`, so the
     attacker chooses it), puts it in its transcript `T` before the
     one-time prekey, and sends it with the handshake;
   - the responder accepts only a handshake that names its own id
     (`=oid`; `crates/mobile-ffi/src/responder.rs:43-48`) and puts that id
     in its `T`.

   In the three controls that leave the PQ prekey and the ciphertext out of
   `T` (`n_ctrl.pv`, `la_ctrl_nobind.pv`, `lq2_ctrl_nobind.pv`) the id goes
   into `T` all the same: they drop only the PQ binding.

`python3 make_copies.py` makes the copies again from the originals; it
stops if any replacement does not match exactly the expected number of
times. `diff ../<file>.pv <file>.pv` shows the two changes.

## How they were run

As the re-run of `../README.md` ("Re-run"): ProVerif 2.05 built from
`proverif2.05.tar.gz` of `https://bblanche.gitlabpages.inria.fr/proverif/`
(SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`,
checked before the build) with OCaml 4.14.1 from Ubuntu's packages;
`proverif <file>.pv` under `timeout 3600`, one hour at most per file; time
(wall clock) and peak memory (resident set) as GNU `time` reports them; a
ceiling on each run's address space (`ulimit -v`). Machine: 4 virtual CPUs
(Intel Xeon, 2.30 GHz), 15.7 GiB of memory, no swap. RUNTIME_VERIFIED.

Started 2026-12-19 23:55 UTC. Arrangements, in this order:

- **3 at a time**, ceiling 4.2 GiB each: the twelve files that finish
  within two minutes, then `s_fs.pv`, `s_hndl.pv` and `s_hndl_seed.pv`.
- **3 at a time**, ceiling 4.2 GiB each: the nine files whose originals
  took the whole hour (`la_base`, `la_reencap`, `a_q2`, `a_q2_reencap`,
  `lq2`, `lq2i`, `lq2_reencap`, `lq2_ctrl_nobind`, `base`).
- **side by side**, with ceilings of 5.8, 5.0 and 2.0 GiB:
  `la_ctrl_nobind.pv`, `m1_base.pv` (the two whose originals needed more
  than 4.2 GiB) and `n_ctrl.pv`.

**Not finished when this was written: the last two arrangements were still
running.** Their rows read "not run yet" below.

## Results

`RESULTS.txt` holds the `RESULT` lines of this run, in the form of
`../RESULTS.txt`. "Original" is what `../RESULTS.txt` records and, for the
four files it has no line for, what the re-run of `../README.md` found.

| File | Original | This run | Stopped by | Time (s) | Peak memory (MiB) |
|---|---|---|---|---|---|
| `m1_base.pv` | 2 lines (recorded) | not run yet | | | |
| `s_reencap.pv` | 2 lines (recorded) | the same 2 lines | finished | 28.0 | 249 |
| `a_q3.pv` | 1 line (recorded) | the same line | finished | 38.8 | 393 |
| `a_q4.pv` | 1 line (recorded) | the same line | finished | 32.2 | 331 |
| `a_q4b.pv` | 1 line (recorded) | the same line | finished | 32.8 | 331 |
| `n_q2.pv` | 1 line (recorded) | the same line | finished | 16.5 | 124 |
| `n_q2i.pv` | 1 line (recorded) | the same line | finished | 18.5 | 141 |
| `n_q2mis.pv` | 1 line (recorded) | the same line | finished | 92.3 | 307 |
| `n_q2re.pv` | 1 line (recorded) | the same line | finished | 17.8 | 124 |
| `l_hndl.pv` | 2 lines (recorded) | the same 2 lines | finished | 2.0 | 55 |
| `l_hndl_seed.pv` | 2 lines (recorded) | the same 2 lines | finished | 1.7 | 54 |
| `l_hndl_noss.pv` | 2 lines (recorded) | the same 2 lines | finished | 3.3 | 56 |
| `l_fs.pv` | 2 lines (recorded) | the same 2 lines | finished | 2.0 | 56 |
| `la_base.pv` | 2 lines (recorded) | not run yet | | | |
| `la_ctrl_nobind.pv` | 2 lines (recorded) | not run yet | | | |
| `la_reencap.pv` | 2 lines (recorded) | not run yet | | | |
| `a_q2.pv` | no result | not run yet | | | |
| `a_q2_reencap.pv` | no result | not run yet | | | |
| `lq2.pv` | no result | not run yet | | | |
| `lq2i.pv` | no result | not run yet | | | |
| `lq2_reencap.pv` | no result | not run yet | | | |
| `lq2_ctrl_nobind.pv` | no result | not run yet | | | |
| `n_ctrl.pv` | 1 line (re-run) | not run yet | | | |
| `s_fs.pv` | 2 lines (re-run) | the same 2 lines | finished | 972 | 1,365 |
| `s_hndl.pv` | 2 lines (re-run) | the same 2 lines | finished | 1,155 | 1,507 |
| `s_hndl_seed.pv` | 2 lines (re-run) | the same 2 lines | finished | 1,179 | 1,507 |
| `base.pv` | no result | not run yet | | | |

## What this shows, and what it does not

- **Every file run so far gave the `RESULT` lines of its original,
  identical and in the same order** (15 files). So, in the symbolic model,
  putting the one-time prekey's id into both transcripts and renaming the
  constant change no result of these files; the sentence of `../README.md`
  that the renaming changes no result is now a run for them, not only a
  reading.
- It closes, for the models, the first of the six differences that
  `../README.md` lists between model and code ("Where the model differs
  from the code", once that section is merged), and the renaming half of
  the fifth. It says nothing about the other four: what makes the
  responder accept, what confirms the initiator's session, the card and
  the bundle being one variable, and the ratchet step between the
  handshake's root key and the rekey models' `rk0`.
- The copies still have one constant where the code has two bytes and four
  labels, and no prekey id (the id of the signed pair), as the originals.
- The id is fresh for every responder session, like the one-time prekey it
  names. An id that names two different one-time prekeys is not modelled.
- Everything under "What these models do not show" in `../README.md` holds
  for the copies as it does for the originals.
