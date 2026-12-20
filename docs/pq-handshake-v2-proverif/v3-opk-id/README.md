# Copies with the one-time prekey's id and the constant `v3`

Copies of the 27 models one folder up (`../*.pv`, as they are at `main`
`39f3357`; identical to those of `74b636f`, which added them), made by
`make_copies.py` on 2026-12-19 by the Builder. The originals are not
changed. Each copy differs from its original in two things and nothing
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
     in its `T` (`responder.rs:95`).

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
(Intel Xeon), 15.7 GiB of memory, no swap. It reported 2.30 GHz for the
first arrangement and, after it restarted on 2026-12-20 at 00:22 UTC,
2.10 GHz for the other two (below). RUNTIME_VERIFIED.

Started 2026-12-19 23:55 UTC. Arrangements, in this order:

- **3 at a time**, ceiling 4.2 GiB each: the twelve files that finish
  within two minutes, then `s_fs.pv`, `s_hndl.pv` and `s_hndl_seed.pv`;
  done at 00:17 UTC, at 2.30 GHz.
- The machine restarted at 00:22 UTC. The three runs of the next
  arrangement, started at 00:17 (`la_base`, `la_reencap`, `a_q2`), were cut
  off about five minutes in; they were started again from the beginning at
  00:22:52 and their partial output was set aside. From here on the machine
  reported 2.10 GHz.
- **3 at a time**, ceiling 4.2 GiB each, 00:22 to 03:22 UTC: the nine files
  whose originals took the whole hour (`la_base`, `la_reencap`, `a_q2`,
  `a_q2_reencap`, `lq2`, `lq2i`, `lq2_reencap`, `lq2_ctrl_nobind`, `base`).
  Other work shared the machine in this arrangement: Rust builds and tests
  at a lower priority, a Python sketch, short ProVerif runs of another
  folder.
- **side by side**, with ceilings of 5.8, 5.0 and 2.0 GiB, 03:22 to 04:22
  UTC: `la_ctrl_nobind.pv`, `m1_base.pv` (the two whose originals needed
  more than 4.2 GiB) and `n_ctrl.pv`.
- **`n_ctrl.pv` again, alone**, ceiling 4.2 GiB, at most two hours: its
  first run hit the hour, where the original's re-run had finished in
  3,333 s. Run 04:24 to 05:43 UTC, with no other ProVerif run beside
  it: it finished in 4,739 s, peak memory 817 MiB, with the original's
  `RESULT` line.

So the times are not comparable with the re-run's of `../README.md`: the
CPU, the company each run had, and the ceilings differ.

## Results

`RESULTS.txt` holds the `RESULT` lines of this run, in the form of
`../RESULTS.txt`. "Original" is what `../RESULTS.txt` records and, for the
four files it has no line for, what the re-run of `../README.md` found
(for `s_fs`, `s_hndl` and `s_hndl_seed` that README gives the two results
in words, not as lines; for `n_ctrl` it gives the line).

| File | Original | This run | Stopped by | Time (s) | Peak memory (MiB) |
|---|---|---|---|---|---|
| `m1_base.pv` | 2 lines (recorded) | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 4,089 |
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
| `la_base.pv` | 2 lines (recorded) | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 2,226 |
| `la_ctrl_nobind.pv` | 2 lines (recorded) | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 5,047 |
| `la_reencap.pv` | 2 lines (recorded) | the same 2 lines (first query); no result for the rest | the hour | 3,600 | 2,230 |
| `a_q2.pv` | no result | no result | the hour | 3,600 | 3,716 |
| `a_q2_reencap.pv` | no result | no result | the hour | 3,600 | 3,726 |
| `lq2.pv` | no result | no result | the hour | 3,600 | 3,003 |
| `lq2i.pv` | no result | no result | the hour | 3,600 | 3,255 |
| `lq2_reencap.pv` | no result | no result | the hour | 3,600 | 3,005 |
| `lq2_ctrl_nobind.pv` | no result | no result | the hour | 3,600 | 1,908 |
| `n_ctrl.pv` | 1 line (re-run) | the same line | finished, run again alone (the first run, beside two long runs, hit the hour) | 4,739 | 817 |
| `s_fs.pv` | 2 verdicts (re-run, in words) | the same 2 verdicts | finished | 972 | 1,365 |
| `s_hndl.pv` | 2 verdicts (re-run, in words) | the same 2 verdicts | finished | 1,155 | 1,507 |
| `s_hndl_seed.pv` | 2 verdicts (re-run, in words) | the same 2 verdicts | finished | 1,179 | 1,507 |
| `base.pv` | no result | no result | the hour | 3,600 | 3,958 |

## What this shows, and what it does not

- **Every file that gave a result gave its original's `RESULT` lines,
  identical and in the same order** (20 files). Four of them stopped at the
  hour after their first query, as their originals did (`la_base`,
  `la_reencap`, `la_ctrl_nobind`, `m1_base`). `n_ctrl.pv` is one of the
  twenty by its second run, alone and with two hours (above). The other
  seven files gave no result within the hour, as their originals did
  (`a_q2`, `a_q2_reencap`, `lq2`, `lq2i`, `lq2_reencap`, `lq2_ctrl_nobind`,
  `base`). So, in the symbolic model, putting the one-time prekey's id into
  both transcripts and renaming the constant change no result of these
  files; the sentence of `../README.md` that the renaming changes no result
  is now a run, not only a reading.
- Of the six differences that `../README.md` lists under "Where the model
  differs from the code", the copies take up the first: their transcripts
  hold the one-time prekey's id, as the code's does
  (`crates/core-crypto/src/x3dh_v2.rs:522`), and the responder answers only
  a handshake that names its own id (`crates/mobile-ffi/src/responder.rs:43-48`).
  The fifth stays: the constant is named for version 3, but there is still
  one constant where the code has two bytes and four labels, and no id of
  the signed prekey. The other four (what makes the responder accept, what
  confirms the initiator's session, the card and the bundle being one
  variable, the ratchet step before the rekey models' `rk0`) are as they
  were.
- The id is fresh for every responder session, like the one-time prekey it
  names; the code draws it at random (`crates/mobile-ffi/src/prekeys.rs:135-140`)
  and holds one one-time prekey at a time (`prekeys.rs:257`). A variant of
  `n_q2.pv` where the attacker chooses the responder's id
  (`in(c, oid: bitstring)` in place of `new oid: bitstring`) gives the same
  `RESULT` line, in 20 s; an id shared by every one-time prekey is, in
  effect, what the originals model. Neither variant is committed.
- Everything under "What these models do not show" in `../README.md` holds
  for the copies as it does for the originals.
