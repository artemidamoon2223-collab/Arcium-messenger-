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
  the two-party shape; in the full shape those queries timed out. The
  converse, the initiator's confirmation (`a_q3.pv`), was proved in the full
  shape.
- The control that should break without the PQ binding (`n_ctrl.pv`,
  `la_ctrl_nobind.pv`, `lq2_ctrl_nobind.pv`) did not finish or broke
  nothing, so it does not confirm that the binding queries can fail.
- They model the design, not the code in `crates/core-crypto/src/x3dh_v2.rs`.
