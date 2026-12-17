# ProVerif model of the withdrawal notice (D1)

A small symbolic model of the withdrawal notice that ends the dead end of
`../PRE-CONFIRMATION-DESIGN.md` (option D1, section 6), and of the
handshake refusal it shares a format and a key with. The format is in
`crates/mobile-ffi/src/handshake.rs` (`HANDSHAKE_REFUSAL_V1`, reason 5) and
`../NET-MESSAGING.md` section 6; the MAC key in
`crates/core-crypto/src/refusal_mac.rs`.

Written and run by the Builder chat "Arcium 1.20" on 2026-12-17 with
ProVerif 2.05, built from the source archive whose SHA-256 is
`4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4` (the
value `../pq-handshake-v2-proverif/README.md` records), with OCaml 4.14.1.
Every file finishes in well under a second. `RESULTS.txt` holds the
`RESULT` lines as ProVerif printed them. RUNTIME_VERIFIED in the symbolic
model only: it says nothing about the Rust code beyond what the model
assumes of it (below), and CI does not run it.

Run: `proverif <file>.pv`.

## What is modelled

Two honest parties, `a` and `b`, with identity secrets the attacker does
not have, and any number of sessions of each as initiator and as
responder, with each other and with peers whose keys the attacker chooses.
The network is the attacker's.

- A notice or a refusal is the fields (sender key, receiver key, the named
  handshake, the reason) and a MAC over them, keyed by a KDF of the static
  Diffie-Hellman value of the two identity keys with the label, the sender
  and the receiver: the code's `refusal_mac` with its HKDF info.
- An initiator of handshake `h` may give up its session (`Withdrew`) and
  send a withdrawal; or it takes a refusal of `h` (`TookRefusal`).
- A responder holding a session made from `h` may refuse `h` (`Refused`),
  or take a withdrawal of `h` and give up the session (`GaveUp`).
- On purpose more than the code allows: a responder holds a session made
  from any `h` the network gives it, and a refusal and a withdrawal name a
  handshake by the same value (the code names it by `sha256` in a refusal
  and by `handshake_identity` in a withdrawal, which separates them more).

Not modelled: the ratchet, the handshake itself (the models in
`../pq-handshake-v2-proverif/` cover it), the relay's queue, the sending
schedule, crashes, and what the receiver does after giving up (a new
session, like a reset). That the code checks what the model checks is
shown by tests, not here: `tests/dead_end.rs` (forged, reflected, replayed
and flipped notices).

## Files and results

| File | What | Result |
|---|---|---|
| `notice.pv` | the format as coded | `GaveUp` only after the peer's `Withdrew` of the same `h`, and `TookRefusal` only after the peer's `Refused`, both directions: true; identity secrets secret: true |
| `notice-once.pv` | as `notice.pv`, a handshake names the responder's one-time prekey, which accepting it consumes | the same, injective (each withdrawal ends at most one session): true |
| `control-no-roles.pv` | broken: sender and receiver neither checked nor under the key or MAC | all four false: a notice returned to its own sender is taken |
| `control-reason-unmaced.pv` | broken: reason byte outside the MAC | `GaveUp` false (a refusal passes as a withdrawal); `TookRefusal` true (a withdrawal names a handshake the refusal's receiver never started) |
| `control-key-stolen.pv` | the format as coded, `a`'s identity secret published | all four false: the thief forges both kinds between `a` and `b` (key compromise impersonation, as for a refusal today) |
| `control-replayed-handshake.pv` | injective queries without the one-time prekey | false (one withdrawal ends every session made from a replayed `h`); non-injective true |

The controls show the queries can fail: each removes one thing the code
relies on, and the property it carried goes.

## What this does not establish

- Anything about the code: the model is written from the code and the
  documents, not extracted from them.
- Freshness beyond the one-time prekey: a withdrawal of an old handshake
  is valid forever; the code acts on it only while the receiver's current
  session is a responder session made from that handshake.
- Availability: the relay can withhold a notice, and the dead end then
  stays as before D1.
