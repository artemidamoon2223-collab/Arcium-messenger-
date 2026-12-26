# S2-B2 — Durable messaging lifecycle

Specification for the durable messaging subsystem built on S1 (transactional
encrypted storage, `core-storage`) and S2-B1 (`DurableSession`,
`core-protocol/src/durable.rs`). It states what the implementation must hold,
where each state transition happens, and what each piece of evidence shows.

Cryptography is unchanged: X3DH, the Double Ratchet, XChaCha20-Poly1305, KDF
contexts, nonce generation and every on-wire structure are the same as before.
Only local persistence and the order of local operations change.
*(Note 2026-12-15: that was S2-B2's own scope. The protocol has changed since:
version 2 of the first contact (`docs/PQ-HANDSHAKE-V2-DESIGN.md`, PR #309)
and version 3, which adds a post-quantum rekey inside the ratchet
(`docs/PQ-REKEY-V3-DESIGN.md`, PR #321). The record names and sizes below are
those of `main` after PR #321; section 9 lists what changed.)*

## 1. Authority

- Rust (`core-protocol::messaging`, called from `mobile-ffi`) is the only code
  that loads, advances or writes a session. Kotlin receives public values
  (message ids, ciphertext it must send, plaintext it must show) and status.
- There is no long-lived in-memory ratchet. Every operation loads the session
  from the store, stages the transition on a copy, and commits it with a
  conditional write whose precondition is "the stored record is exactly the
  generation this operation loaded". Two `ArciumCore` instances, two threads or
  two processes on one database therefore cannot both advance from one
  generation: the second commit is a `Conflict`, writes nothing and releases
  nothing. (The application itself uses one process only: section 8,
  "Release decisions".)
- The store holds the only copy of the state. A process that dies loses nothing
  that was committed and nothing that was released.

## 2. Persistent data model

All records live in the S1 `EncryptedStore` (values and key names encrypted,
see `core-storage`). New record types are versioned and fixed-layout; nothing
here is transmitted.

| key | record | written by |
|---|---|---|
| `session:v1/<peer>` | `SESSION_CHECKPOINT_V2` (`crates/core-protocol/src/checkpoint.rs`: format byte 2, the session's protocol version byte, 3, and the ratchet as `RATCHET_STATE_V3`; since PR #321); a `SESSION_CHECKPOINT_V1` record (which held a version-2 session) is refused, as is one naming another protocol version | every transition |
| `handle:v1/<handle>` | `HANDLE_RECORD_V1`: peer identity key the local handle belongs to | session creation |
| `hsout:v1/<peer>` | initiator handshake bytes (public) | initiator session creation |
| `hsin:v1/<handle>` | `PROVISIONAL_HANDSHAKE_RECORD_V1`: peer identity key and the handshake a responder received (public), not yet authenticated | responder: handshake receipt; deleted by the first authenticated message. Also beside this device's own unconfirmed initiator session (section 4c), deleted when that session is confirmed, removed or forgotten; and beside an established session as a possible restart (option B, section 4c), deleted when that session is removed or forgotten, kept when it is retired |
| `outbox:v1/<peer>/<id>` | `OUTBOX_RECORD_V1`: generation, message id, client message id, exact wire bytes; only while unacknowledged | send |
| `sendid:v1/<peer>/<client id>` | `SENDID_RECORD_V1`: the message id a logical message produced, sent or abandoned | send, abandon outgoing |
| `inbox:v1/<peer>/<id>` | `INBOX_RECORD_V1`: generation, message id, plaintext; only while undelivered | receive |
| `seen:v1/<peer>/<id>` | `SEEN_RECORD_V1`: id of an acknowledged incoming message | acknowledge incoming |
| `prekeys/v2` | `PERSISTED_PREKEY_RECORD_V4` (314 bytes, `crates/mobile-ffi/src/prekeys.rs`: the first 186 bytes have the layout of `PERSISTED_PREKEY_RECORD_V3` (the current signed prekey and its signature, the one-time prekey, when the relay first accepted the current signed prekey, the one-time prekey it was made with, at most one previous signed prekey; tracker R-6), then the ML-KEM seeds of the current and the previous PQ prekey); only a V4 record this build made is read: the switch to version 3 deletes the record an earlier build wrote (V2, V3, or a version-2 build's V4, whose signature covers a version-2 object) and the first round's maintenance makes a new one | the round's maintenance (create if absent, or rotate the signed prekey when due) and its record of the relay's acceptance; responder session creation from the first authenticated message (same transaction); the confirm hook (4c); the one-time replacement of option B; `establish_prekeys` (a hard reset). Every write that replaces the one-time prekey drops the previous signed prekey |
| `prekeys/renewed-b0` | one byte: the one-time prekey was replaced once for option B (`ArciumCore::replace_prekey_once`) | the first round of a build with option B, in the transaction that replaces the prekey; on a store the switch to version 3 processed, that round only writes this mark (`crates/mobile-ffi/src/lib.rs`) |
| `hsacc:v1/<peer>` | 32 bytes identifying the handshake the latest responder session with the peer came from by the keys it derives (option B, section 4c): SHA-256 over a label, the initiator identity key, the ephemeral key's X25519 with a fixed public scalar, the signed-prekey id and the one-time-prekey id | responder session creation from the first authenticated message (same transaction, a side write); replaced by the next one; kept when the session is removed or retired; deleted when the peer is forgotten, and every one by the switch to version 3 |

`<peer>` is the peer's X25519 identity key in hex, `<handle>` the local `u64`
handle in hex, `<id>` a message id in hex, `<client id>` the caller's logical
message id in hex.

Only `outbox:` and `inbox:` are ever listed, and they hold pending entries
only. What is kept after an acknowledgement (`sendid:`, `seen:`) is read by
exact key, so listing pending messages does not get slower as history grows.

**Message id** = `SHA-256("ARCIUM-MESSAGE-ID-V1" || wire)`, where `wire` is the
exact `header || ciphertext` bytes. Both peers compute the same id from the same
bytes without it being transmitted, so an acknowledgement or a duplicate check
names one exact artifact. It is an identifier, not a MAC.

## 3. Transaction boundaries

Every state change is one S1 transaction (`BEGIN IMMEDIATE` … `COMMIT`) made
of conditional writes. Each write carries a precondition checked inside the
transaction; if any precondition fails, nothing is written.

| operation | writes in one transaction | preconditions |
|---|---|---|
| initiator establishment | session gen 0, handle, handshake | session absent, handle absent |
| initiator establishment with its first message (`create_session_with_first`; what `NetworkMessenger::start_session` uses, the first message being the OPEN) | session gen 1, handle, handshake, outbox record, send-id record: what initiator establishment followed by a send would write, in one transaction | session absent, handle absent, outbox id absent, send-id absent |
| responder: handshake received | provisional handshake record only | handle absent, session absent (read in the same transaction) |
| responder: first message authenticated | session gen 1, handle, inbox record (undelivered), the prekey record with a new one-time prekey and no previous signed prekey, provisional record deleted, `hsacc:` record written (option B) | session absent, handle absent, provisional record byte-identical to the one the session was derived from, inbox id absent, seen id absent, prekey record byte-identical to the one validated, `hsacc:` record byte-identical to the one read (or absent; one that could not be read is deleted first) |
| handshake beside own session or an established one (4c) | provisional record only | session record byte-identical (SHA-256) to the one classified as this device's own initiator session with nothing received, or as one that has received from the peer, handle record naming the peer (read in the same transaction) |
| send | session gen n+1, outbox record, send-id record | session is the record loaded (gen n, same SHA-256), outbox id absent, send-id absent |
| send for several ids (`send_also_as`; the network layer's receipt for several messages) | as send, and a send-id record for each further id, all naming the one message | as send, and the send-id of each further id absent |
| receive | session gen n+1, inbox record (undelivered); on the first message from the peer committed on the session, the peer's provisional record beside it deleted, and for this device's own initiator session the confirm hook's side writes (4c; the one-time prekey replaced, tracker R-6, option B) | session is the record loaded, inbox id absent, seen id absent; on that first message, that provisional record exactly the one read (or still absent if none was) and each record a side write was made from exactly as read |
| acknowledge incoming | inbox record deleted, seen record written | inbox record present, else no-op (idempotent) |
| acknowledge outgoing | outbox record deleted (send-id kept) | outbox record present, else no-op (idempotent) |
| abandon outgoing | outbox record deleted, send-id marked abandoned | outbox record present, else no-op (idempotent) |
| remove session | session, handle, handshake, the peer's provisional record beside it (4c) deleted | see 6a; session record unchanged since checked |
| retire session (option B) | session, handle, handshake deleted; the peer's provisional record beside it kept; the caller's records (`retire_session_with`: the chat meta with the reset request or the restart notice) written | see 6a; session record unchanged since checked |
| prekey maintenance (each round, before the bundle is published; tracker R-6) | the prekey record: created (a new signed prekey and one-time prekey), or its signed prekey rotated (the old one kept as the previous key after 7 days, none after a one-time-prekey change), or nothing (no transaction is opened unless a first read found a creation or rotation due and another instance wrote the record before the transaction began; that transaction is rolled back) | read again inside the transaction: created only if still absent, rotated only if still due |
| record of the relay's acceptance (after the round's PUT) | the prekey record with the time the relay first accepted the current signed prekey | read again inside the transaction: only if no acceptance is recorded yet and the PUT named the current signed prekey |
| one-time replacement (option B) | the prekey record with a new one-time prekey and no previous signed prekey, the mark `prekeys/renewed-b0` | read again inside the transaction: the mark still absent |

A transition's precondition names the exact record it was staged from, not
only its generation. A session that is removed and created again with the same
peer starts at generation 0 again; without the digest, a transition staged from
the old session commits over the new one and destroys it (reproduced on
`bf4ea51`: the new session's peer could no longer decrypt). It is now refused
as `Conflict::Superseded`.

An error from the `COMMIT` of an acknowledgement, an abandonment or a removal
is reported as `RepeatableOutcomeUnknown`, never as a rollback: repeating the
call reports what the store holds.

Order of every transition:

```
load(gen n) → stage on a copy → encode records → BEGIN → check preconditions
  → write all → COMMIT → only now return the ciphertext / plaintext / handshake
```

No output of a transition leaves Rust before its `COMMIT` returned `Ok`.

## 4. Session establishment

- **Initiator.** X3DH, then one transaction storing the session, the handle and
  the handshake. The handshake is returned only after commit and can be read
  again later (`Messenger::initial_outbound`; `initiator_handshake` over the
  FFI) if the process dies before sending it. The network layer's
  `start_session` stores the session's first message, the OPEN, in that same
  transaction (`Messenger::create_session_with_first`): a responder tries only
  a message whose ratchet header reads `pn` = 0 and `n` = 0 as a session's
  first message (`responder::can_be_first`), so no state may exist in which the
  session is stored and something other than the OPEN could be committed on it
  first. A session made with the exported `establish_session_initiator` alone
  has no OPEN; its first send is its first message.
- **Responder.** A received handshake is not authentication: its bytes are
  public and anyone can send them. So receiving one never creates a session.
  The handshake is validated against the prekey record (unchanged rules) and
  stored as a *provisional* record under the handle — nothing else: no
  session, no handle, no consumed prekey. It has no authority. `has_session`
  is false, nothing can be sent or removed on it, and a later handshake for the
  handle replaces it. It is refused, with nothing written, once a session with
  that peer exists or the handle belongs to another peer. (One exception, in
  the network layer only: beside this device's own unconfirmed initiator
  session it is recorded under the same rules, section 4c.)
- **Promotion.** The session is created by the initiator's first message, and
  only if it authenticates. X3DH runs again from the provisional handshake
  against the prekeys held now (checked again), and the message is decrypted
  on that result held in memory (`durable::ProvisionalSession`, which cannot
  encrypt and is never stored). Only if the AEAD verifies — which requires the
  keys X3DH derived, and so the initiator's identity secret (or a
  signed-prekey secret this device still holds: key-compromise
  impersonation, `docs/NET-MESSAGING.md` section 8) — does one
  transaction store the advanced session at generation 1 (it already has its
  receiving chain), its handle, the message as an undelivered inbox record,
  the prekey record with a new one-time prekey in place of the one used and
  without a previous signed prekey, and delete the provisional record. X3DH
  runs under the signed prekey the handshake names: the current one, or the
  previous one, which answers only together with the one-time prekey it was
  published with (tracker R-6). Preconditions: no session record for the peer, the
  handle free, the provisional record exactly the one used, the message never
  accepted, the prekey record byte-identical to what was validated. The
  plaintext is returned only after that commit.
- **Promotion happens once.** A second attempt finds the session record and
  receives the message on that session instead: the same message is a
  duplicate. A message that does not authenticate writes nothing and leaves
  the provisional record as it is.
- **Crash boundaries.** Dying after the handshake was recorded leaves the
  provisional record: after a restart it is still not a session, and its first
  message still creates one. Dying inside the promotion's transaction leaves
  all of it or none of it. An unknown `COMMIT` outcome makes the handle
  unresolved like an unknown creation; `recover_session` reports whether the
  session exists.
- **One-time prekeys** are consumed only by the promotion's transaction, never
  by an unauthenticated handshake. A one-time prekey contributes to at most one
  session: two provisional handshakes naming it cannot both be promoted,
  because the promotion requires the prekey record it validated to be
  unchanged. Until a promotion consumes it, the one-time prekey stays
  published, exactly as before any handshake arrived.
- **Refused handshakes** (a session exists, or the handle belongs to another
  peer) write nothing and consume nothing.
- An existing record that cannot be decoded, has another binding or another
  role is an explicit error. It is never replaced by a new session.

## 4b. Responder sessions stored by earlier builds

*(Note 2026-12-15: since PR #321 such a record cannot remain: the switch to
version 3 deletes every session record an earlier build wrote
(`crates/mobile-ffi/src/switch.rs`), and a `SESSION_CHECKPOINT_V1` record is
refused when read. The ratchet constructor named below is now `init_bob_v3`.)*

Builds up to `590c936e` stored a responder session on receipt of a handshake:
`session:v1/<peer>` at generation 0 with the ratchet exactly as `init_bob`
creates it, and `handle:v1/<handle>`; the one-time prekey was consumed. Until
a message from the peer authenticated under it, such a session carried no
authenticated evidence and could not encrypt (`NotInitialized`), yet it held
the peer's slot: later handshakes from the peer were refused.

- **Classifier** (`DurableSession::is_legacy_unconfirmed`): the record decodes
  for the expected identities, role responder, generation 0, and the ratchet
  is in its initial responder state
  (`DoubleRatchet::is_initial_responder_state`: no `dhr`, no sending or
  receiving chain, `ns = nr = pn = 0`, no skipped keys). A record that does
  not decode is never eligible. Current code never stores this shape on the
  production path (responder sessions are stored at generation 1).
- **Retirement.** `record_provisional_handshake` for the same peer under the
  same handle retires such a session: one S1 transaction deletes the session
  and handle records and records the new handshake as provisional. From then
  on section 4 applies unchanged. The transaction requires: the session record
  byte-identical (SHA-256) to the one classified, the handle record still
  naming the peer, no `hsout` and no `hsin` record, and the prekey record still
  exactly the one the new handshake passed the prekey rules against. Before
  it, no outbox or inbox record may exist for the peer; these can only be
  added by a transition of the session record itself (`send`, `receive`), so
  the record check covers them at commit. Nothing is retired while this
  instance has an unresolved commit on the handle.
- **Untouched:** `prekeys/v2` (the one-time prekey the old session consumed
  stays consumed; the new handshake's is consumed by its promotion, as in
  section 4), `seen:`, `sendid:`, chat history and every other peer.
- **Never retired:** a session that authenticated a message from the peer, an
  initiator session, anything at another generation or in another ratchet
  shape, anything with pending messages or a stored handshake beside it, an
  unreadable record. The handshake is then refused as in section 4.
- **Unknown outcome** of the retirement: repeating the call completes it or
  finds it complete. Process death before `COMMIT` leaves the old session;
  after it, exactly the new provisional record.
- **Competing instances.** A receive committed on the old session by another
  instance changes its record, so a retirement classified before it fails
  (`Conflict`). A receive staged on the old session before a retirement
  commits fails its predecessor check and releases nothing.
- **Liveness.** Anyone able to deliver a handshake that passes the prekey rules
  can retire such a session, exactly as they can replace a provisional record;
  the session had no more authority than one. If the old handshake's own first
  message arrives before any retirement, it authenticates on the old session,
  which then continues as an ordinary session. If a retirement comes first,
  that old handshake cannot be answered again — its one-time prekey was
  consumed by the earlier build and is never restored — so its initiator's
  session stays unconfirmed until one side starts a new one (for example
  through the conflict resolution of `NET-MESSAGING.md` section 10). Unlike a
  replaced provisional record, which the genuine handshake's retransmission
  restores, this is not undone by retransmission.

## 4c. A handshake beside this device's own unconfirmed session

When both devices start a session with each other, each receives the other's
handshake while it holds an initiator session of its own on which nothing
from the peer has been received. Until tracker R-13 was addressed (option A
of `docs/SESSION-RECOVERY-OPTIONS.md`), the network layer dropped that
handshake and recorded a session conflict on it alone. A handshake is public
bytes, so anyone who reaches the relay could raise a false conflict, and
resolving one dead-ended the conversation (R-13). Section 4 did not allow a
provisional record beside a session. This section changes that.

- **Recording.** `Messenger::record_handshake_beside` stores the handshake as
  a provisional record (`hsin:v1/<handle>`, the same key and format as
  section 4), next to the session, after its caller
  (`ArciumCore::record_handshake_beside` in `mobile-ffi`) checked it against
  the prekey record by the rules of section 4. One transaction reads
  the handle record (it must name the handshake's peer) and the session
  record, which must be byte-identical (SHA-256) to the one classified before
  it as this device's own initiator session with nothing received from the
  peer, and writes the record. Refused, with nothing written: no session
  (`NoSession`), the handle belongs to another peer (`HandleCollision`), any
  other session (a responder session, one that has received from the peer,
  an unreadable one: `AlreadyExists`), an unresolved commit on the handle
  (`Unresolved`), and a session or handle record changed since it was read
  (`Conflict`). The same handshake again changes nothing; another replaces
  it. Nothing is consumed, the session record is not touched, and nothing
  else is derived from the record: it has no more authority than any
  provisional record.
- **Beside an established session (option B).** The same recording is
  allowed beside a session that has received a message from the peer, under
  the same checks: there the handshake may be the peer's restart of the
  session (`docs/NET-MESSAGING.md` section 10, "Reset"). It has no more
  authority there. A receive on that session keeps it (a message the peer
  sent before restarting says nothing about the restart). When a message
  from the peer that does not decrypt under the session authenticates as
  the first message under it (Use, below), the network layer gives the
  session up (`retire_session`, section 6a), which leaves the record as the
  provisional handshake, and the message is then read as the first message
  of a new session (section 4); not within ten minutes of the peer's last
  restart or withdrawal, when the message is not tried (`docs/NET-MESSAGING.md` section 10,
  "At most one restart"). A handshake it cannot answer beside an
  established session is refused by the network layer (section 6), so a
  peer whose restart names a one-time prekey that changed meanwhile makes
  it again, except a late copy of the handshake that session came from,
  which is dropped: a refusal naming it would end the session the peer has
  just made. That handshake is known from `hsacc:` (section 2), which the
  transaction storing a responder session writes. It is compared by the
  keys it derives, not by its bytes: a relay can put another ephemeral key
  in place of the initiator's that derives the same keys (the top bit
  X25519 ignores, or the point plus a low-order point, which every clamped
  scalar cancels), and the session made from it is still the initiator's.
  A responder session stored by an earlier build has no such record, and
  neither has one whose earlier record no longer decrypts (it is then not
  replaced); the copy is then refused (`docs/NET-MESSAGING.md` section 10,
  "Reset").
- **Use.** While the session exists it is used for one thing only: when a message
  from the peer fails to decrypt under the session,
  `Messenger::first_message_authenticates` checks whether it authenticates
  as the peer's first message under the recorded handshake. The caller runs
  X3DH from the handshake against the prekeys held now, checked again by the
  rules of section 4, with the one-time prekey only read, never taken; the
  message is decrypted on that result in memory
  (`durable::ProvisionalSession`, never stored). The AEAD verifies only under
  keys derived with the secret of the identity key the handshake names, so a
  `true` is evidence the peer made the message. Nothing is written, nothing
  consumed, and the session is not advanced, replaced or removed. What the
  network layer does with the answer is `docs/NET-MESSAGING.md` section 10
  ("Conflict").
- **No promotion.** A recorded handshake never becomes a session while this
  device's session with the peer exists: `receive` finds that session and
  decrypts on it, and a promotion requires that no session record exists
  (section 4).
- **Discarded with the session's fate.**
  - Confirmed: a `receive` that commits a message from the peer on the
    session deletes the record in the same transaction (precondition: the
    record exactly as read, or still absent if none was). Another
    connection recording one between the read and the commit makes the
    receive fail with `Conflict` and nothing written; repeating it deletes
    the record. Only this first message does: later receives keep a record
    beside the now established session (above). A messenger made with
    `Messenger::with_confirm_hook` commits, in the transaction of the
    receive that confirms this device's own initiator session, the side
    writes the hook returns. `mobile-ffi` replaces there this device's
    one-time prekey, and drops its previous signed prekey with it (tracker
    R-6, option B): every handshake built from a
    bundle published before the confirmation is then unanswerable, so a
    first message of the peer that authenticated beside this session
    (read with that prekey, never accepted) cannot be derived again from a
    later leak of the store, and a handshake of the peer this device never
    saw, with its first message, cannot later replace the established
    session. Another contact's handshake that names the replaced prekey is
    refused and starts again. A record a side write was made from that
    changes between the read and the commit makes the receive fail with
    `Conflict`, nothing written; repeating it reads it again. A removal or
    forgetting does not call it.
  - Retired: `retire_session` (option B, section 6a) keeps it.
  - Removed: `remove_session` deletes it with the session, handle and stored
    handshake (section 6a). The peer retransmits its handshake while its
    own session is unconfirmed, and it is then recorded as for any first
    contact. Keeping the record, as a responder's provisional record, would
    save no round: the peer sends its handshake and first message together,
    and a round processes handshakes first.
  - Forgotten: `forget_peer` already deletes the provisional record under the
    handle (section 6a).
  - A record naming another peer under a colliding handle is not this
    peer's: none of these touch it, and the check above ignores it.
- **Crash boundaries.** Dying before the recording's `COMMIT` leaves nothing
  recorded; after it, exactly the record. Dying inside the confirming
  receive leaves the message committed, the record gone and its side
  writes made (the one-time prekey replaced), or none of these.
  The removal is one transaction as before.
- **Stores written before this change.**
  - A provisional record next to an unconfirmed initiator session can exist:
    a responder recorded a peer's handshake, its first message did not arrive,
    and the device then started its own session (section 4 never forbade
    `create_session` beside a provisional record). It is read as a record
    beside the session, as recorded now. That is what it is: the peer's
    handshake, checked against the prekeys when it was recorded.
  - A provisional record next to an established session can exist (earlier
    builds deleted it only by a promotion). Since option B it is kept there
    as a possible restart, like any record beside an established session:
    only a first message authenticating under it would replace the session,
    which needs the peer's identity secret (or a signed-prekey secret this
    device still holds, `docs/NET-MESSAGING.md` section 8) and the one-time prekey it
    names still published (a store written before option B did not replace
    that prekey when its session was confirmed; the first round of a build
    with option B replaces it once, `ArciumCore::replace_prekey_once`).
  - Nothing is rewritten in place, and no record format changes. The
    conflict flag of the network layer changes meaning
    (`docs/NET-MESSAGING.md` section 10).
- **Replay.** A recorded genuine handshake and first message replayed later
  still authenticate if this device can still answer that handshake: its
  one-time prekey is still the published one and its signed prekey still
  held (the current one, or the previous one for one more period, tracker
  R-6).
  A handshake that created a session here cannot be replayed this way (its
  one-time prekey was consumed and replaced, section 4). A handshake this
  device never accepted can, for as long as no other first contact consumes
  that prekey and no confirmation of an own session replaces it (since
  option B every confirmation does, and a store written before it replaces
  the prekey once). The consequence is in `docs/NET-MESSAGING.md` section 8. A
  handshake in the form without a one-time prekey, which would have no such
  protection, is never answered, also when this device holds no one-time
  prekey (`OneTimePrekeyRequired`; tracker X-6).

## 5. Outgoing messages

- `send_message(client_message_id, plaintext)` takes the caller's own id for
  the logical message (1–64 bytes, unique per logical message). The first call
  commits the new checkpoint, the outbox record and the send-id record together
  and returns `Sent{message_id, wire}` only after commit. Every later call with
  the same id encrypts nothing: it returns `AlreadyPending` with the stored
  bytes, or `AlreadyAcknowledged`. A caller that cannot tell whether a send
  took effect — an unknown commit outcome, a crash, a restart — calls again
  with the same id. Without this, a repeated send was a second ciphertext of
  the same logical message, and the peer accepted it twice (reproduced on the
  first version of this PR).
- `pending_outgoing` returns every committed, unacknowledged outgoing message in
  generation order, with the stored bytes. Retransmission sends these bytes; it
  never encrypts again, and never advances the ratchet.
- `acknowledge_outgoing(message_id)` removes the record once transport confirms
  delivery. Repeating it is harmless. (There is no transport or peer ACK yet;
  this is the hook it will call.) Since the network layer: it calls this on
  the peer's receipt, and the call is not exported through UniFFI
  (`docs/NET-MESSAGING.md`, section 5).
- `abandon_outgoing(message_id)` is the caller's explicit decision to stop
  retransmitting a message without a delivery confirmation. The outbox record
  goes, and the logical id is marked abandoned in the same transaction:
  `send_message` with that id returns `Abandoned` and encrypts nothing, so the
  outcome survives a crash and the content is only sent again under a new id,
  deliberately. Abandoning claims nothing about the peer, which may or may not
  have the message. An acknowledgement and an abandonment of the same message
  are serialized; exactly one of them reports it as pending. Not exported
  through UniFFI either: only the network layer's `resolve_session_conflict`
  calls it, after marking the texts not delivered; a text committed after
  that marking is shown not delivered from its abandoned send record
  (`docs/NET-MESSAGING.md`, section 5).

## 6. Incoming messages

- `receive_message(wire)` computes the id first. If an inbox record for that id
  exists, the ratchet is not touched and the result is `duplicate`
  (with the plaintext again if it is still undelivered).
- Otherwise the decryption is staged, and the checkpoint and an undelivered
  inbox record are committed together. The plaintext is returned only after
  commit.
- `pending_incoming` returns committed, undelivered messages in generation order.
- `acknowledge_incoming(message_id)` deletes the inbox record (and its
  plaintext) and keeps the id in `seen:` for duplicate detection. Repeating it
  is harmless. Acknowledgement means **the application has durably processed
  the message**; acknowledging earlier can lose it.
- Delivery to the application is **at least once**, not exactly once: a
  message the application showed but did not acknowledge before a crash is
  pending again after restart. The `message_id` identifies such a repeat, and
  the application must treat it idempotently.

The stages are distinct: *accepted* by the ratchet and *persisted* for the
application happen in one commit; *returned* through the FFI happens after
that commit; *shown or processed* by Android is outside Rust; *acknowledged*
is the application's explicit `acknowledge_incoming`.

## 6a. Removing a session

`remove_session(handle)` is the way out of a session whose handshake the peer
refused: a peer has at most one session, so without it such a session could
never be replaced (reproduced on the first version). What it may do follows
from what the local store can and cannot know.

The store cannot tell a refused handshake from one whose delivery is unknown:
there is no authenticated refusal, and a missing acknowledgement proves
nothing. It *can* tell whether the session has committed a message from the
peer (the ratchet has a receiving chain only after an authenticated decrypt).
If it has, the peer holds the session too, and removing it locally would
leave the peer with a history this side no longer has.

| state | removal | why |
|---|---|---|
| commit with unknown outcome on this handle | refused, `Unresolved` | an ambiguous commit is not a rollback; `recover_session` first |
| session record unreadable or missing | refused, `InvalidSession` / `MissingSession` | whether it holds obligations cannot be decided |
| a message from the peer committed (established) | `remove_session`: refused, `SessionEstablished`; `retire_session`: removed as below, the peer's handshake beside it kept | the peer holds the session; only the user's reset (`reset_session`) or the peer's authenticated restart (option B, section 4c) gives it up, and the peer then switches when the first message of the new session authenticates there |
| outgoing messages neither acknowledged nor abandoned | refused, `PendingOutgoing{count}` | each may have been published; the caller settles them one by one |
| no message received, nothing pending (handshake refused or its delivery unknown) | session, handle, stored handshake and the peer's handshake recorded beside it (section 4c) deleted in one transaction | nothing received, nothing owed |
| a send or receive commits between the checks and the transaction | refused, `Conflict(RecordChanged)`, nothing deleted | only those add obligations, and they change the record |

Undelivered incoming messages imply a committed receive, so they are covered by
`SessionEstablished`. `seen:` and `sendid:` records survive removal: a message
already seen is still a duplicate, and a logical id keeps its outcome
(`AlreadyAcknowledged`, `Abandoned`) for every later session with that peer, so
nothing is encrypted twice for one logical id. A new session inherits no
pending message: removal requires that there is none.

Replacing a handshake whose delivery was unknown forks nothing. A peer that
created its session from it (a message of that session authenticated there)
keeps that session and refuses the new handshake (`AlreadyExists`), and
messages of either session fail to decrypt under the other and write nothing.
A peer that had only recorded it takes the new handshake in its place: a
provisional record has no authority to keep. What that costs is liveness:
those two peers stay unable to talk until one of them resets the session
(option B: `retire_session` here, the peer's replacement on the first
message of the new session there). Local removal proves nothing about the
peer.

- A forged or undecryptable message stages nothing and writes nothing.

### Forgetting a peer (delete contact)

`forget_peer(handle, peer, also_delete)` is the user's explicit decision to
delete a contact (`delete_contact`, `docs/NET-MESSAGING.md` section 10).
Unlike `remove_session` it does not ask whether obligations remain (option C
of `docs/SESSION-RECOVERY-OPTIONS.md`). With `retire_session` (option B,
above) it is an exception to "an established session is not removed", and
it is the one exception to "never replaced by a new session" for an
unreadable record (section 4). The rules of
`remove_session` are unchanged.

- One transaction deletes, whatever state the session is in (established,
  unconfirmed, unreadable or absent): the session record, the handle record
  (also an unreadable one; not one that names another peer, whose session
  holds a handle the two share: that session stays as it is), the stored
  initiator handshake, the provisional
  handshake under the handle (unless it names another peer), every
  `outbox:` and `inbox:` record of the peer, and the caller's own records
  for the peer (`also_delete`).
- In the same transaction, each pending outgoing message's `sendid:` record
  is rewritten as abandoned, as `abandon_outgoing` does. `send` and
  `prior_send` then report `Abandoned`, never `AlreadyAcknowledged`: only a
  receipt acknowledges. (The exception: the further ids of one message
  committed for several, `send_also_as`. The outbox record names only the
  first, so the others read `AlreadyAcknowledged`. The network layer sends
  only receipts that way, never a text, and there it means that the message
  was receipted once, so a repeat of it is receipted again.) For an outbox record that cannot be decoded, the
  message id is taken from its key, and every `sendid:` record of the peer
  naming that id is rewritten as abandoned in the same transaction.
- Each deleted `inbox:` record leaves a `seen:` record for its id (from its
  key), in the same transaction: the message, never shown, is a duplicate
  if it ever arrives again rather than new.
- `seen:` and `sendid:` records stay, as after a removal: a message already
  seen is still a duplicate under a later session, and no logical id is
  encrypted twice.
- It discards obligations. Undelivered texts are never sent again, and
  incoming messages the application has not acknowledged are gone.
- The peer is told nothing and keeps its session. It refuses a new
  handshake from this identity (`AlreadyExists`) until it forgets this peer
  too; after both have, the next text starts a new session.
- A transaction cannot list keys, so the `outbox:` and `inbox:` records are
  listed before `BEGIN`. A send or receive another connection commits in
  between is removed in a second transaction, after a fresh listing. If
  records are still found after that, the call fails with
  `Conflict(RecordChanged)` and is repeated.
- An error from its `COMMIT` is `RepeatableOutcomeUnknown`: repeating the
  call reports what the store holds.

| state | forgetting | why |
|---|---|---|
| commit with unknown outcome on this handle | refused, `Unresolved`, nothing changed | an ambiguous commit is not a rollback; `recover_session` first (`delete_contact` does) |
| handle registered to another peer | that handle record stays; everything else listed above deleted in one transaction | the session under it is the other peer's; the contact must still be deletable |
| anything else: established, unconfirmed, unreadable or missing records, nothing stored | everything listed above deleted in one transaction | the user's explicit decision |

Tests: `messaging/tests/lifecycle.rs` (`forgetting_*`,
`an_unknown_forget_outcome_is_resolved_by_repeating_it`) and
`messaging/tests/crash.rs`
(`process_killed_around_forgetting_a_peer_leaves_it_whole_or_gone`).

## 7. Failure and recovery

| event | stored state | released | next step |
|---|---|---|---|
| failure before `BEGIN` / during staging | unchanged | nothing | error; retry is safe |
| precondition failed | unchanged | nothing | `Conflict`; next call reloads |
| failure before `COMMIT` (`NotCommitted`) | unchanged | nothing | error; retry is safe |
| `COMMIT` returned an error | unknown | nothing | session is **unresolved**: every transition on it is refused until `recover_session` |
| process dies before `COMMIT` | unchanged (SQLite journal) | nothing | reload |
| process dies after `COMMIT`, before return | new generation + record | nothing yet | outbox / inbox holds the artifact; resend from outbox, deliver from inbox |
| process dies after return, before publication / delivery | same | caller had it | same as above, same bytes |
| same ciphertext received again | unchanged | no new plaintext | `duplicate` |
| two instances stage from one generation | first commit wins | only the winner's output | loser gets `Conflict` |
| transition staged from a session since removed and re-created | the new session, untouched | nothing | `Conflict::Superseded` |
| corrupt / incompatible checkpoint | unchanged | nothing | explicit error; never replaced |
| SQLite left a transaction open | unchanged | nothing | S1 refuses (`TransactionStateInvalid`) |

**Unresolved commit.** An error from `COMMIT` is never read as a rollback. The
output of that transition was withheld, so whatever the store holds, nothing
competing with it was released. `recover_session` reads the stored generation
and whether the artifact's record exists, reports which, and clears the flag.
Continuing from the stored state is then safe *with respect to what was
released*. Reading the store says nothing about power loss or a database file
replaced by an older copy. The flag lives in memory; a restart reaches the same
point by loading from the store.

One case of a missing session is recovered: a receive staged on a session of
section 4b whose outcome is unknown, after another instance retired that
session. `recover_session` clears it only if one read shows no session record,
no handle record, a provisional record from the same peer under the handle,
and neither the inbox nor the seen record of the unknown receive (had it
committed, the session would have a receiving chain and could not have been
retired). Otherwise the handle stays unresolved; a missing session alone is
never read as a rollback.

## 8. Storage durability

Configuration, set explicitly at open (`core-storage`):

- `journal_mode = DELETE` (unchanged). S1's contention analysis and tests rely
  on rollback-journal semantics.
- `synchronous = EXTRA` (was the default `FULL`). In rollback-journal mode
  `FULL` does not sync the directory after deleting the journal, so the last
  committed transaction can come back as a hot journal after a power cut and be
  rolled back. `EXTRA` adds that sync. Losing a commit whose ciphertext was
  already sent would let the sender re-derive the same chain position and emit a
  different ciphertext there — a protocol fork — so durability of released
  commits is required, not optional.

What is and is not established:

| property | status |
|---|---|
| atomicity of each transition | S1 transaction; tested |
| successful `COMMIT` visible to all connections | tested |
| process-crash recovery (before/after `COMMIT`) | real process aborts in tests |
| power-loss durability | **assumed**: requires the device to honour `fsync` on file and directory; not demonstrated. The bundled SQLite is built without `SQLITE_DISABLE_DIRSYNC` for every target, Android included (`libsqlite3-sys` 0.28 `build.rs`) |
| malicious rollback (older database file) | **not provided**; needs an external authority, not in scope |
| malicious rollback of a single record (an older row of the same key written back) | **not provided**; decided out of scope for v1, see "Rollback decision" below |

A restored older database file brings back an older checkpoint *and* its
generation together, so the generation counter cannot detect it. The sender
can then re-derive a chain position it already used and emit a different
ciphertext there (a fork); the receiver rejects the second one only if it
already consumed that position. Nothing here prevents that.

### Rollback decision (D-009, 2026-11-08)

**Decision (Owner):** v1 resists neither whole-file nor single-record
rollback. An attacker who can write the application's storage is outside the
v1 threat model. This is to be decided again before a production release.
(Decided again on 2026-11-24, before release: kept. See "Release decisions"
below.)

Why it is a decision and not a gap in the crash model: crash consistency
(sections 3 and 7) holds. Each stored value authenticates under its own key
name only, with no version or counter (`core-storage`, `put_row`/`get_row`),
so an older value of the same key reads as valid. The send precondition
"session is the record loaded" (section 3) is satisfied by a restored
record, so nothing in the transition detects it.

Consequences observed on `main` @ `090bb17` with synthetic data, in temporary
tests that were not committed. The store was closed, one earlier row of the
`kv` table was written back with plain SQL, and the store was reopened:

- **Session record of the sender:** the next send of a new logical message
  encrypts again at a chain position already used, with the same message key
  (the key is derived deterministically from the restored chain key). The
  nonce is random per encryption and differed; nonce reuse was not observed.
  A receiver that already consumed that position rejects the new ciphertext;
  one that has not accepts whichever arrives first. The rejected message stays
  in the sender's outbox, unacknowledged. Later messages are accepted. A send
  repeated with the original logical id is still answered from its `sendid:`
  and `outbox:` records, without encrypting.
- **Outbox record after acknowledgement:** the delivered message is pending
  again and is retransmitted with its stored bytes; no new ciphertext and no
  ratchet change. The receiver reports a duplicate; the next new send is
  normal.

Not examined in that experiment: rollback across a DH-ratchet step,
receiver-side records, the `sendid:` record, and network-layer receipts.
These four are characterized since by committed tests (PR #258, `main` @
`4b03ed5`): `core-protocol` `messaging::tests::rollback`, `mobile-ffi`
`tests::rollback`, and in `core-storage` the test
`a_record_written_back_with_its_earlier_ciphertext_reads_as_its_earlier_value`.
They record today's behaviour, not a requirement, in the sequences they
run. In short: a sender's session rolled back across a DH step the peer has
used fails to decrypt every message tried, two each way; a receiver's
session rolled back across a DH step it had not answered goes on unnoticed,
with messages flowing both ways; after a receiver's session is rolled back,
its `seen:` records alone keep a replay out; a rolled-back `sendid:` record
turns a repeated send into a second message, and an abandoned send can read
as acknowledged; in the network layer, once a text is read and its receipt
`sendid:` record is rolled back, the text sent again (the sender's outbox
record put back, as when the receipt never reached the sender) is not
answered, and stayed undelivered in the three minutes tried.

When this is revisited, a fix must state which of the two rollbacks it
resists and against which attacker, and add the experiments above as tests
that fail before it and pass after it.

### Release decisions (Owner, 2026-11-24)

Taken before a production release, as the decision above required, with the
characterization tests above as evidence ("Этап 5: 1А, 2А, 3А"):

1. **Attacker scope (v1):** the protection is against the network, the relay
   and anyone who can write to a mailbox. An attacker who can read or write
   the application's private files on the device, which on Android needs
   root, a system compromise or physical forensic access, is outside the v1
   threat model. The app keeps no backup of its data: `allowBackup` is off
   and every domain is excluded from cloud backup and device transfer
   (`android/app/src/main/AndroidManifest.xml`,
   `android/app/src/main/res/xml/data_extraction_rules.xml`), so restoring
   an older copy from a backup is not a path.
2. **Rollback (D-009):** kept for v1. No rollback resistance, neither
   whole-file nor single-record; no hardware-backed commitment and no
   external witness. The consequences listed above are accepted for an
   attacker of the kind excluded in point 1. A later change to this states
   which rollback it resists and against which attacker, and turns the
   characterization tests into tests that fail before it and pass after it.
3. **One process:** the application opens its database from one process
   only. A second process on the same database is not supported. A release
   build runs one process today: its manifest declares no `android:process`
   (`android/app/src/main/AndroidManifest.xml`). A debug build adds a
   provider in a process of its own for the crash tests
   (`android/app/src/debug/AndroidManifest.xml`), absent from release
   builds. The messaging layer stays consistent with two processes
   (section 1; `core-protocol` `messaging::tests::two_processes`), and two
   instances on one database create and rotate the prekey record once
   (`mobile-ffi` `two_instances_create_prekeys_once_and_rotate_once`). But
   the network layer keeps part of its state in memory
   (`crates/mobile-ffi/src/network.rs`, the fields marked "in memory
   only"), which another process would not share, and its sync rounds were
   never tested with two. Nothing enforces this rule yet; a lock that
   refuses a second process was offered and not chosen.

Retention: `seen:` and `sendid:` records are kept for the life of the session
and beyond, including across its removal (about 40 bytes of payload plus the store's per-row overhead per
message). They are never listed, so they cost disk space, not time.

## 9. Compatibility

*Since PR #321 (2026-12-15), version 3:* the session record is
`SESSION_CHECKPOINT_V2` (format byte 2, a protocol version byte, 3, and a
`RATCHET_STATE_V3` ratchet whose role must equal the record's;
`crates/core-protocol/src/checkpoint.rs`); a `SESSION_CHECKPOINT_V1` record,
and a `RATCHET_STATE_V1` or `V2` ratchet, are refused (`UnsupportedVersion`).
The bundle and handshake are those of version 3 (1,773 and 1,652 bytes,
`crates/mobile-ffi/src/handshake.rs`); the prekey record is
`PERSISTED_PREKEY_RECORD_V4` (section 2's table). Nothing of an earlier build's
sessions is read: the one-time switch to version 3 (`switch.rs`, marker
`switch/v3`) deletes every session record with everything that existed for
it, and the prekey record, before any call that syncs, sends or receives;
texts nobody acknowledged read `NotDelivered`. Going back to an earlier build
is not supported: it cannot load these session records, and this build does
not switch a store again once its marker exists (INFERRED, not tested;
`docs/NET-MESSAGING.md` section 8 as PR #322 updates it). The paragraph below describes the
version-1 and version-2 builds and stays as their record.

`SESSION_CHECKPOINT_V1`, `PREKEY_BUNDLE_V1`, `INITIATOR_HANDSHAKE_V1` and
the message format `header(40) || ciphertext` are unchanged. The prekey
record (`prekeys/v2`, a local record, never transmitted) is written as
`PERSISTED_PREKEY_RECORD_V3` since tracker R-6; a
`PERSISTED_PREKEY_RECORD_V2` value is still read, as a signed prekey
published long ago, so the first round of this build rotates it: after the
one-time replacement of option B (a store without its mark) with no
previous key, otherwise keeping the never-rotated key as the previous one
for one period. A build before that change refuses the V3 record, so its
rounds fail at the bundle export, and it does not overwrite the record. The ratchet record inside a session checkpoint
is written as `RATCHET_STATE_V2` since tracker R-21 (the V1 layout plus the
last 32 receiving chains left, public keys and end positions only; at
most 4 before the Owner's decision of 2026-11-19); a `RATCHET_STATE_V1` record is still read,
as a state that remembers no earlier chain (`core_crypto::ratchet::checkpoint`).
A build that remembers at most 4 refuses a V2 record holding more, as
`TooManyChains`, so after about five exchanges in any session its rounds fail for
every contact, as below. A build before R-21 refuses each session whose
ratchet record is V2
(`UnsupportedVersion`), and since its sync round loads every session
before it reads the mailbox, its rounds then fail for every contact.
Going back to an older build is not supported. `PROVISIONAL_HANDSHAKE_RECORD_V1`
(`hsin:`) and the accepted-handshake record (`hsacc:`, option B) are new and
local. A responder session stored by an earlier build at
generation 0, before any message authenticated, is still loaded as a session;
it reads as `AwaitingPeer`, not `Established`, until a message from the peer
is accepted on it. It is not migrated in place: it is retired when a new
handshake from the same peer is recorded (section 4b), and otherwise stays
until a message authenticates on it. The FFI messaging calls change shape
(`send_message` takes a client message id and returns an outcome;
`receive_message` returns a record) and `remove_session` and `abandon_outgoing` are new (later,
`acknowledge_outgoing` and `abandon_outgoing` stopped being exported); the bytes on
the wire are identical. A provisional record may also sit beside this device's
own unconfirmed initiator session (section 4c, same key and format); how
records left by earlier builds are read is stated there. The exported
`remove_session` now also deletes such a record. The far-skip wait
(`farwait:v1/<handle>`, written by the network layer since tracker R-14,
`docs/NET-MESSAGING.md` section 3) is new and local; a build before it
neither reads nor deletes it. Going back to such a build and forward
again can leave a record whose wait already counts, so a far message of
a chain it names may be tried without the full wait; going back is not
supported, as above.

## 10. Verification plan

| property | test | evidence class |
|---|---|---|
| one commit ↔ one installed successor; output only after commit | core-protocol unit tests over S1 | runtime |
| outbox bytes identical across retries and restarts | core-protocol + mobile-ffi | runtime |
| duplicate ciphertext: no second acceptance, no ratchet step | core-protocol + mobile-ffi | runtime |
| stale / competing instances cannot both publish | two connections, two threads, two `ArciumCore` | runtime |
| responder: a handshake creates only a provisional record; the first authenticated message creates the session with its one-time-prekey replacement, once, atomically | `messaging/tests/first_contact.rs`, `mobile-ffi` `tests::responder`; process abort before/after the promotion's commit; race hook on a second connection | runtime; process crash; unknown outcomes simulated |
| prekey record (tracker R-6): V4 layout frozen (V3 layout and V2 read until PR #321), the records of version 1 (V2, V3) refused, malformed records refused; maintenance created once and rotated once by two instances on one database, the second starting while the first holds its transaction; an unpublished key not aging; every one-time-prekey writer drops the previous key; a key past its grace refused with nothing written | `mobile-ffi` `tests::prekey_record`, (`prekey_record_v4_layout_is_frozen`, `a_version_1_prekey_record_is_refused`; `tests::legacy_upgrade::a_v2_prekey_record_is_rotated_on_the_first_round` existed until PR #321); process abort after the maintenance and after the PUT (`tests::network_crash::a_device_killed_around_a_rotation_rotates_once_and_answers_the_served_bundle`) | runtime; process crash; two instances in one process stand in for two processes |
| a handshake beside an own unconfirmed session: recorded and nothing else, refused for any other session, deleted by the confirming receive, the removal and the forgetting; the authentication check writes nothing and accepts only a message of that handshake's session; competing connections | `messaging/tests/beside.rs`; `messaging/tests/crash.rs` (`process_killed_around_recording_beside_*`, `process_killed_during_a_confirming_receive_*`); `mobile-ffi` `tests::false_conflict` | runtime; process crash; race hook on a second connection |
| initiator establishment with its first message: all or nothing, the same records as establishment then a send | `messaging/tests/first_send.rs`; `store_faults::creating_a_session_with_its_first_message_survives_every_store_fault`; `mobile-ffi` `tests::start_session` | simulated store faults; runtime |
| crash before / after `COMMIT`, before publication, before delivery | child process `abort()` at each point | process crash |
| ambiguous `COMMIT` → unresolved, nothing released | scripted store failures | simulated |
| invalid checkpoint never overwritten | corrupt record + create / receive / remove | runtime |
| removal refused while unresolved, established or with pending outgoing; abandonment explicit and durable | `messaging/tests/lifecycle.rs` | runtime; unknown outcomes simulated |
| a stale transition never commits over a replacement session | race hook on a second connection | runtime |
| a logical message is never accepted under two sessions | two peers, replacement refused by the peer | runtime |
| process death before / after the removal's `COMMIT` | child process `abort()` | process crash |
| wire format unchanged | old-format decrypt across new API; fixed lengths | runtime |
| Android: establish, messaging, process kill, restart, restore, pending recovery | instrumentation tests on an emulator, victim process killed with `Process.killProcess` | Android runtime (emulator) |
| power loss | — | not verified |
