# Threat checklist

What to check, area by area. Paths say where each area lives; they drift, so
re-derive before citing (`find crates -name '*.rs'`, `ls .github/workflows`,
`grep -rn`). The permanent crypto rules are in `CLAUDE.md` and are referred to,
not repeated. `docs/SECURITY-FINDINGS.md` is a dated snapshot of finding status,
useful as leads and as the record of accepted residuals; it is not a live source,
and a row is re-checked against the source at the target SHA before it is cited.

A question here is a prompt to read the code, not a finding. A finding needs the
attack path described in `SKILL.md`, step 5.

## 1. Messaging crypto

Where: `crates/core-crypto/src/` — `x3dh_v2.rs` (the first contact of
version 3, `x3dh_initiate_for` and `x3dh_respond_for`; `x3dh.rs` is version
1, with no caller outside `core-crypto`), `ratchet.rs`, `ratchet/rekey.rs`
(the post-quantum rekey of version 3), `ratchet/checkpoint.rs`,
`ratchet/checkpoint/v3.rs`, `hybrid.rs`, `spk_id.rs`, `session_handle.rs`,
`refusal_mac.rs`; in `crates/mobile-ffi/src/`, `lib.rs` (the `ArciumCore`
entry points, among them `establish_session_*`, `maintain_prekeys`,
`make_handshake_refusal`, `identity_dh`), `handshake.rs` (the version-3
wire structures `PREKEY_BUNDLE_V3` and `INITIATOR_HANDSHAKE_V3` with their lengths
`PREKEY_BUNDLE_LEN` and `INITIATOR_HANDSHAKE_LEN`, the version and suite
check both go through (`WIRE_VERSION`) and each one's flag check, the
low-order check, `HANDSHAKE_REFUSAL_V1`), `prekeys.rs` (the stored prekey
record with its flags, rotation, and the accepted-handshake record of
option B), `responder.rs` (answering a first contact), `failed_first.rs`
(the count of first messages that failed to authenticate) and
`version_floor.rs` (the lowest version a session with a contact may start
at); in `network/`, `rekey.rs` (the carriers of the version-3 rekey).

- **Layer separation.** Messages use XChaCha20-Poly1305 and the Double Ratchet;
  PSI uses only RescueCipher (`CLAUDE.md`). Any use of `rescue` on the message
  path, or of a message AEAD in PSI code, is a finding.
- **X3DH.** Is the signed prekey still verified strictly over its
  domain-separated signed-prekey object, which is what binds the X25519
  identity key to the Ed25519 signing key (the F-2 binding)? Is the associated
  data still initiator identity key then responder identity key? Is each
  one-time prekey consumed at most once (F-13)? Is the one-time prekey
  still replaced by the first message accepted under it, and by every
  receive that confirms an own initiator session
  (`replace_prekey_on_confirm`; the cases left are in
  `docs/NET-MESSAGING.md` section 8)? That replacement is also what keeps a
  replayed handshake older than a session from restarting it (option B).
  The signed prekey is rotated (R-6, `plan_rotation`): does every round
  still rotate it when due, before the bundle is exported and before the
  mailbox is read, with no scan in a round whose PUT or publication note failed? Does
  every writer that replaces the one-time prekey drop the previous signed
  prekey in the same write, and does the previous key still answer only
  with the one-time prekey it was published with (`check_answerable`)?
  Is the bundle still exported only in `put_bundle`, right after
  maintenance (rotation (E) relies on it)?
  Read the
  tracker entries for
  F-2 and F-13 against the code before citing them: the tracker is a dated
  snapshot and its status has lagged the code before. A
  change to the AD, a KDF `info` string, a version or cipher-suite byte, or the
  handshake layout is a protocol change.
- **Failed first messages.** A first message that does not authenticate
  costs a decapsulation under a prekey pair, and the relay can supply any
  number of them. Is every such decapsulation still counted per contact and
  pair (`failed_first.rs`), nothing more decapsulated for that contact under
  that pair past `FAILED_FIRST_BOUND`, and the pair rotated early, at most
  once per `SIGNED_PREKEY_PERIOD_SECS` (the relay can drive the count)? A new
  path that decapsulates must count too.
- **Version floor.** A contact's floor is raised only in the transactions
  that make a session and lowered only by `delete_contact`
  (`version_floor.rs`, `docs/PQ-VERSION-FLOOR-DESIGN.md`). A change must
  not start or answer a session below it, lower it anywhere else, raise it
  from a bundle or handshake that has not verified, or send anything but
  the handshake and its OPEN on a session started below this build's own
  version before the contact confirms it.
- **Rekey carriers.** An offer or an answer of the version-3 rekey travels
  in a durable message of its own (`network/rekey.rs`,
  `docs/PQ-REKEY-V3-DESIGN.md`): at most one carrier of a kind is pending
  per session, the newest replacing, and none is made on a session that
  has not received. Whoever drops or delays messages can keep a rekey from
  finishing; the user of the device that started the session is told by
  `NOTE_REKEY_OVERDUE` (`network/chat.rs`, whose comment gives its two
  rules). A change must keep that note reachable and must not clear it
  earlier than those rules do: set by the count of unanswered offers, only
  on an accepted answer or another session; set by the clock, also when
  the offer due is made.
- **KDF and domain separation.** Every HKDF `info` label and domain constant
  serves one purpose; a new derivation reuses none. Truncation width and byte
  order are deliberate — see the module notes in `session_handle.rs` and
  `spk_id.rs`.
- **Handshake-refusal MAC.** `refusal_mac.rs` tags `HANDSHAKE_REFUSAL_V1` with
  HMAC-SHA256 under an HKDF key from the static X25519 of the two identity
  keys; its `info` names refuser then initiator, so the key for "A refuses B"
  is not the key for "B refuses A", and an all-zero (low-order) DH output
  gives no tag. Check that a change keeps the check for an all-zero DH output,
  the role-ordered `info`, the constant-time tag comparison
  (`verify_refusal_tag`) and the wiping of the derived key. Two limits are documented, not fixed: whoever holds the
  initiator's own identity secret can make a refusal it accepts, and
  whoever holds a device's can make a withdrawal notice it accepts
  (key-compromise impersonation, `docs/NET-MESSAGING.md` §8), and the
  static-DH MAC has not been reviewed by a cryptographer — the module says
  REVISIT AT SECURITY AUDIT. Neither may be described as settled.
- **Double Ratchet.** The header is bound as AEAD associated data. `decrypt`
  mutates state on a snapshot and restores it on any error (F-1): a new early
  return or `?` between mutation and authentication breaks that. Skipped keys
  are indexed by (DH public key, n), bounded by `MAX_SKIP` and
  `MAX_SKIPPED_KEYS`, and zeroized on eviction. `decrypt_far` skips up to
  `MAX_FAR_SKIP` but stores only the last `MAX_SKIP` keys and never moves
  `nr` past `MAX_RESUMABLE_NR`; its cost before authentication is bounded
  only by the network layer: one try per session and at most
  `FAR_TRIES_PER_ROUND` per sync round, and only after `FAR_SKIP_WAIT`
  per chain without progress, so that with an honest relay a gap
  retransmissions fill is not skipped (a relay withholding longer can make
  it skipped; `docs/NET-MESSAGING.md` section 8). That wait is kept in the
  local record `farwait:v1/<handle>` and read from the device's wall clock,
  so it survives a restart: a record left behind (its delete after an
  accepted message is a separate write) or a clock step forward makes a far
  skip come early. A change to the wait must keep the record deleted on
  every path `docs/NET-MESSAGING.md` section 3 lists (the exported
  `remove_session` is a documented exception).
- **Counter exhaustion.** `ns`, `nr`, `pn` are `u32`. Two different things
  bound them, and a claim about one is not a claim about the other:
  - the raw `DoubleRatchet` increments with an unchecked `+= 1`; without
    `overflow-checks` in the root `Cargo.toml` release profile that wraps
    silently in release and panics in debug, so the raw type has no bound of
    its own;
  - the durable layer refuses to persist a state past the limit
    (`check_state`, `MAX_RESUMABLE_NR`, `ratchet/checkpoint.rs`), so a durable
    session rejects that transition instead of storing it.
  Check the arithmetic on any path that holds a raw ratchet, and check whether
  that path goes through the durable layer before relying on its bound.
- **Nonces.** No (key, nonce) pair is ever reused. Two live copies of one
  ratchet state encrypt under the same message key and counter
  (`ratchet/checkpoint.rs` module notes); anything that makes a second copy
  outside the durable session is a finding.
- **Message identity.** The message id is a domain-separated hash of the exact
  wire bytes (`core-protocol/src/messaging.rs`). Deduplication, receipts or
  history keyed by anything else — a client id, a relay sequence number — needs
  a stated reason.
- **Replay.** A replayed wire message is recognised as a duplicate or rejected,
  never accepted as new — including after a restart and after its skipped key
  has been used.
- **Zeroization.** Root, chain and message keys, identity secrets, decrypted
  blobs and plaintext buffers are wiped on every exit path, including errors
  and unwinding. Watch for new `Clone`, `Copy` or `Debug` on secret types
  (`Zeroizing` derives `Debug` and prints its contents), and for secrets
  reaching `format!`, error values or logs. Secret-derived state inside
  `hmac`/`hkdf`/`sha2` values is not wiped and cannot be from this crate: that
  is a known residual (F-8, H-9); a new copy in Arcium's own code is not.

## 2. Durable state

Where: `crates/core-protocol/src/` — `durable.rs`, `checkpoint.rs`,
`messaging.rs`, `messaging/`; `crates/core-storage/src/lib.rs`;
`crates/mobile-ffi/src/switch.rs` (the start-up gate and the one-time
switch to version 3). Specification:
`docs/S2-B2-DURABLE-MESSAGING.md`. Load `mbr-integration` alongside.

- **Transactional ordering.** The new session state and the operation's
  outbox or inbox record commit in one conditional transaction, and the output
  (ciphertext or plaintext) is released only after the commit is reported. A
  path that releases output earlier, or commits state without its record, is a
  finding.
- **Checkpoint consistency.** The predecessor check (binding, role, generation,
  record hash) runs inside the same write transaction. A check made before
  `BEGIN` is a time-of-check/time-of-use gap.
- **Ambiguous COMMIT.** An error reported after `COMMIT` may still have been
  durable. Does the caller treat it as "maybe committed" and refuse to stage
  again from the older state?
- **Duplicate application.** Inbox delivery is at least once. Every consumer
  must be idempotent by message id.
- **Stale instance / ABA.** A removed and recreated session restarts at
  generation 0; a transition staged from the old one must fail. Any cache of
  session state across operations reopens this.
- **Generation and session binding.** On load, the record's identity keys and
  role are checked against what the caller asked for.
- **Start-up gate and switch.** Until the switch's marker exists, every
  call that syncs, sends, receives or adds a contact runs the switch first
  and fails while it fails (`switch.rs`, `require_switched`). Does a new
  entry point go through that gate? Is every new stored record in a
  namespace `STORE_NAMESPACES` names, with the fate the switch must give
  it? A session record of an earlier version must stay refused, never
  read as a current one.
- **Rollback.** The store has no rollback protection, and says so. A change
  must neither rely on it nor claim it.
- **Retry.** A retry republishes stored bytes. A retry path that encrypts again
  creates a second ciphertext for one logical message.
- **Crash boundaries.** For each new write, state what exists if the process
  dies before it, between its statements and after it. The crash tests in
  `core-protocol/src/messaging/tests/` and `mobile-ffi/src/tests/` show the
  existing pattern.

## 3. Identity

Where: `crates/mobile-ffi/src/contacts.rs`,
`crates/mobile-ffi/src/identity.rs`, `crates/core-crypto/src/x3dh_v2.rs`
(`PinnedIdentity`), `crates/core-crypto/src/x3dh.rs`, the
Android contact-card and add-contact code. Specification:
`docs/NET-MESSAGING.md` §2, and §6a of the S2-B2 specification for removal.

- **Contact-card binding.** A card names both identity keys (X25519 and
  Ed25519). A pinned card is never replaced; a different card for the same
  X25519 key is refused.
- **Identity substitution.** A prekey bundle or handshake that names keys other
  than the pinned ones is never used.
- **TOFU boundary.** Trust comes only from the user's out-of-band fingerprint
  comparison. Anything the relay supplies — bundles, the envelope's sender
  field — is untrusted.
- **Handshake authentication.** An incoming handshake is checked against the
  pinned keys before any session is created.
- **Session replacement and reset.** Who can cause a session to be removed or
  replaced? A handshake alone never does. Since option B an established
  session is replaced only when the contact's first message under a
  handshake recorded beside it authenticates there, and only while that
  handshake names this device's current one-time prekey; by the contact's
  withdrawal notice (refusal reason 5; `take_withdrawal` in
  `network/refusals.rs`), and only when its tag checks for the pinned
  contact's key and ours, our session with that contact is a responder
  session (this device holds no handshake of its own for it) and that
  session was made from exactly the handshake the notice names (`hsacc:`):
  the session is then given up as a reset gives it up (`accept_withdrawal`
  in `network/chat.rs`; `docs/NET-MESSAGING.md` §6, "Withdrawal notice
  (reason 5)"; whoever holds this device's own identity secret can forge
  such a notice, §8); or by the user
  (`reset_session`, `resolve_session_conflict`, `delete_contact`). X3DH
  authenticates that first message with either the contact's identity
  secret or a signed-prekey secret this device still holds (key-compromise
  impersonation; the signed prekey is rotated, tracker R-6), so a copy of
  this device's store lets its holder, if it can also write the mailbox
  (`docs/NET-MESSAGING.md` §3), replace a session while the copied signed
  prekey is held, and, with one instance on the database, at most once
  (§8). Check that no new path reaches
  `retire_session`, `accept_restart` or `accept_withdrawal` on anything
  weaker; that an
  unanswerable handshake beside an established session is refused except a
  late copy of the handshake that session came from (`hsacc:`, compared by
  the keys it derives, not its bytes); and that the old session's texts are
  given up (`NotDelivered`), never shown `Delivered` without a receipt.
  Local removal follows the S2-B2 §6a rules.
- **A reset cut off by a process death.** A reset is several commits, and the
  process can die between any two of them. A death after the OPEN of this
  device's own unconfirmed session was abandoned and before the session was
  removed leaves a session the contact can never accept, unless it had
  accepted it before. `reset_was_cut_off` (`network/chat.rs`) recognises
  that state from the stored records, and the next `sync_conversations`
  round completes the reset before it reads the mailbox; `reset_session`
  completes it too, also under a recorded conflict (tracker R-99;
  `docs/NET-MESSAGING.md` §10, "Reset"). A conflict resolution cut the same
  way is told apart by the wait it records before it abandons anything; a
  restart after a refusal cut at the same place leaves the same state and is
  completed the same way, on purpose. A reset cut before that place, a
  reset of an established session cut before its removal, and any such cut
  of a resolution are completed by no round, only by calling it again or by
  resolving the conflict; so is a reset cut at the place
  above while the wait of an earlier resolution remains (tracker R-55, R-99;
  §10). A reset stores its request to start again in the same commit that
  removes the session, so one cut after that goes on in a later round. For
  a change to the steps of giving a session up, or to their order: at each
  point where the process can die, what does the next round find, and does
  the conversation go on? A new step must not leave a state that neither a
  round nor the user's repeated call or resolve completes, nor one that
  `reset_was_cut_off` takes for a cut reset when completing it as one would
  be wrong.
- **How often a contact may restart.** Every accepted restart consumes this
  device's one-time prekey, so a contact restarting over and over could keep
  every other contact from starting a session. At most one restart of an
  established session is accepted per contact within `RESTART_INTERVAL`
  (`restart_due` in `network/inbox.rs`); a withdrawal notice and the first
  message that follows it count as that one restart together. The limit is
  kept in memory, so a new process accepts one at once. A withdrawal
  notice that meets the conditions above is accepted also within the
  interval, but if the contact already had its restart within the
  interval, its first messages make no session until the interval is over
  (`must_wait_for_ours`). A change must not add a way for a contact to
  replace a session that passes neither check.
- **Forged or replayed refusals and handshakes.** A refusal restarts first
  contact (`take_refusal` → `restart_after_refusal`) only if its tag checks for
  the sender's pinned key and ours and it names the handshake of our own
  session with that sender, on which nothing was received yet; anything else
  is dropped (`docs/NET-MESSAGING.md` §6). A withdrawal notice (reason 5,
  the same format and tag) goes only to `take_withdrawal`, under the
  conditions above; it never restarts a session as a refusal does, a
  refusal never gives one up as a notice does, and a notice that fails a
  condition (replayed, late, or naming another handshake) is dropped. A
  handshake is not authenticated
  where the network layer reads it: one naming a pinned contact while our
  session with that contact is an unconfirmed start of our own is recorded
  beside that session and raises nothing (S2-B2 §4c; one this device cannot
  answer is refused instead, `record_beside`). The conflict flag is set
  only when, while our session is still that unconfirmed start, a message
  from the contact that does not decrypt under it authenticates as the
  first message under the recorded handshake (`beside_authenticates` in
  `NetworkMessenger::take_message`, reached from the `Message` arm of
  `process`, `network/inbox.rs`), which needs the contact's identity secret or a
  signed-prekey secret this device still holds. So a
  forged handshake alone raises nothing; a genuine handshake and first
  message replayed while the prekeys they name can still be answered can
  (tracker R-13; `docs/NET-MESSAGING.md` §8, "Protection against a
  replayed conflict"). Check what a resolve then does
  (`resolve_session_conflict` in `network/chat.rs`: committed texts
  `NotDelivered`, abandoned, our session removed, wait for the peer's
  handshake). A resolved false conflict can still leave the conversation
  waiting for a handshake that never comes; the way out is a reset on the
  waiting device (`reset_session`, option B) or deleting the contact on
  both devices (tracker R-13). A change must not let a forged or replayed
  object reach a restart or a session removal without a verified refusal,
  a verified withdrawal notice that names the handshake our responder
  session was made from,
  the contact's first message authenticating under a handshake recorded
  beside the session that still names this device's current one-time
  prekey (option B), or the user's own resolve or reset.

## 4. Network

Where: `crates/mobile-ffi/src/network.rs` and, beside it in `network/`,
`mailbox.rs`, `outbox.rs`, `inbox.rs`, `far_skip.rs`, `refusals.rs`,
`wire.rs`, `chat.rs` and `tor.rs` (the route to a relay at an onion
address); `crates/relay/`; `crates/core-transport/` (the Tor client).
Specification: `docs/NET-MESSAGING.md`.

- **Receipts.** A text is delivered only when an authenticated receipt inside
  the ratchet names its exact message id. A forged or replayed receipt, one
  from another session, or the relay accepting the message must not mark it
  delivered.
- **Cross-session substitution.** The envelope's sender field is
  unauthenticated and only selects a session. A message must fail to decrypt
  under any other session; the AD binds both identity keys.
- **Malformed input.** Envelope, payload and relay frames decode exactly — no
  trailing bytes, lengths within `MAX_FRAME`, counts at least one — and never
  panic or allocate from an attacker-chosen length.
- **Relay trust boundary.** The relay can drop, reorder, replay, duplicate and
  delay, and sees metadata. Confidentiality, integrity and delivery status must
  not depend on its honesty.
- **Metadata exposure.** What new metadata does the change show the relay or
  the network: sizes, timing, recipient keys, the sender field? The relay path
  provides no anonymity (none towards the relay, even over Tor) and no
  metadata protection beyond what Tor hides for a relay at an onion address
  (`NET-MESSAGING.md` §8, §3a), so nothing may claim more for it. Tor is used
  only for a relay at an onion address: by design (not yet run on a real Tor
  network or a phone, §3a) that relay does not learn this device's IP
  address, an observer of this device's network does not learn which relay
  it talks to, and if Tor cannot be had nothing is tried directly. The relay
  still sees everything §3 lists, among them identity keys, timing, sizes and
  which mailbox a connection uses. Nothing may claim more for Tor than that,
  nor Tor for a relay at an ordinary address; and a change must not reach an
  onion relay any other way (no direct connection, no fallback after a Tor
  error, no name lookup on this device).
- **Answers to repeats.** Whoever writes the mailbox can make a message
  arrive again as often as they like, and every answer is a new ratchet
  message. Answers of one kind on one session wait 1 minute, then 2, 4 and
  so on up to `ANSWER_CAP_MINUTES` (`answer_due` in `network/inbox.rs`;
  tracker R-37), and refusals to one contact are spaced by
  `REFUSAL_INTERVAL` (`network/refusals.rs`). A new automatic reply to
  something the relay can replay needs such a bound.
- **The room for answers to one contact.** What this device sends counts
  under the relay's cap for one sender, also after the contact deleted it
  (next item), and a contact decides how many answers it draws; without a
  bound one contact could use up what this device may send to everybody
  (tracker R-97, R-98; `docs/NET-MESSAGING.md` §5, "The room for answers").
  So each contact has a room (`answer_room` in `network.rs`; the constants
  `ANSWER_ROOM_*` and `ANSWER_WINDOW`), counted as the relay counts
  (`relay_charge`) and growing by this device's clock (`room_clock`). From it
  are taken receipts (`commit_receipts` in `network/inbox.rs`), except one
  that names `MAX_RECEIPT_IDS` messages; the receipt `mark_read` commits
  (`network.rs`); answers to repeats, GONE included
  (`commit_answers`); answers to rekey offers (`network/rekey.rs`); and the
  sessions this layer starts by itself, whatever the reason
  (`room_to_start`, `spend_room_to_start`). Do not claim more for it than §5
  does: it is kept in memory, so each new process starts it at
  `ANSWER_ROOM_AT_START`; contacts together draw as many times as much; and
  it is a share of the default cap, not of the relay's own setting. Check
  that a change:
  - asks the room before, and takes from it after, everything new that a
    contact can make this device send, or names another bound for it;
  - adds no reason to start a session that goes around `room_to_start` (the
    exported `start_session` does not ask, and the app must not come to call
    it on something a contact does);
  - drops nothing for lack of room that will not be found again: a first
    receipt waits in the inbox, the answer to a rekey offer in the session's
    state, a session start in the store. Answers to repeats wait in memory
    only (at most `NOTED_PER_SESSION`), and one lost there is found again
    when the message arrives again. §5 ("Limits") names the known cost when
    the contact replaces the session meanwhile;
  - keeps the room kept back for the answer to a rekey offer (`answer_ids`)
    and for first receipts (`ANSWER_ROOM_FOR_RECEIPTS`), so that repeats
    cannot hold up either;
  - lets no contact set or refill the room: it is per contact, not per
    session, so a new session gives no new room.
- **Relay resource limits.** What one client can make the relay hold is
  bounded in `crates/relay/src/server.rs` (`RelayConfig`; `serve` refuses values out of range): all stored
  envelopes together (`max_total_bytes`) and per mailbox (`max_mailbox`);
  stored bytes per sender (`max_sender_bytes`, not applied on V1); all
  bundles together (`max_bundle_bytes`,
  the ones put longest ago dropped first); open connections in all and per
  address (`max_connections`, `max_connections_per_address`, an IPv6
  address counted as its /64 network, `counted_as`); the bytes held of a
  frame before a valid AUTH (`PRE_AUTH_FRAME`); and the age of an envelope
  (`ttl`, `--ttl-secs`). A change must keep each size and connection limit
  checked before the relay keeps what it bounds, and must not claim more
  for them than the module does: the per-sender and per-address limits do
  not bound someone with many keys or addresses, and clients that arrive
  through one forwarder (an onion service) share one address.
- **When a sender gets room back.** `max_sender_bytes` counts more than what
  is stored: the room of an envelope its recipient deleted goes on counting
  for its sender until the first of the relay's daily marks after the
  deletion, but not before the second after the envelope was last sent; or
  until the envelope would have expired, if that is sooner (`ROOM_PERIOD`,
  `release_period`, `State::kept` in `crates/relay/src/server.rs`;
  `docs/NET-MESSAGING.md` §3, Retention; tracker R-93). Given back at once,
  or already at the first mark after it was sent, it would show the sender
  when the recipient deleted the envelope. What still shows is in §3: in
  which periods an owner deletes and, a period late, about when its last
  round was before a whole period without one. Do not claim more. Check that
  a change gives room back only at those moments, and at none that shows
  more than that, a restart of the relay included; that the marks
  stay the same for every sender; that an envelope sent again while its room
  is kept does not count twice and is not answered FULL for that reason; and
  that nothing else in an answer (its byte, or a disk write it waits for)
  comes to show a deletion. A change to `ROOM_PERIOD` or to the default cap
  also changes the phone's room for answers, which is computed from both.
- **Retransmission identity.** A retransmission carries identical bytes and so
  the same message id.
- **Time bounds.** One relay request is bounded as a whole by
  `REQUEST_DEADLINE` (`crates/relay/src/client.rs`). One sync round checks
  `ROUND_BUDGET`, counted from when its connection is open (and, on V2,
  authenticated), before every page of a pass after its first and before
  every send; once it has passed, each pass still reads its first page,
  works through it for at most `PAGE_GRACE` and deletes what it processed,
  so a round cut by it ends within the budget plus a few request deadlines
  and one `PAGE_GRACE` per pass, plus the work on local state after the
  passes, which the budget does not bound. Retransmission backs off by
  doubling up to
  `RETRANSMIT_CAP` (`network.rs`, `network/outbox.rs`; `NET-MESSAGING.md`
  §7, R-4 and R-5 in the tracker). For a relay at an onion address
  (`network/tor.rs`; `NET-MESSAGING.md` §3a) a request gets
  `ONION_REQUEST_DEADLINE` instead, while the TLS handshake and HELLO (V2)
  keep `REQUEST_DEADLINE`, set by `open` when the stream opens; opening the
  stream is bounded by `ONION_CONNECT_TIMEOUT` (or the connection's timeout
  if that is longer), and a Tor start by `BOOTSTRAP_TIMEOUT`
  (`crates/core-transport/src/lib.rs`). These onion bounds are starting
  values, tested with stand-ins for Tor only, not yet on a real Tor network
  (§3a). What comes before the budget starts (the connection: for an onion
  relay Tor's start and the stream; on V2, TLS, HELLO and AUTH) is limited
  only by those steps' own bounds, so a change must not add a relay call,
  wait or retry there, nor start the budget later. A new relay call or loop
  must stay under these bounds: a per-syscall socket timeout does not bound
  a relay that trickles bytes. After a failed Tor start, one that panics
  included, connections fail at once until `RETRY_AFTER` has passed; a
  change must keep that pause (no new start within it, and nothing tried
  directly meanwhile). A round cut by the budget must lose and repeat
  nothing, and the budget line must not read as a network error. The tracker
  records what stays unbounded (the DNS lookup in `TcpConnector::connect`,
  `crates/relay/src/client.rs`, which a relay at an onion address never
  uses).
- **What a mailbox reader learns.** Whoever can read a mailbox on the relay
  learns whom its owner has pinned: a message from a pinned sender without a
  session is kept (`NoSession` → `Fate::Keep`), one from a stranger is
  deleted, and refusals go only to pinned contacts (tracker R-9;
  `NET-MESSAGING.md` §8). On a `RELAY_PROTOCOL_V2` relay only the owner and
  the operator read a mailbox, and only the operator can store an envelope
  naming another sender (SEND needs AUTH as the envelope's sender,
  `relay::protocol::ENVELOPE_SENDER`), so counting free places (SENDs
  accepted until FULL) tells a sender only about its own messages. Check
  that a change keeps every app SEND on a connection authenticated as its
  sender, and adds no further keep/delete,
  answer/no-answer or timing difference that depends on who is pinned.
  Accepted exception (Owner, 2026-11-20; R-21): a message whose header names
  a chain a session that has received no longer knows draws a GONE on its
  second arrival, which shows a mailbox writer that the session exists
  (`NET-MESSAGING.md` §8, "Naming against a mailbox writer").
- **History numbering.** History entries are numbered without gaps and never
  deleted, so a number is missing only from a damaged store. Paging
  (`chat_entries_page`), the summary and the one-time build of the open-entry
  record (`open_seqs`) skip a missing number (`network/chat.rs`; tracker R-10).
  A change that deletes, skips or reorders
  entry numbers, or reads them some other way, must say what happens to that
  assumption.
- **Offline and recovery.** After lost network, lost relay or process death:
  nothing committed is lost, nothing is shown twice, and nothing is encrypted
  twice.

## 5. Android and FFI

Where: `crates/mobile-ffi/`, the UniFFI bindings generated at build time,
`android/app/src/main/`. Load `android-uniffi-bridge` for how the bridge is
built.

- **FFI ownership.** Every `unsafe` block, raw pointer or handle lifetime —
  including use after close.
- **Secret copies.** Secrets that reach Kotlin (`ByteArray`, `String`) cannot
  be wiped reliably. Private keys must not cross the boundary; a new FFI
  function that returns secret material needs a stated reason.
- **Lifecycle and restart.** Process death at any point, Activity recreation,
  service restart: Kotlin state must be rebuildable from the Rust store.
- **Generated bindings.** They are generated, not edited. A hand edit is lost
  or disagrees with the `.so`.
- **Kotlin authority.** Kotlin must not decide cryptographic or session state:
  which session a message belongs to, whether it was delivered, whether it is
  a duplicate. Rust decides. No Kotlin stub may return a value that could be
  mistaken for a real result (F-12).
- **Screen, overlays and keyboard.** `android/app/src/main/`: the
  activity's window and every dialog are kept out of screenshots and
  recordings (`FLAG_SECURE` in `MainActivity.kt`, `SecureDialogProperties`
  in `ui/SecureDialog.kt`); other apps' floating windows are hidden where
  the system can (`setHideOverlayWindows`, Android 12 and later); the
  confirmation dialogs and the add-contact screen drop a touch made while
  another window covers them (`RefuseCoveredTouches`,
  `ui/CoveredTouches.kt`); text fields ask the keyboard not to learn from
  what is typed (`ui/NoPersonalizedLearning.kt`, a request a keyboard may
  ignore); and the activity has an empty `taskAffinity` with `singleTask`
  (`AndroidManifest.xml`) so that another app cannot put its screen into
  this task. Does a new dialog use the secure properties? Does a new screen
  that confirms a security decision (a fingerprint, a reset, a resolve, a
  delete) refuse covered touches? Removing any of these is a finding;
  none may be described as stronger than its own comment says.
- **Platform settings.** `allowBackup`, exported components, cleartext traffic,
  debug-only features reachable in release, `Log.*` of message content or keys,
  and the master-key wrapping in AndroidKeyStore, which must fail loudly rather
  than silently regenerate.

## 6. Arcium / PSI

Where: `arcium-psi/programs/arcium-psi/src/lib.rs`,
`arcium-psi/encrypted-ixs/src/lib.rs`, `arcium-psi/tests/src/`,
`crates/core-crypto/src/contact_hash.rs` and `rescue.rs`.

- **RescueCipher only for PSI.** Never for messages. The Rust RescueCipher is
  a stub (M-3); nothing may present it as real.
- **Contact hash.** Both sides must compute the canonical form in `CLAUDE.md`,
  and the cross-language parity test must still cover it.
- **E.164 before hashing.** The hash input is the strict E.164 form
  (`normalize_e164`, hashed by `hash_contact_e164` in `contact_hash.rs`; TS
  `normalizeE164` in `arcium-psi/tests/src/utils.ts`; D-010). A number with no
  canonical form is refused, never hashed in another form, and no country is
  guessed. A change to the separators, the length or digit rules, or a new
  caller that hashes raw input with `hash_contact`, breaks matching between
  devices; both sides must still pass the shared vectors in
  `crates/core-crypto/tests/contact_hash_e164.tsv`.
- **Account authorization.** Signer checks, `has_one`, owner-derived PDA seeds
  and the monotonic query nonce hold wherever they apply.
- **PDA and account substitution.** Every account's address or seeds are
  constrained; each `UncheckedAccount` has a stated reason.
- **Callback authorization.** Only the Arcium computation callback can invoke
  the callback, and its output is bound to the query that started it.
- **Circuit source and hash.** `OffChainCircuitSource` keeps only the circuit
  URL and hash on chain. That hash is the SHA-256 of the compiled
  `psi_intersect.arcis` (what `arcium build` writes to
  `build/psi_intersect.hash`), not of `psi_intersect.arcis.ir` and not a git
  SHA (`CLAUDE.md`); the tests' `CIRCUIT_HASH` is the `.arcis.ir` hash, a
  version fingerprint. Both are program or test constants, so neither may come
  from an instruction argument. A circuit change changes both hashes, the URL
  and every constant that pins them.
- **Tracked findings.** Say whether the change touches server-dataset
  anchoring (tracker F-4; read its status there, and the Owner's ban on
  any deploy of the PSI program at the top of `docs/HOME-DEPLOY.md`). The
  fix for padding false positives (F-3) must stay: each
  encrypted input carries its number of real entries (`count`) and only real
  slots are compared (`real_slots` in `arcium-psi/encrypted-ixs/src/lib.rs`).
  A change to `count` or `real_slots` changes the circuit and so its hash; a
  change to the client's padding or result check (`decryptResult` in
  `arcium-psi/tests/src/client.ts`) must keep the fix as well.

## 7. General

- **Supply chain.** New or changed dependencies and lockfiles (Cargo, npm,
  Gradle); `uses:` not pinned to a commit SHA; install scripts; `curl | sh`;
  new ignores in `.cargo/audit.toml`.
- **Unsafe Rust.** Every new `unsafe` states the invariant that makes it sound.
- **Secret logging.** `println!`, `dbg!`, `log`, `Log.d`, panic and error
  messages that could carry keys, plaintext or the master key.
- **Credentials.** Tokens, keys, `.env` files or keystores in the diff; new
  `secrets.*` in workflows. GitHub CI must not use a paid LLM provider key
  (`CLAUDE.md`).
- **Insecure defaults.** A permissive default, or a development-only path
  reachable in a release build.
- **Test masking.** `#[ignore]`, deleted or weakened assertions, tests that no
  longer run, test filters that match nothing.
- **False-green CI.** A step that exits 0 without doing what it claims:
  `continue-on-error`, `|| true`, a swallowed exit code in a pipe without
  `pipefail`, a path filter that keeps a relevant job from firing. Decide by
  what the step gates. A diagnostic `|| true` — tool versions, an
  `if: failure()` log dump after the real step has already failed the job —
  gates nothing and is not a finding. A masked required build, test, lint or
  audit step is one, and turning a blocking check advisory is forbidden
  (`CLAUDE.md`). The "tests actually ran" guards in
  `.github/workflows/arcium-ci.yml` show the pattern to expect.

## 8. Rules and agent control

Where: `CLAUDE.md`, everything under `.claude/` (skills, `hooks/guard.py` and
`hooks/continuity.sh`, `settings.json`, the QC tool `qc/qc.py` with its
tests, `commands/`) and `.devcontainer/`. `qc.py classify` names such a
change AGENT_CONTROL (`.devcontainer/` SUPPLY_CHAIN); the Owner's word comes
before the work starts (`CLAUDE.md`, the ladder, rung 3).

- **Weakening.** Compare the old text with the new, line by line. Is a
  check, a stop, a required approval, a condition of a rule or a
  prohibition removed, narrowed, or moved to where it is not read? A rule
  reworded as advice is weakened. The fresh agent is given both texts, not
  a summary.
- **Standing permission.** Does any new wording read as permission to
  merge, deploy, spend, choose a costlier model or change crypto without
  the Owner's word? Skills describe how, never when.
- **Guard and settings.** Does a change to `guard.py` or `settings.json`
  let a merge, a write to `main`, a deploy or a protection change through
  without asking, or widen what runs without a prompt? Does `qc.py` still
  give every path its classes, and the owner gate where its class has one
  (`self-test`, the pinned
  `EXPECTED` of its tests)?
- **Whose text is an order.** Does the change make text from another chat,
  a GitHub event, a page, a journal record or a subagent's report count as
  the Owner's instruction?
- **Recorded state.** Rules hold no copy of the repository's state (finding
  statuses, SHAs, PR numbers, counts): a copy drifts and is read as truth
  (F-17). A new one is a finding.
