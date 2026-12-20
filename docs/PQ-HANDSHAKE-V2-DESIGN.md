# Post-quantum handshake, version 2: design

**Status: the application speaks version 3 (PR #321,
`docs/PQ-REKEY-V3-DESIGN.md`; `crates/mobile-ffi/src/handshake.rs:37`);
versions 1 and 2 are gone from it.** It spoke version 2 from the switch
(step 3 of section 10, PR #309) until then; version 2's bytes and labels
remain in the code for tests only (`crates/core-crypto/src/x3dh_v2.rs:150-151`).
Version 3's first contact is the handshake of this document with the
version and suite bytes `0x03`, `0x03` and labels that end in `v3`
(version-3 design, section 4.1): where the text below says "version 2" of a
layout or a derivation, read it with those (the label of the hash that
names an accepted handshake, section 5, is the one exception: it kept its
name). Section 10 says which steps have landed. `docs/NET-MESSAGING.md`
describes version 3; where this document differs from the code, the code
is the reference. The status and the corrections of 2026-12-19 (the order
of the steps and the accepted-handshake hash in section 5, the count in
section 6, the migration and its costs in section 7, the notes of
section 8) were read at `main` `39f3357`, and so was every `path:line`
they cite.
This document was written against `main` `5b5218b`; every `path:line`
below was read at that commit unless it says otherwise, and `main` has
moved since.

Reviews so far, none of them a proof: two fresh-context readings and an
Arcium 2 review of the first text (PR #304); a paper analysis and symbolic
ProVerif models by the research chat (2026-12-07; findings N1 to N7, taken
into sections 6, 8, 9 and 10 below; the models and their recorded results
are in `pq-handshake-v2-proverif/`).

It records four decisions of the owner (2026-12-07) and turns them into a
design that can be reviewed before any code is written:

- **K1.** ML-KEM-1024 goes inside the present first contact (X3DH), in the
  way PQXDH does it: its shared secret is one more input of the existing key
  derivation. No separate combiner, no new crate.
- **K2.** Hard switch. A version-2 build speaks only version 2. The relay is
  updated first, then both phones; sessions made by version 1 are retired
  automatically and made again under version 2 (section 7).
- **K3.** The relay stores a prekey bundle of up to 2048 bytes; the phone
  stores a provisional handshake of up to 2048 bytes.
- **K4.** The five rules of section 8 are project rules from now on.

Evidence labels are those of `CLAUDE.md`. Where a statement about a standard
or a paper is from memory and was not re-read, it says so.

## 1. What version 2 is for, and what it is not

Goal: an attacker who records the relay's traffic today and gets a quantum
computer later must not be able to compute the session keys of a session
that was started with version 2 ("harvest now, decrypt later").

Version 2 does not provide, and section 9 repeats this:

- post-quantum authentication (signatures, identity keys and the refusal MAC
  stay classical);
- post-quantum protection after a device compromise (the ratchet stays
  X25519 only);
- anything about metadata.

## 2. Today (version 1), in the terms this design changes

| Fact | Where | Label |
|---|---|---|
| Root key: HKDF-SHA256, salt 32 zero bytes, IKM `0xFF×32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ [DH4]`, info `"X3DH/v1"`. No key, version or transcript enters the derivation. | `crates/core-crypto/src/x3dh.rs:224-247` | SOURCE_VERIFIED |
| Session AD is `IK_A ‖ IK_B`. | `x3dh.rs:159-161`, `:199-201` | SOURCE_VERIFIED |
| The signed-prekey object is `domain(18) ‖ version ‖ suite ‖ IK_dh ‖ signing_pk ‖ SPK`, 116 bytes, checked with `verify_strict`. | `x3dh.rs:16-20`, `:76-89`, `:98-109` | SOURCE_VERIFIED |
| `PREKEY_BUNDLE_V1` is 204 bytes, `INITIATOR_HANDSHAKE_V1` 84 bytes, both fixed width. | `crates/mobile-ffi/src/handshake.rs:16-43` | SOURCE_VERIFIED |
| Unknown flag bits are refused; version and suite are checked first. | `crates/mobile-ffi/src/prekeys.rs:148-168` | SOURCE_VERIFIED |
| The relay refuses a bundle over `MAX_BUNDLE` = 1024 bytes (raised to 2048 since, as step 1 of section 10). | `crates/relay/src/protocol.rs:142`, `server.rs:816` | SOURCE_VERIFIED at `5b5218b` |
| A provisional handshake record holds at most 1024 bytes. | `crates/core-protocol/src/messaging/records.rs:79` | SOURCE_VERIFIED |
| A version-1 build answers a handshake of another version from a pinned contact with a refusal of reason 4 and shows a note; it treats a bundle of another version as `UnsupportedProtocolVersion` at any length. | `docs/NET-MESSAGING.md` section 3, "A handshake of another version" | SOURCE_VERIFIED by trace, not run against a version-1 build: a 2048-byte kind-1 envelope with header `0x02 0x02` decodes as `UnsupportedHandshake` (`crates/mobile-ffi/src/network/wire.rs:84`, `:108-111`, `:183-197`) and a pinned sender is answered with reason 4 (`network/inbox.rs:99-104`); a 1773-byte bundle fails `check_version_and_suite` before the length check (`handshake.rs:85-86`) |
| Downgrade is named as open for the next version. | `docs/NET-MESSAGING.md` section 3, "Downgrade" | SOURCE_VERIFIED |
| A handshake without a one-time prekey is always refused (reason 2). | `crates/mobile-ffi/src/responder.rs:36-40` | SOURCE_VERIFIED |
| A stored session's AD is fixed at 64 bytes and must equal the two identity keys. | `crates/core-protocol/src/checkpoint.rs:47`, `:271-274` | SOURCE_VERIFIED |
| The exported `establish_session_initiator` and `establish_session_responder` take no contact card; only the network path looks the pinned card up. (Since changed under version 1, as the first part of step 3 of section 10: the core's entry points, and the first message that completes a responder session, look the card up themselves; `docs/NET-MESSAGING.md` section 2.) | `crates/mobile-ffi/src/lib.rs:231-235`, `:355-359`; `network/inbox.rs:9-20` (at `5b5218b`) | SOURCE_VERIFIED (the signatures and the lookup; the bodies of the two entry points were not read in full) |

## 3. Version 2 in one paragraph

Each device adds one ML-KEM-1024 encapsulation key (the "PQ prekey") to its
bundle. It lives and dies with the signed prekey: made with it, rotated with
it, kept as "previous" with it, and covered by the same single signature.
The initiator encapsulates to it and sends the ciphertext in the handshake.
Both sides append the KEM shared secret to the four X25519 outputs and derive
the root key, binding the version, the suite and every public value of the
exchange through a transcript hash. Version 2 has exactly one suite and no
optional parts: the one-time prekey, which version 1 already requires for
every answered handshake, is mandatory in the format too. There is nothing
to negotiate and nothing to strip.

- `protocol_version` = `0x02`.
- `cipher_suite` = `0x02`: X25519 · Ed25519 · ML-KEM-1024 ·
  XChaCha20-Poly1305 · HKDF-SHA256.

## 4. Formats

All integers big-endian, all structures fixed width, as in version 1.

Key type bytes (rule 4 of section 8): `0x01` X25519 public key, `0x02`
Ed25519 public key, `0x03` ML-KEM-1024 encapsulation key.

```text
PREKEY_BUNDLE_V2, exactly 1773 bytes
   0     1  protocol_version = 0x02
   1     1  cipher_suite     = 0x02
   2     1  flags            = 0x00 (no bit is defined)
   3     1  reserved         = 0x00
   4    32  identity_dh_pk
  36    32  signing_pk
  68    32  signed_prekey_pk
 100    64  prekey_signature            over SIGNED_PREKEY_OBJECT_V2
 164     8  opk_id                      ┐ always present
 172    32  opk_pk                      ┘
 204     1  pq_key_type      = 0x03
 205  1568  pq_prekey_pk                ML-KEM-1024 encapsulation key

SIGNED_PREKEY_OBJECT_V2, exactly 1688 bytes (rebuilt on both sides, never sent)
   "arcium/x3dh-spk/v2"(18) ‖ 0x02 ‖ 0x02
   ‖ 0x01 ‖ identity_dh_pk(32) ‖ 0x02 ‖ signing_pk(32)
   ‖ 0x01 ‖ signed_prekey_pk(32) ‖ 0x03 ‖ pq_prekey_pk(1568)

INITIATOR_HANDSHAKE_V2, exactly 1652 bytes
   0     1  protocol_version = 0x02
   1     1  cipher_suite     = 0x02
   2     1  flags            = 0x00 (no bit is defined)
   3     1  reserved         = 0x00
   4    32  initiator_identity_dh_pk
  36    32  initiator_ephemeral_pk
  68     8  prekey_id                   names the pair (signed prekey, PQ prekey)
  76     8  opk_id                      the one-time prekey used, always present
  84  1568  kem_ciphertext              ML-KEM-1024
```

- The first 204 bytes of the bundle and the first 84 of the handshake keep
  the version-1 offsets. The envelope rules that every version keeps
  (`docs/NET-MESSAGING.md` section 3) hold: handshake kind 1, version at body
  byte 0, suite at body byte 1, sender at envelope bytes 5..37.
- `prekey_id` = the first 8 bytes of
  `SHA-256("arcium/x3dh-prekey-id/v2"(24) ‖ 0x01 ‖ signed_prekey_pk ‖ 0x03 ‖ pq_prekey_pk)`,
  kept as bytes, with the same role and the same limits as today's `spk_id`
  (`crates/core-crypto/src/spk_id.rs`): it selects, it does not authenticate.
- No flag exists: not "has PQ", and no longer "has a one-time prekey". Any
  set flag bit is refused, as unknown bits are today. A device that holds no
  one-time prekey makes one before it publishes; a version-2 handshake always
  names one, so refusal reason 2 ("one-time prekey required") cannot arise
  for it. The reason codes keep their numbers.
- `HANDSHAKE_REFUSAL_V1` is unchanged (kind 3, 129 bytes, the same MAC). For
  reasons 1 and 3 its hash is the SHA-256 of the 1652 handshake bytes; for
  reason 4 it stays the hash of the whole envelope body.
- Envelope: 37 + 1652 = 1689 bytes, so the 2048-byte size
  (`network/wire.rs`, `BUCKETS`), zero-filled and outside any AEAD, as today.
  A receiver drops one whose body length or fill is wrong.
- Every received `pq_prekey_pk` is checked the way FIPS 203 requires of an
  encapsulation key (the `ml-kem` crate's `EncapsulationKey::new`, as
  `crates/core-crypto/src/hybrid.rs` does for ML-KEM-768 today); a failing
  key makes the bundle invalid. The signature is checked before the key is
  used.

## 5. Key agreement

```text
initiator                                    responder
check pq_prekey_pk (as the bundle is parsed) look up the prekey pair by prekey_id
bundle's identity keys = the pinned card     (current, or previous under today's rule)
verify prekey_signature (verify_strict)
DH1..DH4 as in version 1                     DH1..DH4 as in version 1
check_contributory(DH1..DH4), as today       check_contributory(DH1..DH4), as today
(ct, SS) = ML-KEM-1024.Encaps(pq_prekey_pk)  SS = ML-KEM-1024.Decaps(pq_prekey_sk, ct)

T = "arcium/x3dh-transcript/v2"(25) ‖ 0x02 ‖ 0x02
    ‖ 0x01 ‖ IK_A(32) ‖ 0x02 ‖ signing_pk_A(32)     the initiator's pinned card
    ‖ 0x01 ‖ IK_B(32) ‖ 0x02 ‖ signing_pk_B(32)     the responder's pinned card
    ‖ 0x01 ‖ SPK_B(32) ‖ 0x03 ‖ PQPK_B(1568)
    ‖ opk_id(8) ‖ 0x01 ‖ OPK_B(32)
    ‖ 0x01 ‖ EK_A(32) ‖ ct(1568)                    fixed length: 3403 bytes

root = HKDF-SHA256(                                      output: 32 bytes
         salt = 0x00×32,
         ikm  = 0xFF×32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ DH4 ‖ SS,                   192 bytes
         info = "arcium/x3dh-root/v2"(19) ‖ 0x02 ‖ 0x02 ‖ SHA-256(T))   53 bytes

AD   = IK_A ‖ IK_B                                  unchanged, 64 bytes
```

The steps are in the code's order since 2026-12-19
(`crates/mobile-ffi/src/handshake.rs:168`;
`crates/core-crypto/src/x3dh_v2.rs:574-590`, `:669-676`). The first text put
the signature before the check of the PQ key and the KEM before the X25519
terms; no value depends on that order.

Why each part is there:

- **`SS` appended to the DH outputs** is PQXDH's construction (from memory:
  `SK = KDF(DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ SS)`). The claim "the root key is
  secret if either the X25519 terms or the KEM secret are" rests on the
  assumption the PQXDH analyses use (from memory): HKDF-Extract (HMAC-SHA256)
  behaves as a random oracle, or as a PRF keyed through either part of its
  input. It is an assumption, not something this document shows.
- **The IKM has one length**, 192 bytes, since `DH4` is always present.
- **The transcript hash in `info`** closes the gap of version 1, where no
  public value entered the derivation. A change by the relay to the version,
  the suite, any key or the ciphertext gives the two sides different root
  keys, and the first message (OPEN) fails to authenticate: that message is
  the key confirmation, as today. The transcript has a fixed length and each
  key carries its type byte (rule 4), so no two different exchanges encode
  to the same bytes. Not in `T`, and why: the signature (the responder never
  sees the bytes the initiator checked, and keeps none for a previous
  prekey); `prekey_id` (a function of `SPK_B` and `PQPK_B`); flags, reserved
  bytes and fill (checked to be zero); the envelope's sender field (must
  equal `IK_A`).
- **Both pinned cards in the transcript** bind the session to the identities
  the two users verified out of band, not only to the DH keys. This needs
  the pinned card inside the core: the functions that build a session look
  the peer's card up in the store by its identity key and refuse a peer that
  is not pinned. A bundle whose `identity_dh_pk` or `signing_pk` differs
  from the pinned card is refused there too, before any key is derived
  (when this was written only the network layer did this). The version-1
  entry points do the lookup since the first part of step 3 of section 10;
  version 2 passes the pinned cards into the derivation as well.
- **`EK_A` enters as its bytes.** Version 1 has to treat different encodings
  of one ephemeral key as the same handshake (`handshake_identity`,
  `crates/mobile-ffi/src/prekeys.rs:40-56`), because the relay can swap them
  without changing any key. In version 2 a swapped encoding changes `T`, so
  it yields another root key and no session; "the same handshake" can then be
  the SHA-256 of the handshake's bytes. In the code it is the SHA-256 of
  the 28-byte label `ARCIUM-ACCEPTED-HANDSHAKE-V2` followed by the
  handshake's bytes (`crates/mobile-ffi/src/prekeys.rs:43-50`; version 3
  kept that label), and a test holds that a swapped encoding makes no
  session (`crates/mobile-ffi/src/tests/mod.rs:1111`).
- **`AD` does not change.** Every message key descends from `root`, which
  already binds the version, the suite and the transcript, so the AD adds
  nothing by repeating them, and the stored session format
  (`SESSION_CHECKPOINT_V1`, AD of 64 bytes) stays as it is. Consequence: a
  stored session does not say which version made it; section 7 deals with
  that once, at the switch. A later version that keeps two versions alive
  will need a session format that records the version. *(Note 2026-12-19:
  version 3 has one. `SESSION_CHECKPOINT_V2` names the protocol version of
  the handshake that made the session, and a `SESSION_CHECKPOINT_V1` record
  is refused: `crates/core-protocol/src/checkpoint.rs:69`, `:36-46`.)*
- **Decapsulation does not fail** on a well-formed ciphertext of the right
  length (ML-KEM rejects implicitly): a wrong one gives another `SS`, another
  root, and OPEN does not authenticate.
- **ML-KEM does not by itself bind** the ciphertext and the public key to
  the shared secret in every sense an application may need; `T` contains
  both, so the root key is bound to them whatever the KEM guarantees.

## 6. Lifecycle of the PQ prekey

- Generated with the signed prekey, rotated with it (7 days, or when the
  one-time prekey changed), kept as "previous" with it, under the rules of
  `docs/NET-MESSAGING.md` section 6, "Signed prekey", unchanged.
- One signature covers the pair. A signed prekey from one bundle cannot be
  combined with a PQ prekey from another.
- The secret is stored as the 64-byte ML-KEM seed, in a new version of the
  prekey record beside the signed-prekey secrets (current and previous: 128
  bytes more than `PERSISTED_PREKEY_RECORD_V3`). The previous pair keeps no
  signature, as today; its public PQ key, needed for `T`, is derived again
  from the seed.
- The PQ prekey is reusable, like the signed prekey; there are no one-time
  PQ prekeys. Consequence: whoever obtains a PQ prekey seed before it is
  deleted (a device compromise within the life of the pair, up to two
  periods), and has a quantum computer and the recorded traffic, computes
  `SS`, breaks the X25519 terms from public values, and reads every message
  of every session started under that pair, for the whole life of those
  sessions: the ratchet adds only X25519. Rotation and deletion bound which
  sessions are exposed, not how long each stays exposed; and rotation
  happens only when the device runs a round, so a device that stays offline
  keeps its seed with no time limit. This covers the texts sent with the
  handshake too, not only the handshake: until the responder confirms, the
  initiator's first texts rest on that one reusable PQ prekey for their
  protection against a recording quantum adversary (N3). Nothing short of
  one-time PQ prekeys removes this. The classical one-time prekey keeps its
  present role against replay.
- **Failed first messages are counted (N2).** A handshake whose first
  message does not authenticate consumes no one-time prekey and rotates
  nothing, so this device can be made to decapsulate under one seed any
  number of times: by a pinned contact, and also by the relay, which can
  send handshakes naming any pinned contact, since an envelope's sender
  field is not authenticated. ML-KEM is designed for that (IND-CCA), but a
  timing leak in the unaudited `ml-kem` crate would not be covered by it.
  The device therefore counts, per contact and per prekey pair, the first
  messages that failed to authenticate (each is one decapsulation, so
  several messages under one recorded handshake count as several:
  `crates/mobile-ffi/src/failed_first.rs:12-17`), and rotates the pair
  early once the count reaches a small bound (8, `:74`); from then on
  nothing more is decapsulated for that contact under that pair
  (`:24-28`). Because the relay can
  drive that count, the early rotation must itself be limited (for example
  to once per period), so that all it can cost is what the relay can cause
  anyway: a denial of service, never an unbounded churn of prekeys. The
  bound, the limit, where the count is stored and how it is reset belong to
  the switch PR.

## 7. Limits, the switch and old sessions (K2, K3)

- Relay: `MAX_BUNDLE` 1024 → 2048. The relay is updated first: a version-1
  relay answers the 1773-byte PUT with `TOO_LARGE`, and a round whose PUT
  fails ends before the mailbox is read, so a version-2 phone on a version-1
  relay neither sends nor receives.
- Phone: `MAX_PROVISIONAL_HANDSHAKE_LEN` 1024 → 2048 (its length field is
  already 16 bits).
- No envelope limit changes. Every handshake envelope becomes 2048 bytes
  instead of 256. The relay learns nothing new from that: it already tells a
  handshake by its kind byte.
- The sentence in `docs/NET-MESSAGING.md` section 3 that a later bundle
  "stays within the relay's `MAX_BUNDLE` (1 KiB)" is replaced when the relay
  PR lands; no version-1 build checks a bundle's size when it fetches one
  (`crates/relay/src/client.rs:384-390`).

**Old sessions: retired once, never used again.** A version-2 build does not
send or accept anything on a session made by version 1. Because the session
format does not change (section 5), a version-2 build could read a stored
version-1 session without complaint; the only thing that separates the two
is a one-time migration, so it is specified here and is new code, not
today's `reset_session`.

*Gate.* The migration runs during start-up, before the core accepts any
call that syncs, sends or receives: no round, no `chat_send`, none of the
exported send, receive or session functions works until the marker record
exists. A crash before the marker leaves the gate closed, and the next start
runs the migration again; every step is safe to repeat.

*What it does.* After it, a contact has its pinned card and the records
that describe messages, not sessions, and nothing else. Kept: the chat
history, the messages already received and not yet taken into the history
(`inbox:v1`), the marks of messages already seen (`seen:v1`) and the ids of
texts already delivered (`sendid:v1`), so that nothing is shown or sent
twice. The send-id records of texts not yet delivered follow the owner's
decision on those texts (below): marked abandoned if the texts are given
up, removed or rewritten if they are sent again, because a kept record
makes `send` return the old version-1 message instead of encrypting anew.
The switch PR lists every key prefix of the store and says "kept" or
"deleted" for each; a prefix it does not name fails its test. Deleted or
replaced:

- every stored session is retired (all of them are version 1: no earlier
  build could make another kind);
- every stored handshake of this device (`hsout:v1`), every provisional and
  "beside" handshake record (`hsin:v1`) and every accepted-handshake record
  (`hsacc:v1`) is deleted: none can be answered or continued under
  version 2;
- every far-skip wait record (`farwait:v1`) is deleted: it names chains of
  sessions that no longer exist;
- the per-contact session flags are cleared (conflict, identity mismatch,
  accept-only, handshake refused, peer reset, restart, and the unused
  pre-option-A conflict bit: the flag constants at the top of
  `network/chat.rs`). A flag left behind
  would describe a session or a bundle that is gone; "accept-only" in
  particular would keep this device from ever starting the new session.
  "Identity mismatch" is set again when this device next tries to start a
  session (a text is waiting or a restart was asked for) and the bundle it
  fetches differs from the pinned card. The switch PR then sets the flags
  that decide the first session after it (start, or wait with a wait that
  expires; owner's decisions Р58 а, Р63 б and Р64 б; see below);
- queued refusals are dropped;
- the prekey record is deleted, and the first round after the switch makes
  a new one before anything is published, with a fresh signed prekey, a
  fresh PQ prekey and a fresh one-time prekey and no previous pair
  (read in the switch to version 3, which repeats this migration:
  `crates/mobile-ffi/src/switch.rs:52-58`, `:147`): the
  old signature covers a version-1 object and nothing fetched from a
  version-1 bundle can be answered any more;
- texts not yet delivered are handled as the owner decides before the
  switch PR (below);
- last, the marker is written.

A store transaction cannot list keys, so the records are listed first.
Inside the transaction that deletes them, each pending outgoing message
is read again, and each chat record is written only if it is still what
was read; after it the namespaces are listed again and whatever is found
is retired in a second transaction, and the switch fails if records are
still found then (the same code serves the switch to version 3:
`crates/core-protocol/src/messaging/switch.rs:58-66`, `:90-99`). The
gate guarantees nothing else writes meanwhile. The switch PR proves the
list complete with a test on a store written by a version-1 build that
holds every kind of record, and shows that a send and a receive attempted
before the marker are refused.

After the migration each contact is in the state "no session", as after
adding the contact, except that its history is there, and a session is made
under version 2. This is the automatic re-creation of K2. Who makes the
first one follows the owner's decisions taken for the switch PR: the device
with the greater identity key starts it at its first round (Р58 а); the
other waits for it, and stops waiting a day after the first round in which
it, with a text queued, sees the contact's bundle of version 2 with both
keys of the pinned card (Р63 б, Р64 б); from then on whoever sends next
starts one, as usual.

Why not "keep the old session until a version-2 one can be made": the relay
hands out bundles, and it could keep serving a contact's last version-1
bundle (genuine and signed) and drop version-2 handshakes, holding the
conversation on the X25519-only session for as long as it liked, with at
most a note on the screen. Retiring at the switch turns that into a denial
of service, which the relay can cause anyway: an updated device puts no
text on a version-1 session. A contact that has not updated yet still does,
until it updates; those messages are as exposed as today's.

What the switch costs, to be told to the owner before the switch PR:

- **Texts of this device not yet delivered** when it updates. Either they
  are given up the way a reset gives them up today (shown as not
  delivered), or they are put back in the queue and sent on the new
  session. The migration runs once, so this is decided before the switch PR
  (step 3), not after it.
- **Messages from the contact that this device has not fetched yet**, sent
  before or after the update, cannot be read: with no session they stay on
  the relay, and once the new session exists they fail to decrypt and are
  handled like any message whose key is gone. Receipts this device still
  owed are not sent, so the contact may see a text as not delivered that
  was in fact received.
- No notice is shown for the switch itself: it clears each contact's note
  and session flags (`crates/mobile-ffi/src/network/chat.rs:829-830`). The
  user sees the texts given up, shown as not delivered, and, on the device
  that waits for the contact's session, that it is waiting
  (`AwaitingPeerSession`).
- If both users write first after the update, one session is made, not
  two: the device with the greater identity key starts it and the other
  waits (above; Р58 а). The "Conflict" case (`docs/NET-MESSAGING.md`
  section 10) is left only for a device that lifts its wait before the
  other's start reaches it.
- The decision of 2026-11-18 that only the user starts a reset is overridden
  for this one migration, by K2.

## 8. Rules for this and every later version (K4)

1. **One suite per version.** A version names exactly one set of algorithms.
   No optional algorithm, no flag that removes one. In version 2 the PQ
   prekey and the ciphertext are mandatory; a bundle or handshake without
   them is malformed.
2. **A device publishes one version, its own, and answers only handshakes
   of that version.** It answers a handshake of another version with a
   refusal of reason 4 and never with a session of that version.
3. **At most two live versions.** A build of version N+1 may *start* a
   conversation at version N with a contact whose signature-verified bundle
   is of version N, if N is not below that contact's floor (rule 5). It
   never answers at N (rule 2), and nobody starts at a version two below
   their own. On a session started below the build's own version, only the
   handshake and OPEN are sent until the peer has confirmed the session;
   texts wait for that confirmation (N1, below). Version 1 is not kept alive
   by this rule: it has no post-quantum protection and ends with the hard
   switch.
4. **Every key carries a type byte** in the data that is signed or hashed
   (the signed object, the transcript, the prekey id), so a key of one kind
   can never be presented as a key of another. The type byte names the
   algorithm, not the role: which X25519 key is the identity key and which
   the signed prekey is fixed by its position, which is sound only while
   every structure has a fixed width. A format of variable width would need
   a role byte as well (N6).
5. **A per-contact floor that only rises.** Each contact has a "version not
   below N" mark. It is raised only from authenticated data: a bundle whose
   signature verified under the pinned key, or a message that authenticated
   in a session of that version. It is lowered only by deleting the contact
   and adding it again from its card. In a version-2 build the floor of
   every contact is 2 from the first start: that is the build's own minimum
   (it has no version-1 path at all), not a value raised from data.

Three consequences that are part of the rules:

- **Nothing unauthenticated chooses a version or writes the floor**: not the
  version byte of a bundle before its signature is checked, not a refusal,
  not an answer of the relay. (The flaw fixed in rustls 0.23.46,
  RUSTSEC-2026-0349, was of this kind; secondary sources only.)
- **A refusal never lowers anything.** The MAC of every refusal (reasons 1
  to 4) is keyed by a static X25519 of the two identity keys
  (`crates/core-crypto/src/refusal_mac.rs`), which a quantum adversary can
  forge, as can whoever holds the initiator's identity secret today. What a
  genuine or forged refusal can do is what it does today: the initiator
  gives up its unconfirmed session, its texts for that session are shown as
  not delivered, and a new handshake of the same version is sent. No note
  is shown for the refusal (`restart_after_refusal`,
  `crates/mobile-ffi/src/network/chat.rs:675-702`: one is set only when
  the new start is itself refused for the bundle's version or the
  contact's floor). It never selects a version and never touches the floor.
- **A signed list of supported versions is not needed**, because under rule
  2 a device answers one version only: the signed version byte of its bundle
  is that list. If a device ever answered two versions, the list would have
  to go into the signed object and the transcript.
- **What rule 3 leaves open (N1).** While a contact's floor is still N, the
  relay can keep serving that contact's last genuine version-N bundle after
  the contact has moved to N+1. The build of version N+1 then starts at N;
  the contact, now answering only N+1, refuses with reason 4, and no session
  is made. That is not only a denial of service: today the application
  sends the queued texts right behind the handshake, before the peer has
  confirmed anything (`crates/mobile-ffi/src/network/outbox.rs:146-165`), so
  those texts would already lie on the relay encrypted under version N,
  unreadable to the contact but readable to whoever later breaks version N.
  Hence the addition to rule 3: below its own version a build sends only the
  handshake and OPEN until the peer confirms. This is a change of code
  that lands with the version-3 work, before any build of version 3 is
  installed by anyone (owner's decision Р66 б; design in
  `docs/PQ-VERSION-FLOOR-DESIGN.md`); it does not touch version 2, which has no version-1
  path at all. A session at N is made only with a contact that really still
  answers N.

Order of introduction for a later version N+1, once other people use the
app: a build of N+1 is released (it publishes N+1 and may start at N under
rule 3); contacts update and floors rise; the build of N+2 drops N. For
version 2 there is no such overlap (K2).

**Stop condition.** The freedom to change formats without compatibility
ends with the first installation by anyone other than the owner. By then
rules 1 to 5 are implemented, not only written.

What a user sees when versions differ. A version-1 build that receives a
version-2 handshake already answers with reason 4 and shows "update the app"
(PR #298). A version-2 build has two cases, and its notes must say "the
contact has to update", not today's "update this app"
(`NOTE_PEER_NEWER`, `NOTE_PEER_NEWER_RESPONDER` in
`crates/mobile-ffi/src/network/chat.rs`):

- it fetches a contact's version-1 bundle: no session is started, the text
  stays queued, the note says the contact's app is older;
- it receives a version-1 handshake from a pinned contact: it refuses with
  reason 4 and shows a note of its own that says the same
  (`NOTE_PEER_OLDER_RESPONDER`), only when a refusal is in fact queued, so
  at most once per contact and refusal interval while the app runs
  (`crates/mobile-ffi/src/network/inbox.rs:105-108`).

The direction ("older" or "newer") is read from the version byte of the
bundle or handshake. It only chooses the wording of a note, so it may be
unauthenticated; a relay that forges it gets a wrong note and nothing else.
These notes arrive in the same PR that removes version 1 (step 3), so that
`main` never tells a version-2 user to update an app that is already newer.

## 9. What this design does not establish

- **That it is secure.** It follows a published and analysed pattern
  (PQXDH; analyses by Bhargavan, Jacomme, Kiefer and Schmidt, and by Fiedler
  and Günther; from memory), with the departures listed below. It has no
  proof. The reviews named at the top found no break; the ProVerif results
  hold in a symbolic model with perfect primitives and say nothing about
  the algorithms, the libraries or the code
  (`pq-handshake-v2-proverif/README.md`).
- **Post-quantum authentication: none.** Ed25519 signatures, the identity DH
  terms, the refusal MAC and the relay's AUTH are classical. An adversary
  with a quantum computer at the time of the handshake, able to interfere
  with it, can impersonate a contact.
- **Post-compromise security against a quantum adversary: none.** The single
  KEM secret in the root key is the session's whole protection against a
  recording quantum adversary; the ratchet adds only X25519. A session lives
  until it is reset.
- **Key-compromise impersonation is unchanged.** Whoever holds a device's
  signed-prekey secret can impersonate any contact to that device, as in
  version 1. The PQ prekey seed is not needed for that: the impersonator is
  the one who encapsulates (N4).
- **The post-quantum protection rests on the pinned signing key (N7).** If a
  user pins a card whose DH key is the contact's and whose signing key is
  someone else's, that someone can present their own PQ prekey under a valid
  signature (`a_q4.pv`; with the contact's own signing key pinned they
  cannot, `a_q4b.pv`). They cannot read the first texts today
  (`m1_base.pv`), and no confirmed session results (`a_q3.pv`: the user's
  side confirms only a session the contact accepted with the same keys,
  and the contact accepts only under its own signing key). But the first
  texts the user sends with that handshake become readable later, in two
  ways:
  - **(a) with a quantum computer later.** `s_hndl.pv`: once every
    classical secret of both sides is published (identity, signing,
    signed-prekey, one-time and ephemeral; not the PQ seed), the
    initiator's first-flight data is not secret.
  - **(b) without one, if identity secrets are stolen later.** `s_fs.pv`:
    once the identity and signing secrets of both sides are published, and
    no prekey or ephemeral secret, the initiator's first-flight data is
    not secret. By the reading below, the contact's X25519 identity secret
    alone is enough. So with such a card the first texts have no forward
    secrecy either.

  In both files the responder's data stays secret, and with both cards
  fixed to the genuine ones both sides' data stays secret under the same
  later publications (`l_hndl.pv`, `l_fs.pv`).

  "First texts" here is every text the user sends before the session is
  confirmed, not a fixed number: the application sends each pending text
  of an unconfirmed session (`crates/mobile-ffi/src/network/outbox.rs:146-185`
  at `main` `0db50bf`; the hold before confirmation is inert in a build
  that knows one version, `docs/NET-MESSAGING.md`, section 1), and with
  such a card the contact never confirms. A relay that drops the
  handshake or the contact's refusal keeps it that way (`INFERRED`).

  *What is the tool's and what is a reading.* The two `false` results are
  ProVerif's (`RUNTIME_VERIFIED` in the re-run of 2026-12-16,
  `pq-handshake-v2-proverif/README.md`, "Re-run"; the research chat's
  runs of these two files had not finished, so until that re-run (a) was
  an inference and (b) was stated nowhere in this repository). They hold
  in the symbolic model
  only, as the first item of this section says. ProVerif says that the
  data is not secret and prints one attack for each file. The rest is the
  Builder's reading of those two printed attacks, `INFERRED`: that the
  attack is the card of this finding (the contact's DH key, the
  attacker's signing key, and a bundle signed with that key that carries
  the attacker's PQ prekey and, as signed and one-time prekey, the
  contact's identity public key); and that, of everything published
  later, the attack's final computation needs one secret only, the
  contact's X25519 identity secret (the printed derivation also takes
  the user's signing secret and, in `s_hndl.pv`, the ephemeral secret,
  but only to rebuild values that were public anyway). Every X25519 term
  of that root key is computed from that secret and public values, and
  the KEM secret is the attacker's own. `s_fs.pv` itself publishes four
  secrets; no model publishes that one alone. The code also allows a
  bundle with prekeys of the attacker's own
  (`crates/core-crypto/src/x3dh_v2.rs:584-590` at `main` `0db50bf`:
  `SOURCE_VERIFIED` for the lines, `INFERRED` for the consequence, not
  run): then three of the four X25519 terms and the KEM secret come from
  the attacker's own secrets, and the fourth, the user's ephemeral key
  with the card's DH key, needs the contact's identity secret. Either
  bundle needs that one secret. Handing the user such a bundle takes the
  relay (its operator, or whoever holds its TLS key): a production
  connection is pinned to the relay's key, and a bundle is stored only
  from a connection authenticated as its owner; on a development relay
  without keys anyone can (`docs/NET-MESSAGING.md`, sections 1 and 3;
  read in that document, not in the code).

  This is a condition of the design, not a hole in it: a card has to be
  verified whole. And it gives no more than replacing the whole card
  does. Read in the code at `main` `0db50bf` (`SOURCE_VERIFIED`): a card
  is a version byte and the two keys, with no signature and nothing else
  that ties one key to the other (`crates/mobile-ffi/src/contacts.rs:19`,
  `:32-38`, `:52-65`), and it reaches the user as text from outside the
  application, which "proves nothing about who sent it"
  (`android/app/src/main/kotlin/com/arcium/messenger/messaging/ContactCardText.kt:8`).
  So whoever can put their signing key into a card can as easily put in
  both keys (`INFERRED`), and needs no relay for it: any key publishes a
  bundle for itself. Then the card names them as the contact: the
  sessions the user starts with it are sessions with them, and they read
  the first texts and everything after at once and can answer as the
  contact, with no later theft and no quantum computer (`INFERRED` from
  the card being the only key material a user holds for a contact,
  `docs/NET-MESSAGING.md`, section 2; not run). The protection against
  both is the same. The fingerprint users compare is a hash of the whole
  card, both keys (`contacts.rs:85-90`), so comparing fingerprints
  catches either card; the application pins a card only after the user
  has confirmed that the two fingerprints match
  (`android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/AddContactViewModel.kt:34-35`,
  `:101`); and a card with the contact's DH key and another signing key
  is refused while the genuine card is pinned (`contacts.rs:139-143`,
  `ContactIdentityChanged`). A user who pins a card without comparing has
  none of this, for either card.
- **A relay can still prevent a session** (replaying an old bundle, dropping
  handshakes) and can stop a version-2 session from being made after the
  switch. It cannot make one weaker.
- **Metadata.** The connection to the relay is classical TLS
  (`crates/relay/src/tls.rs`); what the relay sees today, whoever recorded
  that connection sees later.
- **The `ml-kem` crate** (0.3.4 in `Cargo.lock`) has had no independent
  audit, and side-channel fixes landed in it as late as October 2026. X25519
  stays in the derivation, so a failure of ML-KEM alone leaves version 1's
  strength. Constant-time behaviour on arm64 and speed on a phone:
  NOT_VERIFIED.
- **The texts of FIPS 203 and PQXDH were not re-read** for this document
  (the hosts are outside the sandbox's network policy); sizes were taken
  from the `ml-kem` crate's parameter set and from memory.

Departures from PQXDH, for the reviewer:

1. One signature over the signed prekey and the PQ prekey together, where
   PQXDH signs each separately. Reason: they share one lifecycle here, and
   one object forbids mixing them.
2. No one-time PQ prekeys: only the signed, reusable one (PQXDH's "last
   resort" case as the only case). Reason: one device, one bundle on the
   relay, and the relay limit of K3.
3. The transcript hash in the HKDF `info`, which PQXDH leaves to the
   application.
4. The classical one-time prekey is mandatory, not optional.

## 10. Order of work

Each step is its own PR; steps 2 to 4 change cryptography or protocol and go
through the full review ladder of `CLAUDE.md`, one owner decision each.
`main` works after each step and is never weaker than before it.

1. Relay: `MAX_BUNDLE` 2048 (NETWORK). **Done**, PR #305. Phone:
   `MAX_PROVISIONAL_HANDSHAKE_LEN` 2048 goes with step 3.
2. `core-crypto`: ML-KEM-1024 through the existing `ml-kem` types;
   `SIGNED_PREKEY_OBJECT_V2`; the version-2 derivation with golden vectors
   and one test per transcript field; the initiator refuses a bundle that
   differs from the pinned card. Test vectors only from NIST ACVP and
   Wycheproof (owner's rule, 2026-12-07; not from C2SP/CCTV, which follows
   the FIPS 203 draft). Nothing calls it yet (CRYPTO). In review as PR #306
   when this was written.
3. The switch, in one PR so that no build speaks half of each version:
   `PREKEY_BUNDLE_V2`, `INITIATOR_HANDSHAKE_V2`, the new prekey record, the
   start-up gate and the one-time migration of section 7, the two "contact
   has to update" notes, the count of failed first messages with early
   rotation (section 6, N2); version-1 parsing and derivation are removed
   (PROTOCOL, DURABLE_STATE). Its tests include: a responder that pinned a
   card with the initiator's DH key and another signing key makes no
   session (N5: version 1 binds the initiator's signing key to nothing, so
   such a card would attribute one person's session to another; INFERRED by
   the research chat from the version-1 formats, not reproduced; version 2
   closes it, and the tracker records it). The pinned-card lookup in the store
   only narrows an API and is done under version 1 in a PR of its own
   before this one, to keep the switch smaller (owner's decision of
   2026-12-08). **Done** by the switch, PR #309, with the owner's
   decisions on the texts not delivered at the switch (given up, Р57 а)
   and on who starts the first session after it (the greater identity
   key, Р58 а; the wait this leaves the other device expires a day after
   it sees the other device updated, Р63 б and Р64 б); the PR states its
   choices for N2.
4. The stored per-contact floor (rule 5) and the "handshake and OPEN only
   below one's own version" rule (rule 3, N1), both needed before a
   version 3 build is installed by anyone (PROTOCOL, DURABLE_STATE).
   Designed in `docs/PQ-VERSION-FLOOR-DESIGN.md`; not implemented; by the
   owner's decision Р66 б its code is the first code PR of the version-3
   work.
5. `docs/NET-MESSAGING.md` and the findings tracker.

Each of steps 2 to 4 names in its PR the command and output that mean
"done", including a test of the migration from a store written by version 1
(step 3).

Mutations each code PR should show its tests catch: drop `SS` from the IKM;
drop any one transcript field; accept a wrong key type byte; accept a bundle
whose signature covers only the signed prekey; accept a set flag bit; build
a session with a peer that is not pinned; send or receive on a session that
existed before the migration; leave one kind of version-1 record or one
contact flag in place; never rotate the pair however many first messages
fail; accept a session from a contact pinned with another signing key; let
the floor go down.

`crates/core-crypto/src/hybrid.rs` (ML-KEM-768 with its own combiner) has no
caller outside `core-crypto` today and gets none from this design. Removing
it is a separate decision.
