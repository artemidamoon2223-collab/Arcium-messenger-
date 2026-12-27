# Post-quantum rekey inside the ratchet, version 3: design

**Status: implemented; step 5 under way (2026-12-15): the network document
(PR #322, merged before this note) and the storage document
(`docs/S2-B2-DURABLE-MESSAGING.md`) are updated, the findings tracker follows in its own PR.** The PR of step 4 (#321) lists where the code
departs from the text below. Step 3 of
section 15 is in `core-crypto` (`x3dh_v2.rs`, the `_for` functions with
`HandshakeVersion::V3`; `ratchet/rekey.rs`, `ratchet/checkpoint/v3.rs`).
Step 4, the switch, is in the PR that adds this paragraph: the bundle,
handshake and prekey signature of version 3, with the version taken from
the parsed wire bytes and stored in the session record's version byte
(section 7); the carrier, the schedule, the single pending carrier, GONE
and the overdue note in the network layer (`crates/mobile-ffi/src/network/rekey.rs`,
`network/chat.rs`); the size rule on the envelope (`network/wire.rs`); the
gate and the migration (`crates/mobile-ffi/src/switch.rs`) with the
owner's answers for version 3: Р71 а, Р72 а and Р73 а (as Р57 а, Р58 а,
Р63 б and Р64 б), Р74 б ("delete for everyone" and disappearing messages
not in this update) and Р75 а (the version-2 entry points removed). Not
implemented: the notice that section 10 says each chat shows once after
the switch (no such notice exists; question S-3 of PR #321: the owner
decided on 2026-12-15 to build it with the release preparation). *(Note
2026-12-15: names in the body written before step 4: the ratchet
constructors `init_alice` and `init_bob` are now `init_alice_v3` and
`init_bob_v3` (`crates/core-crypto/src/ratchet/rekey.rs`); `RATCHET_STATE_V2`
is no longer written or read on its own, only as the first part of
`RATCHET_STATE_V3`; the version-2 entry points (`x3dh_initiate_v2`,
`x3dh_respond_v2`) were removed by Р75 а, and the calls are
`x3dh_initiate_for` and `x3dh_respond_for` with `HandshakeVersion::V3`.
The facts table of section 2 keeps the snapshot of `409d89b` it cites.)* The
text below is the design as reviewed; where it and the code differ, the
code and its PR say which is meant. Written against `main`
`409d89b`; every `path:line` below was read at that commit. It is the
"version 3" that `docs/PQ-HANDSHAKE-V2-DESIGN.md` (section 9) and
`docs/PQ-VERSION-FLOOR-DESIGN.md` (sections 9 and 10) leave open.

It records the owner's decisions and turns them into a design that can be
reviewed before any code is written. Of 2026-12-08:

- **Т1 б.** From time to time a fresh ML-KEM secret is mixed into the
  ratchet's root key ("rekey"), so that a conversation whose keys were
  stolen once becomes secret again, also against an adversary who later has
  a quantum computer.
- **Т2 а.** After the switch to version 2 and the per-contact floor, before
  the first installation by anyone other than the owner.
- **Т3 а.** ML-KEM-1024, as in the first contact.
- **Т4 а.** Every 50 messages or every 7 days, whichever comes first.
- **Т6 а.** No sites are opened to check the figures of Signal's SPQR.
- **Р66 б** (2026-12-09). The code of the floor design is the first code PR
  of this work.
- **Р69 а** (2026-12-10; this was the open Т5). Devices move to version 3
  by a hard switch, as they moved to version 2 (section 10).
- **Р70 а** (2026-12-10). The rekey's transcript names the version, the
  suite and the two identity keys, besides the KEM values (section 5.1).

Inputs: the research chat's draft, second edition (2026-12-08, against
`main` `6fd7e5c`), with its ProVerif models and its executable sketch, copied
unchanged into `pq-rekey-v3-models/`; two reference packs of the owner's
research assistant (2026-12-09 and 2026-12-10) on Apple's PQ3 and on binding
a KEM's public values into a key derivation (sections 5.1 and 13).

Reviews so far, none of them a proof: two fresh-context readings on
2026-12-10, of the first text and of its revision. Neither found a way for
the two sides to end with different secrets. Their points are taken into
this text: a relay that drops or slows the rekey's messages (sections 1,
8.5, 14), the cost of a malformed control block to its sender (4.2), the
control type values (4.2), where sizes are checked (4.3), the clock (8.4),
how long a seed can rest (6), and claims that said more than their evidence
(6, 12, 14). The owner's decisions Р69 а and Р70 а were written in after
them (sections 5, 5.1 and 10).

Evidence labels are those of `CLAUDE.md`. Where a statement about a standard
or a paper is from memory or from someone else's summary, it says so.

## 1. What version 3 is for, and what it is not

Version 2 makes a session's first root key post-quantum, and every later
root key descends from it. So a session whose state was never stolen keeps
its protection against "harvest now, decrypt later" for its whole life. What
version 2 leaves open (version-2 design, section 9; tracker R-41): the
ratchet renews keys with X25519 only, and the ratchet public keys travel in
the clear header. Whoever copies a session's state once, then only records
the traffic, and later can compute X25519 secrets from public keys, derives
every later root key and reads everything sent after the theft, until the
session is replaced.

**Goal.** After a theft of a session's state by an adversary who from then
on only records, every message under a chain created after the next
completed rekey is secret again, also against that adversary with a quantum
computer later, provided the offer of that rekey was made after the theft
(section 6 says which secrets a theft can find and what that costs).

Version 3 does not provide, and section 14 repeats this:

- healing against an adversary who holds stolen state and keeps interfering
  with the traffic (true of the X25519 ratchet too);
- **healing when the rekey's own messages do not arrive.** The offer and the
  answer are separate messages that can be recognised by their size and
  rhythm (section 11). Whoever can drop or hold back envelopes, the relay
  first of all, can keep a rekey from completing while the conversation goes
  on. The X25519 ratchet has no such weakness: its new keys ride in every
  message, so it cannot be stopped without stopping the conversation.
  Version 3 makes this visible on the initiator's device (section 8.5); it
  does not prevent it;
- healing by a rekey whose own unused secret was stolen with the state: the
  next one heals;
- post-quantum authentication;
- anything about metadata.

## 2. Today (version 2), in the terms this design changes

| Fact | Where | Label |
|---|---|---|
| Root step: `HKDF-SHA256(salt = rk, ikm = dh_out, info = "DoubleRatchet/RootKDF/v1")`, 64 bytes of output split into the new root key and a chain key. A DH ratchet step makes two: the receiving chain, then, with a new key pair, the sending chain. Both are made before the message that caused the step is decrypted. | `crates/core-crypto/src/ratchet.rs:639-650`, `:541-562`, `:374-384` | SOURCE_VERIFIED |
| The header is `dh(32) ‖ pn(4) ‖ n(4)`, clear, and is the AEAD's associated data after the 64-byte session AD. | `ratchet.rs:136-162`, `:68`, `:364`, `:707-712` | SOURCE_VERIFIED |
| Decrypt keeps a state change only if the message authenticates: every field is copied first and put back on any error. | `ratchet.rs:337-355`, `:462-490`, `:617-628` | SOURCE_VERIFIED |
| A stored skipped key is tried before anything else; skipped keys are held by (peer ratchet key, position). | `ratchet.rs:366-372` | SOURCE_VERIFIED |
| A far skip derives up to 100,000 chain keys per chain before the message authenticates. | `ratchet.rs:52`, `:307-314`, `:499-532` | SOURCE_VERIFIED |
| The ratchet does not know which side of the first contact it is, nor which version made it; a stored session records its role, not a version. | `ratchet.rs:169-183`; `crates/core-protocol/src/checkpoint.rs:16-26`, `:56-59` | SOURCE_VERIFIED |
| The ratchet record is `RATCHET_STATE_V2`, at most 137,335 bytes. | `crates/core-crypto/src/ratchet/checkpoint.rs:107`, `:130-131`, `:557` | SOURCE_VERIFIED |
| A staged transition runs one operation on a copy of the ratchet, encodes the copy at once and keeps the output with it; the operation is fixed by the three public wrappers (encrypt, decrypt, far decrypt). The ratchet is never handed out. | `crates/core-protocol/src/durable.rs:870-908`, `:838-868` | SOURCE_VERIFIED |
| A commit writes that record, under the condition that the store still holds its predecessor, together with the side writes in one conditional write; only then is the copy installed and the output released. | `durable.rs:928-998` | SOURCE_VERIFIED |
| Send: stage the encryption, then the outbox record and the send-id record as side writes, then commit. Receive: a duplicate is recognised by message id before any decryption; then stage, an inbox record from the staged output, commit. | `crates/core-protocol/src/messaging.rs:608-634`, `:675-760`; `messaging/helpers.rs:29-45` | SOURCE_VERIFIED |
| The first message of a responder session goes through the same decrypt. | `durable.rs:1041-1047` | SOURCE_VERIFIED |
| `PAYLOAD_V2` inside the AEAD: `type(1) ‖ len(2) ‖ content ‖ zero fill`, types 5 TEXT, 6 RECEIPT, 7 OPEN, 8 GONE; the fill makes the envelope one of eight sizes from 256 to 32,768 bytes; a message costs 117 bytes besides its payload, and the payload's own header 3. A payload whose first byte is 1 to 4 is read as the older `PAYLOAD_V1`, with no check of its size. | `crates/mobile-ffi/src/network/wire.rs:68-76`, `:85`, `:95-100`, `:267-295`, `:301-335` | SOURCE_VERIFIED |
| A received payload is checked for its size where it is decoded, and it is decoded the same way when its message is accepted and later from the stored inbox record. | `wire.rs:305-307`; `network/inbox.rs:451`, `:468` | SOURCE_VERIFIED |
| A text or an OPEN is answered with a receipt when it is accepted, and again when it arrives again; it stays in its sender's outbox, retransmitted, until that receipt. A receipt or a GONE leaves the outbox once the relay accepted it. A GONE abandons only texts. A payload of an unknown type is acknowledged locally and never answered. | `network/inbox.rs:460-519`, `:574-583`; `network/outbox.rs:203-210` | SOURCE_VERIFIED |
| ML-KEM-1024 through the `ml-kem` crate (0.3.4): a received encapsulation key is checked as FIPS 203 section 7.2 requires before it is used; a secret is kept as its 64-byte seed. | `crates/core-crypto/src/x3dh_v2.rs:27-28`, `:54`, `:112-125`, `:181-197`, `:206-209` | SOURCE_VERIFIED |
| The version and suite bytes are in the signed prekey object, in the transcript and in the root key's `info`. | `x3dh_v2.rs:268`, `:361`, `:595`; labels `:64-70` | SOURCE_VERIFIED |
| A build accepts exactly one (version, suite) pair, (2, 2); a handshake of another pair from a pinned contact is refused with reason 4. | `crates/mobile-ffi/src/handshake.rs:63-68`; `network/inbox.rs:92-106` | SOURCE_VERIFIED |
| The signed prekey's rotation, the early rotation after failed first messages and the wait after the switch read this device's wall clock as the distance between two readings, in either direction. The far-skip wait reads the same clock one way only. | `crates/mobile-ffi/src/prekeys.rs:452-457`; `failed_first.rs:223`; `network/chat.rs:1910`; `network/far_skip.rs:204` | SOURCE_VERIFIED |

## 3. Version 3 in one paragraph

Only the device that started the session (its initiator) offers. When an
offer is due, it sends a fresh ML-KEM-1024 encapsulation key inside an
ordinary ratchet message (PQ_OFFER). The responder encapsulates to it and
sends the ciphertext inside an ordinary ratchet message (PQ_ANSWER). Both
now hold the same secret, and nothing else has changed. At its next DH
ratchet step the initiator mixes that secret into the root step that makes
its new sending chain. The responder, while it holds an unused secret, tries
the first message of every new chain of the initiator with the mixing step
first and with the ordinary step second. From the mixing step on, every root
key descends from the KEM secret. Nothing on the wire says that a switch
happened: the clear header does not change, and the offer and the answer
travel inside the ciphertext. An offer or an answer that arrives late only
delays the switch; one that never arrives is made again; while none arrives,
there is no rekey (section 8.5).

## 4. Formats

All integers big-endian, all structures fixed width, as in version 2.

### 4.1 The first contact: version and suite bytes

- `protocol_version` = `0x03`.
- `cipher_suite` = `0x03`: X25519 · Ed25519 · ML-KEM-1024 (first contact and
  rekey) · XChaCha20-Poly1305 · HKDF-SHA256.

Version 3 needs its own version byte for three reasons. A device must know,
from authenticated data, that its contact understands the control prefix of
4.2: a version-2 build would take the prefix for the first byte of a
payload. A session never changes version (Rule S of the floor design), so
the rekey cannot be switched on inside a version-2 session. And a version
names exactly one set of algorithms and their uses (rule 1 of the version-2
design).

The bundle, the handshake, the signed object, the prekey id, the transcript
and the root derivation keep the layouts and lengths of version 2
(version-2 design, sections 4 and 5: 1773, 1652, 1688, 8, 3403 and 53
bytes). What changes is the two bytes and the four labels:

```text
PREKEY_BUNDLE_V3, INITIATOR_HANDSHAKE_V3     bytes 0, 1 = 0x03, 0x03
SIGNED_PREKEY_OBJECT_V3   "arcium/x3dh-spk/v3"(18) ‖ 0x03 ‖ 0x03 ‖ … as version 2
prekey_id                 first 8 bytes of SHA-256("arcium/x3dh-prekey-id/v3"(24) ‖ … as version 2)
T                         "arcium/x3dh-transcript/v3"(25) ‖ 0x03 ‖ 0x03 ‖ … as version 2
root                      info = "arcium/x3dh-root/v3"(19) ‖ 0x03 ‖ 0x03 ‖ SHA-256(T)
```

- This is Rule V of the floor design: the version byte is in the signed
  object, in the transcript and in the root key's `info`. The byte alone
  already separates the two versions in all three; the labels change with it
  so that no object of one version is a valid input of the other whatever a
  later change does to the bytes.
- Key type bytes, the refusal format and its reason codes, the envelope and
  its sizes are unchanged. The relay needs no change: a bundle is still
  1773 bytes and no envelope is larger than before.
- A version-2 build answers a version-3 handshake with a refusal of reason 4
  and treats a version-3 bundle as unsupported, as it does for any other
  version (`crates/mobile-ffi/src/handshake.rs:63-68`;
  `network/inbox.rs:92-106`; `docs/NET-MESSAGING.md` section 6, "Reason 4,
  unsupported version").

### 4.2 The ratchet plaintext

The clear header (40 bytes) and the associated data do not change.

```text
RATCHET_PLAINTEXT_V3 (what the AEAD encrypts)
   0   1  ctl_type     0x00 none · 0x11 PQ_OFFER · 0x12 PQ_ANSWER
   1   …  ctl_body     0 bytes · 1573 bytes · 1572 bytes
   …   …  payload      PAYLOAD_V2, layout unchanged

PQ_OFFER body, 1573 bytes:    offer_id(4) ‖ key_type(1) = 0x03 ‖ ek(1568)
PQ_ANSWER body, 1572 bytes:   offer_id(4) ‖ ct(1568)
```

`core-crypto` owns this prefix. `encrypt` writes `0x00` before the payload
it is given; two new operations write a PQ_OFFER or a PQ_ANSWER before it
(section 8). `decrypt`, after the AEAD has authenticated the message and
before it returns, reads the prefix, applies the control block by the rules
of section 6 and returns the payload only. The state change therefore lies
inside the existing copy-and-put-back of decrypt (`ratchet.rs:337-355`) and
inside one staged transition, and the layers above never see a control
block.

The three values of `ctl_type` are none of the payload type bytes of either
layout (1 to 4 and 5 to 8), so a control prefix can never be read as the
start of a payload, nor a payload as a control prefix. No such mix-up can be
reached anyway (a version-2 session and a version-3 session never share a
key: Rule V); the values keep it so if a later change opened a way. For
that to stay true the payload type space never allocates 0, 17 or 18.

What `decrypt` does with a prefix it cannot use. The message authenticated,
so it came from the peer; in every case below its key is used and the state
advances, as for any accepted message:

- **Malformed**: an empty plaintext, a `ctl_type` other than `0x00`, `0x11`
  or `0x12`, or a plaintext shorter than the body of its type. Nothing of it
  is applied and an empty payload is returned, which the network layer
  discards as an unknown payload (`network/inbox.rs:511-517`). A plaintext
  laid out as version 2 ends here: it can authenticate only under
  version-3 keys, so it is a version-3 message whose block is malformed,
  never a version-2 message accepted on a version-3 session (Rule S).
- **Well-formed but not applicable**: a PQ_OFFER received by the initiator
  or a PQ_ANSWER received by the responder; a `key_type` other than `0x03`;
  an `ek` that fails the check of FIPS 203 section 7.2
  (`PqPublicKey::from_bytes`, `x3dh_v2.rs:181-197`); an `offer_id` the rules
  of section 6 do not accept. The control block is ignored and the payload
  is returned.

What a malformed block costs, and whom: its sender. An unknown payload is
never answered with a receipt, at its first arrival or later
(`network/inbox.rs:511-517`, `:574-583`), so the sender keeps retransmitting
that message: a carrier until it is replaced or given up (section 8.3), any
other message for as long as its sender keeps it. Only a faulty or malicious
peer sends one, and it harms its own messages.

Refusing such a message instead (an error, the state put back) was
considered. It changes nothing for security: only the peer can send one. It
would make every retransmission cost a decryption attempt again, where an
accepted message is recognised as a duplicate by its id before any
decryption (`messaging.rs:690-695`). A choice for the reviewer.

### 4.3 The carrier message and the sizes

An offer or an answer travels in a message of its own, a **carrier**: the
control block followed by a payload of a new type that carries nothing.

| type | content | consumed by |
|---|---|---|
| 9 REKEY | nothing | the network layer: answered with a receipt and acknowledged, as OPEN is |

```text
offer carrier:   37 + 40 + 24 + 16 + 1 + 1573 + 3 = 1694 → 2048   (payload: 3 bytes and 354 of fill)
answer carrier:  37 + 40 + 24 + 16 + 1 + 1572 + 3 = 1693 → 2048   (payload: 3 bytes and 355 of fill)
any other message: 118 bytes besides its payload instead of 117
```

- A text of up to 135 bytes still makes a 256-byte envelope (136 today); the
  largest content of one message is 32,647 bytes (32,648 today); the limit
  of a conversation text (16 KiB) is not touched.
- **Sending.** The network layer computes a payload's fill before
  encryption (`wire.rs:267-295`), so it has to know the length of the prefix
  the encryption will add: 1, 1574 or 1573 bytes, a constant per kind of
  message it sends.
- **Receiving.** Today the size rule is checked on the decrypted payload
  (117 bytes plus its length must be one of the eight sizes), at acceptance
  and again whenever the stored inbox record is decoded (section 2), except
  for a payload whose first byte is 1 to 4, which is read as `PAYLOAD_V1`
  with no size check (`wire.rs:302-304`). In
  version 3 the layers above the ratchet do not see the prefix, so they
  cannot tell its length from the payload. The rule therefore moves to
  where the length is known: a message envelope that is not one of the
  eight sizes is not a well-formed envelope (`Envelope::decode`, which has
  the whole envelope: `wire.rs:204-207`) and is deleted before decryption,
  as a malformed envelope is today (`network/mailbox.rs:110-113`). It is
  not tried as a restart, a conflict, a far message or a message whose key
  is gone, as a message that fails to decrypt is. A `PAYLOAD_V2` is then
  checked only for a `len` inside it and a zero fill, whichever build stored
  its inbox record. A version-3 build goes on reading `PAYLOAD_V1` as today,
  with no size check: it is kept only for records stored before padding,
  and its removal is the follow-up `docs/NET-MESSAGING.md` section 4
  already records. What changes with the rule:
  - a message the exported raw `send_message` committed is not padded
    (`crates/mobile-ffi/src/messaging_api.rs:478-497`). Today the network
    layer decrypts it, so its key is used, and discards it as an unknown
    payload, unless its plaintext begins with a byte 1 to 4 and is read as
    `PAYLOAD_V1`. In version 3, if its envelope is not one of the eight
    sizes, it is deleted undecrypted and leaves a gap in its chain, which
    the next message skips;
  - a record that reached the inbox without an envelope, through the
    exported `receive_message` (`messaging_api.rs:552`), has no size check
    at all any more; today its payload is refused unless it is on a size or
    read as `PAYLOAD_V1`. Records of `PAYLOAD_V2` the network layer accepted,
    also those a version-2 build stored, had their size checked when they
    were accepted;
  - nothing a third party could use: the rule only holds the peer to its
    own padding.

  INFERRED: a change of the code PR, stated here because 4.2 forces it.
- A REKEY payload in a message without a control block changes nothing: it
  is answered with a receipt, like OPEN.

## 5. Key schedule

```text
th = SHA-256("arcium/pq-rekey-transcript/v3"(29) ‖ 0x03 ‖ 0x03        version, suite
             ‖ 0x01 ‖ IK_A(32) ‖ 0x01 ‖ IK_B(32)                      initiator's, responder's identity key
             ‖ offer_id(4) ‖ 0x03 ‖ ek(1568) ‖ ct(1568))              3238 bytes hashed

ordinary root step (unchanged):
  (rk, ck) = HKDF-SHA256(salt = rk, ikm = dh_out,           info = "DoubleRatchet/RootKDF/v1")

mixing root step:
  (rk, ck) = HKDF-SHA256(salt = rk, ikm = dh_out(32) ‖ SS(32),
                         info = "DoubleRatchet/RootKDF-PQ/v3"(27) ‖ pq_epoch_new(4) ‖ th(32))
```

`SS` is the 32-byte ML-KEM-1024 shared secret of the rekey, `pq_epoch` a
count of the mixing steps this session has made, starting at 0.
`pq_epoch_new` is `pq_epoch + 1`.

- **Initiator.** In a DH ratchet step that begins while it holds a pending
  `(SS, th)`: the receiving chain by the ordinary step, then the new key
  pair, then the **sending** chain by the mixing step. `pq_epoch += 1`; the
  pending secret is wiped; the count of messages since the last switch
  starts again.
- **Responder.** For a header with a new ratchet key, while it holds a
  pending `(SS, th)`: first attempt, the **receiving** chain by the mixing
  step and its own new sending chain by the ordinary step. If the message
  does not authenticate, the state is put back and the second attempt makes
  the step as today. A successful first attempt sets `pq_epoch += 1` and
  wipes the pending secret. Without a pending secret there is one attempt,
  as today.
- Both compute the same step: the initiator's new sending chain and the
  responder's new receiving chain use the same `dh_out`, and both root keys
  were equal before it, as in every DH ratchet step.
- **Which step.** A DH ratchet step is complete before its message is
  decrypted (`ratchet.rs:374-384`), so an answer that arrives in the very
  message that causes a step is applied after that step. The switch is the
  initiator's first DH ratchet step that begins after it holds the answer:
  after the answer, the responder has to send once more under a new ratchet
  key of its own (it gets one whenever it receives under a new key of the
  initiator), and the first message the initiator then sends carries the
  switch. Receipts are ratchet messages, so in a conversation of texts and
  receipts this is the next exchange.
- `pq_epoch` is local state and never sent. It is in `info`, so the two
  sides must agree on the count as well as on the secret.
- **What a switch protects.** The initiator's chain made by the mixing step
  and every chain either side makes after it. The responder's sending chain
  of that moment was made before the mixing step and stays as exposed as it
  was until the responder's next DH ratchet step, which is the one it makes
  on receiving the initiator's mixed chain.
- Skipped message keys need no change: they are held by ratchet key and
  position, and a chain's keys descend from whichever step made the chain.

**Assumptions.** Against an adversary who knows the old root key (it was
stolen) and `dh_out` (it has a quantum computer), the new root key is secret
because `SS` is: HKDF-Extract with a known salt is used as a randomness
extractor over an input that contains 32 secret bytes, which is how HKDF is
meant to be used and is argued in the random-oracle model for HMAC-SHA256.
Against an adversary who knows `SS` but not the old root key, HKDF keyed by
the root key is a PRF, as in the ordinary step. Both are assumptions, the
same in kind as those of the version-2 design (section 5), not something
this document shows.

**The AEAD does not commit to its key** (XChaCha20-Poly1305): a ciphertext
can be built that authenticates under two chosen keys. Only the peer could
build one that passes both attempts of the responder, since a third party
knows neither key; the order of the attempts is fixed, so the responder
still does one defined thing; and the peer gains nothing by it, since it
holds both keys anyway. Named because trial decryption is where this class
of problem lives.

### 5.1 What the new root key is bound to

The owner asked two questions on 2026-12-10, after a reference pack on
binding a KEM's public values into a key derivation (Trail of Bits' review
of SimpleX, findings TOB-SMPLXCHAT-1 and -9; Bhargavan, Jacomme, Kiefer and
Schmidt on PQXDH, USENIX Security 2024, sections 4.1.2 and 5.4; Fiedler and
Günther, PKC 2025; all as that pack quotes them, NOT_VERIFIED by the
Builder). The pack's own summary: no practical attack exists with ML-KEM;
with the public key and the ciphertext in the derivation, the argument no
longer rests on a binding property of the KEM.

**Does the derivation of each new root key take the KEM public key and the
ciphertext of that rekey, and the version and the suite?**

- The encapsulation key and the ciphertext: yes, directly. `th` covers the
  offer id, the key type byte, the encapsulation key and the ciphertext, and
  `th` is in the `info` of the mixing step, with the count of mixing steps.
  This is what the pack's sources advise.
- The version and the suite: yes, directly, by the owner's decision Р70 а.
  `th` begins, after its label, with the version byte and the suite byte,
  then the two X25519 identity keys in the order of the session's
  associated data (the initiator's, then the responder's), each with its
  key type byte (rule 4 of the version-2 design), as the first contact's
  transcript does.
- Before that decision they reached the new root key only through the old
  one, the salt of the mixing step: it descends from the first contact's
  root key, whose `info` holds the version byte, the suite byte and the hash
  of a transcript with both pinned cards, every public key of the first
  contact and its ciphertext (`x3dh_v2.rs:576-596`; in version 3 with the
  bytes and labels of 4.1); and through the labels, which end in `v3`. That
  inherited binding stays. The cards' Ed25519 signing keys are bound that
  way only: `th` does not name them again.
- Apart from the root key, the two identity keys are the associated data of
  every message; that binds each message to them, not the root key.
- What Р70 а costs: 68 more bytes hashed per rekey. Nothing changes on the
  wire or in the stored state: the ratchet is given the session's
  associated data with every call in which `th` is computed, and a stored
  session's is exactly those two keys, the initiator's first on both
  devices (`core-protocol/src/checkpoint.rs:28-31`). The ratchet itself
  takes associated data of any length (its tests pass two bytes), so the
  calls that compute `th` (`encrypt_answer`, and `decrypt` or
  `decrypt_far` when they apply a PQ_ANSWER) refuse associated data of
  another length than 64 bytes with an error, the state put back. Other
  calls are not changed.
- What it is for: it thwarts no known attack. It makes the binding to the
  version, the suite and the identities direct where it was inherited,
  which is what TOB-SMPLXCHAT-9 asks of a derivation. The hash of the whole
  first contact, which the same review calls the ideal, would need 32 more
  bytes kept with every session; not taken.
- The binding Р70 а adds is in no model: the ProVerif models and the
  sketch have the draft's `th` (the offer id, the key and the ciphertext;
  `pq-rekey-v3-models/gen.py:16`). That it changes none of their results,
  because the added values are constants of a session, is INFERRED.
  *(Note 2026-12-20: copies of the ten models with the design's whole `th`
  and the epoch in the mixing step, `pq-rekey-v3-models/epoch-th/`, give
  every `RESULT` line of the originals: RUNTIME_VERIFIED for those
  symbolic models, in which the added values are constants of one session.
  The sketches still have the draft's `th`.)*

**Does each side build the transcript from what it holds, not from what it
was sent?**

- **Version 2, the first contact: yes.** The responder computes its signed
  prekey, its ML-KEM prekey and its one-time prekey again from the secrets
  it holds, takes its own card and the initiator's pinned card from its
  store, and takes from the handshake only what it cannot hold: the
  initiator's ephemeral key and the ciphertext (`x3dh_v2.rs:521-536`). The
  id of the one-time prekey is read from the handshake, which is answered
  only if that id is the one held
  (`crates/mobile-ffi/src/responder.rs:32-37`, `:79`). The initiator uses
  its own card, its own ephemeral key and the ciphertext it made, the
  responder's pinned card, and from the bundle the three prekeys and the
  id, after the bundle's identity and signing keys equalled the pinned card
  and its signature verified (`x3dh_v2.rs:422-427`, `:438-452`).
  SOURCE_VERIFIED.
- **Version 3, the rekey: the same rule.** The initiator computes `th` from
  the encapsulation key of its own seed and from the ciphertext it received;
  the responder from the encapsulation key it stored when it accepted the
  offer and from the ciphertext it made; each from its own record of the
  offer id, from the associated data of its own session and from the
  version and suite of its own build. What either side takes from the wire
  arrived inside an authenticated ratchet message. A requirement on the
  code, with a test (section 15).

## 6. Rules

The **initiator** is the side whose ratchet was made by `init_alice` (the
session's `SessionRole::Initiator`), the **responder** the other. The
ratchet state records which it is (section 7).

**An offer is due** when all of these hold:

1. the session has received from the peer (it has a receiving chain);
2. no pending secret is held (**rule A**);
3. either no offer is outstanding and
   - 50 or more ratchet messages were sent or received since the last
     switch (since the session began, before the first), or
   - at least one was, and 7 days or more lie between now and the time of
     the last offer, or of the session's start if there was none, in
     either direction of the clock;

   or an offer is outstanding and 24 hours or more lie between now and the
   time it was made, in either direction.

**Making an offer** (the initiator sends an offer carrier): `offer_id`
becomes the last one plus 1, starting at 1; a fresh 64-byte seed gives the
key pair; the seed and the time are stored, replacing an outstanding seed,
which is wiped.

**Responder on PQ_OFFER**: if `offer_id` is above the last one it answered
(**rule B**) and above the one it still owes an answer to, it stores
`(offer_id, ek)` as owed, in place of an earlier owed one. Nothing secret
yet.

**Responder sending PQ_ANSWER** (an answer carrier, sent when one is owed):
`(ct, SS) = Encaps(ek)`; the pending secret becomes `(offer_id, SS, th)`,
replacing an earlier one, which is wiped; the owed entry is cleared; the
last answered id becomes `offer_id`.

**Initiator on PQ_ANSWER**: only if `offer_id` is the outstanding one and no
pending secret is held: `SS = Decaps(seed, ct)`, the pending secret becomes
`(offer_id, SS, th)`, the seed is wiped. Anything else is ignored.
Decapsulation does not fail on a ciphertext of the right length (ML-KEM
rejects implicitly); the control block is authenticated by the ratchet, so a
ciphertext the responder did not send cannot arrive.

**Rule C** is the order of the responder's two attempts in section 5.

(The letters keep these apart from rules 1 to 5 of the version-2 design.)

Each of the three rules is needed. The executable sketch
(`pq-rekey-v3-models/sim_v3.py`) loses a genuine message within its first 8
runs without any one of them (`MUT=reoffer`: the initiator offers again
while it holds an unused secret; `MUT=stale`: the responder answers an older
offer after a newer one; `MUT=nofallback`: the responder tries only the
mixing step). RUNTIME_VERIFIED, run again for this document (section 12).

**Why the two sides cannot hold different secrets.** The initiator accepts
an answer only to its outstanding offer and makes no new offer while it
holds a secret. So a newer offer than the one whose secret the initiator
holds can exist only after the initiator's switch, and every message the
initiator sends after its switch is under the mixed chain or a later one,
which the responder cannot read without making the mixing step first. The
responder replaces its secret only when it answers a newer offer, so it
still holds the same secret when the mixed chain arrives. INFERRED from the
rules. The sketch's assertions (no genuine message fails, both sides end
with the same `pq_epoch`) held in every run, also in a variant with offers
repeated as fast as every tick (section 12). The research chat reports that
ProVerif proved, for two rekeys in a symbolic model, that the responder
switches only to a secret and a root key the initiator switched to
(section 12; run again by the Builder on 2026-12-15 with the same result,
`pq-rekey-v3-models/README.md`, "Re-run").

**Why only the initiator offers.** A fresh secret from one side heals a past
theft on either side, and with one offering side there are never two offers
to order.

**What a theft can find, and what it costs.**

| In the stolen state | Result |
|---|---|
| no outstanding seed, no pending secret | the first rekey completed after the theft heals |
| the initiator's seed of an outstanding offer | that rekey does not heal; the next one does |
| a pending secret, on either side | that rekey does not heal; the next one does |

The seed lives from the offer until its answer is accepted or the offer is
replaced, which happens in the initiator's first round that reads its
mailbox to the end 24 hours or more after the offer by its own clock (8.3).
So it rests longer while the device makes no rounds, or only rounds cut
short, or its clock stands still, and for good once `offer_id` can no
longer rise. The pending
secret lives from the answer until the switch, or on the responder until it
answers a newer offer. It has no time limit of its own: a side cannot drop
it alone, because the other may switch with it at any time, and the two
clocks are not the same clock. In a conversation with no texts, one offer
and one answer are exchanged after 7 days, and the secret then waits on both
devices for the next message.

**Counters do not wrap.** At `offer_id` or `pq_epoch` = 2^32 - 1 no further
offer is made.

**The numbers of Т4 а.** The count is of ratchet messages in both
directions, service messages included, because the ratchet cannot tell a
text from a receipt. In a conversation of texts and their receipts, 50 such
messages are about 25 texts. So an offer comes somewhat earlier than "every
50 messages", never later, once the session has received: an initiator that
has only sent makes no offer (rule 1; `crates/core-crypto/src/ratchet/rekey.rs:309`).
An offer that is due is made in the next round (8.3;
`crates/mobile-ffi/src/network/rekey.rs:84`), so messages sent before that
round go out ahead of it. *(Note 2026-12-20: these two conditions added,
read at `main` `39f3357`.)* The switch follows the offer only once the answer
has arrived and the conversation has turned once more (section 5): until
then messages keep going out under the old chains, however many they are.
The 7 days count from the last offer, so after a rekey that took longer than
7 days to complete, the next offer is due as soon as the switch is made: the
count starts again at the switch and the message whose DH step makes it is
then counted (`ratchet/rekey.rs:500`, `:558`; test
`offer_answer_and_switch_give_both_sides_one_root_key`, `rekey_tests.rs:444`),
so the first message of the initiator's mixed chain can carry the offer.
*(Note 2026-12-20, read at `main` `39f3357`: was "at the first message
after the switch".)* The three thresholds (50 messages, 7 days, 24 hours) are constants
of the initiator's own rule; changing them later changes no format and needs
no agreement with the peer.

## 7. State

`RATCHET_STATE_V3` is `RATCHET_STATE_V2` with its first byte, the record's
version, replaced by the version-3 byte, followed by
(`crates/core-crypto/src/ratchet/checkpoint/v3.rs:178-179`; *note
2026-12-20, read at `main` `39f3357`: "with its first byte … replaced"
added*):

| field | bytes | held by |
|---|---|---|
| role: initiator or responder | 1 | both |
| `pq_epoch` | 4 | both |
| pending `(offer_id, SS, th)`, optional | 4 + 32 + 32 | both |
| messages since the last switch | 4 | initiator |
| time of the last offer, or of the session's start (seconds) | 8 | initiator |
| last `offer_id` | 4 | initiator |
| outstanding seed, optional | 64 | initiator |
| offers made since an answer was last accepted | 4 | initiator |
| whether the peer was heard since the last offer | 1 | initiator |
| last answered `offer_id` | 4 | responder |
| owed `(offer_id, ek)`, optional | 4 + 1568 | responder |

- The largest record grows by about 1.7 KB (a responder that owes an answer
  and holds a pending secret from an earlier one, which it may), to about
  139 KB; a new bound, `RATCHET_CHECKPOINT_V3_MAX_LEN` (the version-2 bound
  `RATCHET_CHECKPOINT_MAX_LEN` plus the longest rekey part,
  `ratchet/checkpoint/v3.rs:92`), and with it `SESSION_CHECKPOINT_MAX_LEN`
  (`crates/core-protocol/src/checkpoint.rs:85`) follow. *(Note 2026-12-20,
  read at `main` `39f3357`: the name of the bound corrected.)* The exact layout, with presence
  flags as today, is the code PR's.
- Structural rules, checked on encode and decode like today's
  (`ratchet/checkpoint.rs`, "Accepted states"): an initiator's record has no
  owed entry, a responder's no seed; a seed and a pending secret are never
  both present; a seed's `offer_id` is the last one; an owed `offer_id` is
  above the last answered one; a pending `offer_id` equals the last offered
  (initiator) or the last answered (responder) one; a state that has not
  received holds none of the optional fields. The role must equal the role
  the session record already stores (`core-protocol/src/checkpoint.rs:20`);
  a record where the two differ is refused.
- The seed and `SS` are wiping types like every other secret of the ratchet
  (`ratchet.rs:164-183`), are part of the copy decrypt makes and puts back,
  and are wiped where section 6 says.
- **The session says its version.** The session record gets one byte: the
  protocol version of the handshake that made it (the floor design, section
  2, "Where a session's version is kept"; Rule S). A version-3 build
  processes a session only by the rules of the version the record names. A
  record without the byte is a version-2 session; after the hard switch
  (section 10) none is left, and one that turned up would not be
  processed.
- All of this is inside the session record, so it is covered by the store's
  encryption and by nothing else, like the keys beside it.

## 8. How it sits in the layers

### 8.1 `core-crypto`

- `encrypt(payload)`: as today, with the `0x00` prefix.
- `encrypt_offer(payload, now)`: refuses unless an offer is due at `now`
  (section 6); makes the offer; the prefix is the PQ_OFFER.
- `encrypt_answer(payload)`: refuses unless an answer is owed; makes the
  answer; the prefix is the PQ_ANSWER.
- `decrypt`, `decrypt_far`: apply the control block (4.2) and the trial of
  section 5. They take no clock: the one stored time is set when the
  initiator's ratchet is made (`init_alice` takes the time of the session's
  start) and when an offer is made.
- Read-only questions for the layer above: whether an offer is due at
  `now`; whether an answer is owed; whether an offer is outstanding; whether
  a pending secret is held; whether the rekey is overdue, whether an offer
  was made past that, and whether the rekey is stalled at `now` (8.5).

The schedule's thresholds live here with the state they read. Rule A and
rule B are enforced here and cannot be bypassed by a caller.

### 8.2 `core-protocol`

- Receiving needs no new entry: the control block is applied inside the
  decrypt that `stage_decrypt` already runs, so the staged record holds the
  new state and commits with the inbox record (`durable.rs:852-858`,
  `:928-998`; `messaging.rs:696-728`).
- Sending needs two wrappers beside `stage_decrypt_far`
  (`durable.rs:862-868`), for `encrypt_offer` and `encrypt_answer`, and a
  `Messenger` entry for each that commits them with the same side writes as
  `send` (`messaging.rs:625-633`).
- **A crash or a failed commit** loses only the attempt: the seed or the
  secret existed only in the copy that was dropped. **An unknown commit
  outcome** freezes the session until `recover` reads what the store holds
  (`messaging.rs:914-973`): either the offer and its carrier, or neither.
  Whether a carrier is sent again is then decided by the state (an offer is
  outstanding, or it is not), not by a repeated call with the same id.
- A carrier's client id is in a reserved space (first byte `q`, then the
  kind, refused to the exported `send_message` like the ids of
  `wire::client_id`) and is unique per carrier: `offer_id` starts again in
  the next session with the same contact, while send-id records are kept
  per contact and never deleted (`messaging.rs:800-804`;
  `messaging/removal.rs:62`; `network/inbox.rs:572-573`), so the id is made
  from the carrier's message id, after staging. OPEN solved the same
  problem with a tag of its handshake (`wire.rs:385-391`).

INFERRED: these are design statements read against the cited code; no code
exists.

### 8.3 The network layer (`mobile-ffi`)

- **When.** Once per round, after the round's messages were processed and
  before the outbox is published, for every session: if an offer is due or
  an answer is owed, the carrier is committed. No user action is needed,
  only rounds. An outstanding offer is not made again in a round that was
  cut short before it read its mailbox to the end
  (`crates/mobile-ffi/src/network.rs:948-956`): its answer may be waiting
  there.
- **A carrier is an ordinary durable message**: committed with the state
  change, retransmitted with the usual waits (which grow to 5 minutes:
  `crates/mobile-ffi/src/network.rs:324`), recognised as a duplicate by its
  id, and it leaves the outbox on the peer's receipt. The receiver answers a
  REKEY payload as it answers OPEN (`network/inbox.rs:472-478`): a receipt,
  and again when it arrives again, at most once a minute and ever less often
  while the peer sends nothing new (`docs/NET-MESSAGING.md` section 5).
  Receipts and answers to offers are made within the room for answers to
  the contact (same section, "The room for answers"): without room an answer
  stays owed in the state until there is some.
- **At most one carrier per session is pending, and the newest replaces.**
  A carrier is the only message this device makes by itself and keeps
  retransmitting until a receipt, so without a limit a contact that sends
  offer after offer and never acknowledges an answer could fill the outbox
  with answers, and an initiator whose contact is offline for a month would
  add an offer a day. So:
  - before a new offer is made, the carrier of the earlier one, if it is
    still in the outbox, is abandoned; the same for a new answer and the
    carrier of the earlier answer. Abandoning the earlier answer is safe.
    A newer offer reaches the responder in one of two cases. Either the
    initiator did not take the earlier answer, and it will ignore it now
    (section 6). Or it took it and switched: then the newer offer travels
    under the mixed chain or a later one, and the responder has made the
    mixing step, in that same decrypt at the latest, before it reads the
    offer, so that answer is no longer needed either;
  - a carrier that the state shows is no longer needed is taken out of the
    outbox whether or not its receipt came: an offer carrier while no offer
    is outstanding (its answer was accepted), an answer carrier on a
    responder that holds no pending secret (the switch happened).

  The responder keeps only the newest offer it owes (section 6). This is
  the limit on answers the research draft left open.
- **GONE.** Today a GONE abandons only texts (`network/inbox.rs:493-510`).
  It must abandon a named carrier too, or a carrier whose key the peer no
  longer has would be sent until it is replaced. An abandoned offer stays
  outstanding in the state and is replaced after 24 hours; after an
  abandoned answer the responder keeps its secret, which the answer to the
  next offer replaces.
- **What costs nothing new.** A contact can make this device send one
  2048-byte answer per 2048-byte offer it sends, and encapsulate once: no
  more than it can already cause with texts, each of which is decrypted,
  stored and answered with a receipt.
- A carrier is never sent on a session that has not received (an offer is
  not due there) and so never on a session the floor design holds back. A
  reset or a conflict resolution abandons every pending message of the
  session, carriers included (`network/chat.rs:1474-1475`). *(Note
  2026-12-20, read at `main` `39f3357`: the abandon pass is now at
  `network/chat.rs:1640-1642`; a conflict resolution that finds this
  device's session already confirmed abandons nothing and keeps it, section
  9.)*
- A contact that is offline for a long time finds one offer per day in its
  mailbox when it returns. It accepts each (they are ratchet messages),
  keeps only the newest as owed (rule B) and answers once.

### 8.4 The clock

The two time rules (7 days, 24 hours) read this device's wall clock and
compare the distance between two readings in either direction, as the signed
prekey's rotation does (`prekeys.rs:452-457`; `docs/NET-MESSAGING.md`
section 8, "Clocks"). A steady offset changes nothing. A step of the clock
forward makes an offer due earlier, never later. A step back can delay
it: the distance to the stored time is counted, so after 6 of the 7 days a
step back of 7 days leaves a distance of 1 day, and the offer comes after
8 more days instead of 1 (the 24-hour rule likewise); a step back as large
as twice the period or more makes it due at once. (Corrected in the code
PR of step 4: this sentence said a step in either direction only made an
offer earlier.) A clock that stands still stops the time rules, and the
50-message rule does not depend on it. An offer that comes early after a step of the clock costs
two carriers; one that replaces an outstanding offer early also makes the
answer already on its way useless, so that rekey takes at least one more
round trip, and it counts towards the overdue rule of 8.5. Rule A and the
single pending carrier still hold. The stored time is the initiator's own;
the responder stores none.

### 8.5 A rekey that does not happen

Whoever can drop or hold back envelopes can keep a rekey from completing
while texts flow (section 1). Carriers are 2048-byte envelopes in a rhythm:
one from the initiator, then a 256-byte receipt and a 2048-byte answer from
the responder. A relay that drops them, or that holds every answer back for
longer than 24 hours so that it arrives after its offer was replaced, stops
the rekey for as long as it keeps that up. Nothing in the protocol can
prevent this without putting the offer and the answer into every message
(section 16). What the design does is make it visible:

- The initiator counts the offers it made since an answer was last accepted,
  and notes whether a message of the peer was accepted since the last of
  them (section 7): making an offer adds one to the count and clears the
  note; any accepted message of the peer sets the note; an accepted answer
  sets the count to zero.
- **The rekey is overdue** when three or more offers in a row stayed without
  an accepted answer and the peer was heard after the last of them: the
  offers have gone unanswered for two days by this device's clock, and the
  peer is there. An accepted answer ends it.
- **The rekey is stalled** (`DoubleRatchet::rekey_stalled`) when an offer has
  been due by this device's clock for a day (`REKEY_STALLED_AFTER_SECS`) and
  was not made, and the peer was heard since the last one: two days after an
  offer that is outstanding, eight days after the last offer or the
  session's start if none is. The count above misses this case. A round
  makes offers after it read its mailbox, and makes an outstanding one again
  only if it read to the end (section 8.3); so a relay that breaks every
  round, or answers slowly enough to cut every one short, would hold the
  count at zero or one.
- The network layer sets a note in the contact's conversation at the end of a
  round (`crates/mobile-ffi/src/network/chat.rs`, `sync_conversations`).
  Set by the count (the rekey is overdue, or was as the round made the offer
  again, which clears "heard"), the note stays until an answer is accepted
  or the session is another, or another note of the conversation is written
  over it; then it comes back once the peer is heard. Set because the rekey
  is stalled, only in a round that accepted a new message (of any contact),
  it stays until the offer due is made or answered. The making of the offer
  drops it, in whatever kind of round, before a later offer could make it
  pass for one set by the count (tracker R-96). Its wording is the code PR's. The remedy is the user's, as for
  every session: a reset starts the session again from a fresh first
  contact, whose own ML-KEM secret a relay cannot remove without stopping
  the session. That secret is new to a thief only if the ML-KEM prekey it
  was encapsulated to was not among the stolen data: the prekey is the
  contact's when this device resets, and this device's own, until it
  rotates, when the contact does (version-2 design, section 6).
- What it misses. A relay that also holds back the peer's other messages
  looks like a peer that is offline, and nothing is flagged. A relay that
  only slows the rekey down is not flagged either: one that delays every
  answer by a little less than 24 hours, or drops the answers to two offers
  and passes the third before any other message of the peer, makes each
  rekey take one to three days where the schedule asked for 50 messages,
  and the count never reaches three with the peer heard. Nor is one that
  passes the offer and its answer and then drops everything the initiator
  sends: the secret is held and not mixed in, and no new offer is due (rule
  A). What shows then is only that texts stay undelivered, the initiator's
  and, since her receipts are dropped too, the peer's. And an offer due by the message count alone, never made, is
  flagged only by the clock, on the eighth day. A relay that breaks rounds
  until just before each of these limits, drops two offers and passes the
  answer to the third ahead of any other message can so slow a rekey to
  about twelve days with no note.
- False alarms. A peer that was offline for two days and returns is flagged
  from its first message until its answer arrives, which is normally the
  next round; if it goes away again without reading its mailbox, until it
  is back. A device that opens after two days or more, and whose round
  breaks or does not get through its mailbox, can show the note until a
  round does: that one reads the answer waiting there, or makes the offer.
  A device that cannot reach the relay, or whose relay fails before the
  mailbox is read, sets no note for that.
  Steps of the clock can make three offers within minutes
  (8.4). And an old message of the peer that arrives late, or is read from
  a stored skipped key, counts as the peer being heard.
- Only the initiator can know: the responder cannot tell an offer that was
  dropped from one that was never made.

INFERRED: this part is in no model and was added after the first review.

## 9. Loss, reordering, replay, forgery

| Event | Result |
|---|---|
| A carrier is delayed or arrives after later messages | Nothing depends on its position: the control block is applied whenever its message is accepted, also from a stored skipped key. |
| A carrier is lost on the way | It is sent again until its receipt, or until it is replaced or no longer needed (8.3). |
| A relay drops every carrier, or holds answers back for more than 24 hours | No rekey while it lasts. The initiator offers again every 24 hours, each offer replacing the last, in a round that read its mailbox to the end (`crates/mobile-ffi/src/network/rekey.rs:84`); once three offers in a row are unanswered and a message of the peer was accepted after the last of them, the rekey is overdue and the conversation shows a note, as it does when the peer is heard and an offer due for a day is not made, because no round reads to the end or every round breaks (8.5; `crates/core-crypto/src/ratchet/rekey.rs`, `rekey_overdue` and `rekey_stalled`). |
| A carrier can never be read (its key is gone at the peer) | GONE names it and it is abandoned (8.3); the offer is replaced after 24 hours. |
| A carrier arrives twice | A duplicate by message id, before any decryption; it is answered with a receipt, at most one a minute (less often by the waits of `docs/NET-MESSAGING.md` section 5), and nothing else. |
| An older offer arrives after a newer one was answered or is owed | Ignored (rule B). |
| An answer to a replaced offer arrives | Ignored: not the outstanding id. |
| The initiator's new chain arrives while the responder holds a secret the initiator has not used | The first attempt fails, the second succeeds, the secret stays (rule C). |
| A forged header or body | Every attempt fails; the state is put back. While a secret is pending, a forged message under a new ratchet key costs the responder two attempts instead of one, each a DH ratchet step and the skips its header asks for, at most `MAX_SKIP` (1,000) positions in each chain for `decrypt`: a longer skip of the chain being left (`pn`) is refused before the DH step, and one of the new chain (`n`) before any of its message keys is derived (`crates/core-crypto/src/ratchet.rs:416`, `:418-422`, `:543`); a far header gets the far try of the next row. |
| A message far ahead in its chain (R-14), while a secret is pending | The far try may run twice, once per attempt: up to twice the cost `docs/NET-MESSAGING.md` section 8 gives ("Free far skips"), within the same limits of one far try per session and four per round. The skip to the end of the chain being left is the same in both attempts and may be shared by an implementation. |
| A crash between the answer and the switch | The secret was committed with the message that carried it. |
| A reset, a restart by the contact, a conflict resolution | The session and all of its rekey state are replaced; the new session starts at `pq_epoch` 0, and its pending carriers go with its outbox. A conflict resolution that finds this device's session already confirmed by the peer keeps it, with its rekey state (`crates/mobile-ffi/src/network/chat.rs:1177-1181`). |

*(Note 2026-12-20, read at `main` `39f3357`: the references in the rows
above and these tests were added.)* Tests of the network layer
(`crates/mobile-ffi/src/tests/rekey.rs`): a carrier the relay loses is sent
again until it is replaced or abandoned,
`the_newest_offer_replaces_the_pending_one_and_gone_abandons_an_offer_carrier`,
and one kept until it is no longer needed,
`a_carrier_the_state_no_longer_needs_leaves_the_outbox_without_a_receipt`;
offers again and the overdue note,
`the_newest_offer_replaces_the_pending_one_and_gone_abandons_an_offer_carrier`,
`an_outstanding_offer_is_not_made_again_in_a_round_cut_short` and
`three_unanswered_offers_with_the_peer_heard_set_the_note_and_an_answer_clears_it`;
GONE, the same offer test and `gone_abandons_an_answer_carrier_and_nothing_else`;
a carrier twice, `a_repeated_carrier_draws_at_most_one_receipt_a_minute`
and `an_offer_an_answer_and_the_switch_run_by_rounds_alone`;
a crash, `a_death_right_after_a_carrier_is_committed_loses_nothing`; a reset
and a restart, `a_reset_gives_up_a_pending_carrier_and_the_new_session_starts_at_epoch_0`
and `a_restart_by_the_contact_gives_up_a_pending_carrier`. The initiator's
new chain: every rekey these tests complete passes through it, and the
test on a carrier no longer needed shows the secret kept (`:408-412`). The
rows on an older offer, an answer to a replaced offer, a forgery and a far
message have no test of the network layer; the durable layer's are in
`crates/core-protocol/src/messaging/tests/rekey.rs`
(`late_repeated_and_overtaken_carriers`,
`a_forged_message_changes_nothing_also_while_a_secret_is_pending`,
`a_far_message_is_read_while_a_secret_is_pending`, which runs both
attempts, and `a_new_session_with_the_peer_starts_at_epoch_zero`), the
ratchet's in `crates/core-crypto/src/ratchet/rekey_tests.rs`
(`an_older_offer_is_ignored`, `an_answer_to_a_replaced_offer_is_ignored`,
`a_failed_decrypt_leaves_the_rekey_state_as_it_was`,
`a_far_message_of_the_mixed_chain_is_read_with_the_mixing_step`).

**Replay of a session's first messages.** The formal analysis of Apple's PQ3
by Linker, Sasse and Basin is quoted as saying that PQ3 "cannot provide
injective agreement for session-start messages", because "pre-keys can be
reused for session starts", and that Apple's session handling addresses the
case (section 13; NOT_VERIFIED by the Builder). Here:

- A responder session is made only together with its first message, in one
  transaction that takes the one-time prekey the handshake names out of the
  prekey record and replaces it (`crates/mobile-ffi/src/responder.rs:189-215`).
  A version-2 handshake always names one, and it must be the one held
  (`responder.rs:18-38`); version 3 keeps this. A handshake and first
  message replayed later name a one-time prekey that is gone and are
  refused. Tests: `replaying_an_accepted_handshake_is_rejected_and_changes_nothing`,
  `a_replayed_handshake_does_not_disturb_an_established_session`,
  `a_replayed_handshake_older_than_the_session_never_replaces_it`
  (`crates/mobile-ffi/src/tests/`).
- When this device's own session is confirmed, its one-time prekey is
  replaced, so a handshake it never accepted, built from an earlier bundle,
  can no longer be answered. Nothing is replaced when no prekey record is
  held, it cannot be decrypted or parsed, or it holds no one-time prekey
  (another error of the store is returned); the previous signed pair goes
  with the replaced prekey (`responder.rs:282-327`, the exceptions at
  `:312-322`; `prekeys.rs:305-308`). *(Note 2026-12-20, read at `main`
  `39f3357`: was `responder.rs:233-278`, without the exceptions.)*
- Inside a session a replayed message is a duplicate by its id
  (`messaging.rs:690-695`), and its key was used.
- What stays is what `docs/NET-MESSAGING.md` section 8 already records
  ("Protection against a replayed conflict", the residual of tracker R-13):
  a genuine handshake and first message this device never accepted and can
  still answer raise a conflict when replayed.
- The ML-KEM prekey of the first contact is reusable (version-2 design,
  section 6); protection against replay rests on the classical one-time
  prekey, which is mandatory. The version-2 ProVerif models did not model
  reuse or replay (`pq-handshake-v2-proverif/README.md`), so this is read
  from the code and its tests, not proved.

SOURCE_VERIFIED for the lines cited; that no path accepts a replayed first
message is INFERRED from them and from the named tests, which were not run
again for this document.

## 10. Introducing version 3: a hard switch (owner's decision Р69 а)

A version-3 build speaks only version 3. Both phones update; at its first
start each device retires every session once, and the sessions are made
again under version 3. This is how version 2 was introduced (version-2
design, section 7).

- It reuses the gate and the one-time migration of
  `crates/mobile-ffi/src/switch.rs` with a marker of its own, the namespace
  table extended, and the prekey record made again (its signature covers a
  version-2 object). Version-2 parsing and derivation are removed.
- The migration needs the answers the version-2 switch needed: texts not
  delivered at the update are given up and shown as not delivered (Р57 а);
  the device with the greater identity key starts the first session
  (Р58 а); the other device's wait ends a day after it sees the contact
  updated (Р63 б, Р64 б). This design assumes the same answers. They are
  the owner's decisions for version 2, not yet for version 3: the owner is
  asked before the switch PR (step 4 of section 15).
- Cost: what the version-2 switch cost: texts in flight at the update are
  lost, messages of the contact not yet fetched cannot be read, both phones
  must update before they can talk, and each contact's chat shows a notice
  once.
- It is possible only while the owner is the only user (the stop condition
  of the version-2 design, section 8). By the plan of Т2 а version 3 is
  expected to be the last version that can come this way.
- Weak point, known when it was chosen: the floor and the hold (Р66 б)
  guard nothing in this build either, since it has one version; their
  two-version behaviour is tested only with a made-up second version.
- The session record's version byte (section 7) is always 3.

Not taken (Р69 б): two live versions, a version-3 build still starting at
version 2 with a contact whose signed bundle is of version 2, under the
floor and the hold. It would have lost nothing at the update and exercised
the floor for real, but it keeps the whole version-2 path in the build,
leaves a version-2 phone unable to start a session with a version-3 phone,
and needs a further mechanism, not designed, that replaces a version-2
session once the contact is known to run version 3 (a session never changes
version: Rule S).

Not part of this design: payload types for "delete for everyone" and for
disappearing messages. Each needs both phones updated, as version 3 does;
whether they go into the same update is a separate question to the owner
(the owner's order of 2026-12-08).

## 11. What the relay sees, and what it costs

- Per rekey: one 2048-byte message from the initiator and one from the
  responder, and a 256-byte receipt for each, which it can share with other
  messages read in the same round.
- A carrier's envelope is as long as that of a text of 904 to 1,927 bytes.
  The clear part of a message is unchanged.
- The rhythm shows, and with it the carriers: a 2048-byte message from the
  initiator, then a receipt and a 2048-byte message from the responder,
  about every 50 messages or every week. The relay already counts
  envelopes, and it already knows which of the two started the session (it
  carried the handshake). What it can do with this is in 8.5.
- Timing: while a secret is pending, the responder's first message of a new
  chain of the initiator costs a second attempt when the chain is an
  ordinary one: a whole DH ratchet step, the skips of its header and one
  failed authentication more. Whoever can time a round may see that; it
  shows nothing the sizes do not.
- Traffic: about 4.6 KB per rekey. In a conversation of short texts (256
  bytes each, with a 256-byte receipt) a rekey every 25 texts adds about a
  third to the bytes; with longer texts, less. INFERRED: arithmetic.
- ML-KEM-1024 on the phone: one key generation and one decapsulation on the
  initiator, one encapsulation on the responder, per rekey. NOT_VERIFIED on
  a phone (time, battery).

## 12. Models, and what they show

The research chat wrote and ran two kinds of model for the second edition of
its draft (2026-12-08). Both are in `pq-rekey-v3-models/`, unchanged.

**ProVerif 2.05** (`gen.py` and ten `.pv` files; results in `RESULTS.txt`):
two rekeys in a row, no confirmation tag and no counter on the wire, the
responder trying the mixing step and falling back. The KEM is weak on
purpose (the secret does not depend on the public key). Not run by the
Builder when this document was written. Run again on 2026-12-15 with
ProVerif 2.05 built in the build sandbox: all ten files finished and every
`RESULT` line equals the recorded one, so the results below are also the
Builder's RUNTIME_VERIFIED (`pq-rekey-v3-models/README.md`, "Re-run").

| Setting | Result reported |
|---|---|
| no theft, active adversary, quantum computer later (`a1`, `a4` with any number of responder runs) | all four test messages secret |
| no theft, active adversary (`a2`, `a3`) | if the responder switched to a secret and a root key, the initiator switched to the same; if the initiator switched, the responder answered that offer id with that secret; the responder's fallback branch is not reached; the second switch is reached |
| root key stolen before the offer, passive, quantum later (`t1`) | all four secret |
| the same without the KEM secret in the root step (`t1c`) | none proved (expected control) |
| root key and the first seed stolen (`t2`); root key and the first pending secret stolen (`t3`) | messages after the first rekey not proved, after the second secret |
| root key stolen after the first switch (`t4`) | after the first switch exposed, after the second secret |
| root key stolen, active adversary (`t5`) | all exposed (expected: the limit of any scheme) |

Limits of these queries, read from `gen.py`: the agreement queries are
correspondences without injectivity; in the second one the encapsulation key
is not tied to the initiator's own; and in the models the initiator always
switches at its first message after the answer and the fallback branch ends
the run, so the case the fallback exists for (an ordinary chain of the
initiator while the responder holds an unused secret, and the conversation
going on) is not in them. That case is what the sketch exercises.

**Executable sketch** (`sim_v3.py`, Python, toy primitives): a Double
Ratchet with skipped keys and commit-on-success, the rules of section 6 with
small thresholds, and a network that delivers in random order, delivers
again, drops for good and forges. It asserts that a genuine message never
fails on first delivery and never decrypts twice, that a failed decrypt or a
forgery leaves the state identical, and that both sides end with the same
`pq_epoch`. Run again by the Builder on 2026-12-10 (Python 3, the file as
copied), RUNTIME_VERIFIED:

```text
runs 300: {'sent': 67486, 'delivered': 65511, 'dup': 22924, 'lost': 1975, 'forged': 9946, 'offers': 3586, 'answers': 3216, 'epoch': 2581}; runs with no switch at all: 0
runs 1500: {'sent': 338719, 'delivered': 328903, 'dup': 115505, 'lost': 9816, 'forged': 49741, 'offers': 17988, 'answers': 16096, 'epoch': 12848}; runs with no switch at all: 0
MUT=reoffer, MUT=nofallback: AssertionError at seed 1;  MUT=stale: AssertionError at seed 8   (30 seeds each)
```

The sketch offers by message count only, and again after 40 ticks. A variant
with this design's schedule (`sim_v3_schedule_variant.py`, the Builder's:
an outstanding offer is made again after `RE` ticks whatever the count, and
with `WEEK` set a first offer is also due after that many ticks and one
message; its clock never steps, so the reading in both directions is
written there but not exercised) was run with 300 seeds each,
RUNTIME_VERIFIED:

```text
RE=40 WEEK=0   (the sketch's own behaviour)   'offers': 3586,  'answers': 3216,  'epoch': 2581; runs with no switch at all: 0
RE=40 WEEK=25                                 'offers': 4225,  'answers': 3850,  'epoch': 3161; runs with no switch at all: 0
RE=3  WEEK=0                                  'offers': 17183, 'answers': 8049,  'epoch': 1796; runs with no switch at all: 0
RE=1  WEEK=0                                  'offers': 23886, 'answers': 8897,  'epoch': 1694; runs with no switch at all: 0
RE=1  WEEK=5                                  'offers': 26305, 'answers': 10005, 'epoch': 1944; runs with no switch at all: 0
```

No assertion failed in any of them. Offers repeated much faster than
answers can arrive make fewer rekeys complete, not wrong ones. Each of the
three mutations breaks the variant too, so each rule is shown necessary
under this design's schedule as well (300 seeds, `RE=40 WEEK=0` unless
said; RUNTIME_VERIFIED):

```text
MUT=reoffer                AssertionError: seed 1
MUT=reoffer  RE=1 WEEK=5   AssertionError: seed 1
MUT=nofallback             AssertionError: seed 1
MUT=stale                  AssertionError: seed 8
```

By their reports, the first fresh-context reviewer ran the 300-seed line
and the mutations with the same output, the second the first and the last
line of the table above, and the Arcium 2 review the sketch's lines and its
mutations at 300 seeds (the same first failing seeds).

What neither shows is in section 14.

## 13. Departures and comparisons

**From the research draft (second edition).** The key schedule and the three
rules are the draft's, and the wire of the control block but for the values
of its type byte. This design adds or decides:

1. The version and suite bytes and the labels of the first contact (4.1),
   which the draft left open; control type values outside the payload type
   bytes (4.2).
2. The carrier's payload type and its acknowledgement, the single pending
   carrier that the newest replaces, and GONE for carriers (4.3, 8.3): the
   draft's open points on limiting answers and on a carrier that cannot be
   delivered.
3. The clock: one stored time, the initiator's, set when an offer is made;
   the 7-day rule counts from the last offer, not from the last switch, so
   that decrypt needs no clock (6, 8.4).
4. A malformed control block: the message is accepted with an empty payload
   (4.2); the draft returned the payload, which cannot be located when the
   block's length is unknown.
5. Far skips while a secret is pending: allowed, at up to twice the cost
   (9).
6. No confirmation tag, as in the second edition. Without it, if the two
   sides ever computed different secrets (a fault in the code, not an
   attack: the block is authenticated), the initiator's direction would stop
   after the switch until the session is reset by the user. With a tag the
   initiator would drop such an answer and the session would go on without
   the rekey; that would now show as an overdue rekey (8.5). The models hold
   without the tag. A choice for the reviewer; adding it costs 32 bytes in
   the answer and one comparison.
7. The session's version byte (7), as the floor design asks; `th` naming
   the version, the suite and the two identity keys (5.1, Р70 а), where the
   draft's `th` had the offer id, the key and the ciphertext.
8. The size rule checked on the envelope (4.3).
9. The overdue rekey and its note (8.5).

**With Apple's PQ3**, as the owner's research assistant quoted it on
2026-12-09 and 2026-12-10 from Apple's post of 2024-02-21, D. Stebila's
analysis (ePrint 2024/357) and the analysis by F. Linker, R. Sasse and D.
Basin (ePrint 2024/1395; USENIX Security 2025). NOT_VERIFIED by the Builder:
a fetch of `security.apple.com` and `eprint.iacr.org` on 2026-12-10 failed
(both are outside the sandbox's network policy), and no change of that
policy was asked for. This design does not claim to equal PQ3 and was not
derived from it.

| PQ3, as quoted | Here |
|---|---|
| a rekey about every 50 messages and at least every 7 days, by the sender's own rule | the same numbers, the initiator's own rule (Т4 а) |
| ML-KEM-768 for the rekey, 1024 for the first contact | 1024 for both (Т3 а): the carrier is 2048 bytes either way |
| the side that becomes the sender when the conversation changes direction may send a new KEM key: either side | only the session's initiator |
| a round without a KEM secret mixes an empty string, one form of derivation | two derivations with different labels; the ordinary step is byte for byte today's |
| encrypted delivery receipts let devices complete the ratchet without a reply | carriers are sent by the rounds without a text and are answered with receipts; the switch itself waits for the next exchange (5) |
| lost or reordered rekey messages, limits on forced rekeys, the clock: not described | sections 6, 8.3, 8.4, 8.5 and 9 |
| no injective agreement for a session's first messages (reused prekeys) | section 9, "Replay of a session's first messages" |

The first pack listed eleven points for a builder. Nine are covered above as
it advised (bounds that can change without a format change; the two halves;
the key and the ciphertext authenticated and, more than it asked, in the
derivation: 5.1; one outstanding key matched by its id; one answer per offer
and a limit on offers; no downgrade, through the floor design; replay of
first messages; FIPS 203 and its final vectors, by the owner's rule of
2026-12-07 for version 2; the parameter set). Two are met differently. The
clock: the pack advised a monotonic counter beside a stored time; here it is
the wall clock read in both directions, as for the signed prekey (8.4), so
that a jump makes a rekey come earlier and not later. Completing a rekey
through delivery receipts when the peer is silent: the row above.

## 14. What this design does not establish

- **That it is secure.** It has no proof. The ProVerif results hold in a
  symbolic model with perfect primitives, without chains, skipped keys,
  counters or far skips, for one session, and as correspondences without
  injectivity. The sketch has chains, skipped keys and counters, but toy
  primitives, small thresholds, no far skip, no eviction of skipped keys, no
  crash, no store and one session. Together they cover the logic of the
  rules, not the algorithms, the libraries or code that does not exist.
- **The ProVerif models were not run for this document**; their results
  were the research chat's. They were run again on 2026-12-15, and every
  `RESULT` line came out as recorded (`pq-rekey-v3-models/README.md`,
  "Re-run"). They model the switch at the step the answer arrives in,
  where the code can only switch at the next step (section 5), and they
  do not contain the case the responder's fallback exists for (section
  12); the sketch models both.
- **The parts this design adds to the draft are in no model**: the carrier's
  acknowledgement and replacement, the clock, the handling of malformed
  blocks, the size rule on the envelope, the overdue rekey, the version
  bytes, the wider `th`. The schedule's two time rules did not break the
  sketch's
  assertions in a variant (section 12); that nothing here can stall a rekey
  for good between honest devices on an honest relay is INFERRED.
- **A rekey against a relay that drops or delays its messages: none**
  (sections 1 and 8.5). The note on the initiator's device shows it in the
  case 8.5 describes and in no other: not a relay that only slows rekeys
  down to days, and not one that holds back everything of the peer. The
  note can also be wrong (8.5).
- **A store put back to an older record.** As for every session, the two
  devices then no longer agree (the note at the top of
  `core-protocol/src/checkpoint.rs`); what it does to the rekey state was
  not analysed, beyond that offers with an id the peer already answered are
  ignored until the id passes it.
- **Healing against an active holder of stolen state: none**, as for the
  X25519 ratchet. Nor by a rekey whose seed or pending secret was in the
  stolen state.
- **How long a theft stays open.** Until the switch of a rekey offered
  after it: up to the schedule's period, plus the next exchange, plus one
  more period if a seed or a secret was stolen with the state. In a
  conversation that goes silent, until it speaks again. Against a relay that
  blocks the rekey, until the session is reset, and then only if the prekey
  the reset uses was not stolen too (8.5).
- **Post-quantum authentication: none** (version-2 design, section 9).
- **Metadata.** The rhythm of rekeys is visible (section 11).
- **The `ml-kem` crate** (0.3.4) has had no independent audit (version-2
  design, section 9). Speed and constant-time behaviour on a phone:
  NOT_VERIFIED.
- **Two live versions**: not designed (section 10). The first version that
  has to live beside version 3 needs its own design for it.
- **What the papers and reviews say** that sections 5.1, 9 and 13 quote:
  taken from the research assistant's packs, not read by the Builder.

## 15. Order of work

Each step is its own PR. Every code step changes cryptography or protocol:
the full ladder of `CLAUDE.md`, an Arcium 2 review and the owner's word
each. `main` works after each step and is never weaker than before it.

1. This design (docs only), its reviews, Arcium 2 on the owner's word.
2. The floor and the hold (`docs/PQ-VERSION-FLOOR-DESIGN.md`, Р66 б), on the
   version-2 build (PROTOCOL, DURABLE_STATE).
3. `core-crypto`: the version-3 bytes and labels of the first contact with
   golden vectors; the control prefix, the rekey state and
   `RATCHET_STATE_V3`, the mixing step and the trial, `encrypt_offer` and
   `encrypt_answer`, with known-answer vectors for `th` and the mixing
   step. Version 2 stays what the application uses; nothing calls the new
   code yet (CRYPTO). ML-KEM test vectors only from NIST ACVP and
   Wycheproof (owner's rule of 2026-12-07).
4. The switch, in one PR so that no build speaks half of each version: the
   staging wrappers and `Messenger` entries, the session's version byte,
   the bundle and handshake of version 3, the gate and the migration, the
   carrier in the network layer (payload type 9, the schedule, the single
   pending carrier, GONE, the overdue note), the size rule on the envelope;
   version 2 is removed (PROTOCOL, DURABLE_STATE, NETWORK). Before it, the
   owner's answers for the migration (section 10).
5. `docs/NET-MESSAGING.md` and the findings tracker (R-41), after the code,
   as their own PRs.

Each code PR names the command and the output that mean "done".

**Tests the code PRs must show** (each fails before the change or under a
mutation):

- two ratchets, an offer, an answer and a switch: both sides hold the same
  root key and `pq_epoch` 1, and the next message decrypts; the same for a
  second rekey;
- every row of section 9, on real ratchets and through the durable layer;
- a port of the sketch's network to the real ratchet with random loss,
  reordering, repeats and forgeries, with the sketch's assertions;
- a theft before an offer: keys computed from the stolen state and every
  X25519 secret do not open a message after the switch (the test holds the
  secrets a quantum adversary would compute);
- a failed decrypt, forged or not, leaves every rekey field as it was;
- the seed is gone after decapsulation and after a new offer; `SS` is gone
  after the switch and after a newer answer;
- each side computes `th` from its own values: an answer whose block names
  another encapsulation key than the one offered still gives the initiator
  the transcript of its own key, and so no switch the responder can follow;
- `th`: a change of the version byte, the suite byte, either identity key,
  the offer id, the key type byte, the encapsulation key or the ciphertext
  gives another root key, one test per field; associated data of another
  length than 64 bytes is refused in the calls that compute `th`, and a
  call that does not compute it is unchanged;
- a crash and an unknown commit outcome at each of offer, answer and switch;
- records: every structural rule of section 7; a version-2 record is not
  processed as version 3;
- malformed and not-applicable control blocks (4.2), one test each; a
  payload type byte is never taken for a control type, nor the reverse;
- the carrier: its size, its receipt, a duplicate, GONE, the newest
  replacing the pending one, a carrier taken out when the state no longer
  needs it, no carrier on a session that has not received;
- the schedule at 49 and 50 messages, at 7 days in both directions of the
  clock, and the 24-hour rule;
- the overdue rekey: not after two unanswered offers, not while the peer is
  silent, set after three with the peer heard, cleared by an accepted
  answer;
- an envelope that is not one of the eight sizes is dropped before
  decryption; an inbox record a version-2 build stored is still read; a
  record that enters the inbox through the exported `receive_message`,
  without an envelope, is handled as section 4.3 says (both ways in are
  tested: through an envelope and through `receive_message`);
- the version bytes: a bundle, a handshake and a first message of version 2
  make no version-3 session, and the reverse; one test per label.

**Mutations each must catch:** drop `SS` from the mixing step; drop `th` or
`pq_epoch` from `info`; drop any one field of `th`; swap the two identity
keys in `th`; mix on the wrong chain on either side; let the
responder skip the second attempt, or the first; let the initiator offer
while it holds a secret; let the responder answer an older offer; accept an
answer to an offer that is not outstanding; keep the seed after
decapsulation; keep `SS` after the switch; let a failed decrypt keep a
raised `pq_epoch` or a wiped secret; accept an encapsulation key without the
FIPS 203 check; accept a wrong `key_type`; apply a control block of the
wrong role; build `th` from the key named on the wire instead of the own
one; keep an earlier carrier pending beside a newer one; leave a carrier in
the outbox after a GONE names it; make the 7-day rule one-directional; flag
a rekey overdue while the peer is silent; accept an envelope of another
size; process a version-2 session with the version-3 rules.

## 16. Open points

For the owner: nothing in this design is open (Р69 а and Р70 а were given
on 2026-12-10). Before the switch PR the owner is asked for the migration's
answers (section 10); whether "delete for everyone" and disappearing
messages go into the same update is a separate question (section 10).

For the reviewer:

1. Accepting a message whose control block is malformed, with an empty
   payload, instead of refusing it (4.2).
2. No confirmation tag (13, point 6).
3. Trial decryption instead of a counter in the clear header (5; the
   research draft's first edition had the counter).
4. The suite byte and the labels of the first contact changing with the
   version byte (4.1).
5. Counting every ratchet message towards the 50, and the 7-day rule
   counting from the last offer, with two rekeys back to back after one
   that took longer than 7 days (6).
6. The single pending carrier that the newest replaces, as the only limit
   on answers (8.3).
7. A rekey a relay can block (8.5). Two stronger answers were not taken.
   Putting the offer and the answer into every message until they are
   acknowledged would leave a relay nothing to drop but the conversation
   itself; it makes every message of that time 2 KB or more, needs the
   responder to keep its ciphertext and send it again, and is in no model.
   Holding texts back while a rekey is overdue would turn a weaker session
   into a stopped one, as the hold of the floor design does for a lower
   version; a fault in the rekey would then stop a conversation. The design
   shows a note and leaves the reset to the user.
