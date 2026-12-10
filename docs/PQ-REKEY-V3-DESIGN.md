# Post-quantum rekey inside the ratchet, version 3: design

**Status: design only. Nothing here is implemented.** Written against `main`
`409d89b`; every `path:line` below was read at that commit. It is the
"version 3" that `docs/PQ-HANDSHAKE-V2-DESIGN.md` (section 9) and
`docs/PQ-VERSION-FLOOR-DESIGN.md` (sections 9 and 10) leave open.

It records the owner's decisions of 2026-12-08 and turns them into a design
that can be reviewed before any code is written:

- **Т1 б.** From time to time a fresh ML-KEM secret is mixed into the
  ratchet's root key ("rekey"), so that a conversation whose keys were
  stolen once becomes secret again, also against an adversary who later has
  a quantum computer.
- **Т2 а.** After the switch to version 2 and the per-contact floor, before
  the first installation by anyone other than the owner.
- **Т3 а.** ML-KEM-1024, as in the first contact.
- **Т4 а.** Every 50 messages or every 7 days, whichever comes first.
- **Т6 а.** No sites are opened to check figures about other protocols.
- **Р66 б** (2026-12-09). The code of the floor design is the first code PR
  of this work.
- **Т5 is open**: how devices move from version 2 to version 3 (section
  10). Sections 1 to 9 do not depend on it.

Inputs: the research chat's draft, second edition (2026-12-08, against
`main` `6fd7e5c`), with its ProVerif models and its executable sketch, copied
unchanged into `pq-rekey-v3-models/`; the reference pack of the owner's
research assistant on Apple's PQ3 (2026-12-09; section 13). Reviews so far:
none of this text.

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
- healing by a rekey whose own unused secret was stolen with the state: the
  next one heals;
- post-quantum authentication;
- anything about metadata.

## 2. Today (version 2), in the terms this design changes

| Fact | Where | Label |
|---|---|---|
| Root step: `HKDF-SHA256(salt = rk, ikm = dh_out, info = "DoubleRatchet/RootKDF/v1")`, 64 bytes of output split into the new root key and a chain key. A DH ratchet step makes two: the receiving chain, then, with a new key pair, the sending chain. Both are made before the message that caused the step is decrypted. | `crates/core-crypto/src/ratchet.rs:639-650`, `:541-561`, `:374-384` | SOURCE_VERIFIED |
| The header is `dh(32) ‖ pn(4) ‖ n(4)`, clear, and is the AEAD's associated data after the 64-byte session AD. | `ratchet.rs:137-162`, `:68`, `:364`, `:707-712` | SOURCE_VERIFIED |
| Decrypt keeps a state change only if the message authenticates: every field is copied first and put back on any error. | `ratchet.rs:337-355`, `:462-490`, `:617-628` | SOURCE_VERIFIED |
| A stored skipped key is tried before anything else; skipped keys are held by (peer ratchet key, position). | `ratchet.rs:366-372` | SOURCE_VERIFIED |
| A far skip derives up to 100,000 chain keys per chain before the message authenticates. | `ratchet.rs:52`, `:307-314`, `:499-532` | SOURCE_VERIFIED |
| The ratchet does not know which side of the first contact it is, nor which version made it; a stored session records its role, not a version. | `ratchet.rs:169-183`; `crates/core-protocol/src/checkpoint.rs:16-26`, `:56-59` | SOURCE_VERIFIED |
| The ratchet record is `RATCHET_STATE_V2`, at most 137,335 bytes. | `crates/core-crypto/src/ratchet/checkpoint.rs:107`, `:130-131`, `:557` | SOURCE_VERIFIED |
| A staged transition runs one operation on a copy of the ratchet, encodes the copy at once and keeps the output with it; the operation is fixed by the three public wrappers (encrypt, decrypt, far decrypt). The ratchet is never handed out. | `crates/core-protocol/src/durable.rs:870-908`, `:838-868` | SOURCE_VERIFIED |
| A commit writes that record, under the condition that the store still holds its predecessor, together with the side writes in one conditional write; only then is the copy installed and the output released. | `durable.rs:928-998` | SOURCE_VERIFIED |
| Send: stage the encryption, then the outbox record and the send-id record as side writes, then commit. Receive: a duplicate is recognised by message id before any decryption; then stage, an inbox record from the staged output, commit. | `crates/core-protocol/src/messaging.rs:608-634`, `:675-760`; `messaging/helpers.rs:29-45` | SOURCE_VERIFIED |
| The first message of a responder session goes through the same decrypt. | `durable.rs:1041-1047` | SOURCE_VERIFIED |
| `PAYLOAD_V2` inside the AEAD: `type(1) ‖ len(2) ‖ content ‖ zero fill`, types 5 TEXT, 6 RECEIPT, 7 OPEN, 8 GONE; the fill makes the envelope one of eight sizes from 256 to 32,768 bytes; a message costs 117 bytes besides its payload, and the payload's own header 3. | `crates/mobile-ffi/src/network/wire.rs:68-71`, `:85`, `:95-100`, `:267-295`, `:301-322` | SOURCE_VERIFIED |
| A text or an OPEN is answered with a receipt when it is accepted, and again when it arrives again; it stays in its sender's outbox, retransmitted, until that receipt. A receipt or a GONE leaves the outbox once the relay accepted it. A GONE abandons only texts. | `network/inbox.rs:460-519`, `:574-583`; `network/outbox.rs:203-210` | SOURCE_VERIFIED |
| ML-KEM-1024 through the `ml-kem` crate (0.3.4): a received encapsulation key is checked as FIPS 203 section 7.2 requires before it is used; a secret is kept as its 64-byte seed. | `crates/core-crypto/src/x3dh_v2.rs:27-28`, `:54`, `:112-125`, `:181-197`, `:206-209` | SOURCE_VERIFIED |
| The version and suite bytes are in the signed prekey object, in the transcript and in the root key's `info`. | `x3dh_v2.rs:268`, `:361`, `:595`; labels `:64-70` | SOURCE_VERIFIED |
| A build accepts exactly one (version, suite) pair, (2, 2). | `crates/mobile-ffi/src/handshake.rs:63-64` | SOURCE_VERIFIED |
| Times that matter across restarts are read from this device's wall clock as the distance between two readings, in either direction. | `crates/mobile-ffi/src/prekeys.rs:125`, `:452-457`; `docs/NET-MESSAGING.md` section 8, "Clocks" | SOURCE_VERIFIED |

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
travel inside the ciphertext. A lost or late offer or answer only delays the
switch.

## 4. Formats

All integers big-endian, all structures fixed width, as in version 2.

### 4.1 The first contact: version and suite bytes

- `protocol_version` = `0x03`.
- `cipher_suite` = `0x03`: X25519 · Ed25519 · ML-KEM-1024 (first contact and
  rekey) · XChaCha20-Poly1305 · HKDF-SHA256.

Version 3 needs its own version byte for three reasons. A device must know,
from authenticated data, that its contact understands the control block of
4.2: a version-2 build would discard every version-3 plaintext as an unknown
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
  version (`crates/mobile-ffi/src/handshake.rs:63-64`;
  `docs/NET-MESSAGING.md` section 6, "Reason 4, unsupported version").

### 4.2 The ratchet plaintext

The clear header (40 bytes) and the associated data do not change.

```text
RATCHET_PLAINTEXT_V3 (what the AEAD encrypts)
   0   1  ctl_type     0x00 none · 0x01 PQ_OFFER · 0x02 PQ_ANSWER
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

What `decrypt` does with a prefix it cannot use. The message authenticated,
so it came from the peer; in every case below its key is used and the state
advances, as for any accepted message:

- **Malformed**: an empty plaintext, a `ctl_type` other than 0, 1 or 2, or a
  plaintext shorter than the body of its type. Nothing of it is applied and
  an empty payload is returned, which the network layer discards as an
  unknown payload (`inbox.rs:511-517`). A plaintext of version 2 on a
  version-3 session ends here (its first byte is a payload type, 5 to 8).
- **Well-formed but not applicable**: a PQ_OFFER received by the initiator
  or a PQ_ANSWER received by the responder; a `key_type` other than `0x03`;
  an `ek` that fails the check of FIPS 203 section 7.2
  (`PqPublicKey::from_bytes`, `x3dh_v2.rs:181-197`); an `offer_id` the rules
  of section 6 do not accept. The control block is ignored and the payload
  is returned.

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
- The network layer computes a payload's fill before encryption
  (`wire.rs:267-295`), so it has to know the length of the prefix the
  encryption will add: 1, 1574 or 1573 bytes, a constant per kind of
  message. On receipt, a payload is well-formed only if the envelope it
  implies is one of the eight sizes: 118 bytes plus its length, or for
  REKEY the two carrier lengths above.
- A payload a version-2 build stored stays readable by the version-2 rule
  (117 bytes plus its length), if such records can remain after the move to
  version 3 (section 10: under a hard switch the inbox is kept). The two
  rules cannot both hold for one length, since no two of the sizes are one
  byte apart.

## 5. Key schedule

```text
th = SHA-256("arcium/pq-rekey-transcript/v3"(29) ‖ offer_id(4) ‖ 0x03 ‖ ek(1568) ‖ ct(1568))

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
- `th` puts the encapsulation key and the ciphertext into the derivation, so
  the new root key is bound to both whatever ML-KEM itself guarantees
  (the same reason as the transcript of the version-2 design, section 5).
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
build one that passes both attempts of the responder, the order of the
attempts is fixed, and the result would be a session the peer itself can no
longer follow; a third party cannot, since it knows neither key. Named
because trial decryption is where this class of problem lives.

## 6. Rules

The **initiator** is the side whose ratchet was made by `init_alice` (the
session's `SessionRole::Initiator`), the **responder** the other. The
ratchet state records which it is (section 7).

**An offer is due** when all of these hold:

1. the session has received from the peer (it has a receiving chain);
2. no pending secret is held (**rule 1**);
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
(**rule 2**) and above the one it still owes an answer to, it stores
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

**Rule 3** is the order of the responder's two attempts in section 5.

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
rules; the sketch's assertions (no genuine message fails, both sides end
with the same `pq_epoch`) held in every run, and the ProVerif models prove
agreement for two rekeys in a symbolic model (section 12).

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
replaced. The pending secret lives from the answer until the switch, or on
the responder until it answers a newer offer. Neither has a time limit of
its own: a side cannot drop a pending secret alone, because the other may
switch with it at any time, and the two clocks are not the same clock. In a
conversation with no texts, one offer and one answer are exchanged after 7
days, and the secret then waits on both devices for the next message.

**Counters do not wrap.** At `offer_id` or `pq_epoch` = 2^32 - 1 no further
offer is made.

**The numbers of Т4 а.** The count is of ratchet messages in both
directions, service messages included, because the ratchet cannot tell a
text from a receipt. In a conversation of texts and their receipts, 50 such
messages are about 25 texts: a rekey somewhat more often than "every 50
messages", never less often. The three thresholds (50 messages, 7 days, 24
hours) are constants of the initiator's own rule; changing them later
changes no format and needs no agreement with the peer.

## 7. State

`RATCHET_STATE_V3` is `RATCHET_STATE_V2` followed by:

| field | bytes | held by |
|---|---|---|
| role: initiator or responder | 1 | both |
| `pq_epoch` | 4 | both |
| pending `(offer_id, SS, th)`, optional | 4 + 32 + 32 | both |
| messages since the last switch | 4 | initiator |
| time of the last offer, or of the session's start (seconds) | 8 | initiator |
| last `offer_id` | 4 | initiator |
| outstanding seed, optional | 64 | initiator |
| last answered `offer_id` | 4 | responder |
| owed `(offer_id, ek)`, optional | 4 + 1568 | responder |

- The largest record grows by about 1.7 KB (a responder that owes an
  answer), to about 139 KB; `RATCHET_CHECKPOINT_MAX_LEN` and with it
  `SESSION_CHECKPOINT_MAX_LEN` follow. The exact layout, with presence
  flags as today, is the code PR's.
- Structural rules, checked on encode and decode like today's
  (`ratchet/checkpoint.rs`, "Accepted states"): an initiator's record has no
  owed entry, a responder's no seed; a seed and a pending secret are never
  both present; a seed's `offer_id` is the last one; an owed `offer_id` is
  above the last answered one; a pending `offer_id` is not above the last
  offered (initiator) or answered (responder) one; a state that has not
  received holds none of the optional fields.
- The seed and `SS` are wiping types like every other secret of the ratchet
  (`ratchet.rs:164-183`), are part of the copy decrypt makes and puts back,
  and are wiped where section 6 says.
- **The session says its version.** The session record gets one byte: the
  protocol version of the handshake that made it (the floor design, section
  2, "Where a session's version is kept"; Rule S). A version-3 build
  processes a session only by the rules of the version the record names. A
  record without the byte is a version-2 session.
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
- Two read-only questions for the layer above: whether an offer is due at
  `now`, and whether an answer is owed.

The schedule's thresholds live here with the state they read. Rule 1 and
rule 2 are enforced here and cannot be bypassed by a caller.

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
- A carrier's client id is in a reserved space (first byte `q`, refused to
  the exported `send_message` like the ids of `wire::client_id`) and is
  unique per carrier: `offer_id` starts again in the next session with the
  same contact, while send-id records are kept per contact and never
  deleted (`messaging.rs:800-804`; `network/inbox.rs:572-573`), so the id
  is made from the carrier's message id, after staging. OPEN solved the
  same problem with a tag of its handshake (`wire.rs:385-391`).

INFERRED: these are design statements read against the cited code; no code
exists.

### 8.3 The network layer (`mobile-ffi`)

- **When.** Once per round, after the round's messages were processed and
  before the outbox is published, for every session: if an offer is due or
  an answer is owed, and no earlier carrier of that session is still
  unacknowledged in its outbox, the carrier is committed. No user action is
  needed, only rounds.
- **One carrier in flight per session.** This is the limit on answers the
  research draft left open, and it also keeps offers from piling up. A
  carrier is the only message this device makes by itself and keeps
  retransmitting until a receipt: without the limit, a contact that sends
  offer after offer and never acknowledges an answer could fill the outbox
  with answers, and an initiator whose contact is offline for a month would
  add an offer a day. With it, at most one 2048-byte carrier per session is
  pending and retransmitted (with the usual waits, which grow to 5 minutes:
  `crates/mobile-ffi/src/network.rs:324`). The responder keeps only the
  newest offer it owes (section 6).
- **A carrier is an ordinary durable message**: committed with the state
  change, retransmitted with the usual waits, recognised as a duplicate by
  its id, and it leaves the outbox on the peer's receipt. The receiver
  answers a REKEY payload as it answers OPEN (`inbox.rs:472-478`): a receipt,
  and again when it arrives again.
- **GONE.** Today a GONE abandons only texts (`inbox.rs:493-510`). It must
  abandon a named carrier too, or a carrier whose key the peer no longer has
  would be sent for ever. An abandoned offer stays outstanding in the state
  and is replaced after 24 hours; after an abandoned answer the responder
  keeps its secret, which the answer to the next offer replaces.
- **What costs nothing new.** A contact can make this device send one
  2048-byte answer per 2048-byte offer it sends, and encapsulate once: no
  more than it can already cause with texts, each of which is decrypted,
  stored and answered with a receipt.
- A carrier is never sent on a session that has not received (an offer is
  not due there) and so never on a session the floor design holds back.

### 8.4 The clock

The two time rules (7 days, 24 hours) read this device's wall clock, as the
signed prekey's rotation and the far-skip wait do, and compare the distance
between two readings in either direction (`prekeys.rs:452-457`). A steady
offset changes nothing. A step of the clock in either direction makes an
offer due earlier, never later, as long as the step is as large as the
period; a smaller step back delays it by that much; a clock that stands
still stops the time rules, and the 50-message rule does not depend on it.
An early offer costs two carriers and nothing else: rule 1 and the single
carrier in flight still hold. The stored time is the initiator's own; the
responder stores none.

## 9. Loss, reordering, replay, forgery

| Event | Result |
|---|---|
| A carrier is delayed or arrives after later messages | Nothing depends on its position: the control block is applied whenever its message is accepted, also from a stored skipped key. |
| A carrier is lost on the way | It is sent again until its receipt, like a text. |
| A carrier can never be read (its key is gone at the peer) | GONE names it and it is abandoned (8.3); the offer is replaced after 24 hours. |
| A carrier arrives twice | A duplicate by message id, before any decryption; it is answered with a receipt and nothing else. |
| An older offer arrives after a newer one was answered or is owed | Ignored (rule 2). |
| An answer to a replaced offer arrives | Ignored: not the outstanding id. |
| The initiator's new chain arrives while the responder holds a secret the initiator has not used | The first attempt fails, the second succeeds, the secret stays (rule 3). |
| A forged header or body | Every attempt fails; the state is put back. While a secret is pending, a forged message under a new ratchet key costs the responder two attempts instead of one, each a DH ratchet step and the skips its header asks for. |
| A message far ahead in its chain (R-14), while a secret is pending | The far try may run twice, once per attempt: up to twice the cost `docs/NET-MESSAGING.md` section 8 gives ("Free far skips"), within the same limits of one far try per session and four per round. The skip to the end of the chain being left is the same in both attempts and may be shared by an implementation. |
| A crash between the answer and the switch | The secret was committed with the message that carried it. |
| A reset, a restart by the contact, a conflict resolution | The session and all of its rekey state are replaced; the new session starts at `pq_epoch` 0, and its pending carriers go with its outbox. |

**Replay of a session's first messages.** The formal analysis of Apple's PQ3
is reported to have found that PQ3 cannot give injective agreement for a
session's first messages, because its prekeys are reused (section 13;
NOT_VERIFIED by the Builder). Here:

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
  can no longer be answered (`responder.rs:233-278`).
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

## 10. Introducing version 3 (owner's decision Т5, open)

Sections 1 to 9 hold either way. The owner decides between:

**а. A hard switch, as for version 2.** A version-3 build speaks only
version 3. Both phones update; at its first start each device retires every
session once and the sessions are made again under version 3.

- It reuses the gate and the one-time migration of
  `crates/mobile-ffi/src/switch.rs` with a marker of its own, the namespace
  table extended, and the prekey record made again (its signature covers a
  version-2 object). Version-2 parsing and derivation are removed.
- It needs the owner's answers the version-2 switch needed: texts not
  delivered at the update are given up and shown as not delivered (Р57 а);
  the device with the greater identity key starts the first session
  (Р58 а); the other device's wait ends a day after it sees the contact
  updated (Р63 б, Р64 б). This design assumes the same answers unless the
  owner says otherwise.
- Cost: what the version-2 switch cost (version-2 design, section 7): texts
  in flight at the update are lost, messages of the contact not yet fetched
  cannot be read, both phones must update before they can talk, and each
  contact's chat shows a notice once.
- It is possible only while the owner is the only user (the stop condition
  of the version-2 design, section 8).
- Weak point: the floor and the hold (Р66 б) then guard nothing in this
  build either, since it has one version; their two-version behaviour is
  tested only with a made-up second version, now a made-up version 4.

**б. Two live versions.** A version-3 build publishes and answers version 3
and may still start at version 2 with a contact whose signed bundle is of
version 2, under the floor and the hold of `docs/PQ-VERSION-FLOOR-DESIGN.md`.

- Nothing is lost at the update, the phones may update at different times,
  and the floor and the hold are exercised for real.
- Weak points: the build keeps the whole version-2 path (handshake, ratchet
  without the control prefix, payload lengths) until a version 4; a
  version-2 phone cannot start a session with a version-3 phone at all (it
  cannot read the bundle, and its handshake is refused); and a session made
  under version 2 stays at version 2 (Rule S), so a further mechanism is
  needed that replaces it once the contact is known to run version 3, with
  its own answers for texts in flight and for who starts. That mechanism is
  not designed here.

The Builder's advice is **а**: it is the last time a hard switch is
possible, it adds no downgrade surface, and б needs a second design before
any code.

Under а the session record's version byte (section 7) is always 3, and the
version-2 reading rule for stored payloads (4.3) covers the inbox records
the migration keeps.

Not part of this design: payload types for "delete for everyone" and for
disappearing messages. Each needs both phones updated, as version 3 does
under а; whether they go into the same update is a separate question to the
owner (the owner's order of 2026-12-08).

## 11. What the relay sees, and what it costs

- Per rekey: one 2048-byte message from the initiator and one from the
  responder, and a 256-byte receipt for each.
- A carrier looks like a text of 1 to 2 KB. The clear part of a message is
  unchanged.
- The rhythm shows: a pair of 2048-byte messages about every 50 messages or
  every week. The relay already counts envelopes, and it already knows which
  of the two started the session (it carried the handshake).
- Timing: while a secret is pending, the responder's first message of a new
  chain of the initiator takes one root step more when the chain is an
  ordinary one. Whoever can time a round may see that; it shows nothing the
  sizes do not.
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
purpose (the secret does not depend on the public key).

| Setting | Result (the research chat's RUNTIME_VERIFIED; not run by the Builder) |
|---|---|
| no theft, active adversary, quantum computer later (`a1`, `a4` with any number of responder runs) | all four test messages secret |
| no theft, active adversary (`a2`, `a3`) | the responder switches only to the secret and the key the initiator switched to; the initiator's secret was made by the responder for that offer; the responder cannot be made to take the ordinary step where the initiator switched |
| root key stolen before the offer, passive, quantum later (`t1`) | all four secret |
| the same without the KEM secret in the root step (`t1c`) | none proved (expected control) |
| root key and the first seed stolen (`t2`); root key and the first pending secret stolen (`t3`) | messages after the first rekey not proved, after the second secret |
| root key stolen after the first switch (`t4`) | after the first switch exposed, after the second secret |
| root key stolen, active adversary (`t5`) | all exposed (expected: the limit of any scheme) |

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
MUT=reoffer, MUT=nofallback: AssertionError at seed 1;  MUT=stale: AssertionError at seed 8
```

What neither shows is in section 14.

## 13. Departures and comparisons

**From the research draft (second edition).** The wire of the control block,
the key schedule and the three rules are the draft's. This design adds or
decides:

1. The version and suite bytes and the labels of the first contact (4.1),
   which the draft left open.
2. The carrier's payload type and its acknowledgement, the single carrier in
   flight, and GONE for carriers (4.3, 8.3): the draft's open points on
   limiting answers and on a carrier that cannot be delivered.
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
   the rekey, which nobody would see. The models hold without the tag. A
   choice for the reviewer; adding it costs 32 bytes in the answer and one
   comparison.
7. The session's version byte (7), as the floor design asks.

**With Apple's PQ3**, as the owner's research assistant summarised it on
2026-12-09 from Apple's post of 2024-02-21, D. Stebila's analysis (ePrint
2024/357) and the analysis by F. Linker, R. Sasse and D. Basin (USENIX
Security 2025). NOT_VERIFIED by the Builder: `security.apple.com` and
`eprint.iacr.org` are outside the sandbox's network policy (a fetch on
2026-12-10 failed), and by Т6 а no site is opened for this. This design does
not claim to equal PQ3 and was not derived from it.

| PQ3, as summarised | Here |
|---|---|
| a rekey about every 50 messages and at least every 7 days, by the sender's own rule | the same numbers, the initiator's own rule (Т4 а) |
| ML-KEM-768 for the rekey, 1024 for the first contact | 1024 for both (Т3 а): the carrier is 2048 bytes either way |
| either side may start a rekey when the conversation changes direction | only the session's initiator |
| a round without a KEM secret mixes an empty string, one form of derivation | two derivations with different labels; the ordinary step is byte for byte today's |
| lost or reordered rekey messages, limits on forced rekeys, the clock: not described | sections 6, 8.3, 8.4 and 9 |
| no injective agreement for a session's first messages (reused prekeys) | section 9, "Replay of a session's first messages" |

The same pack listed eleven points for a builder. Nine are covered above as
it advised (bounds that can change without a format change; the two halves;
the key and the ciphertext authenticated; one outstanding key matched by
its id; one answer per offer and a limit on offers; no downgrade, through
the floor design; replay of first messages; FIPS 203 and its final vectors,
by the owner's rule of 2026-12-07 for version 2; the parameter set). Two
are met differently. The clock: the pack advised a monotonic counter beside
a stored time; here it is the wall clock read in both directions, as
everywhere else in this project (8.4), so that a jump makes a rekey come
earlier and not later. Completing a rekey through delivery receipts when
the peer is silent: here carriers are sent by the rounds without a text,
and the switch itself waits for the next exchange (5).

## 14. What this design does not establish

- **That it is secure.** It has no proof. The ProVerif results hold in a
  symbolic model with perfect primitives, without chains, skipped keys,
  counters or far skips; the sketch has those but toy primitives, small
  thresholds, no crash, no store and one session. Together they cover the
  logic of the rules, not the algorithms, the libraries or code that does
  not exist.
- **The ProVerif models were not run for this document** (ProVerif is not in
  the build sandbox). Their results are the research chat's. They model the
  switch at the step the answer arrives in, where the code can only switch
  at the next step (section 5); the sketch models the code's order.
- **The parts this design adds to the draft are in no model**: the carrier's
  acknowledgement and the single carrier in flight, the 24-hour rule tied to
  the outbox, the clock, the handling of malformed blocks, the version
  bytes. The limit and the clock only make offers and answers rarer than
  the sketch's; that they cannot stall a rekey for good is INFERRED.
- **Healing against an active holder of stolen state: none**, as for the
  X25519 ratchet. Nor by a rekey whose seed or pending secret was in the
  stolen state.
- **How long a theft stays open.** Until the switch of a rekey offered
  after it: up to the schedule's period, plus the next exchange, plus one
  more period if a seed or a secret was stolen with the state. In a
  conversation that goes silent, until it speaks again.
- **Post-quantum authentication: none** (version-2 design, section 9).
- **Metadata.** The rhythm of rekeys is visible (section 11).
- **The `ml-kem` crate** (0.3.4) has had no independent audit (version-2
  design, section 9). Speed and constant-time behaviour on a phone:
  NOT_VERIFIED.
- **That no session can stay below version 3** under option б, and anything
  else about two live versions: not designed here (section 10).
- **The facts about PQ3** (section 13).

## 15. Order of work

Each step is its own PR. Every code step changes cryptography or protocol:
the full ladder of `CLAUDE.md`, an Arcium 2 review and the owner's word
each. `main` works after each step and is never weaker than before it. The
split assumes option а of section 10.

1. This design (docs only), its reviews, Arcium 2 on the owner's word; the
   owner's Т5.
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
   carrier in flight, GONE), the payload length rule; version 2 is removed
   (PROTOCOL, DURABLE_STATE, NETWORK).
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
- a crash and an unknown commit outcome at each of offer, answer and switch;
- records: every structural rule of section 7; a version-2 record is not
  processed as version 3;
- malformed and not-applicable control blocks (4.2), one test each;
- the carrier: its size, its receipt, a duplicate, GONE, one in flight, no
  carrier on a session that has not received;
- the schedule at 49 and 50 messages, at 7 days in both directions of the
  clock, and the 24-hour rule with and without a pending carrier;
- the version bytes: a bundle, a handshake and a first message of version 2
  make no version-3 session, and the reverse; one test per label.

**Mutations each must catch:** drop `SS` from the mixing step; drop `th` or
`pq_epoch` from `info`; mix on the wrong chain on either side; let the
responder skip the second attempt, or the first; let the initiator offer
while it holds a secret; let the responder answer an older offer; accept an
answer to an offer that is not outstanding; keep the seed after
decapsulation; keep `SS` after the switch; let a failed decrypt keep a
raised `pq_epoch` or a wiped secret; accept an encapsulation key without the
FIPS 203 check; accept a wrong `key_type`; apply a control block of the
wrong role; send a second carrier while one is pending; leave a carrier in
the outbox after a GONE names it; make the 7-day rule one-directional;
process a version-2 session with the version-3 rules.

## 16. Open points

For the owner: **Т5** (section 10).

For the reviewer:

1. Accepting a message whose control block is malformed, with an empty
   payload, instead of refusing it (4.2).
2. No confirmation tag (13, point 6).
3. Trial decryption instead of a counter in the clear header (5; the
   research draft's first edition had the counter).
4. The suite byte and the labels of the first contact changing with the
   version byte (4.1).
5. Counting every ratchet message towards the 50, and the 7-day rule
   counting from the last offer (6).
6. The single carrier in flight as the only limit on answers (8.3).
