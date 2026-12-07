# Post-quantum handshake, version 2: design

**Status: a design, not implemented.** Nothing in `crates/` does any of this
yet. `docs/NET-MESSAGING.md` describes what the code does today (version 1)
and stays the reference for it until the code PRs listed in section 10 land
and update it. This document was written against `main` `5b5218b`; every
`path:line` below was read at that commit.

It records four decisions of the owner (2026-12-07) and turns them into a
design that can be reviewed before any code is written:

- **K1.** ML-KEM-1024 goes inside the present first contact (X3DH), in the
  way PQXDH does it: its shared secret is one more input of the existing key
  derivation. No separate combiner, no new crate.
- **K2.** Hard switch. A version-2 build speaks only version 2. The relay is
  updated first, then both phones; sessions made by version 1 are re-created
  automatically.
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
| The relay refuses a bundle over `MAX_BUNDLE` = 1024 bytes. | `crates/relay/src/protocol.rs:142`, `server.rs:816` | SOURCE_VERIFIED |
| A provisional handshake record holds at most 1024 bytes. | `crates/core-protocol/src/messaging/records.rs:79` | SOURCE_VERIFIED |
| A version-1 build answers a handshake of another version from a pinned contact with a refusal of reason 4 and shows a note; it treats a bundle of another version as `UnsupportedProtocolVersion` at any length. | `docs/NET-MESSAGING.md` section 3, "A handshake of another version" | SOURCE_VERIFIED (the document); INFERRED for a 2048-byte envelope (the tests use 256 and 512) |
| Downgrade is named as open for the next version. | `docs/NET-MESSAGING.md` section 3, "Downgrade" | SOURCE_VERIFIED |

## 3. Version 2 in one paragraph

Each device adds one ML-KEM-1024 encapsulation key (the "PQ prekey") to its
bundle. It lives and dies with the signed prekey: made with it, rotated with
it, kept as "previous" with it, and covered by the same single signature.
The initiator encapsulates to it and sends the ciphertext in the handshake.
Both sides append the KEM shared secret to the four X25519 outputs and derive
the root key, binding the version, the suite and every public value of the
exchange through a transcript hash. Version 2 has exactly one suite and no
optional parts: there is nothing to negotiate and nothing to strip.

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
   2     1  flags            bit0 = has_otp, bits 1..7 = 0
   3     1  reserved         = 0x00
   4    32  identity_dh_pk
  36    32  signing_pk
  68    32  signed_prekey_pk
 100    64  prekey_signature            over SIGNED_PREKEY_OBJECT_V2
 164     8  opk_id                      ┐ zero when has_otp = 0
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
   2     1  flags            bit0 = used_otp, bits 1..7 = 0
   3     1  reserved         = 0x00
   4    32  initiator_identity_dh_pk
  36    32  initiator_ephemeral_pk
  68     8  prekey_id                   names the pair (signed prekey, PQ prekey)
  76     8  opk_id                      zero when used_otp = 0
  84  1568  kem_ciphertext              ML-KEM-1024
```

- The first 204 bytes of the bundle and the first 84 of the handshake keep
  the version-1 offsets. The envelope rules that every version keeps
  (`docs/NET-MESSAGING.md` section 3) hold: handshake kind 1, version at body
  byte 0, suite at body byte 1, sender at envelope bytes 5..37.
- `prekey_id` = the first 8 bytes of
  `SHA-256("arcium/x3dh-prekey-id/v2" ‖ signed_prekey_pk ‖ pq_prekey_pk)`,
  kept as bytes, with the same role and the same limits as today's `spk_id`
  (`crates/core-crypto/src/spk_id.rs`): it selects, it does not authenticate.
- No "has PQ" flag exists. `check_flags` keeps refusing unknown bits.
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
verify prekey_signature (verify_strict)      look up the prekey pair by prekey_id
check pq_prekey_pk                           (current, or previous under today's rule)
(ct, SS) = ML-KEM-1024.Encaps(pq_prekey_pk)  SS = ML-KEM-1024.Decaps(pq_prekey_sk, ct)
DH1..DH4 as in version 1                     DH1..DH4 as in version 1
check_contributory(DH1..DH4), as today       check_contributory(DH1..DH4), as today

T = "arcium/x3dh-transcript/v2"(25)
    ‖ 0x02 ‖ 0x02 ‖ handshake.flags
    ‖ IK_A(32) ‖ signing_pk_A(32)             the initiator's pinned card
    ‖ IK_B(32) ‖ signing_pk_B(32)             the responder's pinned card
    ‖ SPK_B(32) ‖ 0x03 ‖ PQPK_B(1568)
    ‖ opk_id(8) ‖ OPK_B(32)                   zeros when used_otp = 0
    ‖ EK_A(32) ‖ ct(1568)                     fixed length: 3397 bytes

root = HKDF-SHA256(
         salt = 0x00×32,
         ikm  = 0xFF×32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ SS,
         info = "arcium/x3dh-root/v2"(19) ‖ 0x02 ‖ 0x02 ‖ SHA-256(T))   32 bytes

AD   = 0x02 ‖ 0x02 ‖ IK_A ‖ IK_B                                        66 bytes
```

Why each part is there:

- **`SS` appended to the DH outputs** is PQXDH's construction (from memory:
  `SK = KDF(DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ SS)`). The root key is secret if either
  the X25519 terms or the KEM secret are: breaking ML-KEM alone, or X25519
  alone, does not give it.
- **The transcript hash in `info`** closes the gap of version 1, where no
  public value entered the derivation. A change by the relay to the version,
  the suite, the flags, any key or the ciphertext gives the two sides
  different root keys, and the first message (OPEN) fails to authenticate:
  that message is the key confirmation, as today. The transcript has a fixed
  length, so no two different exchanges encode to the same bytes.
- **Both pinned cards in the transcript** bind the session to the identities
  the two users verified out of band, not only to the DH keys.
- **`EK_A` enters as its bytes.** Version 1 has to treat different encodings
  of one ephemeral key as the same handshake (`handshake_identity`,
  `crates/mobile-ffi/src/prekeys.rs:40-57`), because the relay can swap them
  without changing any key. In version 2 a swapped encoding changes `T`, so
  it yields another root key and no session; "the same handshake" can then be
  the SHA-256 of the handshake's bytes. To be confirmed in the formats PR.
- **Optional `DH4`.** Kept as in version 1 (`flags` says whether a one-time
  prekey was used, and today's rules on when one is required do not change).
  The IKM with `DH4` absent has the length of a version-1 IKM with `DH4`
  present; the different `info` and the flags inside `T` keep them apart.
- **`AD`** gains the version and suite, so every ratchet message is tied to
  them and a stored session shows which version made it. The transcript is
  not repeated in the AD: every message key already descends from `root`.
- **Decapsulation does not fail** on a well-formed ciphertext of the right
  length (ML-KEM rejects implicitly): a wrong one gives another `SS`, another
  root, and OPEN does not authenticate.

## 6. Lifecycle of the PQ prekey

- Generated with the signed prekey, rotated with it (7 days, or when the
  one-time prekey changed), kept as "previous" with it, under the rules of
  `docs/NET-MESSAGING.md` section 6, "Signed prekey", unchanged.
- One signature covers the pair. A signed prekey from one bundle cannot be
  combined with a PQ prekey from another.
- The secret is stored as the 64-byte ML-KEM seed, in a new version of the
  prekey record beside the signed-prekey secrets (current and previous: 128
  bytes more than `PERSISTED_PREKEY_RECORD_V3`).
- The PQ prekey is reusable, like the signed prekey; there are no one-time
  PQ prekeys. Consequence: whoever later obtains a PQ prekey secret before it
  is deleted, and has a quantum computer, can compute the root keys of the
  recorded handshakes that used it. Rotation and deletion bound that window
  to the life of the signed prekey (up to two periods). The classical
  one-time prekey keeps its present role against replay.

## 7. Limits and deployment order (K2, K3)

- Relay: `MAX_BUNDLE` 1024 → 2048. The relay is updated first: a version-1
  relay answers the 1773-byte PUT with `TOO_LARGE`.
- Phone: `MAX_PROVISIONAL_HANDSHAKE_LEN` 1024 → 2048 (its length field is
  already 16 bits).
- No envelope limit changes. Every handshake envelope becomes 2048 bytes
  instead of 256. The relay learns nothing new from that: it already tells a
  handshake by its kind byte.
- The sentence in `docs/NET-MESSAGING.md` section 3 that a later bundle
  "stays within the relay's `MAX_BUNDLE` (1 KiB)" is replaced when the relay
  PR lands; no version-1 build checks a bundle's size when it fetches one.
- Sessions made by version 1 stay classical until re-established. A
  version-2 build re-establishes each of them once, by the restart path that
  exists today (`docs/NET-MESSAGING.md` section 10, "Reset"), when it can
  fetch a version-2 bundle of the contact. How a stored session is recognised
  as version 1 (its 64-byte AD is a candidate) is NOT_VERIFIED and is
  specified in the PR of step 4 in section 10.

## 8. Rules for this and every later version (K4)

1. **One suite per version.** A version names exactly one set of algorithms.
   No optional algorithm, no flag that removes one. In version 2 the PQ
   prekey and the ciphertext are mandatory; a bundle or handshake without
   them is malformed.
2. **A device publishes and answers only its own version.** It answers a
   handshake of another version with a refusal of reason 4 and never with a
   session of that version.
3. **At most two live versions.** A later build may start a conversation at
   the contact's version only if that version is the build's own or the one
   before it, and is not below the contact's floor (rule 5). Version 1 is not
   kept alive by this rule: it has no post-quantum protection and ends with
   the hard switch.
4. **Every key carries a type byte** in the data that is signed or hashed, so
   a key of one kind can never be presented as a key of another.
5. **A per-contact floor that only rises.** Each contact has a "version not
   below N" mark. It is raised only from authenticated data: a bundle whose
   signature verified under the pinned key, or a first message that
   authenticated. It is lowered only by deleting the contact and adding it
   again from its card.

Three consequences that are part of the rules:

- **Nothing unauthenticated chooses a version or writes the floor**: not the
  version byte of a bundle before its signature is checked, not a refusal,
  not an answer of the relay. (The flaw fixed in rustls 0.23.46,
  RUSTSEC-2026-0349, was of this kind; secondary sources only.)
- **A refusal of reason 4 never lowers anything.** Its MAC is keyed by a
  static X25519 of the two identity keys
  (`crates/core-crypto/src/refusal_mac.rs`), which a quantum adversary can
  forge. It can cause a note on the screen and a restart at the same
  version, nothing else.
- **A signed list of supported versions is not needed** while rule 2 holds:
  the signed version byte of the bundle is that list. It becomes necessary
  only if a device ever answers two versions, and then goes into the signed
  object and the transcript.

Order of introduction for a later version N+1, once other people use the
app: first a build that can read N+1 and still publishes N; then a build
that publishes N+1; then the removal of N. For version 2 the first stage is
skipped (K2).

**Stop condition.** The freedom to change formats without compatibility
ends with the first installation by anyone other than the owner. By then
rules 1 to 5 are implemented, not only written.

What a user sees when versions differ: a version-1 build that receives a
version-2 handshake already answers with reason 4 and shows "update the app"
(PR #298). A version-2 build that fetches a contact's version-1 bundle starts
no session, keeps the text queued and shows that the contact has to update.
The direction ("the contact is older" or "the contact is newer") is read
from the bundle's version byte; it only chooses the wording of a note, so it
may be unauthenticated.

## 9. What this design does not establish

- **That it is secure.** It follows a published and analysed pattern
  (PQXDH; analyses by Bhargavan, Jacomme, Kiefer and Schmidt, and by Fiedler
  and Günther; from memory), with the departures listed below. It has no
  proof and no review of its own yet.
- **Post-quantum authentication: none.** Ed25519 signatures, the identity DH
  terms, the refusal MAC and the relay's AUTH are classical. An adversary
  with a quantum computer at the time of the handshake, able to interfere
  with it, can impersonate a contact.
- **Post-compromise security against a quantum adversary: none.** The single
  KEM secret in the root key is the session's whole protection against a
  recording quantum adversary; the ratchet adds only X25519. A session lives
  until it is reset.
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
3. The transcript hash in the HKDF `info`, and the version and suite in the
   AD, which PQXDH leaves to the application.

## 10. Order of work

Each step is its own PR; steps 2 to 4 change cryptography or protocol and go
through the full review ladder of `CLAUDE.md`, one owner decision each.

1. Relay: `MAX_BUNDLE` 2048 (NETWORK).
2. `core-crypto`: ML-KEM-1024 through the existing `ml-kem` types with
   Wycheproof vectors; `SIGNED_PREKEY_OBJECT_V2`; the version-2 derivation
   with golden vectors and one test per transcript field (CRYPTO).
3. Formats: `PREKEY_BUNDLE_V2`, `INITIATOR_HANDSHAKE_V2`, the prekey record,
   the provisional limit; version 1 parsing and derivation are removed in the
   same PR (PROTOCOL, DURABLE_STATE).
4. Network layer: the contact floor, the "contact is older" note, automatic
   re-establishment of version-1 sessions (PROTOCOL, DURABLE_STATE).
5. `docs/NET-MESSAGING.md` and the findings tracker.

Mutations each code PR should show its tests catch: drop `SS` from the IKM;
drop any one transcript field; accept a wrong key type byte; accept a bundle
whose signature covers only the signed prekey; let a refusal of reason 4
start a version-1 session; let the floor go down.

`crates/core-crypto/src/hybrid.rs` (ML-KEM-768 with its own combiner) has no
caller outside `core-crypto` today and gets none from this design. Removing
it is a separate decision.
