//! Version 3 of the first contact on the wire
//! (`docs/PQ-REKEY-V3-DESIGN.md`, section 4.1; the layouts are those of
//! version 2, `docs/PQ-HANDSHAKE-V2-DESIGN.md`, section 4): the prekey
//! bundle, the initiator handshake, the low-order check and
//! `HANDSHAKE_REFUSAL_V1`. This build parses no other version: a bundle or a
//! handshake of version 1 or 2 (or of a later version) is
//! `UnsupportedProtocolVersion` whatever its length (version-2 design,
//! section 8, rule 2).

use super::*;

// ── Version 3 ─────────────────────────────────────────────────────────────────
//
// Fixed-width structures: every structure has exactly one length, and
// nothing in it is optional. No flag bit is defined, so the flags byte must
// be zero, and the one-time prekey and the ML-KEM-1024 parts are always
// present (version-2 design, section 8, rule 1). Version 3 keeps every
// offset and length of version 2 and changes the first two bytes (and, in
// `core-crypto`, the four labels they are bound with).
//
// Every multi-byte integer is big-endian.

/// The first contact this build speaks: version 3, and nothing else.
///
/// **The one mapping from wire bytes to a version.** A bundle's or a
/// handshake's first two bytes are read in one place,
/// [`check_version_and_suite`], which yields this for exactly the pair
/// `(0x03, 0x03)` and refuses every other pair. Everything a parsed bundle
/// or handshake is then used for takes the version from the parsed value
/// ([`ParsedBundle::version`], [`InitiatorHandshake::version`]): the
/// signature check, the prekey id, the key derivation and the version byte
/// of the session it makes. No later step reads a header byte again, so the
/// version a session records is the one its root key was derived under
/// (and so authenticated by the bundle's signature, on the initiator, and
/// by the first message, on the responder), never a byte taken from an
/// unauthenticated header beside it (note N2 of the review of PR #319).
pub(crate) const WIRE_VERSION: HandshakeVersion = HandshakeVersion::V3;

/// `PREKEY_BUNDLE_V3`, exactly 1773 bytes (the layout and length of
/// version 2's `PREKEY_BUNDLE_V2`).
///
/// ```text
///    0     1  protocol_version = 0x03
///    1     1  cipher_suite     = 0x03
///    2     1  flags            = 0x00 (no bit is defined)
///    3     1  reserved         = 0x00
///    4    32  identity_dh_pk          ┐
///   36    32  signing_pk              │ covered by prekey_signature
///   68    32  signed_prekey_pk        │ (SIGNED_PREKEY_OBJECT_V3)
///  100    64  prekey_signature        │
///  164     8  opk_id                  │ ┐ always present, outside
///  172    32  opk_pk                  │ ┘ the signature
///  204     1  pq_key_type      = 0x03 │
///  205  1568  pq_prekey_pk            ┘ ML-KEM-1024 encapsulation key
/// ```
pub const PREKEY_BUNDLE_LEN: usize = 205 + PQ_PUBLIC_KEY_LEN;
/// `INITIATOR_HANDSHAKE_V3`, exactly 1652 bytes (the layout and length of
/// version 2's `INITIATOR_HANDSHAKE_V2`).
///
/// ```text
///    0     1  protocol_version = 0x03
///    1     1  cipher_suite     = 0x03
///    2     1  flags            = 0x00 (no bit is defined)
///    3     1  reserved         = 0x00
///    4    32  initiator_identity_dh_pk
///   36    32  initiator_ephemeral_pk
///   68     8  prekey_id        names the pair (signed prekey, PQ prekey)
///   76     8  opk_id           the one-time prekey used, always present
///   84  1568  kem_ciphertext   ML-KEM-1024
/// ```
pub const INITIATOR_HANDSHAKE_LEN: usize = 84 + PQ_CIPHERTEXT_LEN;
const _: () = assert!(PREKEY_BUNDLE_LEN == 1773 && INITIATOR_HANDSHAKE_LEN == 1652);

fn bytes_to_pubkey(b: &[u8]) -> Result<PublicKey, CoreError> {
    let arr: [u8; 32] = b.try_into().map_err(|_| CoreError::Handshake {
        msg: "expected a 32-byte public key".into(),
    })?;
    Ok(PublicKey::from(arr))
}

/// Reads the version/suite header shared by both wire structures: the
/// version it names, which is version 3 with its one suite or nothing
/// ([`WIRE_VERSION`]).
pub(crate) fn check_version_and_suite(version: u8, suite: u8) -> Result<HandshakeVersion, CoreError> {
    if version == WIRE_VERSION.protocol_version() && suite == WIRE_VERSION.cipher_suite() {
        Ok(WIRE_VERSION)
    } else {
        Err(CoreError::UnsupportedProtocolVersion { version, suite })
    }
}

/// Serializes a `PREKEY_BUNDLE_V3`: this device's own bundle, of the
/// version this build speaks.
pub(crate) fn pack_prekey_bundle(
    identity_dh_pk: &PublicKey,
    signing_pk: &VerifyingKey,
    signed_prekey_pk: &PublicKey,
    signature: &Signature,
    opk: (u64, PublicKey),
    pq_prekey_pk: &PqPublicKey,
) -> Vec<u8> {
    let mut out = vec![0u8; PREKEY_BUNDLE_LEN];
    out[0] = WIRE_VERSION.protocol_version();
    out[1] = WIRE_VERSION.cipher_suite();
    // out[2] (flags) and out[3] (reserved) stay zero.
    out[4..36].copy_from_slice(identity_dh_pk.as_bytes());
    out[36..68].copy_from_slice(&signing_pk.to_bytes());
    out[68..100].copy_from_slice(signed_prekey_pk.as_bytes());
    out[100..164].copy_from_slice(&signature.to_bytes());
    out[164..172].copy_from_slice(&opk.0.to_be_bytes());
    out[172..204].copy_from_slice(opk.1.as_bytes());
    out[204] = KEY_TYPE_ML_KEM_1024;
    out[205..].copy_from_slice(pq_prekey_pk.as_bytes());
    out
}

/// A parsed prekey bundle and the version its first two bytes named
/// ([`check_version_and_suite`]). The version is what the bundle is then
/// used with: its signature is checked over that version's signed object,
/// and the session started from it is of that version.
pub(crate) struct ParsedBundle {
    pub(crate) version: HandshakeVersion,
    pub(crate) bundle: PrekeyBundleV2,
}

/// Parses a `PREKEY_BUNDLE_V3`. The version and suite come first, whatever
/// the length: a bundle of another version (an older contact's, or a later
/// one's) is reported as one this build does not support, not as a
/// malformed bundle. The ML-KEM-1024 key is checked as FIPS 203 requires
/// (`PqPublicKey::from_bytes`); the signature is not checked here
/// (`x3dh_initiate_for` does, before any key is used).
pub(crate) fn unpack_prekey_bundle(bytes: &[u8]) -> Result<ParsedBundle, CoreError> {
    let invalid = |msg: String| CoreError::InvalidPrekeyBundle { msg };
    if bytes.len() < 2 {
        return Err(invalid(format!(
            "expected {PREKEY_BUNDLE_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let version = check_version_and_suite(bytes[0], bytes[1])?;
    if bytes.len() != PREKEY_BUNDLE_LEN {
        return Err(invalid(format!(
            "expected {PREKEY_BUNDLE_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    if bytes[2] != 0 {
        return Err(invalid(format!("unknown flag bits set: {:#04x}", bytes[2])));
    }
    if bytes[3] != 0 {
        return Err(invalid(format!("reserved byte must be zero, got {:#04x}", bytes[3])));
    }
    if bytes[204] != KEY_TYPE_ML_KEM_1024 {
        return Err(invalid(format!(
            "the PQ prekey's key type must be {KEY_TYPE_ML_KEM_1024:#04x}, got {:#04x}",
            bytes[204]
        )));
    }

    let identity_pk = bytes_to_pubkey(&bytes[4..36])?;
    let signing_pk_bytes: [u8; 32] = bytes[36..68].try_into().expect("checked length");
    let signing_pk = VerifyingKey::from_bytes(&signing_pk_bytes)
        .map_err(|_| invalid("invalid signing public key".into()))?;
    let signed_prekey_pk = bytes_to_pubkey(&bytes[68..100])?;
    let sig_bytes: [u8; 64] = bytes[100..164].try_into().expect("checked length");
    let one_time_prekey_id = u64::from_be_bytes(bytes[164..172].try_into().expect("checked length"));
    let one_time_prekey_pk = bytes_to_pubkey(&bytes[172..204])?;
    let pq_prekey_pk = PqPublicKey::from_bytes(&bytes[205..])
        .map_err(|_| invalid("invalid ML-KEM-1024 encapsulation key".into()))?;

    Ok(ParsedBundle {
        version,
        bundle: PrekeyBundleV2 {
            identity_pk,
            signing_pk,
            signed_prekey_pk,
            signed_prekey_signature: Signature::from_bytes(&sig_bytes),
            one_time_prekey_id,
            one_time_prekey_pk,
            pq_prekey_pk,
        },
    })
}

/// Parsed `INITIATOR_HANDSHAKE_V3` (the fields of version 2's
/// `INITIATOR_HANDSHAKE_V2`).
pub(crate) struct InitiatorHandshake {
    /// The version the handshake's first two bytes named
    /// ([`check_version_and_suite`]): what it is answered under, and the
    /// version of the session its first message makes.
    pub(crate) version: HandshakeVersion,
    pub(crate) identity_pk: PublicKey,
    pub(crate) ephemeral_pk: PublicKey,
    /// The pair (signed prekey, PQ prekey) the initiator used:
    /// `prekey_id_for` of the two under `version`. It selects; it does not
    /// authenticate.
    pub(crate) prekey_id: [u8; PREKEY_ID_V2_LEN],
    /// The one-time prekey the initiator used.
    pub(crate) opk_id: u64,
    pub(crate) kem_ciphertext: [u8; PQ_CIPHERTEXT_LEN],
}

/// Serializes an `INITIATOR_HANDSHAKE_V3` of `version`: the version of the
/// bundle it answers, as parsed.
pub(crate) fn pack_initiator_handshake(
    version: HandshakeVersion,
    identity_pk: &PublicKey,
    ephemeral_pk: &PublicKey,
    prekey_id: &[u8; PREKEY_ID_V2_LEN],
    opk_id: u64,
    kem_ciphertext: &[u8; PQ_CIPHERTEXT_LEN],
) -> Vec<u8> {
    let mut out = vec![0u8; INITIATOR_HANDSHAKE_LEN];
    out[0] = version.protocol_version();
    out[1] = version.cipher_suite();
    // out[2] (flags) and out[3] (reserved) stay zero.
    out[4..36].copy_from_slice(identity_pk.as_bytes());
    out[36..68].copy_from_slice(ephemeral_pk.as_bytes());
    out[68..76].copy_from_slice(prekey_id);
    out[76..84].copy_from_slice(&opk_id.to_be_bytes());
    out[84..].copy_from_slice(kem_ciphertext);
    out
}

/// Parses an `INITIATOR_HANDSHAKE_V3`: as for the bundle, the version and
/// suite before the length.
pub(crate) fn unpack_initiator_handshake(bytes: &[u8]) -> Result<InitiatorHandshake, CoreError> {
    let invalid = |msg: String| CoreError::InvalidHandshake { msg };
    if bytes.len() < 2 {
        return Err(invalid(format!(
            "expected {INITIATOR_HANDSHAKE_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let version = check_version_and_suite(bytes[0], bytes[1])?;
    if bytes.len() != INITIATOR_HANDSHAKE_LEN {
        return Err(invalid(format!(
            "expected {INITIATOR_HANDSHAKE_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    if bytes[2] != 0 {
        return Err(invalid(format!("unknown flag bits set: {:#04x}", bytes[2])));
    }
    if bytes[3] != 0 {
        return Err(invalid(format!("reserved byte must be zero, got {:#04x}", bytes[3])));
    }

    let identity_pk = bytes_to_pubkey(&bytes[4..36])?;
    let ephemeral_pk = bytes_to_pubkey(&bytes[36..68])?;
    // R-24: a low-order key would make X3DH refuse the handshake later, when
    // its first message arrives; refusing it here drops it on receipt, so it
    // is never recorded and no message waits on it.
    for (pk, what) in [(&identity_pk, "identity"), (&ephemeral_pk, "ephemeral")] {
        if has_low_order(pk) {
            return Err(invalid(format!("the initiator {what} key has low order")));
        }
    }

    Ok(InitiatorHandshake {
        version,
        identity_pk,
        ephemeral_pk,
        prekey_id: bytes[68..76].try_into().expect("checked length"),
        opk_id: u64::from_be_bytes(bytes[76..84].try_into().expect("checked length")),
        kem_ciphertext: bytes[84..].try_into().expect("checked length"),
    })
}

/// Whether `pk` encodes an X25519 point of low order (order 1, 2, 4 or 8):
/// exactly the keys for which every X25519 output is zero. The scalar is a
/// public constant. A clamped scalar is 8·k′ with 2^251 ≤ k′ < 2^252, so it
/// sends every point of order dividing 8 to zero, and no other point: k′ is
/// below the large prime orders of the curve and of its twist.
pub(crate) fn has_low_order(pk: &PublicKey) -> bool {
    !StaticSecret::from([1u8; 32]).diffie_hellman(pk).was_contributory()
}

// ── HANDSHAKE_REFUSAL_V1 ──────────────────────────────────────────────────────
//
// A responder that cannot answer an initiator's handshake (the prekeys it names
// were consumed or rotated) tells the initiator so. The initiator checks it
// against the pinned contact and against the handshake it actually sent, and
// only then gives up its own unconfirmed session (docs/NET-MESSAGING.md,
// section 6).
//
// ```text
//  0  32  refuser_identity_dh_pk
// 32  32  initiator_identity_dh_pk
// 64  32  sha256(INITIATOR_HANDSHAKE_V3 bytes); for reason 4,
//          sha256(the whole handshake envelope body after byte 37, fill
//          included), since the refuser cannot parse it
// 96   1  reason   1 = one-time prekey unavailable, 2 = one-time prekey
//                  required (never sent since version 2, whose handshake
//                  always names one), 3 = stale signed prekey, 4 =
//                  unsupported version or suite, 5 = withdrawn (below)
// 97  32  tag      core_crypto::refusal_mac over bytes 0..97
// ```
//
// The tag is a MAC keyed by a static DH of the two identity keys, not a
// signature: only the two parties can make or check it, and the initiator
// could have made it alone. So a refusal, which anyone can elicit with a forged
// handshake naming a contact, is no proof to a third party that the refuser
// has that contact pinned (review finding F-144-1).
//
// Reason 5, the withdrawal notice (docs/PRE-CONFIRMATION-DESIGN.md, D1;
// docs/NET-MESSAGING.md section 6): the sender gave up a session it had
// started itself, on its user's conflict resolution, and tells the contact,
// which may hold a responder session made from that session's handshake.
// The same 129 bytes and the same tag key, with two fields read otherwise:
// bytes 0..32 are always the sender and 32..64 always the receiver (for a
// refusal, the refuser and the initiator of the named handshake; for a
// withdrawal, the initiator of the named handshake and its responder), and
// bytes 64..96 name the handshake by its `handshake_identity` (the value the
// responder keeps for the handshake its session came from), not by its
// sha256. The reason byte is under the tag, so a refusal cannot be read as
// a withdrawal or the other way round; the two identity keys, in their
// order, are both in the fields and in the tag key's info, so a notice
// cannot be turned back to its sender. A build before reason 5 drops it as
// one of unknown reason (`RefusalReason::from_byte`).

/// The authenticated fields of `HANDSHAKE_REFUSAL_V1`.
const REFUSAL_FIELDS_LEN: usize = 3 * 32 + 1;
/// `HANDSHAKE_REFUSAL_V1`: the fields, then the tag.
pub(crate) const HANDSHAKE_REFUSAL_V1_LEN: usize =
    REFUSAL_FIELDS_LEN + core_crypto::refusal_mac::REFUSAL_TAG_LEN;

/// Why a handshake could not be answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefusalReason {
    OneTimePrekeyUnavailable = 1,
    OneTimePrekeyRequired = 2,
    StaleSignedPrekey = 3,
    /// The handshake's version or cipher suite (its first two bytes) is not
    /// one this build supports. It names the handshake by the hash of the
    /// whole envelope body, fill included (`network::wire`,
    /// `Envelope::UnsupportedHandshake`).
    UnsupportedVersion = 4,
    /// Not a refusal: the withdrawal notice of D1 (the format note above).
    /// The sender gave up its own session whose handshake the notice names.
    /// Never the reason of a refusal ([`Self::of`] does not yield it).
    Withdrawn = 5,
}

impl RefusalReason {
    /// The reason for a refusal error of `establish_session_responder`; `None`
    /// for every other error, which is not a statement about the handshake.
    /// (`UnsupportedProtocolVersion` is not one: a handshake of another
    /// version or suite never gets here, `Envelope::decode` sets it apart as
    /// `UnsupportedHandshake`, refused with [`Self::UnsupportedVersion`].)
    /// A handshake below the contact's version floor, or from a contact
    /// whose stored floor is above this build's own version, is refused with
    /// [`Self::UnsupportedVersion`] too (docs/PQ-VERSION-FLOOR-DESIGN.md,
    /// sections 3.3 and 4; `version_floor::check_answer`).
    pub(crate) fn of(e: &CoreError) -> Option<Self> {
        match e {
            CoreError::OneTimePrekeyUnavailable { .. } => Some(Self::OneTimePrekeyUnavailable),
            CoreError::OneTimePrekeyRequired => Some(Self::OneTimePrekeyRequired),
            CoreError::StaleSignedPrekey => Some(Self::StaleSignedPrekey),
            CoreError::BelowVersionFloor { .. } => Some(Self::UnsupportedVersion),
            _ => None,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::OneTimePrekeyUnavailable),
            2 => Some(Self::OneTimePrekeyRequired),
            3 => Some(Self::StaleSignedPrekey),
            4 => Some(Self::UnsupportedVersion),
            5 => Some(Self::Withdrawn),
            _ => None,
        }
    }
}

/// A `HANDSHAKE_REFUSAL_V1` whose tag checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandshakeRefusal {
    pub refuser_dh_pk: [u8; 32],
    pub initiator_dh_pk: [u8; 32],
    pub handshake_hash: [u8; 32],
    pub reason: RefusalReason,
}

impl HandshakeRefusal {
    pub(crate) fn fields(&self) -> [u8; REFUSAL_FIELDS_LEN] {
        let mut out = [0u8; REFUSAL_FIELDS_LEN];
        out[0..32].copy_from_slice(&self.refuser_dh_pk);
        out[32..64].copy_from_slice(&self.initiator_dh_pk);
        out[64..96].copy_from_slice(&self.handshake_hash);
        out[96] = self.reason as u8;
        out
    }

    /// Parses `bytes` as a refusal by `refuser_dh_pk` of a handshake from
    /// the holder of `own_sk`, and checks its tag. `None` for anything else:
    /// a wrong length, an unknown reason, another refuser or initiator named
    /// in the fields, a tag that does not check (made by anyone but the two
    /// parties, or for other fields), a low-order refuser key. Says nothing
    /// about which handshake it names; the caller compares the hash.
    pub(crate) fn open(bytes: &[u8], own_sk: &StaticSecret, refuser_dh_pk: &[u8; 32]) -> Option<Self> {
        if bytes.len() != HANDSHAKE_REFUSAL_V1_LEN {
            return None;
        }
        let (fields, tag) = bytes.split_at(REFUSAL_FIELDS_LEN);
        let key = |r: std::ops::Range<usize>| -> [u8; 32] { fields[r].try_into().expect("32 bytes") };
        let refusal = Self {
            refuser_dh_pk: key(0..32),
            initiator_dh_pk: key(32..64),
            handshake_hash: key(64..96),
            reason: RefusalReason::from_byte(fields[96])?,
        };
        let own_pk = PublicKey::from(own_sk).to_bytes();
        if refusal.refuser_dh_pk != *refuser_dh_pk || refusal.initiator_dh_pk != own_pk {
            return None;
        }
        core_crypto::refusal_mac::verify_refusal_tag(
            own_sk,
            refuser_dh_pk,
            refuser_dh_pk,
            &own_pk,
            fields,
            tag,
        )
        .then_some(refusal)
    }
}

/// sha256 of a handshake, as a refusal names it.
pub(crate) fn handshake_hash(handshake: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(handshake).into()
}
