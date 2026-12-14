//! `SESSION_CHECKPOINT_V2`: a [`Session`] together with the identity binding
//! needed to check, on reload, that the record belongs to the session the
//! caller is asking for, and the protocol version of the handshake that made
//! the session.
//!
//! Written by the live message path through `crate::messaging`. The record
//! is plaintext containing secret keys. Its confidentiality, integrity and
//! authenticity come only from the authenticated encrypted store it is kept
//! in; the checks below are structural and do not show that a record is
//! genuine or current.
//!
//! Encoding and decoding are crate-private: outside this crate a session
//! record is reachable only through [`crate::durable::DurableSession`].
//!
//! # Layout (all integers big-endian)
//!
//! | offset | size | field                                          |
//! |-------:|-----:|------------------------------------------------|
//! |      0 |    7 | magic `ARCSESS`                                |
//! |      7 |    1 | version, `2`                                   |
//! |      8 |    1 | role: `0` initiator, `1` responder             |
//! |      9 |    1 | protocol version of the session, `3`           |
//! |     10 |    8 | generation                                     |
//! |     18 |   32 | our X25519 identity public key                 |
//! |     50 |   32 | peer X25519 identity public key                |
//! |     82 |   64 | associated data                                |
//! |    146 |    4 | ratchet record length                          |
//! |    150 |    … | ratchet record (core-crypto): `RATCHET_STATE_V3` |
//!
//! The associated data must be exactly what X3DH produces for the stored role
//! and identities: initiator key then responder key
//! (`core_crypto::x3dh_v2`). A record whose AD disagrees with its own role
//! and identities is rejected, not corrected.
//!
//! # The session's version
//!
//! A session never changes version, and every message of it is processed by
//! the rules of its version (Rule S of `docs/PQ-VERSION-FLOOR-DESIGN.md`).
//! The record names that version: the protocol version of the handshake
//! that made the session (`docs/PQ-REKEY-V3-DESIGN.md`, section 7). This
//! build processes sessions of version 3 only
//! ([`SESSION_PROTOCOL_VERSION`]): a record that names another version is
//! refused, on encode and on decode. So is a `SESSION_CHECKPOINT_V1` record
//! (version byte `1`), which has no such byte and held a version-2 session:
//! the switch to version 3 retired every one, and one that turned up is not
//! processed.
//!
//! The ratchet of a version-3 session is a version-3 ratchet
//! (`DoubleRatchet::init_alice_v3`, `init_bob_v3`), stored as
//! `RATCHET_STATE_V3`, and it records which side of the session it is. That
//! role must equal the role stored here: a record where the two differ is
//! refused, on encode and on decode. No version-2 ratchet can be made any
//! more (its constructors and its record are removed from `core-crypto`),
//! and a `RATCHET_STATE_V2` inside a record is refused by the ratchet's own
//! decoder.
//!
//! The generation counts committed checkpoints of one session. It orders
//! records written by this code; it does not detect or prevent an older record
//! being put back in place of a newer one.

use core_crypto::ratchet::{CheckpointError, DoubleRatchet, RekeyRole, RATCHET_CHECKPOINT_V3_MAX_LEN};
use zeroize::Zeroizing;

use crate::Session;

const MAGIC: &[u8; 7] = b"ARCSESS";

/// Current session record format version (`SESSION_CHECKPOINT_V2`).
pub const SESSION_CHECKPOINT_VERSION: u8 = 2;

/// The protocol version of the sessions this build processes: version 3
/// (`docs/PQ-REKEY-V3-DESIGN.md`). A session of any other version is neither
/// stored nor loaded.
pub const SESSION_PROTOCOL_VERSION: u8 = core_crypto::x3dh_v2::PROTOCOL_VERSION_V3;

/// The start time of the sessions this crate's tests make (seconds; the
/// initiator's rekey schedule counts from it).
#[cfg(test)]
pub(crate) const SESSION_START: u64 = 1_800_000_000;

const AD_LEN: usize = 64;
const HEADER_LEN: usize = 7 + 1 + 1 + 1 + 8 + 32 + 32 + AD_LEN + 4;

/// Largest valid `SESSION_CHECKPOINT_V2` record, in bytes.
pub const SESSION_CHECKPOINT_MAX_LEN: usize = HEADER_LEN + RATCHET_CHECKPOINT_V3_MAX_LEN;

/// Which side of X3DH this device was. It fixes the order of the identity keys
/// in the associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Initiator,
    Responder,
}

impl SessionRole {
    fn to_byte(self) -> u8 {
        match self {
            SessionRole::Initiator => 0,
            SessionRole::Responder => 1,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(SessionRole::Initiator),
            1 => Some(SessionRole::Responder),
            _ => None,
        }
    }

    /// The role a version-3 ratchet records for this side of the session.
    fn rekey_role(self) -> RekeyRole {
        match self {
            SessionRole::Initiator => RekeyRole::Initiator,
            SessionRole::Responder => RekeyRole::Responder,
        }
    }

    /// The associated data X3DH derives for this role.
    fn expected_ad(self, our: &[u8; 32], peer: &[u8; 32]) -> [u8; AD_LEN] {
        let (first, second) = match self {
            SessionRole::Initiator => (our, peer),
            SessionRole::Responder => (peer, our),
        };
        let mut ad = [0u8; AD_LEN];
        ad[..32].copy_from_slice(first);
        ad[32..].copy_from_slice(second);
        ad
    }
}

/// The identities a caller expects a stored session to be bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBinding {
    pub our_identity_pk: [u8; 32],
    pub peer_identity_pk: [u8; 32],
}

/// A session rebuilt from a record, with the metadata stored beside it.
pub(crate) struct RestoredSession {
    pub session: Session,
    pub role: SessionRole,
    pub generation: u64,
}

/// Why a session checkpoint could not be written or read. No variant carries
/// key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionCheckpointError {
    Truncated {
        actual: usize,
    },
    Oversized {
        actual: usize,
    },
    BadMagic,
    UnsupportedVersion(u8),
    UnknownRole(u8),
    /// The session is of a protocol version this build does not process
    /// (anything but [`SESSION_PROTOCOL_VERSION`]).
    UnsupportedProtocolVersion(u8),
    /// The ratchet records another side of the session than the session
    /// record does.
    RatchetRoleMismatch,
    /// The record is for a different local identity than expected.
    OurIdentityMismatch,
    /// The record is for a different peer than expected.
    PeerIdentityMismatch,
    /// The AD does not match the role and identities it is stored with.
    AdMismatch,
    LengthMismatch {
        expected: usize,
        actual: usize,
    },
    Ratchet(CheckpointError),
}

impl std::fmt::Display for SessionCheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use SessionCheckpointError::*;
        match self {
            Truncated { actual } => {
                write!(
                    f,
                    "session checkpoint is {actual} bytes; at least {HEADER_LEN} required"
                )
            }
            Oversized { actual } => write!(
                f,
                "session checkpoint is {actual} bytes; limit is {SESSION_CHECKPOINT_MAX_LEN}"
            ),
            BadMagic => write!(f, "not a session checkpoint"),
            UnsupportedVersion(v) => write!(f, "unsupported session checkpoint version {v}"),
            UnknownRole(r) => write!(f, "unknown session role {r}"),
            UnsupportedProtocolVersion(v) => {
                write!(f, "sessions of protocol version {v} are not processed by this build")
            }
            RatchetRoleMismatch => write!(f, "the ratchet's role is not the session record's"),
            OurIdentityMismatch => {
                write!(f, "session checkpoint belongs to another local identity")
            }
            PeerIdentityMismatch => write!(f, "session checkpoint belongs to another peer"),
            AdMismatch => {
                write!(
                    f,
                    "session associated data does not match its role and identities"
                )
            }
            LengthMismatch { expected, actual } => write!(
                f,
                "session checkpoint length {actual} does not match {expected} implied by its header"
            ),
            Ratchet(e) => write!(f, "invalid ratchet state: {e}"),
        }
    }
}

impl std::error::Error for SessionCheckpointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SessionCheckpointError::Ratchet(e) => Some(e),
            _ => None,
        }
    }
}

/// The store key for the session with `peer_identity_pk`.
pub(crate) fn session_storage_key(peer_identity_pk: &[u8; 32]) -> String {
    let mut key = String::with_capacity(11 + 64);
    key.push_str("session:v1/");
    for b in peer_identity_pk {
        key.push_str(&format!("{b:02x}"));
    }
    key
}

/// Encodes `session` as a `SESSION_CHECKPOINT_V2` record.
///
/// Refuses a session whose AD is not the X3DH AD for `role`, `our_identity_pk`
/// and the session's own peer key, one of another protocol version than
/// [`SESSION_PROTOCOL_VERSION`], and one whose ratchet is not a version-3
/// ratchet of the role `role`, so an inconsistent session is never written.
pub(crate) fn encode_session_checkpoint(
    session: &Session,
    role: SessionRole,
    our_identity_pk: &[u8; 32],
    generation: u64,
) -> Result<Zeroizing<Vec<u8>>, SessionCheckpointError> {
    encode_parts(
        &session.ratchet,
        session,
        role,
        our_identity_pk,
        generation,
    )
}

/// [`encode_session_checkpoint`] of `session` with `ratchet` in place of its
/// own: a staged transition encodes the advanced copy.
pub(crate) fn encode_parts(
    ratchet: &DoubleRatchet,
    session: &Session,
    role: SessionRole,
    our_identity_pk: &[u8; 32],
    generation: u64,
) -> Result<Zeroizing<Vec<u8>>, SessionCheckpointError> {
    let (ad, peer_identity_pk) = (&session.ad[..], &session.peer_identity_pk);
    if ad != role.expected_ad(our_identity_pk, peer_identity_pk) {
        return Err(SessionCheckpointError::AdMismatch);
    }
    if session.protocol_version != SESSION_PROTOCOL_VERSION {
        return Err(SessionCheckpointError::UnsupportedProtocolVersion(
            session.protocol_version,
        ));
    }
    // A ratchet without a rekey state has no role; none can be made, and
    // `to_checkpoint_v3` refuses one below.
    if ratchet.rekey_role().is_some_and(|r| r != role.rekey_role()) {
        return Err(SessionCheckpointError::RatchetRoleMismatch);
    }
    let inner = ratchet
        .to_checkpoint_v3()
        .map_err(SessionCheckpointError::Ratchet)?;
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + inner.len()));
    out.extend_from_slice(MAGIC);
    out.push(SESSION_CHECKPOINT_VERSION);
    out.push(role.to_byte());
    out.push(session.protocol_version);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(our_identity_pk);
    out.extend_from_slice(peer_identity_pk);
    out.extend_from_slice(ad);
    // Bounded by RATCHET_CHECKPOINT_V3_MAX_LEN, far below u32::MAX.
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Rebuilds a session from a `SESSION_CHECKPOINT_V2` record and checks that it
/// is bound to `expected`.
///
/// Rejects the whole record on any mismatch; nothing is repaired or replaced
/// with fresh state. A record of another format version (a
/// `SESSION_CHECKPOINT_V1` one, which held a version-2 session) or naming
/// another protocol version is refused before its ratchet is read. Success
/// does not show that the record is the newest one that was written.
pub(crate) fn decode_session_checkpoint(
    record: &[u8],
    expected: &SessionBinding,
) -> Result<RestoredSession, SessionCheckpointError> {
    if record.len() > SESSION_CHECKPOINT_MAX_LEN {
        return Err(SessionCheckpointError::Oversized {
            actual: record.len(),
        });
    }
    if record.len() < 8 {
        return Err(SessionCheckpointError::Truncated {
            actual: record.len(),
        });
    }
    if &record[0..7] != MAGIC {
        return Err(SessionCheckpointError::BadMagic);
    }
    if record[7] != SESSION_CHECKPOINT_VERSION {
        return Err(SessionCheckpointError::UnsupportedVersion(record[7]));
    }
    if record.len() < HEADER_LEN {
        return Err(SessionCheckpointError::Truncated {
            actual: record.len(),
        });
    }
    let role =
        SessionRole::from_byte(record[8]).ok_or(SessionCheckpointError::UnknownRole(record[8]))?;
    let protocol_version = record[9];
    if protocol_version != SESSION_PROTOCOL_VERSION {
        return Err(SessionCheckpointError::UnsupportedProtocolVersion(
            protocol_version,
        ));
    }
    let generation = u64::from_be_bytes(record[10..18].try_into().expect("8 bytes"));
    let our: [u8; 32] = record[18..50].try_into().expect("32 bytes");
    let peer: [u8; 32] = record[50..82].try_into().expect("32 bytes");
    if our != expected.our_identity_pk {
        return Err(SessionCheckpointError::OurIdentityMismatch);
    }
    if peer != expected.peer_identity_pk {
        return Err(SessionCheckpointError::PeerIdentityMismatch);
    }
    let ad = &record[82..82 + AD_LEN];
    if ad != role.expected_ad(&our, &peer) {
        return Err(SessionCheckpointError::AdMismatch);
    }
    let inner_len = u32::from_be_bytes(record[146..150].try_into().expect("4 bytes")) as usize;
    // Checked: on a 32-bit target a length near `u32::MAX` would wrap.
    let Some(expected_len) = HEADER_LEN.checked_add(inner_len) else {
        return Err(SessionCheckpointError::LengthMismatch {
            expected: usize::MAX,
            actual: record.len(),
        });
    };
    if record.len() != expected_len {
        return Err(SessionCheckpointError::LengthMismatch {
            expected: expected_len,
            actual: record.len(),
        });
    }
    let ratchet = DoubleRatchet::from_checkpoint_v3(&record[HEADER_LEN..])
        .map_err(SessionCheckpointError::Ratchet)?;
    if ratchet.rekey_role() != Some(role.rekey_role()) {
        return Err(SessionCheckpointError::RatchetRoleMismatch);
    }
    Ok(RestoredSession {
        session: Session {
            ratchet,
            ad: ad.to_vec(),
            peer_identity_pk: peer,
            protocol_version,
        },
        role,
        generation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_crypto::rng::os_rng;
    use x25519_dalek::{PublicKey, StaticSecret};

    pub(crate) fn identity() -> [u8; 32] {
        PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).to_bytes()
    }

    fn initiator_session(our: &[u8; 32], peer: &[u8; 32]) -> Session {
        let spk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));
        Session {
            ratchet: DoubleRatchet::init_alice_v3(&[3u8; 32], spk, SESSION_START),
            ad: SessionRole::Initiator.expected_ad(our, peer).to_vec(),
            peer_identity_pk: *peer,
            protocol_version: SESSION_PROTOCOL_VERSION,
        }
    }

    fn decode_err(record: &[u8], expected: &SessionBinding) -> SessionCheckpointError {
        match decode_session_checkpoint(record, expected) {
            Ok(_) => panic!("record was accepted"),
            Err(e) => e,
        }
    }

    #[test]
    fn round_trip_keeps_binding_role_generation_and_ratchet() {
        let (our, peer) = (identity(), identity());
        let s = initiator_session(&our, &peer);
        let rec = encode_session_checkpoint(&s, SessionRole::Initiator, &our, 42).unwrap();
        let binding = SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        };
        let r = decode_session_checkpoint(&rec, &binding).unwrap();
        assert_eq!(r.role, SessionRole::Initiator);
        assert_eq!(r.generation, 42);
        assert_eq!(r.session.ad, s.ad);
        assert_eq!(r.session.peer_identity_pk, peer);
        assert_eq!(
            *r.session.ratchet.to_checkpoint_v3().unwrap(),
            *s.ratchet.to_checkpoint_v3().unwrap()
        );
        let again = encode_session_checkpoint(&r.session, r.role, &our, 42).unwrap();
        assert_eq!(*again, *rec);
    }

    #[test]
    fn responder_ad_order_is_accepted_and_initiator_order_is_not() {
        let (our, peer) = (identity(), identity());
        let spk = StaticSecret::random_from_rng(&mut os_rng());
        let s = Session {
            ratchet: DoubleRatchet::init_bob_v3(&[4u8; 32], spk),
            ad: SessionRole::Responder.expected_ad(&our, &peer).to_vec(),
            peer_identity_pk: peer,
            protocol_version: SESSION_PROTOCOL_VERSION,
        };
        assert!(encode_session_checkpoint(&s, SessionRole::Responder, &our, 0).is_ok());
        assert_eq!(
            encode_session_checkpoint(&s, SessionRole::Initiator, &our, 0).unwrap_err(),
            SessionCheckpointError::AdMismatch
        );
    }

    #[test]
    fn encoding_refuses_an_ad_that_is_not_the_x3dh_ad() {
        let (our, peer) = (identity(), identity());
        let mut s = initiator_session(&our, &peer);
        s.ad = b"test-ad".to_vec();
        assert_eq!(
            encode_session_checkpoint(&s, SessionRole::Initiator, &our, 0).unwrap_err(),
            SessionCheckpointError::AdMismatch
        );
        let s = initiator_session(&our, &peer);
        assert_eq!(
            encode_session_checkpoint(&s, SessionRole::Initiator, &identity(), 0).unwrap_err(),
            SessionCheckpointError::AdMismatch,
            "AD built for another local identity"
        );
    }

    #[test]
    fn wrong_identities_and_tampered_binding_are_rejected() {
        let (our, peer) = (identity(), identity());
        let s = initiator_session(&our, &peer);
        let rec = encode_session_checkpoint(&s, SessionRole::Initiator, &our, 1).unwrap();
        let good = SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        };

        let other_us = SessionBinding {
            our_identity_pk: identity(),
            ..good
        };
        assert_eq!(
            decode_err(&rec, &other_us),
            SessionCheckpointError::OurIdentityMismatch
        );
        let other_peer = SessionBinding {
            peer_identity_pk: identity(),
            ..good
        };
        assert_eq!(
            decode_err(&rec, &other_peer),
            SessionCheckpointError::PeerIdentityMismatch
        );

        let mut flipped_role = rec.to_vec();
        flipped_role[8] = 1;
        assert_eq!(
            decode_err(&flipped_role, &good),
            SessionCheckpointError::AdMismatch
        );
        let mut bad_ad = rec.to_vec();
        bad_ad[82] ^= 1;
        assert_eq!(
            decode_err(&bad_ad, &good),
            SessionCheckpointError::AdMismatch
        );
    }

    #[test]
    fn malformed_envelopes_are_rejected() {
        let (our, peer) = (identity(), identity());
        let s = initiator_session(&our, &peer);
        let rec = encode_session_checkpoint(&s, SessionRole::Initiator, &our, 1).unwrap();
        let good = SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        };

        for len in 0..rec.len() {
            assert!(
                decode_session_checkpoint(&rec[..len], &good).is_err(),
                "prefix {len}"
            );
        }
        let mut longer = rec.to_vec();
        longer.push(0);
        assert!(matches!(
            decode_err(&longer, &good),
            SessionCheckpointError::LengthMismatch { .. }
        ));
        assert!(matches!(
            decode_err(&vec![0u8; SESSION_CHECKPOINT_MAX_LEN + 1], &good),
            SessionCheckpointError::Oversized { .. }
        ));

        let mut r = rec.to_vec();
        r[0] = b'X';
        assert_eq!(decode_err(&r, &good), SessionCheckpointError::BadMagic);
        for other in [0u8, 1, 3] {
            let mut r = rec.to_vec();
            r[7] = other;
            assert_eq!(
                decode_err(&r, &good),
                SessionCheckpointError::UnsupportedVersion(other)
            );
        }
        let mut r = rec.to_vec();
        r[8] = 2;
        assert_eq!(
            decode_err(&r, &good),
            SessionCheckpointError::UnknownRole(2)
        );
        let mut r = rec.to_vec();
        r[HEADER_LEN] = 9; // inner ratchet version
        assert_eq!(
            decode_err(&r, &good),
            SessionCheckpointError::Ratchet(CheckpointError::UnsupportedVersion(9))
        );
    }

    /// The record names the protocol version of its session, and only a
    /// session of the version this build processes is stored or loaded
    /// (`docs/PQ-REKEY-V3-DESIGN.md`, section 7): version 3.
    #[test]
    fn only_a_session_of_version_3_is_stored_or_loaded() {
        assert_eq!(SESSION_PROTOCOL_VERSION, 3);
        let (our, peer) = (identity(), identity());
        let binding = SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        };
        let s = initiator_session(&our, &peer);
        let rec = encode_session_checkpoint(&s, SessionRole::Initiator, &our, 1).unwrap();
        assert_eq!(rec[9], 3, "the byte after the role");
        assert_eq!(
            decode_session_checkpoint(&rec, &binding).unwrap().session.protocol_version,
            3
        );
        for other in [0u8, 1, 2, 4, 0xff] {
            let mut r = rec.to_vec();
            r[9] = other;
            assert_eq!(
                decode_err(&r, &binding),
                SessionCheckpointError::UnsupportedProtocolVersion(other),
                "decode, version {other}"
            );
            let mut s = initiator_session(&our, &peer);
            s.protocol_version = other;
            assert_eq!(
                encode_session_checkpoint(&s, SessionRole::Initiator, &our, 1).unwrap_err(),
                SessionCheckpointError::UnsupportedProtocolVersion(other),
                "encode, version {other}"
            );
        }
    }

    /// A `SESSION_CHECKPOINT_V1` record, which held a version-2 session
    /// (no version byte, a `RATCHET_STATE_V2` inside), is not processed:
    /// refused by its format version, whatever follows, before any of its
    /// fields is read as a version-3 record's.
    #[test]
    fn a_version_2_session_record_is_not_processed() {
        let (our, peer) = (identity(), identity());
        let binding = SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        };
        // The record as the version-2 build laid it out: magic, version 1,
        // role, generation, the two keys, the AD, the ratchet record's
        // length, and a `RATCHET_STATE_V2`. No code writes that record any
        // more; it had the layout of the first 183 bytes of a new
        // initiator's `RATCHET_STATE_V3` (everything before the rekey part)
        // under the version byte 2.
        let spk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));
        let v3 = DoubleRatchet::init_alice_v3(&[3u8; 32], spk, 0).to_checkpoint_v3().unwrap();
        let mut inner = v3[..183].to_vec();
        inner[0] = 2;
        let mut v1 = b"ARCSESS".to_vec();
        v1.push(1);
        v1.push(0);
        v1.extend_from_slice(&7u64.to_be_bytes());
        v1.extend_from_slice(&our);
        v1.extend_from_slice(&peer);
        v1.extend_from_slice(&SessionRole::Initiator.expected_ad(&our, &peer));
        v1.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        v1.extend_from_slice(&inner);
        assert_eq!(
            decode_err(&v1, &binding),
            SessionCheckpointError::UnsupportedVersion(1)
        );
        // The same ratchet record inside a record of the current format is
        // refused too, by the ratchet's decoder.
        let mut v2 = b"ARCSESS".to_vec();
        v2.push(SESSION_CHECKPOINT_VERSION);
        v2.push(0);
        v2.push(SESSION_PROTOCOL_VERSION);
        v2.extend_from_slice(&7u64.to_be_bytes());
        v2.extend_from_slice(&our);
        v2.extend_from_slice(&peer);
        v2.extend_from_slice(&SessionRole::Initiator.expected_ad(&our, &peer));
        v2.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        v2.extend_from_slice(&inner);
        assert_eq!(
            decode_err(&v2, &binding),
            SessionCheckpointError::Ratchet(CheckpointError::UnsupportedVersion(2))
        );
    }

    /// The ratchet's own role must be the session record's (design section
    /// 7): a session whose ratchet is the other side's is not written, and a
    /// record that names the other role (with the associated data that role
    /// calls for, so nothing else is wrong with it) is not read.
    #[test]
    fn the_ratchet_role_must_equal_the_session_role() {
        let (our, peer) = (identity(), identity());
        let binding = SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        };
        let responder_ad = SessionRole::Responder.expected_ad(&our, &peer);
        // Encode: an initiator's ratchet under the responder role, and a
        // responder's under the initiator role.
        let mut s = initiator_session(&our, &peer);
        s.ad = responder_ad.to_vec();
        assert_eq!(
            encode_session_checkpoint(&s, SessionRole::Responder, &our, 0).unwrap_err(),
            SessionCheckpointError::RatchetRoleMismatch
        );
        let bob = Session {
            ratchet: DoubleRatchet::init_bob_v3(&[4u8; 32], StaticSecret::random_from_rng(&mut os_rng())),
            ad: SessionRole::Initiator.expected_ad(&our, &peer).to_vec(),
            peer_identity_pk: peer,
            protocol_version: SESSION_PROTOCOL_VERSION,
        };
        assert_eq!(
            encode_session_checkpoint(&bob, SessionRole::Initiator, &our, 0).unwrap_err(),
            SessionCheckpointError::RatchetRoleMismatch
        );
        // Decode: the role byte and the AD of the other role, the
        // initiator's ratchet record unchanged.
        let s = initiator_session(&our, &peer);
        let rec = encode_session_checkpoint(&s, SessionRole::Initiator, &our, 1).unwrap();
        let mut r = rec.to_vec();
        r[8] = 1;
        r[82..82 + AD_LEN].copy_from_slice(&responder_ad);
        assert_eq!(
            decode_err(&r, &binding),
            SessionCheckpointError::RatchetRoleMismatch
        );
    }

    /// The length limits hold at their exact bounds: a record of exactly
    /// the largest length is not refused as oversized and one byte more is;
    /// a record of exactly the header length is not refused as truncated
    /// and one byte less is.
    #[test]
    fn length_limits_hold_at_their_exact_bounds() {
        let (our, peer) = (identity(), identity());
        let s = initiator_session(&our, &peer);
        let rec = encode_session_checkpoint(&s, SessionRole::Initiator, &our, 1).unwrap();
        let binding = SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        };
        let sized = |len: usize| {
            let mut r = rec.to_vec();
            r.resize(len, 0);
            r
        };
        assert!(!matches!(
            decode_err(&sized(SESSION_CHECKPOINT_MAX_LEN), &binding),
            SessionCheckpointError::Oversized { .. }
        ));
        assert!(matches!(
            decode_err(&sized(SESSION_CHECKPOINT_MAX_LEN + 1), &binding),
            SessionCheckpointError::Oversized { .. }
        ));
        assert!(!matches!(
            decode_err(&sized(HEADER_LEN), &binding),
            SessionCheckpointError::Truncated { .. }
        ));
        assert!(matches!(
            decode_err(&sized(HEADER_LEN - 1), &binding),
            SessionCheckpointError::Truncated { .. }
        ));
    }

    #[test]
    fn storage_key_is_per_peer() {
        let k = session_storage_key(&[0xab; 32]);
        assert_eq!(k.len(), 11 + 64);
        assert!(k.starts_with("session:v1/abab"));
        assert_ne!(k, session_storage_key(&[0xac; 32]));
    }
}
