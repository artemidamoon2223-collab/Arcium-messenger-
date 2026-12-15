//! `RATCHET_STATE_V3`: the record of a ratchet, which is the layout
//! `RATCHET_STATE_V2` had followed by the rekey state
//! (`docs/PQ-REKEY-V3-DESIGN.md`, section 7).
//!
//! It is the only ratchet record written or read: the encoder and decoder of
//! `RATCHET_STATE_V2` and of `RATCHET_STATE_V1` were removed with the
//! version-2 ratchet (owner's decision Р75 а), and the functions here refuse
//! a record of any other version, a version-2 one included. `core-protocol`
//! stores a session's ratchet only through these (its session record,
//! `SESSION_CHECKPOINT_V2`, holds a `RATCHET_STATE_V3` and nothing else).
//!
//! It is not encrypted or authenticated here, and an older record decodes
//! as well as a newer one (see the parent module).
//!
//! # Layout (all integers big-endian)
//!
//! The first `L2 = 183 + 68·count + 36·h` bytes are the part the parent
//! module describes (the layout of `RATCHET_STATE_V2`), with the version
//! byte `3`. Then:
//!
//! | offset | size | field                                                       |
//! |-------:|-----:|-------------------------------------------------------------|
//! |     L2 |    1 | role: `0` initiator, `1` responder                          |
//! |   L2+1 |    1 | presence flags: bit0 pending, bit1 seed, bit2 owed          |
//! |   L2+2 |    4 | `pq_epoch`                                                  |
//! |        |   68 | if pending: `offer_id`(4) `SS`(32) `th`(32)                 |
//! |        |   21 | initiator: messages since the last switch(4), time of the last offer or of the start(8), last `offer_id`(4), offers since an accepted answer(4), peer heard(1, `0` or `1`) |
//! |        |   64 | initiator, if seed: the outstanding offer's ML-KEM seed     |
//! |        |    4 | responder: last answered `offer_id`                         |
//! |        | 1572 | responder, if owed: `offer_id`(4) `ek`(1568)                |
//!
//! Optional parts are absent, not zero-filled, and the record's length must
//! be exactly what its flags give.
//!
//! # Accepted states
//!
//! Besides the rules of the version-2 part (parent module), checked on
//! encode and decode alike; a record that breaks one is refused, not
//! repaired. As there, the rules are necessary, not sufficient.
//!
//! - An initiator's record has no owed entry, a responder's no seed.
//! - A seed and a pending secret are never both present.
//! - The seed's `offer_id` is the last one (the layout has no other); with a
//!   seed the last `offer_id` is at least 1.
//! - Offers since an accepted answer: zero without a seed (the answer was
//!   accepted, or no offer was made), at least 1 with one, and never more
//!   than the last `offer_id`.
//! - An owed `offer_id` is above the last answered one.
//! - A pending `offer_id` is not 0 and equals the last offered (initiator)
//!   or the last answered (responder) one.
//! - An owed key passes the check of FIPS 203, section 7.2.
//! - A state that has not received (no receiving chain) holds none of the
//!   optional fields, `pq_epoch` 0, no offer made or answered and the peer
//!   not heard.
//! - The role fits the version-2 part: only a responder is in the state
//!   before its first message, only an initiator has sent without having
//!   received.
//!
//! The role is not compared with the session record's own role here; that
//! is `core-protocol`'s to do ([`DoubleRatchet::rekey_role`]).

use super::{
    read_32, read_u32, CheckpointError, CHAIN_LEN, ENTRY_LEN, FIXED_LEN, MAX_SKIPPED_KEYS,
    RATCHET_CHECKPOINT_MAX_LEN, RATCHET_CHECKPOINT_VERSION,
};
use crate::ratchet::rekey::{InitiatorRekey, PendingSecret, Rekey, RekeySide, ResponderRekey};
use crate::ratchet::{DoubleRatchet, Zeroizing, MAX_PREV_CHAINS};
use crate::x3dh_v2::{PqPublicKey, PQ_PUBLIC_KEY_LEN, PQ_SEED_LEN};

/// Version byte of a `RATCHET_STATE_V3` record.
pub const RATCHET_CHECKPOINT_V3: u8 = 3;

const ROLE_INITIATOR: u8 = 0;
const ROLE_RESPONDER: u8 = 1;

const FLAG_PENDING: u8 = 0b001;
const FLAG_SEED: u8 = 0b010;
const FLAG_OWED: u8 = 0b100;

/// role, flags, `pq_epoch`.
const TAIL_HEAD_LEN: usize = 1 + 1 + 4;
const PENDING_LEN: usize = 4 + 32 + 32;
const INITIATOR_LEN: usize = 4 + 8 + 4 + 4 + 1;
const RESPONDER_LEN: usize = 4;
const OWED_LEN: usize = 4 + PQ_PUBLIC_KEY_LEN;

/// The longest rekey part: a responder that holds a pending secret and owes
/// an answer to a later offer.
const TAIL_MAX_LEN: usize = TAIL_HEAD_LEN + PENDING_LEN + RESPONDER_LEN + OWED_LEN;

/// Largest valid `RATCHET_STATE_V3` record, in bytes.
pub const RATCHET_CHECKPOINT_V3_MAX_LEN: usize = RATCHET_CHECKPOINT_MAX_LEN + TAIL_MAX_LEN;

fn broken(rule: &'static str) -> CheckpointError {
    CheckpointError::RekeyState(rule)
}

/// The rekey rules of the module docs. Shared by encode and decode.
fn check_rekey(has_dhr: bool, has_ckr: bool, rekey: &Rekey) -> Result<(), CheckpointError> {
    match &rekey.side {
        RekeySide::Initiator(i) => {
            if !has_dhr {
                return Err(broken("an initiator before its first message"));
            }
            if i.seed.is_some() && rekey.pending.is_some() {
                return Err(broken("a seed and a pending secret together"));
            }
            if i.seed.is_some() != (i.offers_unanswered > 0) {
                return Err(broken("unanswered offers do not match the seed"));
            }
            if i.offers_unanswered > i.last_offer_id {
                return Err(broken("more unanswered offers than offers"));
            }
            if rekey.pending.as_ref().is_some_and(|p| p.offer_id != i.last_offer_id) {
                return Err(broken("the pending secret is not of the last offer"));
            }
            if !has_ckr && (i.last_offer_id != 0 || i.peer_heard) {
                return Err(broken("an offer or a heard peer before anything was received"));
            }
        }
        RekeySide::Responder(r) => {
            if has_dhr && !has_ckr {
                return Err(broken("a responder that sent before it received"));
            }
            if r.owed.as_ref().is_some_and(|(owed, _)| *owed <= r.last_answered) {
                return Err(broken("the owed offer is not above the last answered one"));
            }
            if rekey.pending.as_ref().is_some_and(|p| p.offer_id != r.last_answered) {
                return Err(broken("the pending secret is not of the last answered offer"));
            }
            if !has_ckr && (r.last_answered != 0 || r.owed.is_some()) {
                return Err(broken("an offer answered or owed before anything was received"));
            }
        }
    }
    if rekey.pending.as_ref().is_some_and(|p| p.offer_id == 0) {
        return Err(broken("a pending secret of no offer"));
    }
    if !has_ckr && (rekey.pending.is_some() || rekey.pq_epoch != 0) {
        return Err(broken("a rekey before anything was received"));
    }
    Ok(())
}

impl DoubleRatchet {
    /// Encodes the complete ratchet state as a `RATCHET_STATE_V3` record.
    /// Refuses a ratchet without a rekey state (`UnsupportedVersion(2)`),
    /// which no constructor or decoder hands out.
    ///
    /// Internal interface for `core-protocol`'s durable sessions; see the
    /// parent module's documentation for what calling it outside them
    /// allows. The buffer holds secret keys, is allocated at its final size
    /// and wiped when dropped. A state [`from_checkpoint_v3`](Self::from_checkpoint_v3)
    /// would refuse is refused here too.
    pub fn to_checkpoint_v3(&self) -> Result<Zeroizing<Vec<u8>>, CheckpointError> {
        let Some(rekey) = &self.rekey else {
            return Err(CheckpointError::UnsupportedVersion(RATCHET_CHECKPOINT_VERSION));
        };
        check_rekey(self.dhr.is_some(), self.ckr.is_some(), rekey)?;
        let v2 = self.encode_v2()?;

        let (role, role_flags, role_len) = match &rekey.side {
            RekeySide::Initiator(i) if i.seed.is_some() => {
                (ROLE_INITIATOR, FLAG_SEED, INITIATOR_LEN + PQ_SEED_LEN)
            }
            RekeySide::Initiator(_) => (ROLE_INITIATOR, 0, INITIATOR_LEN),
            RekeySide::Responder(r) if r.owed.is_some() => {
                (ROLE_RESPONDER, FLAG_OWED, RESPONDER_LEN + OWED_LEN)
            }
            RekeySide::Responder(_) => (ROLE_RESPONDER, 0, RESPONDER_LEN),
        };
        let (pending_flag, pending_len) = match rekey.pending {
            Some(_) => (FLAG_PENDING, PENDING_LEN),
            None => (0, 0),
        };
        let len = v2.len() + TAIL_HEAD_LEN + pending_len + role_len;
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.push(RATCHET_CHECKPOINT_V3);
        out.extend_from_slice(&v2[1..]);
        out.push(role);
        out.push(pending_flag | role_flags);
        out.extend_from_slice(&rekey.pq_epoch.to_be_bytes());
        if let Some(pending) = &rekey.pending {
            out.extend_from_slice(&pending.offer_id.to_be_bytes());
            out.extend_from_slice(&*pending.ss);
            out.extend_from_slice(&pending.th);
        }
        match &rekey.side {
            RekeySide::Initiator(i) => {
                out.extend_from_slice(&i.since_switch.to_be_bytes());
                out.extend_from_slice(&i.last_offer_time.to_be_bytes());
                out.extend_from_slice(&i.last_offer_id.to_be_bytes());
                out.extend_from_slice(&i.offers_unanswered.to_be_bytes());
                out.push(u8::from(i.peer_heard));
                if let Some(seed) = &i.seed {
                    out.extend_from_slice(&seed[..]);
                }
            }
            RekeySide::Responder(r) => {
                out.extend_from_slice(&r.last_answered.to_be_bytes());
                if let Some((offer_id, ek)) = &r.owed {
                    out.extend_from_slice(&offer_id.to_be_bytes());
                    out.extend_from_slice(ek.as_bytes());
                }
            }
        }
        debug_assert_eq!(out.len(), len);
        debug_assert_eq!(out.capacity(), len);
        Ok(out)
    }

    /// Rebuilds a ratchet from a `RATCHET_STATE_V3` record. Refuses a record
    /// of any other version, a version-2 one included
    /// (`UnsupportedVersion`).
    ///
    /// Internal interface for `core-protocol`'s durable sessions, as
    /// `to_checkpoint_v3` is. Every field is taken as stored: nothing is
    /// regenerated, defaulted or corrected, and a record that fails any
    /// check is refused as a whole. Success means the bytes pass the
    /// structural rules in the module docs. It does not mean the state was
    /// reached legitimately, is current, belongs to the session the caller
    /// expects, or was not rolled back.
    pub fn from_checkpoint_v3(record: &[u8]) -> Result<Self, CheckpointError> {
        if record.len() > RATCHET_CHECKPOINT_V3_MAX_LEN {
            return Err(CheckpointError::OversizedV3 { actual: record.len() });
        }
        if record.len() < FIXED_LEN {
            return Err(CheckpointError::Truncated { actual: record.len() });
        }
        if record[0] != RATCHET_CHECKPOINT_V3 {
            return Err(CheckpointError::UnsupportedVersion(record[0]));
        }
        // Where the version-2 part ends, from its two counts. Its own
        // decoder checks them again, with everything else in that part.
        let count = read_u32(record, 178);
        if count as usize > MAX_SKIPPED_KEYS {
            return Err(CheckpointError::TooManySkippedKeys(count));
        }
        let entries_end = FIXED_LEN + ENTRY_LEN * count as usize;
        let chains = match record.get(entries_end) {
            Some(&h) if h as usize > MAX_PREV_CHAINS => return Err(CheckpointError::TooManyChains(h)),
            Some(&h) => h as usize,
            None => {
                return Err(CheckpointError::LengthMismatch {
                    expected: entries_end + 1 + TAIL_HEAD_LEN,
                    actual: record.len(),
                })
            }
        };
        let v2_len = entries_end + 1 + CHAIN_LEN * chains;
        let Some(head) = record.get(v2_len..v2_len + TAIL_HEAD_LEN) else {
            return Err(CheckpointError::LengthMismatch {
                expected: v2_len + TAIL_HEAD_LEN,
                actual: record.len(),
            });
        };
        let (role, flags, pq_epoch) = (head[0], head[1], read_u32(head, 2));
        let (allowed, role_len) = match role {
            ROLE_INITIATOR => (FLAG_PENDING | FLAG_SEED, INITIATOR_LEN),
            ROLE_RESPONDER => (FLAG_PENDING | FLAG_OWED, RESPONDER_LEN),
            _ => return Err(broken("unknown role")),
        };
        if flags & !allowed != 0 {
            return Err(CheckpointError::UnknownFlags(flags));
        }
        let has = |flag: u8, len: usize| if flags & flag != 0 { len } else { 0 };
        let expected = v2_len
            + TAIL_HEAD_LEN
            + has(FLAG_PENDING, PENDING_LEN)
            + role_len
            + has(FLAG_SEED, PQ_SEED_LEN)
            + has(FLAG_OWED, OWED_LEN);
        if record.len() != expected {
            return Err(CheckpointError::LengthMismatch { expected, actual: record.len() });
        }

        // The version-2 part, through its own decoder, as a version-2
        // record in a wiping buffer.
        let mut v2 = Zeroizing::new(Vec::with_capacity(v2_len));
        v2.push(RATCHET_CHECKPOINT_VERSION);
        v2.extend_from_slice(&record[1..v2_len]);
        let mut ratchet = Self::decode_v2(&v2)?;

        let mut at = v2_len + TAIL_HEAD_LEN;
        let mut take = |len: usize| {
            let part = &record[at..at + len];
            at += len;
            part
        };
        let pending = (flags & FLAG_PENDING != 0).then(|| {
            let part = take(PENDING_LEN);
            PendingSecret {
                offer_id: read_u32(part, 0),
                ss: Zeroizing::new(read_32(part, 4)),
                th: read_32(part, 36),
            }
        });
        let side = if role == ROLE_INITIATOR {
            let part = take(INITIATOR_LEN);
            let peer_heard = match part[20] {
                0 => false,
                1 => true,
                _ => return Err(broken("the peer-heard byte is not 0 or 1")),
            };
            RekeySide::Initiator(InitiatorRekey {
                since_switch: read_u32(part, 0),
                last_offer_time: u64::from_be_bytes(part[4..12].try_into().expect("8 bytes")),
                last_offer_id: read_u32(part, 12),
                offers_unanswered: read_u32(part, 16),
                peer_heard,
                seed: (flags & FLAG_SEED != 0).then(|| {
                    let mut seed = Zeroizing::new([0u8; PQ_SEED_LEN]);
                    seed.copy_from_slice(take(PQ_SEED_LEN));
                    seed
                }),
            })
        } else {
            let last_answered = read_u32(take(RESPONDER_LEN), 0);
            let owed = if flags & FLAG_OWED != 0 {
                let part = take(OWED_LEN);
                let ek = PqPublicKey::from_bytes(&part[4..])
                    .map_err(|_| broken("the owed key fails the FIPS 203 check"))?;
                Some((read_u32(part, 0), Box::new(ek)))
            } else {
                None
            };
            RekeySide::Responder(ResponderRekey { last_answered, owed })
        };
        let rekey = Rekey { pq_epoch, pending, side };
        check_rekey(ratchet.dhr.is_some(), ratchet.ckr.is_some(), &rekey)?;
        ratchet.rekey = Some(rekey);
        Ok(ratchet)
    }
}
