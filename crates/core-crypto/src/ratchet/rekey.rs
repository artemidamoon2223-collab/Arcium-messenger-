//! The post-quantum rekey inside the ratchet, version 3
//! (`docs/PQ-REKEY-V3-DESIGN.md`, sections 4.2, 5, 5.1, 6, 7, 8.1 and 8.5).
//!
//! Every ratchet is made by [`DoubleRatchet::init_alice_v3`] or
//! [`DoubleRatchet::init_bob_v3`] and holds a rekey state. The version-2
//! ratchet, which held none, is removed (owner's decision Р75 а; the
//! design's sections 10 and 15).
//!
//! What a version-3 ratchet does that a version-2 ratchet did not:
//!
//! - every plaintext starts with a control prefix, inside the AEAD: none, a
//!   PQ_OFFER (a fresh ML-KEM-1024 encapsulation key, from the session's
//!   initiator) or a PQ_ANSWER (the ciphertext, from the responder);
//! - once both hold the secret `SS` of an answered offer, the initiator's
//!   next DH ratchet step makes its new sending chain by the mixing root
//!   step, and the responder tries the first message of each new chain of
//!   the initiator with the mixing step first and the ordinary step second;
//! - the rules of section 6 say when an offer is due, which offer is
//!   answered and which answer is accepted.
//!
//! That the new root key is secret when `SS` is rests on HKDF (design section
//! 5, "Assumptions"); this code does not show it.

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use super::{ChainKey, DoubleRatchet, Header, RatchetError, RootKey, Zeroizing};
use crate::x3dh_v2::{
    PqPrekeySecret, PqPublicKey, CIPHER_SUITE_V3, KEY_TYPE_ML_KEM_1024, KEY_TYPE_X25519,
    PQ_CIPHERTEXT_LEN, PQ_PUBLIC_KEY_LEN, PQ_SEED_LEN, PROTOCOL_VERSION_V3,
};

/// An offer is due once this many ratchet messages were sent or received
/// since the last switch (owner's decision Т4 а).
pub const REKEY_AFTER_MESSAGES: u32 = 50;
/// An offer is due once this many seconds lie between now and the last
/// offer, or the session's start, in either direction of the clock (Т4 а).
pub const REKEY_AFTER_SECS: u64 = 7 * 24 * 60 * 60;
/// An outstanding offer is made again once this many seconds lie between
/// now and the time it was made, in either direction of the clock.
pub const REOFFER_AFTER_SECS: u64 = 24 * 60 * 60;
/// The rekey is overdue after this many offers in a row without an accepted
/// answer, once the peer was heard after the last of them (design 8.5).
pub const REKEY_OVERDUE_OFFERS: u32 = 3;
/// The rekey is stalled once an offer has been due by the clock for this many
/// seconds, neither answered nor made (design 8.5).
pub const REKEY_STALLED_AFTER_SECS: u64 = 24 * 60 * 60;

/// `ctl_type` of a plaintext without a control block.
pub const CTL_NONE: u8 = 0x00;
/// `ctl_type` of a PQ_OFFER.
pub const CTL_PQ_OFFER: u8 = 0x11;
/// `ctl_type` of a PQ_ANSWER.
pub const CTL_PQ_ANSWER: u8 = 0x12;
/// Length of a PQ_OFFER body: `offer_id(4) ‖ key_type(1) ‖ ek(1568)`.
pub const PQ_OFFER_BODY_LEN: usize = 4 + 1 + PQ_PUBLIC_KEY_LEN;
/// Length of a PQ_ANSWER body: `offer_id(4) ‖ ct(1568)`.
pub const PQ_ANSWER_BODY_LEN: usize = 4 + PQ_CIPHERTEXT_LEN;
/// Length of the session's associated data, `IK_A ‖ IK_B`, which the calls
/// that compute the rekey transcript require.
pub const REKEY_AD_LEN: usize = 64;

/// Label of the rekey transcript, 29 bytes.
const TRANSCRIPT_DOMAIN: &[u8; 29] = b"arcium/pq-rekey-transcript/v3";
/// First part of the `info` of the mixing root step, 27 bytes.
const ROOT_PQ_INFO: &[u8; 27] = b"DoubleRatchet/RootKDF-PQ/v3";

/// Which side of a version-3 session a ratchet is (design section 6): the
/// initiator, made by [`DoubleRatchet::init_alice_v3`], which alone offers,
/// or the responder, made by [`DoubleRatchet::init_bob_v3`], which answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyRole {
    Initiator,
    Responder,
}

/// The rekey state of a version-3 ratchet (design section 7).
#[derive(Clone)]
pub(super) struct Rekey {
    /// Mixing root steps this session has made.
    pub(super) pq_epoch: u32,
    /// The secret of an answered offer, not yet mixed in.
    pub(super) pending: Option<PendingSecret>,
    pub(super) side: RekeySide,
}

/// `(offer_id, SS, th)`. `SS` wipes on drop; `th` is a hash of public values.
#[derive(Clone)]
pub(super) struct PendingSecret {
    pub(super) offer_id: u32,
    pub(super) ss: Zeroizing<[u8; 32]>,
    pub(super) th: [u8; 32],
}

#[derive(Clone)]
pub(super) enum RekeySide {
    Initiator(InitiatorRekey),
    Responder(ResponderRekey),
}

/// What only the session's initiator holds: it alone offers.
#[derive(Clone)]
pub(super) struct InitiatorRekey {
    /// Ratchet messages sent or received since the last switch, or since the
    /// session began.
    pub(super) since_switch: u32,
    /// Time of the last offer, or of the session's start (seconds, this
    /// device's clock).
    pub(super) last_offer_time: u64,
    /// The last `offer_id` used; 0 before the first offer.
    pub(super) last_offer_id: u32,
    /// The ML-KEM seed `d ‖ z` of the outstanding offer, whose id is
    /// `last_offer_id`. Wipes on drop.
    pub(super) seed: Option<Zeroizing<[u8; PQ_SEED_LEN]>>,
    /// Offers made since an answer was last accepted.
    pub(super) offers_unanswered: u32,
    /// Whether a message of the peer was accepted since the last offer.
    pub(super) peer_heard: bool,
}

/// What only the session's responder holds.
#[derive(Clone)]
pub(super) struct ResponderRekey {
    /// The last `offer_id` answered; 0 before the first answer.
    pub(super) last_answered: u32,
    /// The offer an answer is owed to. The key passed the FIPS 203 check
    /// when the offer was accepted.
    pub(super) owed: Option<(u32, Box<PqPublicKey>)>,
}

/// What one mixing root step uses, taken out of the state as the step
/// begins. Dropping it wipes `SS`.
pub(super) struct Mixing {
    ss: Zeroizing<[u8; 32]>,
    th: [u8; 32],
    pq_epoch_new: u32,
}

/// The rekey transcript hash `th` (design section 5), over 3238 bytes:
///
/// ```text
/// SHA-256("arcium/pq-rekey-transcript/v3"(29) ‖ 0x03 ‖ 0x03
///         ‖ 0x01 ‖ IK_A(32) ‖ 0x01 ‖ IK_B(32)
///         ‖ offer_id(4) ‖ 0x03 ‖ ek(1568) ‖ ct(1568))
/// ```
///
/// `ad` is the session's associated data, the initiator's identity key then
/// the responder's. Each side passes the values it holds itself (design
/// 5.1): its own record of the offer id, the key of its own seed or the key
/// it stored with the offer, and the ciphertext it made or received inside
/// an authenticated message.
pub(super) fn transcript_hash(
    ad: &[u8; REKEY_AD_LEN],
    offer_id: u32,
    ek: &[u8; PQ_PUBLIC_KEY_LEN],
    ct: &[u8; PQ_CIPHERTEXT_LEN],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_DOMAIN);
    h.update([PROTOCOL_VERSION_V3, CIPHER_SUITE_V3]);
    h.update([KEY_TYPE_X25519]);
    h.update(&ad[..32]);
    h.update([KEY_TYPE_X25519]);
    h.update(&ad[32..]);
    h.update(offer_id.to_be_bytes());
    h.update([KEY_TYPE_ML_KEM_1024]);
    h.update(ek);
    h.update(ct);
    h.finalize().into()
}

/// The mixing root step (design section 5):
///
/// ```text
/// HKDF-SHA256(salt = rk, ikm = dh_out(32) ‖ SS(32),
///             info = "DoubleRatchet/RootKDF-PQ/v3"(27) ‖ pq_epoch_new(4) ‖ th(32))
/// ```
///
/// split into `(new root key, new chain key)` as the ordinary step is. The
/// input block, the pseudorandom key and the output block are wiped, as in
/// `kdf_rk`.
pub(super) fn kdf_rk_pq(
    rk: &[u8; 32],
    dh_out: &[u8; 32],
    ss: &[u8; 32],
    pq_epoch_new: u32,
    th: &[u8; 32],
) -> (RootKey, ChainKey) {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh_out);
    ikm[32..].copy_from_slice(ss);
    let mut info = [0u8; 27 + 4 + 32];
    info[..27].copy_from_slice(ROOT_PQ_INFO);
    info[27..31].copy_from_slice(&pq_epoch_new.to_be_bytes());
    info[31..].copy_from_slice(th);

    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(rk), &ikm[..]);
    prk.as_mut_slice().zeroize();
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut okm[..]).expect("hkdf expand");
    let mut new_rk = Zeroizing::new([0u8; 32]);
    let mut new_ck = Zeroizing::new([0u8; 32]);
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..]);
    (new_rk, new_ck)
}

impl Mixing {
    /// The mixing root step with this secret.
    pub(super) fn root_step(&self, rk: &[u8; 32], dh_out: &[u8; 32]) -> (RootKey, ChainKey) {
        kdf_rk_pq(rk, dh_out, &self.ss, self.pq_epoch_new, &self.th)
    }
}

/// The session's associated data as the two identity keys, or the refusal of
/// the calls that compute `th` (design 5.1).
fn rekey_ad(ad: &[u8]) -> Result<&[u8; REKEY_AD_LEN], RatchetError> {
    ad.try_into().map_err(|_| RatchetError::RekeyAd)
}

/// The encapsulation key of a seed.
fn public_key_of_seed(seed: &[u8; PQ_SEED_LEN]) -> PqPublicKey {
    PqPrekeySecret::from_seed(zeroize::Zeroizing::new(*seed)).public_key()
}

impl DoubleRatchet {
    /// The initiator's ratchet of a version-3 session, which makes the
    /// offers. `now` is the time of the
    /// session's start in seconds by this device's clock; the 7-day rule
    /// counts from it until the first offer.
    pub fn init_alice_v3(sk: &[u8; 32], their_initial_dh: PublicKey, now: u64) -> Self {
        let mut ratchet = Self::initiator_without_rekey(sk, their_initial_dh);
        ratchet.rekey = Some(Rekey {
            pq_epoch: 0,
            pending: None,
            side: RekeySide::Initiator(InitiatorRekey {
                since_switch: 0,
                last_offer_time: now,
                last_offer_id: 0,
                seed: None,
                offers_unanswered: 0,
                peer_heard: false,
            }),
        });
        ratchet
    }

    /// The responder's ratchet of a version-3 session, which answers
    /// offers. It stores no time.
    pub fn init_bob_v3(sk: &[u8; 32], our_initial_dh: StaticSecret) -> Self {
        let mut ratchet = Self::responder_without_rekey(sk, our_initial_dh);
        ratchet.rekey = Some(Rekey {
            pq_epoch: 0,
            pending: None,
            side: RekeySide::Responder(ResponderRekey {
                last_answered: 0,
                owed: None,
            }),
        });
        ratchet
    }

    /// Which side of its session this ratchet is (`None` only without a
    /// rekey state, which no ratchet handed out is). Read by `core-protocol`, which refuses a session
    /// record whose own role differs (design section 7).
    pub fn rekey_role(&self) -> Option<RekeyRole> {
        self.rekey.as_ref().map(|r| match r.side {
            RekeySide::Initiator(_) => RekeyRole::Initiator,
            RekeySide::Responder(_) => RekeyRole::Responder,
        })
    }

    /// The number of mixing root steps this session has made (`None` only
    /// without a rekey state, which no ratchet handed out is). Local state,
    /// never sent.
    pub fn pq_epoch(&self) -> Option<u32> {
        self.rekey.as_ref().map(|r| r.pq_epoch)
    }

    fn initiator(&self) -> Option<(&Rekey, &InitiatorRekey)> {
        match self.rekey.as_ref() {
            Some(rekey) => match &rekey.side {
                RekeySide::Initiator(i) => Some((rekey, i)),
                RekeySide::Responder(_) => None,
            },
            None => None,
        }
    }

    fn responder(&self) -> Option<(&Rekey, &ResponderRekey)> {
        match self.rekey.as_ref() {
            Some(rekey) => match &rekey.side {
                RekeySide::Responder(r) => Some((rekey, r)),
                RekeySide::Initiator(_) => None,
            },
            None => None,
        }
    }

    /// Whether an offer is due at `now` (seconds, this device's clock), by
    /// the rules of design section 6. Only ever true on the initiator of a
    /// version-3 session. Reads state only.
    pub fn offer_due(&self, now: u64) -> bool {
        let Some((rekey, i)) = self.initiator() else {
            return false;
        };
        // Rule 1: the session has received. Rule 2 (rule A): no pending
        // secret. Counters do not wrap.
        if self.ckr.is_none()
            || rekey.pending.is_some()
            || i.last_offer_id == u32::MAX
            || rekey.pq_epoch == u32::MAX
        {
            return false;
        }
        let elapsed = now.abs_diff(i.last_offer_time);
        if i.seed.is_some() {
            elapsed >= REOFFER_AFTER_SECS
        } else {
            i.since_switch >= REKEY_AFTER_MESSAGES
                || (i.since_switch >= 1 && elapsed >= REKEY_AFTER_SECS)
        }
    }

    /// Whether this responder owes an answer to an offer. Reads state only.
    pub fn answer_owed(&self) -> bool {
        self.responder().is_some_and(|(_, r)| r.owed.is_some())
    }

    /// Whether this initiator has made an offer whose answer it has not
    /// accepted. Reads state only.
    pub fn offer_outstanding(&self) -> bool {
        self.initiator().is_some_and(|(_, i)| i.seed.is_some())
    }

    /// Whether a secret of an answered offer is held and not yet mixed in.
    /// Reads state only.
    pub fn pending_secret_held(&self) -> bool {
        self.rekey.as_ref().is_some_and(|r| r.pending.is_some())
    }

    /// Whether the rekey is overdue (design 8.5): [`REKEY_OVERDUE_OFFERS`] or
    /// more offers in a row stayed without an accepted answer, and a message
    /// of the peer was accepted after the last of them. Only the initiator
    /// can know. Reads state only.
    pub fn rekey_overdue(&self) -> bool {
        self.initiator()
            .is_some_and(|(_, i)| i.offers_unanswered >= REKEY_OVERDUE_OFFERS && i.peer_heard)
    }

    /// Whether an offer was made after [`REKEY_OVERDUE_OFFERS`] others in a
    /// row had stayed without an accepted answer, and none was accepted
    /// since. If the rekey was overdue before that offer, it did not end by
    /// it: only what [`rekey_overdue`](Self::rekey_overdue) knows of the peer
    /// being heard starts again. Reads state only.
    pub fn offered_past_overdue(&self) -> bool {
        self.initiator().is_some_and(|(_, i)| i.offers_unanswered > REKEY_OVERDUE_OFFERS)
    }

    /// Whether the rekey is stalled at `now` (seconds, this device's clock):
    /// an offer has been due by the clock for [`REKEY_STALLED_AFTER_SECS`]
    /// and was not made, though a message of the peer was accepted since the
    /// last one (design 8.5). That is 2 days after an outstanding offer, or
    /// 8 days after the last offer (or the session's start) if none is
    /// outstanding. [`rekey_overdue`](Self::rekey_overdue), which counts
    /// offers, cannot see it. Only the initiator can know. Reads state only.
    pub fn rekey_stalled(&self, now: u64) -> bool {
        self.offer_due(now)
            && self.initiator().is_some_and(|(_, i)| {
                let due_after = if i.seed.is_some() { REOFFER_AFTER_SECS } else { REKEY_AFTER_SECS };
                i.peer_heard && now.abs_diff(i.last_offer_time) >= due_after + REKEY_STALLED_AFTER_SECS
            })
    }

    /// Encrypts `prefix ‖ payload` as one version-3 plaintext and counts the
    /// message towards the initiator's schedule. The joined plaintext is
    /// held in a wiping buffer of its final size.
    pub(super) fn encrypt_with_prefix(
        &mut self,
        prefix: &[u8],
        payload: &[u8],
        ad: &[u8],
    ) -> Result<(Header, Vec<u8>), RatchetError> {
        let mut plaintext = zeroize::Zeroizing::new(Vec::with_capacity(prefix.len() + payload.len()));
        plaintext.extend_from_slice(prefix);
        plaintext.extend_from_slice(payload);
        let out = self.seal(&plaintext, ad)?;
        self.count_message();
        Ok(out)
    }

    /// One more ratchet message sent or received (the initiator's count).
    fn count_message(&mut self) {
        if let Some(Rekey { side: RekeySide::Initiator(i), .. }) = self.rekey.as_mut() {
            i.since_switch = i.since_switch.saturating_add(1);
        }
    }

    /// Makes an offer and encrypts it before `payload` (design sections 6
    /// and 8.1). Refuses with [`RatchetError::NoOfferDue`], changing
    /// nothing, unless [`offer_due`](Self::offer_due) at `now`.
    ///
    /// The offer's id is the last one plus 1; a fresh 64-byte seed from the
    /// operating system gives the key pair; the seed and `now` are stored,
    /// and an outstanding seed is replaced, which wipes it.
    pub fn encrypt_offer(
        &mut self,
        payload: &[u8],
        ad: &[u8],
        now: u64,
    ) -> Result<(Header, Vec<u8>), RatchetError> {
        let Some((_, i)) = self.initiator().filter(|_| self.offer_due(now)) else {
            return Err(RatchetError::NoOfferDue);
        };
        // `offer_due` refuses at `u32::MAX`.
        let offer_id = i.last_offer_id + 1;
        let mut seed = Zeroizing::new([0u8; PQ_SEED_LEN]);
        OsRng.fill_bytes(&mut seed[..]);
        let ek = public_key_of_seed(&seed);

        let mut prefix = [0u8; 1 + PQ_OFFER_BODY_LEN];
        prefix[0] = CTL_PQ_OFFER;
        prefix[1..5].copy_from_slice(&offer_id.to_be_bytes());
        prefix[5] = KEY_TYPE_ML_KEM_1024;
        prefix[6..].copy_from_slice(ek.as_bytes());
        let out = self.encrypt_with_prefix(&prefix, payload, ad)?;

        if let Some(Rekey { side: RekeySide::Initiator(i), .. }) = self.rekey.as_mut() {
            i.last_offer_id = offer_id;
            // The assignment drops, and so wipes, an outstanding seed.
            i.seed = Some(seed);
            i.last_offer_time = now;
            i.offers_unanswered = i.offers_unanswered.saturating_add(1);
            i.peer_heard = false;
        }
        Ok(out)
    }

    /// Answers the owed offer and encrypts the answer before `payload`
    /// (design sections 6 and 8.1). Refuses with
    /// [`RatchetError::NoAnswerOwed`] unless an answer is owed, and with
    /// [`RatchetError::RekeyAd`] unless `ad` is the 64-byte session
    /// associated data; either way nothing is changed.
    ///
    /// Encapsulates to the stored key; the pending secret becomes
    /// `(offer_id, SS, th)`, replacing an earlier one, which is wiped; the
    /// owed entry is cleared and the id becomes the last answered one.
    pub fn encrypt_answer(
        &mut self,
        payload: &[u8],
        ad: &[u8],
    ) -> Result<(Header, Vec<u8>), RatchetError> {
        let Some((offer_id, ek)) = self.responder().and_then(|(_, r)| r.owed.as_ref()) else {
            return Err(RatchetError::NoAnswerOwed);
        };
        let offer_id = *offer_id;
        let session_ad = rekey_ad(ad)?;
        let (ct, ss) = ek.encapsulate();
        let th = transcript_hash(session_ad, offer_id, ek.as_bytes(), &ct);

        let mut prefix = [0u8; 1 + PQ_ANSWER_BODY_LEN];
        prefix[0] = CTL_PQ_ANSWER;
        prefix[1..5].copy_from_slice(&offer_id.to_be_bytes());
        prefix[5..].copy_from_slice(&ct);
        let out = self.encrypt_with_prefix(&prefix, payload, ad)?;

        if let Some(rekey) = self.rekey.as_mut() {
            // The assignment drops, and so wipes, an earlier pending secret.
            rekey.pending = Some(PendingSecret {
                offer_id,
                ss: Zeroizing::new(*ss),
                th,
            });
            if let RekeySide::Responder(r) = &mut rekey.side {
                r.owed = None;
                r.last_answered = offer_id;
            }
        }
        Ok(out)
    }

    /// Whether the responder tries this header with the mixing step first
    /// (rule C): it holds a pending secret and the header names a new
    /// ratchet key whose message key is not stored.
    fn tries_mixing_first(&self, header: &Header) -> bool {
        let Some((rekey, _)) = self.responder() else {
            return false;
        };
        rekey.pending.is_some()
            && rekey.pq_epoch < u32::MAX
            && !self.skipped.contains_key(&(header.dh, header.n))
            && self.dhr.is_none_or(|dhr| *dhr.as_bytes() != header.dh)
    }

    /// Whether the initiator makes its new sending chain by the mixing step:
    /// it holds a pending secret as the DH ratchet step begins.
    pub(super) fn initiator_mixes(&self) -> bool {
        self.initiator()
            .is_some_and(|(rekey, _)| rekey.pending.is_some() && rekey.pq_epoch < u32::MAX)
    }

    /// Takes the pending secret for a mixing root step: `pq_epoch` rises by
    /// one, the pending secret leaves the state, and the initiator's count
    /// of messages since the last switch starts again. `None`, changing
    /// nothing, without a pending secret or at the last `pq_epoch`.
    ///
    /// The step gets a copy of `SS`, wiped when the returned value drops,
    /// and the state's own copy is dropped where it lies, which wipes it
    /// there. Moving it out instead (`Option::take`) would leave its bytes
    /// in the state for as long as the session lives.
    pub(super) fn begin_mixing(&mut self) -> Option<Mixing> {
        let rekey = self.rekey.as_mut()?;
        let pq_epoch_new = rekey.pq_epoch.checked_add(1)?;
        let pending = rekey.pending.as_ref()?;
        let mixing = Mixing {
            ss: pending.ss.clone(),
            th: pending.th,
            pq_epoch_new,
        };
        // Dropped in place: the assignment wipes the state's copy of `SS`.
        rekey.pending = None;
        rekey.pq_epoch = pq_epoch_new;
        if let RekeySide::Initiator(i) = &mut rekey.side {
            i.since_switch = 0;
        }
        Some(mixing)
    }

    /// `decrypt` and `decrypt_far`: the trial of design section 5 and the
    /// control block of 4.2, with commit-on-success. Every field, the rekey
    /// state included, is part of the copy that is put back on failure; the
    /// unused copy's key fields wipe themselves as it is dropped, on return
    /// and on unwinding alike.
    pub(super) fn decrypt_reaching_v3(
        &mut self,
        header: &Header,
        ciphertext: &[u8],
        ad: &[u8],
        reach: u32,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, RatchetError> {
        let mut snapshot = self.snapshot();
        if self.tries_mixing_first(header) {
            let first = self
                .decrypt_inner(header, ciphertext, ad, reach, true)
                .and_then(|plaintext| self.accept_v3(plaintext, ad));
            match first {
                Ok(payload) => return Ok(payload),
                Err(_) => {
                    self.restore(snapshot);
                    snapshot = self.snapshot();
                }
            }
        }
        let second = self
            .decrypt_inner(header, ciphertext, ad, reach, false)
            .and_then(|plaintext| self.accept_v3(plaintext, ad));
        match second {
            Ok(payload) => Ok(payload),
            Err(e) => {
                self.restore(snapshot);
                Err(e)
            }
        }
    }

    /// What a version-3 ratchet does with a plaintext the AEAD authenticated
    /// (design 4.2): counts the message, reads the control prefix, applies a
    /// control block by the rules of section 6 and returns the payload only.
    ///
    /// A malformed prefix (an empty plaintext, an unknown `ctl_type`, a
    /// plaintext shorter than the body of its type) applies nothing and
    /// gives an empty payload. A well-formed block that is not applicable is
    /// ignored and the payload returned. The only error is
    /// [`RatchetError::RekeyAd`], when an answer would be applied and `ad`
    /// is not the 64-byte session associated data; the caller then puts the
    /// state back.
    fn accept_v3(
        &mut self,
        plaintext: zeroize::Zeroizing<Vec<u8>>,
        ad: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, RatchetError> {
        self.count_message();
        if let Some(Rekey { side: RekeySide::Initiator(i), .. }) = self.rekey.as_mut() {
            i.peer_heard = true;
        }
        let body_len = match plaintext.first() {
            Some(&CTL_NONE) => 0,
            Some(&CTL_PQ_OFFER) => PQ_OFFER_BODY_LEN,
            Some(&CTL_PQ_ANSWER) => PQ_ANSWER_BODY_LEN,
            _ => return Ok(zeroize::Zeroizing::new(Vec::new())),
        };
        let Some((body, payload)) = plaintext[1..].split_at_checked(body_len) else {
            return Ok(zeroize::Zeroizing::new(Vec::new()));
        };
        match plaintext[0] {
            CTL_PQ_OFFER => self.apply_offer(body),
            CTL_PQ_ANSWER => self.apply_answer(body, ad)?,
            _ => {}
        }
        Ok(zeroize::Zeroizing::new(payload.to_vec()))
    }

    /// Responder on PQ_OFFER (design section 6, rule B): stores
    /// `(offer_id, ek)` as owed, in place of an earlier owed one, if the id
    /// is above the last one answered and above the one still owed. Ignored
    /// by the initiator, with another `key_type` than `0x03`, with a key
    /// that fails the check of FIPS 203 section 7.2, and at the last
    /// `pq_epoch`.
    fn apply_offer(&mut self, body: &[u8]) {
        let Some(Rekey { pq_epoch, side: RekeySide::Responder(r), .. }) = self.rekey.as_mut() else {
            return;
        };
        let offer_id = u32::from_be_bytes(body[..4].try_into().expect("4 bytes"));
        if body[4] != KEY_TYPE_ML_KEM_1024 || *pq_epoch == u32::MAX {
            return;
        }
        let Ok(ek) = PqPublicKey::from_bytes(&body[5..]) else {
            return;
        };
        let above_owed = r.owed.as_ref().is_none_or(|(owed, _)| offer_id > *owed);
        if offer_id > r.last_answered && above_owed {
            r.owed = Some((offer_id, Box::new(ek)));
        }
    }

    /// Initiator on PQ_ANSWER (design section 6): only if the id is the
    /// outstanding one and no pending secret is held, decapsulates with the
    /// seed, stores the pending secret and wipes the seed. `th` is built
    /// from the key of this side's own seed, its own record of the id and
    /// the ciphertext received (design 5.1). Anything else is ignored.
    fn apply_answer(&mut self, body: &[u8], ad: &[u8]) -> Result<(), RatchetError> {
        let Some(Rekey { pending, side: RekeySide::Initiator(i), .. }) = self.rekey.as_mut() else {
            return Ok(());
        };
        let offer_id = u32::from_be_bytes(body[..4].try_into().expect("4 bytes"));
        if offer_id != i.last_offer_id || pending.is_some() {
            return Ok(());
        }
        let Some(seed) = i.seed.as_ref() else {
            return Ok(());
        };
        let session_ad = rekey_ad(ad)?;
        let ct: &[u8; PQ_CIPHERTEXT_LEN] = body[4..].try_into().expect("the body's length was checked");
        // One expansion of the seed gives both the secret and this side's
        // own key for `th`.
        let secret = PqPrekeySecret::from_seed(zeroize::Zeroizing::new(**seed));
        let (ss, ek) = secret.decapsulate_with_public_key(ct);
        let th = transcript_hash(session_ad, i.last_offer_id, ek.as_bytes(), ct);
        *pending = Some(PendingSecret {
            offer_id: i.last_offer_id,
            ss: Zeroizing::new(*ss),
            th,
        });
        // Dropping the seed wipes it.
        i.seed = None;
        i.offers_unanswered = 0;
        Ok(())
    }
}
