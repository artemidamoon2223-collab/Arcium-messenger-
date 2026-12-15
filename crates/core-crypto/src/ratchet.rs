//! Double Ratchet implementation (Signal spec).
//!
//! Differences from the Python prototype this is based on:
//!   1. Chain keys after a DH ratchet step are derived correctly so that
//!      sender's CKs == receiver's CKr (the Python version used identical
//!      labels on both sides, which silently broke any cross-direction
//!      message after a DH step).
//!   2. Skipped message keys are indexed by `(their_dh_pk, n)`, so messages
//!      that arrive late after a chain switch can still be decrypted.
//!   3. The header (DH || PN || N) is bound to the ciphertext via AEAD AAD,
//!      preventing an active attacker from substituting headers.
//!
//! Every ratchet is made by `init_alice_v3` or `init_bob_v3` (or restored
//! from the record of one) and also runs the post-quantum rekey of version 3
//! (module `rekey`). The version-2 ratchet, which had no rekey state and
//! wrote its plaintexts without a control prefix, was removed with its
//! constructors and its record formats (owner's decision Р75 а).

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use crate::rng::os_rng;
use sha2::Sha256;
use std::ops::Range;
use indexmap::IndexMap;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};
// Unit tests swap in a counting stand-in with the same behaviour; see `probe`.
#[cfg(test)]
use self::probe::Zeroizing;
#[cfg(not(test))]
use zeroize::Zeroizing;

mod checkpoint;
#[cfg(test)]
mod golden;
#[cfg(test)]
mod probe;
mod rekey;
#[cfg(test)]
mod rekey_tests;
pub use checkpoint::{
    CheckpointError, MAX_RESUMABLE_NR, MAX_SKIPPED_KEYS, RATCHET_CHECKPOINT_V3,
    RATCHET_CHECKPOINT_V3_MAX_LEN,
};
pub use rekey::{
    RekeyRole, CTL_NONE, CTL_PQ_ANSWER, CTL_PQ_OFFER, PQ_ANSWER_BODY_LEN, PQ_OFFER_BODY_LEN, REKEY_AD_LEN,
    REKEY_AFTER_MESSAGES, REKEY_AFTER_SECS, REKEY_OVERDUE_OFFERS, REOFFER_AFTER_SECS,
};

/// Max number of message keys that may be skipped within a single receiving
/// chain by [`DoubleRatchet::decrypt`], and the most keys one skip stores.
pub const MAX_SKIP: u32 = 1000;
/// Max number of positions [`DoubleRatchet::decrypt_far`] may skip within a
/// single receiving chain (tracker R-14). Only the keys of the last
/// [`MAX_SKIP`] skipped positions are stored; the earlier ones are derived
/// and dropped, so their messages can no longer be decrypted. Bounds the work
/// one message can cost before it is authenticated: one far skip derives at
/// most this many chain keys per chain it crosses.
pub const MAX_FAR_SKIP: u32 = 100_000;

/// Earlier receiving chains a ratchet remembers, newest last: the peer's
/// ratchet key of each and the position it ended at (the `pn` of the header
/// that started the next chain). Used to tell that a late message of such a
/// chain can never be read here ([`DoubleRatchet::is_beyond_recall`]), and
/// that a header of one needs no far skip and names no forgotten chain
/// ([`DoubleRatchet::needs_far_skip`],
/// [`DoubleRatchet::names_forgotten_chain`]; tracker R-21). Public keys and
/// counters only, no secret. A receiving
/// chain is left once per exchange (the peer writes again after reading this
/// side), so this covers about the last 32 exchanges.
/// The limit is part of the record format (`RATCHET_STATE_V3`): a build that
/// remembered fewer refuses a record holding more.
pub const MAX_PREV_CHAINS: usize = 32;
/// Header is: DH public key (32) || PN (4) || N (4).
pub const HEADER_SIZE: usize = 32 + 4 + 4;
/// XChaCha20Poly1305 nonce size.
pub const NONCE_SIZE: usize = 24;

// Secret 32-byte keys are held in `Zeroizing`, so each one is wiped when its
// owner is dropped: at the end of the operation for a temporary, when it is
// replaced or evicted for a live one, and on unwinding. `Zeroizing` is not
// `Copy`, so a copy of a key is always spelled out (`clone`) and a borrow is
// the default.
type ChainKey = Zeroizing<[u8; 32]>;
type MessageKey = Zeroizing<[u8; 32]>;

/// The key of the placeholder entry [`overwrite_spare_slot`] writes: an
/// all-zero DH key and the last message number, which no stored key has in
/// practice (a chain would have to reach `u32::MAX`).
const PLACEHOLDER: ([u8; 32], u32) = ([0; 32], u32::MAX);

/// After `shift_remove`, which moves every later entry one slot down, the
/// slot just past the last entry is spare capacity that still holds a copy
/// of the last key (H-6). Pushing a placeholder entry writes over that
/// slot, and popping it again leaves only the placeholder's zero key there.
/// The store is unchanged afterwards. Skipped if the placeholder's key is
/// stored (`insert` would then overwrite that entry in place), and if the
/// map reports no room (`insert` could then grow its buffer). That room is
/// the smaller of the entries buffer and the index table, and the table can
/// run out of growth before the buffer does after many removals (it
/// recovers when a key is next inserted): the overwrite is best effort.
fn overwrite_spare_slot(skipped: &mut IndexMap<([u8; 32], u32), MessageKey>) {
    if skipped.len() >= skipped.capacity() || skipped.contains_key(&PLACEHOLDER) {
        return;
    }
    skipped.insert(PLACEHOLDER, Zeroizing::new([0; 32]));
    drop(skipped.pop());
}

/// A copy of a skipped-key store with room for `MAX_SKIPPED_KEYS` keys, so
/// that skipping into the copy never grows its buffer (H-6). A plain clone
/// sizes its entries to the source's index table, which can be smaller after
/// many removals, or have none at all for an empty store. Then the keys are
/// cloned into a store reserved in full instead, and the short clone is
/// dropped, which wipes its keys where they lie.
fn copy_skipped(
    skipped: &IndexMap<([u8; 32], u32), MessageKey>,
) -> IndexMap<([u8; 32], u32), MessageKey> {
    if !skipped.is_empty() {
        let copy = skipped.clone();
        if copy.capacity() >= MAX_SKIPPED_KEYS {
            return copy;
        }
    }
    let mut roomy = IndexMap::with_capacity(MAX_SKIPPED_KEYS);
    roomy.extend(skipped.iter().map(|(k, v)| (*k, v.clone())));
    roomy
}
type RootKey = Zeroizing<[u8; 32]>;

#[derive(Debug, Error)]
pub enum RatchetError {
    #[error("AEAD decryption failed")]
    Decryption,
    #[error("skip limit exceeded in receive chain")]
    SkipLimit,
    #[error("malformed header")]
    InvalidHeader,
    #[error("chain not yet initialized; bob must receive first message before sending")]
    NotInitialized,
    /// [`DoubleRatchet::encrypt_offer`] when no offer is due (version 3).
    #[error("no rekey offer is due")]
    NoOfferDue,
    /// [`DoubleRatchet::encrypt_answer`] when no answer is owed (version 3).
    #[error("no rekey answer is owed")]
    NoAnswerOwed,
    /// A call that computes the rekey transcript was given associated data
    /// that is not the session's two identity keys (version 3).
    #[error("associated data is not the 64-byte session associated data")]
    RekeyAd,
}

#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub dh: [u8; 32],
    pub pn: u32,
    pub n: u32,
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        out[0..32].copy_from_slice(&self.dh);
        out[32..36].copy_from_slice(&self.pn.to_be_bytes());
        out[36..40].copy_from_slice(&self.n.to_be_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, RatchetError> {
        if b.len() < HEADER_SIZE {
            return Err(RatchetError::InvalidHeader);
        }
        let mut dh = [0u8; 32];
        dh.copy_from_slice(&b[0..32]);
        let pn = u32::from_be_bytes(b[32..36].try_into().unwrap());
        let n = u32::from_be_bytes(b[36..40].try_into().unwrap());
        Ok(Self { dh, pn, n })
    }
}

/// Every secret field is a wiping type (`StaticSecret`, `Zeroizing`), so
/// dropping a ratchet wipes its keys with no `Drop` code of its own; the
/// `ZeroizeOnDrop` marker below states that. `tests::secret_fields_wipe_on_drop`
/// pins it for `dhs`, `rk`, `cks` and `ckr`, and
/// `rekey_tests::rekey_secrets_wipe_on_drop` for the seed and the pending
/// secret of `rekey`. A ratchet is long-lived state: nothing here is wiped
/// before it is replaced.
pub struct DoubleRatchet {
    dhs: StaticSecret,           // our current DH secret
    dhr: Option<PublicKey>,      // their last seen DH public
    rk: RootKey,
    cks: Option<ChainKey>,       // sending chain key
    ckr: Option<ChainKey>,       // receiving chain key
    ns: u32,                     // messages sent in current sending chain
    nr: u32,                     // messages received in current receiving chain
    pn: u32,                     // messages sent in previous sending chain (sent in header so peer can skip)
    skipped: IndexMap<([u8; 32], u32), MessageKey>,
    max_skipped: usize,
    /// Earlier receiving chains, oldest first, at most [`MAX_PREV_CHAINS`]:
    /// (peer ratchet key, end position).
    prev_chains: Vec<([u8; 32], u32)>,
    /// The rekey state (`rekey`). Always present in a ratchet this crate
    /// hands out: `None` only inside a constructor or a record decoder,
    /// before it sets the state (it was also `None` in a version-2 ratchet,
    /// which no code makes any more). Its secrets (a seed, a pending `SS`)
    /// are wiping types.
    rekey: Option<rekey::Rekey>,
}

impl DoubleRatchet {
    /// Alice's side: she already knows Bob's initial DH public key (his signed prekey),
    /// so she can derive the first sending chain immediately. Without the
    /// rekey state: only [`init_alice_v3`](Self::init_alice_v3) calls this,
    /// and sets it.
    fn initiator_without_rekey(sk: &[u8; 32], their_initial_dh: PublicKey) -> Self {
        let dhs = StaticSecret::random_from_rng(&mut os_rng());
        let dh_out = dhs.diffie_hellman(&their_initial_dh);
        let (rk, cks) = kdf_rk(sk, dh_out.as_bytes());
        Self {
            dhs,
            dhr: Some(their_initial_dh),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            // Room for every key up front: a buffer that grows moves the
            // stored keys and frees the old one unwiped (H-6).
            skipped: IndexMap::with_capacity(MAX_SKIPPED_KEYS),
            max_skipped: 2000,
            prev_chains: Vec::new(),
            rekey: None,
        }
    }

    /// Bob's side: he keeps his existing DH keypair (the one tied to his signed prekey),
    /// and only sets up sending/receiving chains when Alice's first message arrives.
    /// Without the rekey state: only [`init_bob_v3`](Self::init_bob_v3)
    /// calls this, and sets it.
    fn responder_without_rekey(sk: &[u8; 32], our_initial_dh: StaticSecret) -> Self {
        Self {
            dhs: our_initial_dh,
            dhr: None,
            rk: Zeroizing::new(*sk),
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            // Room for every key up front: a buffer that grows moves the
            // stored keys and frees the old one unwiped (H-6).
            skipped: IndexMap::with_capacity(MAX_SKIPPED_KEYS),
            max_skipped: 2000,
            prev_chains: Vec::new(),
            rekey: None,
        }
    }

    pub fn our_dh_public(&self) -> PublicKey {
        PublicKey::from(&self.dhs)
    }

    /// Whether a message from the peer has been authenticated. The receiving
    /// chain is created only by a DH ratchet step inside [`decrypt`](Self::decrypt),
    /// which is rolled back unless the message authenticates.
    pub fn has_receiving_chain(&self) -> bool {
        self.ckr.is_some()
    }

    /// Whether this is exactly the state [`init_bob_v3`](Self::init_bob_v3)
    /// creates and nothing has happened to since: no peer ratchet key, no sending or
    /// receiving chain, all counters zero, no skipped keys.
    ///
    /// Such a ratchet has authenticated nothing (a receiving chain appears
    /// only through a decrypt that authenticated) and cannot encrypt
    /// ([`encrypt`](Self::encrypt) returns [`RatchetError::NotInitialized`]),
    /// so it has produced no ciphertext either. Read-only; it says nothing
    /// about the root key or `dhs`, which it does not inspect.
    pub fn is_initial_responder_state(&self) -> bool {
        self.dhr.is_none()
            && self.cks.is_none()
            && self.ckr.is_none()
            && self.ns == 0
            && self.nr == 0
            && self.pn == 0
            && self.skipped.is_empty()
    }

    /// Encrypts `plaintext`, with the control prefix "none" before it,
    /// inside the AEAD (`rekey`).
    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<(Header, Vec<u8>), RatchetError> {
        self.encrypt_with_prefix(&[rekey::CTL_NONE], plaintext, ad)
    }

    /// One message of the sending chain, the plaintext as given.
    fn seal(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<(Header, Vec<u8>), RatchetError> {
        let cks = self.cks.as_ref().ok_or(RatchetError::NotInitialized)?;
        let (new_cks, mk) = kdf_ck(cks);
        // The next chain key is installed first; the old one is wiped as the
        // assignment drops it. `mk` is wiped when this function returns, on
        // success and on the `?` below alike.
        self.cks = Some(new_cks);
        let header = Header {
            dh: *self.our_dh_public().as_bytes(),
            pn: self.pn,
            n: self.ns,
        };
        self.ns += 1;
        let full_ad = concat_ad(ad, &header.to_bytes());
        let ct = aead_encrypt(&mk, plaintext, &full_ad)?;
        Ok((header, ct))
    }

    /// Decrypt with commit-on-success semantics.
    ///
    /// `decrypt_inner` mutates ratchet state (skipped keys, DH ratchet step, chain
    /// advance) *before* the final AEAD authentication result is known. A forged or
    /// unknown-DH message that fails authentication must not desync the session, so
    /// we snapshot all mutable state up front and roll it back on any error. State is
    /// only kept when authentication succeeds.
    ///
    /// The plaintext is owned by a wiping type from the moment the AEAD returns
    /// it (`aead_decrypt`), on the in-order, skipped-key and DH-ratchet paths
    /// alike. The real `zeroize::Zeroizing` is named in full: the unit tests
    /// of this module swap in a stand-in for the 32-byte key containers only.
    ///
    /// The payload alone is returned: the ratchet reads the control prefix,
    /// applies a control block and tries the mixing root step where `rekey`
    /// says so, all inside the same commit-on-success
    /// (`decrypt_reaching_v3`).
    pub fn decrypt(
        &mut self,
        header: &Header,
        ciphertext: &[u8],
        ad: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, RatchetError> {
        self.decrypt_reaching_v3(header, ciphertext, ad, MAX_SKIP)
    }

    /// [`decrypt`](Self::decrypt), but a message may lie up to
    /// [`MAX_FAR_SKIP`] positions ahead in its chain instead of [`MAX_SKIP`]
    /// (tracker R-14). Only the keys of the last `MAX_SKIP` positions it
    /// skips are kept. Such a skip derives up to `MAX_FAR_SKIP` chain keys
    /// per chain before the message is authenticated, so a caller bounds how
    /// often it allows one. A skip beyond `MAX_SKIP` never ends past
    /// [`MAX_RESUMABLE_NR`], so the increment after it cannot overflow the
    /// receive counter. State is kept only when authentication succeeds, as
    /// for `decrypt`.
    pub fn decrypt_far(
        &mut self,
        header: &Header,
        ciphertext: &[u8],
        ad: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, RatchetError> {
        self.decrypt_reaching_v3(header, ciphertext, ad, MAX_FAR_SKIP)
    }

    /// Whether decrypting a message with `header` needs a skip of more than
    /// [`MAX_SKIP`] positions in a chain, which [`decrypt`](Self::decrypt)
    /// refuses and [`decrypt_far`](Self::decrypt_far) may allow. Reads state
    /// only; changes nothing. Never for a header of one of the remembered
    /// earlier chains: no skip can read it (its stored keys are all there
    /// is), so it is left to [`is_beyond_recall`](Self::is_beyond_recall)
    /// (R-21).
    pub fn needs_far_skip(&self, header: &Header) -> bool {
        if self.skipped.contains_key(&(header.dh, header.n))
            || self.prev_chains.iter().any(|(dh, _)| *dh == header.dh)
        {
            return false;
        }
        let near = |nr: u32, until: u32| nr.saturating_add(MAX_SKIP) >= until;
        match self.dhr {
            Some(dhr) if *dhr.as_bytes() == header.dh => !near(self.nr, header.n),
            // A new chain: the old one is skipped to `pn`, the new one from 0.
            _ => !near(self.nr, header.pn) || !near(0, header.n),
        }
    }

    /// One attempt at a message, without the rollback (the caller,
    /// `decrypt_reaching_v3`, snapshots and restores): the plaintext as the
    /// AEAD returns it, control prefix included. `mix_receiving` is the
    /// responder's first attempt (rule C of `rekey`): a DH ratchet step
    /// makes the receiving chain by the mixing root step.
    fn decrypt_inner(
        &mut self,
        header: &Header,
        ciphertext: &[u8],
        ad: &[u8],
        reach: u32,
        mix_receiving: bool,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, RatchetError> {
        let full_ad = concat_ad(ad, &header.to_bytes());

        // 1. Check skipped keys first (handles out-of-order and across-chain late arrivals).
        // `shift_remove` keeps insertion order, which `trim_skipped` relies on
        // to evict the oldest key first (R-23).
        if let Some(mk) = self.skipped.shift_remove(&(header.dh, header.n)) {
            overwrite_spare_slot(&mut self.skipped);
            return aead_decrypt(&mk, ciphertext, &full_ad);
        }

        // 2. New peer DH key? Do receiving DH ratchet step.
        let need_dh = match self.dhr {
            Some(dhr) => *dhr.as_bytes() != header.dh,
            None => true,
        };
        if need_dh {
            // Save remaining keys from the old chain (so late messages from old chain still decrypt).
            self.skip_message_keys(header.pn, reach)?;
            self.leave_chain(&header.dh, header.pn);
            self.dh_ratchet_step_with(PublicKey::from(header.dh), mix_receiving)?;
        }

        // 3. Skip ahead in the current chain to header.n.
        self.skip_message_keys(header.n, reach)?;

        // 4. Derive the message key.
        let ckr = self.ckr.as_ref().ok_or(RatchetError::NotInitialized)?;
        let (new_ckr, mk) = kdf_ck(ckr);
        self.ckr = Some(new_ckr);
        self.nr += 1;

        aead_decrypt(&mk, ciphertext, &full_ad)
    }

    /// Whether a message with `header` can never be decrypted by this
    /// ratchet because its key is gone: the header names a position behind
    /// the next expected one of the current receiving chain, or behind the
    /// end of one of the last [`MAX_PREV_CHAINS`] chains left, and that
    /// position's key is not among the skipped keys (it was used, evicted
    /// when the store was full, or dropped by a far skip). Reads state only;
    /// changes nothing. A position at or past a left chain's end is `false`:
    /// the peer sent nothing there. A header of an older chain is not
    /// recognised here (`false`); see
    /// [`names_forgotten_chain`](Self::names_forgotten_chain) (tracker R-21).
    pub fn is_beyond_recall(&self, header: &Header) -> bool {
        let behind = if self.dhr.is_some_and(|dhr| *dhr.as_bytes() == header.dh) {
            header.n < self.nr
        } else {
            self.prev_chains
                .iter()
                .any(|(dh, end)| *dh == header.dh && header.n < *end)
        };
        behind && !self.skipped.contains_key(&(header.dh, header.n))
    }

    /// Whether `header` names a chain this state no longer knows, once it
    /// has a receiving chain: neither the current receiving chain nor one
    /// of the remembered ones, with no stored key for its position and no
    /// far skip needed to reach it. A message of the peer's next chain
    /// decrypts (a DH step needs no history), so a genuine message of this
    /// session with such a header belongs to a chain left more than
    /// [`MAX_PREV_CHAINS`] steps ago, and its key is gone. A forged header
    /// answers `true` as well: the two cannot be told apart, so a caller may
    /// only use this where naming a message that is not the peer's changes
    /// nothing (a GONE message, tracker R-21). `false` until this state has
    /// a receiving chain (it received a message from the peer): an
    /// initiator's state knows the peer's signed prekey as its first
    /// receiving key, and a message under a handshake of the peer's own (a
    /// simultaneous start) would otherwise look forgotten. Reads state only;
    /// changes nothing.
    pub fn names_forgotten_chain(&self, header: &Header) -> bool {
        let (Some(dhr), Some(_)) = (self.dhr, &self.ckr) else {
            return false;
        };
        *dhr.as_bytes() != header.dh
            && !self.prev_chains.iter().any(|(dh, _)| *dh == header.dh)
            && !self.skipped.contains_key(&(header.dh, header.n))
            && !self.needs_far_skip(header)
    }

    /// At a DH step into the chain of `entering`: remembers the receiving
    /// chain being left, which ended at `pn` (R-21), if there is one, and
    /// forgets any earlier record of `entering`. A peer that repeats a
    /// ratchet key would otherwise leave that key both current and
    /// remembered, which no checkpoint holds (`DuplicateChain`); so the
    /// remembered keys stay distinct and never equal the current one.
    fn leave_chain(&mut self, entering: &[u8; 32], pn: u32) {
        self.prev_chains.retain(|(dh, _)| dh != entering);
        if let (Some(old), Some(_)) = (self.dhr, &self.ckr) {
            if self.prev_chains.len() == MAX_PREV_CHAINS {
                self.prev_chains.remove(0);
            }
            self.prev_chains.push((*old.as_bytes(), pn));
        }
    }

    /// Capture all mutable state so a failed `decrypt_inner` can be rolled back.
    fn snapshot(&self) -> RatchetSnapshot {
        RatchetSnapshot {
            dhs: self.dhs.clone(),
            dhr: self.dhr,
            rk: self.rk.clone(),
            cks: self.cks.clone(),
            ckr: self.ckr.clone(),
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            skipped: copy_skipped(&self.skipped),
            prev_chains: self.prev_chains.clone(),
            rekey: self.rekey.clone(),
        }
    }

    /// Put a snapshot back. Each assignment drops the value it replaces, which
    /// wipes the abandoned (mutated) key material of that field.
    fn restore(&mut self, snap: RatchetSnapshot) {
        self.dhs = snap.dhs;
        self.dhr = snap.dhr;
        self.rk = snap.rk;
        self.cks = snap.cks;
        self.ckr = snap.ckr;
        self.ns = snap.ns;
        self.nr = snap.nr;
        self.pn = snap.pn;
        self.skipped = snap.skipped;
        self.prev_chains = snap.prev_chains;
        self.rekey = snap.rekey;
    }

    /// Skips the receiving chain forward to `until`, storing the keys of
    /// the skipped positions, at most `reach` of them ahead of `nr`. Only
    /// the keys of the last [`MAX_SKIP`] positions are stored; with
    /// `reach > MAX_SKIP` the earlier ones are derived and dropped, and the
    /// skip may not end past [`MAX_RESUMABLE_NR`] (the bound that keeps the
    /// increment after it from overflowing `nr`, see `checkpoint`). With
    /// `reach == MAX_SKIP` this is exactly the skip `decrypt` always made.
    fn skip_message_keys(&mut self, until: u32, reach: u32) -> Result<(), RatchetError> {
        let near = self.nr.saturating_add(MAX_SKIP);
        let limit = if reach > MAX_SKIP {
            near.max(self.nr.saturating_add(reach).min(MAX_RESUMABLE_NR))
        } else {
            near
        };
        if limit < until {
            return Err(RatchetError::SkipLimit);
        }
        if self.ckr.is_none() {
            return Ok(());
        }
        let dhr_bytes = *self.dhr.expect("dhr set when ckr is").as_bytes();
        let keep_from = until.saturating_sub(MAX_SKIP).max(self.nr);
        let overwritten_then_evicted = self.make_room(dhr_bytes, keep_from..until);
        let ckr = self.ckr.as_mut().expect("checked above");
        while self.nr < until {
            let (new_ckr, mk) = kdf_ck(ckr);
            // Each assignment wipes the chain key it replaces; the message
            // key moves into `skipped`, where it stays until it is consumed
            // or evicted, or is dropped (wiped) here: when it is older than
            // the last `MAX_SKIP` positions of a far skip, or when the old
            // code would have stored it and evicted it at once.
            *ckr = new_ckr;
            if self.nr >= keep_from && overwritten_then_evicted.binary_search(&self.nr).is_err() {
                self.skipped.insert((dhr_bytes, self.nr), mk);
            }
            self.nr += 1;
        }
        // Only has work left if more keys are skipped than the cap holds.
        self.trim_skipped();
        Ok(())
    }

    /// Standard Signal DH ratchet step on receive:
    ///
    ///   1. Derive new RECEIVING chain from DH(our current DHs, new their DHr).
    ///   2. Generate new local DH keypair.
    ///   3. Derive new SENDING chain from DH(new DHs, new their DHr).
    ///
    /// This guarantees sender's CKs equals receiver's CKr at the matching point.
    ///
    /// What version 3 adds (`rekey`, design section 5): with `mix_receiving`,
    /// the responder's first attempt, step 1 is the mixing root step; and an
    /// initiator that holds a pending secret as the step begins makes step 3
    /// by the mixing root step. Either takes the pending secret out of the
    /// state and raises `pq_epoch`; a failed decrypt puts both back.
    fn dh_ratchet_step_with(&mut self, new_dhr: PublicKey, mix_receiving: bool) -> Result<(), RatchetError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(new_dhr);
        let mix_sending = self.initiator_mixes();

        {
            // `dh_out` (a `SharedSecret`) and a mixing secret are wiped when
            // this block ends.
            let dh_out = self.dhs.diffie_hellman(&new_dhr);
            let mixing = if mix_receiving { self.begin_mixing() } else { None };
            let (rk, ckr) = match &mixing {
                Some(mixing) => mixing.root_step(&self.rk, dh_out.as_bytes()),
                None => kdf_rk(&self.rk, dh_out.as_bytes()),
            };
            self.rk = rk;
            self.ckr = Some(ckr);
        }

        self.dhs = StaticSecret::random_from_rng(&mut os_rng());
        let dh_out = self.dhs.diffie_hellman(&new_dhr);
        let mixing = if mix_sending { self.begin_mixing() } else { None };
        let (rk, cks) = match &mixing {
            Some(mixing) => mixing.root_step(&self.rk, dh_out.as_bytes()),
            None => kdf_rk(&self.rk, dh_out.as_bytes()),
        };
        self.rk = rk;
        self.cks = Some(cks);
        Ok(())
    }

    /// The ordinary DH ratchet step (no mixing on the receiving side), under
    /// the name the unit tests of this module have always called it by.
    #[cfg(test)]
    fn dh_ratchet_step(&mut self, new_dhr: PublicKey) -> Result<(), RatchetError> {
        self.dh_ratchet_step_with(new_dhr, false)
    }

    /// Evict the oldest-inserted keys (FIFO by IndexMap insertion order)
    /// down to `max_skipped`, in one pass: `drain` moves the kept entries
    /// once, where removing one key at a time moved them once per evicted key
    /// (R-25). Dropping the iterator unread drops, and so wipes, each evicted
    /// key.
    fn trim_skipped(&mut self) {
        let excess = self.skipped.len().saturating_sub(self.max_skipped);
        drop(self.skipped.drain(..excess));
    }

    /// Make room for the keys `(dh, n)`, `n` in `ns`, before they are
    /// inserted, so that the result is the one the old code reached by
    /// inserting them all and then evicting the oldest keys (R-25):
    ///
    /// - only keys not yet stored count as new: `insert` overwrites a stored
    ///   one in place (possible only if a header repeats an earlier DH key);
    /// - the oldest `len + new - max_skipped` keys are evicted in one `drain`,
    ///   which drops, and so wipes, each of them;
    /// - a key of `ns` that is stored among those evicted keys was, in the
    ///   old code, overwritten and then evicted. Its `n` is returned (in
    ///   ascending order) so the caller drops the new key instead of storing
    ///   it again.
    ///
    /// While the store is within its cap, the new keys are then written over
    /// exactly the slots the eviction freed at the end of the map's buffer,
    /// so no copies of kept keys stay behind there (H-6).
    fn make_room(&mut self, dh: [u8; 32], ns: Range<u32>) -> Vec<u32> {
        let len = self.skipped.len();
        let stored: Vec<(u32, usize)> = ns
            .clone()
            .filter_map(|n| self.skipped.get_index_of(&(dh, n)).map(|i| (n, i)))
            .collect();
        let new = ns.len() - stored.len();
        let excess = (len + new).saturating_sub(self.max_skipped).min(len);
        drop(self.skipped.drain(..excess));
        stored
            .into_iter()
            .filter(|&(_, i)| i < excess)
            .map(|(n, _)| n)
            .collect()
    }
}

// All secret fields wipe themselves when dropped (see the struct's docs).
impl ZeroizeOnDrop for DoubleRatchet {}

/// Rollback copy of `DoubleRatchet` mutable state, used for commit-on-success
/// decryption. Holds secret key material.
///
/// It needs no `Drop` of its own: every secret field wipes itself. So the copy
/// is wiped whichever way `decrypt` ends — the success path, where it is simply
/// dropped, an error, where `restore` moves it back over the state it replaces,
/// and unwinding. (Unwinding relies on the workspace not setting
/// `panic = "abort"`, a `Cargo.toml` profile setting outside this patch.)
struct RatchetSnapshot {
    dhs: StaticSecret,
    dhr: Option<PublicKey>,
    rk: RootKey,
    cks: Option<ChainKey>,
    ckr: Option<ChainKey>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: IndexMap<([u8; 32], u32), MessageKey>,
    prev_chains: Vec<([u8; 32], u32)>,
    rekey: Option<rekey::Rekey>,
}

/// Root KDF: `HKDF-SHA256(salt = rk, ikm = dh_out, info = "DoubleRatchet/RootKDF/v1")`
/// split into `(new root key, new chain key)`. Both outputs are wiped on drop.
///
/// The HKDF pseudorandom key is a secret intermediate: `Hkdf::new` would drop
/// it unwiped, so it is taken from `extract` and wiped here. The keyed hash
/// state the `hkdf`, `hmac` and `sha2` crates hold is wiped when it drops (their
/// `zeroize` features, pinned in `hash_contract`); what they compute in locals
/// (the key block, the inner digest, the per-block output of `expand`) is not,
/// and cannot be reached from here.
fn kdf_rk(rk: &[u8; 32], dh_out: &[u8]) -> (RootKey, ChainKey) {
    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(rk), dh_out);
    prk.as_mut_slice().zeroize();
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(b"DoubleRatchet/RootKDF/v1", &mut okm[..])
        .expect("hkdf expand");
    let mut new_rk = Zeroizing::new([0u8; 32]);
    let mut new_ck = Zeroizing::new([0u8; 32]);
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..]);
    (new_rk, new_ck)
}

/// Chain KDF: `new chain key = HMAC-SHA256(ck, 0x02)`, `message key =
/// HMAC-SHA256(ck, 0x01)`. Both outputs are wiped on drop.
fn kdf_ck(ck: &[u8; 32]) -> (ChainKey, MessageKey) {
    let mut new_ck = Zeroizing::new([0u8; 32]);
    let mut mk = Zeroizing::new([0u8; 32]);
    hmac_tag(ck, 0x02, &mut new_ck);
    hmac_tag(ck, 0x01, &mut mk);
    (new_ck, mk)
}

/// `HMAC-SHA256(key, [tag])` written into `out`. The tag is derived secret
/// material. The `CtOutput` `finalize` returns is only borrowed until it is
/// copied into `out`, and wipes itself when it drops (the `digest` `zeroize`
/// feature, see `hash_contract`); `into_bytes` would make a second, ordinary
/// copy of it, so it is not used.
fn hmac_tag(key: &[u8; 32], tag: u8, out: &mut [u8; 32]) {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("hmac");
    mac.update(&[tag]);
    let tag = mac.finalize();
    out.copy_from_slice(tag.as_bytes());
}

fn aead_encrypt(key: &[u8; 32], plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>, RatchetError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt((&nonce).into(), Payload { msg: plaintext, aad: ad })
        .map_err(|_| RatchetError::Decryption)?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The single place the ratchet turns ciphertext into plaintext. The `Vec` the
/// AEAD returns is wrapped at once, so no ordinary owner of the plaintext
/// exists in this crate. On an authentication failure there is no plaintext:
/// the AEAD checks the tag before it applies the keystream.
fn aead_decrypt(
    key: &[u8; 32],
    ct_with_nonce: &[u8],
    ad: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, RatchetError> {
    if ct_with_nonce.len() < NONCE_SIZE {
        return Err(RatchetError::Decryption);
    }
    let (nonce, ct) = ct_with_nonce.split_at(NONCE_SIZE);
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(nonce.into(), Payload { msg: ct, aad: ad })
        .map(zeroize::Zeroizing::new)
        .map_err(|_| RatchetError::Decryption)
}

fn concat_ad(ad: &[u8], header_bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ad.len() + header_bytes.len());
    v.extend_from_slice(ad);
    v.extend_from_slice(header_bytes);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    // (Wipe-on-drop tests are at the end of this module: `secret_fields_wipe_on_drop`
    // and `secret_fields_are_wiping_types`.)

    // ── L-3 FIFO eviction tests ───────────────────────────────────────────────

    #[test]
    fn trim_skipped_fifo_oldest_evicted_newest_retained() {
        let mut dr = DoubleRatchet::init_bob_v3(&[0u8; 32], StaticSecret::random_from_rng(&mut os_rng()));
        dr.max_skipped = 3;
        let dhr = [0u8; 32];
        for i in 0u32..5 {
            dr.skipped.insert((dhr, i), Zeroizing::new([i as u8; 32]));
        }
        dr.trim_skipped();
        assert_eq!(dr.skipped.len(), 3, "cap must be enforced");
        assert!(!dr.skipped.contains_key(&(dhr, 0)), "oldest (0) must be evicted");
        assert!(!dr.skipped.contains_key(&(dhr, 1)), "second-oldest (1) must be evicted");
        assert!(dr.skipped.contains_key(&(dhr, 2)), "entry 2 must survive");
        assert!(dr.skipped.contains_key(&(dhr, 3)), "entry 3 must survive");
        assert!(dr.skipped.contains_key(&(dhr, 4)), "newest (4) must survive");
    }

    #[test]
    fn trim_skipped_evicted_value_is_zeroized() {
        // Verify: evicted entry is removed and its slot is gone; retained value is intact.
        // (We cannot read freed memory, so we assert the retained value was NOT zeroed —
        // proof that only the evicted value was touched.)
        let mut dr = DoubleRatchet::init_bob_v3(&[0u8; 32], StaticSecret::random_from_rng(&mut os_rng()));
        dr.max_skipped = 1;
        let dhr = [0u8; 32];
        dr.skipped.insert((dhr, 0), Zeroizing::new([0xAB_u8; 32]));
        dr.skipped.insert((dhr, 1), Zeroizing::new([0xCD_u8; 32]));
        dr.trim_skipped();
        assert!(!dr.skipped.contains_key(&(dhr, 0)), "evicted entry removed");
        assert!(dr.skipped.contains_key(&(dhr, 1)), "retained entry present");
        assert_eq!(*dr.skipped[&(dhr, 1)], [0xCD_u8; 32], "retained value must not be zeroized");
    }

    #[test]
    fn trim_skipped_recently_skipped_key_survives_cap() {
        // Scenario: a recently-stored skipped key (needed by a delayed legit message)
        // must survive when older entries fill the cap and are evicted.
        let mut dr = DoubleRatchet::init_bob_v3(&[0u8; 32], StaticSecret::random_from_rng(&mut os_rng()));
        dr.max_skipped = 3;
        let dhr = [0u8; 32];
        for i in 0u32..3 {
            dr.skipped.insert((dhr, i), Zeroizing::new([i as u8; 32]));
        }
        let recent_mk = [0xBB_u8; 32];
        dr.skipped.insert((dhr, 3), Zeroizing::new(recent_mk));
        dr.trim_skipped();
        assert_eq!(dr.skipped.len(), 3, "cap enforced");
        assert!(!dr.skipped.contains_key(&(dhr, 0)), "oldest evicted");
        assert!(dr.skipped.contains_key(&(dhr, 3)), "recently-skipped key survived");
        assert_eq!(*dr.skipped[&(dhr, 3)], recent_mk, "recently-skipped key value intact");
    }

    /// R-23 regression: reading a late message must not reorder the skipped
    /// keys. `trim_skipped` evicts from index 0 and relies on insertion order;
    /// a `swap_remove` here moved the newest key into the freed slot, so a
    /// later trim could evict a recent key while older ones stayed.
    #[test]
    fn late_read_keeps_skipped_keys_in_insertion_order() {
        let (mut alice, mut bob) = established_pair();
        bob.max_skipped = 3;
        let ad = b"ad";
        let m: Vec<_> = (0u8..7).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        let order = |dr: &DoubleRatchet| dr.skipped.keys().map(|(_, n)| *n).collect::<Vec<u32>>();
        // m3 first: keys 0, 1, 2 are stored in that order.
        bob.decrypt(&m[3].0, &m[3].1, ad).unwrap();
        assert_eq!(order(&bob), [0, 1, 2]);
        // m0 arrives late and takes its key out; the rest keep their order.
        bob.decrypt(&m[0].0, &m[0].1, ad).unwrap();
        assert_eq!(order(&bob), [1, 2]);
        // m6: keys 4 and 5 are stored, the cap of 3 evicts exactly one key.
        bob.decrypt(&m[6].0, &m[6].1, ad).unwrap();
        assert_eq!(order(&bob), [2, 4, 5]);
        // The evicted key must be the oldest one left (1), not the newer 2.
        assert!(bob.decrypt(&m[1].0, &m[1].1, ad).is_err(), "oldest key (1) is evicted");
        assert_eq!(*bob.decrypt(&m[2].0, &m[2].1, ad).unwrap(), [2u8], "newer key (2) survives");
        assert_eq!(*bob.decrypt(&m[4].0, &m[4].1, ad).unwrap(), [4u8]);
        assert_eq!(*bob.decrypt(&m[5].0, &m[5].1, ad).unwrap(), [5u8]);
    }

    /// A header shorter than `HEADER_SIZE` is refused, not read past its
    /// end; one of exactly `HEADER_SIZE` bytes reads back as written. Found
    /// by mutation testing: no test gave `Header::from_bytes` a short slice.
    #[test]
    fn header_from_bytes_refuses_a_short_slice() {
        let header = Header { dh: [0xA5; 32], pn: 0x0102_0304, n: 0x0506_0708 };
        let bytes = header.to_bytes();
        let back = Header::from_bytes(&bytes).unwrap();
        assert_eq!((back.dh, back.pn, back.n), (header.dh, header.pn, header.n));
        for len in [0, 1, HEADER_SIZE - 1] {
            assert!(
                matches!(Header::from_bytes(&bytes[..len]), Err(RatchetError::InvalidHeader)),
                "a {len}-byte header must be refused"
            );
        }
    }

    /// `has_receiving_chain` is false until a message from the peer has
    /// authenticated, and a forged message does not make it true. Found by
    /// mutation testing: no test read it, so a constant `true` or `false`
    /// passed every test.
    #[test]
    fn a_receiving_chain_appears_only_with_an_authenticated_message() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        assert!(!alice.has_receiving_chain(), "the initiator has received nothing");
        assert!(!bob.has_receiving_chain(), "the responder has received nothing");

        let (hdr, ct) = alice.encrypt(b"hello", ad).unwrap();
        let mut forged = ct.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(bob.decrypt(&hdr, &forged, ad).is_err());
        assert!(!bob.has_receiving_chain(), "a forged message must not create a receiving chain");

        bob.decrypt(&hdr, &ct, ad).unwrap();
        assert!(bob.has_receiving_chain(), "an authenticated message creates the receiving chain");
        assert!(!alice.has_receiving_chain(), "sending does not create one");
    }

    /// Establish a matched Alice/Bob ratchet pair sharing one root key.
    fn established_pair() -> (DoubleRatchet, DoubleRatchet) {
        let root = [7u8; 32];
        let bob_spk = StaticSecret::random_from_rng(&mut os_rng());
        let bob_pk = PublicKey::from(&bob_spk);
        let alice = DoubleRatchet::init_alice_v3(&root, bob_pk, 0);
        let bob = DoubleRatchet::init_bob_v3(&root, bob_spk);
        (alice, bob)
    }

    /// F-1 regression: a forged / unknown-DH message that fails AEAD authentication
    /// must not mutate ratchet state. Without commit-on-success the failed decrypt
    /// performs a DH ratchet step, desyncing the session so the next genuine message
    /// can no longer be decrypted.
    #[test]
    fn forged_unknown_dh_message_does_not_mutate_state() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";

        // Alice sends a genuine message; Bob has not received it yet.
        let (hdr1, ct1) = alice.encrypt(b"hello", ad).unwrap();

        // Forge a message: unknown DH public key + garbage ciphertext.
        let attacker_dh = *PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).as_bytes();
        let forged_hdr = Header {
            dh: attacker_dh,
            pn: 0,
            n: 0,
        };
        let forged_ct = vec![0u8; NONCE_SIZE + 16];

        // Fingerprint Bob's pre-attack state.
        let before_dhr = bob.dhr;
        let before_rk = bob.rk.clone();
        let before_cks = bob.cks.clone();
        let before_ckr = bob.ckr.clone();
        let before_ns = bob.ns;
        let before_nr = bob.nr;
        let before_pn = bob.pn;
        let before_skipped = bob.skipped.len();
        let before_dhs = *PublicKey::from(&bob.dhs).as_bytes();

        // Forged message must fail authentication.
        assert!(bob.decrypt(&forged_hdr, &forged_ct, ad).is_err());

        // State must be untouched by the failed decrypt.
        assert_eq!(bob.dhr, before_dhr, "dhr must not change on failed decrypt");
        assert_eq!(bob.rk, before_rk, "root key must not change");
        assert_eq!(bob.cks, before_cks, "sending chain key must not change");
        assert_eq!(bob.ckr, before_ckr, "receiving chain key must not change");
        assert_eq!(bob.ns, before_ns, "send counter must not change");
        assert_eq!(bob.nr, before_nr, "receive counter must not change");
        assert_eq!(bob.pn, before_pn, "previous-chain counter must not change");
        assert_eq!(bob.skipped.len(), before_skipped, "skipped keys must not change");
        assert_eq!(*PublicKey::from(&bob.dhs).as_bytes(), before_dhs, "dhs must not change");

        // The genuine message still decrypts — proof the session was not desynced.
        let pt = bob.decrypt(&hdr1, &ct1, ad).unwrap();
        assert_eq!(*pt, b"hello");

        // Bidirectional check: the forged attempt left the session fully usable in
        // the *other* direction too — Bob can reply and Alice can decrypt it.
        let (hdr2, ct2) = bob.encrypt(b"hi alice", ad).unwrap();
        let pt2 = alice.decrypt(&hdr2, &ct2, ad).unwrap();
        assert_eq!(*pt2, b"hi alice");
    }

    /// F-1 regression: the early skipped-key lookup (`skipped.shift_remove`) mutates
    /// `self.skipped` before the AEAD result is known. A forged ciphertext reusing a
    /// legitimately stored skipped key's `(dh, n)` coordinates must fail
    /// authentication without consuming that stored key, and the real delayed
    /// message must still decrypt afterward.
    #[test]
    fn forged_ciphertext_reusing_skipped_key_header_does_not_consume_key() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";

        // Alice sends three messages on the same sending chain; Bob receives only
        // the third, which forces him to store keys for message 0 and 1 as skipped.
        let (hdr0, ct0) = alice.encrypt(b"zero", ad).unwrap();
        let (_hdr1, _ct1) = alice.encrypt(b"one", ad).unwrap();
        let (hdr2, ct2) = alice.encrypt(b"two", ad).unwrap();

        let pt2 = bob.decrypt(&hdr2, &ct2, ad).unwrap();
        assert_eq!(*pt2, b"two");
        assert!(
            bob.skipped.contains_key(&(hdr0.dh, hdr0.n)),
            "message 0's key must have been stored as skipped"
        );
        let before_skipped_len = bob.skipped.len();

        // Attacker knows the header is public (dh, n are sent in cleartext) but not
        // the derived message key, so a forged ciphertext at hdr0's coordinates must
        // fail authentication.
        let forged_ct = vec![0u8; ct0.len()];
        assert!(bob.decrypt(&hdr0, &forged_ct, ad).is_err());

        // The stored skipped key must survive the failed forged attempt.
        assert_eq!(
            bob.skipped.len(),
            before_skipped_len,
            "forged decrypt must not consume the stored skipped key"
        );
        assert!(
            bob.skipped.contains_key(&(hdr0.dh, hdr0.n)),
            "skipped key for message 0 must still be present after the forged attempt"
        );

        // The genuine delayed message must still decrypt using the untouched key.
        let pt0 = bob.decrypt(&hdr0, &ct0, ad).unwrap();
        assert_eq!(*pt0, b"zero");
    }

    /// Compile-time pin, one call per decrypt path: what `decrypt` returns is a
    /// wiping owner, so the first owner of the plaintext under this crate's
    /// control wipes it on drop. Returning a plain `Vec<u8>` again stops this
    /// test compiling.
    #[test]
    fn decrypt_returns_a_wiping_owner_on_every_path() {
        fn wiping<T: ZeroizeOnDrop>(_: &T) {}
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";

        // In order: the first message of a chain, which also takes Bob through
        // his first DH-ratchet step.
        let (h0, c0) = alice.encrypt(b"in order", ad).unwrap();
        let pt = bob.decrypt(&h0, &c0, ad).unwrap();
        wiping(&pt);
        assert_eq!(*pt, b"in order");

        // Skipped-key path: messages 1 and 2 arrive as 2, then 1. The second
        // decrypt takes its key from the skipped store.
        let (h1, c1) = alice.encrypt(b"late", ad).unwrap();
        let (h2, c2) = alice.encrypt(b"early", ad).unwrap();
        let early = bob.decrypt(&h2, &c2, ad).unwrap();
        wiping(&early);
        assert_eq!(*early, b"early");
        assert!(bob.skipped.contains_key(&(h1.dh, h1.n)));
        let late = bob.decrypt(&h1, &c1, ad).unwrap();
        wiping(&late);
        assert_eq!(*late, b"late");
        assert!(
            !bob.skipped.contains_key(&(h1.dh, h1.n)),
            "the key was used"
        );

        // DH-ratchet path: Bob answers, and Alice's decrypt performs a receiving
        // DH step.
        let (hb, cb) = bob.encrypt(b"reply", ad).unwrap();
        let reply = alice.decrypt(&hb, &cb, ad).unwrap();
        wiping(&reply);
        assert_eq!(*reply, b"reply");

        // A second round trip, so the DH step above is not the only one.
        let (h3, c3) = alice.encrypt(b"again", ad).unwrap();
        let again = bob.decrypt(&h3, &c3, ad).unwrap();
        wiping(&again);
        assert_eq!(*again, b"again");
    }

    /// No plaintext owner exists on a failed decrypt: the result is an error
    /// and carries no buffer, for a forged ciphertext, a truncated one, and a
    /// replay of a message already accepted.
    #[test]
    fn a_failed_decrypt_returns_no_plaintext() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let (h0, c0) = alice.encrypt(b"once", ad).unwrap();
        assert_eq!(*bob.decrypt(&h0, &c0, ad).unwrap(), b"once");

        let forged = vec![0u8; c0.len()];
        assert!(matches!(
            bob.decrypt(&h0, &forged, ad),
            Err(RatchetError::Decryption)
        ));
        assert!(matches!(
            bob.decrypt(&h0, &c0[..NONCE_SIZE - 1], ad),
            Err(RatchetError::Decryption)
        ));
        // A replay: the message key was consumed, so it cannot authenticate.
        assert!(bob.decrypt(&h0, &c0, ad).is_err());

        // None of it desynchronised the session.
        let (h1, c1) = alice.encrypt(b"next", ad).unwrap();
        assert_eq!(*bob.decrypt(&h1, &c1, ad).unwrap(), b"next");
    }

    #[test]
    fn only_an_untouched_responder_is_in_the_initial_responder_state() {
        let (mut alice, mut bob) = established_pair();
        assert!(bob.is_initial_responder_state());
        assert!(!alice.is_initial_responder_state(), "initiator has dhr and cks");

        // A refused encrypt and a forged message leave it untouched.
        assert!(matches!(bob.encrypt(b"x", b"ad"), Err(RatchetError::NotInitialized)));
        let forged = Header { dh: [7u8; 32], pn: 0, n: 0 };
        assert!(bob.decrypt(&forged, &[0u8; NONCE_SIZE + 16], b"ad").is_err());
        assert!(bob.is_initial_responder_state());

        // One authenticated message ends it for good.
        let (h, c) = alice.encrypt(b"hi", b"ad").unwrap();
        bob.decrypt(&h, &c, b"ad").unwrap();
        assert!(!bob.is_initial_responder_state());

        // Each field on its own disqualifies an otherwise initial state.
        type Mutate = fn(&mut DoubleRatchet);
        let cases: [(&str, Mutate); 7] = [
            ("dhr", |r| r.dhr = Some(PublicKey::from([9u8; 32]))),
            ("cks", |r| r.cks = Some(Zeroizing::new([1u8; 32]))),
            ("ckr", |r| r.ckr = Some(Zeroizing::new([1u8; 32]))),
            ("ns", |r| r.ns = 1),
            ("nr", |r| r.nr = 1),
            ("pn", |r| r.pn = 1),
            ("skipped", |r| {
                r.skipped.insert(([0u8; 32], 0), Zeroizing::new([0u8; 32]));
            }),
        ];
        for (field, mutate) in cases {
            let mut r = DoubleRatchet::init_bob_v3(&[3u8; 32], StaticSecret::random_from_rng(&mut os_rng()));
            mutate(&mut r);
            assert!(!r.is_initial_responder_state(), "{field} set");
        }
    }

    // ── Compatibility with the implementation before A-3 ─────────────────────
    //
    // The values below were produced by the code at `ef6426d` (before secrets
    // were moved into wiping types) and pasted here. The KDFs are
    // deterministic, so their outputs must be byte-identical; the ratchet
    // fixture is a conversation whose keys, ciphertexts and checkpoints were
    // written by that code and must still decrypt, in the same order, to the
    // same plaintexts and the same deterministic state.
    //
    // That code wrote `RATCHET_STATE_V1` records and plaintexts without a
    // control prefix; neither is read any more (owner's decision Р75 а). The
    // fixture still pins what version 3 shares with it. Its states are the
    // first part of a `RATCHET_STATE_V3` record byte for byte
    // (`previous_state`), and its messages are read by `decrypt_inner`, the
    // step under the control prefix, which returns the plaintext as the AEAD
    // gives it.

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn chain_and_root_kdfs_match_the_previous_implementation() {
        let (new_ck, mk) = kdf_ck(&[0x11u8; 32]);
        assert_eq!(
            hex(&*new_ck),
            "ed50b271f4852277c8218e209858d8bd32a3228a9e4fb6b5a16fb9b4755c53bc"
        );
        assert_eq!(
            hex(&*mk),
            "c4ede064b5f2a51225b2175e5b84fb73f9cec689ac3d912ac4878f7ebeab0149"
        );
        let dh: Vec<u8> = (0u8..32).collect();
        let (new_rk, new_ck) = kdf_rk(&[0x22u8; 32], &dh);
        assert_eq!(
            hex(&*new_rk),
            "f9787207e897ea341808d38c1f70522284ca6608b97fd0f91eb03b8096477d55"
        );
        assert_eq!(
            hex(&*new_ck),
            "5f8bea3797a47abad1f9547a112d9ecbd0b7b3920b1da857930ad5c77af84356"
        );
    }

    // Fixture from the previous implementation: Alice's state and four of her
    // messages (plaintexts `m0`..`m3`, AD `kat-ad`), and Bob's initial state.
    const ALICE_CHECKPOINT: &str = concat!(
        "0103038ea0aceeb9abf8228443c0cdb80393b0654d878030bdc6aa28ad3e2878",
        "2bc680e1a53d3eee82b62b3048578cf38c980ddd1131243a1047fe48482942d6",
        "b64888cd605d2c61d7a0bcdb3b06d33e9ea562be8becd9ae58bb93b1c2404863",
        "a74a672a7eaedaa83e634d013f57389f9a32e78f4ccfa4467c4cff291f445381",
        "21ec000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000007d000000000"
    );
    const BOB_CHECKPOINT: &str = concat!(
        "0100b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0",
        "b0b0000000000000000000000000000000000000000000000000000000000000",
        "00005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        "5a5a000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000007d000000000"
    );
    const MSG0_HEADER: &str = concat!(
        "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612",
        "0000000000000000"
    );
    const MSG0_CIPHERTEXT: &str = concat!(
        "ae624e28ec92b32d23a78576094257f2ec28e3b4ab9b3dd3d0c0f1d16987facd",
        "2a9b64204a4638a307be"
    );
    const MSG1_HEADER: &str = concat!(
        "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612",
        "0000000000000001"
    );
    const MSG1_CIPHERTEXT: &str = concat!(
        "8642aa9d44cd388198a2c0b8012ac1652748409ed7ad88a01cc3748f2b9f88e3",
        "830f499fef6776a90999"
    );
    const MSG2_HEADER: &str = concat!(
        "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612",
        "0000000000000002"
    );
    const MSG2_CIPHERTEXT: &str = concat!(
        "c7863300686b9cb1487ad47af9104e7a96db876f351a49a81a2e70d9998b6c69",
        "64c5fee176238d28e1cf"
    );
    const MSG3_HEADER: &str = concat!(
        "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612",
        "0000000000000003"
    );
    const MSG3_CIPHERTEXT: &str = concat!(
        "653983bc2d2aee3f31976cfbdc085bc79dec9126bd1b1f580a1d4351abadbaca",
        "10e2bc4c57863e4d4604"
    );

    fn fixture_message(header: &str, ciphertext: &str) -> (Header, Vec<u8>) {
        (
            Header::from_bytes(&unhex(header)).unwrap(),
            unhex(ciphertext),
        )
    }

    /// The rekey part of an initiator's record that has made no offer: role
    /// 0, no flags, `pq_epoch` 0, then 21 zero bytes (no message counted,
    /// start time 0, no offer, the peer not heard).
    const NO_REKEY_INITIATOR: [u8; 27] = [0; 27];
    /// The rekey part of a responder's record that has answered no offer:
    /// role 1, no flags, `pq_epoch` 0, last answered offer 0.
    const NO_REKEY_RESPONDER: [u8; 10] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// A state the previous implementation wrote, as a `RATCHET_STATE_V3`
    /// record: the version byte 3 in place of 1, its bytes unchanged, no
    /// earlier chain, and the rekey part of a session that has made no
    /// rekey.
    fn previous_record(record: &str, rekey_part: &[u8]) -> Vec<u8> {
        let mut bytes = unhex(record);
        assert_eq!(bytes[0], 1);
        bytes[0] = 3;
        bytes.push(0);
        bytes.extend_from_slice(rekey_part);
        bytes
    }

    fn previous_state(record: &str, rekey_part: &[u8]) -> DoubleRatchet {
        DoubleRatchet::from_checkpoint_v3(&previous_record(record, rekey_part)).unwrap()
    }

    /// Bob, restored from a state the previous implementation wrote,
    /// decrypts messages it produced: message 2 first (a DH ratchet step that
    /// skips 0 and 1), then the two skipped ones, then 3. Every plaintext,
    /// the receiving chain key, the counters and each skipped key match what
    /// the previous implementation computed for the same input.
    #[test]
    fn a_conversation_written_by_the_previous_implementation_still_decrypts() {
        let ad = unhex("6b61742d6164");
        let mut bob = previous_state(BOB_CHECKPOINT, &NO_REKEY_RESPONDER);
        let msgs = [
            fixture_message(MSG0_HEADER, MSG0_CIPHERTEXT),
            fixture_message(MSG1_HEADER, MSG1_CIPHERTEXT),
            fixture_message(MSG2_HEADER, MSG2_CIPHERTEXT),
            fixture_message(MSG3_HEADER, MSG3_CIPHERTEXT),
        ];
        // (message, plaintext, ckr, nr, pn, dhr, skipped as "dh:n:mk,...")
        let expected: [(usize, &str, &str, u32, u32, &str, &str); 4] = [
            (2, "6d32", "a8ebb09bd83b9050a7fc83f323a99762efa76185e6e6c80f3ec31e1868fcfb9f", 3, 0, "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612", "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612:0:282c873d6bfde80b15f017180859d9e9c478bf88a8660a2178dea428fa7f7bef,b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612:1:9bfe678d52c7a1934257b8d48d87bbc7b2a6d2368d161c65acc18b6cb1109d6f"),
            (0, "6d30", "a8ebb09bd83b9050a7fc83f323a99762efa76185e6e6c80f3ec31e1868fcfb9f", 3, 0, "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612", "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612:1:9bfe678d52c7a1934257b8d48d87bbc7b2a6d2368d161c65acc18b6cb1109d6f"),
            (1, "6d31", "a8ebb09bd83b9050a7fc83f323a99762efa76185e6e6c80f3ec31e1868fcfb9f", 3, 0, "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612", ""),
            (3, "6d33", "5f0dde7d6d693dccc250077f81fd958b9f6dd0247a2ca30da53aa9c54eb28275", 4, 0, "b8494eefa99ba3b72d593648020fd71e75b6b031b0ad6afccc258b2fcc762612", ""),
        ];
        for (i, pt, ckr, nr, pn, dhr, skipped) in expected {
            let (h, c) = &msgs[i];
            assert_eq!(hex(&bob.decrypt_inner(h, c, &ad, MAX_SKIP, false).unwrap()), pt, "message {i}");
            assert_eq!(hex(&**bob.ckr.as_ref().unwrap()), ckr, "ckr after {i}");
            assert_eq!((bob.nr, bob.pn), (nr, pn), "counters after {i}");
            assert_eq!(hex(bob.dhr.unwrap().as_bytes()), dhr, "dhr after {i}");
            let held: Vec<String> = bob
                .skipped
                .iter()
                .map(|((dh, n), mk)| format!("{}:{}:{}", hex(dh), n, hex(&**mk)))
                .collect();
            assert_eq!(held.join(","), skipped, "skipped keys after {i}");
        }
    }

    /// The previous implementation's states are the first part of a
    /// `RATCHET_STATE_V3` record byte for byte, apart from the version byte:
    /// with an empty chain list (tracker R-21) and the rekey part of a
    /// session that has made no rekey appended, each is accepted, and
    /// re-encoding it yields the same bytes.
    #[test]
    fn a_checkpoint_written_by_the_previous_implementation_round_trips_byte_for_byte() {
        for (record, rekey_part) in [
            (ALICE_CHECKPOINT, &NO_REKEY_INITIATOR[..]),
            (BOB_CHECKPOINT, &NO_REKEY_RESPONDER[..]),
        ] {
            let want = previous_record(record, rekey_part);
            let ratchet = DoubleRatchet::from_checkpoint_v3(&want).unwrap();
            assert!(ratchet.prev_chains.is_empty());
            assert_eq!(*ratchet.to_checkpoint_v3().unwrap(), want);
        }
    }

    /// Both directions across a DH ratchet, starting from states the previous
    /// implementation wrote: Bob reads Alice's message 0 (written without a
    /// control prefix, so read by `decrypt_inner`), answers, Alice reads
    /// the answer and sends again, and Bob reads that.
    #[test]
    fn a_restored_previous_state_keeps_conversing_in_both_directions() {
        let ad = unhex("6b61742d6164");
        let mut alice = previous_state(ALICE_CHECKPOINT, &NO_REKEY_INITIATOR);
        let mut bob = previous_state(BOB_CHECKPOINT, &NO_REKEY_RESPONDER);
        let (h0, c0) = fixture_message(MSG0_HEADER, MSG0_CIPHERTEXT);
        assert_eq!(*bob.decrypt_inner(&h0, &c0, &ad, MAX_SKIP, false).unwrap(), b"m0");
        let (h, c) = bob.encrypt(b"reply", &ad).unwrap();
        assert_eq!(*alice.decrypt(&h, &c, &ad).unwrap(), b"reply");
        let (h, c) = alice.encrypt(b"again", &ad).unwrap();
        assert_eq!(*bob.decrypt(&h, &c, &ad).unwrap(), b"again");
    }

    // ── Secrets are held in wiping types ─────────────────────────────────────

    fn is_wiping<T: ZeroizeOnDrop>(_: &T) {}

    /// Compile-time pin: every 32-byte secret a ratchet holds, and every key a
    /// KDF returns, is a type that wipes itself when dropped. Turning one of
    /// them back into a plain `[u8; 32]` stops this test from compiling.
    ///
    /// `dhs` is a `StaticSecret`, which wipes on drop through its own generated
    /// `Drop` but does not implement the `ZeroizeOnDrop` marker, so it cannot be
    /// pinned here; `secret_fields_wipe_on_drop` checks it by observing it.
    #[test]
    fn secret_fields_are_wiping_types() {
        let (alice, _) = established_pair();
        is_wiping(&alice);
        is_wiping(&alice.rk);
        if let Some(k) = &alice.cks {
            is_wiping(k);
        }
        if let Some(k) = &alice.ckr {
            is_wiping(k);
        }
        for mk in alice.skipped.values() {
            is_wiping(mk);
        }
        let (a, b) = kdf_ck(&[1u8; 32]);
        is_wiping(&a);
        is_wiping(&b);
        let (a, b) = kdf_rk(&[1u8; 32], &[2u8; 32]);
        is_wiping(&a);
        is_wiping(&b);
    }

    /// Dropping a ratchet wipes the secret keys it holds inline.
    ///
    /// This inspects memory only while it is still allocated: the ratchet is
    /// dropped in place inside a `MaybeUninit` local, whose storage outlives
    /// the drop, and only plain fixed-size key arrays are read back. Nothing is
    /// read from freed memory, and the heap-allocated skipped-key map (freed by
    /// the drop) is not touched. What this shows is that the drop glue of the
    /// field types zeroes their bytes; it says nothing about copies elsewhere.
    #[test]
    fn secret_fields_wipe_on_drop() {
        use std::mem::MaybeUninit;
        use std::ptr::{addr_of, drop_in_place, read};

        let mut ratchet = DoubleRatchet::init_bob_v3(&[0xA1; 32], StaticSecret::from([0xA2; 32]));
        ratchet.cks = Some(Zeroizing::new([0xA3; 32]));
        ratchet.ckr = Some(Zeroizing::new([0xA4; 32]));
        ratchet
            .skipped
            .insert(([0; 32], 0), Zeroizing::new([0xA5; 32]));
        assert_eq!(*ratchet.rk, [0xA1; 32], "precondition");

        let mut slot = MaybeUninit::new(ratchet);
        let p = slot.as_mut_ptr();
        // SAFETY: `slot` holds an initialised `DoubleRatchet`, dropped exactly
        // once here and never used as a whole afterwards.
        unsafe { drop_in_place(p) };
        // SAFETY: `slot` is a live local, so its storage is allocated. The four
        // fields read are inline arrays (or an `Option` of one) that dropping
        // only overwrites with zeroes, so every value read is a valid,
        // initialised value of its type.
        let (dhs, rk, cks, ckr) = unsafe {
            (
                read(addr_of!((*p).dhs)),
                read(addr_of!((*p).rk)),
                read(addr_of!((*p).cks)),
                read(addr_of!((*p).ckr)),
            )
        };
        assert_eq!(dhs.as_bytes(), &[0u8; 32], "dhs wiped");
        assert_eq!(*rk, [0u8; 32], "rk wiped");
        assert_eq!(cks, Some(Zeroizing::new([0u8; 32])), "cks wiped");
        assert_eq!(ckr, Some(Zeroizing::new([0u8; 32])), "ckr wiped");
    }

    /// These unit tests run the ratchet with the stand-in in `probe`, so the
    /// tests above never touch the container production code uses. This one
    /// does: `zeroize::Zeroizing<[u8; 32]>` is a wiping type and zeroes its
    /// bytes when dropped, observed the same way as above (inline array, still
    /// allocated, no freed memory read). It pins the crate version in use, not
    /// anything this crate wrote.
    #[test]
    fn the_production_container_wipes_on_drop() {
        use std::mem::MaybeUninit;
        use std::ptr::{drop_in_place, read};

        let key = zeroize::Zeroizing::new([0xB1u8; 32]);
        is_wiping(&key);

        let mut slot = MaybeUninit::new(key);
        let p = slot.as_mut_ptr();
        // SAFETY: `slot` holds an initialised value, dropped exactly once here.
        unsafe { drop_in_place(p) };
        // SAFETY: `slot` is a live local, so its storage is allocated; the
        // value is an inline array that dropping only overwrites with zeroes,
        // so what is read is a valid, initialised `[u8; 32]`.
        let after = unsafe { read(p) };
        assert_eq!(*after, [0u8; 32], "the drop of the real container wipes");
    }

    /// A skipped key is used once: consuming it removes the entry, its key is
    /// wiped as the removed value is dropped, and the same message cannot be
    /// decrypted a second time.
    #[test]
    fn a_consumed_skipped_key_is_gone_and_cannot_decrypt_again() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let (h0, c0) = alice.encrypt(b"zero", ad).unwrap();
        let (h1, c1) = alice.encrypt(b"one", ad).unwrap();
        assert_eq!(*bob.decrypt(&h1, &c1, ad).unwrap(), b"one");
        assert!(
            bob.skipped.contains_key(&(h0.dh, h0.n)),
            "message 0 was skipped"
        );

        assert_eq!(*bob.decrypt(&h0, &c0, ad).unwrap(), b"zero");
        assert!(bob.skipped.is_empty(), "the consumed key is removed");
        assert!(
            bob.decrypt(&h0, &c0, ad).is_err(),
            "a replay finds no key and does not decrypt"
        );
        assert!(
            bob.skipped.is_empty(),
            "the failed replay restored the state"
        );
    }

    // ── Where key containers end (instrumented) ─────────────────────────────
    //
    // These tests run with the counting stand-in in `probe` in place of
    // `Zeroizing`. They check that the code drops key containers where it says
    // it does, not that memory is cleared: that is `zeroize`'s job.

    use super::probe::{live_keys, start_block_log, start_log, take_block_log, take_log};

    /// 32-byte key containers a ratchet holds as state.
    fn held(r: &DoubleRatchet) -> isize {
        1 + r.cks.is_some() as isize + r.ckr.is_some() as isize + r.skipped.len() as isize
    }

    /// Runs `op` on `r` and checks that every key container it created and the
    /// state does not hold has been dropped by the time it returns.
    fn no_leftover<R>(
        r: &mut DoubleRatchet,
        what: &str,
        op: impl FnOnce(&mut DoubleRatchet) -> R,
    ) -> R {
        let (live0, held0) = (live_keys(), held(r));
        let out = op(r);
        assert_eq!(
            live_keys() - live0,
            held(r) - held0,
            "{what}: a key container outlived the operation"
        );
        out
    }

    /// After each operation returns, the only live key containers are the ones
    /// the ratchet state holds: no message key, chain key, rollback copy or
    /// KDF output is still alive.
    #[test]
    fn no_temporary_key_outlives_an_operation() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let mut sent = Vec::new();
        for i in 0..3u8 {
            sent.push(no_leftover(&mut alice, "encrypt", |r| {
                r.encrypt(&[i], ad).unwrap()
            }));
        }

        // First receive: a DH ratchet step and two skipped keys.
        let (h2, c2) = &sent[2];
        no_leftover(&mut bob, "decrypt with a DH step and skipped keys", |r| {
            assert_eq!(*r.decrypt(h2, c2, ad).unwrap(), [2]);
        });
        assert_eq!(bob.skipped.len(), 2);
        // A skipped key is consumed.
        let (h0, c0) = &sent[0];
        no_leftover(&mut bob, "decrypt consuming a skipped key", |r| {
            assert_eq!(*r.decrypt(h0, c0, ad).unwrap(), [0]);
        });
        // Bob replies, and Alice takes a DH step of her own.
        let (hr, cr) = no_leftover(&mut bob, "encrypt after a DH step", |r| {
            r.encrypt(b"r", ad).unwrap()
        });
        no_leftover(&mut alice, "decrypt with a DH step", |r| {
            assert_eq!(*r.decrypt(&hr, &cr, ad).unwrap(), b"r");
        });

        // Failures roll back and leave nothing behind.
        let forged = Header {
            dh: [7u8; 32],
            pn: 0,
            n: 0,
        };
        no_leftover(&mut bob, "decrypt of an unknown DH key", |r| {
            assert!(r.decrypt(&forged, &[0u8; NONCE_SIZE + 16], ad).is_err());
        });
        let (h1, c1) = &sent[1];
        let mut tampered = c1.clone();
        *tampered.last_mut().unwrap() ^= 1;
        no_leftover(
            &mut bob,
            "decrypt failing authentication on a skipped key",
            |r| {
                assert!(r.decrypt(h1, &tampered, ad).is_err());
            },
        );
        no_leftover(&mut bob, "decrypt of a replay", |r| {
            assert!(r.decrypt(h0, c0, ad).is_err());
        });
    }

    /// Copies of a ratchet — for staging and from a checkpoint — hold exactly
    /// the keys of the state they copy, and give all of them back when dropped,
    /// including when decoding a checkpoint fails part way.
    #[test]
    fn copies_and_restores_give_every_key_back() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let sent: Vec<_> = (0..3u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        bob.decrypt(&sent[2].0, &sent[2].1, ad).unwrap();
        assert_eq!(bob.skipped.len(), 2);

        let live0 = live_keys();
        let copy = bob.staged_copy();
        assert_eq!(
            live_keys() - live0,
            held(&copy),
            "a staged copy holds the same keys"
        );
        drop(copy);
        assert_eq!(live_keys(), live0, "dropping the copy returns them all");

        let record = bob.to_checkpoint_v3().unwrap();
        let back = DoubleRatchet::from_checkpoint_v3(&record).unwrap();
        assert_eq!(
            live_keys() - live0,
            held(&back),
            "a restored ratchet holds the same keys"
        );
        drop(back);
        assert_eq!(live_keys(), live0);

        // Second skipped entry made a duplicate of the first: decoding builds
        // the ratchet, then refuses it. Everything it made must go.
        let mut broken = record.to_vec();
        let (first, second) = (182, 182 + 68);
        broken.copy_within(first..first + 36, second);
        assert!(matches!(
            DoubleRatchet::from_checkpoint_v3(&broken),
            Err(CheckpointError::DuplicateSkippedKey)
        ));
        assert_eq!(
            live_keys(),
            live0,
            "a refused checkpoint leaves no key alive"
        );
    }

    /// The message key of an `encrypt` and the chain key it replaces are dropped
    /// (and so wiped) when `encrypt` returns; the new chain key is state and is
    /// not.
    #[test]
    fn encrypt_wipes_the_message_key_and_the_replaced_chain_key() {
        let (mut alice, _) = established_pair();
        let old_ck: [u8; 32] = **alice.cks.as_ref().unwrap();
        let (new_ck, mk) = kdf_ck(&old_ck);
        let (new_ck, mk): ([u8; 32], [u8; 32]) = (*new_ck, *mk);

        start_log();
        alice.encrypt(b"x", b"ad").unwrap();
        let log = take_log();

        assert_eq!(log.iter().filter(|k| **k == mk).count(), 1, "message key");
        assert_eq!(
            log.iter().filter(|k| **k == old_ck).count(),
            1,
            "replaced chain key"
        );
        assert_eq!(
            log.iter().filter(|k| **k == new_ck).count(),
            0,
            "new chain key is live"
        );
        assert_eq!(**alice.cks.as_ref().unwrap(), new_ck);
    }

    /// The keys Alice's messages use, in order, from her current chain.
    fn message_keys(alice: &DoubleRatchet, n: usize) -> Vec<[u8; 32]> {
        let mut ck: [u8; 32] = **alice.cks.as_ref().unwrap();
        (0..n)
            .map(|_| {
                let (next, mk) = kdf_ck(&ck);
                ck = *next;
                *mk
            })
            .collect()
    }

    /// Consuming a skipped key wipes it; a skipped key that is not consumed is
    /// still held and is not wiped.
    ///
    /// A `decrypt` also keeps a rollback copy of the state, and that copy is
    /// dropped (wiped) when the call returns. So a key that was held before the
    /// call is dropped once through the copy, and once more if it is consumed.
    #[test]
    fn consuming_a_skipped_key_wipes_it_and_only_it() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let mks = message_keys(&alice, 3);
        let sent: Vec<_> = (0..3u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        bob.decrypt(&sent[2].0, &sent[2].1, ad).unwrap();
        assert_eq!(bob.skipped.len(), 2, "keys 0 and 1 are skipped");

        start_log();
        bob.decrypt(&sent[0].0, &sent[0].1, ad).unwrap();
        let log = take_log();
        let times = |k: &[u8; 32]| log.iter().filter(|x| *x == k).count();

        assert_eq!(
            times(&mks[0]),
            2,
            "consumed: its rollback copy and the key itself"
        );
        assert_eq!(times(&mks[1]), 1, "kept: only its rollback copy");
        assert_eq!(bob.skipped.len(), 1);
        assert_eq!(
            *bob.skipped[&(sent[1].0.dh, 1)],
            mks[1],
            "the kept key is intact"
        );
    }

    /// H-6: a late read writes a placeholder over the slot past the last
    /// stored key and drops it again, which the drop log shows as one zero
    /// key; the store keeps exactly the other keys, in order, with the same
    /// room. (That the slot no longer holds a copy of the last key is seen
    /// only by reading spare capacity, which this test does not do.)
    #[test]
    fn a_late_read_overwrites_the_slot_it_frees_and_changes_nothing_else() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let sent: Vec<_> = (0..4u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        bob.decrypt(&sent[3].0, &sent[3].1, ad).unwrap();
        let room = bob.skipped.capacity();
        let kept: Vec<_> = [0usize, 2]
            .iter()
            .map(|&n| *bob.skipped[&(sent[n].0.dh, n as u32)])
            .collect();

        start_log();
        assert_eq!(*bob.decrypt(&sent[1].0, &sent[1].1, ad).unwrap(), [1]);
        let log = take_log();

        assert_eq!(log.iter().filter(|k| **k == [0u8; 32]).count(), 1, "the placeholder");
        let keys: Vec<_> = bob.skipped.iter().map(|(k, v)| (k.1, **v)).collect();
        assert_eq!(keys, vec![(0, kept[0]), (2, kept[1])]);
        assert!(!bob.skipped.contains_key(&PLACEHOLDER));
        assert_eq!(bob.skipped.capacity(), room, "the buffer did not grow");
    }

    /// A stored key equal to the placeholder's is not overwritten: then the
    /// late read only removes the key it used.
    #[test]
    fn a_late_read_leaves_a_stored_key_like_the_placeholder_alone() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let sent: Vec<_> = (0..3u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        bob.decrypt(&sent[2].0, &sent[2].1, ad).unwrap();
        bob.skipped.insert(PLACEHOLDER, Zeroizing::new([0xAB; 32]));

        start_log();
        assert_eq!(*bob.decrypt(&sent[0].0, &sent[0].1, ad).unwrap(), [0]);
        let log = take_log();

        assert!(!log.contains(&[0u8; 32]), "no placeholder was written");
        let keys: Vec<_> = bob.skipped.keys().map(|k| k.1).collect();
        assert_eq!(keys, vec![1, u32::MAX]);
        assert_eq!(*bob.skipped[&PLACEHOLDER], [0xAB; 32]);
    }

    /// An evicted skipped key is wiped when it is evicted; the ones that fit
    /// stay held.
    #[test]
    fn evicting_a_skipped_key_wipes_it() {
        let (mut alice, mut bob) = established_pair();
        bob.max_skipped = 1;
        let ad = b"assoc";
        let mks = message_keys(&alice, 4);
        let sent: Vec<_> = (0..4u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();

        start_log();
        assert_eq!(*bob.decrypt(&sent[3].0, &sent[3].1, ad).unwrap(), [3]);
        let log = take_log();
        let times = |k: &[u8; 32]| log.iter().filter(|x| *x == k).count();

        assert_eq!(bob.skipped.len(), 1, "room for one skipped key");
        assert_eq!(times(&mks[0]), 1, "evicted first");
        assert_eq!(times(&mks[1]), 1, "evicted second");
        assert_eq!(times(&mks[2]), 0, "kept, still held");
        assert_eq!(
            times(&mks[3]),
            1,
            "the message key of the decrypted message"
        );
        assert_eq!(*bob.skipped[&(sent[2].0.dh, 2)], mks[2]);
    }

    /// Skipping past a full store evicts the oldest keys, several at once,
    /// each exactly once, and keeps the rest in insertion order (R-25).
    #[test]
    fn skipping_past_a_full_store_evicts_the_oldest_keys_once_each() {
        let (mut alice, mut bob) = established_pair();
        bob.max_skipped = 5;
        let ad = b"assoc";
        let mks = message_keys(&alice, 10);
        let sent: Vec<_> = (0..10u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        let order = |dr: &DoubleRatchet| dr.skipped.keys().map(|(_, n)| *n).collect::<Vec<u32>>();

        bob.decrypt(&sent[5].0, &sent[5].1, ad).unwrap();
        assert_eq!(order(&bob), [0, 1, 2, 3, 4], "the store is full");

        // m9 skips 6, 7 and 8: three more keys, so the three oldest go.
        let (live0, held0) = (live_keys(), held(&alice) + held(&bob));
        start_log();
        assert_eq!(*bob.decrypt(&sent[9].0, &sent[9].1, ad).unwrap(), [9]);
        let log = take_log();
        let times = |k: &[u8; 32]| log.iter().filter(|x| *x == k).count();

        assert_eq!(order(&bob), [3, 4, 6, 7, 8], "oldest out, the rest in order");
        for i in [0, 1, 2] {
            assert_eq!(times(&mks[i]), 2, "evicted {i}: its rollback copy and the key");
        }
        for i in [3, 4] {
            assert_eq!(times(&mks[i]), 1, "kept {i}: only its rollback copy");
        }
        for i in [6, 7, 8] {
            assert_eq!(times(&mks[i]), 0, "new {i}: still held");
        }
        assert_eq!(
            live_keys() - live0,
            held(&alice) + held(&bob) - held0,
            "no key container left over"
        );

        for i in [0, 1, 2] {
            assert!(bob.decrypt(&sent[i].0, &sent[i].1, ad).is_err(), "evicted {i}");
        }
        for i in [3usize, 4, 6, 7, 8] {
            assert_eq!(*bob.decrypt(&sent[i].0, &sent[i].1, ad).unwrap(), [i as u8]);
        }
    }

    /// Room is made before the new keys go in, so skipping into a full store
    /// never holds more than `max_skipped` keys and its buffer does not grow
    /// (evicting after the inserts would grow it, and leave copies of kept
    /// keys in the slots it freed: R-25, H-6).
    #[test]
    fn skipping_into_a_full_store_does_not_grow_it() {
        let (mut alice, mut bob) = established_pair();
        bob.max_skipped = 5;
        let ad = b"assoc";
        let sent: Vec<_> = (0..10u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        bob.decrypt(&sent[5].0, &sent[5].1, ad).unwrap();
        assert_eq!(bob.skipped.len(), 5, "the store is full");
        bob.skipped.shrink_to_fit();
        let cap = bob.skipped.capacity();

        assert_eq!(*bob.decrypt(&sent[9].0, &sent[9].1, ad).unwrap(), [9]);
        assert_eq!(bob.skipped.len(), 5);
        assert_eq!(bob.skipped.capacity(), cap, "the buffer did not grow");
    }

    /// A header that repeats an earlier DH key derives keys whose `(dh, n)`
    /// may already be stored. The result is the old one (insert all, then
    /// evict the oldest): a stored key among the evicted ones is gone, one
    /// that stays is overwritten in place, and nothing else is evicted.
    #[test]
    fn a_repeated_dh_key_is_stored_and_evicted_as_before() {
        let (mut alice, mut bob) = established_pair();
        bob.max_skipped = 5;
        let ad = b"assoc";
        let a: Vec<_> = (0..3u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        bob.decrypt(&a[2].0, &a[2].1, ad).unwrap();
        let (h, c) = bob.encrypt(b"r", ad).unwrap();
        alice.decrypt(&h, &c, ad).unwrap();
        let b: Vec<_> = (0..4u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        bob.decrypt(&b[3].0, &b[3].1, ad).unwrap();
        let (a_dh, b_dh) = (a[0].0.dh, b[0].0.dh);
        let keys = |dr: &DoubleRatchet| dr.skipped.keys().copied().collect::<Vec<_>>();
        assert_eq!(keys(&bob), [(a_dh, 0), (a_dh, 1), (b_dh, 0), (b_dh, 1), (b_dh, 2)]);
        let b_values: Vec<[u8; 32]> = (0..3).map(|n| *bob.skipped[&(b_dh, n)]).collect();
        let a1_before = *bob.skipped[&(a_dh, 1)];

        // Chain `a_dh` again, skipped up to n = 3: (a, 0) and (a, 1) are
        // stored, (a, 2) is new. One key must go, the oldest: (a, 0).
        bob.dh_ratchet_step(PublicKey::from(a_dh)).unwrap();
        bob.skip_message_keys(3, MAX_SKIP).unwrap();

        assert_eq!(
            keys(&bob),
            [(a_dh, 1), (b_dh, 0), (b_dh, 1), (b_dh, 2), (a_dh, 2)],
            "(a, 0) evicted, (a, 1) overwritten in place, (a, 2) added"
        );
        assert_ne!(*bob.skipped[&(a_dh, 1)], a1_before, "(a, 1) holds the new key");
        for n in 0..3 {
            assert_eq!(*bob.skipped[&(b_dh, n)], b_values[n as usize], "(b, {n}) untouched");
        }
    }

    /// A store has room for `MAX_SKIPPED_KEYS` keys from the start, whether
    /// new or restored from a checkpoint holding fewer keys, so skipping into
    /// it never grows the buffer: growth moves the stored keys and frees the
    /// old buffer unwiped (H-6).
    #[test]
    fn a_new_or_restored_store_never_grows() {
        let (mut alice, mut bob) = established_pair();
        assert!(bob.skipped.capacity() >= MAX_SKIPPED_KEYS, "new store");
        let ad = b"assoc";
        let mut last = None;
        for _ in 0..1001u32 {
            last = Some(alice.encrypt(&[1], ad).unwrap());
        }
        let (h, c) = last.unwrap();
        bob.decrypt(&h, &c, ad).unwrap();
        let (h, c) = bob.encrypt(&[2], ad).unwrap();
        alice.decrypt(&h, &c, ad).unwrap();
        let mut last = None;
        for _ in 0..501u32 {
            last = Some(alice.encrypt(&[3], ad).unwrap());
        }
        let (h, c) = last.unwrap();
        bob.decrypt(&h, &c, ad).unwrap();
        assert_eq!(bob.skipped.len(), 1500);

        let mut restored = DoubleRatchet::from_checkpoint_v3(&bob.to_checkpoint_v3().unwrap()).unwrap();
        let cap = restored.skipped.capacity();
        assert!(cap >= MAX_SKIPPED_KEYS, "restored store");
        let until = restored.nr + 1000;
        restored.skip_message_keys(until, MAX_SKIP).unwrap();
        assert_eq!(restored.skipped.len(), MAX_SKIPPED_KEYS);
        assert_eq!(restored.skipped.capacity(), cap, "the buffer did not grow");
    }

    /// Every store has room for `MAX_SKIPPED_KEYS` keys: Alice's and Bob's
    /// new ones, and the copies `staged_copy` and the rollback snapshot make,
    /// whatever the capacity of the store they copy (H-6).
    #[test]
    fn copies_of_a_store_have_room_for_every_key() {
        let (alice, mut bob) = established_pair();
        assert!(alice.skipped.capacity() >= MAX_SKIPPED_KEYS, "alice");
        let keys = |m: &IndexMap<([u8; 32], u32), MessageKey>| {
            m.iter().map(|(k, v)| (*k, **v)).collect::<Vec<_>>()
        };
        // Stores with a buffer below the cap, as a plain clone gets when the
        // index table it copies has filled up with removals: a small one, one
        // with room for about 1,800 keys (so a copy rule weaker than the full
        // cap is caught), and an empty one.
        let store_of = |count: u32| {
            let mut m = IndexMap::new();
            for n in 0..count {
                m.insert(([9u8; 32], n), Zeroizing::new([n as u8; 32]));
            }
            m
        };
        let large = store_of(1000);
        assert!(large.clone().capacity() > MAX_SKIPPED_KEYS / 2);
        for store in [store_of(3), large, IndexMap::new()] {
            assert!(store.capacity() < MAX_SKIPPED_KEYS);
            bob.skipped = store;
            let staged = bob.staged_copy();
            let snap = bob.snapshot();
            for (copy, what) in [(&staged.skipped, "staged copy"), (&snap.skipped, "snapshot")] {
                assert!(copy.capacity() >= MAX_SKIPPED_KEYS, "{what}");
                assert_eq!(keys(copy), keys(&bob.skipped), "{what}: same keys, same order");
            }
        }
    }

    /// R-21: a position of the current chain whose key was evicted (or
    /// used) is beyond recall; a stored, a future and another chain's
    /// position are not.
    #[test]
    fn a_position_whose_key_is_gone_is_beyond_recall() {
        let (mut alice, mut bob) = established_pair();
        bob.max_skipped = 2;
        let ad = b"assoc";
        let m: Vec<_> = (0..6u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        // m4 first: keys 0..3 are skipped, the cap of 2 evicts 0 and 1.
        bob.decrypt(&m[4].0, &m[4].1, ad).unwrap();
        assert!(bob.is_beyond_recall(&m[0].0), "evicted");
        assert!(bob.is_beyond_recall(&m[1].0), "evicted");
        assert!(!bob.is_beyond_recall(&m[2].0), "stored");
        assert!(bob.is_beyond_recall(&m[4].0), "used");
        assert!(!bob.is_beyond_recall(&m[5].0), "not yet received");
        assert!(bob.decrypt(&m[0].0, &m[0].1, ad).is_err(), "and indeed cannot be read");
        let other = Header { dh: [7; 32], pn: 0, n: 0 };
        assert!(!bob.is_beyond_recall(&other), "another chain");
    }

    /// A header of a remembered earlier chain never needs a far skip, at
    /// any position: no skip can read it, so the network layer names it
    /// back instead of spending a far try on it (R-21).
    #[test]
    fn a_header_of_a_remembered_chain_never_needs_a_far_skip() {
        let (_, mut bob) = established_pair();
        let left = [0x31; 32];
        bob.prev_chains = vec![(left, 5)];
        for n in [0, 4, 5, MAX_SKIP + 7] {
            let header = Header { dh: left, pn: 3 * MAX_SKIP, n };
            assert!(!bob.needs_far_skip(&header), "n = {n}");
        }
        let fresh = Header { dh: [0x32; 32], pn: 0, n: MAX_SKIP + 7 };
        assert!(bob.needs_far_skip(&fresh), "an unknown chain still does");
    }

    /// A far skip that fails leaves the remembered chains as they were, as
    /// a near one does (one snapshot covers both).
    #[test]
    fn a_failed_far_skip_leaves_the_remembered_chains_alone() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let (h, c) = alice.encrypt(b"x", ad).unwrap();
        bob.decrypt(&h, &c, ad).unwrap();
        bob.prev_chains = vec![([0x41; 32], 9)];
        let before = bob.prev_chains.clone();
        let forged = Header { dh: PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).to_bytes(), pn: 1, n: MAX_SKIP + 3 };
        assert!(bob.decrypt_far(&forged, &c, ad).is_err());
        assert_eq!(bob.prev_chains, before);
    }

    /// R-21: a late message of a chain Bob has left is beyond recall when
    /// its position lies before that chain's end and its key is gone, for
    /// the last `MAX_PREV_CHAINS` chains; a stored key, a position at or past
    /// the end, and an older chain are not (an older chain is one Bob no
    /// longer knows, `names_forgotten_chain`). A forged header that would start
    /// a chain leaves the history as it was.
    #[test]
    fn a_late_message_of_an_earlier_chain_whose_key_is_gone_is_beyond_recall() {
        let (mut alice, mut bob) = established_pair();
        bob.max_skipped = 2;
        let ad = b"assoc";
        let m: Vec<_> = (0..6u8).map(|i| alice.encrypt(&[i], ad).unwrap()).collect();
        // m5 first: keys 0..4 are skipped, the cap of 2 keeps 3 and 4.
        bob.decrypt(&m[5].0, &m[5].1, ad).unwrap();
        // A turn of the ratchet: Bob answers, Alice replies on a new chain.
        let (h, c) = bob.encrypt(b"answer", ad).unwrap();
        alice.decrypt(&h, &c, ad).unwrap();
        let (h, c) = alice.encrypt(b"new chain", ad).unwrap();
        bob.decrypt(&h, &c, ad).unwrap();
        assert_eq!(bob.prev_chains, vec![(m[0].0.dh, 6)]);

        assert!(bob.is_beyond_recall(&m[0].0), "evicted, on the chain left");
        assert!(bob.is_beyond_recall(&m[2].0), "evicted, on the chain left");
        assert!(bob.is_beyond_recall(&m[5].0), "used, on the chain left");
        assert!(!bob.is_beyond_recall(&m[3].0), "stored");
        assert!(bob.decrypt(&m[0].0, &m[0].1, ad).is_err(), "and indeed cannot be read");
        let past_end = Header { dh: m[0].0.dh, pn: 0, n: 6 };
        assert!(!bob.is_beyond_recall(&past_end), "Alice sent nothing there");

        // A forged header with a new key: the attempted step is rolled back.
        let forged = Header { dh: [7; 32], pn: 0, n: 0 };
        assert!(bob.decrypt(&forged, &[0u8; 40], ad).is_err());
        assert_eq!(bob.prev_chains, vec![(m[0].0.dh, 6)]);

        // `MAX_PREV_CHAINS` more turns: the first chain left is remembered
        // until the last of them, then forgotten.
        for turn in 1..=MAX_PREV_CHAINS {
            let (h, c) = bob.encrypt(b"turn", ad).unwrap();
            alice.decrypt(&h, &c, ad).unwrap();
            let (h, c) = alice.encrypt(b"turn", ad).unwrap();
            bob.decrypt(&h, &c, ad).unwrap();
            if turn < MAX_PREV_CHAINS {
                assert!(bob.is_beyond_recall(&m[0].0), "still remembered after {turn} more turns");
            }
        }
        assert_eq!(bob.prev_chains.len(), MAX_PREV_CHAINS);
        assert!(!bob.is_beyond_recall(&m[0].0), "no longer remembered");
        assert!(bob.names_forgotten_chain(&m[0].0), "but a chain Bob no longer knows");
    }

    /// One turn of the conversation: Bob writes, Alice reads it and writes
    /// on a new chain, Bob reads that.
    fn turn(alice: &mut DoubleRatchet, bob: &mut DoubleRatchet) {
        let (h, c) = bob.encrypt(b"turn", b"assoc").unwrap();
        alice.decrypt(&h, &c, b"assoc").unwrap();
        let (h, c) = alice.encrypt(b"turn", b"assoc").unwrap();
        bob.decrypt(&h, &c, b"assoc").unwrap();
    }

    /// R-21 beyond the remembered chains (Owner, 2026-11-20): a header of a
    /// chain the state no longer knows is named once it has a receiving
    /// chain. Not before (an initiator knows the peer's signed prekey as its
    /// first receiving key), and not the current chain, a remembered one, a
    /// position whose key is stored (it is read, also on a forgotten
    /// chain), or a header left to a far skip.
    #[test]
    fn a_header_of_a_forgotten_chain_is_named() {
        let (mut alice, mut bob) = established_pair();
        let ad = b"assoc";
        let unknown = Header { dh: [7; 32], pn: 0, n: 0 };
        assert!(!alice.names_forgotten_chain(&unknown), "an initiator that received nothing");
        assert!(!bob.names_forgotten_chain(&unknown), "a responder that received nothing");

        // Alice's first chain: Bob reads m1 only, so m0's key is stored, and
        // m2's once Bob leaves the chain (Alice sent three there).
        let m0 = alice.encrypt(b"m0", ad).unwrap();
        let m1 = alice.encrypt(b"m1", ad).unwrap();
        let m2 = alice.encrypt(b"m2", ad).unwrap();
        bob.decrypt(&m1.0, &m1.1, ad).unwrap();
        assert!(bob.names_forgotten_chain(&unknown), "a key Bob never saw");
        assert!(!bob.names_forgotten_chain(&m1.0), "the current chain, read");
        assert!(!bob.names_forgotten_chain(&m2.0), "the current chain, ahead");
        let far = Header { dh: [7; 32], pn: 0, n: MAX_SKIP + 1 };
        assert!(bob.needs_far_skip(&far));
        assert!(!bob.names_forgotten_chain(&far), "left to a far skip");

        turn(&mut alice, &mut bob);
        assert!(!bob.names_forgotten_chain(&m1.0), "a remembered chain");
        let past_end = Header { dh: m1.0.dh, pn: 0, n: 99 };
        assert!(!bob.names_forgotten_chain(&past_end), "a remembered chain, past its end");

        for _ in 0..MAX_PREV_CHAINS {
            turn(&mut alice, &mut bob);
        }
        assert!(bob.names_forgotten_chain(&m1.0), "forgotten, its key used");
        assert!(bob.decrypt(&m1.0, &m1.1, ad).is_err(), "and indeed cannot be read");
        for (m, text) in [(&m0, b"m0"), (&m2, b"m2")] {
            assert!(!bob.names_forgotten_chain(&m.0), "its key is stored");
            assert_eq!(*bob.decrypt(&m.0, &m.1, ad).unwrap(), *text, "so it is read");
        }
    }

    /// Alice and Bob after one message from Alice: Bob reads her current
    /// chain from position 1.
    fn bob_reading_alice() -> (DoubleRatchet, DoubleRatchet) {
        let (mut alice, mut bob) = established_pair();
        let (h, c) = alice.encrypt(b"sync", b"assoc").unwrap();
        bob.decrypt(&h, &c, b"assoc").unwrap();
        (alice, bob)
    }

    /// R-14. A message more than `MAX_SKIP` positions ahead is refused by
    /// `decrypt`, which leaves the state as it was, and read by
    /// `decrypt_far`. That keeps the keys of the last `MAX_SKIP` positions it
    /// skipped; the earlier ones are dropped and can never be read.
    #[test]
    fn a_far_skip_crosses_a_gap_and_keeps_only_the_last_keys() {
        let (mut alice, mut bob) = bob_reading_alice();
        let ad = b"assoc";
        let gap = MAX_SKIP + 500;
        let m: Vec<_> = (0..=gap).map(|i| alice.encrypt(&i.to_be_bytes(), ad).unwrap()).collect();
        let (h, c) = &m[gap as usize];
        let (nr0, stored0) = (bob.nr, bob.skipped.len());
        assert!(bob.needs_far_skip(h));
        assert!(!bob.needs_far_skip(&m[MAX_SKIP as usize].0), "MAX_SKIP ahead is near");
        assert!(matches!(bob.decrypt(h, c, ad), Err(RatchetError::SkipLimit)));
        assert_eq!((bob.nr, bob.skipped.len()), (nr0, stored0), "state untouched");

        assert_eq!(*bob.decrypt_far(h, c, ad).unwrap(), gap.to_be_bytes());
        assert_eq!(bob.nr, h.n + 1);
        assert_eq!(bob.skipped.len() - stored0, MAX_SKIP as usize, "the last MAX_SKIP keys");
        let kept = (gap - MAX_SKIP) as usize;
        assert!(!bob.needs_far_skip(&m[kept].0));
        assert_eq!(*bob.decrypt(&m[kept].0, &m[kept].1, ad).unwrap(), (kept as u32).to_be_bytes());
        for dropped in [0, kept - 1] {
            assert!(bob.is_beyond_recall(&m[dropped].0), "{dropped}");
            assert!(bob.decrypt(&m[dropped].0, &m[dropped].1, ad).is_err(), "{dropped}");
        }
        // The chain goes on as usual.
        let (h, c) = alice.encrypt(b"next", ad).unwrap();
        assert_eq!(*bob.decrypt(&h, &c, ad).unwrap(), b"next");
    }

    /// R-14. The skip to `pn` through the rest of a chain being left is far
    /// too: Bob read one message of Alice's chain and never got the next
    /// `MAX_SKIP + 500`; Alice then read Bob's reply and moved on.
    #[test]
    fn a_far_skip_crosses_the_rest_of_a_chain_being_left() {
        let (mut alice, mut bob) = bob_reading_alice();
        let ad = b"assoc";
        let lost: Vec<_> = (0..MAX_SKIP + 500).map(|_| alice.encrypt(b"lost", ad).unwrap()).collect();
        let (h, c) = bob.encrypt(b"reply", ad).unwrap();
        alice.decrypt(&h, &c, ad).unwrap();
        let (h, c) = alice.encrypt(b"new chain", ad).unwrap();
        assert!(h.pn > bob.nr + MAX_SKIP && h.n == 0, "{h:?}");
        assert!(bob.needs_far_skip(&h));
        assert!(matches!(bob.decrypt(&h, &c, ad), Err(RatchetError::SkipLimit)));
        assert_eq!(*bob.decrypt_far(&h, &c, ad).unwrap(), b"new chain");
        let last = lost.last().unwrap();
        assert_eq!(*bob.decrypt(&last.0, &last.1, ad).unwrap(), b"lost", "kept");
        assert!(bob.decrypt(&lost[0].0, &lost[0].1, ad).is_err(), "dropped");
    }

    /// R-14. A far skip reaches `MAX_FAR_SKIP` positions and no further: one
    /// more is refused before any key is derived, and changes nothing.
    #[test]
    fn a_far_skip_reaches_max_far_skip_and_no_further() {
        let (mut alice, mut bob) = bob_reading_alice();
        let ad = b"assoc";
        let nr0 = bob.nr;
        // Alice's chain is walked forward without encrypting each message.
        while alice.ns < nr0 + MAX_FAR_SKIP {
            let (ck, _) = kdf_ck(alice.cks.as_ref().unwrap());
            alice.cks = Some(ck);
            alice.ns += 1;
        }
        let (h, c) = alice.encrypt(b"far", ad).unwrap();
        assert_eq!(h.n, nr0 + MAX_FAR_SKIP);
        let too_far = Header { n: h.n + 1, ..h };
        assert!(matches!(bob.decrypt_far(&too_far, &c, ad), Err(RatchetError::SkipLimit)));
        assert_eq!(bob.nr, nr0, "state untouched");
        assert_eq!(*bob.decrypt_far(&h, &c, ad).unwrap(), b"far");
        assert_eq!(bob.nr, h.n + 1);
    }

    /// R-14. A forged far message changes nothing: the keys it derived are
    /// rolled back with the rest of the state.
    #[test]
    fn a_forged_far_message_changes_nothing() {
        let (mut alice, mut bob) = bob_reading_alice();
        let ad = b"assoc";
        let (h, _) = alice.encrypt(b"x", ad).unwrap();
        let forged = Header { n: h.n + MAX_SKIP + 10, ..h };
        let (nr0, stored0) = (bob.nr, bob.skipped.len());
        assert!(matches!(
            bob.decrypt_far(&forged, &[0u8; 40], ad),
            Err(RatchetError::Decryption)
        ));
        assert_eq!((bob.nr, bob.skipped.len()), (nr0, stored0));
        let (h, c) = alice.encrypt(b"genuine", ad).unwrap();
        assert_eq!(*bob.decrypt(&h, &c, ad).unwrap(), b"genuine");
    }

    /// R-14. A far skip may cross both chains of one message: the rest of
    /// the chain being left (to `pn`) and the new chain (to `n`), each more
    /// than `MAX_SKIP` positions.
    #[test]
    fn a_far_skip_crosses_both_chains_of_one_message() {
        let (mut alice, mut bob) = bob_reading_alice();
        let ad = b"assoc";
        for _ in 0..MAX_SKIP + 500 {
            alice.encrypt(b"lost on the old chain", ad).unwrap();
        }
        let (h, c) = bob.encrypt(b"reply", ad).unwrap();
        alice.decrypt(&h, &c, ad).unwrap();
        for _ in 0..MAX_SKIP + 500 {
            alice.encrypt(b"lost on the new chain", ad).unwrap();
        }
        let (h, c) = alice.encrypt(b"far on both", ad).unwrap();
        assert!(h.pn > bob.nr + MAX_SKIP && h.n > MAX_SKIP, "{h:?}");
        assert!(bob.needs_far_skip(&h));
        assert!(matches!(bob.decrypt(&h, &c, ad), Err(RatchetError::SkipLimit)));
        assert_eq!(*bob.decrypt_far(&h, &c, ad).unwrap(), b"far on both");
        assert_eq!(bob.skipped.len(), MAX_SKIPPED_KEYS, "both chains' last keys, within the cap");
    }

    /// After a far skip, read or refused, the only live key containers are
    /// the ones the ratchet state holds.
    #[test]
    fn no_temporary_key_outlives_a_far_skip() {
        let (mut alice, mut bob) = bob_reading_alice();
        let ad = b"assoc";
        let m: Vec<_> = (0..MAX_SKIP + 200).map(|_| alice.encrypt(b"m", ad).unwrap()).collect();
        let (h, c) = m.last().unwrap();
        let forged = Header { n: h.n + 1, ..*h };
        no_leftover(&mut bob, "a forged far message", |r| {
            assert!(r.decrypt_far(&forged, c, ad).is_err());
        });
        no_leftover(&mut bob, "a far message", |r| {
            assert_eq!(*r.decrypt_far(h, c, ad).unwrap(), b"m");
        });
    }

    /// A header whose key is stored needs no skip, however far it lies.
    #[test]
    fn a_stored_key_needs_no_far_skip() {
        let (mut alice, mut bob) = bob_reading_alice();
        let ad = b"assoc";
        let m: Vec<_> = (0..3).map(|_| alice.encrypt(b"m", ad).unwrap()).collect();
        bob.decrypt(&m[2].0, &m[2].1, ad).unwrap();
        assert!(!bob.needs_far_skip(&m[0].0));
        let other = Header { dh: [9; 32], pn: 0, n: MAX_SKIP + 1 };
        assert!(bob.needs_far_skip(&other), "a new chain far from its start");
        let other = Header { dh: [9; 32], pn: bob.nr + MAX_SKIP + 1, n: 0 };
        assert!(bob.needs_far_skip(&other), "the chain being left far from its end");
    }

    /// The 64-byte block the root KDF expands into (new root key || new chain
    /// key) is dropped, and so wiped, before `kdf_rk` returns; only its two
    /// halves leave, each in a container of its own.
    #[test]
    fn the_root_kdf_output_block_is_dropped_before_it_returns() {
        let (rk, dh_out) = ([1u8; 32], [2u8; 32]);

        start_block_log();
        let live0 = live_keys();
        let (new_rk, new_ck) = kdf_rk(&rk, &dh_out);
        let log = take_block_log();

        assert_eq!(live_keys() - live0, 2, "only the two halves stay alive");
        assert_eq!(log.len(), 1, "one output block, dropped once");
        assert_eq!(log[0][..32], new_rk[..]);
        assert_eq!(log[0][32..], new_ck[..]);
    }
}
