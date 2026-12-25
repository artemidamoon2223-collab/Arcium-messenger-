//! The stored prekey record (`PERSISTED_PREKEY_RECORD_V4`), its flags,
//! one-time prekeys and prekey pairs (signed prekey and PQ prekey), rotation,
//! and the related store keys.

use std::cell::OnceCell;

use super::*;

// The prekey record. Its key has not moved since `ARCIUM_X3DH_FORMAT_V1`:
// every writer, the one-time-prekey replacement of option B and the
// conditional writes name this one record. Only `PERSISTED_PREKEY_RECORD_V4`
// is read, and only one this build made: the switch to version 3 deletes
// the record an earlier build wrote (`switch.rs`: a version-1 build's V2 or
// V3 record, and a version-2 build's V4 record, whose signature covers a
// version-2 object and whose prekey ids are version 2's), and the first
// maintenance makes a new one (`ArciumCore::maintain_prekeys`). A record of
// another record version is refused as corrupt.
pub(crate) const PREKEYS_KEY: &str = "prekeys/v2";

/// The [`handshake_identity`] of the handshake this device's responder
/// session with the peer came from (32 bytes), written in the transaction
/// that stores the session (`accept_first_message`) and replaced by the
/// next one. The network layer reads it to tell the contact's late
/// retransmission of that handshake, which it never refuses, from a restart
/// it can no longer answer, which it does (option B; `docs/NET-MESSAGING.md`
/// section 10, "Reset"). Not removed with the session: an older value only
/// names a handshake whose session is gone. Removed with the contact.
pub(crate) fn accepted_handshake_key(peer: &[u8; 32]) -> String {
    let hex: String = peer.iter().map(|b| format!("{b:02x}")).collect();
    format!("hsacc:v1/{hex}")
}

/// What makes two initiator handshakes the same for [`accepted_handshake_key`]:
/// their bytes. Since version 2 every byte of the handshake enters the
/// transcript `T` (the ephemeral key as its bytes, the header's version and
/// suite as the version the handshake is answered under), so a
/// relay that puts another encoding of the initiator's ephemeral key in its
/// place, which X25519 reads as the same point, changes `T` and makes no
/// session (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 5): the session made
/// from a handshake is made from exactly its bytes. (Version 1 had to hash
/// the X25519 of the ephemeral key instead.) A fresh handshake has a fresh
/// ephemeral key and ciphertext, so it never matches.
pub(crate) fn handshake_identity(handshake: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(b"ARCIUM-ACCEPTED-HANDSHAKE-V2")
        .chain_update(handshake)
        .finalize()
        .into()
}

/// The side write recording `handshake` as the one the responder session
/// with `peer` about to be stored came from ([`accepted_handshake_key`]). It
/// replaces the record of an earlier session only if that is still the
/// record read here. A record that cannot be read (damaged, or tampered
/// with) is deleted first and the new one inserted: until then late copies
/// of the handshake are refused, as for a session an older build stored.
pub(crate) fn accepted_handshake_write(
    store: &mut EncryptedStore,
    peer: &[u8; 32],
    handshake: &[u8],
) -> Result<SideWrite, CoreError> {
    let key = accepted_handshake_key(peer);
    let value = Zeroizing::new(handshake_identity(handshake).to_vec());
    let write = match store.get(&key) {
        Ok(old) => SideWrite::replace(key, Zeroizing::new(old), value),
        Err(StorageError::NotFound) => SideWrite::insert(key, value),
        Err(StorageError::Decryption) => {
            store.delete(&key)?;
            SideWrite::insert(key, value)
        }
        Err(e) => return Err(e.into()),
    };
    write.map_err(|_| CoreError::Storage {
        msg: "accepted-handshake key is reserved".into(),
    })
}

/// Marks a store whose one-time prekey was replaced once for option B
/// ([`ArciumCore::replace_prekey_once`]).
pub(crate) const PREKEY_RENEWED_KEY: &str = "prekeys/renewed-b0";

/// `PERSISTED_PREKEY_RECORD_V4`, exactly 314 bytes. Never transmitted. Its
/// first 186 bytes have the layout of `PERSISTED_PREKEY_RECORD_V3`, which a
/// version-1 build wrote; the PQ prekeys follow
/// (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 6).
///
/// ```text
///   0   1  record_version = 0x03
///   1  32  signed_prekey_sk        of the current pair
///  33  64  prekey_signature        of the current pair, over
///                                  SIGNED_PREKEY_OBJECT_V3
///  97   1  flags   bit0 = opk_present, bit1 = prev_present, bit2 = born_present,
///                  bits 3..7 = 0
///  98   8  opk_id (u64 big-endian)   ┐ zero when opk_present = 0
/// 106  32  opk_sk                    ┘
/// 138   8  published_at (u64 big-endian): Unix seconds of this device's clock
///          when the relay first accepted a bundle naming the current pair;
///          0 = not yet
/// 146   8  born_opk_id (u64 big-endian): the one-time prekey held when the
///          current pair was made; zero when born_present = 0
/// 154  32  prev_signed_prekey_sk   the previous pair's signed prekey
/// 186  64  pq_seed                 the current pair's ML-KEM seed d ‖ z
/// 250  64  prev_pq_seed            the previous pair's ML-KEM seed d ‖ z
///          (prev_* are zero when prev_present = 0)
/// ```
///
/// A previous pair is held only together with the one-time prekey the
/// current one was made with (prev_present requires opk_present,
/// born_present and born_opk_id = opk_id); any other record is corrupt. It
/// keeps no signature: it is never published again, and its public PQ key,
/// which the transcript needs, is derived again from its seed.
pub(crate) const PREKEY_RECORD_V4_LEN: usize = 314;
pub(crate) const RECORD_VERSION_V4: u8 = 0x03;
/// Bit 1 of a record's flags: a previous pair is held.
pub(crate) const FLAG_PREV: u8 = 0b0000_0010;
/// Bit 2 of a record's flags: `born_opk_id` is set.
pub(crate) const FLAG_BORN: u8 = 0b0000_0100;
/// `published_at` of a pair the relay has not accepted yet. It never ages
/// (`plan_rotation`).
pub(crate) const PUBLISHED_NOT_YET: u64 = 0;
/// `published_at` recorded for a publication seen at a clock reading of 0
/// (before 1970): it must not read as "not yet".
pub(crate) const PUBLISHED_LONG_AGO: u64 = 1;
/// How long a pair stays current after the relay first accepted it, and how
/// long it then stays the previous one (tracker R-6): 7 days, the default
/// envelope lifetime of a relay. (A relay's operator can set another,
/// `--ttl-secs`; this period does not follow it.)
pub(crate) const SIGNED_PREKEY_PERIOD_SECS: u64 = 7 * 24 * 60 * 60;

/// Bit 0 of a record's flags: "a one-time prekey is present".
pub(crate) const FLAG_OTP: u8 = 0b0000_0001;

/// A freshly generated one-time prekey and its opaque identifier.
///
/// The identifier is random rather than a counter on purpose: a bundle is public,
/// so a monotonic value would publish how many sessions this device has accepted.
fn new_one_time_prekey() -> (u64, StaticSecret) {
    let mut id = [0u8; 8];
    OsRng.fill_bytes(&mut id);
    (u64::from_be_bytes(id), StaticSecret::random_from_rng(&mut core_crypto::rng::os_rng()))
}

/// Which pair of a [`PrekeyRecord`] answers a handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Spk {
    /// The one the published bundle names.
    Current,
    /// The one before it, kept for one period after a rotation.
    Previous,
}

/// A signed prekey and the PQ prekey made with it: they are made, rotated,
/// kept as "previous" and dropped together, and one signature covers both
/// (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 6). Both secrets wipe
/// themselves on drop. Neither can be changed once the pair is made (the
/// fields are private to this module, which only reads them): the PQ
/// public key and the `prekey_id` derived from them are kept.
pub(crate) struct PrekeyPair {
    signed_prekey_sk: StaticSecret,
    /// The ML-KEM-1024 seed `d ‖ z` of the PQ prekey; the decapsulation key
    /// is expanded from it for each handshake (`PqPrekeySecret`).
    pq_seed: Zeroizing<[u8; PQ_SEED_LEN]>,
    /// The PQ public key and the `prekey_id`, derived once, when first
    /// needed: each expansion of the seed leaves a copy of it that is not
    /// wiped (`ml_kem` takes the seed by value), and the id is read
    /// several times a round.
    derived: OnceCell<(PqPublicKey, [u8; PREKEY_ID_V2_LEN])>,
}

impl PrekeyPair {
    /// The pair of these secrets.
    pub(crate) fn from_parts(signed_prekey_sk: StaticSecret, pq_seed: Zeroizing<[u8; PQ_SEED_LEN]>) -> Self {
        Self {
            signed_prekey_sk,
            pq_seed,
            derived: OnceCell::new(),
        }
    }

    /// A new pair from the operating system's random number generator.
    fn generate() -> Self {
        let mut pq_seed = Zeroizing::new([0u8; PQ_SEED_LEN]);
        OsRng.fill_bytes(&mut pq_seed[..]);
        Self::from_parts(StaticSecret::random_from_rng(&mut core_crypto::rng::os_rng()), pq_seed)
    }

    fn derived(&self) -> &(PqPublicKey, [u8; PREKEY_ID_V2_LEN]) {
        self.derived.get_or_init(|| {
            let pq_public_key = self.pq_secret().public_key();
            let id = prekey_id_for(WIRE_VERSION, &self.signed_prekey_pk(), &pq_public_key);
            (pq_public_key, id)
        })
    }

    /// The signed prekey's secret.
    pub(crate) fn signed_prekey_sk(&self) -> &StaticSecret {
        &self.signed_prekey_sk
    }

    /// The PQ prekey's seed (tests read it; this module packs it).
    #[cfg(test)]
    pub(crate) fn pq_seed(&self) -> &Zeroizing<[u8; PQ_SEED_LEN]> {
        &self.pq_seed
    }

    /// The signed prekey's public key.
    pub(crate) fn signed_prekey_pk(&self) -> PublicKey {
        PublicKey::from(&self.signed_prekey_sk)
    }

    /// The PQ prekey's secret, for one handshake (or for deriving the
    /// public key once). Each use of it expands the seed.
    pub(crate) fn pq_secret(&self) -> PqPrekeySecret {
        #[cfg(test)]
        derivations::note();
        PqPrekeySecret::from_seed(self.pq_seed.clone())
    }

    /// The PQ prekey's encapsulation key, derived from the seed.
    pub(crate) fn pq_public_key(&self) -> PqPublicKey {
        self.derived().0.clone()
    }

    /// The `prekey_id` a handshake of this build's version
    /// ([`WIRE_VERSION`]) names this pair by (`prekey_id_for`).
    pub(crate) fn id(&self) -> [u8; PREKEY_ID_V2_LEN] {
        self.derived().1
    }
}

/// Test aid: how many times a pair handed out its PQ secret (each use of
/// it expands the seed), on this thread.
#[cfg(test)]
pub(crate) mod derivations {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn note() {
        COUNT.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn count() -> u64 {
        COUNT.with(Cell::get)
    }
}

/// A parsed prekey record (`PERSISTED_PREKEY_RECORD_V4`). Every secret in it
/// wipes itself on drop.
pub(crate) struct PrekeyRecord {
    /// The pair the published bundle names.
    pub(crate) current: PrekeyPair,
    /// The current pair's signature over `SIGNED_PREKEY_OBJECT_V3`.
    pub(crate) signature: Signature,
    /// The currently published one-time prekey, if any.
    pub(crate) opk: Option<(u64, StaticSecret)>,
    /// When the relay first accepted a bundle naming the current pair
    /// ([`PUBLISHED_NOT_YET`]).
    pub(crate) published_at: u64,
    /// The one-time prekey id held when the current pair was made.
    pub(crate) born_opk: Option<u64>,
    /// The pair before the current one.
    pub(crate) prev: Option<PrekeyPair>,
}

impl PrekeyRecord {
    /// A new record for `identity`: a new pair and a new one-time prekey,
    /// not yet published, no previous pair.
    pub(crate) fn new(identity: &Identity) -> Self {
        let (current, signature) = new_pair(identity);
        let opk = new_one_time_prekey();
        Self {
            current,
            signature,
            born_opk: Some(opk.0),
            opk: Some(opk),
            published_at: PUBLISHED_NOT_YET,
            prev: None,
        }
    }

    /// This record's current signed-prekey public key.
    pub(crate) fn signed_prekey_pk(&self) -> PublicKey {
        self.current.signed_prekey_pk()
    }

    /// The id of the one-time prekey held, if any.
    pub(crate) fn opk_id(&self) -> Option<u64> {
        self.opk.as_ref().map(|(id, _)| *id)
    }

    /// The pair `which`.
    pub(crate) fn pair(&self, which: Spk) -> Result<&PrekeyPair, CoreError> {
        match which {
            Spk::Current => Ok(&self.current),
            Spk::Previous => self.prev.as_ref().ok_or(CoreError::StaleSignedPrekey),
        }
    }

    /// Publishes a new one-time prekey in place of the one held. The
    /// previous pair goes with it: it answers only together with the
    /// one-time prekey it was published with (`check_answerable`).
    pub(crate) fn renew_one_time_prekey(&mut self) {
        self.opk = Some(new_one_time_prekey());
        self.prev = None;
    }
}

/// A new pair for `identity` and its signature over
/// `SIGNED_PREKEY_OBJECT_V3` (the signed object of this build's version,
/// [`WIRE_VERSION`]), which covers the signed prekey and the PQ prekey
/// together, with the version and suite bytes.
fn new_pair(identity: &Identity) -> (PrekeyPair, Signature) {
    let pair = PrekeyPair::generate();
    let object = signed_prekey_object_for(
        WIRE_VERSION,
        &PublicKey::from(&identity.dh_key),
        &identity.signing_key.verifying_key(),
        &pair.signed_prekey_pk(),
        &pair.pq_public_key(),
    );
    let signature = identity.signing_key.sign(&object);
    (pair, signature)
}

/// Serializes `record` as `PERSISTED_PREKEY_RECORD_V4`.
pub(crate) fn pack_prekeys(record: &PrekeyRecord) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; PREKEY_RECORD_V4_LEN]);
    out[0] = RECORD_VERSION_V4;
    out[1..33].copy_from_slice(record.current.signed_prekey_sk.as_bytes());
    out[33..97].copy_from_slice(&record.signature.to_bytes());
    let mut flags = 0;
    if let Some((id, sk)) = &record.opk {
        flags |= FLAG_OTP;
        out[98..106].copy_from_slice(&id.to_be_bytes());
        out[106..138].copy_from_slice(sk.as_bytes());
    }
    out[138..146].copy_from_slice(&record.published_at.to_be_bytes());
    if let Some(id) = record.born_opk {
        flags |= FLAG_BORN;
        out[146..154].copy_from_slice(&id.to_be_bytes());
    }
    out[186..250].copy_from_slice(&record.current.pq_seed[..]);
    if let Some(prev) = &record.prev {
        flags |= FLAG_PREV;
        out[154..186].copy_from_slice(prev.signed_prekey_sk.as_bytes());
        out[250..314].copy_from_slice(&prev.pq_seed[..]);
    }
    out[97] = flags;
    // Absent regions stay zero from the initial fill.
    out
}

/// Parses a `PERSISTED_PREKEY_RECORD_V4`. A record of any other record
/// version or length is corrupt: version 1's V2 and V3 records are never
/// read (`PREKEYS_KEY`).
pub(crate) fn unpack_prekeys(bytes: &[u8]) -> Result<PrekeyRecord, CoreError> {
    let corrupt = |msg: String| CoreError::Storage { msg };
    match bytes.first() {
        Some(&RECORD_VERSION_V4) if bytes.len() == PREKEY_RECORD_V4_LEN => {}
        Some(&RECORD_VERSION_V4) => {
            return Err(corrupt(format!(
                "corrupt prekey record: {} bytes, expected {PREKEY_RECORD_V4_LEN}",
                bytes.len()
            )));
        }
        Some(other) => {
            return Err(corrupt(format!(
                "unsupported prekey record version {other:#04x} ({} bytes)",
                bytes.len()
            )));
        }
        None => return Err(corrupt("corrupt prekey record: empty".into())),
    }
    let zero = |range: std::ops::Range<usize>, what: &str| {
        if bytes[range].iter().any(|b| *b != 0) {
            return Err(corrupt(format!(
                "corrupt prekey record: {what} absent but its bytes are not zero"
            )));
        }
        Ok(())
    };
    let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("checked length"));
    let secret_at = |at: usize| {
        let sk: Zeroizing<[u8; 32]> =
            Zeroizing::new(bytes[at..at + 32].try_into().expect("checked length"));
        StaticSecret::from(*sk)
    };
    let seed_at = |at: usize| -> Zeroizing<[u8; PQ_SEED_LEN]> {
        let mut seed = Zeroizing::new([0u8; PQ_SEED_LEN]);
        seed.copy_from_slice(&bytes[at..at + PQ_SEED_LEN]);
        seed
    };

    let flags = bytes[97];
    if flags & !(FLAG_OTP | FLAG_PREV | FLAG_BORN) != 0 {
        return Err(corrupt(format!(
            "corrupt prekey record: unknown flag bits {flags:#04x}"
        )));
    }
    let sig_bytes: [u8; 64] = bytes[33..97].try_into().expect("checked length");
    let opk = if flags & FLAG_OTP != 0 {
        Some((u64_at(98), secret_at(106)))
    } else {
        zero(98..138, "one-time prekey")?;
        None
    };
    let opk_id = opk.as_ref().map(|(id, _)| *id);
    let born_opk = if flags & FLAG_BORN != 0 {
        Some(u64_at(146))
    } else {
        zero(146..154, "birth one-time prekey")?;
        None
    };
    let prev = if flags & FLAG_PREV != 0 {
        if opk_id.is_none() || born_opk != opk_id {
            return Err(corrupt(
                "corrupt prekey record: a previous pair without the one-time prekey it was published with".into(),
            ));
        }
        Some(PrekeyPair::from_parts(secret_at(154), seed_at(250)))
    } else {
        zero(154..186, "previous signed prekey")?;
        zero(250..314, "previous PQ prekey")?;
        None
    };
    Ok(PrekeyRecord {
        current: PrekeyPair::from_parts(secret_at(1), seed_at(186)),
        signature: Signature::from_bytes(&sig_bytes),
        opk,
        published_at: u64_at(138),
        born_opk,
        prev,
    })
}

/// A rotation of the signed prekey that is due ([`plan_rotation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rotation {
    /// Whether the current signed prekey becomes the previous one.
    pub(crate) keep_previous: bool,
}

/// Whether the signed prekey of `record` is due for rotation at `now`
/// (Unix seconds of this device's clock), and how (tracker R-6):
/// - (E) the one-time prekey changed since the current signed prekey was
///   made: rotate, and keep no previous key. Every bundle this device
///   published pairs a signed prekey with the one-time prekey held then,
///   and a handshake is answered only with the one-time prekey it names
///   (X-6), so no honest handshake can be answered under either key any
///   more.
/// - (T) the relay accepted the current one `SIGNED_PREKEY_PERIOD_SECS` or
///   more ago, in either direction of the clock: rotate, and keep the
///   current one as the previous one if the one-time prekey it was
///   published with is held. A key never accepted does not age.
pub(crate) fn plan_rotation(record: &PrekeyRecord, now: u64) -> Option<Rotation> {
    if record.opk_id() != record.born_opk {
        return Some(Rotation { keep_previous: false });
    }
    if record.published_at != PUBLISHED_NOT_YET
        && now.abs_diff(record.published_at) >= SIGNED_PREKEY_PERIOD_SECS
    {
        return Some(Rotation {
            keep_previous: record.opk.is_some(),
        });
    }
    None
}

/// Applies `rotation` to `record`: a new pair made for `identity`, not yet
/// published, born with the one-time prekey held. The old previous pair is
/// dropped (and wiped), and so is the old current one unless it is kept as
/// the previous one.
pub(crate) fn rotate_signed_prekey(record: &mut PrekeyRecord, identity: &Identity, rotation: Rotation) {
    let (current, signature) = new_pair(identity);
    let old = std::mem::replace(&mut record.current, current);
    record.signature = signature;
    record.prev = rotation.keep_previous.then_some(old);
    record.born_opk = record.opk_id();
    record.published_at = PUBLISHED_NOT_YET;
}
