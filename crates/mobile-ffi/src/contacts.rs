//! Contacts: peer identities obtained out of band and pinned.
//! Specification: `docs/NET-MESSAGING.md`, section 2.
//!
//! A contact card names both identity keys of a device: the X25519 key its
//! sessions are keyed from and the Ed25519 key that signs its prekeys. Cards
//! travel outside the network (a QR code, a message on another channel) and
//! are compared by fingerprint. Once pinned, a card is never replaced: a
//! different card for the same X25519 key is refused, and a prekey bundle or a
//! handshake that names other keys is never used.

use core_crypto::x3dh_v2::PinnedIdentity;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use x25519_dalek::PublicKey;

use crate::network::handle_of;
use crate::{ArciumCore, CoreError};
use core_storage::{EncryptedStore, StorageError};

/// `CONTACT_CARD_V1`: version(1) = 0x01, identity_dh_pk(32), signing_pk(32).
pub const CONTACT_CARD_V1_LEN: usize = 65;
const CARD_VERSION: u8 = 0x01;
const FINGERPRINT_DOMAIN: &[u8] = b"ARCIUM-CONTACT-CARD-V1";

/// A parsed contact card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Card {
    pub dh_pk: [u8; 32],
    pub signing_pk: [u8; 32],
}

impl Card {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CONTACT_CARD_V1_LEN);
        out.push(CARD_VERSION);
        out.extend_from_slice(&self.dh_pk);
        out.extend_from_slice(&self.signing_pk);
        out
    }

    /// The card as the first contact takes it (since version 2): both keys enter
    /// the transcript (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 5). A signing
    /// key that is not a valid Ed25519 point makes no session.
    pub(crate) fn pinned_identity(&self) -> Result<PinnedIdentity, CoreError> {
        Ok(PinnedIdentity {
            identity_pk: PublicKey::from(self.dh_pk),
            signing_pk: VerifyingKey::from_bytes(&self.signing_pk).map_err(|_| CoreError::Handshake {
                msg: "the pinned card's signing key is not a valid Ed25519 key".into(),
            })?,
        })
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let bad = |msg: &str| CoreError::InvalidContactCard { msg: msg.into() };
        if bytes.len() != CONTACT_CARD_V1_LEN {
            return Err(bad("expected 65 bytes"));
        }
        if bytes[0] != CARD_VERSION {
            return Err(bad("unsupported card version"));
        }
        Ok(Self {
            dh_pk: bytes[1..33].try_into().expect("32 bytes"),
            signing_pk: bytes[33..65].try_into().expect("32 bytes"),
        })
    }
}

const CONTACT_PREFIX: &str = "contact:v1/";

pub(crate) fn contact_key(dh_pk: &[u8; 32]) -> String {
    let hex: String = dh_pk.iter().map(|b| format!("{b:02x}")).collect();
    format!("{CONTACT_PREFIX}{hex}")
}

/// The identity key a [`contact_key`] names; `None` for any other key.
fn pinned_key(key: &str) -> Option<[u8; 32]> {
    let hex = key.strip_prefix(CONTACT_PREFIX)?;
    let mut dh_pk = [0u8; 32];
    if hex.len() != 64 {
        return None;
    }
    for (i, b) in dh_pk.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(dh_pk)
}

/// The pinned card for `dh_pk`, if this device has one.
pub(crate) fn pinned(store: &EncryptedStore, dh_pk: &[u8; 32]) -> Result<Option<Card>, CoreError> {
    match store.get(&contact_key(dh_pk)) {
        Ok(bytes) => Card::decode(&bytes).map(Some),
        Err(StorageError::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// A short, human-comparable fingerprint of a contact card: the first 16 bytes
/// of `SHA-256("ARCIUM-CONTACT-CARD-V1" || card)` as hex, in groups of four.
/// Two people compare it to confirm the card each received is the other's.
#[uniffi::export]
pub fn contact_card_fingerprint(card: Vec<u8>) -> Result<String, CoreError> {
    Card::decode(&card)?;
    let digest = Sha256::new()
        .chain_update(FINGERPRINT_DOMAIN)
        .chain_update(&card)
        .finalize();
    let hex: Vec<String> = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    Ok(hex
        .chunks(2)
        .map(|c| c.concat())
        .collect::<Vec<_>>()
        .join(" "))
}

#[uniffi::export]
impl ArciumCore {
    /// This device's `CONTACT_CARD_V1`, to hand to a peer out of band.
    pub fn contact_card(&self) -> Result<Vec<u8>, CoreError> {
        let identity = self.require_identity()?;
        Ok(Card {
            dh_pk: PublicKey::from(&identity.dh_key).to_bytes(),
            signing_pk: identity.signing_key.verifying_key().to_bytes(),
        }
        .encode())
    }

    /// Pins a peer's card, received out of band. Returns the peer's X25519
    /// identity key, which names the peer everywhere else in this API.
    ///
    /// Adding the same card again is harmless. A different card for an
    /// identity already pinned is refused with `ContactIdentityChanged` and
    /// changes nothing: a peer identity is never replaced silently. A card
    /// whose identity key has low order is refused with `InvalidContactCard`.
    /// A card whose session handle (`local_session_handle`, 8 bytes of a hash
    /// of its identity key) is that of a contact already pinned is refused
    /// with `SessionIdCollision` and changes nothing: the two would share
    /// one session, so only one of them could ever have one.
    /// Held back, like every call that sends or receives, until the store
    /// has been switched to version 3 (`switch.rs`).
    pub fn add_contact(&self, card: Vec<u8>) -> Result<Vec<u8>, CoreError> {
        self.require_switched()?;
        let parsed = Card::decode(&card)?;
        // R-24: X3DH refuses a low-order identity key, so every session with
        // such a card would fail; refusing it here pins nothing. Checked only
        // on adding: a card an older build pinned still decodes.
        if crate::has_low_order(&PublicKey::from(parsed.dh_pk)) {
            return Err(CoreError::InvalidContactCard {
                msg: "the identity key has low order".into(),
            });
        }
        if parsed.dh_pk == self.our_identity_pk()? {
            return Err(CoreError::InvalidContactCard {
                msg: "this is our own card".into(),
            });
        }
        let mut store = self.store.lock().map_err(|_| CoreError::Storage {
            msg: "mutex poisoned".into(),
        })?;
        let key = contact_key(&parsed.dh_pk);
        // Listed before the transaction, which cannot list; the store's
        // lock is held from here to the commit, in this process. (A card for this very key,
        // if one is pinned, is answered below before this is looked at.)
        let handle = handle_of(&parsed.dh_pk);
        let shared = store
            .list_keys_with_prefix("contact:")?
            .iter()
            .filter_map(|k| pinned_key(k))
            .any(|other| handle_of(&other) == handle);
        let tx = store.transaction()?;
        match tx.get(&key) {
            Ok(existing) if existing == card => return Ok(parsed.dh_pk.to_vec()),
            Ok(_) => return Err(CoreError::ContactIdentityChanged),
            Err(StorageError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
        if shared {
            return Err(CoreError::SessionIdCollision { session_id: handle });
        }
        tx.put(&key, &card)?;
        tx.commit()?;
        Ok(parsed.dh_pk.to_vec())
    }

    /// The X25519 identity keys of every pinned contact.
    pub fn contacts(&self) -> Result<Vec<Vec<u8>>, CoreError> {
        let store = self.store.lock().map_err(|_| CoreError::Storage {
            msg: "mutex poisoned".into(),
        })?;
        let mut out = Vec::new();
        for key in store.list_keys_with_prefix("contact:")? {
            if !key.starts_with(CONTACT_PREFIX) {
                continue;
            }
            let card = Card::decode(&store.get(&key)?)?;
            out.push(card.dh_pk.to_vec());
        }
        Ok(out)
    }
}
