//! First messages that failed to authenticate, counted per contact and per
//! prekey pair, and the early rotation of a pair they wear out
//! (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 6, finding N2).
//!
//! A first message that does not authenticate consumes no one-time prekey
//! and rotates nothing, so without a count this device could be made to
//! decapsulate under one PQ prekey seed any number of times: by a pinned
//! contact, and also by the relay, which can store handshakes and messages
//! naming any pinned contact. ML-KEM is designed for that (IND-CCA); a
//! timing leak in the unaudited `ml-kem` crate would not be covered by it.
//!
//! - **What is counted.** Every decapsulation under a pair that did not end
//!   in an authenticated first message: a promotion whose message does not
//!   authenticate (`accept_first_message`), and a check beside a session
//!   that finds the message does not authenticate there
//!   (`ArciumCore::beside_authenticates`). Each is one decapsulation, so
//!   many messages under one recorded handshake count as many.
//! - **The bound.** Once [`FAILED_FIRST_BOUND`] are counted for a contact
//!   and a pair, nothing more is decapsulated for that contact under that
//!   pair ([`spent`]): its handshakes are refused as naming a stale pair
//!   (`StaleSignedPrekey`, refusal reason 3) and its first messages are not
//!   tried. So the relay gets at most the bound times the number of pinned
//!   contacts decapsulations per pair.
//! - **The early rotation.** The next round's maintenance replaces a live
//!   pair (current or previous) that some contact has worn out, keeping no
//!   previous pair, so the worn seeds are deleted
//!   (`ArciumCore::maintain_prekeys`). At most once per
//!   [`SIGNED_PREKEY_PERIOD_SECS`] ([`EARLY_ROTATION_KEY`], in either
//!   direction of the clock, as `plan_rotation` reads it): the relay can
//!   drive the count, so all it can cause is a denial of service for the
//!   contacts it names, never an unbounded churn of prekeys. While the
//!   limit holds the rotation back, a worn pair stays refused for the
//!   contacts that wore it; the scheduled rotations go on as before.
//! - **Where it is stored, and when it is reset.** One record per contact
//!   ([`failed_first_key`]): the pair it counts for and the count. A
//!   failure under another pair starts the count again for that pair, so a
//!   rotation resets it in effect; a count for a pair that is no longer
//!   held is never read. It goes with the contact (`delete_contact`). The
//!   time of the last early rotation is one record of the device.
//!
//! The bound, 8, is above what an honest contact causes: its first
//! messages authenticate, and the failures it can cause without an attacker
//! (a message of an older session of its own arriving while a handshake is
//! recorded, a forged-looking duplicate beside a session) are rare and
//! spread over pairs that rotate with every new session ((E)) and every
//! period ((T)).

use super::*;

/// Failed first messages per contact and pair after which nothing more is
/// decapsulated for that contact under that pair, and the pair is rotated
/// early (if the limit allows).
pub(crate) const FAILED_FIRST_BOUND: u32 = 8;

/// The time (Unix seconds of this device's clock, 8 bytes big-endian) of
/// the last early rotation. Absent until the first one.
pub(crate) const EARLY_ROTATION_KEY: &str = "prekeys/early-rotation";

/// The namespace of [`failed_first_key`].
pub(crate) const FAILED_FIRST_NAMESPACE: &str = "hsfail:";

/// `FAILED_FIRST_RECORD_V1` of `peer`: version (1) = 1, the `prekey_id` of
/// the pair it counts for (8), the count (4, big-endian). Local, never sent.
pub(crate) fn failed_first_key(peer: &[u8; 32]) -> String {
    let hex: String = peer.iter().map(|b| format!("{b:02x}")).collect();
    format!("{FAILED_FIRST_NAMESPACE}v1/{hex}")
}

const RECORD_VERSION: u8 = 1;
const RECORD_LEN: usize = 1 + PREKEY_ID_V2_LEN + 4;

fn encode(prekey_id: &[u8; PREKEY_ID_V2_LEN], count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_LEN);
    out.push(RECORD_VERSION);
    out.extend_from_slice(prekey_id);
    out.extend_from_slice(&count.to_be_bytes());
    out
}

/// `None` for anything but a well-formed record: it then counts as none,
/// and is replaced at the next failure.
fn decode(bytes: &[u8]) -> Option<([u8; PREKEY_ID_V2_LEN], u32)> {
    if bytes.len() != RECORD_LEN || bytes[0] != RECORD_VERSION {
        return None;
    }
    Some((
        bytes[1..9].try_into().expect("8 bytes"),
        u32::from_be_bytes(bytes[9..].try_into().expect("4 bytes")),
    ))
}

fn read(get: Result<Vec<u8>, StorageError>) -> Result<Option<([u8; PREKEY_ID_V2_LEN], u32)>, CoreError> {
    match get {
        Ok(bytes) => Ok(decode(&bytes)),
        Err(StorageError::NotFound | StorageError::Decryption) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether `peer` has worn out the pair `prekey_id`: nothing more is
/// decapsulated for it under that pair.
pub(crate) fn spent(
    store: &EncryptedStore,
    peer: &[u8; 32],
    prekey_id: &[u8; PREKEY_ID_V2_LEN],
) -> Result<bool, CoreError> {
    Ok(read(store.get(&failed_first_key(peer)))?
        .is_some_and(|(id, count)| id == *prekey_id && count >= FAILED_FIRST_BOUND))
}

/// Counts one first message from `peer` under the pair `prekey_id` that did
/// not authenticate, in its own transaction.
pub(crate) fn note_failure(
    store: &mut EncryptedStore,
    peer: &[u8; 32],
    prekey_id: &[u8; PREKEY_ID_V2_LEN],
) -> Result<(), CoreError> {
    let key = failed_first_key(peer);
    let tx = store.transaction()?;
    let count = match read(tx.get(&key))? {
        Some((id, count)) if id == *prekey_id => count.saturating_add(1),
        _ => 1,
    };
    tx.put(&key, &encode(prekey_id, count))?;
    tx.commit()?;
    Ok(())
}

/// The keys of every count, listed outside a transaction (which cannot
/// list) for [`worn_out`].
pub(crate) fn listed(store: &EncryptedStore) -> Result<Vec<String>, CoreError> {
    Ok(store.list_keys_with_prefix(FAILED_FIRST_NAMESPACE)?)
}

/// Whether a count among `keys`, read through `get`, has reached the bound
/// for a pair of `record` (the current or the previous one).
pub(crate) fn worn_out(
    record: &PrekeyRecord,
    keys: &[String],
    get: impl Fn(&str) -> Result<Vec<u8>, StorageError>,
) -> Result<bool, CoreError> {
    if keys.is_empty() {
        return Ok(false);
    }
    let mut live = vec![record.current.id()];
    live.extend(record.prev.as_ref().map(PrekeyPair::id));
    for key in keys {
        if let Some((id, count)) = read(get(key))? {
            if count >= FAILED_FIRST_BOUND && live.contains(&id) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether the limit allows an early rotation at `now`: none was made yet,
/// or the last one is a period or more away, in either direction of the
/// clock. A record that cannot be read allows one (and is replaced by it).
pub(crate) fn early_rotation_allowed(get: Result<Vec<u8>, StorageError>, now: u64) -> Result<bool, CoreError> {
    let last = match get {
        Ok(bytes) => <[u8; 8]>::try_from(bytes.as_slice()).ok().map(u64::from_be_bytes),
        Err(StorageError::NotFound | StorageError::Decryption) => None,
        Err(e) => return Err(e.into()),
    };
    Ok(last.is_none_or(|last| now.abs_diff(last) >= SIGNED_PREKEY_PERIOD_SECS))
}
