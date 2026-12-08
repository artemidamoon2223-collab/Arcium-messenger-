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
//!   many messages under one recorded handshake count as many. Only a
//!   message whose ratchet header can be that of a session's first message
//!   is tried at all (`responder::can_be_first`), so an honest contact's
//!   other messages (of an older session the relay still holds, or later
//!   ones of a new session that arrive before its first) are not
//!   decapsulated for and wear nothing out; a relay can forge that header,
//!   and the bound covers it.
//! - **The bound.** Once [`FAILED_FIRST_BOUND`] are counted for a contact
//!   and a pair, nothing more is decapsulated for that contact under that
//!   pair ([`spent`]): its handshakes are refused as naming a stale pair
//!   (`StaleSignedPrekey`, refusal reason 3) and its first messages are not
//!   tried. So the relay gets at most the bound times the number of pinned
//!   contacts decapsulations per pair that fail. One that succeeds either
//!   makes a session, which consumes the one-time prekey the handshake
//!   names, or, beside this device's own unconfirmed session, records a
//!   conflict, after which nothing more is decapsulated beside that
//!   session while the conflict stands (`network::inbox`), however often
//!   the contact's first message is retransmitted or replayed. The counts
//!   of the current and the previous pair are kept apart: both can be
//!   answerable at once, and a single count that started again at every
//!   change of pair would let failures alternating between the two go on
//!   without end.
//! - **The early rotation.** The next round's maintenance replaces a live
//!   pair (current or previous) that some contact has worn out, keeping no
//!   previous pair, so the worn seeds are deleted
//!   (`ArciumCore::maintain_prekeys`). At most once per
//!   [`SIGNED_PREKEY_PERIOD_SECS`] ([`EARLY_ROTATION_KEY`], in either
//!   direction of the clock, as `plan_rotation` reads it): the relay can
//!   drive the count, so all it can cause is a denial of service for the
//!   contacts it names, never an unbounded churn of prekeys. While the
//!   limit holds the rotation back, a worn pair stays refused for the
//!   contacts that wore it; the scheduled rotations go on as before. When
//!   only the previous pair is worn, the current one is replaced too (a
//!   rotation makes a new current pair, and none is kept as previous):
//!   handshakes made from the bundle that named it are then refused as
//!   stale and made again from the new one.
//! - **Where it is stored, and when it is reset.** One record per contact
//!   ([`failed_first_key`]): a count for each pair held when it was last
//!   written (the current and the previous one, so at most two). Each
//!   failure drops the counts of pairs no longer held ([`note_failure`]),
//!   so a rotation resets them in effect; until then, a count for a pair
//!   that is no longer held is never read. It goes with the contact
//!   (`delete_contact`). The time of the last early rotation is one record
//!   of the device.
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

/// `FAILED_FIRST_RECORD_V1` of `peer`: version (1) = 1, the number of
/// counts (1) = 1 or 2, and for each the `prekey_id` of the pair it counts
/// for (8) and the count (4, big-endian). Local, never sent.
pub(crate) fn failed_first_key(peer: &[u8; 32]) -> String {
    let hex: String = peer.iter().map(|b| format!("{b:02x}")).collect();
    format!("{FAILED_FIRST_NAMESPACE}v1/{hex}")
}

const RECORD_VERSION: u8 = 1;
const ENTRY_LEN: usize = PREKEY_ID_V2_LEN + 4;
/// The pairs held at once: the current and the previous one.
const MAX_COUNTS: usize = 2;

type Counts = Vec<([u8; PREKEY_ID_V2_LEN], u32)>;

fn encode(counts: &Counts) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + counts.len() * ENTRY_LEN);
    out.push(RECORD_VERSION);
    // At most `MAX_COUNTS`: `note_failure` keeps only the pairs held.
    out.push(counts.len() as u8);
    for (id, count) in counts {
        out.extend_from_slice(id);
        out.extend_from_slice(&count.to_be_bytes());
    }
    out
}

/// `None` for anything but a well-formed record: it then counts as none,
/// and is replaced at the next failure.
fn decode(bytes: &[u8]) -> Option<Counts> {
    let (&[version, n], entries) = bytes.split_first_chunk::<2>()?;
    let n = usize::from(n);
    if version != RECORD_VERSION || !(1..=MAX_COUNTS).contains(&n) || entries.len() != n * ENTRY_LEN {
        return None;
    }
    Some(
        entries
            .as_chunks::<ENTRY_LEN>()
            .0
            .iter()
            .map(|e| {
                let (id, count) = e.split_at(PREKEY_ID_V2_LEN);
                (
                    id.try_into().expect("8 bytes"),
                    u32::from_be_bytes(count.try_into().expect("4 bytes")),
                )
            })
            .collect(),
    )
}

fn read(get: Result<Vec<u8>, StorageError>) -> Result<Counts, CoreError> {
    match get {
        Ok(bytes) => Ok(decode(&bytes).unwrap_or_default()),
        Err(StorageError::NotFound | StorageError::Decryption) => Ok(Counts::new()),
        Err(e) => Err(e.into()),
    }
}

/// The ids of the pairs `record` holds: the current one, and the previous
/// one if any.
pub(crate) fn live_pairs(record: &PrekeyRecord) -> Vec<[u8; PREKEY_ID_V2_LEN]> {
    let mut live = vec![record.current.id()];
    live.extend(record.prev.as_ref().map(PrekeyPair::id));
    live
}

/// Whether `peer` has worn out the pair `prekey_id`: nothing more is
/// decapsulated for it under that pair.
pub(crate) fn spent(
    store: &EncryptedStore,
    peer: &[u8; 32],
    prekey_id: &[u8; PREKEY_ID_V2_LEN],
) -> Result<bool, CoreError> {
    Ok(read(store.get(&failed_first_key(peer)))?
        .iter()
        .any(|(id, count)| id == prekey_id && *count >= FAILED_FIRST_BOUND))
}

/// Counts one first message from `peer` under the pair `prekey_id` that did
/// not authenticate, in its own transaction. `live` are the pairs of the
/// prekey record the caller answered from ([`live_pairs`]), `prekey_id`
/// among them: the counts of other pairs are dropped, so at most two are
/// kept.
pub(crate) fn note_failure(
    store: &mut EncryptedStore,
    peer: &[u8; 32],
    prekey_id: &[u8; PREKEY_ID_V2_LEN],
    live: &[[u8; PREKEY_ID_V2_LEN]],
) -> Result<(), CoreError> {
    let key = failed_first_key(peer);
    let tx = store.transaction()?;
    let mut counts = read(tx.get(&key))?;
    counts.retain(|(id, _)| live.contains(id));
    match counts.iter_mut().find(|(id, _)| id == prekey_id) {
        Some((_, count)) => *count = count.saturating_add(1),
        None => counts.push((*prekey_id, 1)),
    }
    tx.put(&key, &encode(&counts))?;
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
    let live = live_pairs(record);
    for key in keys {
        if read(get(key))?
            .iter()
            .any(|(id, count)| *count >= FAILED_FIRST_BOUND && live.contains(id))
        {
            return Ok(true);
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
