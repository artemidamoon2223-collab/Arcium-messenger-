//! The one-time switch to a new protocol version, for the records of this
//! module: [`Messenger::retire_for_switch`]. Written for the switch to
//! version 2 of the first contact (`docs/PQ-HANDSHAKE-V2-DESIGN.md`,
//! section 7) and used again, unchanged, for the switch to version 3
//! (`docs/PQ-REKEY-V3-DESIGN.md`, section 10).
//!
//! A build speaks one version, and a session of an earlier one is of no use
//! to it (a version-2 session record is not even loaded:
//! `checkpoint::SessionCheckpointError::UnsupportedVersion`), so the build
//! retires every session once, before it sends or receives anything.
//! Afterwards this module holds, per contact, only the records that
//! describe messages, not sessions.

use core_storage::{EncryptedStore, StorageError};
use zeroize::Zeroizing;

use super::helpers::{commit_repeatable, keys_under};
use super::records::*;
use super::removal::id_in_key;
use super::{MessagingError, Messenger, MESSAGE_ID_LEN};
use crate::durable::{Conflict, SideWrite, SideWriteError};

/// The namespaces of this module's records that hold a session or exist
/// for one: the sessions themselves (`session:`), their handles
/// (`handle:`), this device's own handshakes (`hsout:`), the provisional
/// handshakes and those recorded beside a session (`hsin:`), and the
/// committed outgoing messages (`outbox:`), which are ciphertexts of the
/// retired sessions. [`Messenger::retire_for_switch`] deletes every record
/// in them.
pub const SWITCH_DELETED_NAMESPACES: [&str; 5] = ["session:", "handle:", "hsout:", "hsin:", "outbox:"];

/// The namespaces of this module's records that describe messages, not
/// sessions, and that [`Messenger::retire_for_switch`] keeps: messages
/// received and not yet acknowledged by the application (`inbox:`), the
/// ids of messages acknowledged (`seen:`), and what each logical message id
/// committed (`sendid:`), so that nothing is shown twice and no logical id
/// is encrypted twice. A `sendid:` record of a message still in the outbox
/// is rewritten as abandoned.
pub const SWITCH_KEPT_NAMESPACES: [&str; 3] = ["inbox:", "seen:", "sendid:"];

impl Messenger {
    /// Retires every session in `store` and every record that exists for
    /// one (the namespaces of [`SWITCH_DELETED_NAMESPACES`]), deletes every
    /// record in the caller's namespaces `also` (its own records that exist
    /// for a session), and commits `extra`, the caller's own writes for the
    /// switch, in the same transaction. The texts this device committed and nobody acknowledged
    /// are given up as [`forget_peer`](Self::forget_peer) gives them up: the
    /// send-id record of each pending outgoing message is rewritten as
    /// abandoned, so [`send`](Self::send) and
    /// [`prior_send`](Self::prior_send) report it
    /// [`Abandoned`](super::SendOutcome::Abandoned) and never encrypt it
    /// again. Kept unchanged: [`SWITCH_KEPT_NAMESPACES`] (except those
    /// send-id records) and every record of another namespace than these
    /// and `also` (a key's namespace is as `core-storage` lists it: up to
    /// and including its first `:`, or the whole key).
    ///
    /// A store transaction cannot list keys, so the records are listed
    /// first; inside the transaction each pending outgoing message is read
    /// again (one settled meanwhile is skipped), and `extra` is applied only
    /// if each of its preconditions still holds
    /// ([`MessagingError::ExtraConflict`] otherwise, with nothing written).
    /// After the commit the namespaces are listed again and whatever is
    /// found is retired the same way in a second transaction (without
    /// `extra`, which the first one committed); if records are still found
    /// after that, the call fails with [`MessagingError::Conflict`]. The
    /// caller keeps everything else from writing meanwhile (the start-up
    /// gate of `mobile-ffi`). Repeating the call is safe: a store with
    /// nothing left to retire only gets `extra`. Forgets every unresolved
    /// commit this messenger holds: its session is gone.
    ///
    /// `marker` is the key of the caller's record of a completed switch.
    /// Each transaction commits only while no record exists there
    /// ([`MessagingError::Conflict`] otherwise, with nothing written by that
    /// transaction): another instance on the same store (another process)
    /// may complete its switch and start writing sessions after this one
    /// listed the records, and none of what it writes then is deleted here.
    pub fn retire_for_switch(
        &mut self,
        store: &mut EncryptedStore,
        also: &[&str],
        extra: &[SideWrite],
        marker: &str,
    ) -> Result<(), MessagingError> {
        let guard = SideWrite::require_absent(marker.to_string()).map_err(MessagingError::SideWrite)?;
        let listed = retired_keys(store, also)?;
        retire_listed(store, &listed, extra, &guard)?;
        self.unresolved.clear();
        #[cfg(test)]
        hooks::after_first(store);
        let late = retired_keys(store, also)?;
        if late.is_empty() {
            return Ok(());
        }
        retire_listed(store, &late, &[], &guard)?;
        if retired_keys(store, also)?.is_empty() {
            Ok(())
        } else {
            Err(MessagingError::Conflict(Conflict::RecordChanged))
        }
    }
}

/// Every key in [`SWITCH_DELETED_NAMESPACES`] and in `also`.
fn retired_keys(store: &EncryptedStore, also: &[&str]) -> Result<Vec<String>, MessagingError> {
    let mut keys = Vec::new();
    for namespace in SWITCH_DELETED_NAMESPACES.iter().chain(also) {
        keys.extend(
            store
                .list_keys_with_prefix(namespace)
                .map_err(MessagingError::Store)?,
        );
    }
    Ok(keys)
}

/// The peer an `outbox:` key names: `outbox:v1/<peer hex>/<id hex>`.
fn peer_in_outbox_key(key: &str) -> Option<[u8; 32]> {
    let rest = key.strip_prefix(OUTBOX_NAMESPACE)?.strip_prefix("v1/")?;
    let (peer, _) = rest.split_once('/')?;
    if peer.len() != 2 * 32 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(peer.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// One transaction of [`Messenger::retire_for_switch`], only while `guard`
/// holds (the caller's marker is absent): marks each pending outgoing
/// message in `listed` abandoned, deletes `listed`, and applies `extra`.
fn retire_listed(
    store: &mut EncryptedStore,
    listed: &[String],
    extra: &[SideWrite],
    guard: &SideWrite,
) -> Result<(), MessagingError> {
    let outbox: Vec<(&String, [u8; 32])> = listed
        .iter()
        .filter_map(|k| peer_in_outbox_key(k).map(|peer| (k, peer)))
        .collect();
    // An outbox record that cannot be read names its message only in its
    // key; its send-id record is found among the peer's, which are listed
    // only in that case (the transaction cannot list), as in `forget_peer`.
    let mut sendids: Vec<String> = Vec::new();
    for (key, peer) in &outbox {
        let damaged = match store.get(key) {
            Ok(bytes) => decode_outbox(&Zeroizing::new(bytes)).is_err(),
            Err(StorageError::NotFound) => false,
            Err(StorageError::Decryption) => true,
            Err(e) => return Err(MessagingError::Store(e)),
        };
        if damaged {
            sendids.extend(keys_under(store, "sendid:", &sendid_key(peer, &[]))?);
        }
    }
    let writes: Vec<&SideWrite> = extra.iter().chain(std::iter::once(guard)).collect();
    for (index, w) in writes.iter().enumerate() {
        if listed.iter().any(|k| k == w.key()) || writes[..index].iter().any(|o| o.key() == w.key()) {
            return Err(MessagingError::SideWrite(SideWriteError::DuplicateKey));
        }
    }

    let tx = store.transaction().map_err(MessagingError::NotCommitted)?;
    if !guard.apply_in(&tx).map_err(MessagingError::Store)? {
        return Err(MessagingError::Conflict(Conflict::RecordChanged));
    }
    let abandoned = |id: &[u8; MESSAGE_ID_LEN]| encode_id_record(ABANDONED_MAGIC, id);
    for (key, peer) in &outbox {
        let message = match tx.get(key) {
            Ok(bytes) => decode_outbox(&Zeroizing::new(bytes)).map_err(|_| ()),
            Err(StorageError::Decryption) => Err(()),
            // Settled since the listing.
            Err(StorageError::NotFound) => continue,
            Err(e) => return Err(MessagingError::Store(e)),
        };
        match message {
            Ok(message) => tx
                .put(
                    &sendid_key(peer, &message.client_message_id),
                    &abandoned(&message.message_id),
                )
                .map_err(MessagingError::NotCommitted)?,
            Err(()) => {
                let Some(id) = id_in_key(key, &outbox_prefix(peer)) else {
                    continue;
                };
                for sendid in sendids.iter().filter(|k| k.starts_with(&sendid_key(peer, &[]))) {
                    match tx.get(sendid) {
                        Ok(bytes) if decode_id_record(SENDID_MAGIC, &bytes, "sendid").ok() == Some(id) => {
                            tx.put(sendid, &abandoned(&id))
                                .map_err(MessagingError::NotCommitted)?
                        }
                        Ok(_) | Err(StorageError::NotFound | StorageError::Decryption) => {}
                        Err(e) => return Err(MessagingError::Store(e)),
                    }
                }
            }
        }
    }
    for key in listed {
        tx.delete(key).map_err(MessagingError::NotCommitted)?;
    }
    for (index, w) in extra.iter().enumerate() {
        if !w.apply_in(&tx).map_err(MessagingError::Store)? {
            return Err(MessagingError::ExtraConflict {
                index,
                conflict: Conflict::RecordChanged,
            });
        }
    }
    commit_repeatable(tx)
}

/// Test aid, per thread: runs once on the store after the first
/// transaction of `retire_for_switch` commits, as another instance writing
/// to the same store then would.
#[cfg(test)]
pub(crate) mod hooks {
    use core_storage::EncryptedStore;
    use std::cell::RefCell;

    type Hook = Box<dyn FnOnce(&mut EncryptedStore)>;

    thread_local! {
        static AFTER_FIRST: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set_after_first(f: impl FnOnce(&mut EncryptedStore) + 'static) {
        AFTER_FIRST.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn after_first(store: &mut EncryptedStore) {
        if let Some(f) = AFTER_FIRST.with(|h| h.borrow_mut().take()) {
            f(store);
        }
    }
}
