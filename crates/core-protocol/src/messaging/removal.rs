//! Ending a session's obligations: [`Messenger::abandon_outgoing`] and
//! [`Messenger::remove_session`]; and discarding them on the user's explicit
//! decision: [`Messenger::forget_peer`]. Specification:
//! `docs/S2-B2-DURABLE-MESSAGING.md`, section 6a.

use core_storage::{EncryptedStore, StorageError};
use zeroize::Zeroizing;

use super::helpers::{commit_repeatable, keys_under};
use super::records::*;
use super::{MessageId, MessagingError, Messenger, MESSAGE_ID_LEN};
use crate::checkpoint::session_storage_key;
use crate::durable::{Conflict, SideWrite, SideWriteError};

/// Which sessions [`Messenger::remove`] may delete, and whether a handshake
/// recorded beside one goes with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// Only one that has received nothing; the handshake beside it goes.
    Unconfirmed,
    /// Any, on the user's decision to restart; the handshake beside it stays.
    Retire,
}

impl Messenger {
    /// Gives up on the pending outgoing message `id` without claiming it was
    /// delivered: it leaves the outbox, and its logical id is recorded as
    /// abandoned, so [`send`](Self::send) with that id reports
    /// [`SendOutcome::Abandoned`](super::SendOutcome::Abandoned) instead of
    /// encrypting it again. The peer may or may not have received it.
    ///
    /// Returns whether it was still pending; repeating it is harmless.
    pub fn abandon_outgoing(
        &self,
        store: &mut EncryptedStore,
        handle: u64,
        id: &MessageId,
    ) -> Result<bool, MessagingError> {
        let peer = self.require_peer(store, handle)?;
        let key = outbox_key(&peer, id);
        let tx = store.transaction().map_err(MessagingError::NotCommitted)?;
        let message = match tx.get(&key) {
            Ok(bytes) => decode_outbox(&Zeroizing::new(bytes))?,
            Err(StorageError::NotFound) => return Ok(false),
            Err(e) => return Err(MessagingError::Store(e)),
        };
        tx.delete(&key).map_err(MessagingError::NotCommitted)?;
        tx.put(
            &sendid_key(&peer, &message.client_message_id),
            &encode_id_record(ABANDONED_MAGIC, id),
        )
        .map_err(MessagingError::NotCommitted)?;
        commit_repeatable(tx)?;
        Ok(true)
    }

    /// Deletes the session under `handle` — its checkpoint, handle record
    /// and stored handshake, and a handshake from the peer recorded beside
    /// it ([`record_handshake_beside`](Self::record_handshake_beside)) — in
    /// one transaction, so that a new session with that peer can be created
    /// (for example after the peer refused this session's handshake).
    /// Duplicate-detection and send-id records stay.
    ///
    /// Only a session with no obligations left is removed. Refused, with
    /// nothing changed:
    /// - [`MessagingError::Unresolved`] while a commit on it has an unknown
    ///   outcome;
    /// - [`MessagingError::InvalidSession`] or
    ///   [`MessagingError::MissingSession`] if its record cannot be read;
    /// - [`MessagingError::SessionEstablished`] once it has committed a
    ///   message from the peer, which then holds the session too;
    /// - [`MessagingError::PendingOutgoing`] while outgoing messages are
    ///   neither acknowledged nor abandoned;
    /// - [`MessagingError::Conflict`] if the session changed while this ran.
    ///
    /// Local removal proves nothing about the peer: a peer that accepted the
    /// handshake keeps its session until a new one replaces it there (the
    /// network layer's option B).
    /// After [`MessagingError::RepeatableOutcomeUnknown`], calling this again
    /// reports [`MessagingError::NoSession`] if the removal took effect.
    pub fn remove_session(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
    ) -> Result<(), MessagingError> {
        self.remove(store, our_identity_pk, handle, Removal::Unconfirmed, &[])
    }

    /// Deletes the session under `handle` on the user's decision to start a
    /// new one with the peer (option B, `docs/S2-B2-DURABLE-MESSAGING.md`
    /// section 6a): as [`remove_session`](Self::remove_session), also when
    /// the session has committed a message from the peer, and keeping the
    /// peer's handshake recorded beside it, which is then the provisional
    /// handshake a new session with the peer may be created from. Refused,
    /// with nothing changed, as `remove_session` is, except for
    /// `SessionEstablished`; the caller gives up the pending outgoing
    /// messages first ([`abandon_outgoing`](Self::abandon_outgoing)).
    ///
    /// The peer keeps its own copy of the session until it accepts a new one,
    /// so whatever it sends on the old session cannot be read here any more.
    /// After [`MessagingError::RepeatableOutcomeUnknown`], calling this again
    /// reports [`MessagingError::NoSession`] if the removal took effect.
    pub fn retire_session(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
    ) -> Result<(), MessagingError> {
        self.remove(store, our_identity_pk, handle, Removal::Retire, &[])
    }

    /// [`retire_session`](Self::retire_session) with the caller's own
    /// records written in the same transaction (`extra`, preconditions
    /// checked there), so the caller's note of why the session went cannot
    /// be lost to a crash between the two. Refused as `retire_session` is,
    /// and with [`MessagingError::ExtraConflict`] if a precondition fails or
    /// [`MessagingError::SideWrite`] if `extra` names a record the removal
    /// deletes; nothing is written then.
    pub fn retire_session_with(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        extra: &[SideWrite],
    ) -> Result<(), MessagingError> {
        self.remove(store, our_identity_pk, handle, Removal::Retire, extra)
    }

    fn remove(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        removal: Removal,
        extra: &[SideWrite],
    ) -> Result<(), MessagingError> {
        self.require_resolved(handle)?;
        let (session, peer) = self.load(store, our_identity_pk, handle)?;
        if session.has_received() && removal == Removal::Unconfirmed {
            return Err(MessagingError::SessionEstablished);
        }
        let pending = keys_under(store, OUTBOX_NAMESPACE, &outbox_prefix(&peer))?.len();
        if pending > 0 {
            return Err(MessagingError::PendingOutgoing { count: pending });
        }
        #[cfg(test)]
        super::race_hook::run();

        // Any send or receive committed since the load changed the record,
        // and only those add obligations.
        let session_key = session_storage_key(&peer);
        let tx = store.transaction().map_err(MessagingError::NotCommitted)?;
        match tx.get(&session_key).map(Zeroizing::new) {
            Ok(record) if session.holds_record(&record) => {}
            Ok(_) | Err(StorageError::NotFound) => {
                return Err(MessagingError::Conflict(Conflict::RecordChanged))
            }
            Err(e) => return Err(MessagingError::Store(e)),
        }
        let mut delete = vec![session_key, handle_key(handle), handshake_key(&peer)];
        // The peer's handshake beside this session was recorded for it and
        // goes with it (S2-B2 section 4c). Nothing is lost: the peer
        // retransmits its handshake while its own session is unconfirmed,
        // and it is then recorded as for any first contact. Another peer's
        // handshake under a colliding handle is not this peer's to delete.
        // A retired session leaves it: it may be the peer's restart.
        if removal == Removal::Unconfirmed {
            match tx.get(&provisional_key(handle)) {
                Ok(bytes) if decode_provisional(&bytes).is_ok_and(|p| p.peer_identity_pk != peer) => {}
                Ok(_) | Err(StorageError::NotFound | StorageError::Decryption) => {
                    delete.push(provisional_key(handle))
                }
                Err(e) => return Err(MessagingError::Store(e)),
            }
        }
        for (index, w) in extra.iter().enumerate() {
            if delete.iter().any(|k| k == w.key()) || extra[..index].iter().any(|o| o.key() == w.key()) {
                return Err(MessagingError::SideWrite(SideWriteError::DuplicateKey));
            }
            if !w.apply_in(&tx).map_err(MessagingError::Store)? {
                return Err(MessagingError::ExtraConflict {
                    index,
                    conflict: Conflict::RecordChanged,
                });
            }
        }
        for key in delete {
            tx.delete(&key).map_err(MessagingError::NotCommitted)?;
        }
        #[cfg(test)]
        crate::durable::test_hooks::crash_point("remove_before_commit");
        commit_repeatable(tx)?;
        #[cfg(test)]
        crate::durable::test_hooks::crash_point("remove_after_commit");
        Ok(())
    }

    /// Forgets `peer`, on the user's explicit decision to delete the contact:
    /// removes everything this store keeps for it, whatever state its
    /// session is in (established, unconfirmed, unreadable or absent).
    /// `handle` is the handle the peer's session is registered under.
    ///
    /// Removed in one transaction: the session record, the handle record,
    /// the stored initiator handshake, the provisional handshake under
    /// `handle` (unless it names another peer), every pending outgoing and
    /// incoming message of the peer, and `also_delete` — the caller's own
    /// records for the peer, which must not name a record of this module.
    /// Each pending outgoing message's send-id record is rewritten as
    /// abandoned in the same transaction, as by
    /// [`abandon_outgoing`](Self::abandon_outgoing), so [`send`](Self::send)
    /// and [`prior_send`](Self::prior_send) report it
    /// [`Abandoned`](super::SendOutcome::Abandoned), never acknowledged:
    /// only a receipt acknowledges. (Not so for the further ids of a message
    /// sent by [`send_also_as`](Self::send_also_as): see there.) For an outbox record that cannot be read,
    /// the message id is taken from its key, and every send-id record of the
    /// peer naming that id is rewritten as abandoned. Each pending incoming
    /// message, deleted unread, leaves a `seen:` record for its id (taken
    /// from its key), so it is a duplicate if it ever arrives again.
    ///
    /// Kept: the `seen:` and `sendid:` records, as after
    /// [`remove_session`](Self::remove_session), so a message already seen is
    /// still a duplicate under a later session and no logical id is
    /// encrypted twice.
    ///
    /// Unlike `remove_session`, this discards obligations: texts not yet
    /// acknowledged are never sent again, and incoming messages the
    /// application has not acknowledged are gone. The peer is told nothing
    /// and keeps its own session until a new one from this store replaces it
    /// there (the network layer's option B) or both have forgotten each
    /// other.
    ///
    /// A `handle` registered to another peer is that peer's: its handle
    /// record stays, as a provisional handshake naming another peer does,
    /// and everything of `peer` goes all the same. (A handle is the caller's
    /// short name for a peer, and two peers can share one; a session under
    /// it is then the other peer's, and `peer` has none.)
    ///
    /// Refused, with nothing changed, with [`MessagingError::Unresolved`]
    /// while a commit on `handle` has an unknown outcome.
    ///
    /// A store transaction cannot list keys, so the pending messages are
    /// listed before it. A send or receive another connection commits in
    /// between leaves its record behind; so the listing is repeated after the
    /// commit, and whatever it finds is removed the same way in a second
    /// transaction. If records are still found after that, the call fails
    /// with [`MessagingError::Conflict`] and is to be repeated. After
    /// [`MessagingError::RepeatableOutcomeUnknown`], repeating the call is
    /// safe and reports what the store holds.
    pub fn forget_peer(
        &mut self,
        store: &mut EncryptedStore,
        handle: u64,
        peer: &[u8; 32],
        also_delete: &[String],
    ) -> Result<(), MessagingError> {
        self.require_resolved(handle)?;
        let listed = pending_keys(store, peer)?;
        forget_listed(store, handle, peer, &listed, also_delete)?;
        #[cfg(test)]
        crate::durable::test_hooks::crash_point("forget_after_commit");
        let late = pending_keys(store, peer)?;
        if late.is_empty() {
            return Ok(());
        }
        forget_listed(store, handle, peer, &late, also_delete)?;
        if pending_keys(store, peer)?.is_empty() {
            Ok(())
        } else {
            Err(MessagingError::Conflict(Conflict::RecordChanged))
        }
    }
}

/// The keys of `peer`'s pending outgoing and incoming messages.
fn pending_keys(store: &EncryptedStore, peer: &[u8; 32]) -> Result<Vec<String>, MessagingError> {
    let mut keys = keys_under(store, OUTBOX_NAMESPACE, &outbox_prefix(peer))?;
    keys.extend(keys_under(store, INBOX_NAMESPACE, &inbox_prefix(peer))?);
    Ok(keys)
}

/// The message id an `outbox:` or `inbox:` key under `prefix` ends with.
pub(super) fn id_in_key(key: &str, prefix: &str) -> Option<MessageId> {
    let hex = key.strip_prefix(prefix)?;
    if hex.len() != 2 * MESSAGE_ID_LEN {
        return None;
    }
    let mut id = [0u8; MESSAGE_ID_LEN];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(id)
}

/// One transaction of [`Messenger::forget_peer`]: deletes `peer`'s session,
/// handle and handshake records, `pending` (listed before it) and
/// `also_delete`; marks each outgoing message in `pending` abandoned and
/// leaves a `seen:` record for each incoming one. A handle record that
/// names another peer is left.
fn forget_listed(
    store: &mut EncryptedStore,
    handle: u64,
    peer: &[u8; 32],
    pending: &[String],
    also_delete: &[String],
) -> Result<(), MessagingError> {
    #[cfg(test)]
    super::race_hook::run();
    // An outbox record that cannot be read names its message only in its
    // key; its send-id record is found among the peer's, which are listed
    // only in that case (the transaction cannot list).
    let mut sendids = Vec::new();
    for key in pending.iter().filter(|k| k.starts_with(OUTBOX_NAMESPACE)) {
        let damaged = match store.get(key) {
            Ok(bytes) => decode_outbox(&Zeroizing::new(bytes)).is_err(),
            Err(StorageError::NotFound) => false,
            Err(StorageError::Decryption) => true,
            Err(e) => return Err(MessagingError::Store(e)),
        };
        if damaged {
            sendids = keys_under(store, "sendid:", &sendid_key(peer, &[]))?;
            break;
        }
    }
    let tx = store.transaction().map_err(MessagingError::NotCommitted)?;
    let mut delete = vec![session_storage_key(peer), handshake_key(peer)];
    match tx.get(&handle_key(handle)) {
        // Another peer's session under a colliding handle is not this
        // peer's to delete.
        Ok(bytes) if decode_handle(&bytes).is_ok_and(|owner| owner != *peer) => {}
        // This peer's, absent, or unreadable: deleted with the rest.
        Ok(_) | Err(StorageError::NotFound | StorageError::Decryption) => delete.push(handle_key(handle)),
        Err(e) => return Err(MessagingError::Store(e)),
    }
    match tx.get(&provisional_key(handle)) {
        // Another peer's handshake under a colliding handle is not this
        // peer's to delete.
        Ok(bytes) if decode_provisional(&bytes).is_ok_and(|p| p.peer_identity_pk != *peer) => {}
        Ok(_) | Err(StorageError::NotFound | StorageError::Decryption) => {
            delete.push(provisional_key(handle))
        }
        Err(e) => return Err(MessagingError::Store(e)),
    }
    let abandoned = |id: &MessageId| encode_id_record(ABANDONED_MAGIC, id);
    for key in pending.iter().filter(|k| k.starts_with(OUTBOX_NAMESPACE)) {
        let message = match tx.get(key) {
            Ok(bytes) => decode_outbox(&Zeroizing::new(bytes)).map_err(|_| ()),
            Err(StorageError::Decryption) => Err(()),
            // Settled by another connection since the listing.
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
                for sendid in &sendids {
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
    for id in pending
        .iter()
        .filter_map(|k| id_in_key(k, &inbox_prefix(peer)))
    {
        tx.put(&seen_key(peer, &id), &encode_id_record(SEEN_MAGIC, &id))
            .map_err(MessagingError::NotCommitted)?;
    }
    for key in delete.iter().chain(pending).chain(also_delete) {
        tx.delete(key).map_err(MessagingError::NotCommitted)?;
    }
    #[cfg(test)]
    crate::durable::test_hooks::crash_point("forget_before_commit");
    commit_repeatable(tx)
}
