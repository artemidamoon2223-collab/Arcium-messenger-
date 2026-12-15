//! Free helpers of [`super::Messenger`].

use core_storage::{EncryptedStore, StorageError, StoreTransaction};
use zeroize::Zeroizing;

use core_crypto::ratchet::{Header, HEADER_SIZE};

use super::records::*;
use super::{message_id, MessageId, MessagingError, OutgoingMessage, Received, SendOutcome};
use crate::durable::{SideWrite, StageError, StagedTransition};

pub(super) fn stage_error(e: StageError) -> MessagingError {
    match e {
        StageError::Ratchet(e) => MessagingError::Ratchet(e),
        StageError::Checkpoint(e) => MessagingError::Checkpoint(e),
        StageError::GenerationExhausted => MessagingError::GenerationExhausted,
        StageError::Unresolved { .. } | StageError::Conflicted => {
            MessagingError::InconsistentStore("unexpected stage state")
        }
    }
}

/// What a send commits beside the session's new checkpoint, for `staged` (a
/// staged encryption) of the logical message `client_id` to `peer`: the
/// message (`wire` = header ‖ ciphertext, its id and the generation the
/// transition commits) and the two records written with it, the outbox
/// record and the send-id record. Shared by `Messenger::send` and
/// `Messenger::create_session_with_first`, so both commit the same bytes.
pub(super) fn sent_records(
    peer: &[u8; 32],
    client_id: &[u8],
    staged: &StagedTransition<(Header, Vec<u8>)>,
) -> Result<(OutgoingMessage, [SideWrite; 2]), MessagingError> {
    sent_records_with(peer, staged, |_| client_id.to_vec())
}

/// [`sent_records`] with the client id made from the message's id, which
/// exists only once the encryption is staged (`Messenger::send_carrier`).
pub(super) fn sent_records_with(
    peer: &[u8; 32],
    staged: &StagedTransition<(Header, Vec<u8>)>,
    client_id: impl FnOnce(&MessageId) -> Vec<u8>,
) -> Result<(OutgoingMessage, [SideWrite; 2]), MessagingError> {
    let generation = staged.generation();
    let (header, ciphertext) = staged.output();
    let mut wire = Vec::with_capacity(HEADER_SIZE + ciphertext.len());
    wire.extend_from_slice(&header.to_bytes());
    wire.extend_from_slice(ciphertext);
    let id = message_id(&wire);
    let client_id = client_id(&id);
    let side = [
        SideWrite::insert(outbox_key(peer, &id), encode_outbox(generation, &id, &client_id, &wire))
            .map_err(MessagingError::SideWrite)?,
        SideWrite::insert(sendid_key(peer, &client_id), encode_id_record(SENDID_MAGIC, &id))
            .map_err(MessagingError::SideWrite)?,
    ];
    Ok((
        OutgoingMessage {
            message_id: id,
            client_message_id: client_id,
            generation,
            wire,
        },
        side,
    ))
}

/// After a refused creation: the handle belongs to another peer, or this
/// peer already has a session.
pub(super) fn classify_taken(
    store: &EncryptedStore,
    handle: u64,
    peer: &[u8; 32],
) -> Result<MessagingError, MessagingError> {
    match store.get(&handle_key(handle)) {
        Ok(bytes) => {
            if decode_handle(&bytes)? == *peer {
                Ok(MessagingError::AlreadyExists { handle })
            } else {
                Ok(MessagingError::HandleCollision { handle })
            }
        }
        Err(StorageError::NotFound) => Ok(MessagingError::AlreadyExists { handle }),
        Err(e) => Err(MessagingError::Store(e)),
    }
}

pub(super) fn read_duplicate(
    store: &EncryptedStore,
    inbox: &str,
    seen: &str,
    id: MessageId,
) -> Result<Option<Received>, MessagingError> {
    match store.get(inbox) {
        Ok(bytes) => {
            let message = decode_inbox(&Zeroizing::new(bytes))?;
            if message.message_id != id {
                return Err(MessagingError::InvalidRecord("inbox"));
            }
            return Ok(Some(Received::Duplicate {
                message_id: id,
                undelivered: Some(message),
            }));
        }
        Err(StorageError::NotFound) => {}
        Err(e) => return Err(MessagingError::Store(e)),
    }
    match store.get(seen) {
        Ok(bytes) => {
            if decode_id_record(SEEN_MAGIC, &bytes, "seen")? != id {
                return Err(MessagingError::InvalidRecord("seen"));
            }
            Ok(Some(Received::Duplicate {
                message_id: id,
                undelivered: None,
            }))
        }
        Err(StorageError::NotFound) => Ok(None),
        Err(e) => Err(MessagingError::Store(e)),
    }
}

/// What an earlier `send` of the same logical message committed, if any.
///
/// Both records are read in one transaction (nothing is written; it rolls
/// back). `abandon_outgoing` rewrites the send-id record and deletes the
/// outbox record together, so two separate reads could see the record from
/// before it and the outbox from after it, from another connection on the
/// same database, and report an abandoned message as acknowledged.
pub(super) fn read_prior_send(
    store: &mut EncryptedStore,
    peer: &[u8; 32],
    index_key: &str,
) -> Result<Option<SendOutcome>, MessagingError> {
    let tx = store.transaction().map_err(MessagingError::Store)?;
    let id = match tx.get(index_key) {
        Ok(bytes) if bytes.starts_with(ABANDONED_MAGIC) => {
            let message_id = decode_id_record(ABANDONED_MAGIC, &bytes, "sendid")?;
            return Ok(Some(SendOutcome::Abandoned { message_id }));
        }
        Ok(bytes) => decode_id_record(SENDID_MAGIC, &bytes, "sendid")?,
        Err(StorageError::NotFound) => return Ok(None),
        Err(e) => return Err(MessagingError::Store(e)),
    };
    #[cfg(test)]
    prior_send_hook::run();
    match tx.get(&outbox_key(peer, &id)) {
        Ok(bytes) => Ok(Some(SendOutcome::AlreadyPending(decode_outbox(
            &Zeroizing::new(bytes),
        )?))),
        Err(StorageError::NotFound) => {
            Ok(Some(SendOutcome::AlreadyAcknowledged { message_id: id }))
        }
        Err(e) => Err(MessagingError::Store(e)),
    }
}

/// Commits a transaction that is not a session transition. An error from
/// `COMMIT` leaves the outcome unknown; it is never reported as a rollback.
pub(super) fn commit_repeatable(tx: StoreTransaction<'_>) -> Result<(), MessagingError> {
    #[cfg(test)]
    let result = crate::durable::test_hooks::commit_or_fault(tx);
    #[cfg(not(test))]
    let result = tx.commit().map_err(|e| (true, e));
    result.map_err(|(unknown, e)| match unknown {
        true => MessagingError::RepeatableOutcomeUnknown(e),
        false => MessagingError::NotCommitted(e),
    })
}

/// Keys in `namespace` that start with `prefix`.
pub(super) fn keys_under(
    store: &EncryptedStore,
    namespace: &str,
    prefix: &str,
) -> Result<Vec<String>, MessagingError> {
    Ok(store
        .list_keys_with_prefix(namespace)
        .map_err(MessagingError::Store)?
        .into_iter()
        .filter(|k| k.starts_with(prefix))
        .collect())
}

/// Test-only: runs once between the two reads of the next `read_prior_send`
/// on this thread (a stand-in for another connection committing there).
#[cfg(test)]
pub(super) mod prior_send_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    pub(in crate::messaging) fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn run() {
        if let Some(f) = HOOK.with(|h| h.borrow_mut().take()) {
            f();
        }
    }
}
