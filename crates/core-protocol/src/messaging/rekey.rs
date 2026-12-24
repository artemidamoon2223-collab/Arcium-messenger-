//! The post-quantum rekey of version 3 through the durable layer
//! (`docs/PQ-REKEY-V3-DESIGN.md`, section 8.2): committing an offer or an
//! answer with the message that carries it ([`Messenger::send_carrier`]),
//! and the questions a caller asks before it does
//! ([`Messenger::rekey_status`]).
//!
//! Receiving needs nothing here: a control block is applied inside the
//! decrypt [`Messenger::receive`] stages, so its effect commits with the
//! message's inbox record.

use core_storage::{EncryptedStore, StorageError};
use zeroize::Zeroizing;

use super::helpers::{keys_under, sent_records_with, stage_error};
use super::records::*;
use super::{MessagingError, Messenger, OutgoingMessage, MESSAGE_ID_LEN};
use crate::durable::{S1CheckpointStore, SideWrite};

/// Which rekey control block a carrier message holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// A new offer, made at `now` (seconds of this device's clock). Only
    /// while an offer is due then; only ever on the session's initiator.
    Offer { now: u64 },
    /// The answer to the offer the session owes one to.
    Answer,
}

/// What the rekey state of a session says, read in one load
/// ([`Messenger::rekey_status`]). State only; nothing is changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RekeyStatus {
    /// The protocol version of the handshake that made the session, as its
    /// record names it.
    pub protocol_version: u8,
    /// Whether the session has committed a message from the peer.
    pub has_received: bool,
    /// Whether an offer is due at the `now` asked about.
    pub offer_due: bool,
    /// Whether an answer is owed to an offer of the peer.
    pub answer_owed: bool,
    /// Whether an offer was made whose answer has not been accepted.
    pub offer_outstanding: bool,
    /// Whether the secret of an answered offer is held, not yet mixed in.
    pub pending_secret_held: bool,
    /// Whether the rekey is overdue (design section 8.5).
    pub overdue: bool,
    /// Whether the offers that make the rekey overdue went unanswered,
    /// whether or not the peer was heard since the last (same section).
    pub offers_overdue: bool,
    /// Whether an outstanding offer is stale at the `now` asked about: not
    /// answered and not made again for two days though the peer was heard
    /// (same section).
    pub offer_stale: bool,
    /// How many rekeys the session has completed: the number of mixing
    /// root steps its ratchet made (`pq_epoch`, design section 7).
    pub pq_epoch: u32,
}

/// Longest `id_prefix` of [`Messenger::send_carrier`]: the carrier's message
/// id follows it, and the two make one client message id.
pub const MAX_CARRIER_ID_PREFIX_LEN: usize = MAX_CLIENT_MESSAGE_ID_LEN - MESSAGE_ID_LEN;

impl Messenger {
    /// What the rekey state of the session under `handle` says at `now`
    /// (seconds of this device's clock). Reads the session only.
    pub fn rekey_status(
        &self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        now: u64,
    ) -> Result<RekeyStatus, MessagingError> {
        let (session, _) = self.load(store, our_identity_pk, handle)?;
        Ok(RekeyStatus {
            protocol_version: session.protocol_version(),
            has_received: session.has_received(),
            offer_due: session.offer_due(now),
            answer_owed: session.answer_owed(),
            offer_outstanding: session.offer_outstanding(),
            pending_secret_held: session.pending_secret_held(),
            overdue: session.rekey_overdue(),
            offers_overdue: session.offers_overdue(),
            offer_stale: session.offer_stale(now),
            pq_epoch: session.pq_epoch(),
        })
    }

    /// Makes the rekey offer or answer `carrier` on the session under
    /// `handle` and commits it with the message that carries it: the new
    /// session state (the offer's seed and time, or the answer's pending
    /// secret), the message's outbox record and its send-id record, in one
    /// transaction, as [`send`](Self::send) commits a message. `payload` is
    /// what the message holds after the control block. The message is
    /// returned only after that commit.
    ///
    /// Its client message id is `id_prefix` followed by its 32-byte message
    /// id (so `id_prefix` is 1 to [`MAX_CARRIER_ID_PREFIX_LEN`] bytes): one
    /// per carrier. It cannot be a logical id chosen before, because an
    /// offer's number starts again in the next session with the same peer
    /// while send-id records are kept per peer; so nothing here is repeated
    /// by calling again with an id. Whether a carrier is to be made (again)
    /// is read from the session's state ([`rekey_status`](Self::rekey_status)),
    /// also after an unknown commit outcome and its recovery: the store
    /// then holds the offer or answer and its carrier, or neither.
    ///
    /// **One pending carrier per prefix.** Every pending outgoing message of
    /// the session whose client id starts with `id_prefix` (an earlier
    /// carrier of the same kind, never acknowledged) is given up in that
    /// same transaction, as [`abandon_outgoing`](Self::abandon_outgoing)
    /// gives a message up: out of the outbox, its send-id record rewritten
    /// as abandoned. So a peer that never acknowledges cannot make the
    /// outbox grow by a carrier per offer (design section 8.3).
    ///
    /// Refused, with nothing written: [`MessagingError::Ratchet`] when no
    /// offer is due at `now`, or no answer is owed; as `send` is otherwise.
    pub fn send_carrier(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        carrier: Carrier,
        id_prefix: &[u8],
        payload: &[u8],
    ) -> Result<OutgoingMessage, MessagingError> {
        if id_prefix.is_empty() || id_prefix.len() > MAX_CARRIER_ID_PREFIX_LEN {
            return Err(MessagingError::InvalidClientMessageId);
        }
        self.require_resolved(handle)?;
        let (mut session, peer) = self.load(store, our_identity_pk, handle)?;
        let staged = match carrier {
            Carrier::Offer { now } => session.stage_encrypt_offer(payload, now),
            Carrier::Answer => session.stage_encrypt_answer(payload),
        }
        .map_err(stage_error)?;
        let (message, records) =
            sent_records_with(&peer, &staged, |id| [id_prefix, &id[..]].concat())?;
        let index_key = sendid_key(&peer, &message.client_message_id);
        let mut side: Vec<SideWrite> = records.into();
        // The earlier carriers of this kind, still pending: given up with
        // this commit. Each is read here and required unchanged there.
        for key in keys_under(store, OUTBOX_NAMESPACE, &outbox_prefix(&peer))? {
            let bytes = Zeroizing::new(store.get(&key).map_err(MessagingError::Store)?);
            let earlier = decode_outbox(&bytes)?;
            if !earlier.client_message_id.starts_with(id_prefix) {
                continue;
            }
            let abandoned = encode_id_record(ABANDONED_MAGIC, &earlier.message_id);
            let earlier_index = sendid_key(&peer, &earlier.client_message_id);
            side.push(SideWrite::remove(key, bytes).map_err(MessagingError::SideWrite)?);
            side.push(
                match store.get(&earlier_index) {
                    Ok(old) => SideWrite::replace(earlier_index, Zeroizing::new(old), abandoned),
                    Err(StorageError::NotFound) => SideWrite::insert(earlier_index, abandoned),
                    Err(e) => return Err(MessagingError::Store(e)),
                }
                .map_err(MessagingError::SideWrite)?,
            );
        }
        #[cfg(test)]
        super::race_hook::run();
        match session.commit_with(&mut S1CheckpointStore::new(store), staged, &side) {
            Ok(_) => Ok(message),
            Err(e) => Err(self.commit_error(handle, message.generation, vec![index_key], None, e)),
        }
    }
}
