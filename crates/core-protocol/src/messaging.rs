//! Durable messaging: sessions addressed by a local handle, sends through an
//! outbox, receives through an inbox. Specification:
//! `docs/S2-B2-DURABLE-MESSAGING.md`.
//!
//! Every operation loads the session from the store, stages its transition on
//! a copy, and commits the new checkpoint together with the record that holds
//! the operation's output — the outbox entry for a send, the inbox entry for a
//! receive — in one conditional S1 transaction ([`DurableSession::commit_with`]).
//! The output is returned only after that commit. Nothing is cached between
//! operations, so a second [`Messenger`], connection or process on the same
//! database cannot advance a session from a generation it no longer holds: the
//! later commit is a conflict and releases nothing.
//!
//! # What this does not provide
//!
//! - Power-loss durability beyond what the store's configuration and the
//!   device's `fsync` give (`core-storage`).
//! - Rollback protection: a database file replaced by an older copy is loaded
//!   as it is.
//! - Transport or peer acknowledgement. [`Messenger::acknowledge_outgoing`] is
//!   what a transport would call once delivery is confirmed.

use std::collections::HashMap;

use core_crypto::ratchet::{Header, HEADER_SIZE};
use core_storage::{EncryptedStore, StorageError};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::checkpoint::{session_storage_key, SessionBinding, SessionRole};
use crate::durable::{
    CommitError, Conflict, DurableSession, OpenError, ProvisionalSession, S1CheckpointStore,
    SideWrite,
};

/// Length of a [`MessageId`].
pub const MESSAGE_ID_LEN: usize = 32;

/// Identifies one exact message artifact: `SHA-256("ARCIUM-MESSAGE-ID-V1" ||
/// wire)`. Both peers derive the same id from the same bytes; it is never
/// transmitted and is not a MAC.
pub type MessageId = [u8; MESSAGE_ID_LEN];

const MESSAGE_ID_DOMAIN: &[u8] = b"ARCIUM-MESSAGE-ID-V1";

/// The id of the message whose wire bytes are `wire`.
pub fn message_id(wire: &[u8]) -> MessageId {
    let mut h = Sha256::new();
    h.update(MESSAGE_ID_DOMAIN);
    h.update(wire);
    h.finalize().into()
}

mod beside;
mod helpers;
mod legacy;
mod records;
mod rekey;
mod removal;
mod switch;
pub use rekey::{Carrier, RekeyStatus, MAX_CARRIER_ID_PREFIX_LEN};
pub use switch::{SWITCH_DELETED_NAMESPACES, SWITCH_KEPT_NAMESPACES};
use helpers::*;
use records::*;
pub use records::{MAX_CLIENT_MESSAGE_ID_LEN, MAX_PROVISIONAL_HANDSHAKE_LEN};

mod types;
pub use types::*;

struct Unresolved {
    attempted_generation: u64,
    /// The transition took effect if any of these records exists.
    artifact_keys: Vec<String>,
    /// The operation would have created the session, so finding none means
    /// it did not take effect.
    creates_session: bool,
    /// `Some(peer)` when the operation was a receive staged on a legacy
    /// unconfirmed responder session of `peer`
    /// ([`DurableSession::is_legacy_unconfirmed`]). Only this case may be
    /// recovered after the session was retired meanwhile; see
    /// [`recover`](Messenger::recover).
    staged_on_legacy: Option<[u8; 32]>,
}

/// Durable messaging over an S1 [`EncryptedStore`]. Holds no session state;
/// only the set of sessions whose last commit had an unknown outcome, and
/// what to commit when this device's own session is confirmed.
#[derive(Default)]
pub struct Messenger {
    unresolved: HashMap<u64, Unresolved>,
    on_confirm: Option<ConfirmHook>,
}

impl Messenger {
    pub fn new() -> Self {
        Self::default()
    }

    /// A messenger whose receive that confirms this device's own initiator
    /// session (the first message from the peer committed on it) also
    /// commits `on_confirm`'s side writes, in the same transaction that
    /// deletes a handshake recorded beside the session
    /// (`docs/S2-B2-DURABLE-MESSAGING.md`, section 4c). `mobile-ffi` uses it
    /// to replace the one-time prekey (tracker R-6, option B). It is not
    /// called on any other receive, nor when a session is removed or
    /// forgotten.
    pub fn with_confirm_hook(on_confirm: ConfirmHook) -> Self {
        Self {
            on_confirm: Some(on_confirm),
            ..Self::default()
        }
    }

    /// Stores a new session under `new.handle`, together with the handle
    /// record, the initial outbound bytes and `new.extra`, in one transaction.
    /// Refuses without writing anything if the peer already has a session
    /// record (valid or not) or the handle is taken.
    pub fn create_session(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        new: NewSession,
    ) -> Result<(), MessagingError> {
        let NewSession {
            handle,
            session,
            role,
            initial_outbound,
            extra,
        } = new;
        let peer = session.peer_identity_pk;
        let mut side = Vec::with_capacity(2 + extra.len());
        side.push(
            SideWrite::insert(handle_key(handle), encode_handle(&peer))
                .map_err(MessagingError::SideWrite)?,
        );
        if let Some(bytes) = initial_outbound {
            side.push(
                SideWrite::insert(handshake_key(&peer), Zeroizing::new(bytes))
                    .map_err(MessagingError::SideWrite)?,
            );
        }
        let offset = side.len();
        side.extend(extra);
        match DurableSession::create_with(
            &mut S1CheckpointStore::new(store),
            session,
            role,
            our_identity_pk,
            &side,
        ) {
            Ok(_) => {
                self.unresolved.remove(&handle);
                Ok(())
            }
            Err(OpenError::AlreadyExists) => Err(classify_taken(store, handle, &peer)?),
            Err(OpenError::SideConflict { index: 0, .. }) => {
                Err(classify_taken(store, handle, &peer)?)
            }
            Err(OpenError::SideConflict { index, .. }) if index < offset => {
                Err(MessagingError::InconsistentStore(
                    "initial outbound record exists without a session",
                ))
            }
            Err(OpenError::SideConflict { index, conflict }) => {
                Err(MessagingError::ExtraConflict {
                    index: index - offset,
                    conflict,
                })
            }
            Err(OpenError::Invalid(e)) => Err(MessagingError::InvalidSession(e)),
            Err(OpenError::Store(e)) => Err(MessagingError::Store(e)),
            Err(OpenError::NotCommitted(e)) => Err(MessagingError::NotCommitted(e)),
            Err(OpenError::OutcomeUnknown(error)) => {
                self.unresolved.insert(
                    handle,
                    Unresolved {
                        attempted_generation: 0,
                        artifact_keys: vec![handle_key(handle)],
                        creates_session: true,
                        staged_on_legacy: None,
                    },
                );
                Err(MessagingError::OutcomeUnknown {
                    attempted_generation: 0,
                    error,
                })
            }
            Err(OpenError::SideWrite(e)) => Err(MessagingError::SideWrite(e)),
            Err(OpenError::StaleTransition) => Err(MessagingError::InconsistentStore(
                "unexpected creation state",
            )),
        }
    }

    /// [`create_session`](Self::create_session) of the initiator's session
    /// `new` and the first [`send`](Self::send) on it, of `plaintext` under
    /// `client_id`, in one transaction: the store then holds exactly what
    /// those two calls in a row would leave (the session at generation 1,
    /// its handle, its handshake, `new.extra`, and the message's outbox and
    /// send-id records), or nothing. So no state exists in which the session
    /// is stored and its first message is not, and the message is the
    /// session's first (`pn` = 0, `n` = 0), whatever fails or which thread
    /// commits on the session next. Returns the message, as `send` would.
    ///
    /// Refused as `create_session` refuses, with nothing written; so is a
    /// send-id record already stored under `client_id` for this peer (send-id
    /// records outlive sessions, so a caller that reuses a client id with a
    /// new session meets it) or an outbox record for the message, reported
    /// as an inconsistent store. The network layer's client id for an OPEN
    /// names the handshake, so it is not reused. An unknown outcome
    /// leaves the handle unresolved as `create_session`'s does: the handle
    /// record says whether the one transaction committed (`recover`).
    pub fn create_session_with_first(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        new: NewSession,
        client_id: &[u8],
        plaintext: &[u8],
    ) -> Result<OutgoingMessage, MessagingError> {
        if client_id.is_empty() || client_id.len() > MAX_CLIENT_MESSAGE_ID_LEN {
            return Err(MessagingError::InvalidClientMessageId);
        }
        let NewSession {
            handle,
            session,
            role,
            initial_outbound,
            extra,
        } = new;
        let peer = session.peer_identity_pk;
        let unsaved = DurableSession::unsaved(session, role, our_identity_pk).map_err(|e| match e {
            OpenError::Invalid(e) => MessagingError::InvalidSession(e),
            _ => MessagingError::InconsistentStore("unexpected creation state"),
        })?;
        let staged = unsaved.stage_encrypt(plaintext).map_err(stage_error)?;
        let (message, first) = sent_records(&peer, client_id, &staged)?;
        let mut side = Vec::with_capacity(4 + extra.len());
        side.push(
            SideWrite::insert(handle_key(handle), encode_handle(&peer))
                .map_err(MessagingError::SideWrite)?,
        );
        if let Some(bytes) = initial_outbound {
            side.push(
                SideWrite::insert(handshake_key(&peer), Zeroizing::new(bytes))
                    .map_err(MessagingError::SideWrite)?,
            );
        }
        let offset = side.len();
        let records = offset + extra.len();
        side.extend(extra);
        side.extend(first);
        match DurableSession::create_staged(&mut S1CheckpointStore::new(store), unsaved, staged, &side) {
            Ok(_) => {
                self.unresolved.remove(&handle);
                Ok(message)
            }
            Err(OpenError::AlreadyExists | OpenError::SideConflict { index: 0, .. }) => {
                Err(classify_taken(store, handle, &peer)?)
            }
            Err(OpenError::SideConflict { index, .. }) if index < offset => Err(
                MessagingError::InconsistentStore("initial outbound record exists without a session"),
            ),
            Err(OpenError::SideConflict { index, .. }) if index >= records => Err(
                MessagingError::InconsistentStore("a record of the first message exists without a session"),
            ),
            Err(OpenError::SideConflict { index, conflict }) => Err(MessagingError::ExtraConflict {
                index: index - offset,
                conflict,
            }),
            Err(OpenError::Invalid(e)) => Err(MessagingError::InvalidSession(e)),
            Err(OpenError::Store(e)) => Err(MessagingError::Store(e)),
            Err(OpenError::NotCommitted(e)) => Err(MessagingError::NotCommitted(e)),
            Err(OpenError::OutcomeUnknown(error)) => {
                self.unresolved.insert(
                    handle,
                    Unresolved {
                        attempted_generation: message.generation,
                        artifact_keys: vec![handle_key(handle)],
                        creates_session: true,
                        staged_on_legacy: None,
                    },
                );
                Err(MessagingError::OutcomeUnknown {
                    attempted_generation: message.generation,
                    error,
                })
            }
            Err(OpenError::SideWrite(e)) => Err(MessagingError::SideWrite(e)),
            Err(OpenError::StaleTransition) => Err(MessagingError::InconsistentStore(
                "unexpected creation state",
            )),
        }
    }

    /// Records `provisional` — a handshake a responder received from
    /// `provisional.peer_identity_pk`, not authenticated by anything yet —
    /// under `handle`, replacing any handshake recorded there before. Creates
    /// no session, writes no handle and consumes nothing: an unauthenticated
    /// handshake has no authority, so a later one may replace it. It becomes
    /// a session only through [`accept_first_message`](Self::accept_first_message).
    ///
    /// Refused, with nothing written, once a session exists: with this peer
    /// ([`MessagingError::AlreadyExists`], also for a stored session record
    /// that cannot be read) or under this handle with another peer
    /// ([`MessagingError::HandleCollision`]). Both checks and the write are one
    /// transaction. Recording the same handshake again changes nothing; after
    /// [`MessagingError::RepeatableOutcomeUnknown`] the call can be repeated.
    ///
    /// The one exception is a session with this peer under `handle` that a
    /// build before ARCIUM-SESSION-CONFIRMATION-001 stored on receiving a
    /// handshake and that nothing has happened to since
    /// ([`DurableSession::is_legacy_unconfirmed`]): it holds no more
    /// authority than a provisional record, so it is retired and
    /// `provisional` recorded in its place, in one transaction — see
    /// `legacy.rs`. `validated_against` is the record (the prekeys) the caller
    /// checked `provisional` against; the retirement commits only while it
    /// is unchanged. It is not consulted otherwise.
    pub fn record_provisional_handshake(
        &self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        provisional: &ProvisionalHandshake,
        validated_against: &ValidatedRecord,
    ) -> Result<(), MessagingError> {
        let key = provisional_key(handle);
        let record = encode_provisional(provisional)?;
        let peer = provisional.peer_identity_pk;
        let tx = store.transaction().map_err(MessagingError::NotCommitted)?;
        match tx.get(&handle_key(handle)) {
            Ok(bytes) if decode_handle(&bytes)? == peer => {
                drop(tx);
                return self.retire_legacy(
                    store,
                    our_identity_pk,
                    handle,
                    &record,
                    validated_against,
                );
            }
            Ok(_) => return Err(MessagingError::HandleCollision { handle }),
            Err(StorageError::NotFound) => {}
            Err(e) => return Err(MessagingError::Store(e)),
        }
        match tx.get(&session_storage_key(&peer)) {
            Ok(_) | Err(StorageError::Decryption) => {
                return Err(MessagingError::AlreadyExists { handle })
            }
            Err(StorageError::NotFound) => {}
            Err(e) => return Err(MessagingError::Store(e)),
        }
        match tx.get(&key) {
            Ok(stored) if stored == *record => return Ok(()),
            // Another handshake, or a row that no longer authenticates:
            // neither has any authority, so both are replaced.
            Ok(_) | Err(StorageError::NotFound | StorageError::Decryption) => {}
            Err(e) => return Err(MessagingError::Store(e)),
        }
        tx.put(&key, &record)
            .map_err(MessagingError::NotCommitted)?;
        commit_repeatable(tx)
    }

    /// The handshake recorded under `handle` by
    /// [`record_provisional_handshake`](Self::record_provisional_handshake)
    /// and not yet turned into a session, or recorded beside this device's
    /// own session by
    /// [`record_handshake_beside`](Self::record_handshake_beside), if any.
    pub fn provisional_handshake(
        &self,
        store: &EncryptedStore,
        handle: u64,
    ) -> Result<Option<ProvisionalHandshake>, MessagingError> {
        match store.get(&provisional_key(handle)) {
            Ok(bytes) => decode_provisional(&bytes).map(Some),
            Err(StorageError::NotFound) => Ok(None),
            Err(e) => Err(MessagingError::Store(e)),
        }
    }

    /// Creates the responder session of `first` from the peer's first
    /// message, and only if that message authenticates under it.
    ///
    /// `wire` is decrypted on `first.session` — the X3DH result of the
    /// provisional handshake — held only in memory. If it does not
    /// authenticate, nothing is written and the provisional handshake stays
    /// as it is. If it does, one conditional S1 transaction stores the
    /// advanced session as generation 1, its handle, the message as an
    /// undelivered inbox record and `first.extra`, and deletes the
    /// provisional handshake — only if no session record exists for the peer,
    /// the handle is free, the provisional handshake is still exactly
    /// `first.provisional`, and the message was never accepted. The plaintext
    /// is returned only after that commit.
    ///
    /// If the peer already has a session under `handle` (another instance
    /// created it first), `wire` is received on that session instead, as by
    /// [`receive`](Self::receive): a first message it already accepted is a
    /// duplicate. Nothing is ever written over an existing session.
    pub fn accept_first_message(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        first: FirstContact,
        wire: &[u8],
    ) -> Result<Received, MessagingError> {
        let FirstContact {
            handle,
            session,
            provisional,
            extra,
        } = first;
        self.require_resolved(handle)?;
        let peer = session.peer_identity_pk;
        if provisional.peer_identity_pk != peer {
            return Err(MessagingError::InconsistentStore(
                "provisional handshake names another peer",
            ));
        }
        if wire.len() < HEADER_SIZE {
            return Err(MessagingError::MalformedMessage);
        }
        let (header_bytes, ciphertext) = wire.split_at(HEADER_SIZE);
        let header =
            Header::from_bytes(header_bytes).map_err(|_| MessagingError::MalformedMessage)?;
        let id = message_id(wire);
        let candidate = ProvisionalSession::new(session, SessionRole::Responder, our_identity_pk)
            .map_err(MessagingError::Checkpoint)?;
        // Authentication: AEAD under the keys this handshake derives.
        let staged = candidate
            .stage_first_decrypt(&header, ciphertext)
            .map_err(stage_error)?;
        let generation = staged.generation();
        let (inbox, seen) = (inbox_key(&peer, &id), seen_key(&peer, &id));
        let mut side = vec![
            SideWrite::insert(handle_key(handle), encode_handle(&peer))
                .map_err(MessagingError::SideWrite)?,
            SideWrite::remove(provisional_key(handle), encode_provisional(&provisional)?)
                .map_err(MessagingError::SideWrite)?,
            SideWrite::insert(
                inbox.clone(),
                encode_inbox(generation, &id, staged.output()),
            )
            .map_err(MessagingError::SideWrite)?,
            SideWrite::require_absent(seen.clone()).map_err(MessagingError::SideWrite)?,
        ];
        let offset = side.len();
        side.extend(extra);
        #[cfg(test)]
        race_hook::run();
        match candidate.promote_with(&mut S1CheckpointStore::new(store), staged, &side) {
            Ok((_, plaintext)) => Ok(Received::Accepted(IncomingMessage {
                message_id: id,
                generation,
                plaintext,
            })),
            // A session exists for the peer, or the handle is taken. If it is
            // this peer's session under this handle, the message belongs to it.
            Err(OpenError::AlreadyExists | OpenError::SideConflict { index: 0, .. }) => {
                match classify_taken(store, handle, &peer)? {
                    MessagingError::AlreadyExists { .. }
                        if self.peer_of(store, handle)? == Some(peer) =>
                    {
                        self.receive(store, our_identity_pk, handle, wire)
                    }
                    refused => Err(refused),
                }
            }
            // The provisional handshake was replaced or consumed meanwhile
            // (or, with no session, the message's records exist: never
            // written without one). Nothing was written.
            Err(OpenError::SideConflict { index, conflict }) if index < offset => {
                Err(MessagingError::Conflict(conflict))
            }
            Err(OpenError::SideConflict { index, conflict }) => {
                Err(MessagingError::ExtraConflict {
                    index: index - offset,
                    conflict,
                })
            }
            Err(OpenError::OutcomeUnknown(error)) => {
                self.unresolved.insert(
                    handle,
                    Unresolved {
                        attempted_generation: generation,
                        artifact_keys: vec![inbox, seen],
                        creates_session: true,
                        staged_on_legacy: None,
                    },
                );
                Err(MessagingError::OutcomeUnknown {
                    attempted_generation: generation,
                    error,
                })
            }
            Err(OpenError::NotCommitted(e)) => Err(MessagingError::NotCommitted(e)),
            Err(OpenError::SideWrite(e)) => Err(MessagingError::SideWrite(e)),
            Err(OpenError::Store(e)) => Err(MessagingError::Store(e)),
            Err(OpenError::Invalid(e)) => Err(MessagingError::Checkpoint(e)),
            Err(OpenError::StaleTransition) => Err(MessagingError::InconsistentStore(
                "unexpected promotion state",
            )),
        }
    }

    /// The peer identity key registered for `handle`, if any.
    pub fn peer_of(
        &self,
        store: &EncryptedStore,
        handle: u64,
    ) -> Result<Option<[u8; 32]>, MessagingError> {
        match store.get(&handle_key(handle)) {
            Ok(bytes) => decode_handle(&bytes).map(Some),
            Err(StorageError::NotFound) => Ok(None),
            Err(e) => Err(MessagingError::Store(e)),
        }
    }

    /// Whether the session under `handle` has committed a message from the
    /// peer, i.e. the peer is known to hold it (its handshake arrived).
    pub fn has_received(
        &self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
    ) -> Result<bool, MessagingError> {
        Ok(self.load(store, our_identity_pk, handle)?.0.has_received())
    }

    /// Whether `wire`, a message that did not decrypt under the session
    /// `handle`, can never be decrypted here (tracker R-21): it names a
    /// position of that session's current receiving chain, or of one of the
    /// last chains it left, whose key is gone (`Recall::KeyGone`;
    /// `DoubleRatchet::is_beyond_recall`), or, once the session received a
    /// message from the peer, a chain it no longer knows
    /// (`Recall::ForgottenChain`; `DoubleRatchet::names_forgotten_chain`).
    /// `Recall::Unknown` for bytes too short or malformed to have a header.
    /// Reads state only; changes nothing.
    pub fn beyond_recall(
        &self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        wire: &[u8],
    ) -> Result<Recall, MessagingError> {
        let Some(header_bytes) = wire.get(..HEADER_SIZE) else {
            return Ok(Recall::Unknown);
        };
        let Ok(header) = Header::from_bytes(header_bytes) else {
            return Ok(Recall::Unknown);
        };
        let session = self.load(store, our_identity_pk, handle)?.0;
        Ok(if session.is_beyond_recall(&header) {
            Recall::KeyGone
        } else if session.names_forgotten_chain(&header) {
            Recall::ForgottenChain
        } else {
            Recall::Unknown
        })
    }

    /// Whether receiving `wire` under the session `handle` needs a far skip:
    /// it lies more than `MAX_SKIP` positions ahead in its chain, which only
    /// [`receive_far`](Self::receive_far) accepts (tracker R-14). `false`
    /// for bytes too short or malformed to have a header. Reads state only.
    pub fn needs_far_skip(
        &self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        wire: &[u8],
    ) -> Result<bool, MessagingError> {
        let Some(header_bytes) = wire.get(..HEADER_SIZE) else {
            return Ok(false);
        };
        let Ok(header) = Header::from_bytes(header_bytes) else {
            return Ok(false);
        };
        Ok(self
            .load(store, our_identity_pk, handle)?
            .0
            .needs_far_skip(&header))
    }

    /// The initial outbound bytes stored with the session, if any.
    pub fn initial_outbound(
        &self,
        store: &EncryptedStore,
        handle: u64,
    ) -> Result<Option<Vec<u8>>, MessagingError> {
        let peer = self.require_peer(store, handle)?;
        match store.get(&handshake_key(&peer)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(StorageError::NotFound) => Ok(None),
            Err(e) => Err(MessagingError::Store(e)),
        }
    }

    /// Sends the logical message `client_id` (the caller's own id for it,
    /// 1 to [`MAX_CLIENT_MESSAGE_ID_LEN`] bytes, unique per logical message).
    ///
    /// The first call encrypts `plaintext` and commits the new session state,
    /// the outbox record and the `client_id` → message mapping together, and
    /// returns the message only after that commit. Any later call with the
    /// same `client_id` encrypts nothing and returns what the first one
    /// committed — so a caller that cannot tell whether an earlier attempt
    /// took effect (an unknown commit outcome, a crash, a restart) can simply
    /// call again. The `plaintext` of a repeated call is ignored.
    pub fn send(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        client_id: &[u8],
        plaintext: &[u8],
    ) -> Result<SendOutcome, MessagingError> {
        self.send_also_as(store, our_identity_pk, handle, client_id, &[], plaintext)
    }

    /// [`send`](Self::send) for one message that stands for several logical
    /// messages: `client_id` and each of `also`. The first call commits, with
    /// the message, a send-id record for each of them, all naming that one
    /// message, so [`prior_send`](Self::prior_send) and a later `send` under
    /// any of the ids report what became of it. A later call under
    /// `client_id` returns what the first committed and writes nothing, as
    /// `send` does, whatever `also` says then.
    ///
    /// Nothing is committed ([`MessagingError::Conflict`]) if one of `also`
    /// has a send-id record already: the caller leaves out what was sent
    /// before. Each of `also` is 1 to [`MAX_CLIENT_MESSAGE_ID_LEN`] bytes
    /// and differs from `client_id` and from the others
    /// ([`MessagingError::InvalidClientMessageId`] otherwise).
    ///
    /// Giving the message up ([`abandon_outgoing`](Self::abandon_outgoing),
    /// [`forget_peer`](Self::forget_peer), the switch) marks only the record
    /// of `client_id` abandoned, since the outbox record names no other: the
    /// others then read [`SendOutcome::AlreadyAcknowledged`], though nothing
    /// acknowledged the message. (`forget_peer` and the switch rewrite them
    /// all if the outbox record cannot be read.) So this is for messages
    /// whose fate the caller does not read from `also`: the network layer
    /// uses it for receipts, where that answer means "was receipted once" and
    /// a repeated message is receipted again.
    pub fn send_also_as(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        client_id: &[u8],
        also: &[Vec<u8>],
        plaintext: &[u8],
    ) -> Result<SendOutcome, MessagingError> {
        let valid = |id: &[u8]| !id.is_empty() && id.len() <= MAX_CLIENT_MESSAGE_ID_LEN;
        if !valid(client_id)
            || also.iter().enumerate().any(|(at, id)| {
                !valid(id) || id.as_slice() == client_id || also[..at].contains(id)
            })
        {
            return Err(MessagingError::InvalidClientMessageId);
        }
        self.require_resolved(handle)?;
        let peer = self.require_peer(store, handle)?;
        let index_key = sendid_key(&peer, client_id);
        if let Some(prior) = read_prior_send(store, &peer, &index_key)? {
            return Ok(prior);
        }
        let (mut session, _) = self.load(store, our_identity_pk, handle)?;
        let staged = session.stage_encrypt(plaintext).map_err(stage_error)?;
        let (message, side) = sent_records(&peer, client_id, &staged)?;
        let mut side = Vec::from(side);
        let mut artifact_keys = vec![index_key];
        for id in also {
            let key = sendid_key(&peer, id);
            side.push(
                SideWrite::insert(key.clone(), encode_id_record(SENDID_MAGIC, &message.message_id))
                    .map_err(MessagingError::SideWrite)?,
            );
            artifact_keys.push(key);
        }
        #[cfg(test)]
        race_hook::run();
        match session.commit_with(&mut S1CheckpointStore::new(store), staged, &side) {
            Ok(_) => Ok(SendOutcome::Sent(message)),
            Err(e) => Err(self.commit_error(handle, message.generation, artifact_keys, None, e)),
        }
    }

    /// Decrypts `wire` and commits the new session state with an undelivered
    /// inbox record. Returns the plaintext only after that commit. A message
    /// accepted before is reported as a duplicate without touching the
    /// ratchet.
    ///
    /// The first message from the peer committed on the session deletes a
    /// handshake from the peer recorded beside it
    /// ([`record_handshake_beside`](Self::record_handshake_beside)) in the
    /// same transaction, as the peer holds this session now; when the
    /// session is this device's own initiator session, the side writes of
    /// [`with_confirm_hook`](Self::with_confirm_hook) are committed with it.
    /// A handshake beside a session that had received before is kept: it may
    /// be the peer's restart of the session (option B), and a message of the
    /// session sent before the restart says nothing about it.
    pub fn receive(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        wire: &[u8],
    ) -> Result<Received, MessagingError> {
        self.receive_reaching(store, our_identity_pk, handle, wire, false)
    }

    /// [`receive`](Self::receive), allowing `wire` to lie up to
    /// `MAX_FAR_SKIP` positions ahead in its chain (`DoubleRatchet::decrypt_far`;
    /// tracker R-14). Such a receive may derive that many chain keys before
    /// the message is authenticated, so the caller bounds how often it asks
    /// for one.
    pub fn receive_far(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        wire: &[u8],
    ) -> Result<Received, MessagingError> {
        self.receive_reaching(store, our_identity_pk, handle, wire, true)
    }

    fn receive_reaching(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
        wire: &[u8],
        far: bool,
    ) -> Result<Received, MessagingError> {
        self.require_resolved(handle)?;
        if wire.len() < HEADER_SIZE {
            return Err(MessagingError::MalformedMessage);
        }
        let (header_bytes, ciphertext) = wire.split_at(HEADER_SIZE);
        let header =
            Header::from_bytes(header_bytes).map_err(|_| MessagingError::MalformedMessage)?;
        let id = message_id(wire);
        let (mut session, peer) = self.load(store, our_identity_pk, handle)?;
        let (key, seen) = (inbox_key(&peer, &id), seen_key(&peer, &id));
        if let Some(duplicate) = read_duplicate(store, &key, &seen, id)? {
            return Ok(duplicate);
        }
        let staged = if far {
            session.stage_decrypt_far(&header, ciphertext)
        } else {
            session.stage_decrypt(&header, ciphertext)
        }
        .map_err(stage_error)?;
        let generation = staged.generation();
        let record = encode_inbox(generation, &id, staged.output());
        let staged_on_legacy = session.is_legacy_unconfirmed().then_some(peer);
        // The first message from the peer committed on this session. Only
        // then does a handshake beside it go (S2-B2 section 4c), and only for
        // our own initiator session is the confirm hook called.
        let confirming = !session.has_received();
        let (beside, discarded) = if confirming {
            beside::discard_beside(store, handle, &peer)?
        } else {
            (None, None)
        };
        let on_confirm = match &self.on_confirm {
            Some(f) if confirming && session.role() == SessionRole::Initiator => {
                f(store, discarded.as_ref())?
            }
            _ => Vec::new(),
        };
        #[cfg(test)]
        race_hook::run();
        let mut side = vec![
            SideWrite::insert(key.clone(), record).map_err(MessagingError::SideWrite)?,
            SideWrite::require_absent(seen.clone()).map_err(MessagingError::SideWrite)?,
        ];
        side.extend(beside);
        side.extend(on_confirm);
        match session.commit_with(&mut S1CheckpointStore::new(store), staged, &side) {
            Ok(plaintext) => Ok(Received::Accepted(IncomingMessage {
                message_id: id,
                generation,
                plaintext,
            })),
            // The message's inbox (0) or seen (1) record was written between
            // the check above and this commit, while the session record
            // stayed the one loaded: it is reported as the duplicate it now
            // is. Another instance that accepted the message meanwhile does
            // not get here: its commit moved the session record, which is
            // checked first, so this commit fails with
            // `Conflict(GenerationMismatch)` (the `Err(e)` arm below), and the next
            // receive finds the duplicate before it stages anything (test
            // `two_processes_receiving_one_message_accept_it_once`). A
            // handshake recorded beside the session meanwhile (2), or a
            // record a side write of `on_confirm` read that changed
            // meanwhile (2 or 3 and after), is a plain conflict; repeating
            // the receive reads them again.
            Err(CommitError::SideConflict {
                index: 0 | 1,
                conflict: Conflict::RecordExists,
            }) => read_duplicate(store, &key, &seen, id)?
                .ok_or(MessagingError::InconsistentStore("inbox record vanished")),
            Err(e) => Err(self.commit_error(
                handle,
                generation,
                vec![key, seen],
                staged_on_legacy,
                e,
            )),
        }
    }

    /// Every committed outgoing message not yet acknowledged, in the order it
    /// was sent, with its stored bytes.
    pub fn pending_outgoing(
        &self,
        store: &EncryptedStore,
        handle: u64,
    ) -> Result<Vec<OutgoingMessage>, MessagingError> {
        let peer = self.require_peer(store, handle)?;
        let mut out = Vec::new();
        for key in keys_under(store, OUTBOX_NAMESPACE, &outbox_prefix(&peer))? {
            let bytes = Zeroizing::new(store.get(&key).map_err(MessagingError::Store)?);
            out.push(decode_outbox(&bytes)?);
        }
        out.sort_by_key(|m| m.generation);
        Ok(out)
    }

    /// The committed outgoing message `id` of the session under `handle`, if
    /// it is still pending ([`pending_outgoing`](Self::pending_outgoing)
    /// lists it). One record is read, however many are pending.
    pub fn pending_outgoing_one(
        &self,
        store: &EncryptedStore,
        handle: u64,
        id: &MessageId,
    ) -> Result<Option<OutgoingMessage>, MessagingError> {
        let peer = self.require_peer(store, handle)?;
        match store.get(&outbox_key(&peer, id)) {
            Ok(bytes) => Ok(Some(decode_outbox(&Zeroizing::new(bytes))?)),
            Err(StorageError::NotFound) => Ok(None),
            Err(e) => Err(MessagingError::Store(e)),
        }
    }

    /// The ids of every committed outgoing message not yet acknowledged, to
    /// every peer, in no particular order. Read from the store's key names
    /// alone: no outbox record is read or decrypted, so the cost grows with
    /// the number of pending messages, not with their size, and does not
    /// depend on how many sessions there are. An `outbox:` key that does
    /// not end in a message id is skipped.
    pub fn pending_outgoing_ids(
        &self,
        store: &EncryptedStore,
    ) -> Result<Vec<MessageId>, MessagingError> {
        Ok(store
            .list_keys_with_prefix(OUTBOX_NAMESPACE)
            .map_err(MessagingError::Store)?
            .iter()
            .filter_map(|key| {
                let (dir, _) = key.rsplit_once('/')?;
                removal::id_in_key(key, &key[..=dir.len()])
            })
            .collect())
    }

    /// What `send` with `client_id` to `peer` committed so far, read only:
    /// `None` if nothing; otherwise the outcome a repeated `send` would
    /// report (`AlreadyPending`, `AlreadyAcknowledged` or `Abandoned`), and
    /// never `Sent`. Keyed by the peer, not a session handle, so it still
    /// answers after the session was removed. Acknowledged and abandoned
    /// stay distinguishable: abandoning rewrites the record in the same
    /// transaction that empties the outbox, and this reads both in one
    /// transaction (writing nothing), so another connection's abandonment
    /// is seen whole or not at all. Takes the store mutably for that: the
    /// transaction takes the write lock (`IMMEDIATE`), so another connection
    /// writing meanwhile can make this fail with `Store` (busy, retryable),
    /// and a connection calling this in a tight loop delays other
    /// connections' writes. `send` does the same read before encrypting.
    pub fn prior_send(
        &self,
        store: &mut EncryptedStore,
        peer: &[u8; 32],
        client_id: &[u8],
    ) -> Result<Option<SendOutcome>, MessagingError> {
        read_prior_send(store, peer, &sendid_key(peer, client_id))
    }

    /// Removes the outgoing message `id` once its delivery is confirmed.
    /// Returns whether it was still pending; repeating it is harmless. The
    /// `client_id` mapping stays, so resending that logical message reports
    /// it as acknowledged instead of encrypting it again.
    pub fn acknowledge_outgoing(
        &self,
        store: &mut EncryptedStore,
        handle: u64,
        id: &MessageId,
    ) -> Result<bool, MessagingError> {
        let peer = self.require_peer(store, handle)?;
        let key = outbox_key(&peer, id);
        let tx = store.transaction().map_err(MessagingError::NotCommitted)?;
        match tx.get(&key) {
            Ok(_) => {}
            Err(StorageError::NotFound) => return Ok(false),
            Err(e) => return Err(MessagingError::Store(e)),
        }
        tx.delete(&key).map_err(MessagingError::NotCommitted)?;
        commit_repeatable(tx)?;
        Ok(true)
    }

    /// Every committed incoming message not yet acknowledged, in the order it
    /// was received. A message can appear here again after a crash even if
    /// the application already showed it: delivery to the application is at
    /// least once, and its `message_id` is what identifies a repeat.
    pub fn pending_incoming(
        &self,
        store: &EncryptedStore,
        handle: u64,
    ) -> Result<Vec<IncomingMessage>, MessagingError> {
        let peer = self.require_peer(store, handle)?;
        let mut out = Vec::new();
        for key in keys_under(store, INBOX_NAMESPACE, &inbox_prefix(&peer))? {
            let bytes = Zeroizing::new(store.get(&key).map_err(MessagingError::Store)?);
            out.push(decode_inbox(&bytes)?);
        }
        out.sort_by_key(|m| m.generation);
        Ok(out)
    }

    /// Records that the application has durably processed the incoming
    /// message `id`: its plaintext is erased and only its id is kept (outside
    /// the listed namespace), so the same message is still recognised as a
    /// duplicate. Call it only after the message is safe on the application's
    /// side; acknowledging earlier can lose it. Returns whether it was
    /// undelivered until now; repeating it is harmless.
    pub fn acknowledge_incoming(
        &self,
        store: &mut EncryptedStore,
        handle: u64,
        id: &MessageId,
    ) -> Result<bool, MessagingError> {
        let peer = self.require_peer(store, handle)?;
        let (key, seen) = (inbox_key(&peer, id), seen_key(&peer, id));
        let tx = store.transaction().map_err(MessagingError::NotCommitted)?;
        match tx.get(&key) {
            Ok(bytes) => {
                if decode_inbox(&Zeroizing::new(bytes))?.message_id != *id {
                    return Err(MessagingError::InvalidRecord("inbox"));
                }
            }
            Err(StorageError::NotFound) => {
                return match tx.get(&seen) {
                    Ok(_) => Ok(false),
                    Err(StorageError::NotFound) => Err(MessagingError::UnknownMessage),
                    Err(e) => Err(MessagingError::Store(e)),
                }
            }
            Err(e) => return Err(MessagingError::Store(e)),
        }
        tx.delete(&key).map_err(MessagingError::NotCommitted)?;
        tx.put(&seen, &encode_id_record(SEEN_MAGIC, id))
            .map_err(MessagingError::NotCommitted)?;
        commit_repeatable(tx)?;
        Ok(true)
    }

    /// Whether `handle` has a commit with an unknown outcome pending recovery.
    pub fn unresolved_generation(&self, handle: u64) -> Option<u64> {
        self.unresolved.get(&handle).map(|u| u.attempted_generation)
    }

    /// Reports what the store holds for an unresolved session and lets it
    /// continue from there. `Ok(None)` if the session was not unresolved.
    ///
    /// The unresolved commit's output was never released, so continuing from
    /// the stored state cannot compete with anything already sent or shown.
    /// This reading reflects what the store holds now; it does not show that
    /// the state will survive a power loss or that the database file is not
    /// an older copy.
    pub fn recover(
        &mut self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
    ) -> Result<Option<Recovery>, MessagingError> {
        let Some(unresolved) = self.unresolved.get(&handle) else {
            return Ok(None);
        };
        let attempted_generation = unresolved.attempted_generation;
        let creates_session = unresolved.creates_session;
        let staged_on_legacy = unresolved.staged_on_legacy;
        let mut artifact_committed = false;
        for key in &unresolved.artifact_keys {
            match store.get(key) {
                Ok(_) => artifact_committed = true,
                Err(StorageError::NotFound) => {}
                Err(e) => return Err(MessagingError::Store(e)),
            }
        }
        let stored_generation = match self.load(store, our_identity_pk, handle) {
            Ok((session, _)) => session.generation(),
            // An unresolved creation that did not take effect.
            Err(MessagingError::NoSession { .. }) if creates_session => {
                self.unresolved.remove(&handle);
                return Ok(Some(Recovery {
                    attempted_generation,
                    stored_generation: 0,
                    artifact_committed: false,
                }));
            }
            // A receive staged on a legacy session that was retired since
            // (by another instance): recoverable only if one read shows the
            // retirement and none of the receive's records. The session
            // being gone alone proves nothing; anything else stays
            // unresolved.
            Err(e @ MessagingError::NoSession { .. }) => {
                let Some(peer) = staged_on_legacy else {
                    return Err(e);
                };
                let keys = &self.unresolved[&handle].artifact_keys;
                if !legacy::retired_since(store, handle, &peer, keys)? {
                    return Err(e);
                }
                self.unresolved.remove(&handle);
                return Ok(Some(Recovery {
                    attempted_generation,
                    stored_generation: 0,
                    artifact_committed: false,
                }));
            }
            Err(e) => return Err(e),
        };
        self.unresolved.remove(&handle);
        Ok(Some(Recovery {
            attempted_generation,
            stored_generation,
            artifact_committed,
        }))
    }

    // ── Internals ────────────────────────────────────────────────────────────

    fn require_resolved(&self, handle: u64) -> Result<(), MessagingError> {
        match self.unresolved.get(&handle) {
            Some(u) => Err(MessagingError::Unresolved {
                attempted_generation: u.attempted_generation,
            }),
            None => Ok(()),
        }
    }

    fn require_peer(
        &self,
        store: &EncryptedStore,
        handle: u64,
    ) -> Result<[u8; 32], MessagingError> {
        self.peer_of(store, handle)?
            .ok_or(MessagingError::NoSession { handle })
    }

    fn load(
        &self,
        store: &mut EncryptedStore,
        our_identity_pk: [u8; 32],
        handle: u64,
    ) -> Result<(DurableSession, [u8; 32]), MessagingError> {
        let peer = self.require_peer(store, handle)?;
        let binding = SessionBinding {
            our_identity_pk,
            peer_identity_pk: peer,
        };
        match DurableSession::load(&mut S1CheckpointStore::new(store), &binding) {
            Ok(Some(session)) => Ok((session, peer)),
            Ok(None) => Err(MessagingError::MissingSession { handle }),
            Err(OpenError::Invalid(e)) => Err(MessagingError::InvalidSession(e)),
            Err(OpenError::Store(e)) => Err(MessagingError::Store(e)),
            Err(_) => Err(MessagingError::InconsistentStore("unexpected load result")),
        }
    }

    fn commit_error(
        &mut self,
        handle: u64,
        attempted_generation: u64,
        artifact_keys: Vec<String>,
        staged_on_legacy: Option<[u8; 32]>,
        e: CommitError,
    ) -> MessagingError {
        match e {
            CommitError::OutcomeUnknown(error) => {
                self.unresolved.insert(
                    handle,
                    Unresolved {
                        attempted_generation,
                        artifact_keys,
                        creates_session: false,
                        staged_on_legacy,
                    },
                );
                MessagingError::OutcomeUnknown {
                    attempted_generation,
                    error,
                }
            }
            CommitError::Conflict(c) => MessagingError::Conflict(c),
            CommitError::SideConflict { conflict, .. } => MessagingError::Conflict(conflict),
            CommitError::NotCommitted(e) => MessagingError::NotCommitted(e),
            CommitError::SideWrite(e) => MessagingError::SideWrite(e),
            // A fresh instance per operation is never unresolved, conflicted
            // or handed a transition staged elsewhere.
            CommitError::Unresolved { .. }
            | CommitError::Conflicted
            | CommitError::StaleTransition => {
                MessagingError::InconsistentStore("unexpected commit state")
            }
        }
    }
}

/// Lets a test act between an operation's reads and its transaction: after
/// `send`, `receive` or `accept_first_message` has staged its transition,
/// after `remove_session` has checked the session, after a legacy
/// retirement has inspected it, and before each transaction of
/// `forget_peer` (after its listing).
#[cfg(test)]
mod race_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    pub(super) fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn run() {
        if let Some(f) = HOOK.with(|h| h.borrow_mut().take()) {
            f();
        }
    }
}

#[cfg(test)]
mod tests;
