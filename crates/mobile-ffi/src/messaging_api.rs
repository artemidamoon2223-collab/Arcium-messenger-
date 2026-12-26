//! The durable messaging surface of [`ArciumCore`] (S2-B2): sending,
//! receiving, pending messages, acknowledgements and recovery. Every call goes
//! through `core_protocol::messaging::Messenger`, which commits the session
//! state together with the operation's record before anything is returned.
//! Specification: `docs/S2-B2-DURABLE-MESSAGING.md`.

use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

use core_crypto::ratchet::RatchetError;
use core_protocol::durable::SideWrite;
use core_protocol::messaging::{self, Carrier, MessagingError, Recall, Received, RekeyStatus, SendOutcome};

use crate::network::wire::client_id;
use crate::{accept_first_message, pinned, version_floor, ArciumCore, CoreError, PlaintextBytes};

impl CoreError {
    /// Maps a messaging failure on `session_id` onto the FFI error surface.
    pub(crate) fn messaging(session_id: u64, e: MessagingError) -> Self {
        use MessagingError as M;
        match e {
            M::NoSession { .. } => CoreError::NoSession { session_id },
            M::AlreadyExists { .. } | M::SessionNotRetirable(_) => {
                CoreError::SessionAlreadyExists { session_id }
            }
            M::HandleCollision { .. } => CoreError::SessionIdCollision { session_id },
            M::MissingSession { .. } => CoreError::InvalidSessionState {
                session_id,
                msg: "handle is registered but its session record is missing".into(),
            },
            M::InvalidSession(e) => CoreError::InvalidSessionState {
                session_id,
                msg: e.to_string(),
            },
            M::InvalidRecord(what) => CoreError::InvalidSessionState {
                session_id,
                msg: format!("corrupt {what} record"),
            },
            M::InconsistentStore(what) => CoreError::InvalidSessionState {
                session_id,
                msg: what.into(),
            },
            M::MalformedMessage => CoreError::Crypto {
                msg: "malformed message".into(),
            },
            M::Ratchet(e) => CoreError::from(e),
            M::Checkpoint(e) => CoreError::Crypto { msg: e.to_string() },
            M::GenerationExhausted => CoreError::Crypto {
                msg: "session generation exhausted".into(),
            },
            M::Conflict(_) => CoreError::SessionConflict { session_id },
            M::ExtraConflict { .. } | M::SideWrite(_) => CoreError::Storage {
                msg: "conflicting write".into(),
            },
            M::Store(e) | M::NotCommitted(e) => CoreError::from(e),
            M::RepeatableOutcomeUnknown(_) => CoreError::RepeatableOutcomeUnknown { session_id },
            M::OutcomeUnknown {
                attempted_generation,
                ..
            } => CoreError::CommitOutcomeUnknown {
                session_id,
                attempted_generation,
            },
            M::Unresolved {
                attempted_generation,
            } => CoreError::SessionUnresolved {
                session_id,
                attempted_generation,
            },
            M::UnknownMessage => CoreError::UnknownMessage { session_id },
            M::InvalidClientMessageId => CoreError::InvalidClientMessageId,
            M::SessionEstablished => CoreError::SessionEstablished { session_id },
            M::PendingOutgoing { count } => CoreError::PendingOutgoing {
                session_id,
                count: count as u64,
            },
        }
    }
}

// ── Durable messaging records ─────────────────────────────────────────────────

/// A committed outgoing message. `wire` is exactly what must be sent — on
/// the first attempt and on every retransmission.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutgoingMessage {
    /// 32-byte id of this exact message; both peers derive the same one.
    pub message_id: Vec<u8>,
    /// The caller's id for the logical message, as passed to `send_message`.
    pub client_message_id: Vec<u8>,
    /// `header(40) || ciphertext`, the unchanged wire format.
    pub wire: Vec<u8>,
}

/// The result of `send_message`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SendResult {
    /// Newly encrypted and committed. Send `message.wire`.
    Sent { message: OutgoingMessage },
    /// This logical message was committed by an earlier call and is still
    /// pending: the stored message, byte for byte. Nothing was encrypted.
    AlreadyPending { message: OutgoingMessage },
    /// This logical message was committed earlier and has been acknowledged.
    /// Nothing was encrypted.
    AlreadyAcknowledged { message_id: Vec<u8> },
    /// This logical message was committed earlier and then abandoned; the
    /// peer may or may not have it. Nothing was encrypted. Sending the
    /// content again needs a new client message id.
    Abandoned { message_id: Vec<u8> },
}

/// A committed incoming message. `plaintext` is the application's copy: it
/// leaves Rust ownership here, and the application owns its lifetime.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct IncomingMessage {
    pub message_id: Vec<u8>,
    pub plaintext: PlaintextBytes,
}

/// Shows the id and hides the text: accidental formatting and logging only.
impl std::fmt::Debug for IncomingMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingMessage")
            .field("message_id", &self.message_id)
            .field("plaintext", &"<redacted>")
            .finish()
    }
}

/// The result of `receive_message`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ReceiveResult {
    /// Newly accepted and committed as undelivered. Show it, then call
    /// `acknowledge_incoming`.
    Accepted { message: IncomingMessage },
    /// Accepted before; the ratchet was not touched. `undelivered` carries it
    /// again if it was never acknowledged.
    Duplicate {
        message_id: Vec<u8>,
        undelivered: Option<IncomingMessage>,
    },
}

/// What `recover_session` found for a session whose commit outcome was
/// unknown.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveryReport {
    pub attempted_generation: u64,
    pub stored_generation: u64,
    /// Whether, as the store reads now, a record exists under one of the
    /// keys the unresolved operation writes (such as its outbox / inbox /
    /// session record). This is what the store holds, not who wrote it:
    /// another instance on the same database may have committed a record
    /// under the same key, so `true` does not prove that the unresolved
    /// operation itself took effect.
    pub artifact_committed: bool,
}

fn outgoing(m: messaging::OutgoingMessage) -> OutgoingMessage {
    OutgoingMessage {
        message_id: m.message_id.to_vec(),
        client_message_id: m.client_message_id,
        wire: m.wire,
    }
}

fn incoming(m: messaging::IncomingMessage) -> IncomingMessage {
    IncomingMessage {
        message_id: m.message_id.to_vec(),
        plaintext: PlaintextBytes(m.plaintext.to_vec()),
    }
}

fn message_id_arg(session_id: u64, id: &[u8]) -> Result<messaging::MessageId, CoreError> {
    id.try_into()
        .map_err(|_| CoreError::UnknownMessage { session_id })
}

fn send_result(outcome: SendOutcome) -> SendResult {
    match outcome {
        SendOutcome::Sent(m) => SendResult::Sent {
            message: outgoing(m),
        },
        SendOutcome::AlreadyPending(m) => SendResult::AlreadyPending {
            message: outgoing(m),
        },
        SendOutcome::AlreadyAcknowledged { message_id } => SendResult::AlreadyAcknowledged {
            message_id: message_id.to_vec(),
        },
        SendOutcome::Abandoned { message_id } => SendResult::Abandoned {
            message_id: message_id.to_vec(),
        },
    }
}

/// What the network layer needs from the messaging surface without leaving
/// Rust ownership. These are not exported through UniFFI (an `impl` block
/// marked `#[uniffi::export]` exports every method in it): they take and return
/// the messenger's own types, so a plaintext stays in its wiping owner instead
/// of being copied into, or out of, an ordinary `Vec<u8>`.
impl ArciumCore {
    /// The identity the session under `session_id` is registered to, if one
    /// is stored there (`Messenger::peer_of`). A handle is 8 bytes of a hash
    /// of a peer's key (`local_session_handle`), so two keys can share one:
    /// the network layer, which derives the handle from a contact's key,
    /// compares this with that key before it acts on the session
    /// (`NetworkMessenger::handle_for`).
    pub(crate) fn session_peer(&self, session_id: u64) -> Result<Option<[u8; 32]>, CoreError> {
        let (store, messenger) = self.lock()?;
        messenger
            .peer_of(&store, session_id)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// The ids of every pending outgoing message, to every peer, from the
    /// store's key names alone (`Messenger::pending_outgoing_ids`). Read by
    /// the network layer's prune of `last_sent` (tracker R-22).
    pub(crate) fn pending_outgoing_ids(&self) -> Result<Vec<[u8; 32]>, CoreError> {
        let (store, messenger) = self.lock()?;
        messenger
            .pending_outgoing_ids(&store)
            .map_err(|e| CoreError::messaging(0, e))
    }

    /// What the rekey state of the session `session_id` says at `now`
    /// (seconds of this device's clock), with the session's protocol version
    /// and whether it has received (`Messenger::rekey_status`). Reads the
    /// session only.
    pub(crate) fn rekey_status(&self, session_id: u64, now: u64) -> Result<RekeyStatus, CoreError> {
        let our = self.our_identity_pk()?;
        let (mut store, messenger) = self.lock()?;
        messenger
            .rekey_status(&mut store, our, session_id, now)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// Makes the rekey offer or answer `carrier` on the session
    /// `session_id` and commits it with the message that carries it, whose
    /// payload is `payload` (`Messenger::send_carrier`). An earlier carrier
    /// of the same kind still in the outbox is given up in the same
    /// commit. Not exported: only the network layer's round makes carriers,
    /// by the session's state. `None` when the state no longer calls for
    /// it (no offer due, no answer owed: another round made it since the
    /// caller read the state); nothing is written then.
    pub(crate) fn send_carrier(
        &self,
        session_id: u64,
        carrier: Carrier,
        payload: &Zeroizing<Vec<u8>>,
    ) -> Result<Option<OutgoingMessage>, CoreError> {
        let our = self.our_identity_pk()?;
        let prefix = match carrier {
            Carrier::Offer { .. } => client_id::OFFER_CARRIER,
            Carrier::Answer => client_id::ANSWER_CARRIER,
        };
        let (mut store, mut messenger) = self.lock()?;
        match messenger.send_carrier(&mut store, our, session_id, carrier, prefix, payload) {
            Ok(message) => Ok(Some(outgoing(message))),
            Err(MessagingError::Ratchet(RatchetError::NoOfferDue | RatchetError::NoAnswerOwed)) => Ok(None),
            Err(e) => Err(CoreError::messaging(session_id, e)),
        }
    }

    /// The hold of the session `session_id`
    /// (docs/PQ-VERSION-FLOOR-DESIGN.md, section 5): `None` if it is not
    /// held; if it is, the client id of the one message it may send besides
    /// its handshake, its own OPEN. A session is held while it is of a
    /// version below this build's own (read from the session record, which
    /// names the version its root key was derived under) and no message
    /// from the contact has authenticated on it.
    ///
    /// Every way a message's wire leaves this core asks here: the network
    /// layer's outbox (`NetworkMessenger::publish_pending`) and the
    /// exported raw calls `send_message` and `pending_outgoing`. In a build
    /// that can start at one version only, no session is below it and
    /// nothing is read.
    pub(crate) fn hold(&self, session_id: u64) -> Result<Option<Vec<u8>>, CoreError> {
        let versions = self.versions();
        if versions.min >= versions.own {
            return Ok(None);
        }
        let status = self.rekey_status(session_id, 0)?;
        if !version_floor::held(versions, status.protocol_version, status.has_received) {
            return Ok(None);
        }
        // A held session is one this device started: it has a handshake,
        // which names its OPEN. With none, nothing passes.
        Ok(Some(
            self.initiator_handshake(session_id)?
                .map(|hs| client_id::open(&hs))
                .unwrap_or_default(),
        ))
    }

    /// Every committed, unacknowledged outgoing message for `session_id`,
    /// in send order, whether or not the session is held: what the network
    /// layer works on. (The exported [`pending_outgoing`](Self::pending_outgoing)
    /// leaves out what a held session may not send yet.)
    pub(crate) fn pending_outgoing_all(&self, session_id: u64) -> Result<Vec<OutgoingMessage>, CoreError> {
        #[cfg(test)]
        outbox_reads::count();
        let (store, messenger) = self.lock()?;
        messenger
            .pending_outgoing(&store, session_id)
            .map(|v| v.into_iter().map(outgoing).collect())
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// The pending outgoing message `id` of the session, if there is one
    /// (`Messenger::pending_outgoing_one`): one record read, whatever else is
    /// pending.
    pub(crate) fn pending_outgoing_one(
        &self,
        session_id: u64,
        id: &[u8; 32],
    ) -> Result<Option<OutgoingMessage>, CoreError> {
        let (store, messenger) = self.lock()?;
        messenger
            .pending_outgoing_one(&store, session_id, id)
            .map(|m| m.map(outgoing))
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// Removes the session `session_id` on the user's decision to start a new
    /// one with the peer (option B; `Messenger::retire_session`): also when a
    /// message from the peer was accepted on it, and keeping a handshake of
    /// the peer recorded beside it. Refused as [`Self::remove_session`] is,
    /// except for `SessionEstablished`. Not exported (it is in this plain
    /// `impl` block for that reason): the network layer gives up the
    /// session's pending texts first. `extra` is written in the same
    /// transaction (`Messenger::retire_session_with`). `Ok(false)`: a
    /// precondition of `extra` failed (the record changed since it was
    /// read), and nothing was written; the caller reads it again.
    pub(crate) fn retire_session(&self, session_id: u64, extra: &[SideWrite]) -> Result<bool, CoreError> {
        let our = self.our_identity_pk()?;
        let (mut store, mut messenger) = self.lock()?;
        match messenger.retire_session_with(&mut store, our, session_id, extra) {
            Ok(()) => Ok(true),
            Err(MessagingError::ExtraConflict { .. }) => Ok(false),
            Err(e) => Err(CoreError::messaging(session_id, e)),
        }
    }

    /// [`send_message`](Self::send_message) for a plaintext already held in a
    /// wiping owner: it is borrowed from that owner, not copied. The exported
    /// method wraps its argument and calls this, so there is one send path.
    pub(crate) fn send_committed(
        &self,
        session_id: u64,
        client_message_id: &[u8],
        plaintext: &Zeroizing<Vec<u8>>,
    ) -> Result<SendResult, CoreError> {
        let our = self.our_identity_pk()?;
        let (mut store, mut messenger) = self.lock()?;
        let outcome = messenger
            .send(&mut store, our, session_id, client_message_id, plaintext)
            .map_err(|e| CoreError::messaging(session_id, e))?;
        Ok(send_result(outcome))
    }

    /// [`send_committed`](Self::send_committed) for one message that stands
    /// for several logical ones, `client_message_id` and each of `also`
    /// (`Messenger::send_also_as`): the network layer's receipt for several
    /// messages, found again under the receipt id of each.
    pub(crate) fn send_committed_also(
        &self,
        session_id: u64,
        client_message_id: &[u8],
        also: &[Vec<u8>],
        plaintext: &Zeroizing<Vec<u8>>,
    ) -> Result<SendResult, CoreError> {
        let our = self.our_identity_pk()?;
        let (mut store, mut messenger) = self.lock()?;
        let outcome = messenger
            .send_also_as(&mut store, our, session_id, client_message_id, also, plaintext)
            .map_err(|e| CoreError::messaging(session_id, e))?;
        Ok(send_result(outcome))
    }

    /// Runs [`recover_session`](Self::recover_session) if a commit on
    /// `session_id` left it unresolved, and nothing otherwise (no store or
    /// identity read). The network layer calls it before it sends on a
    /// session, because a send on an unresolved session is refused
    /// (`docs/NET-MESSAGING.md`, section 7).
    pub(crate) fn recover_if_unresolved(&self, session_id: u64) -> Result<(), CoreError> {
        let unresolved = {
            let (_store, messenger) = self.lock()?;
            messenger.unresolved_generation(session_id).is_some()
        };
        if unresolved {
            self.recover_session(session_id)?;
        }
        Ok(())
    }

    /// What has been committed to `peer` under `client_message_id`, read
    /// only (`Messenger::prior_send`): `None`, `AlreadyPending`,
    /// `AlreadyAcknowledged` or `Abandoned`. Needs no session.
    pub(crate) fn prior_send(
        &self,
        peer: &[u8; 32],
        client_message_id: &[u8],
    ) -> Result<Option<SendResult>, CoreError> {
        let (mut store, messenger) = self.lock()?;
        Ok(messenger
            .prior_send(&mut store, peer, client_message_id)
            .map_err(|e| {
                CoreError::messaging(core_crypto::session_handle::local_session_handle(peer), e)
            })?
            .map(send_result))
    }

    /// Whether `message`, which did not decrypt under the session
    /// `session_id`, can never be decrypted here: its key is gone, or it
    /// names a chain the session no longer knows
    /// (`Messenger::beyond_recall`; tracker R-21).
    pub(crate) fn beyond_recall(&self, session_id: u64, message: &[u8]) -> Result<Recall, CoreError> {
        let identity = self.require_identity()?;
        let our = PublicKey::from(&identity.dh_key).to_bytes();
        let (mut store, messenger) = self.lock()?;
        messenger
            .beyond_recall(&mut store, our, session_id, message)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// Whether `message` needs a far skip under the existing session
    /// `session_id` (`Messenger::needs_far_skip`; tracker R-14).
    pub(crate) fn needs_far_skip(&self, session_id: u64, message: &[u8]) -> Result<bool, CoreError> {
        let identity = self.require_identity()?;
        let our = PublicKey::from(&identity.dh_key).to_bytes();
        let (mut store, messenger) = self.lock()?;
        messenger
            .needs_far_skip(&mut store, our, session_id, message)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// [`receive_committed`](Self::receive_committed) for a message of the
    /// existing session `session_id` that needs a far skip
    /// (`Messenger::receive_far`; tracker R-14). Not exported: its cost
    /// before authentication is bounded by the network layer, which allows
    /// one such receive per session per round.
    pub(crate) fn receive_committed_far(
        &self,
        session_id: u64,
        message: &[u8],
    ) -> Result<Received, CoreError> {
        let identity = self.require_identity()?;
        let our = PublicKey::from(&identity.dh_key).to_bytes();
        let (mut store, mut messenger) = self.lock()?;
        messenger
            .receive_far(&mut store, our, session_id, message)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// [`receive_message`](Self::receive_message), without converting the
    /// result into the application's record.
    pub(crate) fn receive_committed(
        &self,
        session_id: u64,
        message: &[u8],
    ) -> Result<Received, CoreError> {
        let identity = self.require_identity()?;
        let our = PublicKey::from(&identity.dh_key).to_bytes();
        let (mut store, mut messenger) = self.lock()?;
        let map = |e| CoreError::messaging(session_id, e);
        let provisional = match messenger.peer_of(&store, session_id).map_err(map)? {
            Some(_) => None,
            None => messenger
                .provisional_handshake(&store, session_id)
                .map_err(map)?,
        };
        // The session is built here, so the card is checked here too
        // (docs/PQ-HANDSHAKE-V2-DESIGN.md section 5): the handshake was
        // recorded for a pinned initiator, but the card may be gone since,
        // and a record under a handle other than the contact's own outlives
        // `delete_contact`.
        if let Some(p) = &provisional {
            if pinned(&store, &p.peer_identity_pk)?.is_none() {
                return Err(CoreError::UnknownContact);
            }
        }
        Ok(match provisional {
            Some(p) => accept_first_message(
                &identity,
                self.versions(),
                &mut store,
                &mut messenger,
                session_id,
                p,
                message,
            )?,
            None => messenger
                .receive(&mut store, our, session_id, message)
                .map_err(map)?,
        })
    }

    /// [`pending_incoming`](Self::pending_incoming), without converting the
    /// messages into the application's record.
    pub(crate) fn pending_committed(
        &self,
        session_id: u64,
    ) -> Result<Vec<messaging::IncomingMessage>, CoreError> {
        let (store, messenger) = self.lock()?;
        messenger
            .pending_incoming(&store, session_id)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// Removes an outgoing message once its delivery is confirmed. Returns
    /// whether it was still pending; repeating it is harmless.
    ///
    /// Not exported: the chat history shows a text Delivered when its send
    /// record reads acknowledged, which this makes it, so only the network
    /// layer may call this, on an authenticated receipt from the peer (or
    /// for a receipt or GONE message once the relay has accepted it, since
    /// neither is itself acknowledged).
    pub(crate) fn acknowledge_outgoing(
        &self,
        session_id: u64,
        message_id: Vec<u8>,
    ) -> Result<bool, CoreError> {
        let id = message_id_arg(session_id, &message_id)?;
        let (mut store, messenger) = self.lock()?;
        messenger
            .acknowledge_outgoing(&mut store, session_id, &id)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// Stops retransmitting an outgoing message without a delivery
    /// confirmation. Its logical id is recorded as abandoned, so
    /// `send_message` with it returns `Abandoned`. The peer may or may not
    /// have the message. Returns whether it was still pending; repeating it
    /// is harmless.
    ///
    /// Not exported, for the same reason as
    /// [`acknowledge_outgoing`](Self::acknowledge_outgoing): only the
    /// network layer calls it — `resolve_session_conflict`, after marking
    /// the texts not delivered in the history (a text committed after that
    /// marking is shown `NotDelivered` from its send record); a deleted
    /// contact; a cancelled text; a text marked `NotDelivered` that a crash
    /// left in the outbox (R-55); a GONE message from the peer naming a
    /// pending text, shown `NotDelivered` from its send record (R-21); and a
    /// message too long for the relay to store (R-26): only one an older
    /// build committed through `send_text` or `send_message`, never a
    /// history text (`chat_send` refuses one over 16 KiB), so it reads
    /// `Abandoned` from its send record and no history entry follows it.
    pub(crate) fn abandon_outgoing(
        &self,
        session_id: u64,
        message_id: Vec<u8>,
    ) -> Result<bool, CoreError> {
        let id = message_id_arg(session_id, &message_id)?;
        let (mut store, messenger) = self.lock()?;
        messenger
            .abandon_outgoing(&mut store, session_id, &id)
            .map_err(|e| CoreError::messaging(session_id, e))
    }
}

#[uniffi::export]
impl ArciumCore {
    /// The handshake stored with the initiator session under `session_id`,
    /// for sending again after a restart. `None` for a responder session.
    pub fn initiator_handshake(&self, session_id: u64) -> Result<Option<Vec<u8>>, CoreError> {
        let (store, messenger) = self.lock()?;
        messenger
            .initial_outbound(&store, session_id)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// Whether a session is stored under `session_id`.
    pub fn has_session(&self, session_id: u64) -> Result<bool, CoreError> {
        let (store, messenger) = self.lock()?;
        Ok(messenger
            .peer_of(&store, session_id)
            .map_err(|e| CoreError::messaging(session_id, e))?
            .is_some())
    }

    /// Sends the logical message `client_message_id` (the caller's own id
    /// for it: 1 to 64 bytes, unique per logical message) on the session
    /// under `session_id`.
    ///
    /// Ids the network layer uses for its own messages are refused with
    /// `InvalidClientMessageId`: one starting with `t` (texts), `r`
    /// (receipts), `g` (GONE notices) or `q` (rekey carriers), and `o` alone
    /// or followed by 8 bytes (the session opener). Otherwise a caller
    /// could commit its own message under a chat text's id, and the peer's
    /// receipt for that message would show the text as delivered. (This
    /// closes that only for this call: `NetworkMessenger::send_text` shares
    /// the text id space with `chat_send` by design.)
    ///
    /// The first call encrypts `plaintext` and commits the new session state
    /// and the outbox record together before returning `Sent`. Any later
    /// call with the same `client_message_id` encrypts nothing and returns
    /// the stored message (`AlreadyPending`), `AlreadyAcknowledged` or
    /// `Abandoned`; its `plaintext` is not used, but its length is still
    /// checked first (below). So after `CommitOutcomeUnknown`, a crash or a
    /// restart, call again with the same id rather than guessing whether the
    /// earlier attempt took effect. To retransmit, send the stored `wire`.
    ///
    /// A `plaintext` longer than `wire::MAX_CONTENT` bytes (the bound of
    /// `send_text`) is refused with `InvalidArgument`, before anything is
    /// read or committed, so every message this commits fits what the relay
    /// stores (`relay::protocol::MAX_ENVELOPE`). The check comes before the
    /// stored record is read, so it holds for a repeated call too. Before
    /// this bound (tracker R-26) a longer one could be committed; the
    /// network layer gives such a message up unsent instead of retrying it
    /// forever. To read where it stands, call again with its id and a
    /// plaintext of at most `wire::MAX_CONTENT` bytes (it returns
    /// `Abandoned` once given up); the original plaintext is refused.
    ///
    /// On a session that is held (started below this build's own version
    /// and not yet confirmed by the contact,
    /// docs/PQ-VERSION-FLOOR-DESIGN.md, section 5) nothing is sent: the
    /// call is refused with `InvalidArgument` before anything is encrypted
    /// or committed, since it would hand the caller a ciphertext of a
    /// session the contact may never take. Never in a build that knows one
    /// version.
    ///
    /// What this commits is the caller's bytes, with no fill added: unless
    /// the caller filled them as the network layer does (a `PAYLOAD_V2` of
    /// a bucket's length), the envelope is not one of the sizes the
    /// network layer sends, and a contact's network layer deletes such an
    /// envelope without decrypting it (`wire::Envelope::decode`). An
    /// unfilled message is for a caller that carries the `wire` itself and
    /// hands it to the contact's `receive_message`.
    pub fn send_message(
        &self,
        session_id: u64,
        client_message_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<SendResult, CoreError> {
        let plaintext = Zeroizing::new(plaintext);
        if crate::network::wire::client_id::is_reserved(&client_message_id) {
            return Err(CoreError::InvalidClientMessageId);
        }
        if plaintext.len() > crate::network::wire::MAX_CONTENT {
            return Err(CoreError::InvalidArgument {
                msg: format!(
                    "a message holds at most {} bytes",
                    crate::network::wire::MAX_CONTENT
                ),
            });
        }
        if self.hold(session_id)?.is_some() {
            return Err(CoreError::InvalidArgument {
                msg: "the session is held until the contact confirms it: nothing can be sent on it yet".into(),
            });
        }
        self.send_committed(session_id, &client_message_id, &plaintext)
    }

    /// Deletes the session under `session_id` with its handle and stored
    /// handshake (and a handshake from the peer recorded beside it), in one
    /// transaction, so a new session with that peer can be established — for
    /// example after the peer refused this session's handshake. Only a
    /// session with nothing left to settle is removed; otherwise nothing
    /// changes and the call fails with:
    /// - `SessionUnresolved` until `recover_session`;
    /// - `SessionEstablished` once a message from the peer was accepted (the
    ///   peer holds the session too);
    /// - `PendingOutgoing` while outgoing messages are neither acknowledged
    ///   nor abandoned;
    /// - `SessionConflict` if the session changed meanwhile.
    ///
    /// Removal says nothing about the peer: a peer that accepted the
    /// handshake keeps its session and refuses a new one.
    pub fn remove_session(&self, session_id: u64) -> Result<(), CoreError> {
        let our = self.our_identity_pk()?;
        let (mut store, mut messenger) = self.lock()?;
        messenger
            .remove_session(&mut store, our, session_id)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// Every committed, unacknowledged outgoing message for `session_id`, in
    /// send order, with the exact bytes to (re)send.
    ///
    /// Of a session that is held (docs/PQ-VERSION-FLOOR-DESIGN.md, section
    /// 5) only its OPEN is returned, the one message the hold lets out: the
    /// rest stays committed and is listed once the contact has confirmed
    /// the session. Never in a build that knows one version.
    pub fn pending_outgoing(&self, session_id: u64) -> Result<Vec<OutgoingMessage>, CoreError> {
        let mut pending = self.pending_outgoing_all(session_id)?;
        if let Some(open) = self.hold(session_id)? {
            pending.retain(|m| m.client_message_id == open);
        }
        Ok(pending)
    }

    /// Decrypts `message` (the `wire` bytes of a peer's `OutgoingMessage`).
    ///
    /// A new message advances the session and is committed as undelivered
    /// before its plaintext is returned; it stays in `pending_incoming` until
    /// `acknowledge_incoming`. A message received before returns `Duplicate`
    /// and advances nothing. A forged message fails and writes nothing (F-1).
    ///
    /// With no session under `session_id` but a handshake recorded by
    /// `establish_session_responder`: first, if the handshake's initiator is
    /// not a pinned contact (any more), nothing is tried and nothing is
    /// written, whatever the message: `UnknownContact`. Otherwise a message
    /// that can be the initiator's first one (its ratchet header reads `pn`
    /// = 0 and `n` = 0) is tried as it: the session is created from that
    /// handshake if, and only if, `message` authenticates under it — in the
    /// same transaction that commits the message and consumes the one-time
    /// prekey. A message that does not authenticate (`Crypto`) creates
    /// nothing and leaves the handshake recorded. Any other message is not
    /// tried: `NoSession`, as with no handshake, and nothing is written
    /// (receive it again once the first message has made the session); one
    /// too short to hold a ratchet header is `Crypto`.
    pub fn receive_message(
        &self,
        session_id: u64,
        message: Vec<u8>,
    ) -> Result<ReceiveResult, CoreError> {
        Ok(match self.receive_committed(session_id, &message)? {
            Received::Accepted(m) => ReceiveResult::Accepted {
                message: incoming(m),
            },
            Received::Duplicate {
                message_id,
                undelivered,
            } => ReceiveResult::Duplicate {
                message_id: message_id.to_vec(),
                undelivered: undelivered.map(incoming),
            },
        })
    }

    /// Every committed incoming message for `session_id` not yet
    /// acknowledged, in receive order. Delivery to the application is at
    /// least once: a message shown but not acknowledged before a crash is
    /// listed again, and its `message_id` identifies the repeat.
    pub fn pending_incoming(&self, session_id: u64) -> Result<Vec<IncomingMessage>, CoreError> {
        Ok(self
            .pending_committed(session_id)?
            .into_iter()
            .map(incoming)
            .collect())
    }

    /// Records that the application has durably processed an incoming
    /// message: its stored plaintext is erased and only its id is kept for
    /// duplicate detection. Call it only once the message is safe on the
    /// application side. Returns whether it was undelivered until now;
    /// repeating it is harmless.
    pub fn acknowledge_incoming(
        &self,
        session_id: u64,
        message_id: Vec<u8>,
    ) -> Result<bool, CoreError> {
        let id = message_id_arg(session_id, &message_id)?;
        let (mut store, messenger) = self.lock()?;
        messenger
            .acknowledge_incoming(&mut store, session_id, &id)
            .map_err(|e| CoreError::messaging(session_id, e))
    }

    /// After `CommitOutcomeUnknown`: reports what the store holds for the
    /// session and lets it continue from there. `None` if it was not
    /// unresolved. The unresolved operation's output was never released, so
    /// continuing cannot compete with anything sent or shown. This reflects
    /// what the store reads now; it proves nothing about power loss.
    pub fn recover_session(&self, session_id: u64) -> Result<Option<RecoveryReport>, CoreError> {
        let our = self.our_identity_pk()?;
        let (mut store, mut messenger) = self.lock()?;
        Ok(messenger
            .recover(&mut store, our, session_id)
            .map_err(|e| CoreError::messaging(session_id, e))?
            .map(|r| RecoveryReport {
                attempted_generation: r.attempted_generation,
                stored_generation: r.stored_generation,
                artifact_committed: r.artifact_committed,
            }))
    }
}

/// Counts the reads of a whole outbox (`pending_outgoing_all`) on this
/// thread, for tests of what must not make one.
#[cfg(test)]
pub(crate) mod outbox_reads {
    use std::cell::Cell;

    thread_local! {
        static READS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn count() {
        READS.with(|n| n.set(n.get() + 1));
    }

    /// The reads since the last call; resets the count.
    pub(crate) fn take() -> usize {
        READS.with(|n| n.replace(0))
    }
}
