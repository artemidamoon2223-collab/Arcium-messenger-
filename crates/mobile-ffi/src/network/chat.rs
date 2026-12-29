//! Conversations: what a messaging application shows and keeps.
//! Specification: `docs/NET-MESSAGING.md`, section 10.
//!
//! The durable layer keeps an outgoing text only until the peer's receipt and
//! an incoming text only until the application marks it read, so it holds no
//! history. This module keeps one per contact, in the same encrypted store:
//! one entry per logical message, written by the application's own actions
//! and by `sync_conversations`, never by the ratchet.
//!
//! - An outgoing text is recorded (`Queued`) under the application's id for
//!   it before anything is encrypted, and that id is what `send_text` commits
//!   it under. Every later step repeats with the same id, so a retry, a crash
//!   or a restart finds the committed message and never encrypts it again.
//! - An incoming text is recorded, together with an index on its message id,
//!   before it is marked read. Delivery from the inbox is at least once; the
//!   index makes it appear in the history once.
//! - `Delivered` means the peer's authenticated receipt arrived, and only
//!   that. `Transmitted` means the relay accepted the message, which says
//!   nothing about the peer.

use std::collections::HashSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use core_storage::{StorageError, StoreTransaction};
use zeroize::Zeroizing;

use super::wire::client_id;
use super::{crash_point, handle_of, peer_key, Budget, NetworkMessenger, SyncReport, TextState, BUDGET_EXHAUSTED};
use crate::messaging_api::SendResult;
use core_protocol::durable::SideWrite;
use core_protocol::messaging::MessagingError;
use crate::contacts::{contact_card_fingerprint, contact_key};
use crate::accepted_handshake_key;
use crate::{CoreError, PlaintextText};

/// Longest contact name accepted, in bytes.
pub const MAX_NAME_LEN: usize = 128;
/// Longest text accepted, in bytes. Its message fits the largest envelope
/// size (`wire::BUCKETS`).
pub const MAX_TEXT_LEN: usize = 16 * 1024;
const _: () = assert!(MAX_TEXT_LEN <= super::wire::MAX_CONTENT);
/// Most entries one `chat_entries_page` returns.
pub const MAX_PAGE: u32 = 200;

const ENTRY_VERSION: u8 = 1;
const META_VERSION: u8 = 1;

/// Both devices started a session with each other; ours is unconfirmed.
/// Set only when the contact's first message under its handshake, recorded
/// beside our session, authenticated here (tracker R-13, option A): a
/// handshake alone never sets it.
const FLAG_CONFLICT: u8 = 16;
/// The conflict flag of builds before option A, which set it on a handshake
/// alone, which anyone can forge. Never set now and ignored when read
/// (`Meta::decode`), so a false conflict such a build recorded is not shown
/// or resolved. A genuine one is recorded again under `FLAG_CONFLICT`: the
/// contact retransmits its handshake and first message while its session is
/// unconfirmed.
const FLAG_CONFLICT_BEFORE_OPTION_A: u8 = 1;
/// The peer's published bundle names keys other than its pinned card.
const FLAG_IDENTITY_MISMATCH: u8 = 2;
/// Do not start a session: wait for the peer's handshake (set when this
/// device resolved a conflict, and by the switch to version 3 where this
/// device's identity key is the smaller: [`switch_meta_writes`]). Cleared
/// once a session the peer holds exists, by `reset_session`, and by a
/// refusal of our session read past the round's budget or without room for a
/// new start (`restart_after_refusal`); the wait
/// the switch set (with [`FLAG_SWITCH_WAIT`]) also at a round with a text
/// queued for the contact once its clock reads a day or more from when
/// this device first saw that the contact has updated, in either direction
/// (with no text queued it stays).
const FLAG_ACCEPT_ONLY: u8 = 4;
/// A handshake from the peer was refused. No longer set (tracker R-61): the
/// checks that refuse a handshake authenticate nothing, and whoever can
/// write to the mailbox in the contact's name can make one that is refused,
/// so a refusal must not leave a stored warning. Still read, shown and
/// cleared: an earlier build may have stored it.
const FLAG_HANDSHAKE_REFUSED: u8 = 8;
/// The contact restarted the session (option B): its first message under a
/// new handshake replaced the session this device held, and the texts
/// committed to that session were marked `NotDelivered`. Shown to the user
/// until they send the contact a text or reset the session themselves.
const FLAG_PEER_RESET: u8 = 32;
/// Start a session with the contact at the next round even with no text
/// queued: the user reset the session (`reset_session`), the switch to
/// version 3 found this device's identity key the greater
/// ([`switch_meta_writes`]), or the contact refused our session in a round
/// whose budget was spent, or without room for a new start
/// (`restart_after_refusal`, `NetworkMessenger::room_to_start`; while there
/// is none, the later rounds wait too). Cleared only once a session the contact holds
/// exists (as `FLAG_ACCEPT_ONLY`), not when this device starts one: until
/// then, a start that fails and a started session the contact refuses
/// (`restart_after_refusal`) are followed by a new start at the next round;
/// and a start commits its session with the OPEN in one transaction
/// (`NetworkMessenger::start_session`), so it leaves either nothing, which
/// the next round starts again, or a session with its first message. So a
/// crash or one failed fetch cannot end the attempts.
const FLAG_RESTART: u8 = 64;
/// The wait of [`FLAG_ACCEPT_ONLY`] was set by the switch to version 3
/// ([`switch_meta_writes`]), not by a conflict resolution: it expires
/// (owner's decision Р73 а, as Р63 б and Р64 б for version 2), so a contact the device with the
/// greater key pinned only after its switch (and so never got
/// [`FLAG_RESTART`] for) is not waited for forever. It expires
/// [`SWITCH_WAIT_SECS`] after the first round in which this device, with a
/// text queued for the contact, saw that the contact has updated (its
/// bundle on the relay is of version 3 and carries both keys of the pinned
/// card: [`switch_seen_key`]); not after
/// this device's own switch, since the contact, which starts in its first
/// round after its update, would then race this device's own start.
/// Set and cleared together with `FLAG_ACCEPT_ONLY`, and cleared when a
/// conflict resolution sets `FLAG_ACCEPT_ONLY`: that wait never expires.
const FLAG_SWITCH_WAIT: u8 = 128;
/// How long the switch's wait ([`FLAG_SWITCH_WAIT`]) lasts after this
/// device first saw the contact updated ([`switch_seen_key`]): a day, read
/// in either direction of the clock, as the early rotation's limit is
/// (`failed_first`).
pub(crate) const SWITCH_WAIT_SECS: u64 = 24 * 60 * 60;
/// The namespace of [`switch_seen_key`].
pub(crate) const SWITCH_SEEN_NAMESPACE: &str = "switchseen:";

/// The record of when this device first saw that `peer` has updated to
/// version 3 while waiting for it ([`FLAG_SWITCH_WAIT`]): 8 bytes,
/// big-endian Unix seconds of this device's clock (`this_second`). Local,
/// never sent. A record that is missing, short or cannot be decrypted
/// counts as not seen yet and is written anew. It goes with the contact
/// (`delete_contact`) and when the wait ends (a session the contact holds,
/// `reset_session`, the expiry).
pub(crate) fn switch_seen_key(peer: &[u8; 32]) -> String {
    format!("{SWITCH_SEEN_NAMESPACE}v1/{}", hex(peer))
}

/// The namespace of [`withdrawal_key`].
pub(crate) const WITHDRAWAL_NAMESPACE: &str = "withdraw:";

/// The withdrawal this device owes `peer` (D1, docs/PRE-CONFIRMATION-DESIGN.md
/// section 3.4; docs/NET-MESSAGING.md section 6): the `handshake_identity`
/// (32 bytes) of the handshake of its own session that
/// `resolve_session_conflict` gave up. Written before that session is
/// removed, in the transaction that sets the wait for the contact's session;
/// local, never sent as such. While it exists and this device waits for the
/// contact's session ([`NetworkMessenger::withdrawal_to_send`]), every round
/// sends the notice on the retransmission schedule (`send_withdrawals`), so
/// it survives a restart and outlasts a notice the relay lost or one that
/// came before the contact held a session from that handshake. Deleted once
/// this device holds a session the contact authenticated a message on (where
/// `FLAG_ACCEPT_ONLY` is cleared), and with the contact. A record of another
/// length or that cannot be decrypted counts as none.
pub(crate) fn withdrawal_key(peer: &[u8; 32]) -> String {
    format!("{WITHDRAWAL_NAMESPACE}v1/{}", hex(peer))
}
/// Every flag above: each describes a session, or a bundle or handshake of
/// one, and the switch to version 3 clears them all ([`switch_meta_writes`]).
const SESSION_FLAGS: u8 = FLAG_CONFLICT_BEFORE_OPTION_A
    | FLAG_IDENTITY_MISMATCH
    | FLAG_ACCEPT_ONLY
    | FLAG_HANDSHAKE_REFUSED
    | FLAG_CONFLICT
    | FLAG_PEER_RESET
    | FLAG_RESTART
    | FLAG_SWITCH_WAIT;

/// Where a history entry stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ChatEntryState {
    /// Recorded, not yet encrypted: no session exists yet, or the commit has
    /// not run. Nothing has left the device.
    Queued,
    /// Encrypted and committed to the outbox; the relay has not accepted it
    /// in this process's lifetime.
    Pending,
    /// The relay accepted it. Nothing is known about the peer.
    Transmitted,
    /// The peer's authenticated receipt arrived: its device accepted and
    /// committed the message. Not a read receipt.
    Delivered,
    /// Given up on by this device without a receipt: after a session
    /// conflict was resolved here, after the session it was committed to
    /// was given up (a refusal, `reset_session`, or the contact's restart),
    /// or because the peer named it in a GONE message (it arrived after its
    /// key was gone, R-21). It is not sent again and never becomes
    /// `Delivered`. Usually the peer did not accept it; when the session was
    /// given up, a copy sent before may have reached the peer, whose receipt
    /// can then no longer be read here.
    NotDelivered,
    /// A text from the peer, accepted by the ratchet.
    Received,
    /// Given up on by the user (`cancel_text`) before a receipt arrived: it
    /// is no longer sent. Says nothing about the peer: a copy the relay
    /// already accepted may still reach it, and its device would then accept
    /// it. Moves to `Delivered` only if the peer's receipt is found after
    /// all.
    Cancelled,
}

impl ChatEntryState {
    fn code(self) -> u8 {
        match self {
            Self::Queued => 0,
            Self::Pending => 1,
            Self::Transmitted => 2,
            Self::Delivered => 3,
            Self::NotDelivered => 4,
            Self::Received => 5,
            Self::Cancelled => 6,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Queued,
            1 => Self::Pending,
            2 => Self::Transmitted,
            3 => Self::Delivered,
            4 => Self::NotDelivered,
            5 => Self::Received,
            6 => Self::Cancelled,
            _ => return None,
        })
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChatEntry {
    /// Position in this conversation, starting at 1.
    pub seq: u64,
    pub outgoing: bool,
    pub state: ChatEntryState,
    /// Local time the entry was recorded, in ms since the Unix epoch.
    pub timestamp_ms: u64,
    /// The application's id for an outgoing text; empty for incoming ones.
    pub app_id: Vec<u8>,
    /// Invalid UTF-8 from a peer is shown with replacement characters. The
    /// application's copy of the text.
    pub text: PlaintextText,
}

/// Shows the metadata and hides the text: accidental formatting and logging
/// only. `Conversation::last` holds a `ChatEntry`, so it is covered too.
impl std::fmt::Debug for ChatEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatEntry")
            .field("seq", &self.seq)
            .field("outgoing", &self.outgoing)
            .field("state", &self.state)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("app_id", &self.app_id)
            .field("text", &"<redacted>")
            .finish()
    }
}

/// The session with a contact, as the application should present it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ChatSessionState {
    /// No session. The first queued text starts one. A handshake from the
    /// contact that no message has authenticated yet is not a session.
    None,
    /// A session exists here, but no message from the peer has authenticated
    /// under it yet: this device started it and the peer has not answered.
    AwaitingPeer,
    /// This device waits for the peer's handshake and starts no session of
    /// its own: it resolved a conflict, or the switch to version 3 left the
    /// first session to the peer (the device with the greater identity
    /// key). `reset_session` ends the wait; the switch's wait also ends by
    /// itself at a round with a text queued for the peer once this device's
    /// clock reads a day or more from when it first saw that the peer has
    /// updated, in either direction, and the usual rule applies again (that
    /// text starts a session); with no text queued it stays.
    AwaitingPeerSession,
    /// A message from the peer authenticated under this session and was
    /// committed here — the only thing that establishes a session.
    Established,
    /// Both devices started a session with each other. Nothing is replaced
    /// automatically; `can_resolve` is true on the one device that may
    /// resolve it with `resolve_session_conflict`.
    Conflict {
        can_resolve: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Conversation {
    /// The contact's X25519 identity key.
    pub peer: Vec<u8>,
    pub name: String,
    /// Fingerprint of the pinned card (`contact_card_fingerprint`).
    pub fingerprint: String,
    pub session: ChatSessionState,
    /// The relay served a bundle for this contact that does not match the
    /// pinned card. Queued texts are not sent.
    pub identity_mismatch: bool,
    /// A handshake from this contact could not be accepted. Only as an
    /// earlier build stored it: this build never sets it (tracker R-61).
    pub handshake_refused: bool,
    /// The contact restarted the secure session (option B): texts this
    /// device had committed to the old one read `NotDelivered`. Cleared when
    /// the user sends the contact a text or resets the session.
    pub peer_reset: bool,
    /// Why a session with the contact cannot be started now (its keys are
    /// not on the relay; its bundle is of an older or a newer version), or
    /// that its handshake is of an older or a newer version
    /// (`NOTE_PEER_OLDER_RESPONDER`, `NOTE_PEER_NEWER_RESPONDER`), or, with
    /// a session, that its keys have not been renewed for a while though
    /// the contact was heard from (`NOTE_REKEY_OVERDUE`: the session can be
    /// reset), if known; empty otherwise. Any of these can show with no text queued
    /// (after a reset, or after texts were given up), so the app heads it
    /// "Messages are queued:" only while a text is queued.
    pub note: String,
    /// The received texts after the last entry seen, counted up to
    /// [`MAX_UNREAD`]: that value means "this many or more".
    pub unread: u32,
    pub last: Option<ChatEntry>,
    /// The number of the last entry seen ([`NetworkMessenger::mark_seen`]);
    /// 0 if none was.
    pub seen_seq: u64,
}

/// Where [`Conversation::unread`] stops counting. An entry says only inside
/// its encrypted record whether it was received, so each one counted is read
/// and decrypted, and a contact decides how many there are. The Kotlin side
/// has the same number (`MAX_UNREAD`, `ChatViewModel.kt`).
pub(crate) const MAX_UNREAD: u32 = 100;

// ── Stored records ──────────────────────────────────────────────────────────
//
// Keys: `chat-meta:v1/<peer hex>`, `chat-e.v1.<peer hex>:<seq, 20 digits>`
// (entries; one store namespace per contact, so they can be listed),
// `chat-o:v1/<peer hex>/<app id hex>` and `chat-i:v1/<peer hex>/<message id
// hex>` (index → seq), `chat-r:v1/<peer hex>/<app id hex>` (the app id is
// taken by `send_text`; empty value), and `chat-open:v1/<peer hex>` (the seqs
// of outgoing entries not yet final, see `OpenSeqs`). Values are encrypted by
// the store; integers are big-endian.
//
// Entry seqs are contiguous: each entry takes `last_seq + 1` in the
// transaction that writes it and the meta, and no entry is ever deleted. So
// an entry, a page or the last entry is read by key, without listing.

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn meta_key(peer: &[u8; 32]) -> String {
    format!("chat-meta:v1/{}", hex(peer))
}

/// The store namespace of `peer`'s entries.
fn entry_namespace(peer: &[u8; 32]) -> String {
    format!("chat-e.v1.{}:", hex(peer))
}

fn entry_key(peer: &[u8; 32], seq: u64) -> String {
    format!("{}{seq:020}", entry_namespace(peer))
}

fn open_key(peer: &[u8; 32]) -> String {
    format!("chat-open:v1/{}", hex(peer))
}

const OPEN_VERSION: u8 = 1;

/// The seqs of `peer`'s outgoing entries that are not final yet (`Queued`,
/// `Pending`, `Transmitted`), ascending: what `refresh` and the giving up of
/// a session walk instead of the whole history. Written in the transaction of
/// every entry change that adds or removes one. A history written before this
/// record existed has none; [`NetworkMessenger::open_seqs`] then builds it
/// once, in one transaction, from the entries themselves.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct OpenSeqs(Vec<u64>);

impl OpenSeqs {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 * self.0.len());
        out.push(OPEN_VERSION);
        for seq in &self.0 {
            out.extend_from_slice(&seq.to_be_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let bad = || corrupt("open-entry");
        let (&version, rest) = bytes.split_first().ok_or_else(bad)?;
        if version != OPEN_VERSION || rest.len() % 8 != 0 {
            return Err(bad());
        }
        let seqs: Vec<u64> = rest
            .chunks(8)
            .map(|c| u64::from_be_bytes(c.try_into().expect("8 bytes")))
            .collect();
        if seqs.windows(2).any(|w| w[0] >= w[1]) {
            return Err(bad());
        }
        Ok(Self(seqs))
    }

    fn insert(&mut self, seq: u64) {
        if let Err(at) = self.0.binary_search(&seq) {
            self.0.insert(at, seq);
        }
    }

    fn remove(&mut self, seq: u64) {
        if let Ok(at) = self.0.binary_search(&seq) {
            self.0.remove(at);
        }
    }
}

/// Whether an entry in `state` can still change: an outgoing one not yet
/// `Delivered`, `NotDelivered` or `Cancelled`. (A `Cancelled` entry becomes
/// `Delivered` only in `cancel_text`, or when a stale `refresh` holds a
/// receipt for it; nothing walks it otherwise.)
fn is_open(outgoing: bool, state: ChatEntryState) -> bool {
    outgoing
        && matches!(
            state,
            ChatEntryState::Queued | ChatEntryState::Pending | ChatEntryState::Transmitted
        )
}

fn out_key(peer: &[u8; 32], app_id: &[u8]) -> String {
    format!("chat-o:v1/{}/{}", hex(peer), hex(app_id))
}

/// `send_text` and the chat history share one client id per app id
/// (`client_id::text`). Whichever takes an app id first keeps it: `send_text`
/// records this claim, `chat_send` an entry, each in an IMMEDIATE store
/// transaction that first checks for the other's record, so the two never
/// commit under each other's id, also from separate connections.
fn raw_claim_key(peer: &[u8; 32], app_id: &[u8]) -> String {
    format!("chat-r:v1/{}/{}", hex(peer), hex(app_id))
}

fn in_key(peer: &[u8; 32], message_id: &[u8]) -> String {
    format!("chat-i:v1/{}/{}", hex(peer), hex(message_id))
}

fn corrupt(what: &str) -> CoreError {
    CoreError::Storage {
        msg: format!("corrupt chat {what} record"),
    }
}

fn invalid(msg: &str) -> CoreError {
    CoreError::InvalidArgument { msg: msg.into() }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
struct Entry {
    seq: u64,
    outgoing: bool,
    state: ChatEntryState,
    at_ms: u64,
    app_id: Vec<u8>,
    message_id: Vec<u8>,
    text: Zeroizing<Vec<u8>>,
}

impl Entry {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(13 + self.text.len() + 96));
        out.push(ENTRY_VERSION);
        out.push(self.outgoing as u8);
        out.push(self.state.code());
        out.extend_from_slice(&self.at_ms.to_be_bytes());
        out.push(self.app_id.len() as u8);
        out.extend_from_slice(&self.app_id);
        out.push(self.message_id.len() as u8);
        out.extend_from_slice(&self.message_id);
        out.extend_from_slice(&self.text);
        out
    }

    fn decode(seq: u64, bytes: &[u8]) -> Result<Self, CoreError> {
        let bad = || corrupt("entry");
        if bytes.len() < 13 || bytes[0] != ENTRY_VERSION || bytes[1] > 1 {
            return Err(bad());
        }
        let state = ChatEntryState::from_code(bytes[2]).ok_or_else(bad)?;
        let at_ms = u64::from_be_bytes(bytes[3..11].try_into().expect("8 bytes"));
        let mut rest = &bytes[11..];
        let mut field = || -> Result<Vec<u8>, CoreError> {
            let (&len, tail) = rest.split_first().ok_or_else(bad)?;
            if tail.len() < len as usize {
                return Err(bad());
            }
            let (value, tail) = tail.split_at(len as usize);
            rest = tail;
            Ok(value.to_vec())
        };
        let app_id = field()?;
        let message_id = field()?;
        Ok(Self {
            seq,
            outgoing: bytes[1] == 1,
            state,
            at_ms,
            app_id,
            message_id,
            text: Zeroizing::new(rest.to_vec()),
        })
    }

    fn public(&self) -> ChatEntry {
        ChatEntry {
            seq: self.seq,
            outgoing: self.outgoing,
            state: self.state,
            timestamp_ms: self.at_ms,
            app_id: self.app_id.clone(),
            text: PlaintextText(String::from_utf8_lossy(&self.text).into_owned()),
        }
    }
}

#[derive(Default)]
struct Meta {
    /// Highest seq in use.
    last_seq: u64,
    /// Highest seq the user has seen.
    seen_seq: u64,
    flags: u8,
    name: String,
    note: String,
}

impl Meta {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![META_VERSION];
        out.extend_from_slice(&self.last_seq.to_be_bytes());
        out.extend_from_slice(&self.seen_seq.to_be_bytes());
        out.push(self.flags);
        for s in [&self.name, &self.note] {
            out.extend_from_slice(&(s.len() as u16).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let bad = || corrupt("meta");
        if bytes.len() < 18 || bytes[0] != META_VERSION {
            return Err(bad());
        }
        let mut rest = &bytes[18..];
        let mut string = || -> Result<String, CoreError> {
            if rest.len() < 2 {
                return Err(bad());
            }
            let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            if rest.len() < 2 + len {
                return Err(bad());
            }
            let s = String::from_utf8(rest[2..2 + len].to_vec()).map_err(|_| bad())?;
            rest = &rest[2 + len..];
            Ok(s)
        };
        let name = string()?;
        let note = string()?;
        if !rest.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            last_seq: u64::from_be_bytes(bytes[1..9].try_into().expect("8 bytes")),
            seen_seq: u64::from_be_bytes(bytes[9..17].try_into().expect("8 bytes")),
            flags: bytes[17] & !FLAG_CONFLICT_BEFORE_OPTION_A,
            name,
            note,
        })
    }
}

/// The meta change of `reset_session`: the next round starts a session,
/// also with no text queued; a dead end, an earlier notice or a conflict of
/// the session given up no longer applies (the contact's retransmitted first
/// message makes its session here, or raises a genuine conflict again).
fn restart_requested(m: &mut Meta) {
    m.flags = (m.flags | FLAG_RESTART)
        & !(FLAG_ACCEPT_ONLY
            | FLAG_SWITCH_WAIT
            | FLAG_PEER_RESET
            | FLAG_HANDSHAKE_REFUSED
            | FLAG_CONFLICT);
    m.note.clear();
}

/// Which session `retire_session_texts` may remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Retire {
    /// Only our own unconfirmed one (a refusal, a conflict resolution).
    Unconfirmed,
    /// Any, on a restart (option B): the user's or the contact's.
    Any,
}

/// Where a store read of an optional key lands.
fn get_opt(result: Result<Vec<u8>, StorageError>) -> Result<Option<Vec<u8>>, CoreError> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(StorageError::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether `peer` is still a contact, read inside the transaction that is
/// about to write one of its chat records. `delete_contact` deletes the card
/// with every chat record in one IMMEDIATE transaction, so a writer that
/// checked the contact before that and writes after it finds the card gone
/// here, and writes nothing: a later re-add inherits no record.
fn pinned_in(tx: &StoreTransaction<'_>, peer: &[u8; 32]) -> Result<bool, CoreError> {
    Ok(get_opt(tx.get(&contact_key(peer)))?.is_some())
}

/// The body of [`NetworkMessenger::advance`], inside `tx`: moves entry `seq`
/// forward to `state` and records `message_id` if it has none. Returns
/// whether it wrote anything; the caller commits.
fn advance_in(
    tx: &StoreTransaction<'_>,
    peer: &[u8; 32],
    seq: u64,
    state: ChatEntryState,
    message_id: Option<&[u8]>,
) -> Result<bool, CoreError> {
    use ChatEntryState::*;
    let key = entry_key(peer, seq);
    let mut entry = Entry::decode(seq, &Zeroizing::new(tx.get(&key)?))?;
    let forward = matches!(
        (entry.state, state),
        (Queued, Pending | Transmitted | Delivered | NotDelivered | Cancelled)
            | (Pending, Transmitted | Delivered | NotDelivered | Cancelled)
            | (Transmitted, Delivered | NotDelivered | Cancelled)
            | (Cancelled, Delivered)
    );
    let new_id = match message_id {
        Some(id) if entry.message_id.is_empty() => Some(id.to_vec()),
        _ => None,
    };
    if !forward && new_id.is_none() {
        return Ok(false);
    }
    if forward {
        entry.state = state;
    }
    if let Some(id) = new_id {
        entry.message_id = id;
    }
    tx.put(&key, &entry.encode())?;
    if !is_open(entry.outgoing, entry.state) {
        if let Some(open) = get_opt(tx.get(&open_key(peer)))? {
            let mut open = OpenSeqs::decode(&open)?;
            open.remove(seq);
            tx.put(&open_key(peer), &open.encode())?;
        }
    }
    Ok(true)
}

/// What one local refresh of a conversation did.
#[derive(Default)]
struct Refresh {
    /// Queued texts committed to the outbox now.
    committed: u32,
    /// Queued texts that cannot be committed because there is no session
    /// that can send them.
    waiting: u32,
}

/// Sets `flag` for `peer`. Used by the network layer when the contact's
/// first message shows a conflict.
pub(super) fn set_flag(
    messenger: &NetworkMessenger,
    peer: &[u8; 32],
    flag: u8,
) -> Result<(), CoreError> {
    messenger.update_meta(peer, |m| m.flags |= flag)
}

/// The contact refused our handshake with a valid refusal
/// (`NetworkMessenger::take_refusal`): our unconfirmed session with it can
/// never be accepted. Gives it up as `resolve_session_conflict` does, clears
/// a conflict flag (the contact refused this session; if it also started one
/// of its own, that conflict is raised again under the new session once the
/// contact's first message authenticates beside it), and starts a new
/// session from the contact's current bundle.
/// Texts not yet committed go out in the new session. If the new session
/// cannot be started now, the next queued text starts it, or the next round
/// if [`FLAG_RESTART`] is set (it stays set until the contact holds a
/// session: after a reset, and on the device that starts the first session
/// after the switch to version 3).
///
/// Once the round's `budget` is spent, no connection is opened here: the
/// start is left to the next `sync_conversations` round whose first `sync`
/// leaves budget, by [`FLAG_RESTART`], also with no text queued. That start
/// is tried again at each round until the contact holds a session, as with a
/// text queued: one request for the contact per round. A start made here goes
/// ahead also while this device waits for the contact's session
/// ([`FLAG_ACCEPT_ONLY`], beside a session of our own only if a conflict
/// resolution was cut off); a later round would skip such a contact, so a
/// start left to it ends that wait.
///
/// The same when the room for answers to the contact does not allow a start
/// (`NetworkMessenger::room_to_start`; tracker R-98): a contact that refuses
/// every handshake would otherwise draw a new handshake and OPEN in every
/// round, each of which counts for this device on the relay. The refused
/// session is given up at once all the same; the start waits for the room.
pub(super) fn restart_after_refusal(
    messenger: &NetworkMessenger,
    peer: &[u8; 32],
    budget: &Budget,
    report: &mut SyncReport,
) -> Result<(), CoreError> {
    messenger.retire_unconfirmed_session(peer, "refusal")?;
    crash_point("refusal_after_remove");
    if !messenger.room_to_start(peer) || !budget.left() {
        messenger.update_meta(peer, |m| {
            m.flags = (m.flags & !(FLAG_CONFLICT | FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT)) | FLAG_RESTART;
        })?;
        return messenger.forget_switch_seen(peer);
    }
    messenger.update_meta(peer, |m| m.flags &= !FLAG_CONFLICT)?;
    let started = messenger.start_session(peer.to_vec());
    if started.is_ok() {
        messenger.spend_room_to_start(peer);
    }
    crash_point("refusal_after_restart");
    match started {
        Ok(()) | Err(CoreError::SessionAlreadyExists { .. }) => Ok(()),
        Err(e) if matches!(e, CoreError::Storage { .. }) => Err(e),
        Err(e) => {
            match e {
                CoreError::UnsupportedProtocolVersion { version, .. } => {
                    set_note(messenger, peer, version_note(messenger.core.versions().own, version, false))?
                }
                CoreError::BelowVersionFloor { floor, .. } => {
                    set_note(messenger, peer, floor_note(messenger.core.versions(), floor))?
                }
                _ => {}
            }
            report.errors.push(format!("restarting the session: {e}"));
            Ok(())
        }
    }
}

/// The note when the contact's bundle is of a later version, or of a suite
/// this build does not support. No link and no version: the relay can
/// serve such a bundle (docs/NET-MESSAGING.md, section 8).
pub(super) const NOTE_PEER_NEWER: &str =
    "this contact uses a newer version of the app: update this app to write to them";
/// The note when a pinned contact's handshake is of a later version, or of a
/// suite this build does not support.
pub(super) const NOTE_PEER_NEWER_RESPONDER: &str =
    "this contact uses a newer version of the app: update this app to talk to them";
/// The note when the contact's bundle is of an earlier version than this
/// build's (version 1): no session is started, and texts stay queued
/// (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 8).
pub(super) const NOTE_PEER_OLDER: &str =
    "this contact uses an older version of the app: they have to update it before you can write to them";
/// The note when a pinned contact's handshake is of an earlier version than
/// this build's: it is refused with reason 4.
pub(super) const NOTE_PEER_OLDER_RESPONDER: &str =
    "this contact uses an older version of the app: they have to update it before you can talk to them";

/// The note while the rekey of the session with the contact is overdue
/// (docs/PQ-REKEY-V3-DESIGN.md, section 8.5): three or more offers of this
/// device in a row stayed without an answer though the contact was heard
/// from after the last of them, or an offer was due for a day and not made,
/// with the contact heard from. Whoever can drop or delay messages (the
/// relay first of all) can cause that, and so can a contact that was
/// offline for two days, until its answer arrives. The remedy is the
/// user's: a reset starts the session again from a fresh first contact.
/// Set at a round (`sync_conversations`) from the session's state. By the
/// count of offers it stays until an answer is accepted or the session is
/// another (or another note is written over it); by the clock, until the
/// offer due is made or answered. It shows on the session's initiator only,
/// since only that device can know.
pub(crate) const NOTE_REKEY_OVERDUE: &str =
    "the keys of this chat have not been renewed for a while: if this note stays, reset the secure session";

/// The note when the contact's bundle is of a version below the one this
/// device already made a session with it at (its version floor,
/// docs/PQ-VERSION-FLOOR-DESIGN.md, section 4): what a relay serving an old
/// bundle produces. No session is started and texts stay queued. It does
/// not tell the user to update their own app.
pub(crate) const NOTE_PEER_BELOW_FLOOR: &str =
    "this contact's keys look older than ones already seen: your texts wait until the relay serves their current keys";

/// Which note a start refused below the contact's version floor `floor`
/// calls for: a floor above this build's own version (an older build
/// installed over a newer one, design section 3.3) is today's "update this
/// app"; any other, [`NOTE_PEER_BELOW_FLOOR`].
pub(super) fn floor_note(versions: crate::version_floor::Versions, floor: u8) -> &'static str {
    if floor > versions.own {
        NOTE_PEER_NEWER
    } else {
        NOTE_PEER_BELOW_FLOOR
    }
}

/// Which note a bundle (`responder` false) or a handshake (`responder`
/// true) of `version`, which this build (of its own version `own`) does not
/// support, calls for: the contact has to update for an earlier version,
/// this app for a later one (or for an unknown suite of this version). The version byte is read
/// before anything authenticates it; it only chooses the wording, so a
/// relay that forges it gets a wrong note and nothing else (design
/// section 8).
pub(super) fn version_note(own: u8, version: u8, responder: bool) -> &'static str {
    match (version < own, responder) {
        (true, false) => NOTE_PEER_OLDER,
        (true, true) => NOTE_PEER_OLDER_RESPONDER,
        (false, false) => NOTE_PEER_NEWER,
        (false, true) => NOTE_PEER_NEWER_RESPONDER,
    }
}

/// The chat records' part of the switch to version 3
/// (docs/PQ-REKEY-V3-DESIGN.md, section 10; `switch.rs`), for the contacts `peers` of
/// the device whose identity key is `our`: for each, the chat record with
/// every session flag ([`SESSION_FLAGS`]) and the note cleared, since each
/// describes a session, or a bundle or handshake of one, that is gone; and
/// with the flag that decides who starts the first session after the switch
/// (owner's decision Р72 а, as Р58 а for version 2): [`FLAG_RESTART`] where `our` is the greater
/// key (by the byte comparison `resolve_session_conflict` uses), so that
/// device starts it at its next round, with no text needed;
/// [`FLAG_ACCEPT_ONLY`] with [`FLAG_SWITCH_WAIT`] where it is the smaller,
/// so that device waits for the contact's handshake (`AwaitingPeerSession`)
/// and starts no session of its own, until a session exists, its user
/// resets the session (`reset_session`), or [`SWITCH_WAIT_SECS`] have
/// passed since it first saw the contact updated (owner's decision Р73 а,
/// as Р63 б and Р64 б for version 2: the device with the greater key starts only for the contacts
/// it had pinned at its switch, and one it pins later would otherwise wait
/// for good). Two devices with texts queued at the switch so start one
/// session: the device with the greater key starts in its first round after
/// its update, and the other one starts a second, conflicting session only
/// if it lifts its wait first: when that start does not reach it within a
/// day of its sighting, as its clock reads it in either direction (so also
/// after a clock step of a day), the sighting possibly made early from a
/// version-3 bundle a relay served before the contact updated. After it the usual
/// rule applies again: the flags are cleared once a session the contact
/// holds exists, or once the wait has expired.
///
/// Returned as writes that commit only if the record is still what was
/// read here (or still absent: a contact without a chat record gets one).
/// A record that cannot be read or decoded is left as it is: every reader
/// refuses it anyway (`corrupt("meta")`). The name, the history counters
/// and every other field stay.
pub(crate) fn switch_meta_writes(
    store: &core_storage::EncryptedStore,
    our: &[u8; 32],
    peers: &[[u8; 32]],
) -> Result<Vec<SideWrite>, CoreError> {
    let mut out = Vec::new();
    for peer in peers {
        let key = meta_key(peer);
        let old = match store.get(&key) {
            Ok(bytes) => Some(bytes),
            Err(StorageError::NotFound) => None,
            Err(StorageError::Decryption) => continue,
            Err(e) => return Err(e.into()),
        };
        let mut meta = match &old {
            Some(bytes) => match Meta::decode(bytes) {
                Ok(meta) => meta,
                Err(_) => continue,
            },
            None => Meta::default(),
        };
        let first = if our > peer {
            FLAG_RESTART
        } else {
            FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT
        };
        meta.flags = (meta.flags & !SESSION_FLAGS) | first;
        meta.note.clear();
        let new = Zeroizing::new(meta.encode());
        let write = match old {
            Some(bytes) if bytes == *new => continue,
            Some(bytes) => SideWrite::replace(key, Zeroizing::new(bytes), new),
            None => SideWrite::insert(key, new),
        };
        out.push(write.map_err(|_| CoreError::Storage {
            msg: "chat meta key is reserved".into(),
        })?);
    }
    Ok(out)
}

/// Sets the note for `peer`; cleared where every note is.
pub(super) fn set_note(messenger: &NetworkMessenger, peer: &[u8; 32], note: &str) -> Result<(), CoreError> {
    messenger.update_meta(peer, |m| m.note = note.into())
}

/// Whether `flag` is set for `peer`.
pub(super) fn has_flag(messenger: &NetworkMessenger, peer: &[u8; 32], flag: u8) -> Result<bool, CoreError> {
    Ok(messenger.meta(peer)?.flags & flag != 0)
}

pub(super) const CONFLICT: u8 = FLAG_CONFLICT;

#[uniffi::export]
impl NetworkMessenger {
    /// Pins `card` (as `ArciumCore::add_contact`, with the same refusal of a
    /// changed identity) and names the contact. Adding the same card again
    /// renames it. Returns the contact's X25519 identity key.
    pub fn add_named_contact(&self, card: Vec<u8>, name: String) -> Result<Vec<u8>, CoreError> {
        let name = checked_name(name)?;
        let peer = self.core.add_contact(card)?;
        let key = peer_key(&peer)?;
        self.update_meta(&key, |m| m.name = name)?;
        Ok(peer)
    }

    pub fn rename_contact(&self, peer: Vec<u8>, name: String) -> Result<(), CoreError> {
        let name = checked_name(name)?;
        let peer = peer_key(&peer)?;
        self.require_contact(&peer)?;
        self.update_known_meta(&peer, |m| m.name = name)
    }

    /// Every contact with its conversation state, most recent first. Local
    /// only: nothing is sent or fetched.
    pub fn conversations(&self) -> Result<Vec<Conversation>, CoreError> {
        let mut out = Vec::new();
        for peer in self.core.contacts()? {
            out.push(self.conversation(peer)?);
        }
        out.sort_by(|a, b| {
            let at = |c: &Conversation| c.last.as_ref().map_or(0, |e| e.timestamp_ms);
            at(b).cmp(&at(a)).then_with(|| a.name.cmp(&b.name))
        });
        Ok(out)
    }

    pub fn conversation(&self, peer: Vec<u8>) -> Result<Conversation, CoreError> {
        let key = peer_key(&peer)?;
        let card = self.require_contact(&key)?;
        let meta = self.meta(&key)?;
        let unread = self.unread(&key, &meta)?;
        let last = self.newest_before(&key, meta.last_seq, 1)?.pop().map(|e| e.public());
        Ok(Conversation {
            peer,
            name: meta.name.clone(),
            fingerprint: contact_card_fingerprint(card.encode())?,
            session: self.session_state(&key, &meta)?,
            identity_mismatch: meta.flags & FLAG_IDENTITY_MISMATCH != 0,
            handshake_refused: meta.flags & FLAG_HANDSHAKE_REFUSED != 0,
            peer_reset: meta.flags & FLAG_PEER_RESET != 0,
            note: meta.note.clone(),
            unread,
            last,
            seen_seq: meta.seen_seq,
        })
    }

    /// The conversation with `peer`, oldest first. Brings the history up to
    /// date with the local stores first (received texts, receipts, queued
    /// texts a session now exists for); nothing is sent or fetched.
    pub fn chat_entries(&self, peer: Vec<u8>) -> Result<Vec<ChatEntry>, CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        self.require_contact(&key)?;
        self.refresh(&key)?;
        Ok(self.entries(&key)?.iter().map(Entry::public).collect())
    }

    /// A page of the conversation with `peer`, oldest first: the `limit`
    /// (1 to 200) entries just before `before_seq`, or the newest `limit`
    /// entries when `before_seq` is `None`. Pass the first returned entry's
    /// `seq` as `before_seq` for the page before it; an empty page means the
    /// beginning was reached. Brings the history up to date first, as
    /// [`chat_entries`](Self::chat_entries) does. Reads only the page (and,
    /// in a damaged store, the missing numbers it steps over).
    pub fn chat_entries_page(
        &self,
        peer: Vec<u8>,
        before_seq: Option<u64>,
        limit: u32,
    ) -> Result<Vec<ChatEntry>, CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        self.require_contact(&key)?;
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(invalid("page limit must be 1 to 200"));
        }
        self.refresh(&key)?;
        let last = self.meta(&key)?.last_seq;
        let end = match before_seq {
            Some(before) => before.saturating_sub(1).min(last),
            None => last,
        };
        Ok(self
            .newest_before(&key, end, limit as usize)?
            .iter()
            .map(Entry::public)
            .collect())
    }

    /// Records the text `text` for `peer` under the application's id for it
    /// (1 to 63 bytes, unique per logical message) and, if a session exists,
    /// commits it to the outbox. Calling again with the same id returns the
    /// entry as it stands and never records or encrypts it a second time, so
    /// after an error the caller repeats the call with the same id.
    /// `sync_conversations` starts a session if none exists, and transmits.
    /// An id `send_text` used for this peer is refused (see `send_text`).
    ///
    /// Once the text is recorded, the entry is returned even if the refresh
    /// after it fails, for instance in the commit to the outbox, which
    /// leaves it `Queued` until a later refresh commits it. (Returning that
    /// error made an application show a recorded text as not saved, and a
    /// text edited and sent again went out as well as the first.)
    /// `RepeatableOutcomeUnknown` means the text may have been recorded: the
    /// commit that records it failed (it may have taken effect all the same),
    /// or the entry could not be read back after it. Any other error means
    /// this call did not record the text. In every case the same call with
    /// the same id reports what is stored.
    pub fn chat_send(
        &self,
        peer: Vec<u8>,
        app_id: Vec<u8>,
        text: String,
    ) -> Result<ChatEntry, CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        let maybe_recorded = || CoreError::RepeatableOutcomeUnknown {
            session_id: handle_of(&key),
        };
        self.require_contact(&key)?;
        if app_id.is_empty() || app_id.len() > 63 {
            return Err(invalid("app id must be 1 to 63 bytes"));
        }
        let text = Zeroizing::new(text.into_bytes());
        if text.is_empty() || text.len() > MAX_TEXT_LEN {
            return Err(invalid("text must be 1 to 16384 bytes"));
        }
        // A text committed under this app id without a chat entry came from
        // `send_text` (one from before the claim record existed has no claim);
        // any later one is preceded by its claim, checked below.
        let sent_raw = self
            .core
            .prior_send(&key, &client_id::text(&app_id))?
            .is_some();
        #[cfg(test)]
        test_hooks::chat_send_before_record();
        let seq = {
            let mut store = self.core.store.lock().map_err(|_| poisoned())?;
            let tx = store.transaction()?;
            if !pinned_in(&tx, &key)? {
                return Err(CoreError::UnknownContact);
            }
            match get_opt(tx.get(&out_key(&key, &app_id)))? {
                Some(seq) => decode_seq(&seq)?,
                None if sent_raw || get_opt(tx.get(&raw_claim_key(&key, &app_id)))?.is_some() => {
                    return Err(invalid("app id already used by send_text"));
                }
                None => {
                    let mut meta = match get_opt(tx.get(&meta_key(&key)))? {
                        Some(m) => Meta::decode(&m)?,
                        None => Meta::default(),
                    };
                    meta.last_seq += 1;
                    // The user writes again: the notice of a restart by the
                    // contact has been seen.
                    meta.flags &= !FLAG_PEER_RESET;
                    let seq = meta.last_seq;
                    let entry = Entry {
                        seq,
                        outgoing: true,
                        state: ChatEntryState::Queued,
                        at_ms: now_ms(),
                        app_id: app_id.clone(),
                        message_id: Vec::new(),
                        text,
                    };
                    tx.put(&entry_key(&key, seq), &entry.encode())?;
                    tx.put(&out_key(&key, &app_id), &seq.to_be_bytes())?;
                    tx.put(&meta_key(&key), &meta.encode())?;
                    // Not built yet: the build reads this entry with the rest.
                    if let Some(open) = get_opt(tx.get(&open_key(&key)))? {
                        let mut open = OpenSeqs::decode(&open)?;
                        open.insert(seq);
                        tx.put(&open_key(&key), &open.encode())?;
                    }
                    // A failed `COMMIT` may have taken effect
                    // (`StoreTransaction::commit`).
                    tx.commit().map_err(|_| maybe_recorded())?;
                    crash_point("chat_after_queue");
                    #[cfg(test)]
                    test_hooks::chat_send_after_queue();
                    seq
                }
            }
        };
        // Recorded, so no error from here on may read as "not recorded". An
        // error of this refresh is not returned: the entry stays as far as
        // the refresh got (`Queued` if not committed), and the next refresh,
        // in `chat_entries` or in a round, recovers the session if need be
        // and goes on from there.
        let _ = self.refresh(&key);
        self.entry(&key, seq)
            .map(|e| e.public())
            .map_err(|_| maybe_recorded())
    }

    /// Records that the user has seen everything in the conversation so far.
    pub fn mark_seen(&self, peer: Vec<u8>) -> Result<(), CoreError> {
        let key = peer_key(&peer)?;
        self.require_contact(&key)?;
        self.update_meta(&key, |m| m.seen_seq = m.last_seq)
    }

    /// Gives up on the outgoing text `app_id` before the peer's receipt
    /// arrived (R-15): it is never sent again, and the entry reads
    /// `Cancelled`. Nothing is claimed about the peer: a copy the relay
    /// already accepted may still reach it and be accepted there. If the
    /// peer's receipt is already here, the entry reads `Delivered` instead.
    /// A text already `Delivered`, `NotDelivered` or `Cancelled` is returned
    /// as it stands (a `Cancelled` one is upgraded if its receipt is found);
    /// repeating the call is harmless.
    ///
    /// The entry is marked first, in its own transaction, and the committed
    /// message (if any) is abandoned after that, so a `refresh` never reads
    /// the abandonment as `NotDelivered`. From the mark on, `publish_pending`
    /// never sends the text: it abandons it instead (`given_up_text`), which
    /// also covers a crash before this call abandons it, and a text another
    /// thread commits after the mark. A round already past that check may
    /// still send it once; the Android app runs this on its sync thread,
    /// between rounds. An error after the mark leaves the entry `Cancelled`
    /// and the text unsent; calling again completes the rest.
    ///
    /// `UnknownContact` if the contact is not (or no longer) pinned; an
    /// `InvalidArgument` if the history has no outgoing text with this id.
    pub fn cancel_text(&self, peer: Vec<u8>, app_id: Vec<u8>) -> Result<ChatEntry, CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        self.require_contact(&key)?;
        let client = client_id::text(&app_id);
        // A receipt already here makes it Delivered, not Cancelled. (One
        // that lands after this read is caught after the mark, below.)
        let before = self.core.prior_send(&key, &client)?;
        let seq = {
            let mut store = self.core.store.lock().map_err(|_| poisoned())?;
            let tx = store.transaction()?;
            if !pinned_in(&tx, &key)? {
                return Err(CoreError::UnknownContact);
            }
            let Some(seq) = get_opt(tx.get(&out_key(&key, &app_id)))? else {
                return Err(invalid("no outgoing text with this app id"));
            };
            let seq = decode_seq(&seq)?;
            let state = match before {
                Some(SendResult::AlreadyAcknowledged { .. }) => ChatEntryState::Delivered,
                _ => ChatEntryState::Cancelled,
            };
            let id = match &before {
                Some(SendResult::AlreadyAcknowledged { message_id }) => Some(message_id.as_slice()),
                _ => None,
            };
            if advance_in(&tx, &key, seq, state, id)? {
                tx.commit()?;
                crash_point("cancel_after_mark");
            }
            seq
        };
        if self.entry(&key, seq)?.state != ChatEntryState::Cancelled {
            return Ok(self.entry(&key, seq)?.public());
        }
        let mut now = self.core.prior_send(&key, &client)?;
        if let Some(SendResult::AlreadyPending { message }) = now {
            // By the handle alone: under another contact's session the core
            // finds no such message, and nothing is given up.
            self.core.abandon_outgoing(handle_of(&key), message.message_id)?;
            crash_point("cancel_after_abandon");
            now = self.core.prior_send(&key, &client)?;
        }
        // A receipt that won the race with the mark: the record says
        // acknowledged for this entry's message (or, for a text a crash left
        // `Queued` after committing it, for the message its id committed).
        if let Some(SendResult::AlreadyAcknowledged { message_id }) = now {
            let entry = self.entry(&key, seq)?;
            if entry.message_id.is_empty() || entry.message_id == message_id {
                self.advance(&key, seq, ChatEntryState::Delivered, Some(&message_id))?;
            }
        }
        Ok(self.entry(&key, seq)?.public())
    }

    /// Resolves a session conflict (both devices started a session with each
    /// other) on the one device allowed to: the one whose identity key is
    /// the greater. The conflict was recorded when the peer's first message
    /// under its own handshake authenticated here: the peer started a
    /// session of its own (or that message was replayed from one it has
    /// since given up, docs/NET-MESSAGING.md section 8). It marks the texts
    /// it committed to its own session
    /// `NotDelivered` (the peer dropped that session's messages and never
    /// accepts it), abandons them, removes that session, and waits for the
    /// peer's, which the peer keeps retransmitting. Texts not yet committed
    /// when the session is removed stay queued and go out in the peer's
    /// session; a text the history commits to our session before that (also
    /// one sent while this runs) is abandoned with it and ends `NotDelivered`.
    /// Before the session goes, a withdrawal of its handshake is recorded
    /// for the contact (D1, [`withdrawal_key`]): the contact may have given
    /// its own session up and accepted ours, and would otherwise wait on a
    /// session this device no longer has. Rounds send the notice while this
    /// device waits for the contact's session.
    /// Every step repeats safely after a crash; calling it again completes it.
    pub fn resolve_session_conflict(&self, peer: Vec<u8>) -> Result<(), CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        self.require_contact(&key)?;
        let meta = self.meta(&key)?;
        if meta.flags & FLAG_CONFLICT == 0 {
            return Err(invalid("no session conflict with this contact"));
        }
        if self.core.our_identity_pk()? <= key {
            return Err(invalid("the contact's device resolves this conflict"));
        }
        let handle = handle_of(&key);
        if self.has_session_with(&key)? {
            if self.confirmed(handle)? {
                // The peer accepted this session after all: nothing to do.
                return self.update_known_meta(&key, |m| m.flags &= !FLAG_CONFLICT);
            }
            // The handshake is removed with the session, so the withdrawal
            // naming it is recorded first, with the wait, in one transaction.
            let withdrawn = self
                .core
                .initiator_handshake(handle)?
                .map(|hs| crate::handshake_identity(&hs));
            // This wait never expires: it is not the switch's.
            self.write_known_meta_and(
                &key,
                |m| m.flags = (m.flags | FLAG_ACCEPT_ONLY) & !FLAG_SWITCH_WAIT,
                withdrawn.as_ref().map(|id| (withdrawal_key(&key), &id[..])),
            )?;
            crash_point("resolve_after_withdrawal");
            self.retire_unconfirmed_session(&key, "resolve")?;
        }
        self.update_known_meta(&key, |m| {
            m.flags = (m.flags | FLAG_ACCEPT_ONLY) & !(FLAG_CONFLICT | FLAG_SWITCH_WAIT);
            m.note.clear();
        })
    }

    /// Starts the secure session with `peer` again, on the user's request
    /// (option B; `docs/NET-MESSAGING.md` section 10, "Reset"). The session
    /// this device holds with the contact, in any state but a conflict
    /// (`resolve_session_conflict` is for that), is given up: texts committed
    /// to it are marked `NotDelivered` and abandoned, and it is removed; a
    /// handshake the contact sent beside it is kept. The next round
    /// (`sync_conversations`), or a later one if the room for answers to the
    /// contact does not allow a start yet (`room_to_start`), starts a new session from the contact's current
    /// bundle, also with no text queued. The contact replaces its own copy of
    /// the old session once this device's first message under the new one
    /// authenticates there, which it accepts at most once in ten minutes
    /// (`RESTART_INTERVAL`). Until then texts sent here go out on the new
    /// session and wait for it, and what the contact sends under the old
    /// session cannot be read here: the contact's texts read `NotDelivered`
    /// there once it replaces the session. Texts marked `NotDelivered` are
    /// not sent again (the user can send them again). A commit on the
    /// session whose outcome is unknown is settled first, as a round does,
    /// and a text `chat_send` commits on another thread while the session
    /// is given up is given up with it. A session whose record cannot be
    /// read is refused (`InvalidSession`), with nothing changed: delete the
    /// contact instead. The contact's device must run a build with option
    /// B; until it does, the restart waits, and once it does the restart is
    /// refused once and made again, so texts written meanwhile read
    /// `NotDelivered` (`docs/NET-MESSAGING.md` section 10, "Reset"). Every step repeats safely after a crash. A
    /// process death part way is completed by calling it again, and by the
    /// next round if it left an unconfirmed session without its first
    /// message (`reset_was_cut_off`), also when a conflict was recorded
    /// since; otherwise not by itself. A round that runs before that sends none of the texts
    /// already marked: it abandons them (`given_up_text`; R-55). Works
    /// without a connection.
    pub fn reset_session(&self, peer: Vec<u8>) -> Result<(), CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        self.require_contact(&key)?;
        if self.meta(&key)?.flags & FLAG_CONFLICT != 0 && !self.reset_was_cut_off(&key)? {
            return Err(invalid("resolve the session conflict instead"));
        }
        self.give_up_and_restart(&key)
    }

    /// Deletes the contact `peer` and everything this device keeps for it,
    /// in one store transaction: the pinned card, its name and flags, the
    /// whole conversation history, the session in whatever state it is
    /// (established, unconfirmed, in conflict, unreadable or absent), both
    /// handshakes, the pending outgoing texts (marked abandoned, so never
    /// shown or counted as delivered) and the incoming messages not yet
    /// taken into the history. The records that detect repeats (`seen:`,
    /// `sendid:`) stay: nothing already received becomes new, and no logical
    /// id is encrypted twice (`Messenger::forget_peer`).
    ///
    /// Texts not yet delivered are lost. The peer is told nothing and keeps
    /// its session; if the contact is added again and a text is sent, the
    /// new session replaces the peer's as after a reset (option B). To start
    /// a new session with a contact who stays, use `reset_session`.
    ///
    /// The contact need not be pinned: deleting again removes whatever is
    /// left. If the contact's session handle is registered to another
    /// identity (two keys can share a handle: `handle_of`), what is stored
    /// under the handle is that other contact's session and stays, and
    /// everything of this contact goes all the same.
    ///
    /// A chat record is written only in a transaction that finds the card
    /// still pinned, so no call that read the contact before the delete
    /// writes its history, flags or indexes after it. A `sync_conversations`
    /// round in flight can still act on the durable layer for the contact
    /// after it (the core's session calls refuse a contact no longer
    /// pinned, but not every call checks the card); so do not run the two
    /// concurrently. The Android app runs both on its one sync thread.
    pub fn delete_contact(&self, peer: Vec<u8>) -> Result<(), CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        let handle = handle_of(&key);
        // Forgetting is refused while a commit on the handle has an unknown
        // outcome; establish what the store holds first, as a round does.
        self.core.recover_if_unresolved(handle)?;
        let shared = {
            let (mut store, mut messenger) = self.core.lock()?;
            // Whether another contact's session holds the handle: read under
            // the lock the delete is made under. A handle record that cannot
            // be read names nobody and goes with the contact, as in
            // `forget_peer`: it fails every round, and this is the way out.
            let shared = match messenger.peer_of(&store, handle) {
                Ok(owner) => owner.is_some_and(|owner| owner != key),
                Err(MessagingError::InvalidRecord(_) | MessagingError::Store(StorageError::Decryption)) => false,
                Err(e) => return Err(CoreError::messaging(handle, e)),
            };
            let mut also = vec![
                contact_key(&key),
                meta_key(&key),
                open_key(&key),
                accepted_handshake_key(&key),
                crate::failed_first::failed_first_key(&key),
                switch_seen_key(&key),
                withdrawal_key(&key),
                crate::version_floor::version_floor_key(&key),
            ];
            // Keyed by the handle: that session's, if it is another's.
            if !shared {
                also.push(crate::network::far_wait_key(handle));
            }
            also.extend(store.list_keys_with_prefix(&entry_namespace(&key))?);
            // Each index key with an empty last part is this contact's prefix
            // in a namespace shared by all contacts.
            for prefix in [out_key(&key, &[]), raw_claim_key(&key, &[]), in_key(&key, &[])] {
                let namespace = &prefix[..=prefix.find(':').expect("a namespaced key")];
                also.extend(
                    store
                        .list_keys_with_prefix(namespace)?
                        .into_iter()
                        .filter(|k| k.starts_with(&prefix)),
                );
            }
            messenger
                .forget_peer(&mut store, handle, &key, &also)
                .map_err(|e| CoreError::messaging(handle, e))?;
            shared
        };
        // In-memory state kept per contact. `last_sent` is keyed by message
        // id: its entries for this contact are never consulted again, and
        // the next round drops them (`prune_sent`).
        self.refused.lock().expect("refused").remove(&key);
        self.restarts.lock().expect("restarts").remove(&key);
        // A new session with this contact has the same handle; its stored
        // waits went with the rest. (Not those of another contact's session
        // under the handle.)
        if !shared {
            self.far_waits_deleted(handle);
            self.forget_forgotten_notes(handle);
        }
        let mut refusals = self.refusals.lock().expect("refusals");
        refusals.queued.retain(|(to, _, _)| *to != key);
        refusals.last_to.remove(&key);
        Ok(())
    }

    /// One round for every conversation: records what the local stores hold,
    /// runs `sync`, starts a session for each contact with queued texts and
    /// none yet (after the fetch, so a waiting handshake from the contact is
    /// accepted instead), and commits queued texts. If its pass over the
    /// contacts started a session, or a text was committed after that pass,
    /// a second `sync` sends what is committed; otherwise a text committed
    /// during that pass (for a session the first `sync` accepted) waits for
    /// the next round. Failures are
    /// listed in the report; nothing local is lost.
    ///
    /// The round as a whole has one round budget (`ROUND_BUDGET`, tracker
    /// R-67): that of its first `sync`, counted from when that `sync`'s
    /// connection is open (so Tor's first start does not use it up), or
    /// from the round's start if it opened none. After the first `sync`,
    /// the budget is checked before every relay request the round would
    /// start for a contact (a session's start, the switch wait's bundle
    /// fetch) and before the second `sync`, whose own budget ends with the
    /// round's. Once it has passed, no such request starts: the contacts not
    /// reached keep their queued texts and are tried again in a later round
    /// whose first `sync` leaves budget, texts committed in this round are
    /// sent by a later round's `sync`, and the report carries the budget
    /// line once. The work on local state goes on for every contact. A
    /// start that a refusal causes inside a `sync` (`restart_after_refusal`)
    /// is checked against that `sync`'s budget, and left to a later round
    /// once it has passed. No start is made without room for it either
    /// (`room_to_start`; tracker R-98).
    pub fn sync_conversations(&self) -> SyncReport {
        let mut report = SyncReport::default();
        if let Err(e) = self.sync_conversations_round(&mut report) {
            report.failed(&e);
        }
        report
    }
}

fn poisoned() -> CoreError {
    CoreError::Storage {
        msg: "mutex poisoned".into(),
    }
}

fn checked_name(name: String) -> Result<String, CoreError> {
    let name = name.trim().to_string();
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(invalid("contact name must be 1 to 128 bytes"));
    }
    Ok(name)
}

fn decode_seq(bytes: &[u8]) -> Result<u64, CoreError> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| corrupt("index"))?,
    ))
}

fn merge(into: &mut SyncReport, r: SyncReport) {
    into.published += r.published;
    into.fetched += r.fetched;
    into.accepted += r.accepted;
    into.duplicates += r.duplicates;
    into.sessions_accepted += r.sessions_accepted;
    into.delivered += r.delivered;
    into.dropped += r.dropped;
    into.deferred += r.deferred;
    into.errors.extend(r.errors);
    // The first failure's kind, as the lines above keep their order.
    into.relay_failure = into.relay_failure.or(r.relay_failure);
}

impl NetworkMessenger {
    /// Whether giving up our own session with `peer` was cut off by a
    /// process death after its first message left the outbox: the session is
    /// unconfirmed and its OPEN is abandoned. A session is committed with its
    /// OPEN (`start_session`), the only message the contact makes it from. So
    /// the contact either never holds this session, and a conflict its device
    /// resolves would leave it waiting for good, or already accepted it before the death,
    /// and gets the restart its owner asked for. False while a conflict
    /// resolution holds the session: calling that again completes it. The
    /// resolution records its wait before it abandons anything, so the flags
    /// are read after the OPEN's record: one running on another thread is
    /// then never taken for a reset.
    fn reset_was_cut_off(&self, peer: &[u8; 32]) -> Result<bool, CoreError> {
        let handle = handle_of(peer);
        if !self.has_session_with(peer)? || self.confirmed(handle)? {
            return Ok(false);
        }
        let Some(handshake) = self.core.initiator_handshake(handle)? else {
            return Ok(false);
        };
        #[cfg(test)]
        test_hooks::before_open_read();
        if !matches!(
            self.core.prior_send(peer, &client_id::open(&handshake))?,
            Some(SendResult::Abandoned { .. })
        ) {
            return Ok(false);
        }
        Ok(self.meta(peer)?.flags & (FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT) != FLAG_ACCEPT_ONLY)
    }

    /// The body of `reset_session`, for a contact it may act on.
    fn give_up_and_restart(&self, key: &[u8; 32]) -> Result<(), CoreError> {
        let handle = handle_of(key);
        // The removal is refused while a commit has an unknown outcome.
        self.core.recover_if_unresolved(handle)?;
        if self.has_session_with(key)? {
            // A session record that cannot be read is refused by the
            // removal; refuse it here, before any text is given up.
            self.confirmed(handle)?;
            // The request to start again is written with the removal, so
            // a crash cannot leave the session gone and nothing started. A
            // text committed after the abandon pass makes the removal fail;
            // one more pass gives it up too.
            match self.retire_session_texts(key, "reset", Retire::Any, Some(&restart_requested)) {
                Err(CoreError::PendingOutgoing { .. }) => {
                    self.retire_session_texts(key, "reset", Retire::Any, Some(&restart_requested))?
                }
                other => other?,
            }
        }
        crash_point("reset_after_retire");
        // With no session there was nothing to remove: only the request.
        self.update_known_meta(key, restart_requested)?;
        self.forget_switch_seen(key)
    }

    fn sync_conversations_round(&self, report: &mut SyncReport) -> Result<(), CoreError> {
        self.core.require_switched()?;
        let start = Instant::now();
        let peers: Vec<[u8; 32]> = self
            .core
            .contacts()?
            .iter()
            .map(|p| peer_key(p))
            .collect::<Result<_, _>>()?;
        for peer in &peers {
            // Before `refresh` commits a queued text to a session that no
            // longer can be accepted. An error is reported and stops nothing:
            // one contact's damaged record must not stop the others.
            let completed = match self.reset_was_cut_off(peer) {
                Ok(true) => self.give_up_and_restart(peer),
                other => other.map(drop),
            };
            if let Err(e) = completed {
                report.failed(&e);
            }
            self.refresh(peer)?;
        }
        let (first, opened) = self.sync_until(None);
        merge(report, first);
        // The round's budget (tracker R-67): the first `sync`'s, or, if it
        // opened no connection, the round budget from the round's start. It
        // bounds the relay requests started for contacts below and the
        // second `sync`.
        let budget = Budget::until(opened.unwrap_or(start + self.limits().round_budget));

        let mut started = false;
        let owed = self.withdrawal_peers()?;
        for peer in &peers {
            let refresh = self.refresh(peer)?;
            let handle = handle_of(peer);
            if self.has_session_with(peer)? {
                // A session the peer has authenticated a message on (the
                // peer's, accepted here, or ours, confirmed by the peer) ends a
                // conflict, the wait for it and a requested start. Our own
                // unconfirmed one does not: `resolve_session_conflict` may be
                // removing it, and the contact may still refuse it.
                // One read of the session: whether the peer holds it, and
                // whether its rekey is overdue (design section 8.5), which
                // is the one note a session can have; any other note was
                // about a session that could not be started.
                let status = self.core.rekey_status(handle, self.this_second())?;
                let peers_session = status.has_received;
                // The note, by two rules. By the count: overdue now, or as
                // this round made the offer again; then it stays until an
                // answer is accepted or the session goes. (It stays past the
                // third offer only: at the third, a note there is one the
                // second rule set.)
                let seen = self.overdue_seen.lock().expect("overdue_seen").remove(&handle);
                let past = status.offered_past_overdue;
                // By the clock: an offer is due and was not made, as in
                // rounds that break, or never read the mailbox to its end.
                // Only while it holds, and set only in a round that read
                // something new, from any contact: a phone without a network,
                // or whose relay fails, makes no offer either, and a reset
                // would not help.
                let reading = report.accepted > 0;
                let mut waited = false;
                self.update_meta(peer, |m| {
                    m.flags &= !(FLAG_IDENTITY_MISMATCH | FLAG_HANDSHAKE_REFUSED);
                    if peers_session {
                        waited = m.flags & FLAG_SWITCH_WAIT != 0;
                        m.flags &= !(FLAG_CONFLICT | FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT | FLAG_RESTART);
                    }
                    let shown = m.note == NOTE_REKEY_OVERDUE;
                    let by_count = status.overdue || (past && (seen || shown));
                    let by_clock = status.stalled && (reading || shown);
                    let note = if by_count || by_clock { NOTE_REKEY_OVERDUE } else { "" };
                    if m.note != note {
                        m.note = note.into();
                    }
                })?;
                if waited {
                    self.forget_switch_seen(peer)?;
                }
                // The contact holds this session: the withdrawal of D1 is
                // no longer owed.
                if peers_session && owed.contains(peer) {
                    self.forget_withdrawal(peer)?;
                }
                continue;
            }
            let mut flags = self.meta(peer)?.flags;
            // The wait the switch to version 3 left, with a text queued:
            // it expires a day after this device first saw the contact
            // updated (Р73 а); from then on the usual rule applies,
            // in this round. With no text nothing is fetched or recorded.
            if flags & FLAG_SWITCH_WAIT != 0 && refresh.waiting > 0 && self.switch_wait_over(peer, &budget, report)? {
                #[cfg(test)]
                test_hooks::before_wait_lift();
                // Read again inside the write: a reset or a conflict
                // resolution may have changed the flags since.
                self.update_meta(peer, |m| {
                    if m.flags & FLAG_SWITCH_WAIT != 0 {
                        m.flags &= !(FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT);
                    }
                })?;
                self.forget_switch_seen(peer)?;
                flags = self.meta(peer)?.flags;
            }
            if (refresh.waiting == 0 && flags & FLAG_RESTART == 0) || flags & FLAG_ACCEPT_ONLY != 0 {
                continue;
            }
            // Without room for it (`room_to_start`; tracker R-98), the start
            // waits for a round that finds some: queued texts stay queued.
            // Past the round's budget, it waits for the next round.
            if !self.room_to_start(peer) || !budget.left() {
                continue;
            }
            match self.start_session(peer.to_vec()) {
                Ok(()) => {
                    self.spend_room_to_start(peer);
                    started = true;
                    #[cfg(test)]
                    test_hooks::after_start();
                    // `FLAG_RESTART` stays until the contact holds the
                    // session (above).
                    self.update_meta(peer, |m| {
                        m.flags &= !FLAG_IDENTITY_MISMATCH;
                        m.note.clear();
                    })?;
                }
                Err(CoreError::PeerBundleUnavailable) => self.update_meta(peer, |m| {
                    m.note = "the contact's keys are not on the relay yet: \
                              they have to open the app while connected"
                        .into();
                })?,
                Err(CoreError::UnsupportedProtocolVersion { version, .. }) => {
                    set_note(self, peer, version_note(self.core.versions().own, version, false))?
                }
                Err(CoreError::BelowVersionFloor { floor, .. }) => {
                    set_note(self, peer, floor_note(self.core.versions(), floor))?
                }
                Err(CoreError::PeerIdentityMismatch) => {
                    self.update_meta(peer, |m| m.flags |= FLAG_IDENTITY_MISMATCH)?
                }
                // Raced with an accepted handshake: the session exists.
                Err(CoreError::SessionAlreadyExists { .. }) => {}
                Err(e) => report.failed(&e),
            }
        }

        let mut committed = 0;
        for peer in &peers {
            committed += self.refresh(peer)?.committed;
        }
        // Past the round's budget, the next round's first `sync` sends what
        // was committed here.
        if (started || committed > 0) && budget.left() {
            merge(report, self.sync_until(Some(budget.deadline)).0);
            for peer in &peers {
                self.refresh(peer)?;
                self.drop_ended_rekey_note(peer)?;
            }
        }
        if budget.cut.get() && !report.errors.iter().any(|e| e == BUDGET_EXHAUSTED) {
            report.errors.push(BUDGET_EXHAUSTED.into());
        }
        Ok(())
    }

    /// Clears the note of an overdue rekey with `peer` if neither of its
    /// rules holds any more: this round's second `sync`, after the notes were
    /// set, may have read the answer. (A note set by the clock goes as the
    /// offer due is made, `rekey_session`.)
    fn drop_ended_rekey_note(&self, peer: &[u8; 32]) -> Result<(), CoreError> {
        if self.meta(peer)?.note != NOTE_REKEY_OVERDUE || !self.has_session_with(peer)? {
            return Ok(());
        }
        let status = self.core.rekey_status(handle_of(peer), self.this_second())?;
        if status.overdue || status.offered_past_overdue || status.stalled {
            return Ok(());
        }
        self.drop_rekey_note(peer)
    }

    /// Clears the note of an overdue rekey with `peer`, if it shows. Whether
    /// it may go is the caller's to know.
    pub(super) fn drop_rekey_note(&self, peer: &[u8; 32]) -> Result<(), CoreError> {
        if self.meta(peer)?.note != NOTE_REKEY_OVERDUE {
            return Ok(());
        }
        self.update_meta(peer, |m| {
            if m.note == NOTE_REKEY_OVERDUE {
                m.note.clear();
            }
        })
    }

    /// Gives up our own unconfirmed session with `peer`: marks the texts
    /// committed to it `NotDelivered`, abandons them and removes the
    /// session (S2-B2 section 6a: nothing was received on it). Marked before
    /// anything leaves the outbox: a text committed after the marking pass
    /// is abandoned unmarked, and `refresh` then reads the abandonment from
    /// its send record, never a receipt. Every step repeats safely after a
    /// crash. `stage` names its crash points (`{stage}_after_mark`,
    /// `{stage}_after_abandon`).
    fn retire_unconfirmed_session(&self, peer: &[u8; 32], stage: &str) -> Result<(), CoreError> {
        self.retire_session_texts(peer, stage, Retire::Unconfirmed, None)
    }

    /// The contact restarted the session (option B): its first message under
    /// the handshake recorded beside our established session authenticated
    /// there (`NetworkMessenger::take_message`). Gives our session up as
    /// `reset_session` does: texts committed to it `NotDelivered`, abandoned,
    /// the session removed, the recorded handshake kept; and records for the
    /// user that the contact restarted it, in the transaction that removes
    /// the session. The caller then reads the message again, as the first
    /// one of that handshake, which creates the new session. Every step
    /// repeats safely after a crash: the message stays on the relay until it
    /// is accepted, and the contact retransmits it until our receipt.
    pub(super) fn accept_restart(&self, peer: &[u8; 32], handle: u64) -> Result<(), CoreError> {
        debug_assert_eq!(handle, handle_of(peer));
        let note = |m: &mut Meta| m.flags = (m.flags | FLAG_PEER_RESET) & !FLAG_RESTART;
        self.retire_session_texts(peer, "restart", Retire::Any, Some(&note))
    }

    /// The contact withdrew the handshake our responder session came from
    /// (D1, `NetworkMessenger::take_withdrawal`): it resolved a conflict and
    /// no longer holds that session, so nothing sent on it can be read
    /// there. Gives our session up as `reset_session` does, with the request
    /// to start again written in the transaction that removes it (texts
    /// committed to it `NotDelivered`, abandoned, the session removed, a
    /// handshake recorded beside it kept), and records for the user that the
    /// session was started again from the contact's side (the banner of
    /// `FLAG_PEER_RESET`). The conversation pass of `sync_conversations`,
    /// after the fetch, then starts a new session, as after a reset (once
    /// `room_to_start` allows it); the
    /// contact waits for one and accepts it. Every
    /// step repeats safely after a crash: the notice stays on the relay
    /// until it is processed, and once the session is gone it finds nothing
    /// to act on; the contact resends it while it waits for our session.
    pub(super) fn accept_withdrawal(&self, peer: &[u8; 32], handle: u64) -> Result<(), CoreError> {
        debug_assert_eq!(handle, handle_of(peer));
        let note = |m: &mut Meta| {
            restart_requested(m);
            m.flags |= FLAG_PEER_RESET;
        };
        self.retire_session_texts(peer, "withdrawn", Retire::Any, Some(&note))?;
        crash_point("withdrawn_after_retire");
        Ok(())
    }

    /// Gives up our session with `peer` (`retire_unconfirmed_session`,
    /// `reset_session`, `accept_restart`): marks the texts committed to it
    /// `NotDelivered`, abandons them and removes the session, only an
    /// unconfirmed one with [`Retire::Unconfirmed`] (S2-B2 section 6a), any
    /// with [`Retire::Any`], which keeps a handshake recorded beside it.
    /// With `Retire::Any`, `note` changes the contact's meta in the
    /// transaction that removes the session, so the change and the removal
    /// happen together or not at all. A process death between the marks
    /// and the abandoning leaves the marked texts in the outbox of a
    /// session still held; `publish_pending` abandons them instead of
    /// sending them (`given_up_text`; R-55).
    fn retire_session_texts(
        &self,
        peer: &[u8; 32],
        stage: &str,
        retire: Retire,
        note: Option<&dyn Fn(&mut Meta)>,
    ) -> Result<(), CoreError> {
        // Every caller has asked `has_session_with(peer)`.
        let handle = handle_of(peer);
        // A text whose receipt was committed earlier in this round, before
        // `refresh` read it, is Delivered, not given up: the receipt left
        // only its send record (`refresh` reads it the same way).
        let pending: HashSet<Vec<u8>> = self
            .core
            .pending_outgoing_all(handle)?
            .into_iter()
            .map(|m| m.message_id)
            .collect();
        for e in self.open_entries(peer)? {
            if e.outgoing
                && matches!(
                    e.state,
                    ChatEntryState::Pending | ChatEntryState::Transmitted
                )
            {
                let acknowledged = !pending.contains(&e.message_id)
                    && matches!(
                        self.core.prior_send(peer, &client_id::text(&e.app_id))?,
                        Some(SendResult::AlreadyAcknowledged { message_id }) if message_id == e.message_id
                    );
                let state = if acknowledged {
                    ChatEntryState::Delivered
                } else {
                    ChatEntryState::NotDelivered
                };
                self.advance(peer, e.seq, state, None)?;
            }
        }
        #[cfg(test)]
        test_hooks::between_resolve_passes();
        crash_point(&format!("{stage}_after_mark"));
        for m in self.core.pending_outgoing_all(handle)? {
            self.core.abandon_outgoing(handle, m.message_id)?;
        }
        crash_point(&format!("{stage}_after_abandon"));
        #[cfg(test)]
        test_hooks::before_retire();
        match retire {
            Retire::Unconfirmed => self.core.remove_session(handle)?,
            Retire::Any => {
                // Any write to the meta between reading it and the removal
                // (a new entry, a text marked seen, a rename on another
                // thread) fails the removal's precondition with nothing
                // written; the meta is then read again.
                let mut tries = 0;
                loop {
                    let extra = match note {
                        Some(f) => vec![self.meta_write(peer, f)?],
                        None => Vec::new(),
                    };
                    #[cfg(test)]
                    test_hooks::between_meta_and_retire();
                    if self.core.retire_session(handle, &extra)? {
                        break;
                    }
                    tries += 1;
                    if tries == 3 {
                        return Err(CoreError::Storage {
                            msg: "the contact's record kept changing while the session was given up; \
                                  try again"
                                .into(),
                        });
                    }
                }
            }
        }
        // The next session with this contact has the same handle. A record
        // a failed delete leaves names only this session's chains, and the
        // next session's first accepted message deletes it.
        let _ = self.forget_far_waits(handle);
        self.forget_forgotten_notes(handle);
        Ok(())
    }

    /// `peer`'s meta changed by `f`, as a write that commits only if the
    /// meta is still what was read here (for `retire_session_texts`).
    fn meta_write(&self, peer: &[u8; 32], f: &dyn Fn(&mut Meta)) -> Result<SideWrite, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        let key = meta_key(peer);
        let old = get_opt(store.get(&key))?;
        let mut meta = match &old {
            Some(bytes) => Meta::decode(bytes)?,
            None => Meta::default(),
        };
        f(&mut meta);
        let new = Zeroizing::new(meta.encode());
        let write = match old {
            Some(bytes) => SideWrite::replace(key, Zeroizing::new(bytes), new),
            None => SideWrite::insert(key, new),
        };
        write.map_err(|_| CoreError::Storage {
            msg: "chat meta key is reserved".into(),
        })
    }

    fn meta(&self, peer: &[u8; 32]) -> Result<Meta, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        match get_opt(store.get(&meta_key(peer)))? {
            Some(m) => Meta::decode(&m),
            None => Ok(Meta::default()),
        }
    }

    /// Changes `peer`'s meta in one transaction. Writes nothing once `peer` is
    /// no longer a contact (deleted meanwhile), and reports that as success:
    /// for background writers. User actions use [`Self::update_known_meta`].
    fn update_meta(&self, peer: &[u8; 32], f: impl FnOnce(&mut Meta)) -> Result<(), CoreError> {
        self.write_meta(peer, f).map(|_| ())
    }

    /// As [`Self::update_meta`], but a contact deleted meanwhile is
    /// `UnknownContact`, with nothing written.
    fn update_known_meta(&self, peer: &[u8; 32], f: impl FnOnce(&mut Meta)) -> Result<(), CoreError> {
        match self.write_meta(peer, f)? {
            true => Ok(()),
            false => Err(CoreError::UnknownContact),
        }
    }

    /// Whether `peer` is a contact; its meta changed by `f` if so.
    fn write_meta(&self, peer: &[u8; 32], f: impl FnOnce(&mut Meta)) -> Result<bool, CoreError> {
        self.write_meta_and(peer, f, None)
    }

    /// As [`Self::update_known_meta`], and `also` (a key and its value)
    /// written in the same transaction.
    fn write_known_meta_and(
        &self,
        peer: &[u8; 32],
        f: impl FnOnce(&mut Meta),
        also: Option<(String, &[u8])>,
    ) -> Result<(), CoreError> {
        match self.write_meta_and(peer, f, also)? {
            true => Ok(()),
            false => Err(CoreError::UnknownContact),
        }
    }

    /// [`Self::write_meta`], with `also` written in the same transaction.
    fn write_meta_and(
        &self,
        peer: &[u8; 32],
        f: impl FnOnce(&mut Meta),
        also: Option<(String, &[u8])>,
    ) -> Result<bool, CoreError> {
        let mut store = self.core.store.lock().map_err(|_| poisoned())?;
        let tx = store.transaction()?;
        if !pinned_in(&tx, peer)? {
            return Ok(false);
        }
        let mut meta = match get_opt(tx.get(&meta_key(peer)))? {
            Some(m) => Meta::decode(&m)?,
            None => Meta::default(),
        };
        let before = meta.encode();
        f(&mut meta);
        let after = meta.encode();
        if after != before || also.is_some() {
            if after != before {
                tx.put(&meta_key(peer), &after)?;
            }
            if let Some((key, value)) = also {
                tx.put(&key, value)?;
            }
            tx.commit()?;
        }
        Ok(true)
    }

    /// The withdrawal this device owes `peer` ([`withdrawal_key`]), if any.
    pub(super) fn withdrawal(&self, peer: &[u8; 32]) -> Result<Option<[u8; 32]>, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        match store.get(&withdrawal_key(peer)) {
            Ok(bytes) => Ok(<[u8; 32]>::try_from(bytes.as_slice()).ok()),
            Err(StorageError::NotFound | StorageError::Decryption) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The withdrawal to send `peer` now, if any: one is owed
    /// ([`withdrawal_key`]) and this device still waits for the contact's
    /// session (`FLAG_ACCEPT_ONLY`, set with the record). A reset (or a
    /// refusal of our session read past the round's budget, or without room
    /// for a new start) ends that
    /// wait, and the notice with it: the new session's handshake replaces
    /// whatever session the contact holds (option B), while a notice the
    /// contact read first would make it start one of its own beside ours.
    /// The record stays until this device holds a session the contact
    /// authenticated a message on. A meta record that cannot be read counts
    /// as no wait: this runs before the round reads the mailbox, which one
    /// contact's damaged record must not stop.
    pub(super) fn withdrawal_to_send(&self, peer: &[u8; 32]) -> Result<Option<[u8; 32]>, CoreError> {
        match self.meta(peer) {
            Ok(meta) if meta.flags & FLAG_ACCEPT_ONLY != 0 => self.withdrawal(peer),
            _ => Ok(None),
        }
    }

    /// The contacts this device owes a withdrawal ([`withdrawal_key`]): one
    /// listing of key names, nothing decrypted.
    pub(super) fn withdrawal_peers(&self) -> Result<Vec<[u8; 32]>, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        let prefix = format!("{WITHDRAWAL_NAMESPACE}v1/");
        Ok(store
            .list_keys_with_prefix(WITHDRAWAL_NAMESPACE)?
            .into_iter()
            .filter_map(|k| {
                let hex = k.strip_prefix(&prefix)?;
                let mut peer = [0u8; 32];
                if hex.len() != 64 {
                    return None;
                }
                for (i, b) in peer.iter_mut().enumerate() {
                    *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
                }
                Some(peer)
            })
            .collect())
    }

    /// Deletes the withdrawal owed to `peer`: a session the contact holds
    /// exists.
    fn forget_withdrawal(&self, peer: &[u8; 32]) -> Result<(), CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        match store.delete(&withdrawal_key(peer)) {
            Ok(()) | Err(StorageError::NotFound) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn entry(&self, peer: &[u8; 32], seq: u64) -> Result<Entry, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        Entry::decode(seq, &Zeroizing::new(store.get(&entry_key(peer, seq))?))
    }

    fn entries(&self, peer: &[u8; 32]) -> Result<Vec<Entry>, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        let namespace = entry_namespace(peer);
        let mut out = Vec::new();
        for key in store.list_keys_with_prefix(&namespace)? {
            let seq = key
                .strip_prefix(&namespace)
                .and_then(|seq| seq.parse::<u64>().ok())
                .ok_or_else(|| corrupt("entry key"))?;
            out.push(Entry::decode(seq, &Zeroizing::new(store.get(&key)?))?);
        }
        out.sort_by_key(|e| e.seq);
        Ok(out)
    }

    /// The received entries after the last one seen, up to [`MAX_UNREAD`].
    /// Reads entry by entry and stops there: the cost follows neither the
    /// length of the history nor what a contact piled up. (This device's own
    /// texts among them are read as well.)
    fn unread(&self, peer: &[u8; 32], meta: &Meta) -> Result<u32, CoreError> {
        let mut unread = 0;
        for seq in meta.seen_seq + 1..=meta.last_seq {
            if unread == MAX_UNREAD {
                break;
            }
            #[cfg(test)]
            test_hooks::unread_read();
            unread += self.entries_in(peer, seq, seq)?.iter().filter(|e| !e.outgoing).count() as u32;
        }
        Ok(unread)
    }

    /// The entries of `peer` numbered `first..=last` that exist, by key,
    /// oldest first (none if `first > last`).
    ///
    /// Entries are numbered without gaps and never deleted, so a number is
    /// missing only from a damaged store. A missing number is skipped rather
    /// than failing the read, which would otherwise fail the conversation
    /// list and every round (R-10). An entry that exists but cannot be read
    /// is still an error.
    fn entries_in(&self, peer: &[u8; 32], first: u64, last: u64) -> Result<Vec<Entry>, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        let mut out = Vec::new();
        for seq in first.max(1)..=last {
            if let Some(bytes) = get_opt(store.get(&entry_key(peer, seq)))? {
                out.push(Entry::decode(seq, &Zeroizing::new(bytes))?);
            }
        }
        Ok(out)
    }

    /// Up to `limit` entries of `peer` that exist, numbered `last` or lower,
    /// oldest first: the newest ones, walking back over missing numbers as
    /// [`entries_in`](Self::entries_in) skips them. Without gaps this is
    /// exactly `last - limit + 1 ..= last` (from 1).
    fn newest_before(&self, peer: &[u8; 32], last: u64, limit: usize) -> Result<Vec<Entry>, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        let mut out = Vec::new();
        let mut seq = last;
        while seq >= 1 && out.len() < limit {
            if let Some(bytes) = get_opt(store.get(&entry_key(peer, seq)))? {
                out.push(Entry::decode(seq, &Zeroizing::new(bytes))?);
            }
            seq -= 1;
        }
        out.reverse();
        Ok(out)
    }

    /// `peer`'s outgoing entries that are not final yet, oldest first. Builds
    /// the open-entry record first if this history has none (written before
    /// it existed): one transaction reads every entry by seq and writes it,
    /// so no entry change can fall between the two.
    fn open_entries(&self, peer: &[u8; 32]) -> Result<Vec<Entry>, CoreError> {
        let seqs = self.open_seqs(peer)?;
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        let mut out = Vec::with_capacity(seqs.0.len());
        for seq in seqs.0 {
            // A missing entry (damaged store) cannot be advanced: skipped.
            let Some(bytes) = get_opt(store.get(&entry_key(peer, seq)))? else {
                continue;
            };
            let e = Entry::decode(seq, &Zeroizing::new(bytes))?;
            // Defensive: the record and the entry change in one transaction.
            if is_open(e.outgoing, e.state) {
                out.push(e);
            }
        }
        Ok(out)
    }

    fn open_seqs(&self, peer: &[u8; 32]) -> Result<OpenSeqs, CoreError> {
        let mut store = self.core.store.lock().map_err(|_| poisoned())?;
        if let Some(open) = get_opt(store.get(&open_key(peer)))? {
            return OpenSeqs::decode(&open);
        }
        let tx = store.transaction()?;
        if let Some(open) = get_opt(tx.get(&open_key(peer)))? {
            return OpenSeqs::decode(&open);
        }
        // Deleted meanwhile: nothing to build, nothing written.
        if !pinned_in(&tx, peer)? {
            return Ok(OpenSeqs::default());
        }
        let last = match get_opt(tx.get(&meta_key(peer)))? {
            Some(m) => Meta::decode(&m)?.last_seq,
            None => 0,
        };
        let mut open = OpenSeqs::default();
        for seq in 1..=last {
            // A missing number (damaged store) is skipped, as by `entries_in`.
            let Some(bytes) = get_opt(tx.get(&entry_key(peer, seq)))? else {
                continue;
            };
            let e = Entry::decode(seq, &Zeroizing::new(bytes))?;
            if is_open(e.outgoing, e.state) {
                open.0.push(seq);
            }
        }
        tx.put(&open_key(peer), &open.encode())?;
        tx.commit()?;
        crash_point("chat_after_open_build");
        Ok(open)
    }

    /// Moves entry `seq` forward to `state` (never back: a stale caller
    /// cannot undo a receipt) and records its message id if it has none.
    ///
    /// Forward is `Queued → Pending → Transmitted → Delivered`, from any of
    /// the first three to `NotDelivered` or `Cancelled`, and from `Cancelled`
    /// to `Delivered` (the peer's receipt is a fact; a cancel only stops
    /// sending); a step may skip states. Skips
    /// happen when the stored state lags what the durable layer already
    /// holds: a `Queued` entry whose commit ran before a crash comes back from
    /// `send_text` as pending, delivered or abandoned, and a `Pending` one
    /// whose receipt arrived before the relay's acceptance was seen here goes
    /// straight to `Delivered`. `Received` entries never change.
    fn advance(
        &self,
        peer: &[u8; 32],
        seq: u64,
        state: ChatEntryState,
        message_id: Option<&[u8]>,
    ) -> Result<(), CoreError> {
        let mut store = self.core.store.lock().map_err(|_| poisoned())?;
        let tx = store.transaction()?;
        if !pinned_in(&tx, peer)? {
            return Ok(());
        }
        if advance_in(&tx, peer, seq, state, message_id)? {
            tx.commit()?;
        }
        Ok(())
    }

    /// Whether the history entry of the text committed under `app_id` reads
    /// `Cancelled` or `NotDelivered`: the user was told it will not arrive.
    /// `publish_pending` asks before sending each text, and abandons such a
    /// one instead: so a text is never sent after its entry says so,
    /// whoever committed it and whenever. `Cancelled` (R-15): a crash
    /// between `cancel_text`'s mark and its abandoning, or a `refresh` on
    /// another thread that read the entry as `Queued` before the mark and
    /// committed it after. `NotDelivered` (R-55): a crash between the marks
    /// and the abandoning of `retire_session_texts`, which leaves the
    /// session and its outbox in place until the call is repeated. A text
    /// `send_text` committed has no entry; a missing entry (damaged store)
    /// reads as not given up.
    pub(super) fn given_up_text(&self, peer: &[u8; 32], app_id: &[u8]) -> Result<bool, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        let Some(seq) = get_opt(store.get(&out_key(peer, app_id)))? else {
            return Ok(false);
        };
        let seq = decode_seq(&seq)?;
        Ok(match get_opt(store.get(&entry_key(peer, seq)))? {
            Some(bytes) => matches!(
                Entry::decode(seq, &Zeroizing::new(bytes))?.state,
                ChatEntryState::Cancelled | ChatEntryState::NotDelivered
            ),
            None => false,
        })
    }

    /// Records a received text once: the entry and its message-id index are
    /// written together, so a text listed again after a crash is skipped.
    fn record_incoming(
        &self,
        peer: &[u8; 32],
        message_id: &[u8],
        text: Zeroizing<Vec<u8>>,
    ) -> Result<(), CoreError> {
        let mut store = self.core.store.lock().map_err(|_| poisoned())?;
        let tx = store.transaction()?;
        if !pinned_in(&tx, peer)? {
            return Ok(());
        }
        let index = in_key(peer, message_id);
        if get_opt(tx.get(&index))?.is_some() {
            return Ok(());
        }
        let mut meta = match get_opt(tx.get(&meta_key(peer)))? {
            Some(m) => Meta::decode(&m)?,
            None => Meta::default(),
        };
        meta.last_seq += 1;
        let entry = Entry {
            seq: meta.last_seq,
            outgoing: false,
            state: ChatEntryState::Received,
            at_ms: now_ms(),
            app_id: Vec::new(),
            message_id: message_id.to_vec(),
            text,
        };
        tx.put(&entry_key(peer, entry.seq), &entry.encode())?;
        tx.put(&index, &entry.seq.to_be_bytes())?;
        tx.put(&meta_key(peer), &meta.encode())?;
        tx.commit()?;
        Ok(())
    }

    /// Takes `app_id` for `send_text` (see [`raw_claim_key`]); refused if a
    /// chat entry has it. Repeating it is harmless.
    pub(super) fn claim_for_send_text(&self, peer: &[u8; 32], app_id: &[u8]) -> Result<(), CoreError> {
        let mut store = self.core.store.lock().map_err(|_| poisoned())?;
        let tx = store.transaction()?;
        if !pinned_in(&tx, peer)? {
            return Err(CoreError::UnknownContact);
        }
        if get_opt(tx.get(&out_key(peer, app_id)))?.is_some() {
            return Err(invalid("app id already used by the chat history"));
        }
        if get_opt(tx.get(&raw_claim_key(peer, app_id)))?.is_none() {
            tx.put(&raw_claim_key(peer, app_id), &[])?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Brings the history of `peer` up to date with the local stores. No
    /// network I/O.
    fn refresh(&self, peer: &[u8; 32]) -> Result<Refresh, CoreError> {
        let mut result = Refresh::default();
        let handle = handle_of(peer);
        // Committing a queued text below is a send, refused while the
        // session is unresolved. This runs before `sync` in a round and on
        // every `chat_send` and `chat_entries`, so recovery cannot wait for
        // the next received message.
        self.core.recover_if_unresolved(handle)?;
        let has_session = self.has_session_with(peer)?;
        if has_session {
            // Received texts: into the history, then marked read. One
            // whose receipt is not committed yet (a round commits it at its
            // end, or later when the room for answers to the contact does
            // not allow it: `commit_receipts`) is marked by a later call: in
            // the inbox it is what a crash leaves of the receipt owed.
            // Recording it again changes nothing.
            for (message_id, text) in self.pending_texts(peer)? {
                self.record_incoming(peer, &message_id, text)?;
                crash_point("chat_after_record");
                if self.core.prior_send(peer, &client_id::receipt(&message_id, 0))?.is_some() {
                    self.core.acknowledge_incoming(handle, message_id.to_vec())?;
                }
            }
        }
        let pending: HashSet<Vec<u8>> = if has_session {
            self.core
                .pending_outgoing_all(handle)?
                .into_iter()
                .map(|m| m.message_id)
                .collect()
        } else {
            HashSet::new()
        };
        // A responder session an older build stored on receipt of a
        // handshake cannot encrypt until the peer's first message arrives,
        // and may yet be retired for a newer handshake
        // (docs/S2-B2-DURABLE-MESSAGING.md, section 4b). Texts wait for a
        // session that can send them, as with no session.
        let can_send = has_session && !self.core.is_legacy_unconfirmed(handle)?;
        for e in self.open_entries(peer)? {
            if !e.outgoing {
                continue;
            }
            match e.state {
                ChatEntryState::Queued if can_send => {
                    // Same id as recorded: returns the committed message if
                    // an earlier attempt got this far. The text moves out of
                    // the entry, still in its wiping owner.
                    let sent = self.send_committed_text(peer, &e.app_id, e.text)?;
                    crash_point("chat_after_outbox");
                    let state = match sent.state {
                        TextState::Pending => ChatEntryState::Pending,
                        TextState::Delivered => ChatEntryState::Delivered,
                        TextState::Abandoned => ChatEntryState::NotDelivered,
                    };
                    self.advance(peer, e.seq, state, Some(&sent.message_id))?;
                    result.committed += 1;
                }
                // No session that can send it. A text committed before a
                // crash left its entry queued (between the commit and the
                // `advance` above, `chat_after_outbox`) and then given up
                // with its session (the switch, a reset) has a send record
                // that says so: shown NotDelivered now, not only once a new
                // session exists (Р71 а). Any other waits.
                ChatEntryState::Queued => match self.core.prior_send(peer, &client_id::text(&e.app_id))? {
                    Some(SendResult::Abandoned { message_id }) => {
                        self.advance(peer, e.seq, ChatEntryState::NotDelivered, Some(&message_id))?;
                    }
                    _ => result.waiting += 1,
                },
                // Out of the outbox: the send record says why. Acknowledged
                // (the peer's receipt) is Delivered, abandoned NotDelivered;
                // anything else, including a record for another message,
                // changes nothing. Absence alone is never read as a receipt:
                // a text committed while `resolve_session_conflict` runs is
                // abandoned after that call's NotDelivered pass. The record
                // is the peer's, so this holds with no session too.
                ChatEntryState::Pending | ChatEntryState::Transmitted => {
                    if !pending.contains(&e.message_id) {
                        // The id comparison is defensive: an entry is linked
                        // to the message its own client id committed, so no
                        // test reaches a mismatch (a history adopted from a
                        // `send_text` before claims existed matches, too).
                        let state = match self.core.prior_send(peer, &client_id::text(&e.app_id))? {
                            Some(SendResult::AlreadyAcknowledged { message_id })
                                if message_id == e.message_id =>
                            {
                                Some(ChatEntryState::Delivered)
                            }
                            Some(SendResult::Abandoned { message_id }) if message_id == e.message_id => {
                                Some(ChatEntryState::NotDelivered)
                            }
                            _ => None,
                        };
                        if let Some(state) = state {
                            self.advance(peer, e.seq, state, None)?;
                        }
                    } else if e.state == ChatEntryState::Pending && self.was_sent(&e.message_id) {
                        self.advance(peer, e.seq, ChatEntryState::Transmitted, None)?;
                    }
                }
                _ => {}
            }
        }
        Ok(result)
    }

    /// Whether the wait the switch to version 3 left for `peer`
    /// ([`FLAG_SWITCH_WAIT`]) is over: [`SWITCH_WAIT_SECS`] or more lie
    /// between the round in which this device first saw the contact
    /// updated ([`switch_seen_key`]) and now, in either direction of the
    /// clock (`this_second`, which tests set). Until a sighting is recorded,
    /// the contact's bundle is fetched (GET_BUNDLE, as a start does): one
    /// of version 3 whose two identity keys are the pinned card's records
    /// the sighting now, and the wait goes on; none, another version, a
    /// failed fetch (listed in `report`, as a failed start is) or a bundle
    /// whose signing key differs from the card's records nothing. In that
    /// last case the wait does not lift, so the identity mismatch a start
    /// would report (`FLAG_IDENTITY_MISMATCH`) shows only after a reset;
    /// the contact's own start is refused by the card check on this device
    /// as well. Past `budget` (the round's, tracker R-67) nothing is fetched,
    /// and the wait goes on to the next round.
    fn switch_wait_over(&self, peer: &[u8; 32], budget: &Budget, report: &mut SyncReport) -> Result<bool, CoreError> {
        let now = self.this_second();
        if let Some(seen) = self.switch_seen(peer)? {
            return Ok(now.abs_diff(seen) >= SWITCH_WAIT_SECS);
        }
        let card = match self.require_contact(peer) {
            Ok(card) => card,
            // Deleted meanwhile: nothing to wait for.
            Err(CoreError::UnknownContact) => return Ok(false),
            Err(e) => return Err(e),
        };
        if !budget.left() {
            return Ok(false);
        }
        let fetched = self
            .connect()
            .and_then(|mut conn| conn.get_bundle(*peer).map_err(super::network));
        match fetched {
            Ok(Some(bundle)) => {
                // Both keys of the pinned card, as `start_session` compares
                // them. The signature is not checked here, as it is not
                // there before X3DH: a relay can forge a sighting with one
                // it cannot sign, which only ends this wait early, as a
                // relay holding the contact's handshake for a day can.
                let updated = crate::unpack_prekey_bundle(&bundle).is_ok_and(|b| {
                    let b = b.bundle;
                    b.identity_pk.to_bytes() == card.dh_pk && b.signing_pk.to_bytes() == card.signing_pk
                });
                if updated {
                    self.note_switch_seen(peer, now)?;
                }
            }
            Ok(None) => {}
            Err(e) => report.errors.push(format!("checking whether the contact updated: {e}")),
        }
        Ok(false)
    }

    /// When this device first saw `peer` updated ([`switch_seen_key`]), if
    /// a readable record says so.
    fn switch_seen(&self, peer: &[u8; 32]) -> Result<Option<u64>, CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        match store.get(&switch_seen_key(peer)) {
            Ok(bytes) => Ok(<[u8; 8]>::try_from(bytes.as_slice()).ok().map(u64::from_be_bytes)),
            Err(StorageError::NotFound | StorageError::Decryption) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Records that this device saw `peer` updated at `now`, only while the
    /// contact is pinned (as chat records are written).
    fn note_switch_seen(&self, peer: &[u8; 32], now: u64) -> Result<(), CoreError> {
        let mut store = self.core.store.lock().map_err(|_| poisoned())?;
        let tx = store.transaction()?;
        if pinned_in(&tx, peer)? {
            tx.put(&switch_seen_key(peer), &now.to_be_bytes())?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Deletes the sighting record of `peer`: the switch's wait is over.
    fn forget_switch_seen(&self, peer: &[u8; 32]) -> Result<(), CoreError> {
        let store = self.core.store.lock().map_err(|_| poisoned())?;
        match store.delete(&switch_seen_key(peer)) {
            Ok(()) | Err(StorageError::NotFound) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn session_state(&self, peer: &[u8; 32], meta: &Meta) -> Result<ChatSessionState, CoreError> {
        let handle = handle_of(peer);
        if !self.has_session_with(peer)? {
            return Ok(if meta.flags & FLAG_ACCEPT_ONLY != 0 {
                ChatSessionState::AwaitingPeerSession
            } else {
                ChatSessionState::None
            });
        }
        // Established only by a message from the peer that authenticated
        // and was committed here — never by a received handshake alone.
        if self.confirmed(handle)? {
            return Ok(ChatSessionState::Established);
        }
        if meta.flags & FLAG_CONFLICT != 0 {
            return Ok(ChatSessionState::Conflict {
                can_resolve: self.core.our_identity_pk()? > *peer,
            });
        }
        Ok(ChatSessionState::AwaitingPeer)
    }
}

#[cfg(test)]
impl NetworkMessenger {
    /// Test aid: sets the flag bits `bits` in `peer`'s chat record.
    pub(crate) fn set_flags_for_test(&self, peer: &[u8], bits: u8) {
        self.update_meta(&peer_key(peer).unwrap(), |m| m.flags |= bits).unwrap();
    }

    /// Test aid: clears the flag bits `bits` in `peer`'s chat record.
    pub(crate) fn clear_flags_for_test(&self, peer: &[u8], bits: u8) {
        self.update_meta(&peer_key(peer).unwrap(), |m| m.flags &= !bits).unwrap();
    }

    /// Test aid: the open-entry record of `peer` (building it if absent) and
    /// what a full scan of the history says it should hold.
    pub(crate) fn open_record_and_scan(&self, peer: &[u8]) -> (Vec<u64>, Vec<u64>) {
        let peer = peer_key(peer).unwrap();
        let record = self.open_seqs(&peer).unwrap().0;
        let scan = self
            .entries(&peer)
            .unwrap()
            .into_iter()
            .filter(|e| is_open(e.outgoing, e.state))
            .map(|e| e.seq)
            .collect();
        (record, scan)
    }

    /// Test aid: removes the open-entry record of `peer`, as in a history a
    /// build before the record wrote.
    pub(crate) fn drop_open_record(&self, peer: &[u8]) {
        let peer = peer_key(peer).unwrap();
        let store = self.core.store.lock().unwrap();
        store.delete(&open_key(&peer)).unwrap();
    }

    /// Test aid: removes entry `seq` of `peer`, as only a damaged store
    /// could (R-10).
    pub(crate) fn drop_entry(&self, peer: &[u8], seq: u64) {
        let peer = peer_key(peer).unwrap();
        let store = self.core.store.lock().unwrap();
        store.delete(&entry_key(&peer, seq)).unwrap();
    }

    pub(crate) fn has_open_record(&self, peer: &[u8]) -> bool {
        let peer = peer_key(peer).unwrap();
        let store = self.core.store.lock().unwrap();
        get_opt(store.get(&open_key(&peer))).unwrap().is_some()
    }
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    thread_local! {
        static BEFORE_OPEN_READ: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static BETWEEN: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static BEFORE_RECORD: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static AFTER_QUEUE: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static BEFORE_RETIRE: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static META_RETIRE: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static BEFORE_LIFT: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static AFTER_START: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static BEFORE_NOTE_DROP: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        static UNREAD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// How many entries the unread count of `conversation` read on this
    /// thread since the last call; resets the count.
    pub(crate) fn take_unread_reads() -> usize {
        UNREAD_READS.with(|n| n.replace(0))
    }

    pub(super) fn unread_read() {
        UNREAD_READS.with(|n| n.set(n.get() + 1));
    }

    /// Runs `f` once, on this thread, in the next `sync_conversations` round
    /// on this thread, right after it starts a session with a contact.
    pub(crate) fn set_after_start(f: impl FnOnce() + 'static) {
        AFTER_START.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn after_start() {
        if let Some(f) = AFTER_START.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs `f` once, on this thread, in the next rekey pass that makes an
    /// offer, after it read the session's state and before it drops a note
    /// the clock set.
    pub(crate) fn set_before_note_drop(f: impl FnOnce() + 'static) {
        BEFORE_NOTE_DROP.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(in crate::network) fn before_note_drop() {
        if let Some(f) = BEFORE_NOTE_DROP.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs `f` once, on this thread, in the next round that finds the
    /// switch's wait over, after that check and before the write that
    /// lifts it.
    pub(crate) fn set_before_wait_lift(f: impl FnOnce() + 'static) {
        BEFORE_LIFT.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn before_wait_lift() {
        if let Some(f) = BEFORE_LIFT.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs `f` once, on this thread, in the next `chat_send` on this thread
    /// after its check for a text `send_text` committed and before the
    /// transaction that records the entry.
    pub(crate) fn set_chat_send_before_record(f: impl FnOnce() + 'static) {
        BEFORE_RECORD.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn chat_send_before_record() {
        if let Some(f) = BEFORE_RECORD.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs `f` once, on this thread, in the next `chat_send` on this thread
    /// that records a new entry, right after the transaction that records it
    /// committed and before the refresh that commits it to the outbox.
    pub(crate) fn set_chat_send_after_queue(f: impl FnOnce() + 'static) {
        AFTER_QUEUE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn chat_send_after_queue() {
        if let Some(f) = AFTER_QUEUE.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs `f` once, on this thread, in the next session given up on this
    /// thread with a meta change, after the meta was read and before the
    /// removal that writes it.
    pub(crate) fn set_between_meta_and_retire(f: impl FnOnce() + 'static) {
        META_RETIRE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn between_meta_and_retire() {
        if let Some(f) = META_RETIRE.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs `f` once, on this thread, after the abandon pass of the next
    /// session given up on this thread (`reset_session`, a resolution, a
    /// refusal or a restart) and before the session is removed.
    pub(crate) fn set_before_retire(f: impl FnOnce() + 'static) {
        BEFORE_RETIRE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn before_retire() {
        if let Some(f) = BEFORE_RETIRE.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs once in this thread's next check for a cut-off reset
    /// (`reset_was_cut_off`), before the OPEN's send record is read.
    pub(crate) fn set_before_open_read(f: impl FnOnce() + 'static) {
        BEFORE_OPEN_READ.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }
    pub(super) fn before_open_read() {
        if let Some(f) = BEFORE_OPEN_READ.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// Runs `f` once, on this thread, between the NotDelivered pass and the
    /// abandon pass of the next `resolve_session_conflict` on this thread:
    /// a deterministic stand-in for another thread's call landing there.
    pub(crate) fn set_between_resolve_passes(f: impl FnOnce() + 'static) {
        BETWEEN.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn between_resolve_passes() {
        if let Some(f) = BETWEEN.with(|h| h.borrow_mut().take()) {
            f();
        }
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;
    use crate::RelayFailure;

    /// The merged report's kind is that of its first network failure: the
    /// report merged into, if it has one, else the one merged.
    #[test]
    fn a_merged_report_keeps_the_first_kind() {
        let with = |kind| SyncReport {
            errors: vec!["network: x".into()],
            relay_failure: Some(kind),
            ..SyncReport::default()
        };
        let mut into = SyncReport::default();
        merge(&mut into, SyncReport::default());
        assert_eq!(into.relay_failure, None);
        merge(&mut into, with(RelayFailure::BadAnswer));
        assert_eq!(into.relay_failure, Some(RelayFailure::BadAnswer));
        merge(&mut into, with(RelayFailure::Unreachable));
        assert_eq!(into.relay_failure, Some(RelayFailure::BadAnswer));
        assert_eq!(into.errors.len(), 2);
    }
}

#[cfg(test)]
mod meta_write_tests {
    use super::*;
    use crate::{ArciumCore, Identity};

    type Row = (Vec<u8>, Vec<u8>, Vec<u8>);

    /// Every row of the store's file: name hash, encrypted name, value.
    fn rows(path: &str) -> Vec<Row> {
        let conn = rusqlite::Connection::open(path).unwrap();
        let mut stmt = conn.prepare("SELECT k, ek, v FROM kv ORDER BY k").unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows
    }

    /// A chat record whose meta does not change is not written again:
    /// neither alone nor beside a record written in the same
    /// transaction (`write_meta_and` with `also`). Every write of a record
    /// stores a new ciphertext, so a record written again shows in the file
    /// even when its value is the same.
    #[test]
    fn an_unchanged_meta_is_not_written_again() {
        let dir = tempfile::tempdir().unwrap().keep();
        let path = |n: &str| dir.join(n).to_str().unwrap().to_string();
        let core = ArciumCore::new(path("me"), vec![0x41; 32]).unwrap();
        core.save_identity(Identity::generate()).unwrap();
        let other = ArciumCore::new(path("peer"), vec![0x42; 32]).unwrap();
        other.save_identity(Identity::generate()).unwrap();
        let peer = peer_key(&core.add_contact(other.contact_card().unwrap()).unwrap()).unwrap();
        let net = NetworkMessenger::new(core, "127.0.0.1:1".into(), 5_000, 1_000);
        let same = |m: &mut Meta| m.name = "peer".into();
        assert!(net.write_meta(&peer, same).unwrap());
        let db = path("me");

        let before = rows(&db);
        assert!(net.write_meta(&peer, same).unwrap());
        assert_eq!(rows(&db), before, "nothing written for an unchanged meta");

        assert!(net
            .write_meta_and(&peer, same, Some(("test/beside".into(), &b"x"[..])))
            .unwrap());
        let after = rows(&db);
        assert_eq!(after.iter().filter(|r| !before.contains(r)).count(), 1, "one record written");
        assert!(before.iter().all(|r| after.contains(r)), "the unchanged meta was not written again");

        // Control: a changed meta is written.
        assert!(net.write_meta(&peer, |m| m.name = "other".into()).unwrap());
        assert_ne!(rows(&db), after);
    }
}
