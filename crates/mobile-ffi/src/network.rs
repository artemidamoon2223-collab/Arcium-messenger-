//! End-to-end encrypted messaging over an untrusted relay.
//! Specification: `docs/NET-MESSAGING.md`.
//!
//! [`NetworkMessenger`] moves what the durable layer (S2-B2) already committed:
//! it publishes stored bytes and feeds received bytes to it, and never
//! encrypts or decrypts on its own. So a retry, a crash or a lost connection
//! can repeat a transmission but never produce a second ciphertext for a
//! logical message or a second acceptance of one.
//!
//! Delivery is decided end to end. A text leaves the outbox as delivered only
//! when the recipient's receipt arrives inside the ratchet, naming its exact
//! message id; the relay accepting it proves nothing. (The recipient can also
//! name it in a GONE message, when it can never read it: the text is then
//! abandoned.) Receipts and GONE messages themselves are not acknowledged:
//! they leave the outbox once the relay has accepted them, and if one is lost
//! the sender retransmits the text, which is received again and answered
//! again.
//!
//! The relay is either `RELAY_PROTOCOL_V2` (TLS 1.3 to its pinned key, and
//! mailbox authentication with this device's identity key, which stays in
//! [`ArciumCore`]) or, for development and the failure-injection tests only,
//! `RELAY_PROTOCOL_V1` (plain TCP, no authentication); see [`Relay`].

pub(crate) mod chat;
pub(crate) mod wire;
mod far_skip;
mod inbox;
mod mailbox;
mod outbox;
mod refusals;
mod rekey;
pub(crate) mod tor;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use core_storage::StorageError;
use relay::address::{AddressError, RelayAddress, ADDRESS_PREFIX};
use relay::client::{ClientError, Connection, Connector, TcpConnector};
use relay::protocol::{ErrorCode, DEFAULT_MAX_MAILBOX, MAX_FETCH, MIN_PAGE};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::contacts::{pinned, Card};
use core_protocol::messaging::{message_id, MessageId, Recall, Received};

use crate::{
    handshake_hash, unpack_prekey_bundle, ArciumCore, CoreError, FirstMessage, PlaintextBytes,
    RefusalReason, RelayFailure, SendResult,
};
use wire::{client_id, Envelope, Payload};
pub(crate) use far_skip::far_wait_key;
use far_skip::*;
use mailbox::*;
use refusals::*;

/// What one [`NetworkMessenger::sync`] did. Counters only; nothing here is a
/// delivery guarantee.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct SyncReport {
    /// Envelopes the relay accepted (handshakes, texts, receipts, retries).
    pub published: u32,
    /// Envelopes in the part of the mailbox this round scanned (each counted
    /// once, however many passes read it).
    pub fetched: u32,
    /// Messages newly accepted by the ratchet and committed.
    pub accepted: u32,
    pub duplicates: u32,
    /// Sessions created as responder: a recorded handshake whose first
    /// message authenticated in this round. A handshake alone creates none.
    pub sessions_accepted: u32,
    /// Own messages confirmed by the peer's receipt in this round: texts,
    /// and also an OPEN and the carriers of a rekey (version 3).
    pub delivered: u32,
    /// Envelopes discarded: malformed, from an unknown sender, or not
    /// decryptable.
    pub dropped: u32,
    /// Envelopes left on the relay to retry later (e.g. a message that
    /// arrived before its session's handshake).
    pub deferred: u32,
    /// Failures, including an unreachable relay.
    pub errors: Vec<String>,
    /// The kind of the first network failure in `errors` (the first line
    /// that reads `network: …`), if there is one: set exactly when such a
    /// line is listed ([`SyncReport::failed`]). For the application's
    /// wording only; `errors` is unchanged by it.
    #[uniffi(default = None)]
    pub relay_failure: Option<RelayFailure>,
}

impl SyncReport {
    /// Lists `e` as it reads. If it is a network failure and the report's
    /// first, its kind becomes [`SyncReport::relay_failure`]: the kind then
    /// belongs to the first `network: …` line, the one the application
    /// reads as the reason.
    pub(crate) fn failed(&mut self, e: &CoreError) {
        if let CoreError::Network { kind, .. } = e {
            self.relay_failure.get_or_insert(*kind);
        }
        self.errors.push(e.to_string());
    }
}

/// A received text not yet marked read. `text` is the application's copy.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReceivedText {
    pub message_id: Vec<u8>,
    pub text: PlaintextBytes,
}

/// Shows the id and hides the text: accidental formatting and logging only.
impl std::fmt::Debug for ReceivedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceivedText")
            .field("message_id", &self.message_id)
            .field("text", &"<redacted>")
            .finish()
    }
}

/// Where an outgoing text stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TextState {
    /// Committed; waiting for the peer's receipt. `sync` (re)sends it.
    Pending,
    /// The peer's authenticated receipt arrived.
    Delivered,
    /// Given up on by this device; the peer may or may not have it.
    Abandoned,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SentText {
    pub message_id: Vec<u8>,
    pub state: TextState,
}

/// The relay a [`NetworkMessenger`] talks to, read from the string it was
/// given (docs/NET-MESSAGING.md, sections 1 and 3).
enum Relay {
    /// `RELAY_PROTOCOL_V1` at `host:port`, as given: plain TCP, no
    /// authentication. For development builds and the failure-injection
    /// tests only; a release build of the app never passes one.
    V1(String),
    /// `RELAY_PROTOCOL_V2`: TLS 1.3 to the pinned key, and AUTH as this
    /// device's identity key before any operation on its own mailbox or
    /// bundle.
    V2(RelayAddress),
    /// A string with the V2 prefix that does not parse, or a V1 string that
    /// is not a well-formed `host:port` ([`check_v1`]). Every connection
    /// fails with this error; nothing is tried.
    Invalid(AddressError),
}

impl Relay {
    /// Whether the relay's host is an onion name: reached only through Tor
    /// ([`tor`]). An address that does not parse ([`Relay::Invalid`])
    /// reaches nothing.
    fn is_onion(&self) -> bool {
        match self {
            Relay::V1(addr) => tor::is_onion(tor::v1_host(addr)),
            Relay::V2(addr) => tor::is_onion(addr.host()),
            Relay::Invalid(_) => false,
        }
    }

    fn parse(s: String) -> Self {
        if !s.starts_with(ADDRESS_PREFIX) {
            return match check_v1(&s) {
                Ok(()) => Relay::V1(s),
                Err(e) => Relay::Invalid(e),
            };
        }
        match RelayAddress::parse(&s) {
            Ok(addr) => Relay::V2(addr),
            Err(e) => Relay::Invalid(e),
        }
    }
}

/// Whether `addr` is a development (V1) relay's `host:port` the core may try:
/// a decimal port from 1 to 65535, and a host that is an IPv6 address in
/// brackets or a DNS name: labels of 1 to 63 ASCII letters, digits and `-`,
/// none starting or ending with `-`, in any case, final dots allowed (an
/// IPv4 address is such a name). Anything else is refused rather than tried:
/// a malformed name such as `"x.onion :7700"`, `"x.onion:1:7700"` or
/// `"x.onion-:7700"` is not an onion name to [`tor::is_onion`], so it would
/// otherwise go the direct way and reach this device's resolver (Arcium 2
/// review of #275, R275-2).
fn check_v1(addr: &str) -> Result<(), AddressError> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or(AddressError("a development relay is HOST:PORT"))?;
    let port_ok = (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u32>(), Ok(1..=65535));
    if !port_ok {
        return Err(AddressError("a development relay's port is a number from 1 to 65535"));
    }
    let host_ok = match host.strip_prefix('[') {
        Some(rest) => rest
            .strip_suffix(']')
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok()),
        None => {
            let name = host.trim_end_matches('.');
            !name.is_empty()
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                })
        }
    };
    if !host_ok {
        return Err(AddressError(
            "a development relay's host is a DNS name (labels of ASCII letters, digits and '-'), an IPv4 address or an IPv6 address in brackets",
        ));
    }
    Ok(())
}

#[derive(uniffi::Object)]
pub struct NetworkMessenger {
    core: Arc<ArciumCore>,
    relay: Relay,
    /// How an onion relay is reached: the process's Tor client, or in tests
    /// a stand-in. Unused for any other relay.
    onion: Arc<dyn tor::OnionPath>,
    /// How any other relay is reached: TCP (`TcpConnector`), or in tests a
    /// stand-in that records every address it is asked for. Never for an
    /// onion relay.
    direct: Arc<dyn Connector + Send + Sync>,
    timeout: Duration,
    retransmit_after: Duration,
    /// When each message or handshake was last accepted by the relay, and
    /// how often it was. In memory only: after a restart everything pending
    /// is sent once more, and the backoff starts again. Each round drops the
    /// entries nothing reads any more ([`Self::prune_sent`]; tracker R-22).
    last_sent: Mutex<HashMap<[u8; 32], (Instant, u32)>>,
    /// Recipients the relay last refused to store an envelope for (FULL, for
    /// what `outbox`'s `send_to` lists): when, and how many times in a row.
    /// Nothing is sent to one while its wait runs; the wait is that of a
    /// retransmission ([`Self::retransmit_wait`]). The first envelope the
    /// relay stores for the recipient removes it. In memory only, like
    /// `last_sent`.
    refused: Mutex<HashMap<[u8; 32], (Instant, u32)>>,
    limits: Mutex<Limits>,
    /// Where the mailbox passes of the next round start, after a round the
    /// budget cut short. In memory only; `(0, 0)` otherwise.
    resume: Mutex<Resume>,
    /// Whether a round began its first publishing and then did not finish
    /// its last one (its budget ran out, or an error ended it anywhere in
    /// between: a send, the withdrawals, the read), so what was due again
    /// then may not have gone. The next round sends it before it reads
    /// ([`Publish::Due`] first), so rounds that all end that way cannot hold
    /// a repeat back. Cleared by a round that runs to its end within its
    /// budget. In memory only: a new process has sent nothing yet, and its
    /// first round sends everything pending first.
    repeats_owed: std::sync::atomic::AtomicBool,
    /// The contact the next publishing starts with, after one that ended
    /// early; `None`: the first contact (`outbox::publish_pending`). In
    /// memory only.
    turn: Mutex<Option<[u8; 32]>>,
    /// Handshake refusals to send, and which were sent. In memory only.
    refusals: Mutex<Refusals>,
    /// Sessions whose rekey was overdue as their offer was made again
    /// (`rekey`), until the next `sync_conversations` sets the note from it.
    /// In memory only: after the process died the note is set again once the
    /// contact is heard (a note already up stays).
    overdue_seen: Mutex<HashSet<u64>>,
    /// When each contact last replaced its session here or withdrew it, and
    /// whether this device must start the next one
    /// ([`Self::must_wait_for_ours`], [`Self::restart_due`]). In memory only: a
    /// new process has seen none yet. Goes with the contact.
    restarts: Mutex<HashMap<[u8; 32], (Instant, bool)>>,
    /// Per session, messages this round found that arrived after their key was
    /// gone (R-21), to be named to the peer in GONE messages. In memory only,
    /// and emptied after every round: what a round that did not fail before
    /// [`Self::commit_answers`] found goes to `noted` there (with the
    /// exception [`Self::note_unplaced`] names), and the rest is sent again by
    /// the peer and found again. A session given up in the round names none
    /// ([`Self::forget_forgotten_notes`]).
    gone: Mutex<HashMap<u64, Vec<[u8; 32]>>>,
    /// Per session, messages accepted before that arrived again in this round
    /// although their receipt had left the outbox. In memory only, and
    /// emptied after every round, as `gone` is; what a round that did not
    /// fail found goes to `noted`.
    again: Mutex<HashMap<u64, Vec<[u8; 32]>>>,
    /// Per session and kind of answer, the messages found in earlier rounds
    /// (`again`, `gone`) and not answered yet because the waits of
    /// [`Self::answer_due`] were not over, oldest first, each once, at most
    /// [`NOTED_PER_SESSION`] ([`Self::commit_answers`]). In memory only: a
    /// message forgotten with the process is found again when the contact
    /// sends it again. They go with the session; each list names the one it
    /// belongs to (`ArciumCore::session_origin`), since another process on
    /// this database can replace the session unseen here. If that could not
    /// be read, see [`Self::note_unplaced`].
    noted: Mutex<HashMap<(u64, Answer), Noted>>,
    /// Per session and kind of answer, the minute of the last answer to
    /// messages that arrived again and how many went since the contact last
    /// sent something new ([`Self::answer_due`]). In memory only: a new
    /// process starts with none.
    answered: Mutex<HashMap<(u64, Answer), Answered>>,
    /// Per session, the messages accepted or found in the inbox in this
    /// round that have no receipt yet, in the order found
    /// ([`Self::owe_receipt`]); [`Self::commit_receipts`] commits one receipt
    /// for many of them. In memory only, and emptied after every round: one
    /// that got no receipt is still in the inbox, where the next round finds
    /// it.
    owed: Mutex<HashMap<u64, Owed>>,
    /// Per contact (by its handle, whichever session it has), the room this
    /// device still gives to answers that the contact can draw from it, and
    /// to the sessions it starts with the contact
    /// ([`Self::answer_room`]; tracker R-97, R-98). In memory only: a new process
    /// starts each contact at [`ANSWER_ROOM_AT_START`].
    rooms: Mutex<HashMap<u64, AnswerRoom>>,
    /// Per session, messages of a chain it no longer knows that arrived,
    /// least recently seen first, at most [`FORGOTTEN_SEEN_PER_SESSION`]
    /// (R-21). Such a message is named when it arrives again: a late text
    /// is sent again until it is named, while a GONE is sent until the
    /// relay's acceptance is seen (normally once), so two devices whose
    /// sessions diverged (a rollback, a copied store) do not name each
    /// other's GONE messages round after round; a fault that delivers one
    /// twice draws one GONE more. A message named stays noted, so it is
    /// named again at its next arrival (its GONE lost, or a round that
    /// failed before committing it), when the session's waits allow it
    /// ([`Self::answer_due`]). In memory only: a restart forgets them, and
    /// the texts are found again on their next two arrivals; deleting the
    /// contact or giving the session up clears the session's notes.
    forgotten_seen: Mutex<HashMap<u64, VecDeque<[u8; 32]>>>,
    /// Per session and per chain (the ratchet key a header names), when a
    /// message far ahead in that chain was first seen since the session
    /// last accepted a message (tracker R-14): a far skip is tried only once
    /// that is `Limits::far_skip_wait` ago. Keyed by chain, so a forged far
    /// message naming a key of its own starts no genuine chain's wait. At
    /// most [`FAR_CHAINS_PER_SESSION`] chains per session; the one seen
    /// least recently is dropped first. Kept in the store too
    /// ([`far_wait_key`]), so a wait goes on across a restart of the
    /// process; this map holds the sessions read from it or written to it
    /// since the process started.
    far_seen: Mutex<HashMap<u64, FarWaits>>,
    /// This round's far skips to try once the message pass is over, and the
    /// sessions that accepted a message in it. Emptied after every round.
    far_round: Mutex<FarRound>,
    /// Test aid: the minute [`Self::this_minute`] reads instead of the clock.
    #[cfg(test)]
    minute: Mutex<Option<u64>>,
    /// Test aid: the second [`Self::this_second`] reads instead of the clock.
    #[cfg(test)]
    now: Mutex<Option<u64>>,
    /// Test aid: the milliseconds [`Self::room_clock`] reads instead of the
    /// clock.
    #[cfg(test)]
    room_now: Mutex<Option<u64>>,
    /// Test aid: how many far skips this instance tried.
    #[cfg(test)]
    far_tries: std::sync::atomic::AtomicU32,
    /// Test aid: how many times this instance stored a far-skip wait.
    #[cfg(test)]
    far_writes: std::sync::atomic::AtomicU32,
    /// Test aid: the request deadline of the last connection `connect` made,
    /// as the connection holds it.
    #[cfg(test)]
    pub(crate) last_deadline: Mutex<Option<Duration>>,
    /// Test aid: drop every withdrawal notice of D1 as a build before it
    /// does (it reads reason 5 as unknown).
    #[cfg(test)]
    ignore_withdrawals: std::sync::atomic::AtomicBool,
}

/// Time bounds of the network layer (docs/NET-MESSAGING.md, section 7).
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// Bound of one relay request as a whole.
    request_deadline: Duration,
    /// Time one round may spend on relay requests before it stops starting
    /// new ones.
    round_budget: Duration,
    /// Longest wait between two retransmissions of one message.
    retransmit_cap: Duration,
    /// How long a session sees messages far ahead in its chain, accepting
    /// nothing, before a far skip is tried (tracker R-14).
    far_skip_wait: Duration,
    /// How long a mailbox page may be worked through once the round's budget
    /// is spent, counted from when the page was read.
    page_grace: Duration,
    /// Least time between two restarts of the session accepted from one
    /// contact.
    restart_interval: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            request_deadline: relay::client::REQUEST_DEADLINE,
            round_budget: ROUND_BUDGET,
            retransmit_cap: RETRANSMIT_CAP,
            far_skip_wait: FAR_SKIP_WAIT,
            page_grace: PAGE_GRACE,
            restart_interval: RESTART_INTERVAL,
        }
    }
}

/// The answers to messages that arrive again ([`NetworkMessenger::answer_due`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Answer {
    /// A receipt for messages accepted before.
    Receipt,
    /// A GONE for messages beyond recall.
    Gone,
}

/// The answers of one kind on one session so far (`answered`).
#[derive(Default)]
struct Answered {
    /// The session (`ArciumCore::session_origin`).
    origin: [u8; 32],
    /// The minute of the last answer.
    last: u64,
    /// How many went since the contact last sent something new.
    times: u32,
}

/// Messages of one session that wait for an answer (`noted`).
#[derive(Default)]
struct Noted {
    /// The session they were found on (`ArciumCore::session_origin`);
    /// `None` while that could not be read
    /// ([`NetworkMessenger::note_unplaced`]).
    origin: Option<[u8; 32]>,
    ids: Vec<[u8; 32]>,
}

impl Noted {
    /// Adds `found` in id order, each message once, up to
    /// [`NOTED_PER_SESSION`] in all.
    fn add(&mut self, mut found: Vec<[u8; 32]>) {
        found.sort_unstable();
        found.dedup();
        let known: HashSet<[u8; 32]> = self.ids.iter().copied().collect();
        found.retain(|id| !known.contains(id));
        found.truncate(NOTED_PER_SESSION.saturating_sub(self.ids.len()));
        self.ids.append(&mut found);
    }
}

/// What an accepted message is, to the receipt it is owed
/// ([`NetworkMessenger::owe_receipt`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold {
    /// A text: it stays in the inbox for the application.
    Text,
    /// An OPEN: it leaves the inbox once its receipt is committed.
    Open,
    /// A rekey carrier: as an OPEN.
    Rekey,
}

/// The messages of one session without a receipt yet (`owed`), in the order
/// found, each once.
#[derive(Default)]
struct Owed {
    ids: Vec<([u8; 32], Hold)>,
    known: HashSet<[u8; 32]>,
}

/// The room left for answers to one contact (`rooms`): bytes times
/// [`ANSWER_WINDOW`] in milliseconds, so that it grows by whole numbers, and
/// the reading of [`NetworkMessenger::room_clock`] it was counted at.
struct AnswerRoom {
    units: u64,
    at: u64,
}

/// The time over which [`ANSWER_ROOM_PER_WINDOW`] comes back: the two
/// periods after which a relay gives a sender the room of a deleted envelope
/// back at the latest (`relay::server::ROOM_PERIOD`; tracker R-93).
pub(crate) const ANSWER_WINDOW: Duration = Duration::from_secs(2 * relay::server::ROOM_PERIOD.as_secs());
const ANSWER_WINDOW_MS: u64 = ANSWER_WINDOW.as_millis() as u64;

/// The room for answers to one contact that comes back in one
/// [`ANSWER_WINDOW`], evenly over it, in bytes as a relay counts them for
/// their sender ([`relay_charge`]): a sixteenth of what a relay lets one
/// sender hold by default. The relay's own setting is not known here: on a
/// relay with a lower one, the share is larger.
///
/// Counted against it (tracker R-97), since a contact decides how many of
/// each this device sends: a receipt that names fewer than
/// [`wire::MAX_RECEIPT_IDS`] messages accepted, every receipt and GONE for
/// messages that arrived again, every answer to a rekey offer, and every
/// session this device starts with the contact ([`SESSION_START_CHARGE`];
/// tracker R-98). A receipt
/// that names [`wire::MAX_RECEIPT_IDS`] messages newly accepted is not: each
/// of them cost the contact an envelope of its own under the relay's cap for
/// it, about 37 times what its line in that receipt costs this device.
pub(crate) const ANSWER_ROOM_PER_WINDOW: u64 = relay::server::DEFAULT_MAX_SENDER_BYTES as u64 / 16;

/// The most room for answers to one contact that is saved up: about 195
/// receipts for one message each, sent as their messages arrive.
pub(crate) const ANSWER_ROOM_SAVED: u64 = 512 * 1024;

/// The room for answers to each contact in a new process: about 24 receipts
/// for one message each. Less than [`ANSWER_ROOM_SAVED`], since what was used
/// before is not known and a phone starts the process often.
pub(crate) const ANSWER_ROOM_AT_START: u64 = 64 * 1024;

/// What an envelope of `len` bytes counts for its sender under a V2 relay's
/// cap for one sender (`relay::server`, `sender_charge`).
pub(crate) const fn relay_charge(len: usize) -> u64 {
    (len + relay::server::ENVELOPE_COST + relay::server::MAILBOX_COST) as u64
}

/// The room for answers that answers to repeats leave for the receipts of new
/// messages: six for one message each. Whoever writes the mailbox can repeat
/// old messages, or make ones that look late, and would otherwise keep the
/// room empty when a new message comes.
pub(crate) const ANSWER_ROOM_FOR_RECEIPTS: u64 = 6 * relay_charge(wire::BUCKETS[0]);

/// What a session this device starts counts ([`relay_charge`]): its handshake
/// and its OPEN. A contact decides how many it draws: it can refuse each
/// handshake, and each refusal starts the next session (tracker R-98).
pub(crate) const SESSION_START_CHARGE: u64 =
    relay_charge(wire::HANDSHAKE_ENVELOPE) + relay_charge(wire::BUCKETS[0]);

/// What a carrier of a rekey answer counts ([`relay_charge`]).
pub(crate) const ANSWER_CARRIER_CHARGE: u64 = relay_charge(wire::ANSWER_CARRIER_ENVELOPE);

/// The most messages a receipt or GONE names when the room does not allow
/// one for all that wait: what the envelope a size below the largest such
/// answer holds.
pub(crate) fn ids_a_size_below() -> usize {
    wire::ids_fitting(wire::ids_envelope_len(wire::MAX_RECEIPT_IDS) / 2)
}

/// Longest wait, in minutes, between two answers of one kind on one session
/// ([`NetworkMessenger::answer_due`]).
pub(crate) const ANSWER_CAP_MINUTES: u64 = 60;

/// Messages of one session that wait for an answer of one kind, at most
/// ([`NetworkMessenger::commit_answers`]): four answers' worth.
pub(crate) const NOTED_PER_SESSION: usize = 4 * wire::MAX_RECEIPT_IDS;

/// Least time between two refusals to one contact.
pub(crate) const REFUSAL_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Least time between two restarts of the session accepted from one contact
/// ([`NetworkMessenger::restart_due`]).
pub(crate) const RESTART_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Time one sync round may spend on relay requests (L2). Checked before every
/// page of a mailbox pass after its first and before every send. Each pass
/// still reads its first page, works through it for at most [`PAGE_GRACE`]
/// and deletes what it processed, so a round
/// that ran out ends within this budget plus a few request deadlines
/// (the request in flight, each pass's first page and deletion) and those
/// two graces, plus the work on local state after the passes. A
/// `sync_conversations` round has one such budget as a whole: that of its
/// first `sync` (tracker R-67, `chat.rs`).
pub(crate) const ROUND_BUDGET: Duration = Duration::from_secs(120);

/// How long a page of the mailbox may be worked through past the round's
/// budget, from when it was read. On a slow link, where the budget goes to the
/// requests, a round still moves on by what it gets through in that time: 256
/// texts, a whole page, took about 2 s in a debug build on a server, and were
/// not timed on a phone. It bounds a page whose envelopes a contact made
/// costly.
pub(crate) const PAGE_GRACE: Duration = Duration::from_secs(10);

/// Longest wait between two retransmissions of one message or handshake
/// (L3). The wait starts at `retransmit_after` and doubles with every send.
pub(crate) const RETRANSMIT_CAP: Duration = Duration::from_secs(5 * 60);

/// Far skips tried per sync round, over all sessions (tracker R-14). Each
/// may derive up to `MAX_FAR_SKIP` chain keys per chain before its message
/// authenticates; a session gets at most one of them.
pub(crate) const FAR_TRIES_PER_ROUND: usize = 4;

/// How long a session must see messages far ahead in its chain without
/// accepting one before a far skip is tried (tracker R-14): two of the
/// longest waits between retransmissions. A gap that the sender's
/// retransmissions fill, as after a relay lost or expired the start of a
/// long run of texts, is then filled first, and its texts are delivered
/// rather than skipped: with an honest relay and a sender that keeps
/// syncing, only a gap nothing fills is skipped. A relay that withholds
/// the start of a run for longer can still have it skipped
/// (`docs/NET-MESSAGING.md` section 8).
pub(crate) const FAR_SKIP_WAIT: Duration = Duration::from_secs(2 * 5 * 60);

/// Chains per session whose far-skip wait is kept (tracker R-14). Whoever
/// can write to the mailbox can name more keys than this "from" a contact,
/// so a genuine chain's wait may be dropped and start again once that many
/// forged keys are judged between two passes in which the genuine chain is
/// (its message being the session's first far message of the pass; a
/// forgery placed ahead of it takes that). A far skip is then held back for
/// as long as the writer keeps doing it, and for up to `FAR_SKIP_WAIT`
/// after it stops.
pub(crate) const FAR_CHAINS_PER_SESSION: usize = 4;

/// How many messages of chains a session no longer knows it notes (R-21,
/// `NetworkMessenger::forgotten_seen`), as a GONE names at most 256 ids. A
/// flood of forged ones pushes a genuine note out, so its text is named
/// only after two more arrivals (docs/NET-MESSAGING.md section 8).
pub(crate) const FORGOTTEN_SEEN_PER_SESSION: usize = 256;

/// The deadline of one round's relay requests, and whether it stopped any
/// work in this round.
#[derive(Debug)]
struct Budget {
    deadline: Instant,
    cut: std::cell::Cell<bool>,
}

impl Budget {
    fn new(budget: Duration) -> Self {
        Self::until(Instant::now() + budget)
    }

    fn until(deadline: Instant) -> Self {
        Self {
            deadline,
            cut: std::cell::Cell::new(false),
        }
    }

    /// Whether more work may start. A `false` is remembered: the round then
    /// reports that it was cut short.
    fn left(&self) -> bool {
        let left = Instant::now() < self.deadline;
        if !left {
            self.cut.set(true);
        }
        left
    }

    /// Until when the page just read may be worked through: the budget's end,
    /// or `grace` from now if that is later.
    fn page_end(&self, grace: Duration) -> Instant {
        self.deadline.max(Instant::now() + grace)
    }

    /// Whether the page that ends at `end` may be worked through further. A
    /// `false` is remembered, as by [`left`](Self::left).
    fn page_left(&self, end: Instant) -> bool {
        let left = Instant::now() < end;
        if !left {
            self.cut.set(true);
        }
        left
    }
}

/// The report line of a round its budget cut short. Not a network error: the
/// relay was reached, and the next round continues.
pub(crate) const BUDGET_EXHAUSTED: &str = "round budget exhausted: the rest follows in the next round";

/// The report line for each pending message given up unsent because its
/// envelope is longer than a relay stores (tracker R-26). Not a network
/// error. It names no recipient.
pub(crate) const TOO_LARGE_GIVEN_UP: &str = "gave up a pending message too large for the relay";

/// The recipients the relay refused to store an envelope for in one round,
/// and with which codes.
#[derive(Debug, Default)]
struct RelayRefusals {
    recipients: Vec<[u8; 32]>,
    codes: Vec<ErrorCode>,
}

impl RelayRefusals {
    fn note(&mut self, recipient: [u8; 32], code: ErrorCode) {
        if !self.recipients.contains(&recipient) {
            self.recipients.push(recipient);
        }
        if !self.codes.contains(&code) {
            self.codes.push(code);
        }
    }

    /// The round's report line, if the relay refused anything. Not a network
    /// error: the relay was reached. It names no recipient.
    fn line(&self) -> Option<String> {
        let n = self.recipients.len();
        (n > 0).then(|| {
            let codes: Vec<String> = self.codes.iter().map(|c| format!("{c:?}")).collect();
            let noun = if n == 1 { "recipient" } else { "recipients" };
            format!("relay refused {n} {noun}: {}", codes.join(", "))
        })
    }
}

/// A received text and its message id, the text in a wiping owner.
pub(crate) type PendingText = (MessageId, Zeroizing<Vec<u8>>);

fn peer_key(peer: &[u8]) -> Result<[u8; 32], CoreError> {
    peer.try_into().map_err(|_| CoreError::InvalidKey {
        msg: "expected a 32-byte peer identity key".into(),
    })
}

/// The handle a session with `peer` is stored under: 8 bytes of a hash of
/// its key. Two keys can share one, and the record under a handle names one
/// peer, so a handle taken from here says nothing about whose session it
/// holds: [`NetworkMessenger::has_session_with`] and
/// [`NetworkMessenger::handle_for`] ask.
pub(crate) fn handle_of(peer: &[u8; 32]) -> u64 {
    let handle = core_crypto::session_handle::local_session_handle(peer);
    #[cfg(test)]
    let handle = handle & handle_hook::mask();
    handle
}

fn network(e: ClientError) -> CoreError {
    CoreError::Network {
        kind: failure_of(&e),
        msg: e.to_string(),
    }
}

/// The kind of a relay client's failure on any request but AUTH
/// ([`auth_failure_of`]). A refusal is `BadAnswer` here: a SEND's refusal
/// never comes this way (`outbox::send_to` handles it and the round goes
/// on), and this build's relay refuses nothing else that this layer sends
/// after its AUTH.
fn failure_of(e: &ClientError) -> RelayFailure {
    match e {
        ClientError::Network(_) => RelayFailure::Unreachable,
        ClientError::Tls(_) if e.key_not_proven() => RelayFailure::KeyNotProven,
        // A handshake that failed otherwise: what answered was no TLS 1.3
        // relay, and nothing says who it was.
        ClientError::Tls(_) => RelayFailure::Unreachable,
        ClientError::Protocol(_) | ClientError::Unexpected | ClientError::Refused(_) => RelayFailure::BadAnswer,
        ClientError::Auth(_) => RelayFailure::AuthFailed,
    }
}

/// The kind of a failed AUTH: `AuthFailed` when the relay refused it or
/// none could be made, and otherwise what the failure is anyway (a
/// connection that broke during it is `Unreachable`, not a refusal).
fn auth_failure_of(e: &ClientError) -> RelayFailure {
    match e {
        ClientError::Refused(_) => RelayFailure::AuthFailed,
        e => failure_of(e),
    }
}

enum Fate {
    Delete,
    Keep,
}

/// Most envelopes one pass over the mailbox considers: a whole mailbox of this
/// repository's relay, whose capacity is at most this (`serve` refuses more).
/// Senders that delete what a round read and append as fast as it reads, or
/// a relay that is not this one, can keep the rest out of this round's reach,
/// as a relay can by withholding them.
pub(crate) const MAX_SCAN_ENVELOPES: usize = DEFAULT_MAX_MAILBOX;

/// Most pages one pass reads: enough for [`MAX_SCAN_ENVELOPES`] in pages of
/// [`MIN_PAGE`], the fewest a relay returns while more follow (4096 / 15,
/// rounded up: 274). With two passes, a round makes at most
/// `2 * MAX_SCAN_PAGES` FETCH_AFTER requests.
pub(crate) const MAX_SCAN_PAGES: usize = MAX_SCAN_ENVELOPES.div_ceil(MIN_PAGE);

/// What one publishing of a round sends (`outbox::publish_pending`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Publish {
    /// Only what the relay has not accepted in this process's lifetime.
    /// Before the mailbox is read: a receipt may wait there for anything
    /// sent before.
    New,
    /// Everything that is due: that, and what is due again.
    Due,
}

/// Which envelopes a pass over the mailbox processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pass {
    Handshakes,
    /// Everything that is not a handshake.
    Messages,
}

#[uniffi::export]
impl NetworkMessenger {
    /// `relay_address` is a V2 connection string,
    /// `arcium-relay-v2:<host>:<port>:<tls_pin>:<auth_pk>` (TLS to the pinned
    /// key; this device authenticates for its own mailbox and bundle), or,
    /// for development and tests only, `host:port` of a V1 relay (no TLS, no
    /// authentication). A string with the V2 prefix that does not parse is
    /// never tried as V1, and a V1 string is tried only as a well-formed
    /// `host:port` (`check_v1`): for any other string every network call
    /// fails with `Network`, as it does for an address that cannot be
    /// reached. A failed TLS handshake (a
    /// key other than the pinned one) and a refused AUTH are `Network` errors
    /// too. A pending message or handshake is sent
    /// again by `sync` once `retransmit_after_ms` has passed without its
    /// receipt, and again after twice as long each time, up to 5 minutes.
    /// Every single read, write and flush on the relay connection times out
    /// after `timeout_ms`, every request as a whole after 30 s, and a round
    /// stops starting requests after 120 s (docs/NET-MESSAGING.md, section 7).
    ///
    /// A relay whose host is an onion name (`*.onion`) is reached only
    /// through the Tor client embedded in the app, started at the first
    /// connection (which waits for it, up to 120 s), never directly; the
    /// connect then waits up to 60 s and each request as a whole up to 60 s
    /// (docs/NET-MESSAGING.md, section 3a). Any other relay is reached
    /// directly, as before.
    #[uniffi::constructor]
    pub fn new(
        core: Arc<ArciumCore>,
        relay_address: String,
        retransmit_after_ms: u64,
        timeout_ms: u64,
    ) -> Arc<Self> {
        let onion = Arc::new(tor::ProcessTor {
            dir: core.tor_dir.clone(),
        });
        Self::with_paths(core, relay_address, retransmit_after_ms, timeout_ms, onion, Arc::new(TcpConnector))
    }

    /// Publishes this device's prekey bundle, creating prekeys first if none
    /// exist yet, and rotating the signed prekey first if that is due
    /// (`ArciumCore::maintain_prekeys`, tracker R-6). The one-time prekey is
    /// not replaced here, except once, the first time on a store an earlier
    /// build wrote (`ArciumCore::replace_prekey_once`).
    pub fn publish_prekeys(&self) -> Result<(), CoreError> {
        self.core.require_switched()?;
        let mut conn = self.connect_owner()?;
        self.put_bundle(&mut conn)
    }

    /// Starts a session with the pinned contact `peer`: fetches its bundle,
    /// refuses it with `UnsupportedProtocolVersion` unless it is of version
    /// 3 (a contact that has not updated yet publishes an earlier one) and
    /// with `PeerIdentityMismatch` unless both identity keys equal the
    /// pinned card, runs X3DH version 3, and commits the session and its OPEN
    /// message in one transaction, so the OPEN is always the session's
    /// first message (`pn` = 0, `n` = 0), the only one the contact makes the
    /// session from: no crash, failure or other thread can commit anything
    /// on the session before it. The handshake and the OPEN message are sent
    /// by `sync`.
    pub fn start_session(&self, peer: Vec<u8>) -> Result<(), CoreError> {
        self.core.require_switched()?;
        let peer = peer_key(&peer)?;
        let card = self.require_contact(&peer)?;
        let handle = handle_of(&peer);
        match self.core.session_peer(handle)? {
            Some(owner) if owner == peer => return Err(CoreError::SessionAlreadyExists { session_id: handle }),
            // Another contact's session holds the handle: none can be made
            // under it, and the bundle need not be fetched to learn that.
            Some(_) => return Err(CoreError::SessionIdCollision { session_id: handle }),
            None => {}
        }
        // GET_BUNDLE needs no AUTH, and this connection makes none.
        let bundle = self
            .connect()?
            .get_bundle(peer)
            .map_err(network)?
            .ok_or(CoreError::PeerBundleUnavailable)?;
        let parsed = unpack_prekey_bundle(&bundle)?.bundle;
        if parsed.identity_pk.to_bytes() != card.dh_pk
            || parsed.signing_pk.to_bytes() != card.signing_pk
        {
            return Err(CoreError::PeerIdentityMismatch);
        }
        // The OPEN message's id names the handshake: a session that replaces
        // an abandoned one (after a refusal) needs an OPEN of its own, and
        // the abandoned one's send record would answer for a shared id.
        let open = Payload::Open.encode()?;
        crash_point("start_before_commit");
        self.core.establish_session_initiator_with_first(
            handle,
            &bundle,
            FirstMessage {
                client_id: &|handshake| client_id::open(handshake),
                plaintext: &open,
            },
            self.this_second(),
        )?;
        Ok(())
    }

    /// Commits the text `text` for `peer` under the application's own id for
    /// it (1 to 63 bytes). Repeating a call with the same id sends nothing new
    /// and reports where the first one stands. `sync` transmits it. An id
    /// already used by `chat_send` for this peer is refused, and an id used
    /// here is then refused by `chat_send`: both commit under the same client
    /// id, and the history must only follow its own messages. The id stays
    /// taken by `send_text` even if this call then fails (for example with
    /// no session yet); repeating it is how to send. A text longer than
    /// `wire::MAX_CONTENT` bytes does not fit the largest envelope size and
    /// is refused (`InvalidArgument`) before the id is taken.
    pub fn send_text(
        &self,
        peer: Vec<u8>,
        client_message_id: Vec<u8>,
        text: Vec<u8>,
    ) -> Result<SentText, CoreError> {
        let text = Zeroizing::new(text);
        self.core.require_switched()?;
        let peer = peer_key(&peer)?;
        self.require_contact(&peer)?;
        if client_message_id.is_empty() || client_message_id.len() > 63 {
            return Err(CoreError::InvalidClientMessageId);
        }
        if text.len() > wire::MAX_CONTENT {
            return Err(CoreError::InvalidArgument {
                msg: format!("a message holds at most {} bytes", wire::MAX_CONTENT),
            });
        }
        self.claim_for_send_text(&peer, &client_message_id)?;
        self.send_committed_text(&peer, &client_message_id, text)
    }

    /// Texts from `peer` accepted and not yet marked read, in order. The same
    /// text can appear again after a crash if it was not marked read:
    /// delivery to the application is at least once, and `message_id`
    /// identifies a repeat.
    pub fn received_texts(&self, peer: Vec<u8>) -> Result<Vec<ReceivedText>, CoreError> {
        self.core.require_switched()?;
        // The application's copy of each text is made here, at the boundary,
        // and nowhere earlier.
        Ok(self
            .pending_texts(&peer_key(&peer)?)?
            .into_iter()
            .map(|(message_id, text)| ReceivedText {
                message_id: message_id.to_vec(),
                text: PlaintextBytes(text.to_vec()),
            })
            .collect())
    }

    /// Marks a received text as durably processed by the application.
    ///
    /// Its receipt is committed first if it has none yet. A round commits
    /// it at its end (`commit_receipts`), but a text read before that, or
    /// after a crash, or one whose receipt the room for answers to the
    /// contact did not allow yet, is in the inbox without one. A text marked
    /// read without a receipt would leave its sender waiting, since a
    /// repeated message is answered only if the original was
    /// (`receipt_again`). If the room allows no receipt now
    /// ([`Self::answer_ids`]; tracker R-97), nothing is marked and `false`
    /// is returned: the text stays among [`received_texts`](Self::received_texts)
    /// until a round has committed its receipt, and is marked then.
    pub fn mark_read(&self, peer: Vec<u8>, message_id: Vec<u8>) -> Result<bool, CoreError> {
        self.core.require_switched()?;
        let key = peer_key(&peer)?;
        let handle = self.handle_for(&key)?;
        if let Ok(id) = <[u8; 32]>::try_from(message_id.as_slice()) {
            // One read in the usual case; the inbox only without a receipt.
            if self.core.prior_send(&key, &client_id::receipt(&id, 0))?.is_none()
                && self
                    .pending_texts(&key)?
                    .iter()
                    .any(|(m, _)| m.as_slice() == id.as_slice())
            {
                if self.answer_ids(handle, 1, 0) == 0 {
                    return Ok(false);
                }
                if matches!(self.receipt(handle, &id, 0)?, SendResult::Sent { .. }) {
                    self.spend_room(handle, relay_charge(wire::ids_envelope_len(1)));
                }
            }
        }
        self.core.acknowledge_incoming(handle, message_id)
    }

    /// Ids of own texts to `peer` still waiting for the peer's receipt.
    pub fn undelivered(&self, peer: Vec<u8>) -> Result<Vec<Vec<u8>>, CoreError> {
        self.core.require_switched()?;
        let handle = self.handle_for(&peer_key(&peer)?)?;
        Ok(self
            .core
            .pending_outgoing_all(handle)?
            .into_iter()
            .filter(|m| m.client_message_id.first() == Some(&client_id::TEXT))
            .map(|m| m.message_id)
            .collect())
    }

    /// One round with the relay: publish the bundle, send whatever is
    /// pending and was never sent, fetch this device's mailbox and process
    /// it, make the rekey offer or answer a session's state calls for
    /// (`rekey`), send those and the receipts the round produced, and send
    /// again what is still pending and due (before the fetch too, after a
    /// round that ended early). Local state stays consistent
    /// whatever fails; the report lists the failures. No round runs before
    /// the store has been switched to version 3
    /// (`ArciumCore::require_switched`): the report then holds that error,
    /// and nothing was sent or fetched.
    pub fn sync(&self) -> SyncReport {
        self.sync_until(None).0
    }
}

impl NetworkMessenger {
    /// [`Self::sync`], with the round's budget ending at `until` if that
    /// comes before the budget's own end; also returns when the round's
    /// budget ends, if the round opened its connection
    /// (`sync_conversations`, tracker R-67).
    pub(crate) fn sync_until(&self, until: Option<Instant>) -> (SyncReport, Option<Instant>) {
        let mut report = SyncReport::default();
        let mut relay_refusals = RelayRefusals::default();
        let mut deadline = None;
        if let Err(e) = self.sync_round(&mut report, &mut relay_refusals, until, &mut deadline) {
            report.failed(&e);
        }
        // After every round, also one that failed part way: a relay that
        // breaks each round must not keep this record growing (R-22).
        if let Err(e) = self.prune_sent() {
            report.failed(&e);
        }
        // Nor the messages found beyond recall in a round that failed before
        // naming them: the contact sends them again, and they are found again.
        self.gone.lock().expect("gone").clear();
        // Nor, for the same reason, the messages to receipt again.
        self.again.lock().expect("again").clear();
        // Nor the messages still without a receipt: they are in the inbox.
        self.owed.lock().expect("owed").clear();
        *self.far_round.lock().expect("far_round") = FarRound::default();
        report.errors.extend(relay_refusals.line());
        (report, deadline)
    }

    /// [`Self::new`], with onion relays reached through `onion` instead of
    /// the process's Tor client and other relays through `direct` instead of
    /// TCP: tests pass stand-ins.
    pub(crate) fn with_paths(
        core: Arc<ArciumCore>,
        relay_address: String,
        retransmit_after_ms: u64,
        timeout_ms: u64,
        onion: Arc<dyn tor::OnionPath>,
        direct: Arc<dyn Connector + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            core,
            relay: Relay::parse(relay_address),
            onion,
            direct,
            timeout: Duration::from_millis(timeout_ms),
            retransmit_after: Duration::from_millis(retransmit_after_ms),
            last_sent: Mutex::new(HashMap::new()),
            refused: Mutex::new(HashMap::new()),
            refusals: Mutex::new(Refusals::default()),
            overdue_seen: Mutex::new(HashSet::new()),
            restarts: Mutex::new(HashMap::new()),
            gone: Mutex::new(HashMap::new()),
            again: Mutex::new(HashMap::new()),
            noted: Mutex::new(HashMap::new()),
            answered: Mutex::new(HashMap::new()),
            owed: Mutex::new(HashMap::new()),
            rooms: Mutex::new(HashMap::new()),
            forgotten_seen: Mutex::new(HashMap::new()),
            far_seen: Mutex::new(HashMap::new()),
            far_round: Mutex::new(FarRound::default()),
            #[cfg(test)]
            minute: Mutex::new(None),
            #[cfg(test)]
            now: Mutex::new(None),
            #[cfg(test)]
            room_now: Mutex::new(None),
            #[cfg(test)]
            far_tries: std::sync::atomic::AtomicU32::new(0),
            #[cfg(test)]
            far_writes: std::sync::atomic::AtomicU32::new(0),
            #[cfg(test)]
            last_deadline: Mutex::new(None),
            #[cfg(test)]
            ignore_withdrawals: std::sync::atomic::AtomicBool::new(false),
            limits: Mutex::new(Limits::default()),
            resume: Mutex::new(Resume::default()),
            repeats_owed: std::sync::atomic::AtomicBool::new(false),
            turn: Mutex::new(None),
        })
    }

    /// [`send_text`](Self::send_text) for a text already held in a wiping
    /// owner, which it takes. The text moves into the payload (wiped once
    /// encoded); `send_committed` borrows the encoded payload, a wiping owner
    /// wiped when this returns, on every exit.
    pub(super) fn send_committed_text(
        &self,
        peer: &[u8; 32],
        client_message_id: &[u8],
        text: Zeroizing<Vec<u8>>,
    ) -> Result<SentText, CoreError> {
        self.require_contact(peer)?;
        let payload = Payload::Text(text).encode()?;
        let sent = self.core.send_committed(
            self.handle_for(peer)?,
            &client_id::text(client_message_id),
            &payload,
        )?;
        Ok(match sent {
            SendResult::Sent { message } | SendResult::AlreadyPending { message } => SentText {
                message_id: message.message_id,
                state: TextState::Pending,
            },
            SendResult::AlreadyAcknowledged { message_id } => SentText {
                message_id,
                state: TextState::Delivered,
            },
            SendResult::Abandoned { message_id } => SentText {
                message_id,
                state: TextState::Abandoned,
            },
        })
    }

    /// A connection to the relay that makes no AUTH: enough for GET_BUNDLE.
    /// A V2 relay stores a SEND only from a connection authenticated as the
    /// envelope's sender (tracker R-9), so every SEND goes on
    /// [`Self::connect_owner`].
    ///
    /// An onion relay is reached only through [`Self::onion`] (Tor), and its
    /// requests get [`tor::ONION_REQUEST_DEADLINE`]; if Tor cannot be had,
    /// the connection fails, and nothing is tried directly.
    fn connect(&self) -> Result<Connection, CoreError> {
        let onion = self.relay.is_onion();
        let mut conn = match &self.relay {
            Relay::V1(addr) if onion => Connection::connect_with(&*self.onion.connector()?, addr, self.timeout),
            Relay::V1(addr) => Connection::connect_with(&*self.direct, addr, self.timeout),
            Relay::V2(addr) if onion => Connection::connect_v2_with(&*self.onion.connector()?, addr, self.timeout),
            Relay::V2(addr) => Connection::connect_v2_with(&*self.direct, addr, self.timeout),
            Relay::Invalid(e) => {
                return Err(CoreError::Network {
                    msg: e.to_string(),
                    kind: RelayFailure::BadAddress,
                })
            }
        }
        .map_err(network)?;
        conn.set_request_deadline(self.request_deadline());
        #[cfg(test)]
        {
            *self.last_deadline.lock().expect("last_deadline") = Some(conn.request_deadline());
        }
        Ok(conn)
    }

    /// The bound of each request as a whole: [`tor::ONION_REQUEST_DEADLINE`]
    /// for an onion relay, the configured one (30 s) for any other.
    pub(crate) fn request_deadline(&self) -> Duration {
        if self.relay.is_onion() {
            tor::ONION_REQUEST_DEADLINE
        } else {
            self.limits().request_deadline
        }
    }

    /// A connection that acts for this device's own mailbox and bundle
    /// (FETCH, FETCH_AFTER, DELETE, PUT_BUNDLE). On a V2 relay it makes AUTH
    /// as this device's identity key right after connecting; a V1 relay has
    /// no authentication.
    fn connect_owner(&self) -> Result<Connection, CoreError> {
        let mut conn = self.connect()?;
        if matches!(self.relay, Relay::V2(_)) {
            self.authenticate(&mut conn)?;
        }
        Ok(conn)
    }

    /// AUTH on `conn` as this device's identity key, once. The identity
    /// secret stays in [`ArciumCore`]: it writes the DH output with the
    /// relay's auth key into the relay client's buffer, and the client
    /// derives the tag from it and wipes it. A refused AUTH (the relay's
    /// answer, or no usable DH output) is a `Network` error and is not
    /// retried: the caller's operation, or the round, ends with it. Its text
    /// names authentication, so it reads apart from a later operation the
    /// relay refuses.
    fn authenticate(&self, conn: &mut Connection) -> Result<(), CoreError> {
        let our = self.core.our_identity_pk()?;
        let mut failed = None;
        // Without a usable DH output the buffer stays all zeros, which the
        // client refuses without sending anything; `failed` says why.
        let authenticated = conn.authenticate(our, |auth_pk, out| match self.core.identity_dh(auth_pk, out) {
            Ok(true) => {}
            Ok(false) => {
                failed = Some(CoreError::Network {
                    msg: "cannot authenticate to the relay: its auth key is of low order".into(),
                    kind: RelayFailure::AuthFailed,
                });
            }
            Err(e) => failed = Some(e),
        });
        if let Some(e) = failed {
            return Err(e);
        }
        authenticated.map_err(|e| CoreError::Network {
            kind: auth_failure_of(&e),
            msg: format!("relay authentication failed: {e}"),
        })
    }

    fn limits(&self) -> Limits {
        *self.limits.lock().expect("limits")
    }

    /// Test aid: the bounds of `docs/NET-MESSAGING.md` section 7, scaled.
    #[cfg(test)]
    pub(crate) fn set_limits(&self, request_deadline: Duration, round_budget: Duration, retransmit_cap: Duration) {
        let mut limits = self.limits.lock().expect("limits");
        *limits = Limits {
            request_deadline,
            round_budget,
            retransmit_cap,
            ..*limits
        };
    }

    /// Test aid: the least time between two restarts accepted from one
    /// contact ([`RESTART_INTERVAL`] otherwise).
    #[cfg(test)]
    pub(crate) fn set_restart_interval(&self, interval: Duration) {
        self.limits.lock().expect("limits").restart_interval = interval;
    }

    /// Test aid: the least time between two restarts accepted from one
    /// contact.
    #[cfg(test)]
    pub(crate) fn restart_interval(&self) -> Duration {
        self.limits().restart_interval
    }

    /// Test aid: the time a page may be worked through past the budget
    /// ([`PAGE_GRACE`]).
    #[cfg(test)]
    pub(crate) fn set_page_grace(&self, grace: Duration) {
        self.limits.lock().expect("limits").page_grace = grace;
    }

    /// Test aid: drop withdrawal notices as a build before D1 does.
    #[cfg(test)]
    pub(crate) fn set_ignore_withdrawals(&self, ignore: bool) {
        self.ignore_withdrawals.store(ignore, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    fn ignores_withdrawals(&self) -> bool {
        self.ignore_withdrawals.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test aid: the wait before a far skip ([`FAR_SKIP_WAIT`]).
    #[cfg(test)]
    pub(crate) fn set_far_skip_wait(&self, wait: Duration) {
        self.limits.lock().expect("limits").far_skip_wait = wait;
    }

    /// Whether this device holds a session with `peer`: one is stored under
    /// the peer's handle and is registered to `peer`. A session of another
    /// contact whose key has the same handle ([`handle_of`]) is not one.
    pub(super) fn has_session_with(&self, peer: &[u8; 32]) -> Result<bool, CoreError> {
        Ok(self.core.session_peer(handle_of(peer))? == Some(*peer))
    }

    /// `peer`'s handle, for a call that acts on the session under it.
    /// Refused with `NoSession`, as the core answers when there is none, if
    /// the handle is registered to another identity: that session is another
    /// contact's, and the core, which takes the handle alone, would send,
    /// read or remove on it in `peer`'s name. With no session under the
    /// handle the core answers as before. (Checked here, not in the
    /// transaction of the call that follows: a session of the other contact
    /// made in between is not seen. `add_contact` refuses a card that would
    /// share a handle, so that needs two such contacts pinned by an earlier
    /// build or by two processes at once, and that timing.)
    pub(super) fn handle_for(&self, peer: &[u8; 32]) -> Result<u64, CoreError> {
        let handle = handle_of(peer);
        match self.core.session_peer(handle)? {
            Some(owner) if owner != *peer => Err(CoreError::NoSession { session_id: handle }),
            _ => Ok(handle),
        }
    }

    fn require_contact(&self, peer: &[u8; 32]) -> Result<Card, CoreError> {
        let store = self.core.store.lock().map_err(|_| CoreError::Storage {
            msg: "mutex poisoned".into(),
        })?;
        pinned(&store, peer)?.ok_or(CoreError::UnknownContact)
    }

    /// Publishes the bundle: the one-time prekey replaced once for option B,
    /// then the prekey record created or its signed prekey rotated if due
    /// (tracker R-6), then the bundle exported and stored by the relay, then
    /// that acceptance recorded, from which the signed prekey ages. The
    /// bundle is exported only here, right after the rotation check (the
    /// rotation after a one-time-prekey change relies on it,
    /// `export_prekey_bundle`). Any failure ends the round.
    fn put_bundle(&self, conn: &mut Connection) -> Result<(), CoreError> {
        self.core.replace_prekey_once()?;
        let now = self.this_second();
        self.core.maintain_prekeys(now)?;
        crash_point("bundle_after_maintain");
        let bundle = self.core.export_prekey_bundle()?;
        let crate::ParsedBundle { version, bundle: parsed } =
            unpack_prekey_bundle(&bundle).map_err(|_| CoreError::Storage {
                msg: "exported bundle is malformed".into(),
            })?;
        let pair = crate::prekey_id_for(version, &parsed.signed_prekey_pk, &parsed.pq_prekey_pk);
        conn.put_bundle(self.core.our_identity_pk()?, bundle)
            .map_err(network)?;
        crash_point("bundle_after_put");
        self.core.note_prekeys_published(&pair, now)
    }

    /// Contacts that have a session, with its handle.
    fn sessions(&self) -> Result<Vec<([u8; 32], u64)>, CoreError> {
        let mut out = Vec::new();
        for peer in self.core.contacts()? {
            let peer = peer_key(&peer)?;
            if self.has_session_with(&peer)? {
                out.push((peer, handle_of(&peer)));
            }
        }
        Ok(out)
    }

    fn sync_round(
        &self,
        report: &mut SyncReport,
        relay_refusals: &mut RelayRefusals,
        until: Option<Instant>,
        deadline: &mut Option<Instant>,
    ) -> Result<(), CoreError> {
        self.core.require_switched()?;
        // Taken, so that a round that fails anywhere starts the next one
        // from the beginning; set again below only by a round cut short.
        let from = std::mem::take(&mut *self.resume.lock().expect("resume"));
        // A commit whose outcome is unknown leaves its session unresolved,
        // and every send on it is refused until `recover_session`. Receiving
        // recovers it (`process`), but the sends below come first, and one
        // refusal ends the round for every contact; so recover here. (By
        // the handle alone, whoever holds it: an unresolved commit may be
        // the one that creates the session.)
        for peer in self.core.contacts()? {
            self.core.recover_if_unresolved(handle_of(&peer_key(&peer)?))?;
        }
        let sessions = self.sessions()?;
        // Local recovery first: receipts or OPEN messages committed before a
        // crash, and receipts for texts accepted before one.
        for (_, handle) in &sessions {
            self.settle_inbox(*handle, report)?;
        }
        // Also here, not only at the end: rounds that all end early would
        // otherwise never commit them.
        self.commit_receipts(report);
        // One connection for the whole round, authenticated on V2: the round
        // publishes the bundle and reads and deletes from the mailbox.
        let mut conn = self.connect_owner()?;
        // The round's budget counts its requests, from when its connection is
        // open: not the wait for it, which for an onion relay can include
        // Tor's first start (up to 120 s, section 3a). Within a
        // `sync_conversations` round it ends no later than that round's.
        let mut budget = Budget::new(self.limits().round_budget);
        if let Some(until) = until {
            budget.deadline = budget.deadline.min(until);
        }
        *deadline = Some(budget.deadline);
        // Before anything is read from the mailbox, and fatal: no handshake
        // or message is processed in a round whose bundle publication and
        // its record did not both succeed. A handshake is answered only
        // under a signed prekey that is current or the previous one, and
        // only a published one ages into rotation (tracker R-6).
        self.put_bundle(&mut conn)?;
        // Before the mailbox is read, only what was never sent: a round the
        // budget or an error cuts short has still sent it. What was sent
        // before is sent again after the read (below), which may bring its
        // receipt; unless a round before this one began its first
        // publishing and did not get that far (`repeats_owed`).
        let first = if self.repeats_owed.load(std::sync::atomic::Ordering::SeqCst) {
            Publish::Due
        } else {
            Publish::New
        };
        // From here until the last publishing is through, whatever ends the
        // round may leave what is due again unsent: a failed send in this
        // first publishing or in the withdrawals as much as the read. (A
        // round that ends before here sent nothing, as before this order.)
        self.repeats_owed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.publish_pending(&mut conn, &sessions, first, &budget, relay_refusals, report)?;
        // Before the mailbox: once a late copy of a session the contact gave
        // up is accepted below, this device holds a session and sends no
        // notice, while the contact may hold the session it names all the
        // same.
        self.send_withdrawals(&mut conn, &budget, relay_refusals, report)?;

        let our = self.core.our_identity_pk()?;
        // Handshakes before messages, so a session exists for what follows:
        // first every handshake in the part of the mailbox scanned, then
        // everything else in that same part.
        let all = Span {
            from: from.handshakes,
            until: u64::MAX,
        };
        let handshakes = self.scan(&mut conn, our, Pass::Handshakes, all, &budget, report)?;
        // Messages only as far as the handshakes were read (in this round or,
        // after a cut, in the rounds before it).
        let messages = if handshakes.reached > 0 {
            let read = Span {
                from: from.messages,
                until: handshakes.reached,
            };
            self.scan(&mut conn, our, Pass::Messages, read, &budget, report)?
        } else {
            ScanEnd {
                reached: from.messages,
                complete: true,
            }
        };
        if !(handshakes.complete && messages.complete) {
            // Cut short: the next round continues where each pass stopped,
            // so both move on even when a page holds nothing but kept
            // envelopes. Once both reach the end, a round starts over.
            *self.resume.lock().expect("resume") = Resume {
                handshakes: handshakes.reached,
                messages: messages.reached,
            };
        }
        self.far_pass(report);
        self.send_refusals(&mut conn, &budget, relay_refusals, report)?;
        // Receipts for what was accepted first: they take the room for
        // answers before the answers to repeats do.
        self.commit_receipts(report);
        crash_point("after_receipts");
        self.commit_answers(Answer::Gone, report);
        self.commit_answers(Answer::Receipt, report);
        let sessions = self.sessions()?;
        // The rekey of version 3: after this round's messages, before the
        // outbox is published (`rekey`).
        self.rekey_pass(&sessions, handshakes.complete && messages.complete, report);
        // Receipts, GONE messages and carriers produced above, the first
        // messages of new sessions, and whatever is due again now that the
        // mailbox was read: a text whose receipt it held is no longer
        // pending.
        self.publish_pending(&mut conn, &sessions, Publish::Due, &budget, relay_refusals, report)?;
        if budget.cut.get() {
            // What this round processed is committed and deleted; the rest
            // stays on the relay (or in the outbox) for the next round.
            report.errors.push(BUDGET_EXHAUSTED.into());
        } else {
            self.repeats_owed.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    /// Test aid: the minute [`Self::this_minute`] reads (`None`: the clock).
    #[cfg(test)]
    pub(crate) fn set_minute(&self, minute: Option<u64>) {
        *self.minute.lock().expect("minute") = minute;
    }

    /// Test aid: the second [`Self::this_second`] reads (`None`: the clock).
    #[cfg(test)]
    pub(crate) fn set_now(&self, now: Option<u64>) {
        *self.now.lock().expect("now") = now;
    }

    /// Test aid: the milliseconds [`Self::room_clock`] reads (`None`: the
    /// clock).
    #[cfg(test)]
    pub(crate) fn set_room_clock(&self, ms: Option<u64>) {
        *self.room_now.lock().expect("room_now") = ms;
    }

    /// Test aid: sets the room for answers to the contact under `handle`.
    #[cfg(test)]
    pub(crate) fn set_answer_room(&self, handle: u64, bytes: u64) {
        let at = self.room_clock();
        self.rooms.lock().expect("rooms").insert(
            handle,
            AnswerRoom {
                units: bytes * ANSWER_WINDOW_MS,
                at,
            },
        );
    }

    /// Test aid: [`Self::spend_room`].
    #[cfg(test)]
    pub(crate) fn spend_room_for_test(&self, handle: u64, bytes: u64) {
        self.spend_room(handle, bytes);
    }

    /// What the room for answers grows by: this device's clock
    /// ([`Self::this_millis`]), which goes on while the device sleeps (an
    /// `Instant` does not, and a phone that sleeps most of the time would
    /// give a contact almost no room). A clock set forward gives at most
    /// [`ANSWER_ROOM_SAVED`] at once; one set back gives nothing, and the
    /// room grows on from there. No contact sets it.
    fn room_clock(&self) -> u64 {
        #[cfg(test)]
        if let Some(ms) = *self.room_now.lock().expect("room_now") {
            return ms;
        }
        self.this_millis()
    }

    /// The room left, in bytes ([`relay_charge`]), for answers to the contact
    /// under `handle`: [`ANSWER_ROOM_AT_START`] in a new process, growing by
    /// [`ANSWER_ROOM_PER_WINDOW`] in each [`ANSWER_WINDOW`] up to
    /// [`ANSWER_ROOM_SAVED`], less what [`Self::spend_room`] took.
    pub(crate) fn answer_room(&self, handle: u64) -> u64 {
        let now = self.room_clock();
        let mut rooms = self.rooms.lock().expect("rooms");
        let room = rooms.entry(handle).or_insert(AnswerRoom {
            units: ANSWER_ROOM_AT_START * ANSWER_WINDOW_MS,
            at: now,
        });
        let grown = now.saturating_sub(room.at).saturating_mul(ANSWER_ROOM_PER_WINDOW);
        room.units = room.units.saturating_add(grown).min(ANSWER_ROOM_SAVED * ANSWER_WINDOW_MS);
        room.at = now;
        room.units / ANSWER_WINDOW_MS
    }

    /// Whether the room for answers to `peer` allows this device to start a
    /// session with it now ([`SESSION_START_CHARGE`]; tracker R-98). Asked
    /// before every start this layer makes by itself: after a refusal, after
    /// a withdrawal or a reset, and for a queued text. Whatever the reason, so
    /// that no reason is a way around it: a refusal that finds no room leaves
    /// the start to the same later rounds as a reset does. (The exported
    /// [`Self::start_session`] does not ask: the application calls it, no
    /// contact does.)
    pub(super) fn room_to_start(&self, peer: &[u8; 32]) -> bool {
        self.answer_room(handle_of(peer)) >= SESSION_START_CHARGE
    }

    /// Takes what a session start counts from the room for answers to
    /// `peer`, after this layer started one.
    pub(super) fn spend_room_to_start(&self, peer: &[u8; 32]) {
        self.spend_room(handle_of(peer), SESSION_START_CHARGE);
    }

    /// Takes `bytes` from the room for answers to the contact under
    /// `handle`, after an answer was committed.
    pub(super) fn spend_room(&self, handle: u64, bytes: u64) {
        self.answer_room(handle);
        if let Some(room) = self.rooms.lock().expect("rooms").get_mut(&handle) {
            room.units = room.units.saturating_sub(bytes.saturating_mul(ANSWER_WINDOW_MS));
        }
    }

    /// How many of `waiting` messages one receipt or GONE to the contact
    /// under `handle` may name now, by the room for answers: all of them (at
    /// most [`wire::MAX_RECEIPT_IDS`]); if the room does not allow the
    /// largest envelope, as many as the size below it holds; 0 if it allows
    /// neither. The room of an answer to a rekey offer that the session owes
    /// is left for it, so that receipts cannot hold a rekey up; and
    /// `leave` besides ([`ANSWER_ROOM_FOR_RECEIPTS`] for an answer to
    /// repeats).
    pub(super) fn answer_ids(&self, handle: u64, waiting: usize, leave: u64) -> usize {
        let all = waiting.min(wire::MAX_RECEIPT_IDS);
        let owes_answer = self
            .core
            .rekey_status(handle, self.this_second())
            .is_ok_and(|status| status.answer_owed);
        let kept = if owes_answer { ANSWER_CARRIER_CHARGE } else { 0 };
        let room = self.answer_room(handle).saturating_sub(kept + leave);
        [all, all.min(ids_a_size_below())]
            .into_iter()
            .find(|ids| *ids > 0 && relay_charge(wire::ids_envelope_len(*ids)) <= room)
            .unwrap_or(0)
    }

    /// Minutes since the Unix epoch: the round of a receipt or GONE sent
    /// again, and what the waits between them count ([`Self::answer_due`]).
    fn this_minute(&self) -> u64 {
        #[cfg(test)]
        if let Some(minute) = *self.minute.lock().expect("minute") {
            return minute;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0)
    }

    /// Milliseconds since the Unix epoch, 0 before it: the far-skip waits
    /// (tracker R-14), which go on across a restart, and the room for answers
    /// ([`Self::room_clock`]). Not monotonic: a clock
    /// set forward shortens a wait, one set back before a chain's first
    /// sighting starts it again (docs/NET-MESSAGING.md section 8).
    fn this_millis(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    /// Seconds since the Unix epoch, 0 before it: the age of the signed
    /// prekey (`ArciumCore::maintain_prekeys`), of the switch's wait
    /// for a contact (`chat::switch_seen_key`), and the clock of the rekey
    /// schedule (a session's start and its offers; `rekey`). Not monotonic: a rotation
    /// is due when this clock reads the rotation period or more from the
    /// recorded time, in either direction (docs/NET-MESSAGING.md section 8,
    /// "Clocks"), and the switch's wait over when it reads a day or more
    /// from the sighting, in either direction.
    fn this_second(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = *self.now.lock().expect("now") {
            return now;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Test aid: aborts the process (no unwinding, no destructors) when
/// `ARCIUM_NET_CRASH_AT` names `point`. Compiled into tests only.
fn crash_point(_point: &str) {
    #[cfg(test)]
    if std::env::var("ARCIUM_NET_CRASH_AT").as_deref() == Ok(_point) {
        std::process::abort();
    }
}

/// Errors after which the same input may succeed later.
fn transient(e: &CoreError) -> bool {
    matches!(
        e,
        CoreError::Storage { .. }
            | CoreError::SessionConflict { .. }
            | CoreError::CommitOutcomeUnknown { .. }
            | CoreError::RepeatableOutcomeUnknown { .. }
            | CoreError::SessionUnresolved { .. }
    )
}

/// Test hook: the bits of a handle that [`handle_of`] keeps, on this thread.
/// With fewer than all of them, contacts share handles, which two real keys
/// do with probability 2^-64.
#[cfg(test)]
pub(crate) mod handle_hook {
    use std::cell::Cell;

    thread_local! {
        static MASK: Cell<u64> = const { Cell::new(u64::MAX) };
    }

    pub(crate) fn set_mask(mask: u64) {
        MASK.with(|m| m.set(mask));
    }

    pub(super) fn mask() -> u64 {
        MASK.with(Cell::get)
    }
}

/// Lets a test act on the relay between the pages of a scan: after each
/// FETCH_AFTER, before its envelopes are processed.
#[cfg(test)]
pub(crate) mod scan_hook {
    use super::Pass;
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(Pass, usize)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(f: impl FnMut(Pass, usize) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(crate) fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn run(pass: Pass, page: usize) {
        HOOK.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f(pass, page);
            }
        });
    }
}

/// Lets a test act before each envelope a pass selects is processed.
#[cfg(test)]
pub(crate) mod envelope_hook {
    use super::Pass;
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(Pass)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(f: impl FnMut(Pass) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(crate) fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn run(pass: Pass) {
        HOOK.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f(pass);
            }
        });
    }
}

/// Lets a test act in the far pass (R-14): before each far try, and after a
/// message read with one was accepted, before it is settled.
#[cfg(test)]
pub(crate) mod far_hook {
    use std::cell::RefCell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Stage {
        BeforeTry,
        BeforeSettle,
    }

    type Hook = Box<dyn FnMut(Stage, u64)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(f: impl FnMut(Stage, u64) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(crate) fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn run(stage: Stage, handle: u64) {
        HOOK.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f(stage, handle);
            }
        });
    }
}

#[cfg(test)]
mod tests;
