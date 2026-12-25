//! The relay: an untrusted store-and-forward mailbox per recipient key, plus
//! one published prekey bundle per owner key. It serves from memory, and
//! optionally keeps everything in a SQLite file ([`RelayConfig::db`]).
//!
//! # Retention policy
//!
//! An envelope stays in its recipient's mailbox until the recipient deletes it
//! or it is older than [`RelayConfig::ttl`]. Without [`RelayConfig::db`],
//! nothing is written to disk and a restart loses every mailbox and bundle.
//! With it, every accepted envelope, deletion and bundle is committed to that
//! SQLite file before the request is answered, and a restart loads what is
//! stored there (`crate::disk`). A mailbox holds at most
//! [`RelayConfig::max_mailbox`] envelopes, at most [`DEFAULT_MAX_MAILBOX`]: a
//! reader's scan of one round covers that many, so a larger mailbox could hide
//! entries behind the ones it keeps (`serve` refuses such a configuration). A
//! SEND to a full mailbox is refused with `FULL`, never by dropping an older
//! envelope, and so is a SEND that would take the relay's stored envelopes
//! past [`RelayConfig::max_total_bytes`] in all, so a flood of SENDs to many
//! keys cannot exhaust its memory or disk. That cap counts what an envelope
//! and its mailbox cost beside the bytes ([`ENVELOPE_COST`],
//! [`MAILBOX_COST`]): otherwise envelopes of a few bytes, each to a key of
//! its own, would take many times the memory it names. On V2, where the
//! sender of a stored envelope is authenticated, a SEND is refused with
//! `FULL` too once its sender's stored envelopes would count more than
//! [`RelayConfig::max_sender_bytes`], whatever mailboxes they are in
//! (`sender_charge`; tracker R-54): one key then holds only that part of
//! the cap. Whoever makes more keys holds more; a key costs nothing. The room
//! of an envelope its recipient deleted is not given back at once, which
//! would show its sender when that was (tracker R-93): it comes back at one of
//! the relay's daily marks ([`ROOM_PERIOD`]), the same moments for every
//! sender: the first after the deletion, but not before the second after the
//! envelope was last sent; or when the envelope would have expired, if that
//! is sooner (`State::kept`). A mailbox exists in memory only
//! while it holds an envelope: a SEND that is refused adds none, and one
//! whose last envelope is deleted or expires is removed (tracker R-60). An
//! expired envelope is dropped when its mailbox is next sent to or fetched
//! from, and, so that envelopes for keys nobody reads hold that cap at most
//! about a minute past the TTL, from every mailbox when a SEND to a mailbox
//! that is not full would pass the cap or what its sender may hold (at most
//! once a minute, `State::sweep_expired`). With [`RelayConfig::db`], when an
//! envelope is deleted or expires its row is overwritten and the database's
//! write-ahead log is cut before the request is answered; `crate::disk`
//! says what that leaves.
//!
//! A bundle stays until its owner replaces it. All bundles together take at
//! most [`RelayConfig::max_bundle_bytes`] ([`BUNDLE_COST`] counted for
//! each): a PUT_BUNDLE that would pass it is stored, and the bundles put
//! longest ago are dropped for it (tracker R-43). A device puts its bundle
//! in every round, so the bundles dropped first are those of devices that
//! have been away longest; until such a device is back, nobody can start a
//! conversation with it. Refusing the new bundle instead would stop the
//! round of the device that sent it. Whoever puts bundles for enough keys
//! of its own between two rounds of a device pushes that device's out as
//! well, until its next round; and which bundles are gone shows the order
//! in which their owners last put one.
//! A SEND of bytes identical to an
//! envelope still stored for that recipient stores nothing new, and is
//! answered as a new envelope is: the one byte OK, and with [`RelayConfig::db`]
//! only after a commit (the stored row written again, unchanged but for the
//! period it was last sent in), so that
//! neither the answer's bytes nor the disk write it waits for show whether
//! the bytes were stored before. Stored bytes are found by their SHA-256
//! (`Mailbox`), at a cost that does not depend on what the mailbox holds.
//! The answer time may still differ a little (another SQL statement, memory
//! freed or kept); `docs/NET-MESSAGING.md` gives what was measured. FULL
//! still shows a full mailbox to a new envelope only.
//!
//! A full mailbox is a denial of service anyone who can reach the relay can
//! cause: on V1 SEND is not authenticated, and on V2 any key may
//! authenticate and send as itself. Paging with FETCH_AFTER does not
//! change that: it lets a reader get past envelopes it leaves in place, not
//! receive envelopes the relay refused to store.
//!
//! Delivery does not depend on the relay keeping anything: senders keep every
//! message until the recipient's end-to-end receipt arrives, and retransmit.
//!
//! # Versions
//!
//! [`serve`] speaks `RELAY_PROTOCOL_V1` on plain TCP. No authentication:
//! anyone who can reach it can read or delete any mailbox and replace any
//! bundle. No TLS: a network observer sees what the relay sees. It stays for
//! development builds and for the failure-injection tests, which inspect
//! plaintext frames; release builds of the app accept only V2.
//!
//! [`serve_v2`] speaks `RELAY_PROTOCOL_V2` (`crate::protocol`): TLS 1.3 with
//! the relay's pinned key (`crate::tls`), and FETCH, FETCH_AFTER, DELETE and
//! PUT_BUNDLE only for the owner who authenticated on that connection
//! (`crate::auth`), and SEND only of an envelope that names that owner as
//! its sender (tracker R-9). Same state, same limits, same persistence.
//!
//! # What it does not do
//!
//! Neither version keeps anything from the relay's operator, who can read or
//! delete any mailbox and replace any bundle. None of that exposes plaintext
//! or keys (envelopes are end-to-end encrypted and bundles are verified by the
//! fetcher against an out-of-band identity), but it can withhold, delay,
//! reorder, replay or drop messages. Stored envelopes are kept as received,
//! not encrypted again at rest. Each open connection holds a thread and two
//! descriptors until it closes, stays idle for 60 s, blocks a write for 60 s
//! (a client that sends and does not read), takes longer than
//! [`RelayConfig::request_timeout`] over one request and its answer, or, in
//! V2, has not finished its TLS handshake within
//! [`RelayConfig::handshake_timeout`] or not made a valid AUTH within
//! [`RelayConfig::auth_timeout`] after it. These bounds hold for the whole
//! step, however the bytes are spread over it (`Timed`), so a client that
//! trickles them holds its place no longer. A client that connects again, or
//! that makes AUTH with a key of its own and goes on sending requests, can
//! still hold places. Until a V2
//! connection has made a valid AUTH, the relay keeps at most the first 65
//! bytes of a request frame (`PRE_AUTH_FRAME`, the length of AUTH): the rest
//! of a longer frame passes through a fixed buffer of 4 KiB and is dropped,
//! and the frame is refused as it was when the relay held it whole; a frame
//! announcing more than [`MAX_FRAME`] closes the connection, as before. So
//! such a connection no longer makes the relay hold a frame of up to
//! [`MAX_FRAME`] (tracker R-59). At most
//! [`RelayConfig::max_connections`] are open, and at most
//! [`RelayConfig::max_connections_per_address`] from one address, which is
//! an IPv4 address or an IPv6 /64 network (`counted_as`); one
//! beyond either is closed at once. That bounds what one address can hold,
//! not what many can. A closed connection releases both descriptors; when no
//! descriptor is left, the accept loop waits instead of spinning. A
//! connection the system refuses a thread (a task limit of the service or
//! its container below the connection limit, or no memory for a stack) is
//! closed at once too, and the relay goes on accepting. Log lines name keys by
//! their first four bytes, and never contain a challenge, an exported key or
//! an AUTH tag.
//!
//! # Failures inside the relay
//!
//! A connection gives its place under both limits back however it ends, also
//! when its thread panics (`Place`). A line that cannot be written to
//! stderr (a full disk, a reader that is gone) is dropped, and stops no
//! request, no connection and not the accept loop (`say`). A reader that
//! holds the other end of a pipe and does not read it is another matter: once
//! the pipe is full the write waits, and with [`RelayConfig::log`] the whole
//! relay with it. A thread that panics
//! while it holds the relay's state may leave that half changed, so nothing
//! is served from it again: the accept loop ends at the next connection, and
//! with it [`RelayHandle::wait`], whose exit code the `arcium-relay` binary
//! ends with, so that a service manager starts it again. What was answered
//! as stored is in the database by then, if there is one.

// `eprintln!` panics when stderr cannot be written: `say` instead.
#![deny(clippy::print_stderr)]

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::ops::Bound;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::auth::{verify_auth_tag, RelayKeys, AUTH_LEN, EXPORTER_LABEL};
use crate::disk::{now_ms, Disk, KeptRow, LoadedEnvelope, LoadedKept};
use crate::protocol::*;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Envelopes one mailbox holds: 1 to [`DEFAULT_MAX_MAILBOX`] (the
    /// default). [`serve`] refuses any other value.
    pub max_mailbox: usize,
    pub ttl: Duration,
    /// Test aid: log an alert if a stored envelope contains these bytes, so a
    /// test can assert that a known plaintext never reached the relay.
    pub canary: Option<Vec<u8>>,
    /// Log one line per request (keys shortened, sizes, sequence numbers).
    pub log: bool,
    /// SQLite file that keeps mailboxes and bundles across restarts; `None`
    /// keeps everything in memory only.
    pub db: Option<PathBuf>,
    /// Most bytes all mailboxes together may take; a SEND beyond it is
    /// refused with `FULL`. Counted are each envelope's bytes and
    /// [`ENVELOPE_COST`], and [`MAILBOX_COST`] for each mailbox that holds
    /// one; on V2 also [`SENDER_COST`] and [`KEPT_COST`]. At least [`MIN_TOTAL_BYTES`] ([`serve`] refuses less).
    pub max_total_bytes: usize,
    /// V2: most bytes the envelopes one sender has stored may count; a SEND
    /// beyond it is refused with `FULL`. Each of the sender's envelopes
    /// counts its bytes, [`ENVELOPE_COST`] and [`MAILBOX_COST`], as if it had
    /// a mailbox of its own (`sender_charge`); one its recipient deleted
    /// goes on counting for up to two days ([`ROOM_PERIOD`]). At least
    /// [`MIN_SENDER_BYTES`] ([`serve`] refuses less). Not applied on V1,
    /// which knows no sender.
    pub max_sender_bytes: usize,
    /// Most bytes all bundles together may take: each bundle's bytes and
    /// [`BUNDLE_COST`]. A PUT_BUNDLE that would pass it drops the bundles
    /// put longest ago first. At least [`MIN_BUNDLE_BYTES`] ([`serve`]
    /// refuses less).
    pub max_bundle_bytes: usize,
    /// Most connections open at once; at least 1.
    pub max_connections: usize,
    /// Most connections open at once from one address (`counted_as`: an
    /// IPv4 address, or an IPv6 /64 network); at least 1.
    pub max_connections_per_address: usize,
    /// V2: how long a connection may take to finish its TLS handshake.
    pub handshake_timeout: Duration,
    /// V2: how long a connection may stay open after its TLS handshake
    /// without a valid AUTH, whatever it sends or asks meanwhile (GET_BUNDLE
    /// needs no AUTH and is answered within this time).
    pub auth_timeout: Duration,
    /// How long one request may take, from the answer before it until its own
    /// answer is written: the wait for it included, on V1 and, once a valid
    /// AUTH was made, on V2.
    pub request_timeout: Duration,
}

/// The default [`RelayConfig::max_total_bytes`]: 1 GiB.
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 1 << 30;
/// What one stored envelope counts under [`RelayConfig::max_total_bytes`]
/// beside its bytes: its number, time and digest, its place in the two maps of
/// its [`Mailbox`] and the allocator's overhead. Rounded up from the most they
/// take (`tests/memory.rs` measures it), which is when the mailbox's index
/// holds about nine places for each envelope ([`give_back_room`]).
pub const ENVELOPE_COST: usize = 640;
/// What one mailbox counts under [`RelayConfig::max_total_bytes`], however few
/// envelopes it holds: its key, its place in the map of mailboxes (about nine
/// places at most, [`give_back_room`]) and the smallest size of its own two
/// maps. Rounded up as [`ENVELOPE_COST`] is.
pub const MAILBOX_COST: usize = 1792;
/// What one sender with a stored envelope, or with room kept for a deleted
/// one ([`KEPT_COST`]), counts under [`RelayConfig::max_total_bytes`] on V2,
/// however many it has: its key and its count in the map of senders, at about nine places
/// at most ([`give_back_room`]). Rounded up as [`ENVELOPE_COST`] is.
pub const SENDER_COST: usize = 448;
/// What the room kept for one deleted envelope counts under
/// [`RelayConfig::max_total_bytes`] on V2 until its sender has it back: its
/// place in a B-tree, whose nodes are at least about half full. Rounded up
/// from what it takes (`tests/memory.rs` measures it), and less than
/// [`ENVELOPE_COST`], so a deletion always makes room under that cap.
pub const KEPT_COST: usize = 320;
/// How far apart the relay's daily marks lie, at which senders get back the
/// room of envelopes their recipients deleted (tracker R-93). The marks are
/// the same for every sender: marks of its own for each would give many keys
/// many marks, and a random delay would average out over many envelopes.
///
/// An envelope's room does not come back at the first mark after it was last
/// sent, only at a later one ([`release_period`]). Otherwise a sender that
/// sends its envelopes one by one over a period would see at its end which
/// of them the recipient's last round had deleted, and so when that round
/// was. As it is, every envelope of one period comes back at one mark if the
/// recipient deleted them in the period after it, whenever in it that was.
/// What still shows is in which periods the recipient deletes; and, one
/// period later, the time of its last round before a whole period without
/// one, to within the spacing of the envelopes sent before.
pub const ROOM_PERIOD: Duration = Duration::from_secs(24 * 3600);
/// The smallest [`RelayConfig::max_total_bytes`]: one envelope of the largest
/// size, in a mailbox of its own, from one sender.
pub const MIN_TOTAL_BYTES: usize = MAX_ENVELOPE + ENVELOPE_COST + MAILBOX_COST + SENDER_COST;
/// The default [`RelayConfig::max_sender_bytes`]: 64 MiB, a sixteenth of the
/// default [`RelayConfig::max_total_bytes`].
pub const DEFAULT_MAX_SENDER_BYTES: usize = 1 << 26;
/// The smallest [`RelayConfig::max_sender_bytes`]: one envelope of the
/// largest size.
pub const MIN_SENDER_BYTES: usize = MAX_ENVELOPE + ENVELOPE_COST + MAILBOX_COST;
/// What one stored bundle counts under [`RelayConfig::max_bundle_bytes`]
/// beside its bytes: its owner's key twice, its turn twice, its place in the
/// map of bundles (about nine places at most, [`give_back_room`]) and in
/// their order, and the allocator's overhead. Rounded up from the most they
/// take (`tests/memory.rs` measures it).
pub const BUNDLE_COST: usize = 768;
/// The default [`RelayConfig::max_bundle_bytes`]: 256 MiB.
pub const DEFAULT_MAX_BUNDLE_BYTES: usize = 1 << 28;
/// The smallest [`RelayConfig::max_bundle_bytes`]: one bundle of the largest
/// size.
pub const MIN_BUNDLE_BYTES: usize = MAX_BUNDLE + BUNDLE_COST;
/// The default [`RelayConfig::max_connections`].
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
/// The default [`RelayConfig::max_connections_per_address`].
pub const DEFAULT_MAX_CONNECTIONS_PER_ADDRESS: usize = 32;

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_mailbox: DEFAULT_MAX_MAILBOX,
            ttl: Duration::from_secs(7 * 24 * 3600),
            canary: None,
            log: false,
            db: None,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_sender_bytes: DEFAULT_MAX_SENDER_BYTES,
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_connections_per_address: DEFAULT_MAX_CONNECTIONS_PER_ADDRESS,
            handshake_timeout: Duration::from_secs(10),
            // As long as the app gives one request at most (60 s, for a relay
            // at an onion address): it makes AUTH, or its one GET_BUNDLE,
            // right after connecting.
            auth_timeout: Duration::from_secs(60),
            // The longest wait for a request ([`IDLE_TIMEOUT`]) and the
            // app's 60 s for the request itself.
            request_timeout: Duration::from_secs(120),
        }
    }
}

/// One stored envelope.
struct Stored {
    at: Instant,
    bytes: Vec<u8>,
    /// SHA-256 of `bytes`, its key in [`Mailbox::by_digest`].
    digest: [u8; 32],
    /// The period in which these bytes were last sent ([`State::period`]),
    /// on V2.
    sent: u64,
}

/// One recipient's stored envelopes by sequence number, and the number of
/// each by the SHA-256 of its bytes. A SEND finds the same bytes stored by
/// one hash and one map lookup, at a cost that does not depend on what the
/// mailbox holds: a search comparing the SEND with every stored envelope
/// took time that grew with their number and likeness, so the answer time
/// showed whether bytes were still stored. Two different envelopes with the
/// same SHA-256 would count as the same bytes; finding such a pair is
/// finding a SHA-256 collision.
#[derive(Default)]
struct Mailbox {
    entries: BTreeMap<u64, Stored>,
    by_digest: HashMap<[u8; 32], u64>,
    /// The most digests held since `by_digest` last gave room back
    /// ([`give_back_room`]).
    most: usize,
}

/// Gives back the room of `map` once it holds fewer than half of `most`, the
/// most entries it held since it last did: a map keeps the room of the most
/// it ever held, which the costs counted under
/// [`RelayConfig::max_total_bytes`] do not include. At least as many
/// entries went before it as are moved, so a removal stays cheap on
/// average. `most` is counted here because `capacity` does not tell the
/// room: it leaves out places freed by a removal that cannot be used again
/// before the map is rebuilt.
///
/// Until then a map holds at most about nine places for each entry. It
/// doubles only when more than half of the places it may fill (7/8 of all)
/// hold entries, the rest being such lost places, so it has at most 32/7
/// places for each of `most`, and down to half of those are left.
fn give_back_room<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>, most: &mut usize) {
    if 2 * map.len() < *most {
        map.shrink_to_fit();
        *most = map.len();
    }
}

impl Mailbox {
    fn insert(&mut self, seq: u64, at: Instant, bytes: Vec<u8>, digest: [u8; 32], sent: u64) {
        self.by_digest.insert(digest, seq);
        self.entries.insert(seq, Stored { at, bytes, digest, sent });
        self.most = self.most.max(self.by_digest.len());
    }

    /// Removes envelope `seq` and returns it, if it was stored.
    fn remove(&mut self, seq: u64) -> Option<Stored> {
        let stored = self.entries.remove(&seq)?;
        if self.by_digest.get(&stored.digest) == Some(&seq) {
            self.by_digest.remove(&stored.digest);
        }
        give_back_room(&mut self.by_digest, &mut self.most);
        Some(stored)
    }

    /// The number of the stored envelope whose bytes have SHA-256 `digest`.
    fn find(&self, digest: &[u8; 32]) -> Option<u64> {
        self.by_digest.get(digest).copied()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// What an envelope of `len` bytes counts in [`State::total_bytes`].
fn charge(len: usize) -> usize {
    len + ENVELOPE_COST
}

/// What an envelope of `len` bytes counts for its sender under
/// [`RelayConfig::max_sender_bytes`]: [`charge`] and a mailbox, as if each
/// envelope had one of its own. A sender chooses its recipients, so every
/// envelope may open a mailbox; counted this way, what a sender's envelopes
/// take of [`RelayConfig::max_total_bytes`] is never more than what is
/// counted for it here, plus its [`SENDER_COST`].
fn sender_charge(len: usize) -> usize {
    charge(len) + MAILBOX_COST
}

/// The sender field of a stored envelope ([`ENVELOPE_SENDER`]), if it is
/// long enough to have one. On V2 this is the key that sent it: a SEND is
/// stored only if the field names the authenticated owner
/// ([`Session::screen`]).
fn sender_field(envelope: &[u8]) -> Option<Key> {
    envelope.get(ENVELOPE_SENDER)?.try_into().ok()
}

/// An envelope that left a mailbox, without its bytes.
struct Removed {
    seq: u64,
    len: usize,
    /// Its sender field.
    sender: Option<Key>,
    /// When it was stored.
    at: Instant,
    digest: [u8; 32],
    /// The period in which it was last sent.
    sent: u64,
}

impl Removed {
    fn new(seq: u64, stored: &Stored) -> Self {
        Self {
            seq,
            len: stored.bytes.len(),
            sender: sender_field(&stored.bytes),
            at: stored.at,
            digest: stored.digest,
            sent: stored.sent,
        }
    }
}

/// Names an envelope by its recipient and the SHA-256 of its bytes, without
/// showing the recipient: the key of [`State::kept`].
pub(crate) type Tag = [u8; 32];

fn tag(recipient: &Key, digest: &[u8; 32]) -> Tag {
    Sha256::new()
        .chain_update(b"arcium relay kept room")
        .chain_update(recipient)
        .chain_update(digest)
        .finalize()
        .into()
}

/// The room an envelope that left its mailbox still takes of what its sender
/// may hold ([`State::kept`]).
struct Kept {
    sender: Key,
    /// The envelope's length.
    len: usize,
    /// When the envelope was stored: its room is kept no longer than the
    /// envelope would have been.
    at: Instant,
    /// The period at whose start it comes back ([`release_period`]).
    until: u64,
}

/// The period at whose start the room of an envelope last sent in period
/// `sent` and deleted in `deleted` comes back: the next one, but never the
/// one right after `sent` ([`ROOM_PERIOD`]).
fn release_period(sent: u64, deleted: u64) -> u64 {
    deleted.saturating_add(1).max(sent.saturating_add(2))
}

/// The period a wall clock at `wall_ms` is in, for a relay whose marks lie
/// `phase` milliseconds from midnight UTC.
fn period_at(wall_ms: u64, phase: u64) -> u64 {
    wall_ms.saturating_add(phase) / ROOM_PERIOD_MS
}

const ROOM_PERIOD_MS: u64 = ROOM_PERIOD.as_millis() as u64;

/// A random point of [`ROOM_PERIOD`], in milliseconds: how far a relay's
/// daily marks lie from midnight UTC. Marks at a time everyone knows would
/// show a sender that watches its room come back what the host's wall clock
/// says.
fn room_phase() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| io::Error::other(format!("no randomness for the daily mark: {e}")))?;
    Ok(u64::from_le_bytes(bytes) % ROOM_PERIOD_MS)
}

/// The stored bundles, and the order they were last put in.
#[derive(Default)]
struct Bundles {
    /// Each owner's bundle and its turn, the key of its place in `order`.
    by_owner: HashMap<Key, (u64, Vec<u8>)>,
    /// The owners by turn: the first is the one whose PUT_BUNDLE is longest
    /// ago. After a restart the turns follow the order the bundles were
    /// first stored in, until their owners put them again.
    order: BTreeMap<u64, Key>,
    next_turn: u64,
    /// What they count under [`RelayConfig::max_bundle_bytes`].
    bytes: usize,
    /// The most bundles held since `by_owner` last gave room back
    /// ([`give_back_room`]).
    most: usize,
}

impl Bundles {
    /// What a bundle of `len` bytes counts.
    fn charge(len: usize) -> usize {
        len + BUNDLE_COST
    }

    fn get(&self, owner: &Key) -> Option<&Vec<u8>> {
        self.by_owner.get(owner).map(|(_, bundle)| bundle)
    }

    fn turn(&mut self) -> u64 {
        self.next_turn += 1;
        self.next_turn
    }

    /// `owner` put the bundle it has stored again: it is now the last to go.
    fn put_again(&mut self, owner: &Key) {
        let turn = self.turn();
        if let Some((at, _)) = self.by_owner.get_mut(owner) {
            self.order.remove(at);
            *at = turn;
            self.order.insert(turn, *owner);
        }
    }

    /// The owners whose bundles go, longest ago first, so that `owner`'s
    /// bundle of `len` bytes fits under `cap` in place of the one it has, if
    /// any. Never `owner` itself.
    fn to_drop(&self, owner: &Key, len: usize, cap: usize) -> Vec<Key> {
        let held = self.get(owner).map_or(0, |b| Self::charge(b.len()));
        let mut bytes = self.bytes - held + Self::charge(len);
        let mut dropped = Vec::new();
        for other in self.order.values().filter(|other| *other != owner) {
            if bytes <= cap {
                break;
            }
            bytes -= self.get(other).map_or(0, |b| Self::charge(b.len()));
            dropped.push(*other);
        }
        dropped
    }

    /// Stores (or replaces) `owner`'s bundle, as the last to go.
    fn insert(&mut self, owner: Key, bundle: Vec<u8>) {
        self.remove(&owner);
        let turn = self.turn();
        self.bytes += Self::charge(bundle.len());
        self.order.insert(turn, owner);
        self.by_owner.insert(owner, (turn, bundle));
        self.most = self.most.max(self.by_owner.len());
    }

    fn remove(&mut self, owner: &Key) {
        if let Some((turn, bundle)) = self.by_owner.remove(owner) {
            self.order.remove(&turn);
            self.bytes -= Self::charge(bundle.len());
            give_back_room(&mut self.by_owner, &mut self.most);
        }
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Where a relay's numbers start when nothing it holds says otherwise: a
/// point drawn uniformly from these microseconds, `[2^52, 2^53)`.
///
/// - Random, so a number by itself shows neither the wall clock nor how long
///   the relay has run: 52 bits wide (about 143 years), far more than any
///   uptime. A reader who knows the time of one SEND in a run on its own
///   clock can still convert that run's numbers to time on that clock, to
///   within that SEND's round trip plus the drift between the clocks,
///   unless the host slept in between; the host's wall clock does not show
///   (`docs/NET-MESSAGING.md`, section 3).
/// - Above every wall-clock time in microseconds until the year 2112 (2^52
///   µs after 1970), so a number cannot be mistaken for the present time
///   (it reads as a date between 2112 and 2255), and above every number an
///   earlier build gave (a counter from 1, or the wall clock), so a database
///   from one goes on upwards ([`origin`]).
/// - At most 2^53: from there a relay reaches `i64::MAX`, the largest number
///   SQLite and a Kotlin `Long` hold as a signed value, only after about
///   292,000 years of running, and `u64::MAX` after about 584,000.
const ORIGINS: std::ops::Range<u64> = 1 << 52..1 << 53;

/// The number this run of a relay counts from: `next_seq`, one above the
/// last number its database holds, if that lies in or above [`ORIGINS`]; a
/// fresh random point of [`ORIGINS`] otherwise. Otherwise means a fresh
/// relay, a relay without a database (every start draws anew), and a
/// database an earlier build numbered with a counter from 1 or with the
/// wall clock: going on from those would show how long the relay has run,
/// or the wall clock at the upgrade, and every point of [`ORIGINS`] is above
/// them. So a run never starts below a number given before.
fn origin(next_seq: u64) -> io::Result<u64> {
    if next_seq >= ORIGINS.start {
        return Ok(next_seq);
    }
    let mut bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| io::Error::other(format!("no randomness for the sequence origin: {e}")))?;
    let width = ORIGINS.end - ORIGINS.start;
    Ok(ORIGINS.start + (u64::from_le_bytes(bytes) & (width - 1)))
}

/// The relay's clocks: the monotonic clock, the only time sequence numbers
/// read, and the wall clock, read only for the time stored with an envelope
/// in the database (from which a restart computes its age, `crate::disk`)
/// and for the daily marks ([`State::period`]), which a restart must not
/// move.
enum TimeSource {
    /// The operating system's: the monotonic clock since `base`, and the
    /// wall clock.
    System { base: Instant },
    /// Test aid: both clocks stand where a test puts them, so a test can step
    /// the wall clock while the relay runs.
    #[cfg(test)]
    Fake { monotonic_us: u64, wall_ms: u64 },
}

impl TimeSource {
    fn system() -> Self {
        TimeSource::System { base: Instant::now() }
    }

    /// Microseconds of monotonic time since this source was made. It never
    /// goes back, and a step of the wall clock does not move it.
    fn monotonic_us(&self) -> u64 {
        match self {
            TimeSource::System { base } => u64::try_from(base.elapsed().as_micros()).unwrap_or(u64::MAX),
            #[cfg(test)]
            TimeSource::Fake { monotonic_us, .. } => *monotonic_us,
        }
    }

    /// Milliseconds since the Unix epoch on the wall clock. Never read for
    /// a sequence number.
    fn wall_ms(&self) -> u64 {
        match self {
            TimeSource::System { .. } => now_ms(),
            #[cfg(test)]
            TimeSource::Fake { wall_ms, .. } => *wall_ms,
        }
    }
}

impl Default for TimeSource {
    fn default() -> Self {
        TimeSource::system()
    }
}

#[derive(Default)]
struct State {
    /// One above the last sequence number given (or loaded): the lowest the
    /// next one may be.
    next_seq: u64,
    /// What this run's numbers count from ([`origin`]).
    origin: u64,
    /// A new envelope's number is the larger of `next_seq` and `origin`
    /// plus this source's monotonic time ([`State::number`]).
    time: TimeSource,
    /// Only mailboxes that hold an envelope: one is added when an envelope
    /// is stored in it and removed when its last envelope goes (deleted,
    /// expired), so there are at most as many as envelopes stored (tracker
    /// R-60), and [`RelayConfig::max_total_bytes`] bounds both numbers: also
    /// an empty envelope, which V1 stores, counts [`ENVELOPE_COST`].
    mailboxes: HashMap<Key, Mailbox>,
    /// The most mailboxes held since `mailboxes` last gave room back
    /// ([`give_back_room`]).
    most_mailboxes: usize,
    /// V2 (`count_senders`): what the stored envelopes of each sender and the
    /// room kept for its deleted ones (`kept`) count ([`sender_charge`]), by
    /// the sender field of each. Only senders with one of either, so there
    /// are at most as many as both together.
    senders: HashMap<Key, usize>,
    /// V2: the room of envelopes that left their mailboxes and still count
    /// for their senders (tracker R-93). Given back at once, it would show a
    /// sender at its cap when the recipient deleted its envelope. An entry
    /// stays until its daily mark ([`Kept::until`]), until the
    /// envelope would have expired and a sweep finds that, or until the same
    /// bytes are sent to the same recipient again: they are then stored in
    /// the room kept for them, with the time the envelope had, as if it had
    /// never gone, and as last sent now. Otherwise that SEND would be FULL at the sender's cap
    /// once the envelope is deleted, and OK while it is stored; and a sender
    /// that sends its bytes again until they are receipted would fill its
    /// cap with them. An envelope that expired in a mailbox someone fetched
    /// or sent to is kept too, until the sweep that finds the others: its
    /// room must not come back sooner because its recipient came.
    kept: BTreeMap<Tag, Kept>,
    /// The number of the present period, as of the last request
    /// ([`State::new_period`]).
    kept_period: u64,
    /// How far the daily marks lie from midnight UTC, in milliseconds
    /// ([`room_phase`]).
    room_phase: u64,
    /// The most senders held since `senders` last gave room back
    /// ([`give_back_room`]).
    most_senders: usize,
    /// Whether envelopes are counted for their senders: on V2, where the
    /// sender field of a stored envelope is authenticated.
    count_senders: bool,
    bundles: Bundles,
    canary_hits: u64,
    /// What all stored envelopes count ([`charge`]); [`State::used`] adds
    /// their mailboxes.
    total_bytes: usize,
    /// Written through when [`RelayConfig::db`] is set.
    disk: Option<Disk>,
    /// When [`State::sweep_expired`] last went through every mailbox.
    last_sweep: Option<Instant>,
}

impl State {
    /// What counts against [`RelayConfig::max_total_bytes`] now.
    fn used(&self) -> usize {
        self.total_bytes
            + self.mailboxes.len() * MAILBOX_COST
            + self.senders.len() * SENDER_COST
            + self.kept.len() * KEPT_COST
    }

    /// The sender an envelope is counted for, if senders are counted.
    fn sender_of(&self, envelope: &[u8]) -> Option<Key> {
        self.count_senders.then(|| sender_field(envelope)).flatten()
    }

    /// Counts a stored envelope of `len` bytes for `sender`.
    fn charge_sender(&mut self, sender: Option<Key>, len: usize) {
        if let Some(sender) = sender.filter(|_| self.count_senders) {
            *self.senders.entry(sender).or_default() += sender_charge(len);
            self.most_senders = self.most_senders.max(self.senders.len());
        }
    }

    /// Gives `sender` back the room of an envelope of `len` bytes. A sender
    /// that nothing counts for any more leaves the map.
    fn uncharge_sender(&mut self, sender: &Key, len: usize) {
        if let Some(counted) = self.senders.get_mut(sender) {
            *counted -= sender_charge(len);
            if *counted == 0 {
                self.senders.remove(sender);
                give_back_room(&mut self.senders, &mut self.most_senders);
            }
        }
    }

    /// Takes the envelopes `removed` from `recipient`'s mailbox out of what
    /// the relay stores in all. For their senders they go on counting, as
    /// room kept (`kept`).
    fn keep_room(&mut self, recipient: &Key, removed: &[Removed]) {
        for r in removed {
            self.total_bytes -= charge(r.len);
            let Some(sender) = r.sender.filter(|_| self.count_senders) else {
                continue;
            };
            let until = release_period(r.sent, self.kept_period);
            let kept = Kept { sender, len: r.len, at: r.at, until };
            // Two entries for one envelope only after a build without `kept`
            // served the same database in between: one of them counts.
            if let Some(twice) = self.kept.insert(tag(recipient, &r.digest), kept) {
                self.uncharge_sender(&twice.sender, twice.len);
            }
        }
    }

    /// The number of the period the wall clock is in: it changes at the
    /// relay's daily marks, [`ROOM_PERIOD`] apart.
    fn period(&self) -> u64 {
        period_at(self.time.wall_ms(), self.room_phase)
    }

    /// At the first request after a daily mark: every sender gets back the
    /// room kept until this mark or an earlier one. Called before each request is looked at, so whether
    /// a SEND finds that room does not depend on who asked before it. A wall
    /// clock set forward across a mark passes it; one set back keeps room
    /// longer, at most until its envelope would have expired. The disk delete is
    /// best effort: what it leaves is dropped at the next mark or load.
    fn new_period(&mut self, log: &dyn Fn(String)) {
        let period = self.period();
        if !self.count_senders || period == self.kept_period {
            return;
        }
        self.kept_period = period;
        let mut back = Vec::new();
        self.kept.retain(|_, kept| {
            let stays = kept.until > period;
            if !stays {
                back.push((kept.sender, kept.len));
            }
            stays
        });
        for (sender, len) in back {
            self.uncharge_sender(&sender, len);
        }
        // What expired since the last sweep comes back now too, whether it
        // was still in a mailbox or kept.
        self.last_sweep = None;
        if let Some(disk) = self.disk.as_mut() {
            if let Err(e) = disk.delete_kept_until(period) {
                log(format!("could not delete the room given back at the daily mark: {e}"));
            }
        }
        self.truncate_log();
    }

    /// After envelopes were deleted from the disk: takes them out of its
    /// write-ahead log too (`Disk::truncate_log`). A failure is said and
    /// leaves the deletion as it is; the cut is tried again a minute later
    /// at the earliest, by whichever request next comes here.
    fn truncate_log(&mut self) {
        if let Some(disk) = self.disk.as_mut() {
            if let Err(e) = disk.truncate_log() {
                say(format_args!("deleted envelopes may still be in the write-ahead log: {e}"));
            }
        }
    }

    /// The number for a new envelope, and the `next_seq` that follows it;
    /// `None` once a number would have to pass `u64::MAX`. The number is the
    /// origin plus the monotonic microseconds since this run started, unless
    /// that is not above every number given before: then it is one above the
    /// last. The wall clock is not read. So numbers only grow, whatever the
    /// wall clock does, and their gaps are time that passed, not envelopes
    /// stored for anyone in between, except within a burst of more than one
    /// envelope per microsecond.
    fn number(&self) -> Option<(u64, u64)> {
        let seq = self.next_seq.max(self.origin.saturating_add(self.time.monotonic_us()));
        Some((seq, seq.checked_add(1)?))
    }

    /// Deletes from the disk the envelopes of `recipient` that expired from
    /// memory, and removes its mailbox if that left it empty. Best effort:
    /// an envelope left behind on disk is older than the TTL and is dropped
    /// when the file is next loaded.
    fn forget_expired(&mut self, recipient: &Key, expired: &[Removed], log: &dyn Fn(String)) {
        self.remove_if_empty(recipient);
        self.keep_room(recipient, expired);
        if let Some(disk) = self.disk.as_mut() {
            let seqs: Vec<u64> = expired.iter().map(|r| r.seq).collect();
            if let Err(e) = disk.delete_envelopes(recipient, &seqs) {
                log(format!("could not delete expired envelopes: {e}"));
            }
        }
        self.truncate_log();
    }

    /// Removes `recipient`'s mailbox if it holds no envelope (tracker R-60).
    fn remove_if_empty(&mut self, recipient: &Key) {
        if self.mailboxes.get(recipient).is_some_and(|m| m.len() == 0) {
            self.mailboxes.remove(recipient);
            give_back_room(&mut self.mailboxes, &mut self.most_mailboxes);
        }
    }

    /// Takes over what `disk` holds, into a state that holds nothing yet: the
    /// envelopes, the numbers, and on V2 the daily marks and the room still
    /// kept, so that a restart neither moves the marks nor gives room back
    /// sooner. Returns the bundles, in the order they were first stored.
    fn load(&mut self, disk: &mut Disk, ttl: Duration) -> io::Result<Vec<(Key, Vec<u8>)>> {
        let loaded = disk.load(ttl)?;
        let now = Instant::now();
        self.next_seq = loaded.next_seq;
        if self.count_senders {
            self.room_phase = disk.room_phase(self.room_phase)?;
            self.kept_period = self.period();
        }
        for envelope in loaded.envelopes {
            let LoadedEnvelope { recipient, seq, age, bytes, stored_at_ms, sent } = envelope;
            // Not recorded: sent once, when it was stored.
            let sent = sent.unwrap_or_else(|| period_at(stored_at_ms, self.room_phase));
            let at = now.checked_sub(age).unwrap_or(now);
            self.total_bytes += charge(bytes.len());
            self.charge_sender(sender_field(&bytes), bytes.len());
            let d = digest(&bytes);
            self.mailboxes.entry(recipient).or_default().insert(seq, at, bytes, d, sent);
        }
        self.most_mailboxes = self.mailboxes.len();
        if self.count_senders {
            for LoadedKept { tag, sender, len, age, until } in disk.load_kept(self.kept_period, ttl)? {
                let at = now.checked_sub(age).unwrap_or(now);
                self.charge_sender(Some(sender), len);
                self.kept.insert(tag, Kept { sender, len, at, until });
            }
        }
        Ok(loaded.bundles)
    }

    /// Drops the envelopes older than `ttl` from every mailbox, from memory
    /// and (in one transaction) from the disk, unless a sweep ran less than
    /// [`SWEEP_INTERVAL`] ago. Called when a SEND to a mailbox that is not
    /// full would pass the relay-wide cap: otherwise an envelope expires only
    /// when its own mailbox is sent to or fetched from, and envelopes for keys
    /// nobody reads would hold the cap past the TTL (tracker R-54). Its cost
    /// grows with the envelopes stored and with the mailboxes (the map's
    /// room, at most about nine places for each mailbox held), and with the
    /// room kept, and every request waits while it runs, so it runs at most once per
    /// interval, however many SENDs the cap refuses, also when it finds
    /// nothing expired. A mailbox it empties is removed, and the map gives
    /// room back ([`give_back_room`]). The disk delete is
    /// best effort, as in [`State::forget_expired`].
    fn sweep_expired(&mut self, now: Instant, ttl: Duration, log: &dyn Fn(String)) {
        if self
            .last_sweep
            .is_some_and(|at| now.saturating_duration_since(at) < SWEEP_INTERVAL)
        {
            return;
        }
        self.last_sweep = Some(now);
        // Room kept for envelopes that would have expired by now comes back
        // with the room of those that did.
        let mut tags = Vec::new();
        self.kept.retain(|tag, kept| {
            let live = now.saturating_duration_since(kept.at) < ttl;
            if !live {
                tags.push((*tag, kept.sender, kept.len));
            }
            live
        });
        for (_, sender, len) in &tags {
            self.uncharge_sender(sender, *len);
        }
        let mut rows = Vec::new();
        let mut expired = Vec::new();
        self.mailboxes.retain(|recipient, mailbox| {
            for r in expire(mailbox, now, ttl) {
                rows.push((*recipient, r.seq));
                expired.push(r);
            }
            mailbox.len() > 0
        });
        if rows.is_empty() && tags.is_empty() {
            return;
        }
        give_back_room(&mut self.mailboxes, &mut self.most_mailboxes);
        let freed: usize = expired.iter().map(|r| charge(r.len)).sum();
        self.total_bytes -= freed;
        for r in &expired {
            if let Some(sender) = r.sender.filter(|_| self.count_senders) {
                self.uncharge_sender(&sender, r.len);
            }
        }
        log(format!("expired {} envelopes ({freed} bytes) from all mailboxes", rows.len()));
        if let Some(disk) = self.disk.as_mut() {
            let tags: Vec<Tag> = tags.iter().map(|(tag, ..)| *tag).collect();
            if let Err(e) = disk.delete_rows(&rows).and_then(|()| disk.delete_kept(&tags)) {
                log(format!("could not delete expired envelopes: {e}"));
            }
        }
        self.truncate_log();
    }
}

/// How often at most [`State::sweep_expired`] goes through every mailbox.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Drops `mailbox`'s envelopes older than `ttl`, and returns them.
fn expire(mailbox: &mut Mailbox, now: Instant, ttl: Duration) -> Vec<Removed> {
    let expired: Vec<u64> = mailbox
        .entries
        .iter()
        .filter(|(_, e)| now.duration_since(e.at) >= ttl)
        .map(|(k, _)| *k)
        .collect();
    expired
        .into_iter()
        .filter_map(|seq| {
            mailbox.remove(seq).map(|stored| Removed::new(seq, &stored))
        })
        .collect()
}

/// A running relay. Dropping it does not stop it; call [`RelayHandle::stop`].
pub struct RelayHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    /// A clone of every open connection, so `stop` can close it. Each one
    /// leaves the map when its connection ends.
    conns: Arc<Mutex<HashMap<u64, TcpStream>>>,
    state: Arc<Mutex<State>>,
    thread: Option<JoinHandle<()>>,
}

impl RelayHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Test aid: the relay's next daily mark ([`ROOM_PERIOD`]) passes now.
    #[cfg(test)]
    pub(crate) fn pass_daily_mark(&self) {
        self.state.lock().unwrap().room_phase += ROOM_PERIOD_MS;
    }

    /// Envelopes stored for `recipient`, in sequence order.
    pub fn stored(&self, recipient: &Key) -> Vec<(u64, Vec<u8>)> {
        let s = self.state.lock().expect("relay state");
        s.mailboxes
            .get(recipient)
            .map(|m| m.entries.iter().map(|(k, e)| (*k, e.bytes.clone())).collect())
            .unwrap_or_default()
    }

    /// Connections open now, as tracked for [`RelayHandle::stop`].
    #[cfg(test)]
    pub(crate) fn open_connections(&self) -> usize {
        lock(&self.conns).len()
    }

    /// How many stored envelopes contained [`RelayConfig::canary`].
    pub fn canary_hits(&self) -> u64 {
        self.state.lock().expect("relay state").canary_hits
    }

    /// Blocks while the relay accepts connections. Returns only when the
    /// relay can serve nothing more (the module documentation, "Failures
    /// inside the relay"), with the code the process should then exit with: a
    /// failure, which a service manager restarts on.
    pub fn wait(mut self) -> ExitCode {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        ExitCode::FAILURE
    }

    /// Stops accepting, closes every open connection and waits for the
    /// accept loop to end. Without [`RelayConfig::db`], stored envelopes are
    /// discarded with the relay.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr); // unblock accept()
        for (_, c) in lock(&self.conns).drain() {
            let _ = c.shutdown(Shutdown::Both);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// What a V2 relay needs for every connection.
struct V2 {
    tls: Arc<ServerConfig>,
    auth_sk: StaticSecret,
}

/// Serves `RELAY_PROTOCOL_V1` on `listener`, on a background thread, one
/// thread per connection. For development and tests only: see the module
/// documentation.
///
/// Refuses, with [`io::ErrorKind::InvalidInput`] and without starting
/// anything, a `max_mailbox` outside 1 to [`DEFAULT_MAX_MAILBOX`], a
/// `max_total_bytes` below [`MIN_TOTAL_BYTES`], a `max_sender_bytes` below
/// [`MIN_SENDER_BYTES`] or a `max_bundle_bytes` below [`MIN_BUNDLE_BYTES`].
/// Nothing is clamped. With
/// [`RelayConfig::db`], opens (or creates) that file and loads it first; an
/// error there also starts nothing.
pub fn serve(listener: TcpListener, config: RelayConfig) -> io::Result<RelayHandle> {
    start(listener, config, None, spawn_thread)
}

/// Serves `RELAY_PROTOCOL_V2` on `listener` with `keys`: every connection is
/// TLS 1.3 with the relay's TLS key, and mailbox operations need AUTH
/// (`crate::protocol`). Refuses what [`serve`] refuses, and starts nothing
/// if the TLS configuration cannot be built.
///
/// With [`RelayConfig::db`], takes only a file that holds nothing or that a
/// V2 relay has served. One that holds envelopes, bundles or a sequence
/// counter without the V2 mark was served by a V1 relay, which authenticated
/// nothing in it: it is refused with [`io::ErrorKind::InvalidInput`], and
/// left as it was.
pub fn serve_v2(listener: TcpListener, config: RelayConfig, keys: &RelayKeys) -> io::Result<RelayHandle> {
    let key = crate::tls::signing_key(keys.tls_seed()).map_err(io::Error::other)?;
    let v2 = V2 {
        tls: crate::tls::server_config(key).map_err(io::Error::other)?,
        auth_sk: keys.auth_secret().clone(),
    };
    start(listener, config, Some(Arc::new(v2)), spawn_thread)
}

/// What a connection's thread runs.
type Work = Box<dyn FnOnce() + Send>;

/// Runs `work` on a thread of its own. An error, with `work` dropped, if the
/// system refuses the thread; `std::thread::spawn` panics then.
fn spawn_thread(work: Work) -> io::Result<()> {
    std::thread::Builder::new().spawn(work).map(drop)
}

/// Starts the relay. `spawn` runs one connection's work: [`spawn_thread`],
/// or in a test one that refuses.
fn start(
    listener: TcpListener,
    config: RelayConfig,
    v2: Option<Arc<V2>>,
    spawn: impl Fn(Work) -> io::Result<()> + Send + 'static,
) -> io::Result<RelayHandle> {
    if config.max_total_bytes < MIN_TOTAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "max_total_bytes must be at least {MIN_TOTAL_BYTES}, got {}",
                config.max_total_bytes
            ),
        ));
    }
    if config.max_sender_bytes < MIN_SENDER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "max_sender_bytes must be at least {MIN_SENDER_BYTES}, got {}",
                config.max_sender_bytes
            ),
        ));
    }
    if config.max_bundle_bytes < MIN_BUNDLE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "max_bundle_bytes must be at least {MIN_BUNDLE_BYTES}, got {}",
                config.max_bundle_bytes
            ),
        ));
    }
    if config.max_connections == 0 || config.max_connections_per_address == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_connections and max_connections_per_address must be at least 1",
        ));
    }
    if !(1..=DEFAULT_MAX_MAILBOX).contains(&config.max_mailbox) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "max_mailbox must be between 1 and {DEFAULT_MAX_MAILBOX}, got {}",
                config.max_mailbox
            ),
        ));
    }
    let mut initial = State {
        next_seq: 1,
        count_senders: v2.is_some(),
        room_phase: room_phase()?,
        ..State::default()
    };
    if let Some(path) = &config.db {
        let mut disk = Disk::open_as_it_is(path)?;
        // A file a V2 relay has served holds mailboxes only their owners may
        // read; a V1 relay (no authentication) must not open it. And a file
        // that holds data without the V2 mark was served by a V1 relay:
        // nothing authenticated who wrote its envelopes and bundles, so a V2
        // relay must not serve them as its own (tracker R-56). The mark is
        // written before a V2 relay stores anything, so its own file always
        // carries it.
        if v2.is_some() {
            if !disk.is_v2()? && disk.holds_data()? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "this database was served by a relay without keys (V1: nothing in it was \
                     authenticated), and a relay with keys does not take it over: start with a new \
                     database file",
                ));
            }
            disk.mark_v2()?;
        } else if disk.is_v2()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "this database belongs to a V2 relay (authenticated mailboxes): start it with its keys",
            ));
        }
        disk.add_kept_room()?;
        let bundles = initial.load(&mut disk, config.ttl)?;
        // More bundles than the cap admits (a file from before the cap, or a
        // cap lowered since): the first stored go, from the file too.
        let mut dropped = Vec::new();
        for (owner, bundle) in bundles {
            let go = initial.bundles.to_drop(&owner, bundle.len(), config.max_bundle_bytes);
            for gone in &go {
                initial.bundles.remove(gone);
            }
            dropped.extend(go);
            initial.bundles.insert(owner, bundle);
        }
        disk.delete_bundles(&dropped)?;
        initial.disk = Some(disk);
        // Whatever the last run left in the log (it may have been killed).
        initial.truncate_log();
    }
    initial.origin = origin(initial.next_seq)?;
    initial.time = TimeSource::system();
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let conns = Arc::new(Mutex::new(HashMap::new()));
    let state = Arc::new(Mutex::new(initial));
    let config = Arc::new(config);
    let open: Arc<Mutex<Open>> = Arc::default();
    let thread = {
        let (stop, conns, state) = (stop.clone(), conns.clone(), state.clone());
        std::thread::Builder::new().spawn(move || {
            let mut next_id = 0u64;
            let mut no_thread_said: Option<Instant> = None;
            for stream in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                // A thread panicked holding the state: every request would
                // panic too. See "Failures inside the relay" above.
                if state.is_poisoned() {
                    say(format_args!("a request failed inside the relay: no longer accepting connections"));
                    break;
                }
                let stream = match stream {
                    Ok(s) => s,
                    // Out of descriptors (or another accept error): the
                    // pending connection stays in the backlog, so retrying
                    // at once would spin. Wait for a connection to end.
                    Err(_) => {
                        std::thread::sleep(ACCEPT_RETRY);
                        continue;
                    }
                };
                // Over a connection limit: closed at once, unanswered.
                let ip = stream.peer_addr().map(|a| a.ip()).ok();
                if !lock(&open).admit(ip, &config) {
                    log(&config, || "connection refused: connection limit".to_string());
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let place = Place {
                    id: next_id,
                    ip,
                    open: open.clone(),
                    conns: conns.clone(),
                };
                next_id += 1;
                // Untracked if no descriptor is left for the clone: it is
                // still served, and ends on its own (close or read timeout).
                if let Ok(c) = stream.try_clone() {
                    lock(&conns).insert(place.id, c);
                }
                let (state, config, stop, v2) = (state.clone(), config.clone(), stop.clone(), v2.clone());
                let started = spawn(Box::new(move || {
                    let _place = place;
                    connection(stream, &state, &config, &stop, v2.as_deref());
                }));
                // The connection and its place went with the work. Said
                // without `RelayConfig::log` too, but not for each one:
                // whoever connects could fill the log.
                if let Err(e) = started {
                    if no_thread_said.is_none_or(|at| at.elapsed() >= NO_THREAD_INTERVAL) {
                        no_thread_said = Some(Instant::now());
                        say(format_args!("no thread for a connection, closing it: {e}"));
                    }
                }
            }
        })?
    };
    Ok(RelayHandle {
        addr,
        stop,
        conns,
        state,
        thread: Some(thread),
    })
}

/// How long the accept loop waits after a failed accept before the next.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// How often at most the relay says that it got no thread for a connection.
const NO_THREAD_INTERVAL: Duration = Duration::from_secs(60);

/// How long a connection may wait on one read or one write.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The address a connection from `ip` counts under for
/// [`RelayConfig::max_connections_per_address`]: an IPv4 address is itself,
/// also when it arrives as an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, on
/// a listener that takes both kinds); any other IPv6 address is its /64
/// network, the least a host is given, in which it can take any address.
/// Clients that reach the relay through one forwarder on the relay's own
/// host (an onion service, a local proxy) all come from one address and
/// share its limit.
fn counted_as(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut segments = v6.segments();
                segments[4..].fill(0);
                IpAddr::V6(segments.into())
            }
        },
    }
}

/// Connections open now, in all and per address ([`counted_as`]).
#[derive(Default)]
struct Open {
    total: usize,
    per_address: HashMap<IpAddr, usize>,
}

impl Open {
    /// Counts a new connection from `ip` if both limits allow it.
    fn admit(&mut self, ip: Option<IpAddr>, config: &RelayConfig) -> bool {
        if self.total >= config.max_connections {
            return false;
        }
        if let Some(ip) = ip.map(counted_as) {
            let n = self.per_address.entry(ip).or_default();
            if *n >= config.max_connections_per_address {
                return false;
            }
            *n += 1;
        }
        self.total += 1;
        true
    }

    fn release(&mut self, ip: Option<IpAddr>) {
        self.total -= 1;
        if let Some(ip) = ip.map(counted_as) {
            if let Some(n) = self.per_address.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    self.per_address.remove(&ip);
                }
            }
        }
    }
}

/// The place of one admitted connection: its count in [`Open`] and the clone
/// of its stream that [`RelayHandle::stop`] uses. Dropping it gives both
/// back, or every connection would hold a descriptor and count against the
/// limits until `stop`. It goes with the work of the connection's thread, so
/// that is when the work returns, when it panics, and when it never got a
/// thread.
struct Place {
    id: u64,
    ip: Option<IpAddr>,
    open: Arc<Mutex<Open>>,
    conns: Arc<Mutex<HashMap<u64, TcpStream>>>,
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.conns).remove(&self.id);
        lock(&self.open).release(self.ip);
    }
}

/// Locks one of the two tables of connections, also after a thread panicked
/// holding it: every holder makes one small change that is whole. Never for
/// [`State`], which such a thread may leave half changed.
fn lock<T>(table: &Mutex<T>) -> MutexGuard<'_, T> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connection's socket: each read and each write waits at most
/// [`IDLE_TIMEOUT`], and none goes on past `until`, the end of what the
/// connection is doing now (its handshake, its time without AUTH, one
/// request). A timeout set on the socket bounds one read, so a client sending
/// a byte at a time stays under it for as long as it likes, and rustls reads
/// many times within one call; so the time left is looked at before each.
/// A client that sends requests and never reads the answers would block a
/// write forever, so writes are bounded as reads are.
struct Timed<'a> {
    stream: TcpStream,
    until: &'a Cell<Instant>,
}

impl Timed<'_> {
    /// How long the next read or write may wait.
    fn wait(&self) -> io::Result<Duration> {
        let left = self.until.get().saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(IDLE_TIMEOUT))
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.wait()?))?;
        self.stream.read(buf)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.wait()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn connection(
    stream: TcpStream,
    state: &Mutex<State>,
    config: &RelayConfig,
    stop: &AtomicBool,
    v2: Option<&V2>,
) {
    // A response is written as length, then body; without this the body waits
    // for the client's delayed ACK of the length (tens of ms per request).
    let _ = stream.set_nodelay(true);
    let until = Cell::new(Instant::now() + config.handshake_timeout);
    let stream = Timed { stream, until: &until };
    match v2 {
        None => requests(stream, &until, state, config, stop, None),
        Some(v2) => {
            if let Some((tls, session)) = accept_v2(stream, v2, config.auth_timeout) {
                requests(tls, &until, state, config, stop, Some(session));
            }
        }
    }
}

/// The TLS handshake and the HELLO frame of a V2 connection; `None`, and the
/// connection closes, if either fails. The whole handshake has the time
/// `stream` was given; once it is done the connection has `auth_timeout`.
fn accept_v2<'s, 'v>(
    stream: Timed<'s>,
    v2: &'v V2,
    auth_timeout: Duration,
) -> Option<(StreamOwned<ServerConnection, Timed<'s>>, Session<'v>)> {
    let mut tls = StreamOwned::new(ServerConnection::new(v2.tls.clone()).ok()?, stream);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).ok()?;
    }
    tls.sock.until.set(Instant::now() + auth_timeout);
    let mut challenge = [0u8; CHALLENGE_LEN];
    if let Err(e) = OsRng.try_fill_bytes(&mut challenge) {
        say(format_args!("no randomness for a challenge, closing the connection: {e}"));
        return None;
    }
    let exporter = tls
        .conn
        .export_keying_material(Zeroizing::new([0u8; AUTH_LEN]), EXPORTER_LABEL, None)
        .ok()?;
    write_frame(&mut tls, &encode_hello(&challenge)).ok()?;
    let session = Session {
        auth_sk: &v2.auth_sk,
        challenge,
        exporter,
        auth: Auth::None,
    };
    Some((tls, session))
}

/// The longest request frame a V2 connection without a valid AUTH is
/// answered for other than by a refusal: AUTH itself, `7 owner(32) tag(32)`.
/// GET_BUNDLE, the only request answered without AUTH, is shorter, and so is
/// everything an honest client sends before its AUTH is accepted (the app:
/// GET_BUNDLE on a connection that makes none, AUTH first on every other).
const PRE_AUTH_FRAME: usize = 1 + std::mem::size_of::<Key>() + AUTH_LEN;

/// How many bytes of a frame that is not held are read and dropped at a time.
const DROPPED_AT_A_TIME: usize = 4096;

/// One request frame as [`read_unauthenticated`] returns it.
enum Frame {
    /// The whole body.
    Whole(Vec<u8>),
    /// A body of `len` bytes, more than [`PRE_AUTH_FRAME`]: only its first
    /// bytes. The rest was read and dropped.
    Long { head: [u8; PRE_AUTH_FRAME], len: usize },
}

/// Reads one request frame of a V2 connection without a valid AUTH: as
/// [`read_frame`] does, except that of a body longer than [`PRE_AUTH_FRAME`]
/// it holds only the first [`PRE_AUTH_FRAME`] bytes, and reads the rest into
/// a fixed buffer that it drops. So what such a connection makes the relay
/// hold for a frame does not grow with the length the frame announces, up to
/// [`MAX_FRAME`] before (tracker R-59). The whole frame is still read, so
/// the next one starts where it would have.
fn read_unauthenticated(r: &mut impl Read) -> Result<Option<Frame>, ProtocolError> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(ProtocolError::TooLarge(len));
    }
    if len <= PRE_AUTH_FRAME {
        let mut body = vec![0u8; len];
        r.read_exact(&mut body)?;
        return Ok(Some(Frame::Whole(body)));
    }
    let mut head = [0u8; PRE_AUTH_FRAME];
    r.read_exact(&mut head)?;
    let mut dropped = [0u8; DROPPED_AT_A_TIME];
    let mut left = len - PRE_AUTH_FRAME;
    while left > 0 {
        let n = left.min(dropped.len());
        r.read_exact(&mut dropped[..n])?;
        left -= n;
    }
    Ok(Some(Frame::Long { head, len }))
}

/// The answer to a frame of `len` bytes that [`read_unauthenticated`] did
/// not hold, from its first bytes: the answer the relay gave when it read
/// such a frame whole. Without a valid AUTH, [`Session::screen`] answers
/// every PUT_BUNDLE, SEND and DELETE with UNAUTHORIZED, whatever it carries,
/// and a frame that does not decode is BAD_REQUEST. Of the frames longer
/// than [`PRE_AUTH_FRAME`], those that decode (`crate::protocol`) are: a
/// PUT_BUNDLE or SEND, which is its operation byte, a key and any bytes; and
/// a DELETE, `5 recipient(32) count(2) seq(8)*`, with exactly `count`
/// numbers. GET_BUNDLE, FETCH, FETCH_AFTER and AUTH frames have one length
/// each, none above [`PRE_AUTH_FRAME`].
fn refuse_unread(head: &[u8; PRE_AUTH_FRAME], len: usize, config: &RelayConfig) -> Response {
    let op = match head[0] {
        1 => "PUT_BUNDLE",
        3 => "SEND",
        5 if len == 35 + 8 * usize::from(u16::from_be_bytes([head[33], head[34]])) => "DELETE",
        _ => return Response::Error(ErrorCode::BadRequest),
    };
    log(config, || {
        let key: Key = head[1..33].try_into().expect("32 bytes");
        format!("{op} of {len} bytes for={} refused unread: no valid AUTH", short(&key))
    });
    Response::Error(ErrorCode::Unauthorized)
}

/// Answers requests until the connection closes or the relay stops. With a
/// `session` (V2), until the session holds a valid AUTH a frame is read by
/// [`read_unauthenticated`]; a frame it kept whole passes [`Session::screen`]
/// before [`handle`], and a longer one is answered by [`refuse_unread`]
/// (the answer decoding and `screen` gave it). After a valid AUTH every
/// request passes `screen` first. V1 reads every frame whole and has no
/// `screen`. `until` is when `stream` gives up ([`Timed`]): each request on V1
/// or after a valid AUTH gets [`RelayConfig::request_timeout`]; before one,
/// the time [`accept_v2`] gave the connection runs on, whatever is answered.
fn requests(
    mut stream: impl Read + Write,
    until: &Cell<Instant>,
    state: &Mutex<State>,
    config: &RelayConfig,
    stop: &AtomicBool,
    mut session: Option<Session<'_>>,
) {
    while !stop.load(Ordering::SeqCst) {
        let frame = match &session {
            Some(s) if !matches!(s.auth, Auth::Owner(_)) => read_unauthenticated(&mut stream),
            _ => {
                until.set(Instant::now() + config.request_timeout);
                read_frame(&mut stream).map(|body| body.map(Frame::Whole))
            }
        };
        let response = match frame {
            Ok(Some(Frame::Whole(body))) => match Request::decode(&body) {
                Ok(req) => match session.as_mut().and_then(|s| s.screen(&req, config)) {
                    Some(answer) => answer,
                    None => match handle(req, state, config) {
                        Ok(r) => r,
                        // Not committed, so not answered: the client sees the
                        // connection close and retries, as after a lost answer.
                        Err(e) => {
                            say(format_args!("request not stored, closing the connection: {e}"));
                            return;
                        }
                    },
                },
                Err(_) => Response::Error(ErrorCode::BadRequest),
            },
            Ok(Some(Frame::Long { head, len })) => refuse_unread(&head, len, config),
            _ => return,
        };
        if write_frame(&mut stream, &response.encode()).is_err() {
            return;
        }
    }
}

/// What a V2 connection has proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Auth {
    /// No AUTH yet.
    None,
    /// A valid AUTH: the connection acts for this owner until it closes.
    Owner(Key),
    /// A wrong AUTH. No later AUTH is checked.
    Refused,
}

/// The authentication state of one V2 connection.
struct Session<'a> {
    auth_sk: &'a StaticSecret,
    /// Sent in HELLO; fresh for this connection.
    challenge: [u8; CHALLENGE_LEN],
    /// This connection's TLS exported keying material.
    exporter: Zeroizing<[u8; AUTH_LEN]>,
    auth: Auth,
}

impl Session<'_> {
    /// The answer to `req` if this connection may not have it handled: AUTH
    /// is always answered here, and so is an owner operation for any key but
    /// the authenticated owner's, and a SEND whose envelope does not name the
    /// authenticated owner as its sender ([`ENVELOPE_SENDER`]). `None` lets
    /// [`handle`] answer. A refused SEND is answered before the mailbox is
    /// looked at, so it tells nothing about it.
    fn screen(&mut self, req: &Request, config: &RelayConfig) -> Option<Response> {
        let (op, key) = match req {
            Request::Auth { owner, tag } => return Some(self.authenticate(owner, tag, config)),
            Request::GetBundle { .. } => return None,
            Request::Send { recipient, envelope } => {
                if let Auth::Owner(owner) = self.auth {
                    if envelope.get(ENVELOPE_SENDER) == Some(owner.as_slice()) {
                        return None;
                    }
                }
                log(config, || {
                    format!("SEND to={} refused: not from the authenticated owner", short(recipient))
                });
                return Some(Response::Error(ErrorCode::Unauthorized));
            }
            Request::PutBundle { owner, .. } => ("PUT_BUNDLE", owner),
            Request::Fetch { recipient, .. } => ("FETCH", recipient),
            Request::FetchAfter { recipient, .. } => ("FETCH_AFTER", recipient),
            Request::Delete { recipient, .. } => ("DELETE", recipient),
        };
        if self.auth == Auth::Owner(*key) {
            return None;
        }
        log(config, || format!("{op} for={} refused: not authenticated for it", short(key)));
        Some(Response::Error(ErrorCode::Unauthorized))
    }

    /// Checks one AUTH; any AUTH after the first is refused unchecked.
    fn authenticate(&mut self, owner: &Key, tag: &[u8; AUTH_LEN], config: &RelayConfig) -> Response {
        if self.auth != Auth::None {
            log(config, || format!("AUTH owner={} refused: not the first AUTH", short(owner)));
            return Response::Error(ErrorCode::Unauthorized);
        }
        if verify_auth_tag(self.auth_sk, &self.challenge, &self.exporter, owner, tag) {
            self.auth = Auth::Owner(*owner);
            log(config, || format!("AUTH owner={} ok", short(owner)));
            Response::Ok
        } else {
            self.auth = Auth::Refused;
            log(config, || format!("AUTH owner={} refused: wrong tag", short(owner)));
            Response::Error(ErrorCode::Unauthorized)
        }
    }
}

/// One line on stderr, or none if it cannot be written. A reader that holds
/// a full pipe and does not read it still makes this wait.
fn say(line: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "relay: {line}");
}

/// One log line, if [`RelayConfig::log`] is set.
fn log(config: &RelayConfig, line: impl FnOnce() -> String) {
    if config.log {
        say(format_args!("{}", line()));
    }
}

/// The unexpired envelopes of `recipient`'s mailbox with a sequence number
/// greater than `after`, in ascending order, at most `max` (and
/// [`MAX_FETCH`]) of them, and no more than fit in one response frame: the
/// page stops before the first envelope that would not fit, so it holds at
/// least [`MIN_PAGE`] when more follow.
fn fetch_after(
    s: &mut State,
    recipient: &Key,
    after: u64,
    max: u16,
    now: Instant,
    config: &RelayConfig,
    log: &dyn Fn(String),
) -> Vec<(u64, Vec<u8>)> {
    let max = max.min(MAX_FETCH) as usize;
    let Some(m) = s.mailboxes.get_mut(recipient) else {
        return Vec::new();
    };
    let expired = expire(m, now, config.ttl);
    s.forget_expired(recipient, &expired, log);
    // Gone if every envelope in it had expired.
    let Some(m) = s.mailboxes.get(recipient) else {
        return Vec::new();
    };
    // status(1) count(2), then seq(8) len(4) envelope per entry.
    let mut size = 3;
    m.entries
        .range((Bound::Excluded(after), Bound::Unbounded))
        .take(max)
        .take_while(|(_, e)| {
            size += 12 + e.bytes.len();
            size <= MAX_FRAME
        })
        .map(|(k, e)| (*k, e.bytes.clone()))
        .collect()
}

fn short(k: &Key) -> String {
    k[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Answers one request. An error means a change could not be committed to
/// [`RelayConfig::db`]: nothing changed in memory either (except that
/// envelopes past the TTL may have been dropped), and the request must not
/// be answered.
fn handle(req: Request, state: &Mutex<State>, config: &RelayConfig) -> io::Result<Response> {
    let mut s = state.lock().expect("relay state");
    let now = Instant::now();
    let log = |line: String| {
        if config.log {
            say(format_args!("{line}"));
        }
    };
    s.new_period(&log);
    Ok(match req {
        Request::PutBundle { owner, bundle } => {
            if bundle.len() > MAX_BUNDLE {
                return Ok(Response::Error(ErrorCode::TooLarge));
            }
            log(format!(
                "PUT_BUNDLE owner={} len={}",
                short(&owner),
                bundle.len()
            ));
            // The same bundle again (every sync round publishes it) needs no
            // write: answering it does not depend on the disk.
            if s.bundles.get(&owner) == Some(&bundle) {
                s.bundles.put_again(&owner);
            } else {
                // Past the cap the bundles put longest ago go, in the same
                // commit: refusing the new one instead would end the round
                // of whoever sent it (the app publishes first, and stops on
                // a refusal), so filling the store would stop every device.
                let dropped = s.bundles.to_drop(&owner, bundle.len(), config.max_bundle_bytes);
                if !dropped.is_empty() {
                    log(format!("dropped {} bundles put longest ago: the bundle cap", dropped.len()));
                }
                if let Some(disk) = s.disk.as_mut() {
                    disk.put_bundle(&owner, &bundle, &dropped)?;
                }
                for gone in &dropped {
                    s.bundles.remove(gone);
                }
                s.bundles.insert(owner, bundle);
            }
            Response::Ok
        }
        Request::GetBundle { owner } => {
            log(format!("GET_BUNDLE owner={}", short(&owner)));
            match s.bundles.get(&owner) {
                Some(b) => Response::Bundle(b.clone()),
                None => Response::NotFound,
            }
        }
        Request::Send {
            recipient,
            envelope,
        } => {
            if envelope.len() > MAX_ENVELOPE {
                return Ok(Response::Error(ErrorCode::TooLarge));
            }
            if let Some(canary) = &config.canary {
                if !canary.is_empty() && envelope.windows(canary.len()).any(|w| w == canary) {
                    s.canary_hits += 1;
                    say(format_args!("ALERT plaintext canary found in an envelope"));
                }
            }
            // Hashed once on both paths: new bytes and stored ones.
            let envelope_digest = digest(&envelope);
            let sender = s.sender_of(&envelope);
            let envelope_tag = tag(&recipient, &envelope_digest);
            // A mailbox is added only below, once the envelope is stored, so
            // a refused SEND leaves none behind (tracker R-60).
            if let Some(mailbox) = s.mailboxes.get_mut(&recipient) {
                let expired = expire(mailbox, now, config.ttl);
                s.forget_expired(&recipient, &expired, &log);
            }
            let found = s.mailboxes.get(&recipient).and_then(|m| m.find(&envelope_digest));
            if let Some(existing) = found {
                log(format!(
                    "SEND to={} len={} seq={existing} (duplicate)",
                    short(&recipient),
                    envelope.len()
                ));
                // Answered as a new envelope is, and like it only after a
                // commit, so the answer does not show that it was stored.
                let next_seq = s.next_seq;
                let sent = s.kept_period;
                let recorded = s.count_senders.then_some(sent);
                if let Some(disk) = s.disk.as_mut() {
                    disk.rewrite_envelope(existing, &recipient, &envelope, next_seq, recorded)?;
                }
                // Last sent now, whether it is stored or in the room kept
                // for it (below): its room waits as long either way.
                if let Some(stored) = s.mailboxes.get_mut(&recipient).and_then(|m| m.entries.get_mut(&existing)) {
                    stored.sent = sent;
                }
                return Ok(Response::Ok);
            }
            let mailbox_len = s.mailboxes.get(&recipient).map_or(0, Mailbox::len);
            // Whether storing it would pass the relay-wide cap, or what its
            // sender may hold. A mailbox in the map is never empty, and a
            // sender in the map has something counted. Bytes that were
            // stored for this recipient and whose room is still kept go into
            // that room: for the sender they count already.
            let over = |s: &State| {
                let new_mailbox = if mailbox_len == 0 { MAILBOX_COST } else { 0 };
                let held = sender.and_then(|k| s.senders.get(&k).copied());
                let new_sender = if sender.is_some() && held.is_none() { SENDER_COST } else { 0 };
                let kept = s.kept.contains_key(&envelope_tag);
                let was_kept = if kept { KEPT_COST } else { 0 };
                s.used() - was_kept + charge(envelope.len()) + new_mailbox + new_sender > config.max_total_bytes
                    || !kept && held.unwrap_or(0) + sender_charge(envelope.len()) > config.max_sender_bytes
            };
            // At either cap, envelopes expired in other mailboxes may still
            // count against it: drop them first.
            if mailbox_len < config.max_mailbox && over(&s) {
                s.sweep_expired(now, config.ttl, &log);
            }
            if mailbox_len >= config.max_mailbox || over(&s) {
                return Ok(Response::Error(ErrorCode::Full));
            }
            // Sequence numbers never wrap: a relay that has used them all
            // stores nothing more.
            let Some((seq, next)) = s.number() else {
                return Ok(Response::Error(ErrorCode::Full));
            };
            log(format!(
                "SEND to={} len={} seq={seq}",
                short(&recipient),
                envelope.len()
            ));
            // In the room kept for it, an envelope goes on with the time it
            // had, as one that stayed stored does: with a new one, its room
            // would come back that much later, and show when it was deleted.
            let resumed = s
                .kept
                .get(&envelope_tag)
                .map(|kept| kept.at)
                .filter(|at| now.saturating_duration_since(*at) < config.ttl);
            // Committed before it is stored in memory and answered.
            let stored_at_ms = s.time.wall_ms();
            let sent = s.kept_period;
            let was_kept = s.kept.contains_key(&envelope_tag);
            if let Some(disk) = s.disk.as_mut() {
                if was_kept {
                    let resumes = resumed.is_some();
                    disk.store_again(seq, &recipient, &envelope_tag, resumes, stored_at_ms, &envelope, next, sent)?;
                } else {
                    disk.store_envelope(seq, &recipient, stored_at_ms, &envelope, next)?;
                }
            }
            s.total_bytes += charge(envelope.len());
            if s.kept.remove(&envelope_tag).is_none() {
                s.charge_sender(sender, envelope.len());
            }
            s.mailboxes
                .entry(recipient)
                .or_default()
                .insert(seq, resumed.unwrap_or(now), envelope, envelope_digest, sent);
            s.most_mailboxes = s.most_mailboxes.max(s.mailboxes.len());
            s.next_seq = next;
            Response::Ok
        }
        Request::Fetch { recipient, max } => {
            let items = fetch_after(&mut s, &recipient, 0, max, now, config, &log);
            log(format!(
                "FETCH for={} returned={}",
                short(&recipient),
                items.len()
            ));
            Response::Items(items)
        }
        Request::FetchAfter {
            recipient,
            after,
            max,
        } => {
            let items = fetch_after(&mut s, &recipient, after, max, now, config, &log);
            log(format!(
                "FETCH_AFTER for={} after={after} returned={}",
                short(&recipient),
                items.len()
            ));
            Response::Items(items)
        }
        Request::Delete { recipient, seqs } => {
            // Every other request waits while the rows are deleted one by one.
            if seqs.len() > MAX_DELETE {
                return Ok(Response::Error(ErrorCode::TooLarge));
            }
            // Committed before memory changes and the request is answered,
            // the room kept for the senders with the deletion.
            let period = s.kept_period;
            let State { disk, mailboxes, count_senders, .. } = &mut *s;
            if let Some(disk) = disk.as_mut() {
                let mut kept = Vec::new();
                if let Some(m) = mailboxes.get(&recipient).filter(|_| *count_senders) {
                    for seq in &seqs {
                        let Some(stored) = m.entries.get(seq) else { continue };
                        if let Some(sender) = sender_field(&stored.bytes) {
                            kept.push(KeptRow {
                                seq: *seq,
                                tag: tag(&recipient, &stored.digest),
                                sender,
                                len: stored.bytes.len(),
                                until: release_period(stored.sent, period),
                            });
                        }
                    }
                }
                disk.delete_and_keep(&recipient, &seqs, &kept)?;
            }
            s.truncate_log();
            let mut removed = Vec::new();
            if let Some(m) = s.mailboxes.get_mut(&recipient) {
                for seq in &seqs {
                    if let Some(stored) = m.remove(*seq) {
                        removed.push(Removed::new(*seq, &stored));
                    }
                }
            }
            s.remove_if_empty(&recipient);
            s.keep_room(&recipient, &removed);
            log(format!(
                "DELETE for={} count={}",
                short(&recipient),
                seqs.len()
            ));
            Response::Ok
        }
        // A V2 connection answers AUTH in `Session::screen`; V1 has no AUTH
        // and answers it as any operation it does not know.
        Request::Auth { .. } => Response::Error(ErrorCode::BadRequest),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_numbers_never_wrap() {
        let state = Mutex::new(State {
            next_seq: u64::MAX,
            ..State::default()
        });
        let config = RelayConfig::default();
        let send = |e: u8| {
            handle(
                Request::Send {
                    recipient: [1; 32],
                    envelope: vec![e],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        let numbers = || -> Vec<u64> {
            let s = state.lock().unwrap();
            s.mailboxes.get(&[1u8; 32]).map(|m| m.entries.keys().copied().collect()).unwrap_or_default()
        };
        assert_eq!(send(1), Response::Error(ErrorCode::Full));
        assert!(numbers().is_empty());
        assert!(state.lock().unwrap().mailboxes.is_empty(), "the refused SEND added no mailbox");
        state.lock().unwrap().next_seq = u64::MAX - 1;
        assert_eq!(send(2), Response::Ok);
        assert_eq!(numbers(), [u64::MAX - 1]);
        assert_eq!(send(3), Response::Error(ErrorCode::Full));
        assert_eq!(send(2), Response::Ok, "duplicate");
        assert_eq!(numbers(), [u64::MAX - 1], "the duplicate took no number");
        assert_eq!(state.lock().unwrap().next_seq, u64::MAX);

        // A clock at the end of the range refuses too, rather than wrap.
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(u64::MAX),
            ..State::default()
        });
        let refused = handle(
            Request::Send {
                recipient: [1; 32],
                envelope: vec![1],
            },
            &state,
            &config,
        );
        assert_eq!(refused.unwrap(), Response::Error(ErrorCode::Full));
        assert!(state.lock().unwrap().mailboxes.is_empty(), "the refused SEND added no mailbox");
        assert_eq!(state.lock().unwrap().next_seq, 1);
    }

    /// A time source whose monotonic clock stands at `monotonic_us`, and
    /// whose wall clock stands at the real one's time now.
    fn fake(monotonic_us: u64) -> TimeSource {
        TimeSource::Fake {
            monotonic_us,
            wall_ms: now_ms(),
        }
    }

    /// Sends `envelope` to `to` through [`handle`] with the relay's time at
    /// `at` microseconds past its origin, and returns the answer.
    fn send_at(state: &Mutex<State>, at: u64, to: u8, envelope: &[u8]) -> Response {
        state.lock().unwrap().time = fake(at);
        handle(
            Request::Send {
                recipient: [to; 32],
                envelope: envelope.to_vec(),
            },
            state,
            &RelayConfig::default(),
        )
        .unwrap()
    }

    /// The numbers of `to`'s mailbox, as FETCH returns them.
    fn fetched(state: &Mutex<State>, to: u8) -> Vec<u64> {
        let items = handle(
            Request::Fetch {
                recipient: [to; 32],
                max: MAX_FETCH,
            },
            state,
            &RelayConfig::default(),
        )
        .unwrap();
        let Response::Items(items) = items else {
            panic!("{items:?}")
        };
        items.into_iter().map(|(seq, _)| seq).collect()
    }

    /// A new envelope's number is the relay's time in microseconds (here
    /// with origin 0); within one microsecond, and when the time read is
    /// behind the last number, it is one above the last number instead, so
    /// numbers never repeat or go back. With a
    /// database, the next number is stored with each envelope. A duplicate
    /// takes no number.
    #[test]
    fn numbers_follow_the_clock_and_only_grow() {
        const T: u64 = 1_800_000_000_000_000;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        for disk in [None, Some(Disk::open(&path).unwrap())] {
            let with_disk = disk.is_some();
            let state = Mutex::new(State {
                next_seq: 1,
                disk,
                ..State::default()
            });
            // A burst within one microsecond.
            for e in 0..5u8 {
                assert_eq!(send_at(&state, T, 1, &[e]), Response::Ok);
            }
            assert_eq!(fetched(&state, 1), [T, T + 1, T + 2, T + 3, T + 4], "disk: {with_disk}");
            // The clock moved on, but not past the last number.
            send_at(&state, T + 2, 1, b"behind");
            // The same bytes again: no number taken.
            send_at(&state, T + 3, 1, b"behind");
            // The time read is an hour behind (the rule holds even then).
            send_at(&state, T - 3_600_000_000, 1, b"stepped back");
            // Past the last number: the clock's time again.
            send_at(&state, T + 1000, 1, b"later");
            assert_eq!(
                fetched(&state, 1),
                [T, T + 1, T + 2, T + 3, T + 4, T + 5, T + 6, T + 1000],
                "disk: {with_disk}"
            );
            assert_eq!(state.lock().unwrap().next_seq, T + 1001, "disk: {with_disk}");
        }
        let loaded = Disk::open(&path).unwrap().load(Duration::from_secs(3600)).unwrap();
        assert_eq!(loaded.next_seq, T + 1001, "stored with the last envelope");
    }

    /// Tracker R-33: the gap between two numbers of one mailbox shows the
    /// time between the two SENDs, not how many envelopes the relay stored
    /// for others in between. A sends to herself, B stores `n` envelopes
    /// (to himself and to a third key), A sends to herself again a
    /// millisecond later: her two numbers are a millisecond apart whatever
    /// `n` is (up to one envelope per microsecond). With one relay-wide
    /// counter the gap was `n + 1`.
    #[test]
    fn another_users_traffic_does_not_show_in_the_gap_between_own_numbers() {
        const T: u64 = 1_800_000_000_000_000;
        const GAP: u64 = 1000;
        let (a, b, c) = (1u8, 2u8, 3u8);
        for n in [0u64, 1, 7, 100, 999] {
            let state = Mutex::new(State {
                next_seq: 1,
                ..State::default()
            });
            assert_eq!(send_at(&state, T, a, b"a1"), Response::Ok);
            for i in 0..n {
                // B's envelopes, one microsecond apart.
                let to = if i % 2 == 0 { b } else { c };
                assert_eq!(send_at(&state, T + 1 + i, to, &i.to_be_bytes()), Response::Ok);
            }
            assert_eq!(send_at(&state, T + GAP, a, b"a2"), Response::Ok);
            let own = fetched(&state, a);
            assert_eq!(own.len(), 2);
            assert_eq!(own[1] - own[0], GAP, "B stored {n} in between");
            let s = state.lock().unwrap();
            let stored: usize = s.mailboxes.values().map(Mailbox::len).sum();
            assert_eq!(stored as u64, n + 2);
        }
        // B's burst all in one microsecond: the gap is still the time.
        let state = Mutex::new(State {
            next_seq: 1,
            ..State::default()
        });
        send_at(&state, T, a, b"a1");
        for i in 0..100u64 {
            send_at(&state, T + 1, b, &i.to_be_bytes());
        }
        send_at(&state, T + GAP, a, b"a2");
        let own = fetched(&state, a);
        assert_eq!(own[1] - own[0], GAP);
    }

    /// Numbers count from a random origin, not from the wall clock: each
    /// relay without a database draws its own origin in `ORIGINS`, its
    /// numbers lie there (plus the time it has run), far from the wall
    /// clock's microseconds, and two relays' origins differ. Two numbers given
    /// 20 ms apart are about 20 ms apart, over TCP.
    #[test]
    fn numbers_count_from_a_random_origin_not_the_wall_clock() {
        let mut origins = Vec::new();
        for _ in 0..3 {
            let relay = serve(std::net::TcpListener::bind("127.0.0.1:0").unwrap(), RelayConfig::default()).unwrap();
            let mut c = crate::client::Connection::connect(&relay.addr().to_string(), Duration::from_secs(5)).unwrap();
            c.send([1; 32], vec![1]).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            c.send([1; 32], vec![2]).unwrap();
            let numbers: Vec<u64> = c.fetch([1; 32], 10).unwrap().into_iter().map(|(s, _)| s).collect();
            let origin = relay.state.lock().unwrap().origin;
            relay.stop();
            assert!(ORIGINS.contains(&origin), "{origin}");
            assert_eq!(numbers.len(), 2);
            // A minute of running at most, here.
            assert!(numbers[0] >= origin && numbers[1] < origin + 60_000_000, "{numbers:?} {origin}");
            let wall_us = now_ms() * 1000;
            let year_us = 365 * 24 * 3600 * 1_000_000;
            assert!(numbers[0].abs_diff(wall_us) > year_us, "{numbers:?} near the wall clock {wall_us}");
            assert!(numbers[1] - numbers[0] >= 20_000, "{numbers:?}");
            origins.push(origin);
        }
        // Equal origins by chance: about one in 2^52 per pair.
        origins.sort_unstable();
        origins.dedup();
        assert_eq!(origins.len(), 3, "{origins:?}");
    }

    /// The wall clock stepping back and forward while the relay runs moves no
    /// number: numbers are the origin plus the monotonic time, exactly, with
    /// and without a database (where the wall clock gives the time stored
    /// with each envelope, so the relay does read it).
    #[test]
    fn a_wall_clock_step_while_running_changes_no_number() {
        const ORIGIN: u64 = (1 << 52) + 123_456_789;
        let wall = now_ms();
        let hour = 3_600_000;
        let steps = [
            (100, wall),
            (250, wall - hour),
            (400, wall + 24 * hour),
            (550, wall - 365 * 24 * hour),
            (700, wall),
        ];
        let dir = tempfile::tempdir().unwrap();
        for disk in [None, Some(Disk::open(&dir.path().join("relay.db")).unwrap())] {
            let with_disk = disk.is_some();
            let state = Mutex::new(State {
                next_seq: 1,
                origin: ORIGIN,
                disk,
                ..State::default()
            });
            for (i, (monotonic_us, wall_ms)) in steps.into_iter().enumerate() {
                state.lock().unwrap().time = TimeSource::Fake { monotonic_us, wall_ms };
                let answer = handle(
                    Request::Send {
                        recipient: [1; 32],
                        envelope: vec![i as u8],
                    },
                    &state,
                    &RelayConfig::default(),
                );
                assert_eq!(answer.unwrap(), Response::Ok, "disk: {with_disk}");
            }
            let want: Vec<u64> = steps.iter().map(|(m, _)| ORIGIN + m).collect();
            assert_eq!(fetched(&state, 1), want, "disk: {with_disk}");
        }
    }

    /// The numbers' resolution is a microsecond, not a coarser unit: of
    /// several pairs of SENDs a few hundred microseconds apart over TCP, at
    /// least one pair gets numbers that are neither consecutive nor a whole
    /// number of milliseconds apart. A millisecond clock would number such a
    /// pair either consecutively (the same millisecond, the old counter
    /// inside it) or a multiple of 1000 apart.
    #[test]
    fn numbers_have_microsecond_resolution() {
        let relay = serve(std::net::TcpListener::bind("127.0.0.1:0").unwrap(), RelayConfig::default()).unwrap();
        let mut c = crate::client::Connection::connect(&relay.addr().to_string(), Duration::from_secs(5)).unwrap();
        for i in 0..8u8 {
            c.send([1; 32], vec![i, 0]).unwrap();
            std::thread::sleep(Duration::from_micros(300));
            c.send([1; 32], vec![i, 1]).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        let numbers: Vec<u64> = c.fetch([1; 32], 100).unwrap().into_iter().map(|(s, _)| s).collect();
        relay.stop();
        assert_eq!(numbers.len(), 16);
        let fine = numbers
            .chunks(2)
            .map(|p| p[1] - p[0])
            .filter(|d| *d > 1 && d % 1000 != 0)
            .count();
        assert!(fine >= 1, "{numbers:?}");
    }

    /// Sends `e` to `[1; 32]` on `relay` and returns the number it is
    /// stored under.
    fn send_to_one(relay: &RelayHandle, e: &[u8]) -> u64 {
        let mut c = crate::client::Connection::connect(&relay.addr().to_string(), Duration::from_secs(5)).unwrap();
        c.send([1; 32], e.to_vec()).unwrap();
        let stored = relay.stored(&[1; 32]);
        stored.iter().find(|(_, b)| b == e).expect("stored").0
    }

    /// With a database, a restart goes on from the stored next number plus
    /// the time since the restart, also when every envelope was deleted: no
    /// new random origin, and no step back. A stored number above `ORIGINS`
    /// is gone on from too, and numbers then grow with time, not one by one.
    #[test]
    fn a_restart_goes_on_from_the_stored_number_in_time() {
        let dir = tempfile::tempdir().unwrap();
        let config = RelayConfig {
            db: Some(dir.path().join("relay.db")),
            ..RelayConfig::default()
        };
        let restart = || serve(std::net::TcpListener::bind("127.0.0.1:0").unwrap(), config.clone()).unwrap();
        let relay = restart();
        let first = send_to_one(&relay, b"one");
        assert!((ORIGINS.start..ORIGINS.end + 60_000_000).contains(&first), "{first}");
        let mut c = crate::client::Connection::connect(&relay.addr().to_string(), Duration::from_secs(5)).unwrap();
        c.delete([1; 32], vec![first]).unwrap();
        relay.stop();

        let relay = restart();
        let second = send_to_one(&relay, b"two");
        relay.stop();
        assert!(second > first, "{second} after {first}, none stored");
        assert!(second - first < 60_000_000, "no new origin: {first} {second}");

        // A stored number above the origins.
        let above = ORIGINS.end + 1_000_000_000_000_000;
        Disk::open(config.db.as_ref().unwrap())
            .unwrap()
            .store_envelope(above, &[1; 32], now_ms(), b"above", above + 1)
            .unwrap();
        let relay = restart();
        let third = send_to_one(&relay, b"three");
        std::thread::sleep(Duration::from_millis(20));
        let fourth = send_to_one(&relay, b"four");
        relay.stop();
        assert!(third > above && third - above < 60_000_000, "{above} {third}");
        assert!(fourth - third >= 20_000, "in time, not one by one: {third} {fourth}");
    }

    /// The origin is random, not a function of the time it is drawn at: of
    /// four origins drawn back to back, any two differ by more than 1000
    /// times the microseconds the four draws took (plus one). An origin made
    /// of the clock, even inside `ORIGINS` (`2^52` plus the wall clock's
    /// microseconds), differs by about the time between the draws. For a
    /// random origin, a pair closer than that bound has probability about
    /// `2 * bound / 2^52`: under `3e-9` for the six pairs while the draws
    /// take under a millisecond.
    #[test]
    fn origins_drawn_back_to_back_are_unrelated() {
        let started = Instant::now();
        let origins: Vec<u64> = (0..4).map(|_| origin(1).unwrap()).collect();
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap();
        let bound = 1000 * (elapsed_us + 1);
        for (i, a) in origins.iter().enumerate() {
            assert!(ORIGINS.contains(a), "{origins:?}");
            for b in &origins[i + 1..] {
                assert!(a.abs_diff(*b) > bound, "{origins:?}, drawn within {elapsed_us} us");
            }
        }
    }

    /// A database an earlier build numbered, with a counter from 1 or with
    /// the wall clock in microseconds, is gone on from at a random point of
    /// `ORIGINS`, above every number it holds: numbers still only grow, and
    /// by themselves show neither how long the relay ran nor the wall clock.
    #[test]
    fn a_database_from_an_earlier_build_goes_on_upwards() {
        for last in [5, now_ms() * 1000] {
            let dir = tempfile::tempdir().unwrap();
            let config = RelayConfig {
                db: Some(dir.path().join("relay.db")),
                ..RelayConfig::default()
            };
            Disk::open(config.db.as_ref().unwrap())
                .unwrap()
                .store_envelope(last, &[1; 32], now_ms(), b"old", last + 1)
                .unwrap();
            let relay = serve(std::net::TcpListener::bind("127.0.0.1:0").unwrap(), config).unwrap();
            let origin = relay.state.lock().unwrap().origin;
            let next = send_to_one(&relay, b"new");
            relay.stop();
            assert!(ORIGINS.contains(&origin), "{last}: {origin}");
            assert!(next > last && next >= origin && next < origin + 60_000_000, "{last}: {next}");
        }
    }

    /// The answer to a SEND does not show whether its bytes were stored
    /// already: a new envelope and the same bytes again get the same answer
    /// bytes, the one byte OK, with and without a database. The duplicate
    /// stores nothing and takes no number; another new envelope still does.
    #[test]
    fn a_new_and_a_duplicate_send_get_byte_identical_answers() {
        let dir = tempfile::tempdir().unwrap();
        for disk in [None, Some(Disk::open(&dir.path().join("relay.db")).unwrap())] {
            let with_disk = disk.is_some();
            let state = Mutex::new(State {
                next_seq: 1,
                // Stands at 0: each number is one above the last, as below.
                time: fake(0),
                disk,
                ..State::default()
            });
            let config = RelayConfig::default();
            let send = |e: &[u8]| {
                handle(
                    Request::Send {
                        recipient: [1; 32],
                        envelope: e.to_vec(),
                    },
                    &state,
                    &config,
                )
                .unwrap()
                .encode()
            };
            let new = send(b"junk");
            let duplicate = send(b"junk");
            let another = send(b"other");
            assert_eq!(duplicate, new, "disk: {with_disk}");
            assert_eq!(another, new, "disk: {with_disk}");
            assert_eq!(new, vec![0], "disk: {with_disk}");
            let s = state.lock().unwrap();
            let stored: Vec<(u64, &[u8])> =
                s.mailboxes[&[1u8; 32]].entries.iter().map(|(k, e)| (*k, e.bytes.as_slice())).collect();
            assert_eq!(stored, [(1, &b"junk"[..]), (2, &b"other"[..])], "disk: {with_disk}");
            assert_eq!(s.next_seq, 3, "disk: {with_disk}");
        }
    }

    /// Every stored envelope is in its mailbox's digest index under the
    /// SHA-256 of its bytes, and nothing else is.
    fn assert_index_matches(m: &Mailbox) {
        let want: HashMap<[u8; 32], u64> =
            m.entries.iter().map(|(k, e)| (digest(&e.bytes), *k)).collect();
        assert_eq!(m.by_digest, want);
        assert!(m.entries.values().all(|e| e.digest == digest(&e.bytes)));
    }

    /// A SEND finds stored bytes through the digest index, not by comparing
    /// them with each stored envelope: bytes whose digest the index holds
    /// count as stored even where no stored envelope has those bytes (a state
    /// the relay never makes; here only to show which way it looks).
    #[test]
    fn a_duplicate_is_found_through_the_digest_index() {
        let mut mailbox = Mailbox::default();
        mailbox.insert(1, Instant::now(), b"stored".to_vec(), digest(b"stored"), 0);
        mailbox.by_digest.insert(digest(b"indexed only"), 1);
        let state = Mutex::new(State {
            next_seq: 2,
            // Stands at 0: each number is one above the last, as below.
            time: fake(0),
            mailboxes: HashMap::from([([1u8; 32], mailbox)]),
            ..State::default()
        });
        let config = RelayConfig::default();
        let send = |e: &[u8]| {
            handle(
                Request::Send {
                    recipient: [1; 32],
                    envelope: e.to_vec(),
                },
                &state,
                &config,
            )
            .unwrap()
        };
        assert_eq!(send(b"indexed only"), Response::Ok);
        assert_eq!(state.lock().unwrap().next_seq, 2, "taken for the stored envelope 1");
        assert_eq!(send(b"stored"), Response::Ok);
        assert_eq!(state.lock().unwrap().next_seq, 2);
        assert_eq!(send(b"new"), Response::Ok);
        assert_eq!(state.lock().unwrap().next_seq, 3, "new bytes are stored");
    }

    /// The digest index follows every change of a mailbox: SEND, the same
    /// bytes again, DELETE, expiry, and a restart that loads the database.
    /// Bytes deleted and sent again are stored anew.
    #[test]
    fn the_digest_index_follows_every_change() {
        let dir = tempfile::tempdir().unwrap();
        let config = RelayConfig {
            db: Some(dir.path().join("relay.db")),
            ttl: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let state = Mutex::new(State {
            next_seq: 1,
            // Stands at 0: each number is one above the last, as below.
            time: fake(0),
            disk: Some(Disk::open(config.db.as_ref().unwrap()).unwrap()),
            ..State::default()
        });
        let run = |req: Request| handle(req, &state, &config).unwrap();
        let send = |e: &[u8]| {
            run(Request::Send {
                recipient: [1; 32],
                envelope: e.to_vec(),
            })
        };
        let check = || assert_index_matches(&state.lock().unwrap().mailboxes[&[1u8; 32]]);
        for e in [&b"a"[..], b"b", b"c", b"a"] {
            assert_eq!(send(e), Response::Ok);
            check();
        }
        assert_eq!(state.lock().unwrap().mailboxes[&[1u8; 32]].len(), 3);
        run(Request::Delete {
            recipient: [1; 32],
            seqs: vec![2],
        });
        check();
        assert_eq!(send(b"b"), Response::Ok);
        check();
        let numbers = || -> Vec<u64> {
            state.lock().unwrap().mailboxes[&[1u8; 32]].entries.keys().copied().collect()
        };
        assert_eq!(numbers(), [1, 3, 4], "b stored anew");
        // Envelope 1 ("a") expires; the next request on the mailbox drops it.
        {
            let mut s = state.lock().unwrap();
            let e = s.mailboxes.get_mut(&[1u8; 32]).unwrap().entries.get_mut(&1).unwrap();
            e.at = e.at.checked_sub(Duration::from_secs(10)).expect("an older instant");
        }
        run(Request::Fetch {
            recipient: [1; 32],
            max: 10,
        });
        check();
        assert_eq!(numbers(), [3, 4]);
        assert_eq!(send(b"a"), Response::Ok);
        check();
        assert_eq!(numbers(), [3, 4, 5], "an expired envelope's bytes are stored anew");
        drop(state);

        // A restart loads the index from the database.
        let relay = serve(std::net::TcpListener::bind("127.0.0.1:0").unwrap(), config).unwrap();
        {
            let s = relay.state.lock().unwrap();
            let m = &s.mailboxes[&[1u8; 32]];
            assert_index_matches(m);
            assert_eq!(m.entries.keys().copied().collect::<Vec<_>>(), [3, 4, 5]);
        }
        relay.stop();
    }

    /// A change the database refuses is not answered and not made in
    /// memory either: no envelope, no sequence number used, no bundle, and a
    /// stored envelope is not deleted. A SEND of stored bytes, which changes
    /// nothing, is not answered either: it waits for a commit as a new one does.
    #[test]
    fn a_change_that_cannot_be_stored_is_neither_answered_nor_made() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        Disk::open(&path)
            .unwrap()
            .store_envelope(1, &[1; 32], now_ms(), &[9], 2)
            .unwrap();
        let mut mailbox = Mailbox::default();
        mailbox.insert(1, Instant::now(), vec![9u8], digest(&[9]), 0);
        let state = Mutex::new(State {
            next_seq: 2,
            mailboxes: HashMap::from([([1u8; 32], mailbox)]),
            disk: Some(Disk::read_only(&path).unwrap()),
            ..State::default()
        });
        let config = RelayConfig::default();
        let send = handle(
            Request::Send {
                recipient: [1; 32],
                envelope: vec![7],
            },
            &state,
            &config,
        );
        assert!(send.is_err(), "{send:?}");
        // To a key with no mailbox: none added (tracker R-60).
        let to_new_key = handle(
            Request::Send {
                recipient: [2; 32],
                envelope: vec![7],
            },
            &state,
            &config,
        );
        assert!(to_new_key.is_err(), "{to_new_key:?}");
        assert!(!state.lock().unwrap().mailboxes.contains_key(&[2u8; 32]), "no mailbox added");
        // The same bytes as the stored envelope: answered, like a new one,
        // only after a commit, so not answered either.
        let duplicate = handle(
            Request::Send {
                recipient: [1; 32],
                envelope: vec![9],
            },
            &state,
            &config,
        );
        assert!(duplicate.is_err(), "{duplicate:?}");
        let put = handle(
            Request::PutBundle {
                owner: [1; 32],
                bundle: vec![1],
            },
            &state,
            &config,
        );
        assert!(put.is_err(), "{put:?}");
        let delete = handle(
            Request::Delete {
                recipient: [1; 32],
                seqs: vec![1],
            },
            &state,
            &config,
        );
        assert!(delete.is_err(), "{delete:?}");
        let s = state.lock().unwrap();
        assert_eq!(s.next_seq, 2);
        assert_eq!(s.mailboxes[&[1u8; 32]].len(), 1, "nothing added, nothing deleted");
        assert!(s.bundles.by_owner.is_empty());
    }

    /// Every sync round publishes the device's bundle. The same bundle again
    /// is answered without a write, so a disk that refuses writes does not
    /// stop every round at its first request; a changed bundle still needs
    /// the disk.
    #[test]
    fn the_same_bundle_again_needs_no_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let mut bundles = Bundles::default();
        bundles.insert([1u8; 32], vec![1u8, 2, 3]);
        let state = Mutex::new(State {
            next_seq: 1,
            bundles,
            disk: Some(Disk::read_only(&path).unwrap()),
            ..State::default()
        });
        let config = RelayConfig::default();
        let put = |bundle: Vec<u8>| {
            handle(
                Request::PutBundle {
                    owner: [1; 32],
                    bundle,
                },
                &state,
                &config,
            )
        };
        assert_eq!(put(vec![1, 2, 3]).unwrap(), Response::Ok);
        assert!(put(vec![4]).is_err());
        assert_eq!(state.lock().unwrap().bundles.get(&[1u8; 32]), Some(&vec![1, 2, 3]));
    }

    /// What `envelopes` envelopes of `bytes` bytes together, in `mailboxes`
    /// mailboxes, count under `max_total_bytes`.
    fn room(bytes: usize, envelopes: usize, mailboxes: usize) -> usize {
        bytes + envelopes * ENVELOPE_COST + mailboxes * MAILBOX_COST
    }

    /// The relay's stored envelopes in all mailboxes together never exceed
    /// `max_total_bytes`: a SEND beyond it is refused with FULL, and space
    /// freed by a DELETE can be used again.
    #[test]
    fn envelopes_in_all_mailboxes_are_capped() {
        let state = Mutex::new(State {
            next_seq: 1,
            // Stands at 0: each number is one above the last, as below.
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(10, 2, 2),
            ..RelayConfig::default()
        };
        let send = |to: u8, len: usize, fill: u8| {
            handle(
                Request::Send {
                    recipient: [to; 32],
                    envelope: vec![fill; len],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        let numbers = |to: u8| -> Vec<u64> {
            state.lock().unwrap().mailboxes[&[to; 32]].entries.keys().copied().collect()
        };
        assert_eq!(send(1, 6, 1), Response::Ok);
        assert_eq!(numbers(1), [1]);
        assert_eq!(send(2, 5, 2), Response::Error(ErrorCode::Full), "another mailbox, same cap");
        assert_eq!(send(2, 4, 3), Response::Ok);
        assert_eq!(numbers(2), [2]);
        handle(
            Request::Delete {
                recipient: [1; 32],
                seqs: vec![1, 77],
            },
            &state,
            &config,
        )
        .unwrap();
        assert_eq!(state.lock().unwrap().total_bytes, charge(4));
        assert_eq!(send(3, 6, 4), Response::Ok);
        assert_eq!(numbers(3), [3]);
    }

    /// Envelopes that expire free their bytes under `max_total_bytes`: the
    /// next SEND, which drops them, is stored even where the expired bytes
    /// and the new ones together would pass the cap.
    #[test]
    fn expired_envelopes_free_their_bytes() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(10, 2, 1),
            ttl: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let send = |fill: u8| {
            handle(
                Request::Send {
                    recipient: [1; 32],
                    envelope: vec![fill; 6],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        assert_eq!(send(1), Response::Ok);
        assert_eq!(send(2), Response::Error(ErrorCode::Full), "6 + 6 bytes pass the cap");
        {
            let mut s = state.lock().unwrap();
            let e = s.mailboxes.get_mut(&[1u8; 32]).unwrap().entries.get_mut(&1).unwrap();
            e.at = e.at.checked_sub(Duration::from_secs(10)).expect("an older instant");
        }
        assert_eq!(send(3), Response::Ok, "the expired envelope's bytes are free again");
        assert_eq!(state.lock().unwrap().total_bytes, charge(6));
    }

    /// Makes every envelope stored now `secs` seconds older.
    fn age_all(state: &Mutex<State>, secs: u64) {
        let mut s = state.lock().unwrap();
        let older = |at: Instant| at.checked_sub(Duration::from_secs(secs)).expect("an older instant");
        for mailbox in s.mailboxes.values_mut() {
            for e in mailbox.entries.values_mut() {
                e.at = older(e.at);
            }
        }
        for kept in s.kept.values_mut() {
            kept.at = older(kept.at);
        }
        s.last_sweep = s.last_sweep.map(older);
    }

    /// The wall clock passes the relay's next two daily marks, and with them
    /// the one until which any room is kept.
    fn pass_marks(state: &Mutex<State>) {
        pass_mark(state);
        pass_mark(state);
    }

    /// The wall clock passes the relay's next daily mark.
    fn pass_mark(state: &Mutex<State>) {
        let mut s = state.lock().unwrap();
        let wall_ms = s.time.wall_ms() + ROOM_PERIOD.as_millis() as u64;
        s.time = TimeSource::Fake { monotonic_us: s.time.monotonic_us(), wall_ms };
    }

    /// When the relay-wide cap refuses a SEND, the envelopes that expired in
    /// other mailboxes (keys nobody reads) are dropped first, with their
    /// bytes and their rows on disk, and the SEND is stored (tracker R-54).
    /// A SEND below the cap, or to a mailbox that is itself full, does not
    /// sweep.
    #[test]
    fn at_the_cap_expired_envelopes_of_every_mailbox_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            disk: Some(Disk::open(&path).unwrap()),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(10, 3, 3),
            max_mailbox: 1,
            ttl: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let send = |to: u8, len: usize| {
            handle(
                Request::Send {
                    recipient: [to; 32],
                    envelope: vec![to; len],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        let swept = || state.lock().unwrap().last_sweep.is_some();
        assert_eq!(send(1, 4), Response::Ok);
        assert_eq!(send(2, 4), Response::Ok);
        assert!(!swept(), "below the cap: no sweep");
        age_all(&state, 10);
        assert_eq!(send(3, 2), Response::Ok, "8 + 2 bytes fit");
        assert!(!swept(), "at the cap but not past it: no sweep");
        // The mailbox of 3 holds its one envelope: full by itself.
        assert_eq!(send(3, 1), Response::Error(ErrorCode::Full));
        assert!(!swept(), "a SEND to a full mailbox does not use the sweep");

        assert_eq!(send(4, 6), Response::Ok, "the expired envelopes of 1 and 2 made room");
        assert!(swept());
        let mut s = state.lock().unwrap();
        assert_eq!(s.total_bytes, charge(2) + charge(6));
        assert!(!s.mailboxes.contains_key(&[1u8; 32]), "emptied by the sweep: removed");
        assert!(!s.mailboxes.contains_key(&[2u8; 32]), "emptied by the sweep: removed");
        assert_eq!(s.mailboxes.len(), 2, "the mailboxes of 3 and 4 hold an envelope each");
        let mut on_disk: Vec<Key> = s
            .disk
            .as_mut()
            .unwrap()
            .load(Duration::from_secs(60))
            .unwrap()
            .envelopes
            .into_iter()
            .map(|e| e.recipient)
            .collect();
        on_disk.sort_unstable();
        assert_eq!(on_disk, vec![[3; 32], [4; 32]], "their rows are deleted too");
    }

    /// The recipients that have a mailbox in memory, in order.
    fn mailbox_keys(state: &Mutex<State>) -> Vec<Key> {
        let mut keys: Vec<Key> = state.lock().unwrap().mailboxes.keys().copied().collect();
        keys.sort();
        keys
    }

    /// Tracker R-60: a SEND that is refused, whatever refuses it, adds no
    /// mailbox (nor does one whose commit fails:
    /// `a_change_that_cannot_be_stored_is_neither_answered_nor_made`). A flood of SENDs to new keys while the relay-wide cap is
    /// reached leaves the map as it was, however many keys it names; a SEND
    /// that is stored adds the mailbox it is stored in.
    #[test]
    fn a_refused_send_adds_no_mailbox() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: MIN_TOTAL_BYTES,
            ..RelayConfig::default()
        };
        let send = |to: Key, len: usize| {
            handle(
                Request::Send {
                    recipient: to,
                    envelope: vec![7; len],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        let too_large = Response::Error(ErrorCode::TooLarge);
        assert_eq!(send([1; 32], MAX_ENVELOPE + 1), too_large);
        assert!(mailbox_keys(&state).is_empty(), "too large: no mailbox");
        assert_eq!(send([1; 32], MAX_ENVELOPE), Response::Ok);
        assert_eq!(mailbox_keys(&state), [[1; 32]], "stored: its mailbox");
        for i in 0..10_000u32 {
            let mut to = [0u8; 32];
            to[..4].copy_from_slice(&i.to_le_bytes());
            to[31] = 2;
            assert_eq!(send(to, 1), Response::Error(ErrorCode::Full));
        }
        assert_eq!(mailbox_keys(&state), [[1; 32]], "10,000 refused SENDs to new keys: no mailbox");
        assert!(state.lock().unwrap().last_sweep.is_some(), "the cap's sweep ran, finding nothing");

        // Out of numbers: refused too, with room under the cap.
        let state = Mutex::new(State {
            next_seq: u64::MAX,
            ..State::default()
        });
        let refused = handle(
            Request::Send {
                recipient: [3; 32],
                envelope: vec![1],
            },
            &state,
            &config,
        );
        assert_eq!(refused.unwrap(), Response::Error(ErrorCode::Full));
        assert!(mailbox_keys(&state).is_empty(), "out of numbers: no mailbox");
    }

    /// Tracker R-60: a mailbox whose last envelope goes is removed, whether
    /// the owner deletes it, it expires when the mailbox is read or sent to
    /// (also by a SEND then refused), or the relay-wide sweep drops it. A
    /// mailbox that still holds an envelope stays, and a removed one comes
    /// back with the next envelope stored in it.
    #[test]
    fn a_mailbox_whose_last_envelope_goes_is_removed() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(10, 2, 2),
            max_mailbox: 2,
            ttl: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let request = |req: Request| handle(req, &state, &config).unwrap();
        let send = |to: u8, fill: u8, len: usize| {
            request(Request::Send {
                recipient: [to; 32],
                envelope: vec![fill; len],
            })
        };
        let stored = |to: u8| -> Vec<u64> {
            let s = state.lock().unwrap();
            s.mailboxes[&[to; 32]].entries.keys().copied().collect()
        };

        // DELETE: of one envelope of two, the mailbox stays; of the last
        // (and a number it never held), it goes.
        assert_eq!(send(1, 1, 1), Response::Ok);
        assert_eq!(send(1, 2, 1), Response::Ok);
        let numbers = stored(1);
        let delete = |seqs: Vec<u64>| {
            request(Request::Delete {
                recipient: [1; 32],
                seqs,
            })
        };
        assert_eq!(delete(vec![numbers[0]]), Response::Ok);
        assert_eq!(mailbox_keys(&state), [[1; 32]]);
        assert_eq!(delete(vec![numbers[1], 77]), Response::Ok);
        assert!(mailbox_keys(&state).is_empty(), "deleted to empty: removed");
        // A DELETE for a key with no mailbox adds none.
        assert_eq!(delete(vec![1]), Response::Ok);
        assert!(mailbox_keys(&state).is_empty());
        assert_eq!(state.lock().unwrap().total_bytes, 0);

        // Expiry when the mailbox is read: FETCH and FETCH_AFTER.
        assert_eq!(send(2, 2, 1), Response::Ok);
        assert_eq!(send(3, 3, 1), Response::Ok);
        age_all(&state, 10);
        assert_eq!(
            request(Request::Fetch {
                recipient: [2; 32],
                max: 10
            }),
            Response::Items(Vec::new())
        );
        assert_eq!(mailbox_keys(&state), [[3; 32]], "expired on FETCH: removed");
        assert_eq!(
            request(Request::FetchAfter {
                recipient: [3; 32],
                after: 0,
                max: 10
            }),
            Response::Items(Vec::new())
        );
        assert!(mailbox_keys(&state).is_empty(), "expired on FETCH_AFTER: removed");
        assert_eq!(state.lock().unwrap().total_bytes, 0);

        // Expiry when the mailbox is sent to, by a SEND the cap then refuses
        // (with no relay-wide sweep: one ran just now).
        assert_eq!(send(4, 4, 1), Response::Ok);
        age_all(&state, 10);
        assert_eq!(send(5, 5, 9), Response::Ok, "1 + 9 bytes: at the cap, not past it");
        state.lock().unwrap().last_sweep = Some(Instant::now());
        assert_eq!(send(4, 4, 2), Response::Error(ErrorCode::Full), "9 + 2 bytes pass the cap");
        assert_eq!(mailbox_keys(&state), [[5; 32]], "expired on a refused SEND: removed");
        assert_eq!(state.lock().unwrap().total_bytes, charge(9));

        // The relay-wide sweep empties a mailbox: removed.
        age_all(&state, 10);
        state.lock().unwrap().last_sweep = None;
        assert_eq!(send(6, 6, 2), Response::Ok, "the sweep dropped the 9 expired bytes");
        assert_eq!(mailbox_keys(&state), [[6; 32]], "emptied by the sweep: removed");

        // Removed, then stored in again: the mailbox is back, its index too.
        assert_eq!(send(1, 9, 3), Response::Ok);
        assert_eq!(stored(1).len(), 1);
        assert_index_matches(&state.lock().unwrap().mailboxes[&[1u8; 32]]);
        assert_eq!(send(1, 9, 3), Response::Ok, "a duplicate");
        assert_eq!(stored(1).len(), 1);
        assert_eq!(state.lock().unwrap().total_bytes, charge(2) + charge(3));
    }

    /// The sweep runs at most once per [`SWEEP_INTERVAL`]: within it, the cap
    /// refuses even though expired envelopes still count against it; after
    /// it, the next refused SEND sweeps again.
    #[test]
    fn the_sweep_runs_at_most_once_per_interval() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(10, 2, 2),
            ttl: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let send = |to: u8, len: usize| {
            handle(
                Request::Send {
                    recipient: [to; 32],
                    envelope: vec![to; len],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        assert_eq!(send(1, 10), Response::Ok);
        age_all(&state, 10);
        state.lock().unwrap().last_sweep = Some(Instant::now());
        assert_eq!(send(2, 1), Response::Error(ErrorCode::Full), "swept just now: not again");
        assert_eq!(state.lock().unwrap().total_bytes, charge(10));
        let earlier = Instant::now()
            .checked_sub(SWEEP_INTERVAL + Duration::from_secs(1))
            .expect("an older instant");
        state.lock().unwrap().last_sweep = Some(earlier);
        assert_eq!(send(2, 1), Response::Ok, "the interval has passed");
        assert_eq!(state.lock().unwrap().total_bytes, charge(1));
    }

    /// A sweep that finds nothing expired still starts the interval: while a
    /// flood is younger than the TTL, the SENDs the cap refuses go through
    /// every mailbox at most once per [`SWEEP_INTERVAL`], not once each.
    #[test]
    fn a_sweep_that_finds_nothing_expired_still_uses_the_interval() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(10, 2, 2),
            ttl: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let send = |to: u8, len: usize| {
            handle(
                Request::Send {
                    recipient: [to; 32],
                    envelope: vec![to; len],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        assert_eq!(send(1, 10), Response::Ok);
        assert_eq!(send(2, 1), Response::Error(ErrorCode::Full), "nothing expired yet");
        assert!(state.lock().unwrap().last_sweep.is_some(), "the sweep ran, finding nothing");
        age_all(&state, 10);
        assert_eq!(
            send(2, 1),
            Response::Error(ErrorCode::Full),
            "within the interval: no second sweep"
        );
        assert_eq!(state.lock().unwrap().total_bytes, charge(10));
    }

    /// An in-memory connection for [`requests`]: it reads `input` and writes
    /// its answers to `output`. `longest_read` is the longest read asked of
    /// it at once: a reader that holds a whole frame asks for all of it.
    struct Wire {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
        longest_read: usize,
    }

    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.longest_read = self.longest_read.max(buf.len());
            self.input.read(buf)
        }
    }

    impl Write for Wire {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What [`requests`] answers to the request bodies `frames`, in order,
    /// on a V2 connection whose session starts as `auth` (`None`: on a V1
    /// connection), and the longest read it asked of the connection at once.
    fn served(state: &Mutex<State>, auth: Option<Auth>, frames: &[Vec<u8>]) -> (Vec<Vec<u8>>, usize) {
        let mut input = Vec::new();
        for frame in frames {
            write_frame(&mut input, frame).unwrap();
        }
        served_raw(state, auth, input)
    }

    /// As [`served`], for the bytes `input` as they are.
    fn served_raw(state: &Mutex<State>, auth: Option<Auth>, input: Vec<u8>) -> (Vec<Vec<u8>>, usize) {
        let mut wire = Wire {
            input: io::Cursor::new(input),
            output: Vec::new(),
            longest_read: 0,
        };
        let auth_sk = StaticSecret::from([9; 32]);
        let session = auth.map(|auth| Session {
            auth_sk: &auth_sk,
            challenge: [7; CHALLENGE_LEN],
            exporter: Zeroizing::new([8; AUTH_LEN]),
            auth,
        });
        let until = Cell::new(Instant::now());
        requests(&mut wire, &until, state, &RelayConfig::default(), &AtomicBool::new(false), session);
        let mut output = wire.output.as_slice();
        let mut answers = Vec::new();
        while let Some(answer) = read_frame(&mut output).unwrap() {
            answers.push(answer);
        }
        (answers, wire.longest_read)
    }

    fn unauthorized() -> Vec<u8> {
        Response::Error(ErrorCode::Unauthorized).encode()
    }

    /// The limit is what an honest client sends before its AUTH is accepted:
    /// AUTH itself, and the shorter GET_BUNDLE.
    #[test]
    fn the_frame_limit_before_auth_is_the_length_of_auth() {
        let auth = Request::Auth {
            owner: [1; 32],
            tag: [2; AUTH_LEN],
        };
        assert_eq!(auth.encode().len(), PRE_AUTH_FRAME);
        assert!(Request::GetBundle { owner: [1; 32] }.encode().len() < PRE_AUTH_FRAME);
    }

    /// Tracker R-59: on a V2 connection without a valid AUTH (none yet, or a
    /// refused one) the relay reads a long frame at most 4 KiB at a time,
    /// not whole. The largest SEND, PUT_BUNDLE and DELETE frames are
    /// answered UNAUTHORIZED as before, and the request after them is read
    /// where it starts.
    #[test]
    fn without_a_valid_auth_a_long_frame_is_refused_unread() {
        for auth in [Auth::None, Auth::Refused] {
            let state = Mutex::new(State {
                next_seq: 1,
                ..State::default()
            });
            let frames = [
                Request::Send {
                    recipient: [2; 32],
                    envelope: vec![3; MAX_ENVELOPE],
                }
                .encode(),
                Request::PutBundle {
                    owner: [2; 32],
                    bundle: vec![4; MAX_FRAME - 33],
                }
                .encode(),
                Request::Delete {
                    recipient: [2; 32],
                    seqs: vec![5; usize::from(u16::MAX)],
                }
                .encode(),
                Request::GetBundle { owner: [2; 32] }.encode(),
            ];
            assert_eq!(frames[1].len(), MAX_FRAME, "the longest frame there is");
            let (answers, longest_read) = served(&state, Some(auth), &frames);
            assert_eq!(
                answers,
                [unauthorized(), unauthorized(), unauthorized(), Response::NotFound.encode()],
                "{auth:?}"
            );
            // A fixed 4 KiB, written out: not the constant under test. This
            // bounds each read, not what a reader may keep of it.
            assert!(longest_read <= 4096, "{auth:?}: a read of {longest_read} bytes at once");
            let s = state.lock().unwrap();
            assert!(s.mailboxes.is_empty() && s.bundles.by_owner.is_empty(), "{auth:?}: nothing stored");
        }
    }

    /// A frame announcing more than [`MAX_FRAME`] gets no answer and ends the
    /// connection, before AUTH as after it and on V1, as before tracker
    /// R-59: the request before it is answered, nothing after it, even when
    /// all the bytes it announced follow (a relay that read them would
    /// answer it, and the request after it).
    #[test]
    fn a_frame_announcing_more_than_max_frame_closes_the_connection() {
        let get_bundle = Request::GetBundle { owner: [2; 32] }.encode();
        let cases = [(MAX_FRAME + 1, MAX_FRAME + 1), (MAX_FRAME + 1000, MAX_FRAME + 1000), (u32::MAX as usize, 100)];
        for (over, sent) in cases {
            let mut input = Vec::new();
            write_frame(&mut input, &get_bundle).unwrap();
            input.extend_from_slice(&u32::try_from(over).unwrap().to_be_bytes());
            input.extend_from_slice(&vec![0; sent]);
            write_frame(&mut input, &get_bundle).unwrap();
            for auth in [Some(Auth::None), Some(Auth::Refused), Some(Auth::Owner([1; 32])), None] {
                let state = Mutex::new(State::default());
                let (answers, _) = served_raw(&state, auth, input.clone());
                assert_eq!(answers, [Response::NotFound.encode()], "{auth:?}, {over} bytes announced");
            }
        }
    }

    /// What the relay answered to `body` when it read every frame whole, on
    /// a connection whose session is `auth`: decoded, then screened.
    fn answered_whole(body: &[u8], auth: Auth) -> Vec<u8> {
        let auth_sk = StaticSecret::from([9; 32]);
        let mut session = Session {
            auth_sk: &auth_sk,
            challenge: [7; CHALLENGE_LEN],
            exporter: Zeroizing::new([8; AUTH_LEN]),
            auth,
        };
        match Request::decode(body) {
            Ok(req) => session
                .screen(&req, &RelayConfig::default())
                .expect("without a valid AUTH only GET_BUNDLE is handled, and it is short"),
            Err(_) => Response::Error(ErrorCode::BadRequest),
        }
        .encode()
    }

    /// A frame that is refused unread gets the answer it got when the relay
    /// read it whole, decoded it and screened it: for every operation byte,
    /// known or not, at lengths around the limit and well above it, and for
    /// DELETE with a count that fits the frame's length and with counts
    /// that do not.
    #[test]
    fn a_frame_refused_unread_gets_the_answer_it_got_when_read_whole() {
        let mut frames = Vec::new();
        for op in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 255] {
            for len in [PRE_AUTH_FRAME + 1, 67, 68, 75, 99, 100, 8227, 35 + 8 * 65535] {
                // The count a DELETE of this length carries, if any, and
                // counts that do not fit it.
                let exact = (len - 35) / 8;
                for count in [0, 4, exact - 1, exact, exact + 1, 65535] {
                    let mut body = vec![0xab; len];
                    body[0] = op;
                    body[33..35].copy_from_slice(&u16::try_from(count.min(65535)).unwrap().to_be_bytes());
                    frames.push(body);
                }
            }
        }
        let decoded = |op: u8| {
            frames
                .iter()
                .filter(|body| body[0] == op && Request::decode(body).is_ok())
                .count()
        };
        assert!(decoded(1) > 0 && decoded(3) > 0 && decoded(5) > 0, "frames that decode");
        assert!(
            frames.iter().any(|body| body[0] == 5 && Request::decode(body).is_err()),
            "and DELETE frames that do not"
        );
        for auth in [Auth::None, Auth::Refused] {
            let state = Mutex::new(State::default());
            let (answers, longest_read) = served(&state, Some(auth), &frames);
            assert!(longest_read <= 4096, "{auth:?}: read at most 4 KiB at a time");
            assert_eq!(answers.len(), frames.len());
            for (body, answer) in frames.iter().zip(&answers) {
                assert_eq!(
                    answer,
                    &answered_whole(body, auth),
                    "{auth:?}: operation {} in a frame of {} bytes",
                    body[0],
                    body.len()
                );
            }
        }
    }

    /// After a valid AUTH the connection's frames are read whole and
    /// handled as before, up to the largest envelope and bundle; a long
    /// frame sent before it did not use up the one AUTH.
    #[test]
    fn after_a_valid_auth_long_frames_are_read_whole_and_handled() {
        let owner_sk = StaticSecret::from([1; 32]);
        let owner = x25519_dalek::PublicKey::from(&owner_sk).to_bytes();
        let relay_auth_pk = x25519_dalek::PublicKey::from(&StaticSecret::from([9; 32]));
        let shared = owner_sk.diffie_hellman(&relay_auth_pk).to_bytes();
        let tag = crate::auth::auth_tag(&shared, &[7; CHALLENGE_LEN], &[8; AUTH_LEN], &owner).unwrap();
        let mut envelope = vec![6; MAX_ENVELOPE];
        envelope[ENVELOPE_SENDER].copy_from_slice(&owner);
        let send = Request::Send {
            recipient: [2; 32],
            envelope: envelope.clone(),
        }
        .encode();
        let frames = [
            send.clone(),
            Request::Auth { owner, tag }.encode(),
            send.clone(),
            Request::PutBundle {
                owner,
                bundle: vec![4; MAX_BUNDLE],
            }
            .encode(),
        ];
        let state = Mutex::new(State {
            next_seq: 1,
            ..State::default()
        });
        let (answers, longest_read) = served(&state, Some(Auth::None), &frames);
        let ok = Response::Ok.encode();
        assert_eq!(answers, [unauthorized(), ok.clone(), ok.clone(), ok]);
        assert_eq!(longest_read, send.len(), "read whole, at once");
        let s = state.lock().unwrap();
        let stored: Vec<&Vec<u8>> = s.mailboxes[&[2u8; 32]].entries.values().map(|e| &e.bytes).collect();
        assert_eq!(stored, [&envelope]);
        assert_eq!(s.bundles.get(&owner), Some(&vec![4; MAX_BUNDLE]));
    }

    /// A V1 connection has no AUTH and no limit before it: its frames are
    /// read whole and handled as before, whatever their length.
    #[test]
    fn a_v1_connection_reads_every_frame_whole() {
        let envelope = vec![6; MAX_ENVELOPE];
        let frames = [
            Request::Send {
                recipient: [2; 32],
                envelope: envelope.clone(),
            }
            .encode(),
            Request::PutBundle {
                owner: [2; 32],
                bundle: vec![4; MAX_BUNDLE],
            }
            .encode(),
            // Refused for its size by `handle`, which is given all of it.
            Request::PutBundle {
                owner: [3; 32],
                bundle: vec![4; MAX_FRAME - 33],
            }
            .encode(),
            // Refused by `handle` too: more numbers than one DELETE may name.
            Request::Delete {
                recipient: [5; 32],
                seqs: vec![5; usize::from(u16::MAX)],
            }
            .encode(),
            Request::Delete {
                recipient: [5; 32],
                seqs: vec![5; MAX_DELETE],
            }
            .encode(),
        ];
        let state = Mutex::new(State {
            next_seq: 1,
            ..State::default()
        });
        let (answers, longest_read) = served(&state, None, &frames);
        let ok = Response::Ok.encode();
        let too_large = Response::Error(ErrorCode::TooLarge).encode();
        assert_eq!(answers, [ok.clone(), ok.clone(), too_large.clone(), too_large, ok]);
        assert_eq!(longest_read, MAX_FRAME, "read whole, at once");
        let s = state.lock().unwrap();
        let stored: Vec<&Vec<u8>> = s.mailboxes[&[2u8; 32]].entries.values().map(|e| &e.bytes).collect();
        assert_eq!(stored, [&envelope]);
        assert_eq!(s.bundles.get(&[2u8; 32]), Some(&vec![4; MAX_BUNDLE]));
        assert!(s.bundles.get(&[3u8; 32]).is_none());
    }

    /// The default limits by their numbers, and the default configuration,
    /// which `arcium-relay` starts from, takes them.
    #[test]
    fn the_default_limits_by_their_numbers() {
        assert_eq!(DEFAULT_MAX_CONNECTIONS, 1024);
        assert_eq!(DEFAULT_MAX_CONNECTIONS_PER_ADDRESS, 32);
        assert_eq!(DEFAULT_MAX_TOTAL_BYTES, 1_073_741_824);
        assert_eq!(DEFAULT_MAX_MAILBOX, 4096);
        assert_eq!(IDLE_TIMEOUT, Duration::from_secs(60));
        assert_eq!(SWEEP_INTERVAL, Duration::from_secs(60));
        assert_eq!(ACCEPT_RETRY, Duration::from_millis(50));
        assert_eq!(MAX_FRAME, 1_048_576);
        assert_eq!(MAX_ENVELOPE, 65_536);
        let c = RelayConfig::default();
        assert_eq!(c.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(c.max_connections_per_address, DEFAULT_MAX_CONNECTIONS_PER_ADDRESS);
        assert_eq!(c.max_total_bytes, DEFAULT_MAX_TOTAL_BYTES);
        assert_eq!(c.max_mailbox, DEFAULT_MAX_MAILBOX);
        assert_eq!(c.ttl, Duration::from_secs(604_800));
        assert_eq!(c.handshake_timeout, Duration::from_secs(10));
        assert_eq!(c.auth_timeout, Duration::from_secs(60));
        assert_eq!(c.request_timeout, Duration::from_secs(120));
        assert_eq!((ENVELOPE_COST, MAILBOX_COST), (640, 1792));
        assert_eq!(MAX_DELETE, 4096);
        assert_eq!((SENDER_COST, BUNDLE_COST), (448, 768));
        assert_eq!(c.max_sender_bytes, 67_108_864);
        assert_eq!(c.max_bundle_bytes, 268_435_456);
        assert_eq!(MIN_TOTAL_BYTES, 68_416);
        assert_eq!(MIN_SENDER_BYTES, 67_968);
        assert_eq!(MIN_BUNDLE_BYTES, 2_816);
    }

    /// An envelope whose sender field names `[sender; 32]`, in the app's
    /// layout: `"ARN1"`, a kind, the key, then `body`.
    fn from(sender: u8, body: &[u8]) -> Vec<u8> {
        let mut e = b"ARN1\x02".to_vec();
        e.extend_from_slice(&[sender; 32]);
        e.extend_from_slice(body);
        e
    }

    /// A state that counts envelopes for their senders, as a V2 relay's
    /// does, with a clock that stands at 0.
    fn counting_senders() -> Mutex<State> {
        Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            count_senders: true,
            ..State::default()
        })
    }

    fn send_to(state: &Mutex<State>, config: &RelayConfig, to: u8, envelope: Vec<u8>) -> Response {
        handle(
            Request::Send {
                recipient: [to; 32],
                envelope,
            },
            state,
            config,
        )
        .unwrap()
    }

    /// One sender's stored envelopes count against its own cap whatever
    /// mailboxes they are in: past it a SEND of new bytes is FULL, for that
    /// sender only, and a deletion makes room again at a daily mark.
    /// A sender nothing counts for any more leaves the map.
    #[test]
    fn a_sender_holds_no_more_than_its_cap_whatever_the_recipients() {
        let state = counting_senders();
        let one = sender_charge(from(1, b"a").len());
        let config = RelayConfig {
            max_sender_bytes: 3 * one,
            ..RelayConfig::default()
        };
        let full = Response::Error(ErrorCode::Full);
        for to in [10, 11, 12] {
            assert_eq!(send_to(&state, &config, to, from(1, &[to])), Response::Ok);
        }
        assert_eq!(send_to(&state, &config, 13, from(1, b"x")), full, "a fourth recipient");
        assert_eq!(send_to(&state, &config, 10, from(1, b"x")), full, "a mailbox it already sent to");
        assert!(!state.lock().unwrap().mailboxes.contains_key(&[13; 32]), "the refused SEND added no mailbox");
        assert_eq!(send_to(&state, &config, 10, from(1, &[10])), Response::Ok, "bytes already stored");
        assert_eq!(send_to(&state, &config, 13, from(2, b"x")), Response::Ok, "another sender");
        {
            let s = state.lock().unwrap();
            assert_eq!(s.senders, HashMap::from([([1; 32], 3 * one), ([2; 32], one)]));
            assert_eq!(s.used(), s.total_bytes + 4 * MAILBOX_COST + 2 * SENDER_COST);
        }
        let seq = state.lock().unwrap().mailboxes[&[11; 32]].entries.keys().copied().next().unwrap();
        let delete = |to: u8, seqs: Vec<u64>| {
            handle(Request::Delete { recipient: [to; 32], seqs }, &state, &config).unwrap()
        };
        assert_eq!(delete(11, vec![seq]), Response::Ok);
        assert_eq!(state.lock().unwrap().senders[&[1; 32]], 3 * one, "still counted");
        assert_eq!(send_to(&state, &config, 14, from(1, b"y")), full, "not yet");
        pass_marks(&state);
        assert_eq!(send_to(&state, &config, 14, from(1, b"y")), Response::Ok, "room again");
        assert_eq!(send_to(&state, &config, 15, from(1, b"z")), full);
        let seq = state.lock().unwrap().mailboxes[&[13; 32]].entries.keys().copied().next().unwrap();
        assert_eq!(delete(13, vec![seq]), Response::Ok);
        {
            let s = state.lock().unwrap();
            assert_eq!(s.senders[&[2; 32]], one, "its room is kept");
            assert_eq!(s.used(), s.total_bytes + 3 * MAILBOX_COST + 2 * SENDER_COST + KEPT_COST);
        }
        pass_marks(&state);
        assert_eq!(delete(13, vec![]), Response::Ok, "any request");
        let s = state.lock().unwrap();
        assert!(!s.senders.contains_key(&[2; 32]), "nothing of it is left");
        assert_eq!(s.used(), s.total_bytes + 3 * MAILBOX_COST + SENDER_COST);
    }

    /// A sender's envelope just fits its cap by its bytes, [`ENVELOPE_COST`]
    /// and [`MAILBOX_COST`], and one byte more does not.
    #[test]
    fn a_senders_envelope_counts_its_bytes_and_both_costs() {
        let config = RelayConfig {
            max_sender_bytes: 2 * (40 + ENVELOPE_COST + MAILBOX_COST),
            ..RelayConfig::default()
        };
        let full = Response::Error(ErrorCode::Full);
        let state = counting_senders();
        assert_eq!(send_to(&state, &config, 1, from(1, &[1; 3])), Response::Ok);
        assert_eq!(send_to(&state, &config, 1, from(1, &[2; 4])), full, "one byte too many");
        assert_eq!(send_to(&state, &config, 1, from(1, &[2; 3])), Response::Ok, "to the brim");
        assert_eq!(state.lock().unwrap().senders[&[1; 32]], config.max_sender_bytes);
    }

    /// A V1 relay knows no sender: nothing is counted for one, whatever the
    /// envelope's sender field says, and the cap of one does not apply.
    #[test]
    fn without_authenticated_senders_no_sender_is_counted() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_sender_bytes: sender_charge(from(1, b"a").len()),
            ..RelayConfig::default()
        };
        for to in [10, 11, 12] {
            assert_eq!(send_to(&state, &config, to, from(1, &[to])), Response::Ok);
        }
        let s = state.lock().unwrap();
        assert!(s.senders.is_empty());
        assert_eq!(s.used(), s.total_bytes + 3 * MAILBOX_COST);
    }

    /// The relay-wide cap counts each sender that holds an envelope: a SEND
    /// that fits by its bytes and its mailbox but not with its new sender is
    /// FULL, and fits from a sender already counted.
    #[test]
    fn the_cap_counts_each_sender_that_holds_an_envelope() {
        let len = from(1, b"a").len();
        let state = counting_senders();
        let config = RelayConfig {
            max_total_bytes: room(2 * len, 2, 2) + 2 * SENDER_COST - 1,
            ..RelayConfig::default()
        };
        assert_eq!(send_to(&state, &config, 10, from(1, b"a")), Response::Ok);
        assert_eq!(send_to(&state, &config, 11, from(2, b"b")), Response::Error(ErrorCode::Full));
        assert!(!state.lock().unwrap().senders.contains_key(&[2; 32]), "the refused SEND counted no sender");
        assert_eq!(send_to(&state, &config, 11, from(1, b"b")), Response::Ok, "no new sender");
    }

    /// A sender at its cap whose envelopes have expired in mailboxes nobody
    /// reads is not held to them: the SEND drops the expired envelopes of
    /// every mailbox first, as at the relay-wide cap.
    #[test]
    fn at_a_senders_cap_its_expired_envelopes_are_dropped() {
        let state = counting_senders();
        let one = sender_charge(from(1, b"a").len());
        let config = RelayConfig {
            max_sender_bytes: 2 * one,
            ttl: Duration::from_secs(60),
            ..RelayConfig::default()
        };
        assert_eq!(send_to(&state, &config, 10, from(1, b"a")), Response::Ok);
        assert_eq!(send_to(&state, &config, 11, from(1, b"b")), Response::Ok);
        assert_eq!(send_to(&state, &config, 12, from(1, b"c")), Response::Error(ErrorCode::Full));
        // The refused SEND swept, and found nothing: let the interval pass.
        state.lock().unwrap().last_sweep = None;
        age_all(&state, 61);
        assert_eq!(send_to(&state, &config, 12, from(1, b"c")), Response::Ok);
        let s = state.lock().unwrap();
        assert_eq!(s.senders, HashMap::from([([1; 32], one)]));
        assert_eq!(mailbox_keys_of(&s), [[12; 32]]);
    }

    /// `owner`'s round: fetches its mailbox and, if `delete`, deletes all it
    /// holds.
    fn round(state: &Mutex<State>, config: &RelayConfig, owner: u8, delete: bool) {
        let recipient = [owner; 32];
        let Response::Items(items) = handle(Request::Fetch { recipient, max: 256 }, state, config).unwrap() else {
            panic!("no items");
        };
        if delete {
            let seqs = items.iter().map(|(seq, _)| *seq).collect();
            assert_eq!(handle(Request::Delete { recipient, seqs }, state, config).unwrap(), Response::Ok);
        }
    }

    /// The attack of tracker R-93: a stranger (1) leaves one envelope with
    /// the owner (9), fills the rest of what it may hold with envelopes to
    /// itself, and sends itself new bytes from time to time. The answer does
    /// not change when the owner's round deletes the stranger's envelope,
    /// nor does the answer to sending that envelope again.
    #[test]
    fn a_sender_at_its_cap_does_not_see_when_its_envelope_is_deleted() {
        let state = counting_senders();
        let one = sender_charge(from(1, b"a").len());
        let config = RelayConfig {
            max_sender_bytes: 3 * one,
            ..RelayConfig::default()
        };
        let full = Response::Error(ErrorCode::Full);
        assert_eq!(send_to(&state, &config, 9, from(1, b"L")), Response::Ok);
        assert_eq!(send_to(&state, &config, 1, from(1, b"a")), Response::Ok);
        assert_eq!(send_to(&state, &config, 1, from(1, b"b")), Response::Ok);
        assert_eq!(send_to(&state, &config, 1, from(1, b"p")), full, "before the owner's round");
        assert_eq!(send_to(&state, &config, 9, from(1, b"L")), Response::Ok, "stored still");
        round(&state, &config, 9, true);
        assert!(!state.lock().unwrap().mailboxes.contains_key(&[9; 32]), "deleted");
        assert_eq!(send_to(&state, &config, 1, from(1, b"p")), full, "after the owner's round");
        assert_eq!(send_to(&state, &config, 9, from(1, b"L")), Response::Ok, "not stored any more");
        round(&state, &config, 9, true);
        assert_eq!(send_to(&state, &config, 1, from(1, b"p")), full, "after another round");
        pass_mark(&state);
        assert_eq!(send_to(&state, &config, 1, from(1, b"p")), full, "the first mark after it was sent");
        pass_mark(&state);
        assert_eq!(send_to(&state, &config, 1, from(1, b"p")), Response::Ok, "the second");
    }

    /// The answers a stranger at its cap gets are the same whether or when
    /// the owner's rounds fetch and delete its envelopes, for as long as no
    /// daily mark passes: here its envelopes to the owner, sent half a minute
    /// apart, also expire one by one, and each half minute it probes with new
    /// bytes and sends one of its envelopes again (a sweep runs at most every
    /// other time). An envelope that is not deleted gives its room back when
    /// it expires, so one that is must as well, and so must one stored again
    /// after it was deleted.
    #[test]
    fn a_senders_answers_do_not_depend_on_the_owners_rounds() {
        const STEPS: u8 = 26;
        const TO_OWNER: u8 = 6;
        let answers = |rounds: &dyn Fn(u8) -> Option<bool>, resend: bool| -> Vec<[Response; 2]> {
            let dir = tempfile::tempdir().unwrap();
            let state = counting_senders();
            state.lock().unwrap().disk = Some(Disk::open(&dir.path().join("relay.db")).unwrap());
            let config = RelayConfig {
                max_sender_bytes: 8 * sender_charge(from(1, &[0; 2]).len()),
                ttl: Duration::from_secs(6 * 60 + 15),
                ..RelayConfig::default()
            };
            (0..STEPS)
                .map(|n| {
                    if let Some(delete) = rounds(n) {
                        round(&state, &config, 9, delete);
                    }
                    let to_owner = if n < TO_OWNER || resend {
                        send_to(&state, &config, 9, from(1, &[b'L', n % TO_OWNER]))
                    } else {
                        Response::Ok
                    };
                    let probe = send_to(&state, &config, 1, from(1, &[b'p', n]));
                    age_all(&state, 30);
                    [to_owner, probe]
                })
                .collect()
        };
        for resend in [false, true] {
            let never = answers(&|_| None, resend);
            let count = |r: &Response| never.iter().filter(|[_, probe]| probe == r).count();
            assert!(count(&Response::Ok) > 2 && count(&Response::Error(ErrorCode::Full)) > 2, "{never:?}");
            for when in 0..STEPS {
                for delete in [false, true] {
                    let once = answers(&|n| (n == when).then_some(delete), resend);
                    assert_eq!(once, never, "one round at {when}, delete {delete}, resend {resend}");
                    let from_then = answers(&|n| (n >= when).then_some(delete), resend);
                    assert_eq!(from_then, never, "rounds from {when} on, delete {delete}, resend {resend}");
                }
            }
        }
    }

    /// At a daily mark the room of an envelope that expired since the last
    /// sweep comes back whether the owner's round found it expired or nobody
    /// has: a sweep less than a minute ago does not put the second off.
    #[test]
    fn at_a_daily_mark_what_expired_unseen_comes_back_too() {
        for fetched in [false, true] {
            let state = counting_senders();
            let config = RelayConfig {
                max_sender_bytes: sender_charge(from(1, b"a").len()),
                ttl: Duration::from_secs(60),
                ..RelayConfig::default()
            };
            assert_eq!(send_to(&state, &config, 9, from(1, b"L")), Response::Ok);
            age_all(&state, 40);
            let full = Response::Error(ErrorCode::Full);
            assert_eq!(send_to(&state, &config, 1, from(1, b"p")), full, "swept, nothing expired");
            age_all(&state, 30);
            if fetched {
                round(&state, &config, 9, false);
            }
            assert_eq!(send_to(&state, &config, 1, from(1, b"p")), full, "fetched: {fetched}");
            pass_marks(&state);
            assert_eq!(send_to(&state, &config, 1, from(1, b"p")), Response::Ok, "fetched: {fetched}");
        }
    }

    /// Room kept twice under one tag (a build without `kept` stored the
    /// envelope again in between) counts once.
    #[test]
    fn room_kept_twice_for_one_envelope_counts_once() {
        let state = counting_senders();
        let mut s = state.lock().unwrap();
        let bytes = from(1, b"a");
        for _ in 0..2 {
            s.total_bytes += charge(bytes.len());
            s.charge_sender(Some([1; 32]), bytes.len());
            let stored = Stored {
                at: Instant::now(),
                digest: digest(&bytes),
                bytes: bytes.clone(),
                sent: 0,
            };
            s.keep_room(&[9; 32], &[Removed::new(1, &stored)]);
        }
        assert_eq!(s.senders, HashMap::from([([1; 32], sender_charge(bytes.len()))]));
        assert_eq!((s.kept.len(), s.total_bytes), (1, 0));
    }

    /// Over several periods, what a stranger at its cap is answered depends
    /// on the periods in which the owner has a round, not on when in them the
    /// round is, also if the stranger sends the owner new envelopes one by
    /// one through each period, sends old ones again, and probes all along
    /// (a sender that did so read the time of the last round off the room
    /// that came back at the next mark). With a relay that restarts, too.
    #[test]
    fn the_time_of_a_round_within_its_period_does_not_show() {
        const STEPS: usize = 6;
        const PERIODS: usize = 5;
        // `rounds[p]`: before which step of period `p` the owner's round is.
        let answers = |rounds: [Option<usize>; PERIODS], resend: usize, restart: bool| -> Vec<Response> {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("relay.db");
            let mut state = on_file(&path);
            let config = RelayConfig {
                max_sender_bytes: 22 * sender_charge(from(1, &[0; 3]).len()),
                ..RelayConfig::default()
            };
            let mut seen = Vec::new();
            for (p, round_at) in rounds.into_iter().enumerate() {
                for step in 0..STEPS {
                    if round_at == Some(step) {
                        round(&state, &config, 9, true);
                    }
                    let n = p * STEPS + step;
                    seen.push(send_to(&state, &config, 9, from(1, &[b'L', n as u8, 0])));
                    if resend > 0 && n >= resend {
                        seen.push(send_to(&state, &config, 9, from(1, &[b'L', (n - resend) as u8, 0])));
                    }
                    for probe in 0..2 {
                        seen.push(send_to(&state, &config, 1, from(1, &[b'p', n as u8, probe])));
                    }
                }
                if restart {
                    state = reloaded(state, &path, &config);
                }
                pass_mark(&state);
            }
            seen
        };
        for (resend, restart) in [(0, false), (1, false), (4, false), (6, false), (6, true), (9, false), (9, true)] {
            let first = answers([Some(0); PERIODS], resend, restart);
            assert!(first.contains(&Response::Error(ErrorCode::Full)));
            for at in 0..STEPS {
                for other in 0..STEPS {
                    let rounds = [Some(at), Some(other), Some(at), Some(STEPS - 1 - other), Some(at)];
                    assert_eq!(answers(rounds, resend, restart), first, "{rounds:?}, resend {resend}, restart {restart}");
                }
            }
        }
    }

    /// A V2 relay's state on a new database at `path`, which has its phase.
    fn on_file(path: &std::path::Path) -> Mutex<State> {
        let state = counting_senders();
        let mut disk = Disk::open(path).unwrap();
        disk.room_phase(0).unwrap();
        state.lock().unwrap().disk = Some(disk);
        state
    }

    /// Which mark an envelope's room waits for: the second after it was last
    /// sent, be it stored then or in its kept room, and at the least the
    /// first after its deletion; the same if the relay restarts before the
    /// deletion and after it.
    #[test]
    fn room_waits_for_the_second_mark_after_the_last_send_across_a_restart() {
        let config = RelayConfig::default();
        for restart in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("relay.db");
            let mut state = on_file(&path);
            state.lock().unwrap().new_period(&|_| {});
            let first = state.lock().unwrap().kept_period;
            let send = |state: &Mutex<State>, body: &[u8]| {
                assert_eq!(send_to(state, &config, 9, from(1, body)), Response::Ok);
            };
            for body in [b"once", b"dupl", b"kept"] {
                send(&state, body);
            }
            // `kept` alone is deleted, and stored again a period later.
            let seq = *state.lock().unwrap().mailboxes[&[9; 32]].entries.keys().last().unwrap();
            let delete = Request::Delete { recipient: [9; 32], seqs: vec![seq] };
            assert_eq!(handle(delete, &state, &config).unwrap(), Response::Ok);
            pass_mark(&state);
            send(&state, b"dupl");
            send(&state, b"kept");
            let until = |state: &Mutex<State>| -> Vec<u64> {
                let s = state.lock().unwrap();
                [b"once", b"dupl", b"kept"]
                    .map(|body| s.kept[&tag(&[9; 32], &digest(&from(1, body)))].until - first)
                    .to_vec()
            };
            if restart {
                state = reloaded(state, &path, &config);
            }
            round(&state, &config, 9, true);
            assert_eq!(until(&state), [2, 3, 3], "restart {restart}");
            state = reloaded(state, &path, &config);
            assert_eq!(until(&state), [2, 3, 3], "loaded, restart {restart}");

            // Long stored, then deleted: the next mark, not at once. Sent and
            // deleted in one period: the second.
            send(&state, b"long");
            for _ in 0..4 {
                pass_mark(&state);
            }
            send(&state, b"new ");
            if restart {
                state = reloaded(state, &path, &config);
            }
            round(&state, &config, 9, true);
            let s = state.lock().unwrap();
            let mut until: Vec<u64> = s.kept.values().map(|k| k.until - first).collect();
            until.sort_unstable();
            assert_eq!(until, [6, 7], "restart {restart}");
        }
    }

    /// What a V2 relay serves from the database at `path` after a restart, at
    /// the wall clock `state` had.
    fn reloaded(state: Mutex<State>, path: &std::path::Path, config: &RelayConfig) -> Mutex<State> {
        let (time, room_phase) = {
            let s = state.into_inner().unwrap();
            (s.time, s.room_phase)
        };
        let mut disk = Disk::open(path).unwrap();
        let again = counting_senders();
        {
            let mut s = again.lock().unwrap();
            s.time = time;
            // What a start draws; the file's own counts.
            s.room_phase = room_phase + ROOM_PERIOD_MS / 2;
            s.load(&mut disk, config.ttl).unwrap();
            assert_eq!(s.room_phase, room_phase);
            s.disk = Some(disk);
        }
        again
    }

    /// The same bytes sent to two recipients are two envelopes: each keeps
    /// room of its own.
    #[test]
    fn the_same_bytes_to_two_recipients_keep_room_twice() {
        let state = counting_senders();
        let config = RelayConfig::default();
        for to in [8, 9] {
            assert_eq!(send_to(&state, &config, to, from(1, b"a")), Response::Ok);
        }
        round(&state, &config, 8, true);
        round(&state, &config, 9, true);
        let s = state.lock().unwrap();
        assert_eq!(s.kept.len(), 2);
        assert_eq!(s.senders[&[1; 32]], 2 * sender_charge(from(1, b"a").len()));
    }

    /// Bytes sent again after each deletion (a device resends what was not
    /// receipted) are stored again each time and count once, and an envelope
    /// stored again keeps the time it had, in the database too.
    #[test]
    fn bytes_sent_again_after_a_deletion_count_once_and_keep_their_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let state = counting_senders();
        state.lock().unwrap().disk = Some(Disk::open(&path).unwrap());
        let one = sender_charge(from(1, b"a").len());
        let config = RelayConfig {
            max_sender_bytes: one,
            ..RelayConfig::default()
        };
        let in_file = || -> (i64, i64) {
            let db = rusqlite::Connection::open(&path).unwrap();
            let time = |table: &str| {
                db.query_row(&format!("SELECT COALESCE(MAX(stored_at_ms), 0) FROM {table}"), [], |r| r.get(0)).unwrap()
            };
            (time("envelopes"), time("kept_room"))
        };
        assert_eq!(send_to(&state, &config, 9, from(1, b"a")), Response::Ok);
        let (sent, _) = in_file();
        let at = state.lock().unwrap().mailboxes[&[9; 32]].entries.values().next().unwrap().at;
        for _ in 0..5 {
            round(&state, &config, 9, true);
            assert_eq!(in_file(), (0, sent));
            let monotonic_us = 0;
            state.lock().unwrap().time = TimeSource::Fake { monotonic_us, wall_ms: sent as u64 + 1 };
            assert_eq!(send_to(&state, &config, 9, from(1, b"a")), Response::Ok);
            assert_eq!(in_file(), (sent, 0));
            let s = state.lock().unwrap();
            assert_eq!(s.senders, HashMap::from([([1; 32], one)]));
            assert!(s.kept.is_empty());
            assert_eq!(s.mailboxes[&[9; 32]].entries.values().next().unwrap().at, at);
            assert_eq!(s.used(), room(from(1, b"a").len(), 1, 1) + SENDER_COST);
        }
        // Past its lifetime it is a new envelope, with a time of its own.
        round(&state, &config, 9, true);
        age_all(&state, config.ttl.as_secs());
        state.lock().unwrap().time = TimeSource::Fake { monotonic_us: 0, wall_ms: sent as u64 + 2 };
        assert_eq!(send_to(&state, &config, 9, from(1, b"a")), Response::Ok);
        assert_eq!(in_file(), (sent + 2, 0), "and its old row is gone");
        let s = state.lock().unwrap();
        assert!(s.mailboxes[&[9; 32]].entries.values().next().unwrap().at >= at);
        assert_eq!(s.senders, HashMap::from([([1; 32], one)]));
    }

    /// The relay-wide cap counts the room kept for a deleted envelope, at
    /// [`KEPT_COST`], and not beside the envelope once that is stored again;
    /// a deletion makes room under it.
    #[test]
    fn the_cap_counts_the_room_kept() {
        const { assert!(KEPT_COST < ENVELOPE_COST) };
        let len = from(1, b"a").len();
        let state = counting_senders();
        let config = RelayConfig {
            max_total_bytes: room(len, 1, 1) + SENDER_COST + KEPT_COST - 1,
            ..RelayConfig::default()
        };
        let full = Response::Error(ErrorCode::Full);
        assert_eq!(send_to(&state, &config, 9, from(1, b"a")), Response::Ok);
        round(&state, &config, 9, true);
        assert_eq!(state.lock().unwrap().used(), SENDER_COST + KEPT_COST);
        assert_eq!(send_to(&state, &config, 9, from(1, b"b")), full, "one byte too many beside the room kept");
        assert_eq!(send_to(&state, &config, 9, from(1, b"a")), Response::Ok, "in the room kept");
        round(&state, &config, 9, true);
        let config = RelayConfig {
            max_total_bytes: config.max_total_bytes + 1,
            ..config
        };
        assert_eq!(send_to(&state, &config, 9, from(1, b"b")), Response::Ok);
        assert_eq!(state.lock().unwrap().used(), config.max_total_bytes);
    }

    /// A V1 relay counts nothing for a sender, so it keeps no room, in
    /// memory or on disk.
    #[test]
    fn without_authenticated_senders_no_room_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let state = Mutex::new(State {
            next_seq: 1,
            disk: Some(Disk::open(&path).unwrap()),
            ..State::default()
        });
        let config = RelayConfig::default();
        assert_eq!(send_to(&state, &config, 9, from(1, b"a")), Response::Ok);
        round(&state, &config, 9, true);
        assert!(state.lock().unwrap().kept.is_empty());
        assert_eq!(state.lock().unwrap().used(), 0);
        assert_eq!(kept_rows(&path), 0);
    }

    fn kept_rows(path: &std::path::Path) -> i64 {
        let db = rusqlite::Connection::open(path).unwrap();
        db.query_row("SELECT COUNT(*) FROM kept_room", [], |r| r.get(0)).unwrap()
    }

    /// The rows of the room kept leave the database when it is given back:
    /// at a daily mark, and in a sweep once the envelope would have expired.
    #[test]
    fn room_given_back_leaves_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let state = counting_senders();
        state.lock().unwrap().disk = Some(Disk::open(&path).unwrap());
        let config = RelayConfig {
            ttl: Duration::from_secs(60),
            ..RelayConfig::default()
        };
        for body in [b"a", b"b"] {
            assert_eq!(send_to(&state, &config, 9, from(1, body)), Response::Ok);
        }
        round(&state, &config, 9, true);
        assert_eq!(kept_rows(&path), 2);
        pass_mark(&state);
        round(&state, &config, 8, false);
        assert_eq!(kept_rows(&path), 2, "sent just before the mark");
        pass_mark(&state);
        round(&state, &config, 8, false);
        let wal = std::fs::metadata(dir.path().join("relay.db-wal")).unwrap();
        assert_eq!(wal.len(), 0, "nor does the log hold them");
        assert_eq!(kept_rows(&path), 0, "the daily mark");

        assert_eq!(send_to(&state, &config, 9, from(1, b"c")), Response::Ok);
        round(&state, &config, 9, true);
        age_all(&state, 30);
        assert_eq!(send_to(&state, &config, 9, from(1, b"d")), Response::Ok);
        round(&state, &config, 9, true);
        assert_eq!(kept_rows(&path), 2);
        age_all(&state, 31);
        state.lock().unwrap().sweep_expired(Instant::now(), config.ttl, &|_| {});
        assert_eq!(kept_rows(&path), 1, "the one that would have expired");
        assert_eq!(state.lock().unwrap().kept.len(), 1);
        assert_eq!(state.lock().unwrap().senders[&[1; 32]], sender_charge(from(1, b"d").len()));
    }

    /// A DELETE that cannot be committed keeps no room and deletes nothing.
    #[test]
    fn a_failed_delete_keeps_no_room() {
        let dir = tempfile::tempdir().unwrap();
        let state = counting_senders();
        let config = RelayConfig::default();
        assert_eq!(send_to(&state, &config, 9, from(1, b"a")), Response::Ok);
        state.lock().unwrap().disk = Some(Disk::read_only(&dir.path().join("relay.db")).unwrap());
        let seqs = state.lock().unwrap().mailboxes[&[9; 32]].entries.keys().copied().collect();
        assert!(handle(Request::Delete { recipient: [9; 32], seqs }, &state, &config).is_err());
        let s = state.lock().unwrap();
        assert!(s.kept.is_empty());
        assert_eq!(s.mailboxes[&[9; 32]].len(), 1);
        assert_eq!(s.senders[&[1; 32]], sender_charge(from(1, b"a").len()));
    }

    /// The daily marks lie a day apart, at a distance from midnight UTC that
    /// is the relay's own.
    #[test]
    fn the_daily_marks_are_a_day_apart_and_not_at_midnight() {
        assert_eq!(ROOM_PERIOD, Duration::from_secs(86_400));
        let day = ROOM_PERIOD_MS;
        let at = |room_phase: u64, wall_ms: u64| {
            State {
                room_phase,
                time: TimeSource::Fake { monotonic_us: 0, wall_ms },
                ..State::default()
            }
            .period()
        };
        for phase in [0, 1, day / 3, day - 1] {
            let mark = 20_000 * day - phase;
            assert_eq!(at(phase, mark), 20_000);
            assert_eq!(at(phase, mark - 1), 19_999);
            assert_eq!(at(phase, mark + day - 1), 20_000);
        }
        let phases: std::collections::HashSet<u64> = (0..20).map(|_| room_phase().unwrap()).collect();
        assert!(phases.len() > 15 && phases.iter().all(|p| *p < day), "{phases:?}");
    }

    fn mailbox_keys_of(s: &State) -> Vec<Key> {
        let mut keys: Vec<Key> = s.mailboxes.keys().copied().collect();
        keys.sort_unstable();
        keys
    }

    /// An envelope that expires in the mailbox a SEND touches goes on
    /// counting for its sender, as a deleted one does, until a sweep or the
    /// daily mark; then a sender whose envelopes all expired leaves the map.
    #[test]
    fn an_expired_envelope_no_longer_counts_for_its_sender() {
        let state = counting_senders();
        let config = RelayConfig {
            ttl: Duration::from_secs(60),
            ..RelayConfig::default()
        };
        assert_eq!(send_to(&state, &config, 10, from(1, b"a")), Response::Ok);
        assert_eq!(send_to(&state, &config, 10, from(2, b"b")), Response::Ok);
        age_all(&state, 61);
        assert_eq!(send_to(&state, &config, 10, from(2, b"c")), Response::Ok);
        let one = sender_charge(from(2, b"c").len());
        assert_eq!(state.lock().unwrap().senders, HashMap::from([([1; 32], one), ([2; 32], 2 * one)]));
        state.lock().unwrap().sweep_expired(Instant::now(), config.ttl, &|_| {});
        let s = state.lock().unwrap();
        assert_eq!(s.senders, HashMap::from([([2; 32], one)]));
        assert!(s.kept.is_empty());
        assert_eq!(s.total_bytes, charge(from(2, b"c").len()));
    }

    /// A configuration whose cap for one sender, or for the bundles, could
    /// not hold one of the largest size starts nothing.
    #[test]
    fn caps_too_small_for_one_envelope_or_one_bundle_are_refused() {
        let start = |config: RelayConfig| serve(TcpListener::bind("127.0.0.1:0").unwrap(), config);
        for (config, ok) in [
            (RelayConfig { max_sender_bytes: MIN_SENDER_BYTES - 1, ..RelayConfig::default() }, false),
            (RelayConfig { max_sender_bytes: MIN_SENDER_BYTES, ..RelayConfig::default() }, true),
            (RelayConfig { max_bundle_bytes: MIN_BUNDLE_BYTES - 1, ..RelayConfig::default() }, false),
            (RelayConfig { max_bundle_bytes: MIN_BUNDLE_BYTES, ..RelayConfig::default() }, true),
            (RelayConfig { max_total_bytes: MIN_TOTAL_BYTES - 1, ..RelayConfig::default() }, false),
            (RelayConfig { max_total_bytes: MIN_TOTAL_BYTES, ..RelayConfig::default() }, true),
        ] {
            match start(config.clone()) {
                Ok(relay) => {
                    assert!(ok, "{config:?}");
                    relay.stop();
                }
                Err(e) => {
                    assert!(!ok, "{config:?}");
                    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
                }
            }
        }
    }

    fn put(state: &Mutex<State>, config: &RelayConfig, owner: u8, bundle: Vec<u8>) -> Response {
        handle(
            Request::PutBundle {
                owner: [owner; 32],
                bundle,
            },
            state,
            config,
        )
        .unwrap()
    }

    /// The owners that have a bundle stored, sorted.
    fn bundle_owners(state: &Mutex<State>) -> Vec<u8> {
        let s = state.lock().unwrap();
        // The two views of the store agree, and so does what it counts.
        assert_eq!(s.bundles.by_owner.len(), s.bundles.order.len());
        for (turn, owner) in &s.bundles.order {
            assert_eq!(s.bundles.by_owner[owner].0, *turn);
        }
        let counted: usize = s.bundles.by_owner.values().map(|(_, b)| b.len() + BUNDLE_COST).sum();
        assert_eq!(s.bundles.bytes, counted);
        let mut owners: Vec<u8> = s.bundles.by_owner.keys().map(|k| k[0]).collect();
        owners.sort_unstable();
        owners
    }

    /// The bundles together stay under their cap: a PUT_BUNDLE past it is
    /// stored, and the bundles put longest ago are dropped for it, as many
    /// as it takes. Putting the stored bundle again counts as a put: that
    /// owner is then the last to go. A bundle that replaces its owner's
    /// counts once, by its new size.
    #[test]
    fn past_the_bundle_cap_the_bundles_put_longest_ago_go() {
        let state = Mutex::new(State::default());
        let config = RelayConfig {
            max_bundle_bytes: 3 * (100 + BUNDLE_COST),
            ..RelayConfig::default()
        };
        for owner in [1, 2, 3] {
            assert_eq!(put(&state, &config, owner, vec![owner; 100]), Response::Ok);
        }
        assert_eq!(bundle_owners(&state), [1, 2, 3], "to the brim");
        assert_eq!(put(&state, &config, 1, vec![1; 100]), Response::Ok, "the same bundle again");
        assert_eq!(put(&state, &config, 4, vec![4; 100]), Response::Ok);
        assert_eq!(bundle_owners(&state), [1, 3, 4], "2 was put longest ago");
        assert_eq!(put(&state, &config, 3, vec![9; 100]), Response::Ok, "replaced: counts once");
        assert_eq!(bundle_owners(&state), [1, 3, 4]);
        assert_eq!(put(&state, &config, 5, vec![5; 101]), Response::Ok, "one byte more than one makes room for");
        assert_eq!(bundle_owners(&state), [3, 5], "1 and 4 went");
        assert_eq!(put(&state, &config, 3, vec![9; 3 * 100 + 2 * BUNDLE_COST]), Response::Ok);
        assert_eq!(bundle_owners(&state), [3], "its own larger bundle: every other went, not itself");
        {
            let s = state.lock().unwrap();
            assert_eq!(s.bundles.to_drop(&[3; 32], 3 * 100 + 2 * BUNDLE_COST, config.max_bundle_bytes), [[0u8; 32]; 0]);
            assert_eq!(s.bundles.to_drop(&[6; 32], 0, config.max_bundle_bytes), [[3u8; 32]]);
        }
        let get = handle(Request::GetBundle { owner: [5; 32] }, &state, &config).unwrap();
        assert_eq!(get, Response::NotFound);
    }

    /// The owner whose bundle was put longest ago replaces it with a larger
    /// one that does not fit beside the others: the next longest ago goes
    /// for it, not its own.
    #[test]
    fn a_larger_bundle_of_the_owner_put_longest_ago_drops_anothers() {
        let state = Mutex::new(State::default());
        let config = RelayConfig {
            max_bundle_bytes: 3 * (100 + BUNDLE_COST),
            ..RelayConfig::default()
        };
        for owner in [1, 2, 3] {
            assert_eq!(put(&state, &config, owner, vec![owner; 100]), Response::Ok);
        }
        assert_eq!(put(&state, &config, 1, vec![1; 101]), Response::Ok);
        assert_eq!(bundle_owners(&state), [1, 3]);
        assert_eq!(state.lock().unwrap().bundles.get(&[1; 32]), Some(&vec![1; 101]));
    }

    /// With a database, a dropped bundle leaves the file in the commit that
    /// stores the new one; a restart loads the rest in the order they were
    /// first stored, and one with a lower cap drops the first stored.
    #[test]
    fn dropped_bundles_leave_the_database_and_a_lower_cap_drops_at_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("relay.db");
        let cap = |bundles: usize| RelayConfig {
            db: Some(db.clone()),
            max_bundle_bytes: (bundles * (MAX_BUNDLE + BUNDLE_COST)).max(MIN_BUNDLE_BYTES),
            ..RelayConfig::default()
        };
        let start = |config: RelayConfig| serve(TcpListener::bind("127.0.0.1:0").unwrap(), config).unwrap();
        let held = |relay: &RelayHandle| -> Vec<u8> {
            let s = relay.state.lock().unwrap();
            s.bundles.order.values().map(|k| k[0]).collect()
        };
        let relay = start(cap(3));
        for owner in [9, 2, 7, 4] {
            assert_eq!(put(&relay.state, &cap(3), owner, vec![owner; MAX_BUNDLE]), Response::Ok);
        }
        assert_eq!(held(&relay), [2, 7, 4]);
        // The one put longest ago replaces its own: it stays, in the file too.
        assert_eq!(put(&relay.state, &cap(3), 2, vec![8; MAX_BUNDLE]), Response::Ok);
        assert_eq!(held(&relay), [7, 4, 2]);
        relay.stop();
        let relay = start(cap(9));
        assert_eq!(held(&relay), [2, 7, 4], "9 left the file too; the rest in the order first stored");
        let get = handle(Request::GetBundle { owner: [2; 32] }, &relay.state, &cap(9)).unwrap();
        assert_eq!(get, Response::Bundle(vec![8; MAX_BUNDLE]));
        relay.stop();
        let relay = start(cap(1));
        assert_eq!(held(&relay), [4], "the first stored went at the start");
        relay.stop();
        let relay = start(cap(9));
        assert_eq!(held(&relay), [4], "and left the file");
        relay.stop();
    }

    /// How often `needle` is in the relay's database file or its log.
    fn on_disk(db: &std::path::Path, needle: &[u8]) -> usize {
        ["", "-wal"]
            .iter()
            .map(|suffix| {
                let mut file = db.as_os_str().to_owned();
                file.push(suffix);
                let bytes = std::fs::read(file).unwrap_or_default();
                bytes.windows(needle.len()).filter(|w| *w == needle).count()
            })
            .sum()
    }

    /// With a database, the write-ahead log holds nothing of an envelope
    /// once its DELETE is answered, once it expired in a mailbox that was
    /// fetched from, and once the relay-wide sweep dropped it; a stored one
    /// stays. (Nor does the database file, in a file this small:
    /// `crate::disk` says what a larger one can keep.)
    #[test]
    fn a_deleted_or_expired_envelope_is_cut_from_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("relay.db");
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            disk: Some(Disk::open(&db).unwrap()),
            ..State::default()
        });
        let ttl = Duration::from_secs(60);
        let (stored, deleted, fetched, swept): (&[u8], &[u8], &[u8], &[u8]) =
            (b"STORED-0123456789", b"DELETED-0123456789", b"FETCHED-0123456789", b"SWEPT-0123456789");
        // A cap that holds exactly these four, each in a mailbox of its own.
        let config = RelayConfig {
            ttl,
            max_total_bytes: room(stored.len() + deleted.len() + fetched.len() + swept.len(), 4, 4),
            ..RelayConfig::default()
        };
        for (to, envelope) in [(1, deleted), (2, fetched), (3, swept)] {
            assert_eq!(send_to(&state, &config, to, envelope.to_vec()), Response::Ok);
        }
        let seq = state.lock().unwrap().mailboxes[&[1; 32]].entries.keys().copied().next().unwrap();
        assert!(on_disk(&db, deleted) > 0, "in the log, with each page written since");
        let request = |req| handle(req, &state, &config).unwrap();
        assert_eq!(request(Request::Delete { recipient: [1; 32], seqs: vec![seq] }), Response::Ok);
        assert_eq!(on_disk(&db, deleted), 0);

        age_all(&state, 61);
        assert_eq!(request(Request::Fetch { recipient: [2; 32], max: 10 }), Response::Items(vec![]));
        assert_eq!(on_disk(&db, fetched), 0);
        assert!(on_disk(&db, swept) > 0, "nobody read that mailbox");

        // The second SEND passes the cap unless the sweep makes room.
        assert_eq!(send_to(&state, &config, 4, stored.to_vec()), Response::Ok);
        let rest = deleted.len() + fetched.len() + swept.len() + ENVELOPE_COST + MAILBOX_COST;
        assert_eq!(send_to(&state, &config, 5, vec![7; rest]), Response::Ok);
        assert_eq!(on_disk(&db, swept), 0);
        assert!(on_disk(&db, stored) > 0);
        assert_eq!(mailbox_keys_of(&state.lock().unwrap()), [[4; 32], [5; 32]]);
    }

    /// A relay that starts on a database whose last relay was killed takes
    /// what that one had deleted out of the log it left.
    #[test]
    fn a_start_cuts_the_log_a_killed_relay_left() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("relay.db");
        let deleted: &[u8] = b"DELETED-0123456789";
        let mut disk = Disk::open(&db).unwrap();
        disk.store_envelope(1, &[1; 32], now_ms(), deleted, 2).unwrap();
        disk.delete_envelopes(&[1; 32], &[1]).unwrap();
        std::mem::forget(disk);
        assert!(on_disk(&db, deleted) > 0);
        let config = RelayConfig {
            db: Some(db.clone()),
            ..RelayConfig::default()
        };
        let relay = serve(TcpListener::bind("127.0.0.1:0").unwrap(), config).unwrap();
        assert_eq!(on_disk(&db, deleted), 0);
        relay.stop();
    }

    /// A PUT_BUNDLE past the cap whose commit fails is not answered, and
    /// drops nothing from memory.
    #[test]
    fn a_put_that_cannot_be_stored_drops_no_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let mut bundles = Bundles::default();
        for owner in [1u8, 2] {
            bundles.insert([owner; 32], vec![owner; 100]);
        }
        let state = Mutex::new(State {
            bundles,
            disk: Some(Disk::read_only(&dir.path().join("relay.db")).unwrap()),
            ..State::default()
        });
        let config = RelayConfig {
            max_bundle_bytes: 2 * (100 + BUNDLE_COST),
            ..RelayConfig::default()
        };
        let put = Request::PutBundle {
            owner: [3; 32],
            bundle: vec![3; 100],
        };
        assert!(handle(put, &state, &config).is_err());
        assert_eq!(bundle_owners(&state), [1, 2]);
    }

    /// The maps of senders and of bundles give back the room of those that
    /// are gone, as the map of mailboxes does: what is counted for each
    /// ([`SENDER_COST`], [`BUNDLE_COST`]) assumes it.
    #[test]
    fn the_maps_of_senders_and_bundles_give_back_room() {
        let state = counting_senders();
        let config = RelayConfig {
            max_bundle_bytes: 200 * BUNDLE_COST,
            ..RelayConfig::default()
        };
        for sender in 0..200u8 {
            assert_eq!(send_to(&state, &config, sender, from(sender, b"a")), Response::Ok);
        }
        assert!(state.lock().unwrap().senders.capacity() >= 200);
        for sender in 1..200u8 {
            let seqs = state.lock().unwrap().mailboxes[&[sender; 32]].entries.keys().copied().collect();
            handle(Request::Delete { recipient: [sender; 32], seqs }, &state, &config).unwrap();
            // As at a mark, for this sender alone.
            let mut s = state.lock().unwrap();
            let (_, kept) = s.kept.pop_first().expect("its room is kept");
            s.uncharge_sender(&kept.sender, kept.len);
            let (room, held) = (s.senders.capacity(), s.senders.len());
            assert!(room <= 4 * held, "room for {room} senders, {held} held");
        }
        assert_eq!(state.lock().unwrap().senders.len(), 1);

        for owner in 0..200u8 {
            assert_eq!(put(&state, &config, owner, vec![]), Response::Ok);
        }
        assert!(state.lock().unwrap().bundles.by_owner.capacity() >= 200);
        // One more, under a cap that holds two.
        let two = RelayConfig {
            max_bundle_bytes: 2 * BUNDLE_COST,
            ..RelayConfig::default()
        };
        assert_eq!(put(&state, &two, 250, vec![]), Response::Ok);
        assert_eq!(bundle_owners(&state), [199, 250]);
        let s = state.lock().unwrap();
        let (room, held) = (s.bundles.by_owner.capacity(), s.bundles.by_owner.len());
        assert!(room <= 4 * held, "room for {room} bundles, {held} held");
    }

    /// What a connection counts under: an IPv4 address as itself, also when
    /// it arrives IPv4-mapped; any other IPv6 address as its /64.
    #[test]
    fn a_connection_counts_under_its_ipv4_address_or_its_ipv6_network() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for (from, as_) in [
            ("192.0.2.7", "192.0.2.7"),
            ("::ffff:192.0.2.7", "192.0.2.7"),
            ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"),
            ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::"),
            ("2001:db8:1:3::1", "2001:db8:1:3::"),
            ("::1", "::"),
            ("fe80::1", "fe80::"),
        ] {
            assert_eq!(counted_as(ip(from)), ip(as_), "{from}");
        }
    }

    /// Addresses of one IPv6 /64 share one limit; another /64 has its own.
    #[test]
    fn the_addresses_of_one_ipv6_network_share_the_address_limit() {
        let config = RelayConfig {
            max_connections_per_address: 2,
            ..RelayConfig::default()
        };
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let mut open = Open::default();
        assert!(open.admit(ip("2001:db8::1"), &config));
        assert!(open.admit(ip("2001:db8::2"), &config));
        assert!(!open.admit(ip("2001:db8::3"), &config), "a third address of the same network");
        assert!(open.admit(ip("2001:db8:0:1::3"), &config), "another network");
        assert!(open.admit(ip("::ffff:192.0.2.1"), &config));
        assert!(open.admit(ip("192.0.2.1"), &config));
        assert!(!open.admit(ip("::ffff:192.0.2.1"), &config), "the same IPv4 address, both ways");
        open.release(ip("2001:db8::2"));
        assert!(open.admit(ip("2001:db8::3"), &config));
        assert_eq!(open.per_address.len(), 3);
        // A place is given back under the network it was counted under.
        for address in ["2001:db8::1", "2001:db8::3", "2001:db8:0:1::3", "::ffff:192.0.2.1", "192.0.2.1"] {
            open.release(ip(address));
        }
        assert!(open.per_address.is_empty());
        assert_eq!(open.total, 0);
    }

    const DAY: u64 = 24 * 3600;

    /// A relay whose envelope lifetime is thirty days (`arcium-relay
    /// --ttl-secs 2592000`, `docs/RELAY-DEPLOY.md`) serves an envelope 29
    /// days old, and drops one 30 days old instead of serving it, with its
    /// bytes. At the boundary, at times the test sets: an envelope expires
    /// at exactly the lifetime, not a millisecond before.
    #[test]
    fn a_thirty_day_lifetime_serves_an_envelope_29_days_old_and_not_one_30_days_old() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            ttl: Duration::from_secs(2_592_000),
            ..RelayConfig::default()
        };
        assert_eq!(config.ttl, Duration::from_secs(30 * DAY));
        let run = |req: Request| handle(req, &state, &config).unwrap();
        let send = |fill: u8| {
            run(Request::Send {
                recipient: [1; 32],
                envelope: vec![fill; 4],
            })
        };
        let fetch = || match run(Request::Fetch {
            recipient: [1; 32],
            max: MAX_FETCH,
        }) {
            Response::Items(items) => items.into_iter().map(|(_, e)| e[0]).collect::<Vec<u8>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(send(1), Response::Ok);
        age_all(&state, DAY);
        assert_eq!(send(2), Response::Ok);
        age_all(&state, 28 * DAY);
        assert_eq!(fetch(), [1, 2], "29 and 28 days old: both served");
        age_all(&state, DAY);
        assert_eq!(fetch(), [2], "30 days old: dropped, not served; 29 days old: served");
        assert_eq!(state.lock().unwrap().total_bytes, charge(4), "the dropped envelope's bytes are free");

        let mut s = state.lock().unwrap();
        let m = s.mailboxes.get_mut(&[1u8; 32]).unwrap();
        let at = m.entries.values().next().unwrap().at;
        let lifetime = Duration::from_secs(30 * DAY);
        assert!(
            expire(m, at + lifetime - Duration::from_millis(1), config.ttl).is_empty(),
            "a millisecond short of 30 days: kept"
        );
        assert_eq!(expire(m, at + lifetime, config.ttl).len(), 1, "30 days to the instant: expired");
        assert_eq!(m.len(), 0);
    }

    /// The relay-wide connection limit by itself: with a large
    /// limit per address, connections from different addresses are
    /// admitted up to the total and not one more.
    #[test]
    fn the_total_connection_limit_holds_across_addresses() {
        let config = RelayConfig {
            max_connections: 3,
            max_connections_per_address: 100,
            ..RelayConfig::default()
        };
        let ip = |i: u8| Some(IpAddr::from([10, 0, 0, i]));
        let mut open = Open::default();
        for i in 1..=3 {
            assert!(open.admit(ip(i), &config), "connection {i}");
        }
        assert!(!open.admit(ip(4), &config), "a fourth, from a fourth address");
        assert_eq!(open.total, 3);
        open.release(ip(1));
        assert!(open.admit(ip(4), &config), "a freed slot is usable again");
    }

    /// Once the last connection from an address is closed, the address has
    /// no entry left in the table.
    #[test]
    fn an_address_whose_last_connection_closed_leaves_the_table() {
        let config = RelayConfig::default();
        let a = IpAddr::from([10, 0, 0, 1]);
        let mut open = Open::default();
        assert!(open.admit(Some(a), &config));
        assert!(open.admit(Some(a), &config));
        open.release(Some(a));
        assert_eq!(open.per_address.get(&a), Some(&1));
        open.release(Some(a));
        assert!(open.per_address.is_empty(), "{:?}", open.per_address);
        assert_eq!(open.total, 0);
    }

    /// The second relay-wide sweep waits the whole interval: it
    /// does not run 59,999 ms after the first, and runs 60,000 ms after it.
    #[test]
    fn the_second_sweep_runs_60_s_after_the_first_and_not_before() {
        let mut s = State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        };
        let ttl = Duration::from_secs(5);
        let t0 = Instant::now();
        s.sweep_expired(t0, ttl, &|_| {});
        assert_eq!(s.last_sweep, Some(t0));
        s.sweep_expired(t0 + Duration::from_millis(59_999), ttl, &|_| {});
        assert_eq!(s.last_sweep, Some(t0), "59,999 ms later: no second sweep");
        let later = t0 + Duration::from_millis(60_000);
        s.sweep_expired(later, ttl, &|_| {});
        assert_eq!(s.last_sweep, Some(later), "60,000 ms later: the second sweep");
    }

    /// With the relay-wide byte cap reached, a SEND of bytes already stored
    /// is still answered OK and adds nothing; a new envelope is
    /// refused.
    #[test]
    fn a_duplicate_at_the_byte_cap_is_accepted_and_adds_nothing() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(10, 1, 1),
            ..RelayConfig::default()
        };
        let send = |to: u8, len: usize| {
            handle(
                Request::Send {
                    recipient: [to; 32],
                    envelope: vec![to; len],
                },
                &state,
                &config,
            )
            .unwrap()
        };
        assert_eq!(send(1, 10), Response::Ok);
        assert_eq!(state.lock().unwrap().total_bytes, charge(10), "at the cap");
        assert_eq!(send(2, 1), Response::Error(ErrorCode::Full), "control: a new envelope is refused");
        assert_eq!(send(1, 10), Response::Ok, "the same bytes again");
        let s = state.lock().unwrap();
        assert_eq!(s.total_bytes, charge(10));
        assert_eq!(s.mailboxes[&[1u8; 32]].len(), 1);
    }

    /// The system refuses connections their threads (a task limit below the
    /// connection limit): each is closed at once, also more of them than the
    /// limits allow at a time, so each gave its place back; and the accept
    /// loop goes on, so a connection that gets a thread again is served.
    #[test]
    fn a_connection_the_system_refuses_a_thread_is_closed_and_the_relay_goes_on() {
        let refuse = Arc::new(AtomicBool::new(true));
        let spawn = {
            let refuse = refuse.clone();
            move |work: Work| match refuse.load(Ordering::SeqCst) {
                true => Err(io::ErrorKind::WouldBlock.into()),
                false => spawn_thread(work),
            }
        };
        let config = RelayConfig {
            max_connections: 2,
            max_connections_per_address: 2,
            ..RelayConfig::default()
        };
        let relay = start(TcpListener::bind("127.0.0.1:0").unwrap(), config, None, spawn).unwrap();
        for i in 0..5 {
            let mut c = TcpStream::connect(relay.addr()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            match c.read(&mut [0; 1]) {
                Ok(0) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("connection {i} was not closed: {other:?}"),
            }
        }
        assert_eq!(relay.open_connections(), 0);
        refuse.store(false, Ordering::SeqCst);
        let mut c = crate::client::Connection::connect(&relay.addr().to_string(), Duration::from_secs(10)).unwrap();
        c.send([1; 32], vec![1]).unwrap();
        assert_eq!(relay.stored(&[1; 32]).len(), 1);
        relay.stop();
    }

    /// A thread panics holding the relay's state. The open connections'
    /// next requests panic in turn: each is closed, not left without an
    /// answer, and gives its place back. The next connection ends the accept
    /// loop, so [`RelayHandle::wait`] returns a failure, which the binary
    /// exits with, and nothing listens any more.
    #[test]
    fn after_a_panic_holding_the_state_connections_close_and_the_relay_ends() {
        let relay = serve(TcpListener::bind("127.0.0.1:0").unwrap(), RelayConfig::default()).unwrap();
        let addr = relay.addr();
        let connect = || crate::client::Connection::connect(&addr.to_string(), Duration::from_secs(10)).unwrap();
        let mut held: Vec<_> = (0..3).map(|_| connect()).collect();
        for c in &mut held {
            c.get_bundle([1; 32]).unwrap();
        }
        assert_eq!(relay.open_connections(), 3);

        let state = relay.state.clone();
        std::thread::spawn(move || {
            let _held = state.lock().unwrap();
            panic!("a test panic holding the relay's state");
        })
        .join()
        .unwrap_err();
        let asked = Instant::now();
        for c in &mut held {
            assert!(c.get_bundle([1; 32]).is_err());
        }
        assert!(asked.elapsed() < Duration::from_secs(10), "closed, not timed out");
        while relay.open_connections() > 0 {
            assert!(asked.elapsed() < Duration::from_secs(10), "a place never came back");
            std::thread::sleep(Duration::from_millis(5));
        }

        let _ = TcpStream::connect(addr);
        let (ended, end) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(relay.wait());
        });
        let code = end.recv_timeout(Duration::from_secs(10)).expect("the accept loop did not end");
        assert_eq!(code, ExitCode::FAILURE);
        assert!(TcpStream::connect(addr).is_err(), "nothing listens any more");
    }

    /// The cap counts what an envelope and its mailbox cost beside the bytes:
    /// envelopes of a few bytes, or of none, each to a key of its own, are
    /// refused once their costs reach it, and a DELETE gives them back.
    #[test]
    fn the_cap_counts_the_cost_of_small_envelopes_and_of_their_mailboxes() {
        for len in [0, 1, 37] {
            let state = Mutex::new(State {
                next_seq: 1,
                time: fake(0),
                ..State::default()
            });
            let config = RelayConfig {
                max_total_bytes: room(3 * len, 3, 3),
                ..RelayConfig::default()
            };
            let request = |req: Request| handle(req, &state, &config).unwrap();
            let send = |to: u8, fill: u8| {
                request(Request::Send {
                    recipient: [to; 32],
                    envelope: vec![fill; len],
                })
            };
            for to in 1..=3 {
                assert_eq!(send(to, 1), Response::Ok);
            }
            assert_eq!(state.lock().unwrap().used(), config.max_total_bytes);
            assert_eq!(send(4, 1), Response::Error(ErrorCode::Full), "{len} bytes, a new mailbox");
            if len > 0 {
                assert_eq!(send(3, 2), Response::Error(ErrorCode::Full), "{len} bytes, the same mailbox");
            }
            let seqs = state.lock().unwrap().mailboxes[&[1u8; 32]].entries.keys().copied().collect();
            assert_eq!(
                request(Request::Delete {
                    recipient: [1; 32],
                    seqs
                }),
                Response::Ok
            );
            assert_eq!(state.lock().unwrap().used(), room(2 * len, 2, 2));
            assert_eq!(send(4, 1), Response::Ok, "the deleted envelope's room is free, its mailbox's too");
        }
    }

    /// A second envelope in a mailbox adds no second mailbox to what counts.
    #[test]
    fn a_mailbox_counts_once_however_many_envelopes_it_holds() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            max_total_bytes: room(20, 2, 1),
            ..RelayConfig::default()
        };
        for (fill, expected) in [(1, Response::Ok), (2, Response::Ok), (3, Response::Error(ErrorCode::Full))] {
            let answer = handle(
                Request::Send {
                    recipient: [1; 32],
                    envelope: vec![fill; 10],
                },
                &state,
                &config,
            );
            assert_eq!(answer.unwrap(), expected);
        }
    }

    /// A DELETE names at most [`MAX_DELETE`] numbers, as many as a mailbox
    /// holds: one more is refused, and deletes nothing, neither from memory
    /// nor from the database.
    #[test]
    fn a_delete_names_at_most_as_many_envelopes_as_a_mailbox_holds() {
        let dir = tempfile::tempdir().unwrap();
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            disk: Some(Disk::open(&dir.path().join("relay.db")).unwrap()),
            ..State::default()
        });
        let config = RelayConfig::default();
        let request = |req: Request| handle(req, &state, &config).unwrap();
        assert_eq!(
            request(Request::Send {
                recipient: [1; 32],
                envelope: vec![7; 40],
            }),
            Response::Ok
        );
        let on_disk = || {
            let mut s = state.lock().unwrap();
            s.disk.as_mut().unwrap().load(Duration::from_secs(60)).unwrap().envelopes.len()
        };
        let delete = |count: u64| {
            request(Request::Delete {
                recipient: [1; 32],
                seqs: (1..=count).collect(),
            })
        };
        let most = MAX_DELETE as u64;
        assert_eq!(delete(most + 1), Response::Error(ErrorCode::TooLarge));
        assert_eq!(state.lock().unwrap().mailboxes[&[1u8; 32]].len(), 1);
        assert_eq!(on_disk(), 1);
        assert_eq!(delete(most), Response::Ok);
        assert!(state.lock().unwrap().mailboxes.is_empty());
        assert_eq!(on_disk(), 0);
    }

    /// A mailbox filled and then emptied to one envelope gives the room of
    /// its digest index back, which its costs under the cap do not include;
    /// and the index still finds what is left.
    #[test]
    fn a_mailbox_emptied_to_one_envelope_keeps_no_room_for_the_rest() {
        let mut m = Mailbox::default();
        let now = Instant::now();
        let bytes = |i: u64| i.to_be_bytes().to_vec();
        for i in 0..DEFAULT_MAX_MAILBOX as u64 {
            m.insert(i, now, bytes(i), digest(&bytes(i)), 0);
        }
        assert!(m.by_digest.capacity() >= DEFAULT_MAX_MAILBOX);
        for i in 1..DEFAULT_MAX_MAILBOX as u64 {
            m.remove(i);
            let (room, used) = (m.by_digest.capacity(), m.by_digest.len());
            assert!(room <= 4 * used, "room for {room} digests, {used} used");
        }
        assert_index_matches(&m);
        assert_eq!(m.find(&digest(&bytes(0))), Some(0));
    }

    /// The map of mailboxes gives back the room of those that are gone, by
    /// a DELETE and by the relay-wide sweep alike: after either, no more
    /// than four times the mailboxes held.
    #[test]
    fn the_map_of_mailboxes_gives_back_the_room_of_those_that_are_gone() {
        let state = Mutex::new(State {
            next_seq: 1,
            time: fake(0),
            ..State::default()
        });
        let config = RelayConfig {
            ttl: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let request = |req: Request| handle(req, &state, &config).unwrap();
        let fill = || {
            for to in 0..200u8 {
                let sent = request(Request::Send {
                    recipient: [to; 32],
                    envelope: vec![to; 8],
                });
                assert_eq!(sent, Response::Ok);
            }
            assert!(state.lock().unwrap().mailboxes.capacity() >= 200);
        };
        let spare = || {
            let s = state.lock().unwrap();
            (s.mailboxes.capacity(), s.mailboxes.len())
        };

        fill();
        for to in 1..200u8 {
            let seqs = state.lock().unwrap().mailboxes[&[to; 32]].entries.keys().copied().collect();
            request(Request::Delete {
                recipient: [to; 32],
                seqs,
            });
            let (room, held) = spare();
            assert!(room <= 4 * held, "room for {room} mailboxes, {held} held");
        }
        assert_eq!(spare().1, 1);

        fill();
        age_all(&state, 10);
        assert_eq!(
            request(Request::Send {
                recipient: [250; 32],
                envelope: vec![1],
            }),
            Response::Ok
        );
        state.lock().unwrap().sweep_expired(Instant::now(), config.ttl, &|_| {});
        let (room, held) = spare();
        assert_eq!(held, 1, "the sweep removed the 200 expired");
        assert!(room <= 4 * held, "room for {room} mailboxes, {held} held");
    }

    /// So does the map a restart filled from the database: what it loaded
    /// counts as the most it held.
    #[test]
    fn the_map_of_mailboxes_a_restart_loaded_gives_room_back_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let mut disk = Disk::open(&path).unwrap();
        for to in 0..200u8 {
            let seq = u64::from(to) + 1;
            disk.store_envelope(seq, &[to; 32], now_ms(), &[to], seq + 1).unwrap();
        }
        drop(disk);
        let config = RelayConfig {
            db: Some(path),
            ..RelayConfig::default()
        };
        let relay = serve(TcpListener::bind("127.0.0.1:0").unwrap(), config.clone()).unwrap();
        assert_eq!(relay.state.lock().unwrap().mailboxes.len(), 200);
        for to in 1..200u8 {
            let delete = Request::Delete {
                recipient: [to; 32],
                seqs: vec![u64::from(to) + 1],
            };
            assert_eq!(handle(delete, &relay.state, &config).unwrap(), Response::Ok);
        }
        let s = relay.state.lock().unwrap();
        assert_eq!(s.mailboxes.len(), 1);
        assert!(s.mailboxes.capacity() <= 4, "room for {} mailboxes", s.mailboxes.capacity());
        drop(s);
        relay.stop();
    }

    /// A map is rebuilt whenever fewer than half of the most it held are
    /// left, and not before, whatever its random keys are. (Going by
    /// `capacity` instead skipped a rebuild for a few maps in a hundred,
    /// which then kept many times the room of what they held; so this fills
    /// and empties 50 of them.)
    #[test]
    fn a_map_gives_room_back_whenever_half_of_the_most_it_held_are_gone() {
        for _ in 0..50 {
            let (mut map, mut most) = (HashMap::new(), 0);
            for i in 0..449u32 {
                map.insert(i, ());
                most = most.max(map.len());
            }
            let mut rebuilt_at = Vec::new();
            for i in 0..448u32 {
                map.remove(&i);
                let before = most;
                give_back_room(&mut map, &mut most);
                if most != before {
                    rebuilt_at.push(map.len());
                }
            }
            assert_eq!(rebuilt_at, [224, 111, 55, 27, 13, 6, 2]);
            assert!(map.capacity() <= 3, "room for {} entries, one held", map.capacity());
        }
    }

    /// A read and a write on a connection end at `until`, not after the time
    /// one read or write may wait, whatever arrives meanwhile.
    #[test]
    fn a_connection_reads_and_writes_only_until_its_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let until = Cell::new(Instant::now() + Duration::from_millis(200));
        let mut timed = Timed { stream, until: &until };

        peer.write_all(&[1; 8]).unwrap();
        let started = Instant::now();
        let mut buf = [0; 16];
        assert_eq!(timed.read(&mut buf).unwrap(), 8);
        assert!(timed.read(&mut buf).is_err(), "nothing more arrives");
        // What arrives after the deadline is not read.
        std::thread::sleep(Duration::from_millis(10));
        peer.write_all(&[1; 8]).unwrap();
        assert_eq!(timed.read(&mut buf).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(timed.write(&buf).unwrap_err().kind(), io::ErrorKind::TimedOut);

        // The peer reads nothing: the writes fill the socket, then wait.
        until.set(Instant::now() + Duration::from_millis(200));
        while timed.write(&[0; 65536]).is_ok() {}
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    }
}
