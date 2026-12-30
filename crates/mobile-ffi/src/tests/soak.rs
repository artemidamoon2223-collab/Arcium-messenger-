//! A long test of two phones and a relay in one process: a conversation
//! under a bad network, run for as long as wanted, looking for a message
//! lost, shown twice or mixed up.
//!
//! A scenario is a list of events drawn from a seed ([`generate`]): the same
//! seed gives the same list, so a number names a scenario. The events are
//! what the users do (write a text, open the conversation, cancel a text,
//! restart the secure session), what the app does (a sync round, a restart,
//! a death by `abort()` at a named crash point of the network layer, in a
//! child process), and what the world does to them: the relay loses, holds
//! back, hands back late (so out of order) and repeats envelopes; a phone's
//! connection breaks at a chosen frame or goes offline; the relay restarts
//! with its database, or loses everything; the phones' clocks jump forward
//! or back, far enough to make the keys' renewal (rekey) and the signed
//! prekey's rotation due; and the ratchet's own count makes rekeys due on
//! the way. Where the app offers to resolve a session conflict, the user
//! does.
//!
//! A run repeats from its seed as far as the events go: the roles are fixed
//! (phone A has the greater identity key, so it is the one that may resolve
//! a conflict), and no event chooses by key or ciphertext bytes, only by
//! position. The keys themselves are new in every run, and the program may
//! order records by ids derived from them, so an exact repeat of every round
//! is observed (the same seed run twice, in a debug and a release build,
//! gave the same counters in every round report), not guaranteed; the
//! wording of a broken connection's error can differ between runs.
//!
//! What the run checks, after every step and at the end:
//! - nothing panics on the scenario's thread or in a child, and no child
//!   hangs; in the single and the long run (not the quick one, which shares
//!   its process with other tests), no other thread panics either (the
//!   relay's, the proxy's); in the long run, a scenario that runs too long
//!   is reported;
//! - each phone's history keeps every entry it showed, under the same
//!   number, with the same text, and an entry's state moves only forward
//!   (`allowed`), across restarts and deaths too;
//! - every text shown on the other phone is one the sender wrote, with the
//!   same bytes, and is shown at most once; a phone shows each of its own
//!   texts at most once;
//! - once the network is calm: every text the sender wrote is either
//!   `Delivered` and shown on the other phone exactly once, or reads
//!   `NotDelivered` or `Cancelled` on the sender's phone (shown there at
//!   most once); every text `chat_send` reported recorded (also one whose
//!   app then died) is in the sender's history; nothing stays queued or
//!   pending; the rounds report no error; and a new text each way is
//!   delivered and shown once. The aimed scenarios, where nothing gives a
//!   text up, require `Delivered` for every text;
//! - the relay never stored the plaintext canary.
//!
//! What the run cannot do without a change to the program's code, and so
//! leaves out: the far-skip wait reads the real clock (`this_millis`), so
//! clock jumps do not move it (the room for answers to a contact, which
//! grows by the same clock in the program, follows the scenario's here:
//! [`set_clock`]); the refusal limiter (at most one refusal to a
//! contact per `REFUSAL_INTERVAL`) reads the real clock too, so the calm lifts
//! it once per interval of its own clock ([`World::refusal_wait`]), and with
//! it the restart limiter (`RESTART_INTERVAL`), which reads it as well; a death
//! inside one store transaction, or at a point of the durable layer
//! (`core-protocol`'s crash points are compiled into that crate's own tests
//! only), is not reachable from here; an entry's
//! `timestamp_ms` reads the real clock too.
//!
//! What it leaves out though it could (see [`POINTS`]): deaths at the
//! crash points whose names the program builds with `format!`
//! (`refusal_after_mark`, `refusal_after_abandon`, `restart_after_mark`,
//! `restart_after_abandon`, `resolve_after_mark`, `resolve_after_abandon`,
//! `withdrawn_after_mark`, `withdrawn_after_abandon`) and deaths inside
//! `cancel_text`, `reset_session` and `resolve_session_conflict`, which the
//! scenario calls in its own process. One point inside
//! `resolve_session_conflict` is reached all the same,
//! `resolve_after_withdrawal`: the child aimed at it resolves a conflict the
//! app offers, before its round and after it, as the scenario would
//! ([`soak_child`]). The three points of the withdrawal notice are aimed at
//! besides: the first conflict the user resolves in a scenario, and every
//! other one after it, is resolved in a child that dies there (reopening
//! completes it); once a resolve completes, the resolver's next `Round`
//! event dies where the notice is sent, if reached, and the contact's next
//! one after that where it acts on it, if reached ([`World::observe`],
//! [`World::step`]). The last of the three, `withdrawn_after_retire`, lies
//! on the way out of the dead end of a resolved conflict, which random
//! events almost never build; so one seed in 16 of those that start with a
//! session starts in that dead end ([`dead_end`]).
//!
//! The room for answers to a contact rarely runs low in a random scenario:
//! it grows with the scenario's clock, jumps forward included. So in one seed
//! in 8 ([`starts_without_room`]) each phone has none left when the
//! events begin and each time it is opened again, and deaths, resets and
//! lost envelopes meet answers and session starts that wait for room.
//!
//! The quick test ([`soak_quick`]) runs two seeds and a dozen short aimed
//! scenarios, in about 20 s of a debug build on an idle machine (more under
//! load). The long one is `#[ignore]`, best in release, and alone in its
//! process (its panic hook counts every other thread's panic):
//!
//! ```text
//! SOAK_MINUTES=150 SOAK_THREADS=4 cargo test -p mobile-ffi --release \
//!     soak_long -- --ignored --nocapture
//! SOAK_SEED=1234 cargo test -p mobile-ffi --release soak_one -- --ignored --nocapture
//! SOAK_SEED=1234 SOAK_KEEP=3,17,40 cargo test -p mobile-ffi --release soak_one -- --ignored --nocapture
//! ```
//!
//! A failing seed is shrunk to the shortest list of its events that still
//! fails the same way ([`shrink`]); `SOAK_KEEP` replays such a list by the
//! indices of the events kept. `SOAK_TRACE=1` prints every event and round.

use super::net_harness::*;
use super::*;
use crate::network::chat::{ChatEntry, ChatEntryState as S, ChatSessionState};
use crate::network::{relay_charge, SyncReport, REFUSAL_INTERVAL, RESTART_INTERVAL};
use relay::protocol::{read_frame, write_frame, ErrorCode, Response};
use relay::server::{serve, RelayConfig, RelayHandle};
use std::collections::{BTreeMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// ── Seeds ───────────────────────────────────────────────────────────────────

/// SplitMix64: a few lines, the same numbers on every platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn who(&mut self) -> Who {
        if self.next() & 1 == 0 {
            Who::A
        } else {
            Who::B
        }
    }

    fn pick(&mut self) -> u16 {
        self.next() as u16
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Who {
    A,
    B,
}

impl Who {
    fn other(self) -> Who {
        match self {
            Who::A => Who::B,
            Who::B => Who::A,
        }
    }

    fn i(self) -> usize {
        self as usize
    }
}

/// How a broken connection fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Break {
    /// The request never reaches the relay; the connection closes.
    Request,
    /// The relay handles the request; its answer is lost with the connection.
    Response,
    /// The request never reaches the relay; the phone is answered `FULL`.
    Refuse,
}

/// One event of a scenario. Indices (`u16`) pick among what exists when the
/// event runs, modulo its count; an event with nothing to pick does nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ev {
    /// The user writes a text of about this many bytes.
    Send(Who, u16),
    /// The app runs `sync_conversations`.
    Round(Who),
    /// The user opens the conversation: the history is read and marked seen.
    Open(Who),
    /// The relay loses one envelope of this phone's mailbox.
    Lose(Who, u16),
    /// The relay holds one envelope back.
    Hold(Who, u16),
    /// The relay hands one held envelope back, at the end of the mailbox.
    Release(Who, u16),
    /// The relay stores again an envelope once found in this phone's mailbox
    /// between two steps.
    Replay(Who, u16),
    /// The phone's connection breaks at its n-th next frame.
    Break(Who, u8, Break),
    /// The phone loses (true) or regains (false) its connection.
    Offline(Who, bool),
    /// The app dies in its next round, at crash point `POINTS[i % len]`, or
    /// right after the round when the point is not reached.
    Kill(Who, u8),
    /// The user writes a text and the app dies at the crash point, or right
    /// after `chat_send` returns.
    KillSend(Who, u8, u16),
    /// The app is closed and opened again between two steps.
    Restart(Who),
    /// The relay restarts and keeps its database.
    RelayRestart,
    /// The relay restarts with nothing: mailboxes and bundles are gone.
    RelayWipe,
    /// The phone's clock jumps by this many minutes (back when negative).
    Clock(Who, i32),
    /// Time passes for both phones, in seconds.
    Wait(u32),
    /// The user cancels one of its texts not yet final (`cancel_text`).
    Cancel(Who, u16),
    /// The user restarts the secure session (`reset_session`).
    Reset(Who),
}

/// Crash points of the network layer a round or a send can reach (the
/// literal names `crash_point(` takes in `network/`; those built with
/// `format!` are left out, see the module documentation), and
/// `resolve_after_withdrawal`, which the child reaches by resolving a
/// conflict before or after its round ([`soak_child`]); a point the
/// step does not reach ends the child after the step. The points most
/// rounds pass are listed more than once, so a death lands in the middle of
/// a round more often. Changing this list changes what every seed does.
const POINTS: &[&str] = &[
    "after_page",
    "after_delete",
    "after_delete",
    "after_accept",
    "after_accept",
    "after_accept",
    "after_settle",
    "after_settle",
    "after_settle",
    "receipt_published",
    "receipt_published",
    "receipt_applied",
    "receipt_applied",
    "open_receipted",
    "rekey_receipted",
    "gone_applied",
    "rekey_after_answer",
    "rekey_after_offer",
    "chat_after_queue",
    "chat_after_record",
    "chat_after_outbox",
    "chat_after_outbox",
    "chat_after_open_build",
    "start_before_commit",
    "bundle_after_maintain",
    "bundle_after_put",
    "conflict_after_flag",
    "beside_after_record",
    "restart_after_record",
    "restart_after_retire",
    "refusal_after_remove",
    "refusal_after_restart",
    "withdrawal_after_send",
    "withdrawn_after_retire",
    "resolve_after_withdrawal",
    "after_step",
];

/// How a seed shapes its scenario.
#[derive(Clone, Copy, Debug)]
pub(super) struct Shape {
    /// Events in the list.
    pub steps: usize,
    /// Whether the phones start with nothing (the first texts make the
    /// session, under faults) rather than with a session made in calm.
    pub cold: bool,
    /// How often faults come, 1 (rarely) to 4 (often).
    pub level: u64,
    /// Whether every text must end `Delivered`: for scenarios with nothing
    /// that gives a text up (no cancel, reset or conflict). Never drawn
    /// from a seed; the aimed scenarios set it.
    pub strict: bool,
}

pub(super) fn shape(seed: u64, steps: usize) -> Shape {
    let mut rng = Rng(seed ^ 0x5EED);
    Shape {
        steps,
        cold: rng.below(4) == 0,
        level: 1 + rng.below(4),
        strict: false,
    }
}

/// Whether the scenario of `seed` starts in the dead end ([`dead_end`]):
/// one seed in 16 of those that start with a session. Such a seed recorded
/// before the dead end was added (its scenario, or a `SOAK_KEEP` list for
/// it) no longer replays the same events; with `SOAK_STEPS` under 18 its
/// list is longer than the steps asked.
fn starts_in_dead_end(seed: u64, shape: Shape) -> bool {
    !shape.cold && seed % 16 == 5
}

/// Whether the phones of `seed` have no room left for answers to each other
/// ([`World::use_up_room`]): one seed in 8. The events are the same with it
/// or without.
fn starts_without_room(seed: u64) -> bool {
    seed % 8 == 3
}

/// The dead end of `docs/PRE-CONFIRMATION-DESIGN.md` section 3, as
/// `tests::dead_end::into_dead_end` builds it (seed 2729's events: reset A,
/// reset B, round B with what B sent A held back, reset B, round A, B's
/// envelopes handed back), and its way out (option D1): A shows the
/// conflict and its user resolves it, B accepts A's given-up session still
/// on the relay, A sends the withdrawal notice, B acts on it. The aiming of
/// [`World::observe`] and [`World::step`] puts deaths on that way: A's
/// resolve (a child dies at `resolve_after_withdrawal`), A's next round at
/// `withdrawal_after_send`, and B's next one at `withdrawn_after_retire`,
/// reached only through `accept_withdrawal`, which random conflicts almost
/// never build (D-441). Holding and handing back up to four envelopes takes
/// all of A's mailbox, as the scripted test takes it.
fn dead_end() -> Vec<Ev> {
    use Ev::*;
    use Who::*;
    let mut out = vec![Reset(A), Reset(B), Round(B)];
    out.extend([Hold(A, 0); 4]);
    out.extend([Reset(B), Round(A)]);
    out.extend([Release(A, 0); 4]);
    out.extend([Round(A), Open(A), Round(B), Round(A), Round(B)]);
    out
}

/// The scenario of `seed`: random events, after the [`dead_end`] for the
/// seeds that start there.
pub(super) fn generate(seed: u64, shape: Shape) -> Vec<Ev> {
    let mut rng = Rng(seed);
    let l = shape.level;
    // Weights per mille-ish; faults scale with the level.
    let table: [(u64, u8); 18] = [
        (180, 0),     // send
        (300, 1),     // round
        (40, 2),      // open
        (15 * l, 3),  // lose
        (12 * l, 4),  // hold
        (14 * l, 5),  // release
        (15 * l, 6),  // replay
        (15 * l, 7),  // break
        (4 * l, 8),   // offline toggle
        (8 * l, 9),   // kill in a round
        (3 * l, 10),  // kill in a send
        (8 * l, 11),  // restart
        (2 * l, 12),  // relay restart
        (1, 13),      // relay wipe
        (5 * l, 14),  // clock
        (30, 15),     // wait
        (6, 16),      // cancel
        (2, 17),      // reset
    ];
    let total: u64 = table.iter().map(|(w, _)| w).sum();
    let mut offline = [false, false];
    let mut out = Vec::with_capacity(shape.steps);
    if starts_in_dead_end(seed, shape) {
        out.extend(dead_end());
    }
    while out.len() < shape.steps {
        let mut x = rng.below(total);
        let mut kind = 0;
        for (w, k) in table {
            if x < w {
                kind = k;
                break;
            }
            x -= w;
        }
        let who = rng.who();
        let ev = match kind {
            0 => Ev::Send(who, text_len(&mut rng)),
            1 => Ev::Round(who),
            2 => Ev::Open(who),
            3 => Ev::Lose(who, rng.pick()),
            4 => Ev::Hold(who, rng.pick()),
            5 => Ev::Release(who, rng.pick()),
            6 => Ev::Replay(who, rng.pick()),
            7 => {
                let how = match rng.below(3) {
                    0 => Break::Request,
                    1 => Break::Response,
                    _ => Break::Refuse,
                };
                Ev::Break(who, rng.below(12) as u8, how)
            }
            8 => {
                offline[who.i()] = !offline[who.i()];
                Ev::Offline(who, offline[who.i()])
            }
            9 => Ev::Kill(who, rng.below(POINTS.len() as u64) as u8),
            10 => Ev::KillSend(who, rng.below(POINTS.len() as u64) as u8, text_len(&mut rng)),
            16 => Ev::Cancel(who, rng.pick()),
            17 => Ev::Reset(who),
            11 => Ev::Restart(who),
            12 => Ev::RelayRestart,
            13 => Ev::RelayWipe,
            14 => {
                let minutes: i32 = match rng.below(14) {
                    6 => 24 * 60 * (30 + rng.below(370) as i32), // months
                    7 => -24 * 60 * (30 + rng.below(370) as i32),
                    0 => 1 + rng.below(30) as i32,          // minutes
                    1 => 60 * (1 + rng.below(48) as i32),   // hours
                    2 => 24 * 60 * (1 + rng.below(9) as i32), // days, past the rekey's week
                    3 => -(1 + rng.below(30) as i32),
                    4 => -60 * (1 + rng.below(48) as i32),
                    _ => -24 * 60 * (1 + rng.below(9) as i32),
                };
                Ev::Clock(who, minutes)
            }
            _ => Ev::Wait(1 + rng.below(600) as u32),
        };
        out.push(ev);
    }
    out
}

fn text_len(rng: &mut Rng) -> u16 {
    match rng.below(10) {
        0 => 200 + rng.below(3000) as u16,
        _ => rng.below(120) as u16,
    }
}

// ── The network between the phones and the relay ───────────────────────────

/// What a phone's proxy breaks.
#[derive(Default)]
struct Plan {
    /// Countdowns in frames; at 0 the frame breaks this way.
    breaks: Vec<(u32, Break)>,
    offline: bool,
}

/// A TCP proxy in front of the relay, one per phone: the relay address it
/// forwards to changes when the relay restarts.
struct Proxy {
    addr: String,
    target: Arc<Mutex<String>>,
    plan: Arc<Mutex<Plan>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl Proxy {
    fn start(target: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let target = Arc::new(Mutex::new(target.to_string()));
        let plan = Arc::new(Mutex::new(Plan::default()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (t, p, s) = (target.clone(), plan.clone(), stop.clone());
        std::thread::spawn(move || {
            for client in listener.incoming() {
                if s.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let Ok(client) = client else { continue };
                if p.lock().unwrap().offline {
                    let _ = client.shutdown(Shutdown::Both);
                    continue;
                }
                let (t, p) = (t.lock().unwrap().clone(), p.clone());
                std::thread::spawn(move || pipe(client, &t, &p));
            }
        });
        Self {
            addr,
            target,
            plan,
            stop,
        }
    }

    fn calm(&self) {
        let mut p = self.plan.lock().unwrap();
        p.breaks.clear();
        p.offline = false;
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
    }
}

fn pipe(mut client: TcpStream, target: &str, plan: &Mutex<Plan>) {
    let Ok(mut server) = TcpStream::connect(target) else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    // A frame is written in parts: without this, Nagle's algorithm and
    // delayed acknowledgements hold each one back for tens of milliseconds.
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);
    while let Ok(Some(req)) = read_frame(&mut client) {
        let hit = {
            let mut p = plan.lock().unwrap();
            let mut hit = None;
            let mut i = 0;
            while i < p.breaks.len() {
                if p.breaks[i].0 == 0 && hit.is_none() {
                    hit = Some(p.breaks.remove(i).1);
                    continue;
                }
                p.breaks[i].0 = p.breaks[i].0.saturating_sub(1);
                i += 1;
            }
            hit
        };
        match hit {
            Some(Break::Request) => break,
            Some(Break::Refuse) => {
                if write_frame(&mut client, &Response::Error(ErrorCode::Full).encode()).is_err() {
                    break;
                }
                continue;
            }
            _ => {}
        }
        if write_frame(&mut server, &req).is_err() {
            break;
        }
        let Ok(Some(resp)) = read_frame(&mut server) else {
            break;
        };
        if hit == Some(Break::Response) {
            break;
        }
        if write_frame(&mut client, &resp).is_err() {
            break;
        }
    }
    let _ = client.shutdown(Shutdown::Both);
    let _ = server.shutdown(Shutdown::Both);
}

/// The relay, restarted on its database file (or without it).
struct RelayCtl {
    handle: Option<RelayHandle>,
    db: PathBuf,
    addr: String,
    canary_hits: u64,
}

impl RelayCtl {
    fn start(dir: &std::path::Path) -> Self {
        let db = dir.join("relay.db");
        let mut r = Self {
            handle: None,
            db,
            addr: String::new(),
            canary_hits: 0,
        };
        r.serve();
        r
    }

    fn serve(&mut self) {
        let handle = serve(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            RelayConfig {
                canary: Some(CANARY.to_vec()),
                db: Some(self.db.clone()),
                ..RelayConfig::default()
            },
        )
        .unwrap();
        self.addr = handle.addr().to_string();
        self.handle = Some(handle);
    }

    fn restart(&mut self, wipe: bool) {
        let h = self.handle.take().unwrap();
        self.canary_hits += h.canary_hits();
        h.stop();
        if wipe {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.db.display()));
            }
        }
        self.serve();
    }

    fn handle(&self) -> &RelayHandle {
        self.handle.as_ref().unwrap()
    }

    fn conn(&self) -> relay::client::Connection {
        relay::client::Connection::connect(&self.addr, Duration::from_secs(2)).unwrap()
    }
}

impl Drop for RelayCtl {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.stop();
        }
    }
}

// ── The phones ──────────────────────────────────────────────────────────────

/// An entry as this phone last showed it.
#[derive(Clone, Debug)]
struct Shown {
    outgoing: bool,
    app_id: Vec<u8>,
    text: String,
    state: S,
}

struct Phone {
    who: Who,
    dev: Option<Device>,
    path: String,
    byte: u8,
    pk: Vec<u8>,
    proxy: Proxy,
    /// Minutes this phone's clock is off the shared time.
    skew_min: i64,
    /// The history as last shown, by seq - 1.
    shown: Vec<Shown>,
    /// Texts `chat_send` returned for: app id → text.
    sent: BTreeMap<Vec<u8>, String>,
    /// Texts of sends killed part way: they may or may not be recorded.
    maybe: BTreeMap<Vec<u8>, String>,
    next: u32,
}

impl Phone {
    fn dev(&self) -> &Device {
        self.dev.as_ref().expect("phone open")
    }
}

/// The shared time the phones' clocks start from, in seconds.
const T0: u64 = 1_800_000_000;

/// A failure: its kind decides whether a shorter scenario fails "the same
/// way"; the detail is for the report.
#[derive(Clone, Debug)]
pub(super) struct Fail {
    pub kind: String,
    pub detail: String,
}

fn fail<T>(kind: &str, detail: String) -> Result<T, Fail> {
    Err(Fail {
        kind: kind.into(),
        detail,
    })
}

/// One run of a scenario.
struct World {
    seed: u64,
    dir: PathBuf,
    relay: RelayCtl,
    phones: [Phone; 2],
    /// Seconds since `T0`.
    elapsed: u64,
    held: [Vec<Vec<u8>>; 2],
    seen: [Vec<Vec<u8>>; 2],
    seen_hash: [HashSet<u64>; 2],
    /// Distinct error lines the rounds reported under faults (numbers
    /// blanked), for review.
    errors: BTreeMap<String, u32>,
    /// What the run exercised, for the report.
    stats: BTreeMap<String, u64>,
    /// Every text must end `Delivered` ([`Shape::strict`]).
    strict: bool,
    /// Whether a text was given up on purpose: a cancel, a reset, a
    /// conflict resolved.
    gave_up: bool,
    /// In the calm: the shared time (seconds since `T0`) from which a phone
    /// may send its contact a refusal again ([`World::refusal_wait`]).
    refusal_due: u64,
    /// A death each phone owes at its next `Round` event, at this crash
    /// point (see [`Self::observe`]).
    aimed: [Option<&'static str>; 2],
    /// A resolve a child began is being completed on reopening: not a new
    /// conflict (see [`Self::observe`]).
    completing: bool,
    log: Vec<String>,
}

fn hash(bytes: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

fn blank_numbers(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_digit = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !last_digit {
                out.push('#');
            }
            last_digit = true;
        } else {
            out.push(c);
            last_digit = false;
        }
    }
    out.chars().take(160).collect()
}

/// Sets every reading of the device's clock that has a test aid to `now`,
/// in seconds since the Unix epoch: seconds, minutes, and the milliseconds
/// the room for answers to a contact grows by (`network.rs`, `room_clock`).
/// On a phone they are one clock, so they move together here: during the
/// events as in the calm, with the jumps of [`Ev::Clock`] (forward fills the
/// room at most, back gives nothing), and in a phone opened again, whose
/// room starts anew as in the program (and is then used up in the seeds of
/// [`starts_without_room`]). The room's limit itself stays the program's. Left on the real clock, the room would get back in a run of
/// seconds almost nothing of what a real phone gets in the hours the
/// scenario plays, and the calm would report as stuck texts that only wait
/// for room, for their receipt or for a new session.
fn set_clock(d: &Device, now: u64) {
    d.net.set_now(Some(now));
    d.net.set_minute(Some(now / 60));
    d.net.set_room_clock(Some(now * 1000));
}

/// What the smallest receipt takes from the room for answers.
fn receipt_charge() -> u64 {
    relay_charge(crate::network::wire::ids_envelope_len(1))
}

fn key_of(pk: &[u8]) -> [u8; 32] {
    pk.try_into().unwrap()
}

/// Whether an entry may move from `old` to `new`: only forward, as the
/// history's own writer moves it (`chat::advance_in`); a `Cancelled` text
/// whose receipt is found becomes `Delivered`; `Delivered`, `NotDelivered`
/// and `Received` are final.
fn allowed(old: S, new: S) -> bool {
    old == new
        || matches!(
            (old, new),
            (S::Queued, S::Pending | S::Transmitted | S::Delivered | S::NotDelivered | S::Cancelled)
                | (S::Pending, S::Transmitted | S::Delivered | S::NotDelivered | S::Cancelled)
                | (S::Transmitted, S::Delivered | S::NotDelivered | S::Cancelled)
                | (S::Cancelled, S::Delivered)
        )
}

fn final_state(s: S) -> bool {
    matches!(s, S::Delivered | S::NotDelivered | S::Cancelled | S::Received)
}

fn quiet(r: &SyncReport) -> bool {
    r.published == 0
        && r.fetched == 0
        && r.accepted == 0
        && r.delivered == 0
        && r.sessions_accepted == 0
        && r.errors.is_empty()
}

impl World {
    fn new(seed: u64, shape: Shape) -> Result<Self, Fail> {
        let dir = tempdir().unwrap().keep();
        let relay = RelayCtl::start(&dir);
        // The phone that may resolve a conflict is always A (the greater
        // identity key), so a seed repeats with the same roles.
        let (a, b) = loop {
            let pa = Proxy::start(&relay.addr);
            let pb = Proxy::start(&relay.addr);
            let a = Device::new(&pa.addr, 1);
            let b = Device::new(&pb.addr, 2);
            if a.pk > b.pk {
                break ((a, pa), (b, pb));
            }
            for d in [a, b] {
                let parent = PathBuf::from(&d.path).parent().unwrap().to_path_buf();
                drop(d);
                let _ = std::fs::remove_dir_all(parent);
            }
        };
        let phone = |who, (d, proxy): (Device, Proxy)| Phone {
            who,
            path: d.path.clone(),
            byte: d.byte,
            pk: d.pk.clone(),
            dev: Some(d),
            proxy,
            skew_min: 0,
            shown: Vec::new(),
            sent: BTreeMap::new(),
            maybe: BTreeMap::new(),
            next: 0,
        };
        let mut w = Self {
            seed,
            dir,
            relay,
            phones: [phone(Who::A, a), phone(Who::B, b)],
            elapsed: 0,
            held: [Vec::new(), Vec::new()],
            seen: [Vec::new(), Vec::new()],
            seen_hash: [HashSet::new(), HashSet::new()],
            errors: BTreeMap::new(),
            stats: BTreeMap::new(),
            strict: shape.strict,
            gave_up: false,
            refusal_due: 0,
            aimed: [None, None],
            completing: false,
            log: Vec::new(),
        };
        for p in &w.phones {
            let card = w.phones[p.who.other().i()].dev().core.contact_card().unwrap();
            p.dev().net.add_named_contact(card, "peer".into()).unwrap();
        }
        w.clocks();
        if !shape.cold {
            // A session made in calm, as `chat::talking` makes it.
            w.round_calm(Who::B)?;
            w.send(Who::A, 10)?;
            for _ in 0..2 {
                w.round_calm(Who::A)?;
                w.round_calm(Who::B)?;
            }
            w.send(Who::B, 10)?;
            for _ in 0..2 {
                w.round_calm(Who::B)?;
                w.round_calm(Who::A)?;
            }
            for who in [Who::A, Who::B] {
                w.observe(who)?;
            }
        }
        for who in [Who::A, Who::B] {
            w.use_up_room(who);
        }
        Ok(w)
    }

    /// In a seed that asks for it ([`starts_without_room`]): `who`'s room for
    /// answers to its contact is used up, as by a contact that drew many
    /// answers just before. Harsher than a phone, where a new process starts
    /// with 64 KiB and only answers and session starts use it up. From here
    /// on it is the program's: it grows by the phone's clock and is spent.
    /// Not in a child ([`Self::kill`]), which has the room of a new process
    /// for its one step.
    fn use_up_room(&self, who: Who) {
        if starts_without_room(self.seed) {
            let phone = &self.phones[who.i()];
            phone.dev().net.set_answer_room(self.contact(who), 0);
        }
    }

    /// The handle of `who`'s session with the other phone.
    fn contact(&self, who: Who) -> u64 {
        core_crypto::session_handle::local_session_handle(&key_of(&self.phones[who.other().i()].pk))
    }

    fn count(&mut self, what: &str) {
        *self.stats.entry(what.to_string()).or_default() += 1;
    }

    fn now(&self, who: Who) -> u64 {
        let skew = self.phones[who.i()].skew_min * 60;
        (T0 as i64 + self.elapsed as i64 + skew).max(0) as u64
    }

    /// Sets each open phone's clock from the shared time and its skew.
    fn clocks(&self) {
        for who in [Who::A, Who::B] {
            if let Some(d) = &self.phones[who.i()].dev {
                set_clock(d, self.now(who));
            }
        }
    }

    fn round_calm(&mut self, who: Who) -> Result<(), Fail> {
        let r = self.round(who)?;
        if !r.errors.is_empty() {
            return fail("calm-errors", format!("{who:?} round in calm: {:?}", r.errors));
        }
        Ok(())
    }

    fn round(&mut self, who: Who) -> Result<SyncReport, Fail> {
        self.elapsed += 7;
        self.clocks();
        let r = self.phones[who.i()].dev().net.sync_conversations();
        if std::env::var("SOAK_TRACE").is_ok() {
            let peer = self.phones[who.other().i()].pk.clone();
            let conv = self.phones[who.i()].dev().net.conversation(peer).map(|c| c.session);
            eprintln!(
                "round {who:?} pub {} fetch {} acc {} dup {} sess {} del {} drop {} def {} err {:?} -> {conv:?}",
                r.published, r.fetched, r.accepted, r.duplicates, r.sessions_accepted, r.delivered, r.dropped, r.deferred, r.errors
            );
        }
        for e in &r.errors {
            *self.errors.entry(blank_numbers(e)).or_default() += 1;
        }
        self.observe(who)?;
        Ok(r)
    }

    fn text(&self, who: Who, n: u32, len: u16) -> String {
        let head = format!("s{}-{:?}{n}:", self.seed, who);
        let fill: String = (0..len as usize)
            .map(|i| (b'a' + ((i as u64 + self.seed + n as u64) % 26) as u8) as char)
            .collect();
        format!("{head}{fill}{}", String::from_utf8(CANARY.to_vec()).unwrap())
    }

    fn send(&mut self, who: Who, len: u16) -> Result<(), Fail> {
        self.clocks();
        let p = &mut self.phones[who.i()];
        p.next += 1;
        let n = p.next;
        let app_id = format!("{who:?}{n}").into_bytes();
        let text = self.text(who, n, len);
        let peer = self.phones[who.other().i()].pk.clone();
        let p = &mut self.phones[who.i()];
        match p.dev().net.chat_send(peer, app_id.clone(), text.clone()) {
            Ok(_) => {
                p.sent.insert(app_id, text);
            }
            Err(e) => return fail("send-error", format!("{who:?} chat_send: {e}")),
        }
        self.observe(who)
    }

    /// Reads `who`'s history, as the app does when the conversation is
    /// open, and checks it against what it showed before; then lets the
    /// user resolve a conflict where the app offers it.
    fn observe(&mut self, who: Who) -> Result<(), Fail> {
        let peer_pk = self.phones[who.other().i()].pk.clone();
        let entries = match self.phones[who.i()].dev().net.chat_entries(peer_pk.clone()) {
            Ok(e) => e,
            Err(e) => return fail("history-error", format!("{who:?} chat_entries: {e}")),
        };
        self.check(who, &entries)?;
        let conv = match self.phones[who.i()].dev().net.conversation(peer_pk.clone()) {
            Ok(c) => c,
            Err(e) => return fail("history-error", format!("{who:?} conversation: {e}")),
        };
        if conv.session == (ChatSessionState::Conflict { can_resolve: true }) {
            if std::env::var("SOAK_TRACE").is_ok() {
                eprintln!("{who:?} resolves a conflict");
            }
            self.gave_up = true;
            // The first conflict of a scenario, and every other one after
            // it, is resolved in a child that dies at
            // `resolve_after_withdrawal`; reopening completes it (`kill`
            // observes again), and that completion is not counted as a new
            // conflict. The crash points of the withdrawal notice lie on
            // paths a random death almost never meets.
            if !std::mem::take(&mut self.completing) {
                self.count("conflicts resolved");
                if self.stats["conflicts resolved"] % 2 == 1 {
                    self.completing = true;
                    let r = self.kill(who, "resolve_after_withdrawal", None);
                    self.completing = false;
                    return r;
                }
            }
            self.log.push(format!("{who:?} resolves a conflict"));
            if let Err(e) = self.phones[who.i()].dev().net.resolve_session_conflict(peer_pk.clone()) {
                return fail("resolve-error", format!("{who:?} resolve_session_conflict: {e}"));
            }
            // The resolver's next `Round` event dies where the notice is
            // sent, if reached; the contact's next one after that, where it
            // gives its session up on the notice, if reached (see `step`).
            self.aimed[who.i()] = Some("withdrawal_after_send");
            let entries = self.phones[who.i()].dev().net.chat_entries(peer_pk).unwrap();
            self.check(who, &entries)?;
        }
        Ok(())
    }

    fn check(&mut self, who: Who, entries: &[ChatEntry]) -> Result<(), Fail> {
        let canary = String::from_utf8(CANARY.to_vec()).unwrap();
        let (me, peer) = (&self.phones[who.i()], &self.phones[who.other().i()]);
        let peer_texts: HashSet<&String> = peer.sent.values().chain(peer.maybe.values()).collect();
        let mut incoming = HashSet::new();
        let mut outgoing = HashSet::new();
        for (i, e) in entries.iter().enumerate() {
            if e.seq != i as u64 + 1 {
                return fail("seq-gap", format!("{who:?} entry {i} has seq {}", e.seq));
            }
            let text = e.text.0.clone();
            if !text.ends_with(&canary) {
                return fail("text-changed", format!("{who:?} seq {} lost its canary", e.seq));
            }
            if e.outgoing {
                let app_id = e.app_id.clone();
                if !outgoing.insert(app_id.clone()) {
                    return fail(
                        "shown-twice",
                        format!("{who:?} shows its own text {} twice (seq {})", String::from_utf8_lossy(&app_id), e.seq),
                    );
                }
                let ours = me.sent.get(&app_id).or_else(|| me.maybe.get(&app_id));
                if ours != Some(&text) {
                    return fail(
                        "unknown-outgoing",
                        format!("{who:?} seq {} app id {:?} is no text it wrote as such", e.seq, String::from_utf8_lossy(&app_id)),
                    );
                }
            } else {
                if !peer_texts.contains(&text) {
                    return fail("phantom", format!("{who:?} seq {} shows a text the peer never wrote", e.seq));
                }
                if !incoming.insert(text.clone()) {
                    return fail("shown-twice", format!("{who:?} shows a text twice (seq {}): {}", e.seq, short(&text)));
                }
            }
            if let Some(old) = me.shown.get(i) {
                if old.outgoing != e.outgoing || old.app_id != e.app_id || old.text != text {
                    return fail("history-changed", format!("{who:?} seq {} changed: was {}, now {}", e.seq, short(&old.text), short(&text)));
                }
                if !allowed(old.state, e.state) {
                    return fail("state-back", format!("{who:?} seq {} went {:?} -> {:?}", e.seq, old.state, e.state));
                }
            }
        }
        if entries.len() < me.shown.len() {
            return fail("history-shrank", format!("{who:?} history went from {} to {} entries", me.shown.len(), entries.len()));
        }
        let shown = entries
            .iter()
            .map(|e| Shown {
                outgoing: e.outgoing,
                app_id: e.app_id.clone(),
                text: e.text.0.clone(),
                state: e.state,
            })
            .collect();
        self.phones[who.i()].shown = shown;
        Ok(())
    }

    /// Records every envelope now in a mailbox, for `Replay`.
    fn capture(&mut self) {
        for who in [Who::A, Who::B] {
            let key = key_of(&self.phones[who.i()].pk);
            for (_, e) in self.relay.handle().stored(&key) {
                if self.seen_hash[who.i()].insert(hash(&e)) && self.seen[who.i()].len() < 4000 {
                    self.seen[who.i()].push(e);
                }
            }
        }
    }

    fn reopen(&mut self, who: Who) {
        let p = &mut self.phones[who.i()];
        // `shown` stays: the history must survive the restart.
        p.dev = Some(Device::reopen(&p.path, p.byte, &p.proxy.addr));
        self.clocks();
        self.use_up_room(who);
    }

    /// Runs `who`'s next step in a child process that dies at `point`.
    fn kill(&mut self, who: Who, point: &str, send: Option<(Vec<u8>, String)>) -> Result<(), Fail> {
        use std::os::unix::process::ExitStatusExt;
        self.clocks();
        let now = self.now(who);
        let peer = self.phones[who.other().i()].pk.clone();
        let p = &mut self.phones[who.i()];
        drop(p.dev.take());
        let dir = tempdir().unwrap().keep();
        std::fs::write(dir.join("path"), &p.path).unwrap();
        std::fs::write(dir.join("byte"), p.byte.to_string()).unwrap();
        std::fs::write(dir.join("relay"), &p.proxy.addr).unwrap();
        std::fs::write(dir.join("peer"), &peer).unwrap();
        std::fs::write(dir.join("now"), now.to_string()).unwrap();
        if let Some((app_id, text)) = &send {
            std::fs::write(dir.join("app_id"), app_id).unwrap();
            std::fs::write(dir.join("text"), text).unwrap();
        }
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "tests::soak::soak_child", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, &dir)
            .stdout(std::process::Stdio::null())
            // A file, not a pipe: a pipe nobody reads while the child runs
            // could fill and stop it.
            .stderr(std::fs::File::create(dir.join("stderr")).unwrap());
        if point != "after_step" {
            cmd.env("ARCIUM_NET_CRASH_AT", point);
        }
        let mut child = cmd.spawn().unwrap();
        // A child that never ends is a hang of the program: kill it.
        let deadline = Instant::now() + CHILD_DEADLINE;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_dir_all(&dir);
                return fail("child-hang", format!("{who:?} child at {point} still running after {CHILD_DEADLINE:?}"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = child.wait().unwrap();
        let reached = !dir.join("after").exists();
        let returned_ok = dir.join("ok").exists();
        let resolving = dir.join("resolving").exists();
        let resolve_error = std::fs::read_to_string(dir.join("resolve_error")).ok();
        let stderr = std::fs::read(dir.join("stderr")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        if status.signal() != Some(6) {
            let stderr = String::from_utf8_lossy(&stderr);
            let msg: String = stderr
                .lines()
                .filter(|l| l.contains("panicked") || l.contains("Error") || l.contains("error"))
                .take(4)
                .collect::<Vec<_>>()
                .join(" | ");
            return fail("child-panic", format!("{who:?} child at {point}: {status:?}: {msg}"));
        }
        if point != "after_step" {
            self.count(&format!("kill {} {point}", if reached { "hit" } else { "missed" }));
        }
        self.count("kills");
        if resolving {
            // The child began to resolve a conflict (see `soak_child`):
            // texts may have been given up, as in `observe`.
            self.log.push(format!("{who:?} resolves a conflict in the child"));
            self.count("conflicts resolved in a child");
            self.gave_up = true;
        }
        if let Some(e) = resolve_error {
            return fail("resolve-error", format!("{who:?} resolve_session_conflict in the child: {e}"));
        }
        if let Some((app_id, text)) = send {
            // `chat_send` commits the entry before its first crash point
            // (`chat_after_queue`): a death at any point it reached, or after
            // it returned `Ok`, leaves the text recorded, and its history
            // must keep it. Otherwise `chat_send` failed before recording:
            // the text may be missing, but must never reach the peer unless
            // it is in the history.
            let p = &mut self.phones[who.i()];
            if (reached && point != "after_step") || returned_ok {
                p.sent.insert(app_id, text);
            } else {
                p.maybe.insert(app_id, text);
            }
        }
        self.reopen(who);
        self.observe(who)
    }

    fn mailbox_pick(&self, who: Who, pick: u16) -> Option<(u64, Vec<u8>)> {
        let stored = self.relay.handle().stored(&key_of(&self.phones[who.i()].pk));
        if stored.is_empty() {
            return None;
        }
        Some(stored[pick as usize % stored.len()].clone())
    }

    fn step(&mut self, ev: Ev) -> Result<(), Fail> {
        match ev {
            Ev::Send(who, len) => self.send(who, len)?,
            Ev::Round(who) => match self.aimed[who.i()].take() {
                Some(point) => {
                    self.kill(who, point, None)?;
                    if point == "withdrawal_after_send" {
                        // The notice is on the relay now, if one was due
                        // and stored.
                        self.aimed[who.other().i()] = Some("withdrawn_after_retire");
                    }
                }
                None => {
                    self.round(who)?;
                    if self.phones[who.i()].dev().net.answer_room(self.contact(who)) < receipt_charge() {
                        self.count("rounds among the events that end without room for a receipt");
                    }
                }
            },
            Ev::Open(who) => {
                self.clocks();
                self.observe(who)?;
                let peer = self.phones[who.other().i()].pk.clone();
                let net = &self.phones[who.i()].dev().net;
                if let Err(e) = net.mark_seen(peer.clone()) {
                    return fail("history-error", format!("{who:?} mark_seen: {e}"));
                }
                match net.conversation(peer) {
                    Ok(c) if c.unread == 0 => {}
                    Ok(c) => return fail("unread", format!("{who:?} has {} unread right after mark_seen", c.unread)),
                    Err(e) => return fail("history-error", format!("{who:?} conversation: {e}")),
                }
            }
            Ev::Lose(who, pick) => {
                if let Some((seq, _)) = self.mailbox_pick(who, pick) {
                    let key = key_of(&self.phones[who.i()].pk);
                    self.relay.conn().delete(key, vec![seq]).unwrap();
                }
            }
            Ev::Hold(who, pick) => {
                if let Some((seq, env)) = self.mailbox_pick(who, pick) {
                    let key = key_of(&self.phones[who.i()].pk);
                    self.relay.conn().delete(key, vec![seq]).unwrap();
                    self.held[who.i()].push(env);
                }
            }
            Ev::Release(who, pick) => {
                let held = &mut self.held[who.i()];
                if !held.is_empty() {
                    let env = held.remove(pick as usize % held.len());
                    let key = key_of(&self.phones[who.i()].pk);
                    let _ = self.relay.conn().send(key, env);
                }
            }
            Ev::Replay(who, pick) => {
                let seen = &self.seen[who.i()];
                if !seen.is_empty() {
                    let env = seen[pick as usize % seen.len()].clone();
                    let key = key_of(&self.phones[who.i()].pk);
                    let _ = self.relay.conn().send(key, env);
                }
            }
            Ev::Break(who, after, how) => {
                self.phones[who.i()].proxy.plan.lock().unwrap().breaks.push((after as u32, how));
            }
            Ev::Offline(who, on) => {
                self.phones[who.i()].proxy.plan.lock().unwrap().offline = on;
            }
            Ev::Kill(who, i) => {
                let point = POINTS[i as usize % POINTS.len()];
                self.kill(who, point, None)?;
            }
            Ev::KillSend(who, i, len) => {
                let point = POINTS[i as usize % POINTS.len()];
                let p = &mut self.phones[who.i()];
                p.next += 1;
                let n = p.next;
                let app_id = format!("{who:?}{n}").into_bytes();
                let text = self.text(who, n, len);
                self.kill(who, point, Some((app_id, text)))?;
            }
            Ev::Restart(who) => {
                self.count("restarts");
                drop(self.phones[who.i()].dev.take());
                self.reopen(who);
                self.observe(who)?;
            }
            Ev::RelayRestart | Ev::RelayWipe => {
                self.count(if ev == Ev::RelayWipe { "relay wipes" } else { "relay restarts" });
                self.relay.restart(ev == Ev::RelayWipe);
                for p in &self.phones {
                    *p.proxy.target.lock().unwrap() = self.relay.addr.clone();
                }
            }
            Ev::Clock(who, minutes) => {
                self.phones[who.i()].skew_min += minutes as i64;
            }
            Ev::Wait(secs) => self.elapsed += secs as u64,
            Ev::Cancel(who, pick) => {
                let open: Vec<Vec<u8>> = self.phones[who.i()]
                    .shown
                    .iter()
                    .filter(|s| s.outgoing && !final_state(s.state))
                    .map(|s| s.app_id.clone())
                    .collect();
                if !open.is_empty() {
                    let app_id = open[pick as usize % open.len()].clone();
                    self.clocks();
                    self.count("cancels");
                    self.gave_up = true;
                    let peer = self.phones[who.other().i()].pk.clone();
                    if let Err(e) = self.phones[who.i()].dev().net.cancel_text(peer, app_id) {
                        return fail("cancel-error", format!("{who:?} cancel_text: {e}"));
                    }
                    self.observe(who)?;
                }
            }
            Ev::Reset(who) => {
                self.clocks();
                let peer = self.phones[who.other().i()].pk.clone();
                match self.phones[who.i()].dev().net.reset_session(peer) {
                    Ok(()) => {
                        self.count("resets");
                        self.gave_up = true;
                    }
                    Err(e) => *self.errors.entry(format!("reset_session: {}", blank_numbers(&e.to_string()))).or_default() += 1,
                }
                self.observe(who)?;
            }
        }
        self.capture();
        Ok(())
    }

    /// The network calms down: every held envelope arrives (late), nothing
    /// breaks, and the phones run rounds, a minute apart, until nothing is
    /// left to do. Then the end checks, and a new text each way.
    fn calm_and_check(&mut self) -> Result<(), Fail> {
        for p in &self.phones {
            p.proxy.calm();
        }
        for who in [Who::A, Who::B] {
            let key = key_of(&self.phones[who.i()].pk);
            for env in std::mem::take(&mut self.held[who.i()]) {
                let _ = self.relay.conn().send(key, env);
            }
        }
        // A refusal may have left a phone just before the calm.
        self.refusal_due = self.elapsed + REFUSAL_INTERVAL.as_secs();
        self.settle_calm("calm")?;
        self.end_checks()?;
        // Both phones can write again.
        let (na, nb) = (self.phones[0].next + 1, self.phones[1].next + 1);
        self.send(Who::A, 20)?;
        self.send(Who::B, 20)?;
        self.settle_calm("probe")?;
        for (who, n) in [(Who::A, na), (Who::B, nb)] {
            let app_id = format!("{who:?}{n}").into_bytes();
            let mine = self.phones[who.i()].shown.iter().find(|s| s.outgoing && s.app_id == app_id).cloned();
            match mine {
                Some(s) if s.state == S::Delivered => {
                    let peer = &self.phones[who.other().i()];
                    let count = peer.shown.iter().filter(|e| !e.outgoing && e.text == s.text).count();
                    if count != 1 {
                        return fail("probe", format!("{who:?}'s new text shown {count} times on the peer"));
                    }
                }
                other => return fail("probe", format!("{who:?}'s new text after calm: {:?}", other.map(|s| s.state))),
            }
        }
        self.end_checks()?;
        for who in [Who::A, Who::B] {
            let peer = self.phones[who.other().i()].pk.clone();
            let handle = core_crypto::session_handle::local_session_handle(&key_of(&peer));
            if let Ok(st) = self.phones[who.i()].dev().core.rekey_status(handle, self.now(who)) {
                *self.stats.entry("rekey epochs reached".into()).or_default() += st.pq_epoch as u64;
            }
            let shown = self.phones[who.i()].shown.clone();
            for s in shown {
                self.count(&format!("entries {:?}", s.state));
                if s.state == S::NotDelivered && !self.gave_up {
                    self.count("NotDelivered with no cancel, reset or conflict");
                }
            }
        }
        let hits = self.relay.canary_hits + self.relay.handle().canary_hits();
        if hits != 0 {
            return fail("canary", format!("the relay stored plaintext {hits} times"));
        }
        Ok(())
    }

    fn settle_calm(&mut self, what: &str) -> Result<(), Fail> {
        let mut quiet_rounds = 0;
        let mut last_errors = Vec::new();
        for _ in 0..60 {
            self.elapsed += 61;
            self.refusal_wait();
            let t = Instant::now();
            let ra = self.round(Who::A)?;
            let rb = self.round(Who::B)?;
            if std::env::var("SOAK_TRACE").is_ok() {
                eprintln!("calm round {} ms {ra:?} {rb:?}", t.elapsed().as_millis());
            }
            self.capture();
            last_errors = [ra.errors.clone(), rb.errors.clone()].concat();
            let done = self.phones.iter().all(|p| p.shown.iter().all(|s| final_state(s.state)));
            if done && quiet(&ra) && quiet(&rb) {
                quiet_rounds += 1;
                if quiet_rounds >= 2 {
                    return Ok(());
                }
            } else {
                quiet_rounds = 0;
            }
        }
        let stuck: Vec<String> = self
            .phones
            .iter()
            .flat_map(|p| {
                p.shown
                    .iter()
                    .filter(|s| !final_state(s.state))
                    .map(move |s| format!("{:?} {} {:?}", p.who, String::from_utf8_lossy(&s.app_id), s.state))
            })
            .take(6)
            .collect();
        let sessions: Vec<String> = [Who::A, Who::B]
            .iter()
            .map(|&w| {
                let peer = self.phones[w.other().i()].pk.clone();
                format!("{w:?}: {:?}", self.phones[w.i()].dev().net.conversation(peer).map(|c| (c.session, c.note)))
            })
            .collect();
        if stuck.is_empty() {
            return fail("calm-errors", format!("{what}: rounds never quiet; last errors {last_errors:?}; {sessions:?}"));
        }
        fail("stuck", format!("{what}: not final after 60 calm rounds: {stuck:?}; {sessions:?}; errors {last_errors:?}"))
    }

    /// Waits out the refusal limiter on the scenario's clock, before each
    /// pair of calm rounds. The program sends a contact at most one refusal
    /// per [`REFUSAL_INTERVAL`] and counts it in real time
    /// (`network/refusals.rs`, `Instant`), which the phones' set clocks do
    /// not move: in a run of seconds the ten minutes never pass. A phone
    /// that owes its contact a second refusal (its first named a handshake
    /// the contact, restarting again, had already given up, and was dropped
    /// there) would then never send it, and the calm would report as stuck
    /// what a real phone clears when its interval has passed. So once per
    /// `REFUSAL_INTERVAL` of the calm's own time, counted from the calm's
    /// start, the limiter is lifted for one pair of rounds; in every other
    /// round, and in every round before the calm, it is the program's. A
    /// round queues at most one refusal per contact (`queue_refusal` holds
    /// one per contact; every refusal is queued while the round reads its
    /// mailbox, before its one `send_refusals`), so at most one is queued per
    /// contact per lift. The lifts are timed from one another, not from the
    /// send: a refusal queued in a lifted round that the relay does not store
    /// at once goes out in a later round, and the next lift can then come
    /// less than an interval after that send, which a real phone would not
    /// allow; it changes when a refusal leaves, not whether one does.
    ///
    /// The restart limiter (`NetworkMessenger::restart_due`, at most one
    /// restart accepted from a contact per [`RESTART_INTERVAL`], the same ten
    /// minutes, in real time too) is lifted with it, for the same reason.
    fn refusal_wait(&mut self) {
        let passed = self.elapsed >= self.refusal_due;
        if passed {
            self.refusal_due = self.elapsed + REFUSAL_INTERVAL.as_secs();
        }
        const { assert!(REFUSAL_INTERVAL.as_secs() == RESTART_INTERVAL.as_secs()) };
        let interval = if passed { Duration::ZERO } else { REFUSAL_INTERVAL };
        for p in &self.phones {
            p.dev().net.set_refusal_interval(interval);
            p.dev().net.set_restart_interval(interval);
        }
    }

    fn end_checks(&self) -> Result<(), Fail> {
        for who in [Who::A, Who::B] {
            let (me, peer) = (&self.phones[who.i()], &self.phones[who.other().i()]);
            // Every text `chat_send` returned for is in the history.
            for (app_id, text) in &me.sent {
                if !me.shown.iter().any(|s| s.outgoing && &s.app_id == app_id && &s.text == text) {
                    return fail("lost-own", format!("{who:?}'s text {} is missing from its history", String::from_utf8_lossy(app_id)));
                }
            }
            for s in me.shown.iter().filter(|s| s.outgoing) {
                if self.strict && s.state != S::Delivered {
                    return fail(
                        "not-delivered",
                        format!("{who:?}'s {} ends {:?} with nothing that gives it up", String::from_utf8_lossy(&s.app_id), s.state),
                    );
                }
                let count = peer.shown.iter().filter(|e| !e.outgoing && e.text == s.text).count();
                match s.state {
                    S::Delivered if count != 1 => {
                        return fail(
                            "delivered-not-shown",
                            format!("{who:?}'s {} reads Delivered, shown {count} times on the peer", String::from_utf8_lossy(&s.app_id)),
                        )
                    }
                    _ if count > 1 => return fail("shown-twice", format!("{who:?}'s {} shown {count} times", String::from_utf8_lossy(&s.app_id))),
                    _ => {}
                }
            }
            // Everything the peer shows, the sender has in its history.
            for e in peer.shown.iter().filter(|e| !e.outgoing) {
                if !me.shown.iter().any(|s| s.outgoing && s.text == e.text) {
                    return fail("phantom", format!("{:?} shows a text missing from {who:?}'s history: {}", who.other(), short(&e.text)));
                }
            }
        }
        Ok(())
    }
}

/// Removes what a run wrote to disk, also after a failure or a panic.
impl Drop for World {
    fn drop(&mut self) {
        if let Some(h) = self.relay.handle.take() {
            h.stop();
        }
        for p in &mut self.phones {
            drop(p.dev.take());
            if let Some(parent) = PathBuf::from(&p.path).parent() {
                let _ = std::fs::remove_dir_all(parent);
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn short(text: &str) -> String {
    text.chars().take(24).collect()
}

const CHILD_ENV: &str = "ARCIUM_SOAK_CHILD";

/// Longest a child's step may take before it counts as a hang.
const CHILD_DEADLINE: Duration = Duration::from_secs(120);

/// The child of [`World::kill`]: opens one phone's store, runs one step,
/// dies by `abort()` (at a crash point, or after the step). Aimed at
/// `resolve_after_withdrawal`, it also resolves a conflict the app offers,
/// before its round and after it, as [`World::observe`] would: that point
/// lies inside `resolve_session_conflict`, which no round calls.
#[test]
fn soak_child() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return; // Not a child run.
    };
    let dir = PathBuf::from(dir);
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap();
    let s = |n: &str| String::from_utf8(read(n)).unwrap();
    let device = Device::reopen(&s("path"), s("byte").parse().unwrap(), &s("relay"));
    let now: u64 = s("now").parse().unwrap();
    set_clock(&device, now);
    if dir.join("app_id").exists() {
        if device.net.chat_send(read("peer"), read("app_id"), s("text")).is_ok() {
            std::fs::write(dir.join("ok"), b"").unwrap();
        }
    } else {
        let at_resolve = std::env::var("ARCIUM_NET_CRASH_AT").as_deref() == Ok("resolve_after_withdrawal");
        let resolve = || {
            let offered = device
                .net
                .conversation(read("peer"))
                .is_ok_and(|c| c.session == (ChatSessionState::Conflict { can_resolve: true }));
            if offered {
                std::fs::write(dir.join("resolving"), b"").unwrap();
                if let Err(e) = device.net.resolve_session_conflict(read("peer")) {
                    if !dir.join("resolve_error").exists() {
                        std::fs::write(dir.join("resolve_error"), e.to_string()).unwrap();
                    }
                }
            }
        };
        // A conflict the app offers now is resolved at once, as the user
        // would; one the round leaves, right after it.
        if at_resolve {
            resolve();
        }
        device.net.sync_conversations();
        if at_resolve {
            resolve();
        }
    }
    // The crash point was not reached: the parent counts it as missed.
    std::fs::write(dir.join("after"), b"").unwrap();
    std::process::abort();
}

// ── Running and shrinking ───────────────────────────────────────────────────

/// What one run exercised: counters, and the distinct error lines its
/// rounds reported under faults.
#[derive(Default)]
pub(super) struct Tally {
    pub stats: BTreeMap<String, u64>,
    pub errors: BTreeMap<String, u32>,
}

impl Tally {
    fn add(&mut self, other: Tally) {
        for (k, v) in other.stats {
            *self.stats.entry(k).or_default() += v;
        }
        for (k, v) in other.errors {
            *self.errors.entry(k).or_default() += v;
        }
    }
}

/// Runs `events` (the scenario of `seed`, or part of it); a panic is a
/// failure too.
pub(super) fn run(seed: u64, shape: Shape, events: &[Ev]) -> Result<(), Fail> {
    run_tally(seed, shape, events).0
}

fn run_tally(seed: u64, shape: Shape, events: &[Ev]) -> (Result<(), Fail>, Tally) {
    let mut tally = Tally::default();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut w = World::new(seed, shape)?;
        let trace = std::env::var("SOAK_TRACE").is_ok();
        let t0 = Instant::now();
        let mut r = Ok(());
        for (i, ev) in events.iter().enumerate() {
            let t = Instant::now();
            r = w.step(*ev).map_err(|mut f| {
                f.detail = format!("at event {i} {ev:?}: {}", f.detail);
                f
            });
            if trace {
                eprintln!("{i:4} {:6} ms {ev:?}", t.elapsed().as_millis());
            }
            if r.is_err() {
                break;
            }
        }
        let t1 = Instant::now();
        if r.is_ok() {
            r = w.calm_and_check();
        }
        if trace {
            eprintln!("events {} ms, calm {} ms", (t1 - t0).as_millis(), t1.elapsed().as_millis());
            for l in &w.log {
                eprintln!("log: {l}");
            }
        }
        tally.stats = std::mem::take(&mut w.stats);
        tally.errors = std::mem::take(&mut w.errors);
        r
    }));
    let result = match result {
        Ok(r) => r,
        Err(payload) => {
            // With `watch_panics` installed, its record carries the location.
            let msg = LAST_PANIC.with(|p| p.borrow_mut().take()).unwrap_or_else(|| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default()
            });
            fail("panic", msg)
        }
    };
    (result, tally)
}

/// The shortest sub-list of `events` found that still fails with `kind`
/// (delta debugging: drop chunks, halving their size, then single events),
/// as indices into `events`.
pub(super) fn shrink(seed: u64, shape: Shape, events: &[Ev], kind: &str, budget: Duration) -> Vec<usize> {
    let start = Instant::now();
    let mut keep: Vec<usize> = (0..events.len()).collect();
    let fails = |idx: &[usize]| -> bool {
        let evs: Vec<Ev> = idx.iter().map(|&i| events[i]).collect();
        matches!(run(seed, shape, &evs), Err(f) if f.kind == kind)
    };
    let mut chunk = keep.len() / 2;
    while chunk >= 1 && start.elapsed() < budget {
        let mut i = 0;
        let mut progressed = false;
        while i < keep.len() && start.elapsed() < budget {
            let end = (i + chunk).min(keep.len());
            let candidate: Vec<usize> = keep[..i].iter().chain(&keep[end..]).copied().collect();
            if fails(&candidate) {
                keep = candidate;
                progressed = true;
            } else {
                i += chunk;
            }
        }
        if !progressed {
            chunk /= 2;
        }
    }
    keep
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

/// The index of crash point `name` in [`POINTS`].
fn point(name: &str) -> u8 {
    POINTS.iter().position(|p| *p == name).expect("crash point") as u8
}

/// Short scenarios that each aim at one place a random seed reaches only
/// now and then: a death at a crash point of a round or of a send, a lost
/// or repeated envelope, a relay that loses everything, a week on the clock
/// (a rekey). Each runs on a session made in calm.
fn aimed() -> Vec<(&'static str, Vec<Ev>)> {
    use Ev::*;
    use Who::*;
    let day = 24 * 60;
    vec![
        ("death after a text is recorded, before it is read", vec![Send(B, 10), Round(B), Kill(A, point("chat_after_record"))]),
        ("death after a text is accepted", vec![Send(A, 10), Round(A), Kill(B, point("after_accept"))]),
        ("death after a text is settled", vec![Send(A, 10), Round(A), Kill(B, point("after_settle"))]),
        ("death after a receipt is sent", vec![Send(A, 10), Round(A), Kill(B, point("receipt_published"))]),
        ("death after a receipt is applied", vec![Send(A, 10), Round(A), Round(B), Kill(A, point("receipt_applied"))]),
        ("death in a send, after the entry is queued", vec![KillSend(A, point("chat_after_queue"), 10), Round(A), Round(B)]),
        ("death in a send, after the outbox commit", vec![KillSend(A, point("chat_after_outbox"), 10), Round(A), Round(B)]),
        ("a lost text and a repeated one", vec![Send(A, 10), Round(A), Lose(B, 0), Round(A), Replay(B, 0), Round(B), Replay(A, 0), Round(A)]),
        ("a held text handed back after the next", vec![Send(A, 10), Round(A), Hold(B, 0), Send(A, 10), Round(A), Release(B, 0), Round(B)]),
        ("a relay that loses everything", vec![Send(A, 10), Round(A), RelayWipe, Round(B), Round(A), Round(B)]),
        ("a week on the clock: a rekey", vec![Clock(A, 8 * day), Clock(B, 8 * day), Round(A), Round(B), Round(A), Send(B, 10), Round(B), Round(A)]),
        ("a clock a month back, and a restart", vec![Clock(B, -30 * day), Send(B, 10), Restart(B), Round(B), Round(A)]),
    ]
}

/// On every `cargo test`, in about 20 s of an idle debug build: two seeds with
/// faults at the highest level (seed 1 starts cold, seed 3 has no room for
/// answers), then the aimed scenarios.
#[test]
fn soak_quick() {
    for seed in [1u64, 3] {
        let shape = shape(seed, 60);
        let events = generate(seed, shape);
        if let Err(f) = run(seed, shape, &events) {
            panic!("soak seed {seed} ({shape:?}) failed: {}: {}", f.kind, f.detail);
        }
    }
    for (name, events) in aimed() {
        let shape = Shape {
            steps: events.len(),
            cold: false,
            level: 1,
            strict: true,
        };
        let (r, tally) = run_tally(0, shape, &events);
        if let Err(f) = r {
            panic!("aimed scenario \"{name}\" failed: {}: {}", f.kind, f.detail);
        }
        // A death must land where it is aimed: a crash point renamed or
        // moved in the program would otherwise turn it into a restart.
        for ev in &events {
            if let Ev::Kill(_, i) | Ev::KillSend(_, i, _) = ev {
                let point = POINTS[*i as usize % POINTS.len()];
                let hit = tally.stats.get(&format!("kill hit {point}")).copied().unwrap_or(0);
                assert!(hit > 0, "aimed scenario \"{name}\": the death at {point} was not reached");
            }
        }
    }
}

/// The [`dead_end`] alone: the deaths aimed at the withdrawal notice's
/// three points are all reached, `withdrawn_after_retire` included (D-441),
/// and the scenario passes the checks of its calm end
/// ([`World::calm_and_check`]).
#[test]
fn soak_dead_end_reaches_the_notices_crash_points() {
    let events = dead_end();
    let shape = Shape {
        steps: events.len(),
        cold: false,
        level: 1,
        strict: false,
    };
    let (r, tally) = run_tally(0, shape, &events);
    if let Err(f) = r {
        panic!("the dead end failed: {}: {}", f.kind, f.detail);
    }
    for point in ["resolve_after_withdrawal", "withdrawal_after_send", "withdrawn_after_retire"] {
        let hit = tally.stats.get(&format!("kill hit {point}")).copied().unwrap_or(0);
        assert!(hit > 0, "the death at {point} was not reached: {:?}", tally.stats);
    }
}

/// The room for answers to one contact (tracker R-97) runs out and comes
/// back by the scenario's clock: A writes one text at a time, each draws a
/// receipt of its own from B, until B has no room for one more. The last
/// text then waits for its receipt, and the calm, minutes of the phones'
/// clocks and moments of the real one, must bring it. Fails when the room
/// does not grow in the scenario, be it that the program never refills it
/// or that this file leaves its clock behind.
#[test]
fn soak_room_for_answers_comes_back_in_the_calm() {
    let shape = Shape {
        steps: 0,
        cold: false,
        level: 1,
        strict: true,
    };
    let mut w = World::new(0, shape).unwrap_or_else(|f| panic!("{}: {}", f.kind, f.detail));
    let mut texts = 0;
    loop {
        assert!(texts < 60, "{texts} texts, a receipt each, did not use up the room");
        for ev in [Ev::Send(Who::A, 10), Ev::Round(Who::A), Ev::Round(Who::B), Ev::Round(Who::A)] {
            w.step(ev).unwrap_or_else(|f| panic!("text {texts}, {ev:?}: {}: {}", f.kind, f.detail));
        }
        texts += 1;
        if w.phones[0].shown.last().unwrap().state != S::Delivered {
            break;
        }
    }
    // Since B's round only A's last one passed: 7 s, about 170 bytes.
    let left = w.phones[1].dev().net.answer_room(w.contact(Who::B));
    assert!(left < receipt_charge() + 256, "the receipt waits for something else: {left} bytes of room left");
    w.calm_and_check().unwrap_or_else(|f| panic!("after {texts} texts: {}: {}", f.kind, f.detail));
}

/// Panics on threads other than the scenario's own (the relay's, the
/// proxy's), recorded by [`watch_panics`]: `catch_unwind` sees only its own
/// thread's.
static OFF_THREAD: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Installs a panic hook that records the panics of every thread whose
/// name does not start with `ours` (a panic there is caught and reported
/// as a failure of its scenario) and prints nothing; returns the hook it
/// replaced, to put back.
fn watch_panics(ours: &'static str) -> Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send + 'static> {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("unnamed");
        if name.starts_with(ours) {
            // Caught by the scenario's `catch_unwind`, which reports it with
            // this location.
            LAST_PANIC.with(|p| *p.borrow_mut() = Some(info.to_string()));
        } else {
            OFF_THREAD
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!("{name}: {info}"));
        }
    }));
    previous
}

thread_local! {
    /// The last panic of this thread, with its location, as the hook saw it.
    static LAST_PANIC: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn off_thread_panics() -> Vec<String> {
    std::mem::take(&mut *OFF_THREAD.lock().unwrap_or_else(|e| e.into_inner()))
}

/// One seed, or part of it (`SOAK_KEEP`: the indices of the events kept).
#[test]
#[ignore = "run on demand with SOAK_SEED (and SOAK_KEEP)"]
fn soak_one() {
    let Some(seed) = env_u64("SOAK_SEED") else {
        panic!("set SOAK_SEED to the seed to run");
    };
    let steps = env_u64("SOAK_STEPS").unwrap_or(400) as usize;
    let shape = shape(seed, steps);
    let all = generate(seed, shape);
    let events: Vec<Ev> = match std::env::var("SOAK_KEEP") {
        Ok(keep) => keep.split(',').map(|i| all[i.trim().parse::<usize>().unwrap()]).collect(),
        Err(_) => all,
    };
    for (i, e) in events.iter().enumerate() {
        println!("{i:4} {e:?}");
    }
    let previous = watch_panics(std::thread::current().name().unwrap_or("").to_string().leak());
    let (r, tally) = run_tally(seed, shape, &events);
    std::panic::set_hook(previous);
    for (k, v) in &tally.stats {
        println!("stat {k}: {v}");
    }
    for (k, v) in &tally.errors {
        println!("round error x{v}: {k}");
    }
    let off = off_thread_panics();
    for p in &off {
        println!("panic off the scenario's thread: {p}");
    }
    match r {
        Ok(()) if off.is_empty() => println!("seed {seed}: passed"),
        Ok(()) => panic!("seed {seed}: {} panics off the scenario's thread", off.len()),
        Err(f) => panic!("seed {seed} failed: {}: {}", f.kind, f.detail),
    }
}

/// Seeds from `SOAK_FROM` (default 1000) on, on `SOAK_THREADS` threads, for
/// `SOAK_MINUTES`; each failure is shrunk and reported with its seed. A
/// scenario still running after `SOAK_SLOW_SECONDS` (default 300) is
/// reported as slow, and one still running when the others are done as a
/// hang, with its seed.
#[test]
#[ignore = "hours long: run on demand with SOAK_MINUTES, best in release"]
fn soak_long() {
    let minutes = env_u64("SOAK_MINUTES").unwrap_or(10);
    let threads = env_u64("SOAK_THREADS").unwrap_or(4);
    let steps = env_u64("SOAK_STEPS").unwrap_or(400) as usize;
    let from = env_u64("SOAK_FROM").unwrap_or(1000);
    let stride = env_u64("SOAK_STRIDE").unwrap_or(1);
    let shrink_minutes = env_u64("SOAK_SHRINK_MINUTES").unwrap_or(10);
    let slow = Duration::from_secs(env_u64("SOAK_SLOW_SECONDS").unwrap_or(300));
    let deadline = Instant::now() + Duration::from_secs(minutes * 60);
    let next = Arc::new(Mutex::new(from));
    let results = Arc::new(Mutex::new(Vec::<(u64, Shape, Fail, Option<Vec<usize>>)>::new()));
    let total = Arc::new(Mutex::new(Tally::default()));
    let done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // What each worker runs now: (seed, since when, shrinking).
    let current = Arc::new(Mutex::new(vec![None::<(u64, Instant, bool)>; threads as usize]));
    // Failing runs are reported by their seed; only other threads' panics
    // are recorded (and reported below).
    let previous = watch_panics("soak-worker-");
    let workers: Vec<_> = (0..threads as usize)
        .map(|n| {
            let (next, results, done, total, current) =
                (next.clone(), results.clone(), done.clone(), total.clone(), current.clone());
            std::thread::Builder::new()
                .name(format!("soak-worker-{n}"))
                .spawn(move || {
                    let mut kinds_shrunk = HashSet::new();
                    while Instant::now() < deadline {
                        let seed = {
                            let mut n = next.lock().unwrap();
                            let s = *n;
                            *n += stride;
                            s
                        };
                        let shape = shape(seed, steps);
                        let events = generate(seed, shape);
                        current.lock().unwrap()[n] = Some((seed, Instant::now(), false));
                        let (r, tally) = run_tally(seed, shape, &events);
                        total.lock().unwrap().add(tally);
                        done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if let Err(f) = r {
                            eprintln!("SOAK FAIL seed {seed} {shape:?}: {}: {}", f.kind, f.detail);
                            // Recorded before the shrink, which may itself hang.
                            results.lock().unwrap().push((seed, shape, f.clone(), None));
                            // Shrink the first failure of each kind on this thread.
                            current.lock().unwrap()[n] = Some((seed, Instant::now(), true));
                            let kept = kinds_shrunk.insert(f.kind.clone()).then(|| {
                                shrink(seed, shape, &events, &f.kind, Duration::from_secs(shrink_minutes * 60))
                            });
                            if let Some(k) = &kept {
                                let list: Vec<String> = k.iter().map(|i| i.to_string()).collect();
                                eprintln!(
                                    "SOAK SHRUNK seed {seed} kind {}: {} of {} events: SOAK_KEEP={}",
                                    f.kind,
                                    k.len(),
                                    events.len(),
                                    list.join(",")
                                );
                            }
                            if let Some(entry) = results.lock().unwrap().iter_mut().rev().find(|e| e.0 == seed) {
                                entry.3 = kept;
                            }
                        }
                        current.lock().unwrap()[n] = None;
                    }
                })
                .unwrap()
        })
        .collect();
    let started = Instant::now();
    let report_slow = |label: &str| -> Vec<u64> {
        let mut stuck = Vec::new();
        for (n, c) in current.lock().unwrap().iter().enumerate() {
            if let Some((seed, since, shrinking)) = c {
                if !shrinking && since.elapsed() > slow {
                    eprintln!("SOAK {label} worker {n} seed {seed} running for {} s", since.elapsed().as_secs());
                    stuck.push(*seed);
                }
            }
        }
        stuck
    };
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(60).min(deadline.saturating_duration_since(Instant::now())));
        eprintln!(
            "SOAK PROGRESS {} scenarios in {} s, {} failures",
            done.load(std::sync::atomic::Ordering::SeqCst),
            started.elapsed().as_secs(),
            results.lock().unwrap().len()
        );
        report_slow("SLOW");
    }
    // The last runs and their shrinking finish; a worker that does not is
    // a hang, reported by its seed and left behind.
    let grace = Instant::now() + slow + Duration::from_secs(shrink_minutes * 60);
    while workers.iter().any(|w| !w.is_finished()) && Instant::now() < grace {
        std::thread::sleep(Duration::from_secs(1));
    }
    // Every worker still running is a hang, shrinking or not.
    let hung: Vec<u64> = workers
        .iter()
        .zip(current.lock().unwrap().iter())
        .filter(|(w, _)| !w.is_finished())
        .map(|(_, c)| c.map_or(0, |(seed, _, _)| seed))
        .collect();
    for seed in &hung {
        eprintln!("SOAK HANG seed {seed}");
    }
    for w in workers.into_iter().filter(|w| w.is_finished()) {
        w.join().expect("a worker panicked outside its scenario");
    }
    std::panic::set_hook(previous);
    let off = off_thread_panics();
    let results = results.lock().unwrap();
    eprintln!(
        "SOAK DONE {} scenarios ({} steps each) in {} s; {} failed, {} hung, {} panics off the scenarios' threads",
        done.load(std::sync::atomic::Ordering::SeqCst),
        steps,
        started.elapsed().as_secs(),
        results.len(),
        hung.len(),
        off.len()
    );
    let total = total.lock().unwrap();
    for (k, v) in &total.stats {
        eprintln!("  stat {k}: {v}");
    }
    for (k, v) in &total.errors {
        eprintln!("  round error x{v}: {k}");
    }
    for (seed, shape, f, kept) in results.iter() {
        eprintln!("  seed {seed} {shape:?}: {}: {} (shrunk: {kept:?})", f.kind, f.detail);
    }
    for p in off.iter().take(20) {
        eprintln!("  panic off the scenarios' threads: {p}");
    }
    assert!(
        results.is_empty() && hung.is_empty() && off.is_empty(),
        "{} scenarios failed, {} hung, {} panics off the scenarios' threads",
        results.len(),
        hung.len(),
        off.len()
    );
}
