//! The start-up gate and the one-time switch to version 2 of the first
//! contact (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 7).
//!
//! A stored session does not say which version of the first contact made it
//! (the session format did not change), so a store a version-1 build wrote
//! could be read without complaint. The switch separates the two: it runs
//! at start-up, when the core is made (`ArciumCore::new`), before the core
//! accepts any call that syncs, sends or receives; until its marker
//! ([`SWITCH_MARKER_KEY`]) exists, every such call runs it again first and
//! fails while it fails ([`ArciumCore::require_switched`]). Adding a
//! contact is held back too: the switch decides, for each contact it finds,
//! which device starts the first session (step 2), and a contact added to a
//! store not yet switched would be taken for one of version 1. Reading the
//! identity and the pinned cards, and creating the identity, are not held
//! back. On a new, empty store the switch only writes its marker.
//!
//! After it, a contact has its pinned card and the records that describe
//! messages, not sessions, and nothing else. [`STORE_NAMESPACES`] names
//! every namespace of the store and what the switch does with it; a test
//! fails for a store that holds a record in a namespace it does not name
//! (`tests::switch`). Its steps:
//!
//! 1. Every session, every handshake record and every record that exists
//!    for a session is deleted, and the texts this device committed that
//!    nobody acknowledged are given up as a reset gives them up (owner's
//!    decision Р57 а): their send-id records read abandoned, so `send_text`
//!    and `chat_send` never encrypt them again and the history shows them
//!    `NotDelivered` (its next refresh reads the abandonment); the user
//!    sends them again with "Send again". `Messenger::retire_for_switch`,
//!    with this crate's namespaces and the chat records' writes in the same
//!    transaction.
//! 2. Each contact's chat record loses every session flag and its note, and
//!    gets the flag that decides which device starts the first session
//!    after the switch (owner's decision Р58 а; `chat::switch_meta_writes`).
//!    The wait it gives the device with the smaller key expires a day after
//!    the switch (owner's decision Р63 б), so a contact the other device
//!    pins only after its own switch is not waited for forever.
//! 3. Last, the marker is written, with the time of the switch
//!    ([`SWITCH_TIME_KEY`]) in the same transaction.
//!
//! The prekey record is deleted in step 1 and the first round's maintenance
//! makes a new one, with a fresh signed prekey, PQ prekey and one-time
//! prekey and no previous pair, before anything is published
//! (`ArciumCore::maintain_prekeys`): the old signature covers a version-1
//! object, and nothing fetched from a version-1 bundle can be answered any
//! more. Queued refusals and every other in-memory state of the network
//! layer need nothing: the gate keeps any round from running before the
//! marker, so there are none.
//!
//! Every step is safe to repeat: a crash before the marker leaves the gate
//! closed, and the next start runs the switch again; it finds nothing left
//! to delete and writes the same chat records. A store transaction cannot
//! list keys, so the records are listed first; inside the transaction the
//! pending outgoing messages and the chat records are read again (a chat
//! record changed meanwhile fails the transaction, which the next call
//! repeats), and after it the namespaces are listed again. Each of its
//! transactions requires the marker absent, so when another process on the
//! same file completes the switch meanwhile, nothing it writes after its
//! marker is deleted here, and this switch ends finding the marker.

use super::*;
use core_protocol::messaging::SWITCH_DELETED_NAMESPACES;

/// The marker of a store switched to version 2. Written last, in its own
/// transaction; never deleted.
pub(crate) const SWITCH_MARKER_KEY: &str = "switch/v2";

/// When this device switched to version 2: 8 bytes, big-endian Unix
/// seconds of its own clock, written in the marker's transaction. Read by
/// the expiry of the wait the switch leaves (`network::chat`,
/// `FLAG_SWITCH_WAIT`, owner's decision Р63 б). Its own key, not a value of
/// the marker's record (whose format stays as it is), and one that neither
/// starts with another key of [`STORE_NAMESPACES`] nor is the start of one.
pub(crate) const SWITCH_TIME_KEY: &str = "switch-time/v2";

/// What the switch does with the records of a namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fate {
    /// Every record stays as it is.
    Kept,
    /// Every record stays; some are rewritten (said where).
    Rewritten,
    /// Every record is deleted.
    Deleted,
    /// Written only by version 2: a version-1 store holds none.
    New,
}

/// Every namespace of the store (a key's namespace is everything up to and
/// including its first `:`, or the whole key if it has none: `core-storage`
/// lists keys by it), with what the switch does with its records. The
/// per-contact namespaces of the chat history (`chat-e.v1.<contact hex>:`)
/// are named by their common start, `chat-e.v1.`.
pub(crate) const STORE_NAMESPACES: &[(&str, Fate)] = &[
    // This device's identity.
    ("identity/v1", Fate::Kept),
    // Pinned contact cards.
    ("contact:", Fate::Kept),
    // Per contact: name, history counters, flags and note. Every session
    // flag and the note are cleared, and the flag of who starts the first
    // session is set (`chat::switch_meta_writes`).
    ("chat-meta:", Fate::Rewritten),
    // The chat history: entries, the open-entry record, and the indexes by
    // app id (`chat-o:`, `chat-r:`) and by message id (`chat-i:`).
    ("chat-e.v1.", Fate::Kept),
    ("chat-open:", Fate::Kept),
    ("chat-o:", Fate::Kept),
    ("chat-r:", Fate::Kept),
    ("chat-i:", Fate::Kept),
    // `core-protocol` messaging: messages received and not yet taken into
    // the history, marks of messages seen, and send-id records (those of
    // the texts given up rewritten as abandoned).
    ("inbox:", Fate::Kept),
    ("seen:", Fate::Kept),
    ("sendid:", Fate::Rewritten),
    // `core-protocol` messaging: sessions, their handles, this device's
    // handshakes, provisional and "beside" handshakes, and the committed
    // outgoing messages (ciphertexts of the retired sessions).
    ("session:", Fate::Deleted),
    ("handle:", Fate::Deleted),
    ("hsout:", Fate::Deleted),
    ("hsin:", Fate::Deleted),
    ("outbox:", Fate::Deleted),
    // The handshake each responder session came from.
    ("hsacc:", Fate::Deleted),
    // Far-skip waits: they name chains of sessions that no longer exist.
    ("farwait:", Fate::Deleted),
    // The prekey record (a version-1 build's V2 or V3); the first round
    // makes a V4 one under the same key.
    (PREKEYS_KEY, Fate::Deleted),
    // The mark of option B's one-time-prekey replacement. Kept: once the
    // record is gone it only marks that nothing is left to replace
    // (`ArciumCore::replace_prekey_once`).
    (PREKEY_RENEWED_KEY, Fate::Kept),
    // Version 2 only: the switch's marker and its time, the counts of
    // failed first messages, and the time of the last early rotation
    // (`failed_first`).
    (SWITCH_MARKER_KEY, Fate::New),
    (SWITCH_TIME_KEY, Fate::New),
    (failed_first::FAILED_FIRST_NAMESPACE, Fate::New),
    (failed_first::EARLY_ROTATION_KEY, Fate::New),
];

/// The namespaces the switch deletes besides the messaging records'
/// (`core_protocol::messaging::SWITCH_DELETED_NAMESPACES`, which
/// `retire_for_switch` deletes itself): those [`STORE_NAMESPACES`] marks
/// [`Fate::Deleted`].
fn deleted_here() -> Vec<&'static str> {
    STORE_NAMESPACES
        .iter()
        .filter(|(ns, fate)| *fate == Fate::Deleted && !SWITCH_DELETED_NAMESPACES.contains(ns))
        .map(|(ns, _)| *ns)
        .collect()
}

impl ArciumCore {
    /// Opens the gate: `Ok` once the store has been switched to version 2,
    /// running the switch first if it has not (in this process or another
    /// on the same file). Every call that syncs, sends or receives calls
    /// this before anything else, and fails with the switch's error while
    /// it fails; nothing is read from or written to a session before.
    pub(crate) fn require_switched(&self) -> Result<(), CoreError> {
        if self.switched.load(Ordering::Acquire) {
            return Ok(());
        }
        self.switch_to_v2()?;
        self.switched.store(true, Ordering::Release);
        Ok(())
    }

    /// The switch itself (see the module). Holds the store and the
    /// messenger for its whole run, so a second call on this core waits and
    /// then finds the marker.
    fn switch_to_v2(&self) -> Result<(), CoreError> {
        let poisoned = |_| CoreError::Storage {
            msg: "mutex poisoned".into(),
        };
        let mut store = self.store.lock().map_err(poisoned)?;
        let mut messenger = self.messenger.lock().map_err(|_| CoreError::Storage {
            msg: "mutex poisoned".into(),
        })?;
        if marker_present(store.get(SWITCH_MARKER_KEY))? {
            return Ok(());
        }
        #[cfg(test)]
        if switch_hooks::failing() {
            return Err(CoreError::Storage {
                msg: "test: the switch fails".into(),
            });
        }

        // Steps 1 and 2.
        let mut peers = Vec::new();
        for key in store.list_keys_with_prefix("contact:")? {
            let Ok(card) = store.get(&key).map_err(CoreError::from).and_then(|b| Card::decode(&b)) else {
                continue;
            };
            peers.push(card.dh_pk);
        }
        let chat = if peers.is_empty() {
            Vec::new()
        } else {
            let our = PublicKey::from(&self.require_identity_in(&store)?.dh_key).to_bytes();
            network::chat::switch_meta_writes(&store, &our, &peers)?
        };
        #[cfg(test)]
        switch_hooks::before_retirement();
        // Each transaction of the retirement requires the marker absent:
        // another instance on this file (another process) may have completed
        // the switch since it was read above, and then started writing
        // sessions, which must not be deleted here.
        if let Err(e) = messenger.retire_for_switch(&mut store, &deleted_here(), &chat, SWITCH_MARKER_KEY) {
            return match marker_present(store.get(SWITCH_MARKER_KEY))? {
                true => Ok(()),
                false => Err(CoreError::messaging(0, e)),
            };
        }
        #[cfg(test)]
        if switch_hooks::stop_before_marker() {
            return Err(CoreError::Storage {
                msg: "test: stopped before the marker".into(),
            });
        }

        // Step 3, in a transaction of its own.
        let tx = store.transaction()?;
        if marker_present(tx.get(SWITCH_MARKER_KEY))? {
            return Ok(());
        }
        tx.put(SWITCH_MARKER_KEY, &[1])?;
        tx.put(SWITCH_TIME_KEY, &switch_clock().to_be_bytes())?;
        tx.commit()?;
        Ok(())
    }

    /// When this device switched to version 2 ([`SWITCH_TIME_KEY`]), or
    /// `None` when no time is stored or it cannot be read (a store switched
    /// by a build before the time was recorded, or a damaged record): its
    /// readers then take the switch's wait as over.
    pub(crate) fn switched_at(&self) -> Result<Option<u64>, CoreError> {
        let store = self.store.lock().map_err(|_| CoreError::Storage {
            msg: "mutex poisoned".into(),
        })?;
        match store.get(SWITCH_TIME_KEY) {
            Ok(bytes) => Ok(<[u8; 8]>::try_from(bytes.as_slice()).ok().map(u64::from_be_bytes)),
            Err(StorageError::NotFound | StorageError::Decryption) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The identity, read through `store` (held by the caller).
    fn require_identity_in(&self, store: &EncryptedStore) -> Result<Arc<Identity>, CoreError> {
        identity_from_record(store.get(IDENTITY_KEY))?.ok_or_else(|| CoreError::InvalidKey {
            msg: "no identity saved — call save_identity first".into(),
        })
    }
}

/// Unix seconds of this device's clock (0 before 1970), or the time a test
/// set (`switch_hooks::set_clock`).
fn switch_clock() -> u64 {
    #[cfg(test)]
    if let Some(now) = switch_hooks::clock() {
        return now;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Whether a read of the marker found it. A marker that cannot be read
/// counts as written: it is written only after the switch completed, and
/// it must not hold every call back.
fn marker_present(read: Result<Vec<u8>, StorageError>) -> Result<bool, CoreError> {
    match read {
        Ok(_) | Err(StorageError::Decryption) => Ok(true),
        Err(StorageError::NotFound) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Test aids, per thread: a switch that fails before it changes anything,
/// while set; one that stops, once, after its retirement and before its
/// marker, as a process death there would; an action of another process
/// between the read of the marker and the retirement; and the time a switch
/// records.
#[cfg(test)]
pub(crate) mod switch_hooks {
    use std::cell::{Cell, RefCell};

    type Hook = Box<dyn FnOnce()>;

    thread_local! {
        static FAILING: Cell<bool> = const { Cell::new(false) };
        static STOP_BEFORE_MARKER: Cell<bool> = const { Cell::new(false) };
        static BEFORE_RETIREMENT: RefCell<Option<Hook>> = RefCell::new(None);
        static CLOCK: Cell<Option<u64>> = const { Cell::new(None) };
    }

    /// The time the switches on this thread record (`None`: the clock).
    pub(crate) fn set_clock(now: Option<u64>) {
        CLOCK.with(|c| c.set(now));
    }

    pub(super) fn clock() -> Option<u64> {
        CLOCK.with(Cell::get)
    }

    /// Runs `f` once, in the next switch, after it read the marker absent
    /// and before its retirement: as another process on the same file then
    /// would.
    pub(crate) fn set_before_retirement(f: impl FnOnce() + 'static) {
        BEFORE_RETIREMENT.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn before_retirement() {
        if let Some(f) = BEFORE_RETIREMENT.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    pub(crate) fn set_failing(on: bool) {
        FAILING.with(|f| f.set(on));
    }

    pub(super) fn failing() -> bool {
        FAILING.with(Cell::get)
    }

    pub(crate) fn stop_next_before_marker() {
        STOP_BEFORE_MARKER.with(|f| f.set(true));
    }

    pub(super) fn stop_before_marker() -> bool {
        STOP_BEFORE_MARKER.with(|f| f.replace(false))
    }
}
