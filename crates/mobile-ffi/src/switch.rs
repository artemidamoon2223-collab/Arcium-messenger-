//! The start-up gate and the one-time switch to version 3
//! (docs/PQ-REKEY-V3-DESIGN.md, section 10; owner's decision Р69 а), as
//! version 2 was introduced (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 7).
//!
//! A version-3 build speaks only version 3, and a session never changes
//! version, so every session an earlier build stored is retired once,
//! before this build sends or receives anything. A session record of this
//! build names its version (`core_protocol::checkpoint`), and one an earlier
//! build wrote is refused when read; the switch is what removes those, with
//! everything that existed for them. It runs at start-up, when the core is
//! made (`ArciumCore::new`), before the core accepts any call that syncs,
//! sends or receives; until its marker ([`SWITCH_MARKER_KEY`]) exists,
//! every such call runs it again first and fails while it fails
//! ([`ArciumCore::require_switched`]). Adding a contact is held back too:
//! the switch decides, for each contact it finds, which device starts the
//! first session (step 2), and a contact added to a store not yet switched
//! would be taken for one of the earlier version. Reading the identity and
//! the pinned cards, and creating the identity, are not held back. On a
//! new, empty store the switch only writes its marker.
//!
//! The same switch serves a store a version-2 build wrote (which holds the
//! marker of that build's own switch, [`SWITCH_V2_MARKER_KEY`]) and one a
//! version-1 build wrote and no version-2 build ever opened: what it deletes
//! and keeps does not depend on which.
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
//!    decision Р71 а, as Р57 а for version 2): their send-id records read
//!    abandoned, so `send_text` and `chat_send` never encrypt them again
//!    and the history shows them `NotDelivered` (its next refresh reads the
//!    abandonment); the user sends them again with "Send again".
//!    `Messenger::retire_for_switch`, with this crate's namespaces and the
//!    chat records' writes in the same transaction.
//! 2. Each contact's chat record loses every session flag and its note, and
//!    gets the flag that decides which device starts the first session
//!    after the switch: the one with the greater identity key (owner's
//!    decision Р72 а, as Р58 а; `chat::switch_meta_writes`). The wait it
//!    gives the device with the smaller key expires a day after that device
//!    first sees the contact updated (owner's decision Р73 а, as Р63 б and
//!    Р64 б; `chat::switch_seen_key`), so a contact the other device pins
//!    only after its own switch is not waited for forever. A sighting the
//!    version-2 switch's wait left is deleted with the rest of step 1: it
//!    says when the contact was seen at version 2.
//! 3. Last, the marker is written.
//!
//! The prekey record is deleted in step 1 and the first round's maintenance
//! makes a new one, with a fresh signed prekey, PQ prekey and one-time
//! prekey and no previous pair, before anything is published
//! (`ArciumCore::maintain_prekeys`): the old signature covers an object of
//! the earlier version, and nothing fetched from a bundle of that version
//! can be answered any more. The counts of failed first messages go with
//! it: they name its pairs. Queued refusals and every other in-memory state
//! of the network layer need nothing: the gate keeps any round from running
//! before the marker, so there are none.
//!
//! What it costs is what the version-2 switch cost: texts in flight at the
//! update are lost (shown `NotDelivered`), messages of a contact not yet
//! fetched cannot be read, both devices must update before they can talk,
//! and each contact's chat starts a new session once.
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

/// The marker of a store switched to version 3. Written last, in its own
/// transaction; never deleted.
pub(crate) const SWITCH_MARKER_KEY: &str = "switch/v3";

/// The marker a version-2 build wrote when it switched its store to
/// version 2. This build neither reads nor writes it: a store that holds it
/// and not [`SWITCH_MARKER_KEY`] is switched like any other.
pub(crate) const SWITCH_V2_MARKER_KEY: &str = "switch/v2";

/// What the switch does with the records of a namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fate {
    /// Every record stays as it is.
    Kept,
    /// Every record stays; some are rewritten (said where).
    Rewritten,
    /// Every record is deleted.
    Deleted,
    /// Written only by this build: a store an earlier build wrote holds
    /// none.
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
    // The prekey record (a version-1 build's V2 or V3, or a version-2
    // build's V4, signed over a version-2 object); the first round makes a
    // new one under the same key.
    (PREKEYS_KEY, Fate::Deleted),
    // The mark of option B's one-time-prekey replacement. Kept: once the
    // record is gone it only marks that nothing is left to replace
    // (`ArciumCore::replace_prekey_once`).
    (PREKEY_RENEWED_KEY, Fate::Kept),
    // What a version-2 build wrote for its own sessions and its own switch.
    // The sighting of a contact it waited for after its switch
    // (`chat::switch_seen_key`): it says when the contact was seen at
    // version 2, and the wait this switch sets starts from a new one. The
    // counts of failed first messages (`failed_first`): they name pairs of
    // the prekey record deleted above.
    (network::chat::SWITCH_SEEN_NAMESPACE, Fate::Deleted),
    (failed_first::FAILED_FIRST_NAMESPACE, Fate::Deleted),
    // The time of the last early rotation (`failed_first`): the limit it
    // sets on the next one holds across the switch.
    (failed_first::EARLY_ROTATION_KEY, Fate::Kept),
    // The marker of the version-2 build's own switch: nothing reads it.
    (SWITCH_V2_MARKER_KEY, Fate::Kept),
    // This switch's marker.
    (SWITCH_MARKER_KEY, Fate::New),
    // The per-contact version floor (`version_floor`): written only by a
    // build that knows two versions, never read or written by the switch.
    // New in the sense of this table: the version-2 build carried the code
    // but, knowing one version only, wrote no such record.
    (crate::version_floor::VERSION_FLOOR_NAMESPACE, Fate::New),
    // The withdrawal owed to a contact after a conflict resolution (D1,
    // `chat::withdrawal_key`): written only by a build with D1, after the
    // switch.
    (network::chat::WITHDRAWAL_NAMESPACE, Fate::New),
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
    /// Opens the gate: `Ok` once the store has been switched to version 3,
    /// running the switch first if it has not (in this process or another
    /// on the same file). Every call that syncs, sends or receives calls
    /// this before anything else, and fails with the switch's error while
    /// it fails; nothing is read from or written to a session before.
    pub(crate) fn require_switched(&self) -> Result<(), CoreError> {
        if self.switched.load(Ordering::Acquire) {
            return Ok(());
        }
        self.switch_to_v3()?;
        self.switched.store(true, Ordering::Release);
        Ok(())
    }

    /// The switch itself (see the module). Holds the store and the
    /// messenger for its whole run, so a second call on this core waits and
    /// then finds the marker.
    fn switch_to_v3(&self) -> Result<(), CoreError> {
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
            let read = store.get(&key);
            #[cfg(test)]
            let read = switch_hooks::card_read(read);
            // Who starts the first session is decided for every contact
            // here, once (Р72 а): a fault of the store ends the switch
            // before it changes anything, and the next start runs it again.
            // A card that is gone (deleted since the listing), damaged
            // beyond decryption, or that does not decode names no contact
            // this build can write to; it gets no role, and nothing waits
            // for it.
            let bytes = match read {
                Ok(bytes) => bytes,
                Err(StorageError::NotFound | StorageError::Decryption) => continue,
                Err(e) => return Err(e.into()),
            };
            let Ok(card) = Card::decode(&bytes) else {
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
        tx.commit()?;
        Ok(())
    }

    /// The identity, read through `store` (held by the caller).
    fn require_identity_in(&self, store: &EncryptedStore) -> Result<Arc<Identity>, CoreError> {
        identity_from_record(store.get(IDENTITY_KEY))?.ok_or_else(|| CoreError::InvalidKey {
            msg: "no identity saved — call save_identity first".into(),
        })
    }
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
/// marker, as a process death there would; and an action of another
/// process between the read of the marker and the retirement.
#[cfg(test)]
pub(crate) mod switch_hooks {
    use std::cell::{Cell, RefCell};

    type Hook = Box<dyn FnOnce()>;

    thread_local! {
        static FAILING: Cell<bool> = const { Cell::new(false) };
        static STOP_BEFORE_MARKER: Cell<bool> = const { Cell::new(false) };
        static BEFORE_RETIREMENT: RefCell<Option<Hook>> = RefCell::new(None);
        static FAIL_CARD_READ: Cell<bool> = const { Cell::new(false) };
    }

    /// The next read of a contact card in a switch fails, once, as a fault
    /// of the store would (not a damaged record).
    pub(crate) fn fail_next_card_read() {
        FAIL_CARD_READ.with(|f| f.set(true));
    }

    pub(super) fn card_read(
        read: Result<Vec<u8>, core_storage::StorageError>,
    ) -> Result<Vec<u8>, core_storage::StorageError> {
        if FAIL_CARD_READ.with(|f| f.replace(false)) {
            return Err(core_storage::StorageError::TransactionStateInvalid("test: a card read fails"));
        }
        read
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
