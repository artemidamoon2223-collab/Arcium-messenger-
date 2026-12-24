//! Staged ratchet transitions with an explicit, conditional commit boundary.
//!
//! The live message path reaches this module through
//! [`crate::messaging::Messenger`], which commits each transition together
//! with its outbox or inbox record ([`DurableSession::commit_with`]).
//!
//! A transition (one encrypt, with or without a rekey offer or answer, or
//! one decrypt) runs on an independent copy of
//! the ratchet. The copy's new state is encoded, and only once the store
//! reports that record as committed is the copy installed and the operation's
//! output (ciphertext or plaintext) handed out. Until then the installed state
//! is untouched and the output is withheld, so no output is released before
//! the store has reported the state that produced it as committed.
//!
//! # Conditional writes
//!
//! Every write is a compare-and-update performed by the store inside one S1
//! transaction (`BEGIN IMMEDIATE` … `COMMIT`): creating a session requires
//! that no record exists, and a transition requires that the stored record is
//! the predecessor this instance holds — same binding, same role, same
//! generation, and the same record the instance last loaded or committed
//! (compared by SHA-256). The last condition matters once a session can be
//! removed: a replacement session with the same peer starts again at
//! generation 0, and must not be overwritten by a transition staged from the
//! session it replaced. Because the check runs inside the write transaction,
//! another connection cannot write between the check and the replacement. A failed
//! check is a [`Conflict`]: nothing is written, the staged state and its output
//! are discarded, and the instance refuses further transitions. There is no
//! automatic reload or retry.
//!
//! The store interface is sealed: [`S1CheckpointStore`] is its only
//! implementation outside this crate's tests, so callers cannot substitute a
//! store that skips the check. Sealing constrains implementations, not
//! calls: code outside this crate that holds a `T: CheckpointStore` can call
//! its `read` (which returns the same bytes `EncryptedStore::get` would), but
//! not its conditional write, whose precondition type cannot be named or
//! built there.
//!
//! The conditional write protects only writes made through this module. The
//! S1 [`EncryptedStore`] a caller passes in keeps its own public `get`, `put`
//! and `delete`: a caller can read a raw session record (and rebuild an
//! independent ratchet from it), or overwrite the record unconditionally,
//! including with an older one. A live instance detects such an overwrite as
//! a [`Conflict`] on its next commit; a session loaded afterwards starts from
//! whatever was written.
//!
//! When the store cannot say whether a write took effect, the instance
//! becomes *unresolved* and refuses every further transition. There is no
//! resolution rule here. In particular, reading back an older record does not
//! show that the attempted write never happened.
//!
//! # What this does not provide
//!
//! - Power-loss durability: a reported commit is as durable as the store's
//!   configuration makes it.
//! - Rollback protection: an older copy of the database file is accepted, and
//!   a session loaded from it continues from the older generation.
//! - Persistence of the unresolved or conflicted state: both live only in the
//!   instance. A new instance loaded from the store starts from whatever the
//!   store holds.
//! - A global guarantee against competing ciphertexts. [`DurableSession`] never
//!   exposes its ratchet, so its own operations cannot fork state. But
//!   `DoubleRatchet` and its checkpoint and copy functions are public in
//!   `core-crypto`, and Rust visibility cannot limit them to this crate: a
//!   `DoubleRatchet` owned elsewhere, or one rebuilt from a record by code
//!   holding the store key, can still produce ciphertexts outside this
//!   mechanism.

use std::sync::atomic::{AtomicU64, Ordering};

use core_crypto::ratchet::{DoubleRatchet, Header, RatchetError};
use core_storage::{EncryptedStore, StorageError};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::checkpoint::{
    decode_session_checkpoint, encode_parts, encode_session_checkpoint, session_storage_key,
    SessionBinding, SessionCheckpointError, SessionRole,
};
use crate::Session;

use sealed::{Action, Current, Expect, Store, Write, WriteFailure};

mod sealed {
    use super::*;

    /// What a conditional write requires of the stored record.
    pub enum Expect<'a> {
        /// No record may exist.
        Absent,
        /// The stored record must be this session's record at `generation`,
        /// and its SHA-256 must be `digest`.
        Predecessor {
            generation: u64,
            role: SessionRole,
            binding: &'a SessionBinding,
            digest: &'a [u8; 32],
        },
        /// The stored record must be exactly these bytes.
        Exactly(&'a [u8]),
    }

    /// What one entry of a conditional batch does once every precondition
    /// in the batch holds.
    pub enum Action<'a> {
        /// Store these bytes at the key.
        Put(&'a [u8]),
        /// Remove the record at the key.
        Delete,
        /// Nothing: the entry is a precondition only.
        Check,
    }

    /// One entry in a conditional batch: `action` is applied to the record
    /// at `key` only if `expect` holds for it.
    pub struct Write<'a> {
        pub key: &'a str,
        pub expect: Expect<'a>,
        pub action: Action<'a>,
    }

    /// The stored record as seen inside the write transaction.
    pub enum Current<'a> {
        Missing,
        /// A row exists but the store could not authenticate it.
        Unreadable,
        Present(&'a [u8]),
    }

    pub enum WriteFailure {
        /// The precondition of `writes[index]` did not hold; nothing was
        /// written.
        Conflict { index: usize, conflict: Conflict },
        /// No record was stored.
        NotCommitted(StorageError),
        /// The records may or may not have been stored.
        OutcomeUnknown(StorageError),
    }

    /// The operations behind [`CheckpointStore`](super::CheckpointStore).
    /// Unnameable outside this crate, so it cannot be implemented there.
    pub trait Store {
        /// `Ok(None)` only when no record exists under `key`.
        fn read(&mut self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError>;

        /// Checks every write's precondition against the stored records and,
        /// only if all hold, applies every write — atomically: all or none.
        fn write_conditional(&mut self, writes: &[Write<'_>]) -> Result<(), WriteFailure>;
    }
}

/// A store for session checkpoints. Sealed: implemented only by
/// [`S1CheckpointStore`].
///
/// ```compile_fail,E0277
/// struct Unchecked;
/// impl core_protocol::durable::CheckpointStore for Unchecked {}
/// ```
pub trait CheckpointStore: Store {}

/// The production store: session checkpoints in an S1 [`EncryptedStore`],
/// whose AEAD (with the key name as associated data) provides their
/// confidentiality and integrity.
///
/// Each write is one `BEGIN IMMEDIATE` transaction that reads the current
/// record, checks the precondition and only then puts the new one. A failure
/// before `commit` rolls the transaction back as it is dropped, so nothing is
/// written. Any error from `commit` is reported as an unknown outcome,
/// because S1 documents that it can arrive after the commit point.
pub struct S1CheckpointStore<'a> {
    store: &'a mut EncryptedStore,
}

impl<'a> S1CheckpointStore<'a> {
    pub fn new(store: &'a mut EncryptedStore) -> Self {
        Self { store }
    }
}

impl Store for S1CheckpointStore<'_> {
    fn read(&mut self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
        match self.store.get(key) {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(StorageError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write_conditional(&mut self, writes: &[Write<'_>]) -> Result<(), WriteFailure> {
        let tx = self
            .store
            .transaction()
            .map_err(WriteFailure::NotCommitted)?;
        // Every precondition is checked before anything is written. On a
        // conflict or any error below, `tx` is dropped and rolled back.
        for (index, w) in writes.iter().enumerate() {
            // Err(true): a row exists but fails authentication; Err(false): none.
            let stored = match tx.get(w.key) {
                Ok(v) => Ok(Zeroizing::new(v)),
                Err(StorageError::NotFound) => Err(false),
                Err(StorageError::Decryption) => Err(true),
                Err(e) => return Err(WriteFailure::NotCommitted(e)),
            };
            let current = match &stored {
                Ok(v) => Current::Present(v),
                Err(false) => Current::Missing,
                Err(true) => Current::Unreadable,
            };
            check_precondition(current, &w.expect)
                .map_err(|conflict| WriteFailure::Conflict { index, conflict })?;
        }
        for w in writes {
            match w.action {
                Action::Put(value) => tx.put(w.key, value).map_err(WriteFailure::NotCommitted)?,
                Action::Delete => tx.delete(w.key).map_err(WriteFailure::NotCommitted)?,
                Action::Check => {}
            }
        }
        #[cfg(test)]
        {
            test_hooks::crash_point("before_commit");
            if let Some(fault) = test_hooks::take_fault() {
                return test_hooks::apply(fault, tx);
            }
        }
        let r = tx.commit().map_err(WriteFailure::OutcomeUnknown);
        #[cfg(test)]
        test_hooks::crash_point("after_commit");
        r
    }
}

impl CheckpointStore for S1CheckpointStore<'_> {}

/// Why a conditional write was refused. Nothing was written.
#[derive(Debug)]
pub enum Conflict {
    /// Creating a session, but a record (valid or not) already exists.
    RecordExists,
    /// Replacing a session record, but none is stored.
    RecordMissing,
    /// A row exists but the store could not authenticate it.
    StoredRecordUnreadable,
    /// The stored record is malformed or unsupported.
    StoredRecordInvalid(SessionCheckpointError),
    /// The stored record is bound to other identities.
    BindingMismatch(SessionCheckpointError),
    /// The stored record is for the other X3DH role.
    RoleMismatch,
    /// The stored record is at another generation: another instance has
    /// written since this one loaded, or the store was rolled back.
    GenerationMismatch { expected: u64, found: u64 },
    /// A record required to be byte-identical to what the caller read has
    /// changed since.
    RecordChanged,
    /// The stored record is at the expected generation but is not the record
    /// this instance holds: the session was removed and another created with
    /// the same peer since this instance loaded it.
    Superseded,
}

/// Decides whether `current` satisfies `expect`. Runs inside the store's
/// write transaction.
fn check_precondition(current: Current<'_>, expect: &Expect<'_>) -> Result<(), Conflict> {
    match (expect, current) {
        (Expect::Absent, Current::Missing) => Ok(()),
        (Expect::Absent, _) => Err(Conflict::RecordExists),
        (Expect::Exactly(_), Current::Missing) => Err(Conflict::RecordMissing),
        (Expect::Exactly(_), Current::Unreadable) => Err(Conflict::StoredRecordUnreadable),
        (Expect::Exactly(want), Current::Present(have)) => {
            if have == *want {
                Ok(())
            } else {
                Err(Conflict::RecordChanged)
            }
        }
        (Expect::Predecessor { .. }, Current::Missing) => Err(Conflict::RecordMissing),
        (Expect::Predecessor { .. }, Current::Unreadable) => Err(Conflict::StoredRecordUnreadable),
        (
            Expect::Predecessor {
                generation,
                role,
                binding,
                digest,
            },
            Current::Present(bytes),
        ) => {
            let found = decode_session_checkpoint(bytes, binding).map_err(|e| match e {
                SessionCheckpointError::OurIdentityMismatch
                | SessionCheckpointError::PeerIdentityMismatch => Conflict::BindingMismatch(e),
                e => Conflict::StoredRecordInvalid(e),
            })?;
            if found.role != *role {
                return Err(Conflict::RoleMismatch);
            }
            if found.generation != *generation {
                return Err(Conflict::GenerationMismatch {
                    expected: *generation,
                    found: found.generation,
                });
            }
            if record_digest(bytes) != **digest {
                return Err(Conflict::Superseded);
            }
            Ok(())
        }
    }
}

fn record_digest(record: &[u8]) -> [u8; 32] {
    Sha256::digest(record).into()
}

/// Why creating or loading a durable session failed.
#[derive(Debug)]
pub enum OpenError {
    /// Reading the store failed.
    Store(StorageError),
    /// `create` found a record (valid or not) already stored for this peer
    /// and left it in place.
    AlreadyExists,
    /// The precondition of `side[index]` did not hold; nothing was written.
    SideConflict { index: usize, conflict: Conflict },
    /// A stored record exists but is invalid or bound to other identities,
    /// or the session given to `create` is inconsistent.
    Invalid(SessionCheckpointError),
    /// The initial record was definitely not stored.
    NotCommitted(StorageError),
    /// The initial record may or may not have been stored.
    OutcomeUnknown(StorageError),
    /// The side writes were not usable; nothing was written.
    SideWrite(SideWriteError),
    /// A [`ProvisionalSession`] was handed a transition staged by another
    /// instance; nothing was written.
    StaleTransition,
}

/// Why a transition could not be staged. The installed state is unchanged.
#[derive(Debug)]
pub enum StageError {
    /// An earlier commit's outcome is unknown; see [`DurableSession`].
    Unresolved {
        attempted_generation: u64,
    },
    /// An earlier commit found the store no longer holding this instance's
    /// state; see [`CommitError::Conflict`].
    Conflicted,
    GenerationExhausted,
    Ratchet(RatchetError),
    Checkpoint(SessionCheckpointError),
}

/// Why a staged transition was not installed. In every case its output was
/// discarded.
#[derive(Debug)]
pub enum CommitError {
    /// An earlier commit's outcome is unknown; nothing was written.
    Unresolved { attempted_generation: u64 },
    /// An earlier commit conflicted; nothing was written.
    Conflicted,
    /// The transition was staged from another instance or an older state
    /// of this one; nothing was written.
    StaleTransition,
    /// The stored record is not this instance's predecessor; nothing was
    /// written. The installed state is unchanged and the instance now refuses
    /// further transitions. It is not reloaded or retried automatically.
    Conflict(Conflict),
    /// The session record was this instance's predecessor, but the
    /// precondition of `side[index]` did not hold; nothing was written. The
    /// installed state is unchanged and the instance stays usable.
    SideConflict { index: usize, conflict: Conflict },
    /// The store definitely did not keep the record. The installed state is
    /// unchanged.
    NotCommitted(StorageError),
    /// The store may or may not have kept the record. The instance is now
    /// unresolved.
    OutcomeUnknown(StorageError),
    /// The side writes were not usable; nothing was written.
    SideWrite(SideWriteError),
}

/// A record written in the same transaction as a session checkpoint, so that
/// the two become durable together or not at all.
///
/// Side writes cannot touch session records: a key in the `session:`
/// namespace is refused when the write is built, so the conditional check on
/// the session record cannot be bypassed through a side write.
pub struct SideWrite {
    key: String,
    expect: SideExpect,
    action: SideAction,
}

enum SideExpect {
    Absent,
    Exactly(Zeroizing<Vec<u8>>),
}

enum SideAction {
    Put(Zeroizing<Vec<u8>>),
    Delete,
    /// A precondition only; nothing is written at the key.
    Check,
}

/// Why a [`SideWrite`] could not be built, or a batch of them used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SideWriteError {
    /// The key is in the namespace reserved for session records.
    ReservedKey,
    /// Two writes in one batch name the same key.
    DuplicateKey,
}

const SESSION_NAMESPACE: &str = "session:";

impl SideWrite {
    /// Writes `value` at `key`, which must not exist yet.
    pub fn insert(key: String, value: Zeroizing<Vec<u8>>) -> Result<Self, SideWriteError> {
        Self::new(key, SideExpect::Absent, SideAction::Put(value))
    }

    /// Writes nothing, but the transaction commits only if no record exists
    /// at `key`.
    pub fn require_absent(key: String) -> Result<Self, SideWriteError> {
        Self::new(key, SideExpect::Absent, SideAction::Check)
    }

    /// Replaces the record at `key`, which must still be exactly `expected`.
    pub fn replace(
        key: String,
        expected: Zeroizing<Vec<u8>>,
        value: Zeroizing<Vec<u8>>,
    ) -> Result<Self, SideWriteError> {
        Self::new(key, SideExpect::Exactly(expected), SideAction::Put(value))
    }

    /// Deletes the record at `key`, which must still be exactly `expected`.
    pub fn remove(key: String, expected: Zeroizing<Vec<u8>>) -> Result<Self, SideWriteError> {
        Self::new(key, SideExpect::Exactly(expected), SideAction::Delete)
    }

    fn new(key: String, expect: SideExpect, action: SideAction) -> Result<Self, SideWriteError> {
        if key.starts_with(SESSION_NAMESPACE) {
            return Err(SideWriteError::ReservedKey);
        }
        Ok(Self {
            key,
            expect,
            action,
        })
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    /// Checks this write's precondition inside `tx` and, if it holds,
    /// applies it there. `Ok(false)`: the precondition failed and nothing
    /// was written. For callers that commit `tx` themselves (removal).
    pub(crate) fn apply_in(&self, tx: &core_storage::StoreTransaction<'_>) -> Result<bool, StorageError> {
        let current = match tx.get(&self.key) {
            Ok(v) => Some(Zeroizing::new(v)),
            Err(StorageError::NotFound) => None,
            // A record that cannot be read matches no precondition, as in
            // the durable commit path.
            Err(StorageError::Decryption) => return Ok(false),
            Err(e) => return Err(e),
        };
        let holds = match (&self.expect, &current) {
            (SideExpect::Absent, None) => true,
            (SideExpect::Exactly(want), Some(have)) => want.as_slice() == have.as_slice(),
            _ => false,
        };
        if !holds {
            return Ok(false);
        }
        match &self.action {
            SideAction::Put(v) => tx.put(&self.key, v)?,
            SideAction::Delete => tx.delete(&self.key)?,
            SideAction::Check => {}
        }
        Ok(true)
    }
}

/// The session write followed by the side writes, refusing a batch that
/// names one key twice.
fn batch<'a>(session: Write<'a>, side: &'a [SideWrite]) -> Result<Vec<Write<'a>>, SideWriteError> {
    let mut writes = Vec::with_capacity(1 + side.len());
    writes.push(session);
    for w in side {
        if writes.iter().any(|x| x.key == w.key) {
            return Err(SideWriteError::DuplicateKey);
        }
        writes.push(Write {
            key: &w.key,
            expect: match &w.expect {
                SideExpect::Absent => Expect::Absent,
                SideExpect::Exactly(v) => Expect::Exactly(v),
            },
            action: match &w.action {
                SideAction::Put(v) => Action::Put(v),
                SideAction::Delete => Action::Delete,
                SideAction::Check => Action::Check,
            },
        });
    }
    Ok(writes)
}

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(0);

enum Status {
    Active,
    Unresolved { attempted_generation: u64 },
    Conflicted,
}

/// A session whose ratchet only advances through conditionally committed
/// checkpoints.
///
/// The ratchet is never exposed, so the only way to use it is a staged
/// transition. Neither of these compiles:
///
/// ```compile_fail,E0599
/// fn peek(s: &core_protocol::durable::DurableSession) {
///     let _ = s.session();
/// }
/// ```
///
/// ```compile_fail,E0603
/// use core_protocol::checkpoint::decode_session_checkpoint;
/// ```
pub struct DurableSession {
    session: Session,
    role: SessionRole,
    our_identity_pk: [u8; 32],
    key: String,
    generation: u64,
    /// SHA-256 of the record this instance last loaded or committed.
    record_digest: [u8; 32],
    status: Status,
    instance: u64,
}

/// A prepared transition: the advanced ratchet, the record describing it, and
/// the output that is released only by a successful
/// [`commit`](DurableSession::commit). Dropping it abandons the transition and
/// wipes its key material — and its output, when the output type wipes itself,
/// as a staged plaintext does ([`stage_decrypt`](DurableSession::stage_decrypt)).
/// A commit that succeeds moves the output to the caller, so nothing is wiped
/// before the caller has it; a commit that fails drops it with the transition.
pub struct StagedTransition<T> {
    ratchet: DoubleRatchet,
    record: Zeroizing<Vec<u8>>,
    output: T,
    generation: u64,
    base_generation: u64,
    instance: u64,
}

impl<T> StagedTransition<T> {
    /// The generation this transition would commit.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The withheld output, readable inside this crate so that a record
    /// derived from it (an outbox or inbox entry) can be written in the same
    /// transaction as the checkpoint. Outside this crate the output is
    /// reachable only through a successful commit.
    pub(crate) fn output(&self) -> &T {
        &self.output
    }
}

impl DurableSession {
    fn new(
        session: Session,
        role: SessionRole,
        our_identity_pk: [u8; 32],
        generation: u64,
        record: &[u8],
    ) -> Self {
        let key = session_storage_key(&session.peer_identity_pk);
        Self {
            session,
            role,
            our_identity_pk,
            key,
            generation,
            record_digest: record_digest(record),
            status: Status::Active,
            instance: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Stores a newly established session as generation 0, only if no record
    /// (valid or not) exists for this peer. The check and the insert are one
    /// store transaction, so a concurrent creator cannot be overwritten.
    pub fn create<S: CheckpointStore>(
        store: &mut S,
        session: Session,
        role: SessionRole,
        our_identity_pk: [u8; 32],
    ) -> Result<Self, OpenError> {
        Self::create_with(store, session, role, our_identity_pk, &[])
    }

    /// [`create`](Self::create), writing `side` in the same transaction. If
    /// any precondition fails — the session's or a side write's — nothing is
    /// written.
    pub fn create_with<S: CheckpointStore>(
        store: &mut S,
        session: Session,
        role: SessionRole,
        our_identity_pk: [u8; 32],
        side: &[SideWrite],
    ) -> Result<Self, OpenError> {
        let record = encode_session_checkpoint(&session, role, &our_identity_pk, 0)
            .map_err(OpenError::Invalid)?;
        let this = Self::new(session, role, our_identity_pk, 0, &record);
        let writes = batch(
            Write {
                key: &this.key,
                expect: Expect::Absent,
                action: Action::Put(&record),
            },
            side,
        )
        .map_err(OpenError::SideWrite)?;
        match store.write_conditional(&writes) {
            Ok(()) => Ok(this),
            Err(WriteFailure::Conflict { index: 0, .. }) => Err(OpenError::AlreadyExists),
            Err(WriteFailure::Conflict { index, conflict }) => Err(OpenError::SideConflict {
                index: index - 1,
                conflict,
            }),
            Err(WriteFailure::NotCommitted(e)) => Err(OpenError::NotCommitted(e)),
            Err(WriteFailure::OutcomeUnknown(e)) => Err(OpenError::OutcomeUnknown(e)),
        }
    }

    /// A new session at generation 0 that is not stored: a transition staged
    /// on it is stored together with the session by
    /// [`create_staged`](Self::create_staged).
    pub(crate) fn unsaved(session: Session, role: SessionRole, our_identity_pk: [u8; 32]) -> Result<Self, OpenError> {
        let record = encode_session_checkpoint(&session, role, &our_identity_pk, 0).map_err(OpenError::Invalid)?;
        Ok(Self::new(session, role, our_identity_pk, 0, &record))
    }

    /// Stores `this`, a session from [`unsaved`](Self::unsaved), as `staged`
    /// (a transition staged on it) leaves it, only if no record (valid or
    /// not) exists for this peer, writing `side` in the same transaction:
    /// the store then holds what [`create_with`](Self::create_with)
    /// followed by [`commit_with`](Self::commit_with) of `staged` would
    /// leave, in one commit instead of two. If any precondition fails,
    /// nothing is written. The instance and the transition's output are
    /// returned only if every write committed.
    pub(crate) fn create_staged<S: CheckpointStore, T>(
        store: &mut S,
        this: Self,
        staged: StagedTransition<T>,
        side: &[SideWrite],
    ) -> Result<(Self, T), OpenError> {
        if staged.instance != this.instance || staged.base_generation != 0 {
            return Err(OpenError::StaleTransition);
        }
        this.store_new(store, staged, side)
    }

    /// The write of [`create_staged`](Self::create_staged) and
    /// [`ProvisionalSession::promote_with`]: `staged`'s record as this new
    /// session's first stored state, only if no record exists for the peer,
    /// with `side` in the same transaction; the staged state is installed
    /// only if every write committed.
    fn store_new<S: CheckpointStore, T>(
        mut self,
        store: &mut S,
        staged: StagedTransition<T>,
        side: &[SideWrite],
    ) -> Result<(Self, T), OpenError> {
        let writes = batch(
            Write {
                key: &self.key,
                expect: Expect::Absent,
                action: Action::Put(&staged.record),
            },
            side,
        )
        .map_err(OpenError::SideWrite)?;
        let result = store.write_conditional(&writes);
        drop(writes);
        match result {
            Ok(()) => {
                let StagedTransition {
                    ratchet,
                    record,
                    output,
                    generation,
                    ..
                } = staged;
                self.session.ratchet = ratchet;
                self.generation = generation;
                self.record_digest = record_digest(&record);
                Ok((self, output))
            }
            Err(WriteFailure::Conflict { index: 0, .. }) => Err(OpenError::AlreadyExists),
            Err(WriteFailure::Conflict { index, conflict }) => Err(OpenError::SideConflict {
                index: index - 1,
                conflict,
            }),
            Err(WriteFailure::NotCommitted(e)) => Err(OpenError::NotCommitted(e)),
            Err(WriteFailure::OutcomeUnknown(e)) => Err(OpenError::OutcomeUnknown(e)),
        }
    }

    /// Loads the stored session for `binding`.
    ///
    /// `Ok(None)` means no record exists. A record that exists but is
    /// malformed, unsupported or bound to other identities is an error; it is
    /// never treated as missing.
    pub fn load<S: CheckpointStore>(
        store: &mut S,
        binding: &SessionBinding,
    ) -> Result<Option<Self>, OpenError> {
        let key = session_storage_key(&binding.peer_identity_pk);
        let Some(record) = store.read(&key).map_err(OpenError::Store)? else {
            return Ok(None);
        };
        Self::from_record(&record, binding)
            .map(Some)
            .map_err(OpenError::Invalid)
    }

    /// The session stored as `record` for `binding`, as [`load`](Self::load)
    /// would return it. For reading a record inside a store transaction.
    pub(crate) fn from_record(
        record: &[u8],
        binding: &SessionBinding,
    ) -> Result<Self, SessionCheckpointError> {
        let restored = decode_session_checkpoint(record, binding)?;
        Ok(Self::new(
            restored.session,
            restored.role,
            binding.our_identity_pk,
            restored.generation,
            record,
        ))
    }

    pub fn role(&self) -> SessionRole {
        self.role
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn our_identity_pk(&self) -> [u8; 32] {
        self.our_identity_pk
    }

    pub fn peer_identity_pk(&self) -> [u8; 32] {
        self.session.peer_identity_pk
    }

    /// Whether a message with `header` can never be decrypted under this
    /// session because its key is gone (`DoubleRatchet::is_beyond_recall`;
    /// tracker R-21). Reads state only.
    pub fn is_beyond_recall(&self, header: &Header) -> bool {
        self.session.ratchet.is_beyond_recall(header)
    }

    /// Whether `header` names a receiving chain this session no longer
    /// knows (`DoubleRatchet::names_forgotten_chain`; tracker R-21): a chain
    /// left more than `MAX_PREV_CHAINS` steps ago, a message of another
    /// session of the peer, or a forged header. Reads state only.
    pub fn names_forgotten_chain(&self, header: &Header) -> bool {
        self.session.ratchet.names_forgotten_chain(header)
    }

    /// Whether decrypting a message with `header` under this session needs
    /// a far skip (`DoubleRatchet::needs_far_skip`; tracker R-14). Reads
    /// state only.
    pub fn needs_far_skip(&self, header: &Header) -> bool {
        self.session.ratchet.needs_far_skip(header)
    }

    /// Whether this session has committed a message from the peer, i.e. the
    /// peer is known to hold it.
    pub fn has_received(&self) -> bool {
        self.session.ratchet.has_receiving_chain()
    }

    /// The protocol version of the handshake that made this session, as its
    /// record names it (`docs/PQ-REKEY-V3-DESIGN.md`, section 7).
    pub fn protocol_version(&self) -> u8 {
        self.session.protocol_version
    }

    /// Whether a rekey offer is due at `now` (seconds of this device's
    /// clock; `DoubleRatchet::offer_due`). Only ever on the session's
    /// initiator. Reads state only.
    pub fn offer_due(&self, now: u64) -> bool {
        self.session.ratchet.offer_due(now)
    }

    /// Whether this session owes an answer to a rekey offer
    /// (`DoubleRatchet::answer_owed`). Reads state only.
    pub fn answer_owed(&self) -> bool {
        self.session.ratchet.answer_owed()
    }

    /// Whether this session made a rekey offer whose answer it has not
    /// accepted (`DoubleRatchet::offer_outstanding`). Reads state only.
    pub fn offer_outstanding(&self) -> bool {
        self.session.ratchet.offer_outstanding()
    }

    /// Whether this session holds the secret of an answered offer that is
    /// not mixed in yet (`DoubleRatchet::pending_secret_held`). Reads state
    /// only.
    pub fn pending_secret_held(&self) -> bool {
        self.session.ratchet.pending_secret_held()
    }

    /// Whether this session's rekey is overdue (`DoubleRatchet::rekey_overdue`;
    /// `docs/PQ-REKEY-V3-DESIGN.md`, section 8.5). Reads state only.
    pub fn rekey_overdue(&self) -> bool {
        self.session.ratchet.rekey_overdue()
    }

    /// Whether so many offers of this session went unanswered that its rekey
    /// is overdue once the peer is heard (`DoubleRatchet::offers_overdue`;
    /// same section). Reads state only.
    pub fn offers_overdue(&self) -> bool {
        self.session.ratchet.offers_overdue()
    }

    /// Whether this session's outstanding rekey offer is stale at `now`
    /// (`DoubleRatchet::offer_stale`; same section). Reads state only.
    pub fn offer_stale(&self, now: u64) -> bool {
        self.session.ratchet.offer_stale(now)
    }

    /// Whether this is a responder session exactly as a build before
    /// ARCIUM-SESSION-CONFIRMATION-001 stored it on receiving a handshake,
    /// with nothing having happened to it since: role responder, generation
    /// 0, and a ratchet in its initial responder state
    /// ([`DoubleRatchet::is_initial_responder_state`]).
    ///
    /// Such a session holds nothing but an unauthenticated handshake's
    /// result: no message from the peer has authenticated under it and it
    /// has encrypted nothing. The production path no longer stores one
    /// (`mobile-ffi` stores a responder session only through
    /// [`ProvisionalSession::promote_with`], at generation 1), but
    /// [`create`](Self::create) with a responder role still can. The identity binding is checked
    /// when the record is decoded; a record that does not decode never
    /// reaches this question.
    pub fn is_legacy_unconfirmed(&self) -> bool {
        self.role == SessionRole::Responder
            && self.generation == 0
            && self.session.ratchet.is_initial_responder_state()
    }

    /// The number of mixing root steps the session has made (its
    /// `pq_epoch`). Every session this build loads is of version 3 (its
    /// record holds a version-3 ratchet), so it has one.
    pub fn pq_epoch(&self) -> u32 {
        self.session.ratchet.pq_epoch().unwrap_or(0)
    }

    /// Whether `record` is the record this instance last loaded or committed.
    pub(crate) fn holds_record(&self, record: &[u8]) -> bool {
        record_digest(record) == self.record_digest
    }

    /// `Some(generation)` of the write whose outcome is unknown.
    pub fn unresolved_generation(&self) -> Option<u64> {
        match self.status {
            Status::Unresolved {
                attempted_generation,
            } => Some(attempted_generation),
            _ => None,
        }
    }

    /// Whether a commit found the store no longer holding this instance's
    /// state.
    pub fn is_conflicted(&self) -> bool {
        matches!(self.status, Status::Conflicted)
    }

    /// Stages encrypting `plaintext`. Returns `(header, ciphertext)` on commit.
    pub fn stage_encrypt(
        &self,
        plaintext: &[u8],
    ) -> Result<StagedTransition<(Header, Vec<u8>)>, StageError> {
        self.stage(|r, ad| r.encrypt(plaintext, ad))
    }

    /// Stages encrypting `payload` behind a rekey offer made now
    /// (`DoubleRatchet::encrypt_offer`; `docs/PQ-REKEY-V3-DESIGN.md`,
    /// sections 6 and 8.2): the staged state holds the new offer's seed and
    /// time, so the offer and its message commit together or not at all.
    /// Refused ([`StageError::Ratchet`], nothing staged) unless an offer is
    /// due at `now` ([`offer_due`](Self::offer_due)), which it never is on
    /// the session's responder. `now` is seconds of this device's clock.
    pub fn stage_encrypt_offer(
        &self,
        payload: &[u8],
        now: u64,
    ) -> Result<StagedTransition<(Header, Vec<u8>)>, StageError> {
        self.stage(|r, ad| r.encrypt_offer(payload, ad, now))
    }

    /// Stages encrypting `payload` behind the answer to the offer this
    /// session owes one to (`DoubleRatchet::encrypt_answer`): the staged
    /// state holds the pending secret, so the answer and its message commit
    /// together or not at all. Refused ([`StageError::Ratchet`], nothing
    /// staged) unless an answer is owed ([`answer_owed`](Self::answer_owed)).
    pub fn stage_encrypt_answer(
        &self,
        payload: &[u8],
    ) -> Result<StagedTransition<(Header, Vec<u8>)>, StageError> {
        self.stage(|r, ad| r.encrypt_answer(payload, ad))
    }

    /// Stages decrypting a message. Returns the plaintext on commit.
    ///
    /// A control block of the message (a rekey offer or answer) is applied
    /// inside this decrypt, so the staged state holds its effect and it
    /// commits with the message (`docs/PQ-REKEY-V3-DESIGN.md`, section 8.2).
    ///
    /// The plaintext is held in a wiping owner from the moment the AEAD returns
    /// it — the ratchet's own return type — and moved, never copied, into the
    /// transition, so a transition that is dropped, rejected or never
    /// committed wipes it, on `?` and early returns as much as on the normal
    /// path.
    pub fn stage_decrypt(
        &self,
        header: &Header,
        ciphertext: &[u8],
    ) -> Result<StagedTransition<Zeroizing<Vec<u8>>>, StageError> {
        self.stage(|r, ad| r.decrypt(header, ciphertext, ad))
    }

    /// [`stage_decrypt`](Self::stage_decrypt), allowing the message to lie
    /// far ahead in its chain (`DoubleRatchet::decrypt_far`; tracker R-14).
    pub fn stage_decrypt_far(
        &self,
        header: &Header,
        ciphertext: &[u8],
    ) -> Result<StagedTransition<Zeroizing<Vec<u8>>>, StageError> {
        self.stage(|r, ad| r.decrypt_far(header, ciphertext, ad))
    }

    fn stage<T>(
        &self,
        op: impl FnOnce(&mut DoubleRatchet, &[u8]) -> Result<T, RatchetError>,
    ) -> Result<StagedTransition<T>, StageError> {
        match self.status {
            Status::Active => {}
            Status::Unresolved {
                attempted_generation,
            } => {
                return Err(StageError::Unresolved {
                    attempted_generation,
                })
            }
            Status::Conflicted => return Err(StageError::Conflicted),
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(StageError::GenerationExhausted)?;
        let mut ratchet = self.session.ratchet.staged_copy();
        let output = op(&mut ratchet, &self.session.ad).map_err(StageError::Ratchet)?;
        let record = encode_parts(
            &ratchet,
            &self.session,
            self.role,
            &self.our_identity_pk,
            generation,
        )
        .map_err(StageError::Checkpoint)?;
        Ok(StagedTransition {
            ratchet,
            record,
            output,
            generation,
            base_generation: self.generation,
            instance: self.instance,
        })
    }

    /// Writes the staged record if the store still holds this instance's
    /// current record and, only if the store reports the write committed,
    /// installs the staged ratchet and returns the output.
    ///
    /// Nothing is retried. After [`CommitError::Conflict`] or
    /// [`CommitError::OutcomeUnknown`] the instance refuses further
    /// transitions; deciding what to do next is left to the caller, and must
    /// not rest on rereading an older record alone.
    pub fn commit<S: CheckpointStore, T>(
        &mut self,
        store: &mut S,
        staged: StagedTransition<T>,
    ) -> Result<T, CommitError> {
        self.commit_with(store, staged, &[])
    }

    /// [`commit`](Self::commit), writing `side` in the same transaction as the
    /// checkpoint. The output is released only if every write committed.
    pub fn commit_with<S: CheckpointStore, T>(
        &mut self,
        store: &mut S,
        staged: StagedTransition<T>,
        side: &[SideWrite],
    ) -> Result<T, CommitError> {
        match self.status {
            Status::Active => {}
            Status::Unresolved {
                attempted_generation,
            } => {
                return Err(CommitError::Unresolved {
                    attempted_generation,
                })
            }
            Status::Conflicted => return Err(CommitError::Conflicted),
        }
        if staged.instance != self.instance || staged.base_generation != self.generation {
            return Err(CommitError::StaleTransition);
        }
        let binding = SessionBinding {
            our_identity_pk: self.our_identity_pk,
            peer_identity_pk: self.session.peer_identity_pk,
        };
        let writes = batch(
            Write {
                key: &self.key,
                expect: Expect::Predecessor {
                    generation: self.generation,
                    role: self.role,
                    binding: &binding,
                    digest: &self.record_digest,
                },
                action: Action::Put(&staged.record),
            },
            side,
        )
        .map_err(CommitError::SideWrite)?;
        let result = store.write_conditional(&writes);
        drop(writes);
        match result {
            Ok(()) => {
                let StagedTransition {
                    ratchet,
                    record,
                    output,
                    generation,
                    ..
                } = staged;
                self.session.ratchet = ratchet;
                self.generation = generation;
                self.record_digest = record_digest(&record);
                Ok(output)
            }
            Err(WriteFailure::Conflict { index: 0, conflict }) => {
                self.status = Status::Conflicted;
                Err(CommitError::Conflict(conflict))
            }
            Err(WriteFailure::Conflict { index, conflict }) => Err(CommitError::SideConflict {
                index: index - 1,
                conflict,
            }),
            Err(WriteFailure::NotCommitted(e)) => Err(CommitError::NotCommitted(e)),
            Err(WriteFailure::OutcomeUnknown(e)) => {
                self.status = Status::Unresolved {
                    attempted_generation: staged.generation,
                };
                Err(CommitError::OutcomeUnknown(e))
            }
        }
    }
}

/// What a responder derives from a received handshake before any message
/// from the peer has authenticated under it.
///
/// It has none of a [`DurableSession`]'s authority. It exists only in
/// memory: it is never stored and never loaded, it cannot encrypt, and it
/// cannot be committed over any stored record. The one thing it can do is
/// decrypt the peer's first message. Only if that message authenticates
/// (AEAD under keys derived from the handshake) is the result stored, as a
/// new session at generation 1 and only if no record exists for the peer
/// ([`promote_with`](Self::promote_with)). A session created this way has a
/// receiving chain from its first stored state, so
/// [`DurableSession::has_received`] holds for it from the start.
///
/// It cannot encrypt:
///
/// ```compile_fail,E0599
/// fn send(p: &core_protocol::durable::ProvisionalSession) {
///     let _ = p.stage_encrypt(b"x");
/// }
/// ```
pub struct ProvisionalSession {
    inner: DurableSession,
}

impl ProvisionalSession {
    /// Refuses a session whose AD is not the X3DH AD for `role` and the two
    /// identities, as [`DurableSession::create`] does.
    pub fn new(
        session: Session,
        role: SessionRole,
        our_identity_pk: [u8; 32],
    ) -> Result<Self, SessionCheckpointError> {
        let record = encode_session_checkpoint(&session, role, &our_identity_pk, 0)?;
        Ok(Self {
            inner: DurableSession::new(session, role, our_identity_pk, 0, &record),
        })
    }

    /// Stages decrypting the peer's first message. The plaintext is released
    /// only by a successful [`promote_with`](Self::promote_with).
    pub fn stage_first_decrypt(
        &self,
        header: &Header,
        ciphertext: &[u8],
    ) -> Result<StagedTransition<Zeroizing<Vec<u8>>>, StageError> {
        self.inner.stage_decrypt(header, ciphertext)
    }

    /// Stores the state `staged` produced as a new session at generation 1,
    /// together with `side`, in one conditional write that requires that no
    /// record exists for this peer. Returns the stored session and the
    /// plaintext of the first message only if every write committed.
    ///
    /// [`OpenError::AlreadyExists`] means the peer already has a session
    /// record (valid or not): it is left in place and nothing is written.
    pub fn promote_with<S: CheckpointStore>(
        self,
        store: &mut S,
        staged: StagedTransition<Zeroizing<Vec<u8>>>,
        side: &[SideWrite],
    ) -> Result<(DurableSession, Zeroizing<Vec<u8>>), OpenError> {
        let inner = self.inner;
        if staged.instance != inner.instance || staged.base_generation != 0 {
            return Err(OpenError::StaleTransition);
        }
        // A responder ratchet gains its receiving chain only through a DH
        // ratchet step inside a decrypt that authenticated (F-1).
        debug_assert!(staged.ratchet.has_receiving_chain());
        inner.store_new(store, staged, side)
    }
}

/// Failure injection for this crate's tests. Compiled into tests only.
#[cfg(test)]
pub(crate) mod test_hooks {
    use super::*;
    use std::cell::Cell;

    /// Environment variable naming the point at which a child test process
    /// aborts inside `S1CheckpointStore::write_conditional`.
    pub(crate) const CRASH_AT_ENV: &str = "ARCIUM_DURABLE_CRASH_AT";

    /// Aborts the process — no unwinding, no destructors, no rollback by
    /// `Drop` — when `CRASH_AT_ENV` names `point`.
    pub(crate) fn crash_point(point: &str) {
        if std::env::var(CRASH_AT_ENV).as_deref() == Ok(point) {
            std::process::abort();
        }
    }

    /// A scripted outcome for the next S1 commit on this thread. Simulated:
    /// the real transaction is committed or rolled back, and the reported
    /// result is chosen by the test, not by an I/O fault.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum CommitFault {
        /// Roll back and report `NotCommitted`.
        NotCommitted,
        /// Commit, then report an unknown outcome.
        UnknownStored,
        /// Roll back, then report an unknown outcome.
        UnknownLost,
    }

    thread_local! {
        static NEXT: Cell<Option<CommitFault>> = const { Cell::new(None) };
    }

    pub(crate) fn inject(fault: CommitFault) {
        NEXT.with(|n| n.set(Some(fault)));
    }

    pub(super) fn take_fault() -> Option<CommitFault> {
        NEXT.with(|n| n.take())
    }

    /// Commits `tx`, which is not a checkpoint write, unless a fault is
    /// scripted. `Err((outcome_unknown, error))` otherwise.
    pub(crate) fn commit_or_fault(
        tx: core_storage::StoreTransaction<'_>,
    ) -> Result<(), (bool, StorageError)> {
        match take_fault() {
            None => tx.commit().map_err(|e| (true, e)),
            Some(fault) => apply(fault, tx).map_err(|f| match f {
                WriteFailure::NotCommitted(e) => (false, e),
                WriteFailure::OutcomeUnknown(e) => (true, e),
                WriteFailure::Conflict { .. } => unreachable!("faults never conflict"),
            }),
        }
    }

    pub(super) fn apply(
        fault: CommitFault,
        tx: core_storage::StoreTransaction<'_>,
    ) -> Result<(), WriteFailure> {
        let simulated = || StorageError::TransactionStateInvalid("simulated");
        match fault {
            CommitFault::NotCommitted => {
                drop(tx);
                Err(WriteFailure::NotCommitted(simulated()))
            }
            CommitFault::UnknownStored => {
                tx.commit().expect("simulated fault needs a real commit");
                Err(WriteFailure::OutcomeUnknown(simulated()))
            }
            CommitFault::UnknownLost => {
                drop(tx);
                Err(WriteFailure::OutcomeUnknown(simulated()))
            }
        }
    }
}

#[cfg(test)]
mod golden;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::{SESSION_PROTOCOL_VERSION, SESSION_START};
    use core_crypto::rng::os_rng;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Arc, Barrier};
    use x25519_dalek::{PublicKey, StaticSecret};

    const MASTER_KEY: [u8; 32] = [0x42; 32];

    // ── Stores ────────────────────────────────────────────────────────────────

    fn memdb() -> EncryptedStore {
        EncryptedStore::open_in_memory(MASTER_KEY).unwrap()
    }

    fn filedb(path: &Path) -> EncryptedStore {
        EncryptedStore::open(path, MASTER_KEY).unwrap()
    }

    fn s1(db: &mut EncryptedStore) -> S1CheckpointStore<'_> {
        S1CheckpointStore::new(db)
    }

    /// Simulated failures. These model what a store may report; they do not
    /// reproduce real I/O faults.
    #[derive(Clone, Copy)]
    enum Fault {
        NotCommitted,
        /// Reports an unknown outcome although the record was stored.
        UnknownStored,
        /// Reports an unknown outcome and the record was not stored.
        UnknownLost,
    }

    /// In-memory store applying the same precondition check as the S1 store,
    /// with scripted failures.
    #[derive(Default)]
    struct FakeStore {
        records: HashMap<String, Vec<u8>>,
        next_write: Option<Fault>,
    }

    fn simulated() -> StorageError {
        StorageError::TransactionStateInvalid("simulated")
    }

    impl Store for FakeStore {
        fn read(&mut self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
            Ok(self.records.get(key).map(|v| Zeroizing::new(v.clone())))
        }

        fn write_conditional(&mut self, writes: &[Write<'_>]) -> Result<(), WriteFailure> {
            for (index, w) in writes.iter().enumerate() {
                let current = match self.records.get(w.key) {
                    Some(v) => Current::Present(v),
                    None => Current::Missing,
                };
                check_precondition(current, &w.expect)
                    .map_err(|conflict| WriteFailure::Conflict { index, conflict })?;
            }
            let apply = |records: &mut HashMap<String, Vec<u8>>| {
                for w in writes {
                    match w.action {
                        Action::Put(value) => {
                            records.insert(w.key.to_string(), value.to_vec());
                        }
                        Action::Delete => {
                            records.remove(w.key);
                        }
                        Action::Check => {}
                    }
                }
            };
            match self.next_write.take() {
                None => {
                    apply(&mut self.records);
                    Ok(())
                }
                Some(Fault::NotCommitted) => Err(WriteFailure::NotCommitted(simulated())),
                Some(Fault::UnknownStored) => {
                    apply(&mut self.records);
                    Err(WriteFailure::OutcomeUnknown(simulated()))
                }
                Some(Fault::UnknownLost) => Err(WriteFailure::OutcomeUnknown(simulated())),
            }
        }
    }

    impl CheckpointStore for FakeStore {}

    // ── Sessions ──────────────────────────────────────────────────────────────

    struct Pair {
        alice: Session,
        bob: Session,
        alice_pk: [u8; 32],
        bob_pk: [u8; 32],
    }

    /// Two matching sessions with the AD layout X3DH produces. The root key
    /// is fixed because these tests exercise persistence, not X3DH.
    fn pair() -> Pair {
        let alice_pk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).to_bytes();
        let bob_pk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).to_bytes();
        let mut ad = alice_pk.to_vec();
        ad.extend_from_slice(&bob_pk);
        let spk = StaticSecret::random_from_rng(&mut os_rng());
        let root = [5u8; 32];
        Pair {
            alice: Session {
                ratchet: DoubleRatchet::init_alice_v3(&root, PublicKey::from(&spk), SESSION_START),
                ad: ad.clone(),
                peer_identity_pk: bob_pk,
                protocol_version: SESSION_PROTOCOL_VERSION,
            },
            bob: Session {
                ratchet: DoubleRatchet::init_bob_v3(&root, spk),
                ad,
                peer_identity_pk: alice_pk,
                protocol_version: SESSION_PROTOCOL_VERSION,
            },
            alice_pk,
            bob_pk,
        }
    }

    /// Another initiator session for the same identities as `p.alice`.
    fn rival_initiator(p: &Pair) -> Session {
        let mut ad = p.alice_pk.to_vec();
        ad.extend_from_slice(&p.bob_pk);
        let spk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));
        Session {
            ratchet: DoubleRatchet::init_alice_v3(&[6u8; 32], spk, SESSION_START),
            ad,
            peer_identity_pk: p.bob_pk,
            protocol_version: SESSION_PROTOCOL_VERSION,
        }
    }

    fn binding(our: [u8; 32], peer: [u8; 32]) -> SessionBinding {
        SessionBinding {
            our_identity_pk: our,
            peer_identity_pk: peer,
        }
    }

    fn installed(s: &DurableSession) -> Zeroizing<Vec<u8>> {
        s.session.ratchet.to_checkpoint_v3().unwrap()
    }

    fn stored<S: CheckpointStore>(store: &mut S, s: &DurableSession) -> Zeroizing<Vec<u8>> {
        store.read(&s.key).unwrap().expect("record present")
    }

    fn send<S: CheckpointStore>(
        s: &mut DurableSession,
        store: &mut S,
        m: &[u8],
    ) -> (Header, Vec<u8>) {
        let staged = s.stage_encrypt(m).unwrap();
        s.commit(store, staged).unwrap()
    }

    fn recv<S: CheckpointStore>(
        s: &mut DurableSession,
        store: &mut S,
        m: &(Header, Vec<u8>),
    ) -> Vec<u8> {
        let staged = s.stage_decrypt(&m.0, &m.1).unwrap();
        s.commit(store, staged).unwrap().to_vec()
    }

    // ── Loading and creation ──────────────────────────────────────────────────

    #[test]
    fn missing_and_invalid_records_are_distinguished() {
        let p = pair();
        let mut db = memdb();
        let b = binding(p.alice_pk, p.bob_pk);
        assert!(
            DurableSession::load(&mut s1(&mut db), &b)
                .unwrap()
                .is_none(),
            "missing is Ok(None)"
        );

        db.put(&session_storage_key(&p.bob_pk), b"garbage").unwrap();
        assert!(matches!(
            DurableSession::load(&mut s1(&mut db), &b),
            Err(OpenError::Invalid(SessionCheckpointError::Truncated { .. }))
        ));
        // An invalid record is not overwritten by a fresh session either.
        assert!(matches!(
            DurableSession::create(
                &mut s1(&mut db),
                p.alice,
                SessionRole::Initiator,
                p.alice_pk
            ),
            Err(OpenError::AlreadyExists)
        ));
        assert_eq!(db.get(&session_storage_key(&p.bob_pk)).unwrap(), b"garbage");
    }

    #[test]
    fn create_refuses_to_replace_an_existing_session() {
        let p = pair();
        let mut db = memdb();
        let rival = rival_initiator(&p);
        let s = DurableSession::create(
            &mut s1(&mut db),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();
        let before = stored(&mut s1(&mut db), &s);
        assert!(matches!(
            DurableSession::create(&mut s1(&mut db), rival, SessionRole::Initiator, p.alice_pk),
            Err(OpenError::AlreadyExists)
        ));
        assert_eq!(*stored(&mut s1(&mut db), &s), *before);
    }

    #[test]
    fn load_checks_the_binding() {
        let p = pair();
        let mut db = memdb();
        DurableSession::create(
            &mut s1(&mut db),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();
        let other = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).to_bytes();
        assert!(matches!(
            DurableSession::load(&mut s1(&mut db), &binding(other, p.bob_pk)),
            Err(OpenError::Invalid(
                SessionCheckpointError::OurIdentityMismatch
            ))
        ));
    }

    // ── P4: competing creation ────────────────────────────────────────────────

    /// P4 regression, real SQLite, two connections to one file. The earlier
    /// `create` read the store outside any transaction and then wrote
    /// unconditionally, so a session created by another connection after
    /// that read was silently replaced. The absence check now runs inside
    /// the write transaction, so the later creator sees the record.
    #[test]
    fn p4_creation_on_a_second_connection_does_not_replace_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.db");
        let (mut c1, mut c2) = (filedb(&path), filedb(&path));
        let p = pair();
        let rival = rival_initiator(&p);
        let rival_dh = rival.ratchet.our_dh_public().to_bytes();

        DurableSession::create(&mut s1(&mut c2), rival, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        assert!(matches!(
            DurableSession::create(
                &mut s1(&mut c1),
                p.alice,
                SessionRole::Initiator,
                p.alice_pk
            ),
            Err(OpenError::AlreadyExists)
        ));
        let kept = DurableSession::load(&mut s1(&mut c1), &binding(p.alice_pk, p.bob_pk))
            .unwrap()
            .unwrap();
        assert_eq!(kept.session.ratchet.our_dh_public().to_bytes(), rival_dh);
    }

    /// P4 regression, real SQLite: two threads, each with its own connection,
    /// create the same session at once. Exactly one succeeds and the stored
    /// record is the winner's. Neither thread holds a transaction while
    /// waiting for the other; SQLite's busy handler serialises the two
    /// `BEGIN IMMEDIATE`s.
    #[test]
    fn p4_concurrent_creation_has_exactly_one_winner() {
        for _ in 0..8 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("sessions.db");
            drop(filedb(&path)); // create the schema before the race
            let p = pair();
            let (alice_pk, bob_pk) = (p.alice_pk, p.bob_pk);
            let rival = rival_initiator(&p);
            let barrier = Arc::new(Barrier::new(2));
            let handles: Vec<_> = [p.alice, rival]
                .into_iter()
                .map(|session| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        let mut db = filedb(&path);
                        let dh = session.ratchet.our_dh_public().to_bytes();
                        barrier.wait();
                        let r = DurableSession::create(
                            &mut s1(&mut db),
                            session,
                            SessionRole::Initiator,
                            alice_pk,
                        );
                        (dh, r.map(|_| ()))
                    })
                })
                .collect();
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let winners: Vec<_> = results.iter().filter(|(_, r)| r.is_ok()).collect();
            assert_eq!(winners.len(), 1, "exactly one creator succeeds");
            let loser = results.iter().find(|(_, r)| r.is_err()).unwrap();
            assert!(matches!(loser.1, Err(OpenError::AlreadyExists)));

            let mut db = filedb(&path);
            let kept = DurableSession::load(&mut s1(&mut db), &binding(alice_pk, bob_pk))
                .unwrap()
                .unwrap();
            assert_eq!(
                kept.session.ratchet.our_dh_public().to_bytes(),
                winners[0].0
            );
        }
    }

    // ── P1: stale instances ───────────────────────────────────────────────────

    /// P1 regression, real SQLite, two connections to one file. A stale
    /// instance used to overwrite the newer generation written by another
    /// instance and release a ciphertext competing with one already sent.
    #[test]
    fn p1_stale_instance_cannot_overwrite_a_newer_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.db");
        let (mut c1, mut c2) = (filedb(&path), filedb(&path));
        let p = pair();
        let b = binding(p.alice_pk, p.bob_pk);
        DurableSession::create(
            &mut s1(&mut c1),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();
        let mut stale = DurableSession::load(&mut s1(&mut c1), &b).unwrap().unwrap();
        let mut fresh = DurableSession::load(&mut s1(&mut c2), &b).unwrap().unwrap();
        for m in [b"a", b"b", b"c"] {
            send(&mut fresh, &mut s1(&mut c2), m);
        }
        let newest = stored(&mut s1(&mut c1), &fresh);
        let before = installed(&stale);

        let staged = stale.stage_encrypt(b"competing").unwrap();
        match stale.commit(&mut s1(&mut c1), staged) {
            Err(CommitError::Conflict(Conflict::GenerationMismatch {
                expected: 0,
                found: 3,
            })) => {}
            other => panic!(
                "expected a generation conflict, got {:?}",
                other.map(|_| ())
            ),
        }
        // Nothing was written, nothing was installed, nothing was released.
        assert_eq!(*stored(&mut s1(&mut c1), &fresh), *newest);
        assert_eq!(*installed(&stale), *before);
        assert_eq!(stale.generation(), 0);
        assert!(stale.is_conflicted());
        assert!(matches!(
            stale.stage_encrypt(b"again"),
            Err(StageError::Conflicted)
        ));
        // The conflict rolled its transaction back: the connection is usable.
        assert_eq!(
            DurableSession::load(&mut s1(&mut c1), &b)
                .unwrap()
                .unwrap()
                .generation(),
            3
        );
        // The newer instance continues normally.
        send(&mut fresh, &mut s1(&mut c2), b"d");
    }

    /// P2 through the ordinary API: of two instances at the same generation,
    /// only the first commit releases a ciphertext.
    #[test]
    fn p2_two_instances_cannot_both_release_a_ciphertext_for_one_generation() {
        let p = pair();
        let mut db = memdb();
        let b = binding(p.alice_pk, p.bob_pk);
        DurableSession::create(
            &mut s1(&mut db),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();
        let mut x = DurableSession::load(&mut s1(&mut db), &b).unwrap().unwrap();
        let mut y = DurableSession::load(&mut s1(&mut db), &b).unwrap().unwrap();
        let tx = x.stage_encrypt(b"x").unwrap();
        let ty = y.stage_encrypt(b"y").unwrap();
        assert!(x.commit(&mut s1(&mut db), tx).is_ok());
        assert!(matches!(
            y.commit(&mut s1(&mut db), ty),
            Err(CommitError::Conflict(Conflict::GenerationMismatch { .. }))
        ));
    }

    #[test]
    fn predecessor_check_covers_missing_invalid_rebound_and_other_role_records() {
        let p = pair();
        let key = session_storage_key(&p.bob_pk);
        let mut db = memdb();
        let mut s = DurableSession::create(
            &mut s1(&mut db),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();

        let commit_against = |db: &mut EncryptedStore, s: &mut DurableSession| {
            let staged = s.stage_encrypt(b"m").unwrap();
            let r = s.commit(&mut s1(db), staged);
            s.status = Status::Active; // re-arm for the next case
            r
        };

        db.delete(&key).unwrap();
        assert!(matches!(
            commit_against(&mut db, &mut s),
            Err(CommitError::Conflict(Conflict::RecordMissing))
        ));

        db.put(&key, b"garbage").unwrap();
        assert!(matches!(
            commit_against(&mut db, &mut s),
            Err(CommitError::Conflict(Conflict::StoredRecordInvalid(_)))
        ));

        let other_us = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).to_bytes();
        let mut ad = other_us.to_vec();
        ad.extend_from_slice(&p.bob_pk);
        let foreign = Session {
            ratchet: DoubleRatchet::init_alice_v3(
                &[1; 32],
                PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())),
                SESSION_START,
            ),
            ad,
            peer_identity_pk: p.bob_pk,
            protocol_version: SESSION_PROTOCOL_VERSION,
        };
        let rec =
            encode_session_checkpoint(&foreign, SessionRole::Initiator, &other_us, 0).unwrap();
        db.put(&key, &rec).unwrap();
        assert!(matches!(
            commit_against(&mut db, &mut s),
            Err(CommitError::Conflict(Conflict::BindingMismatch(_)))
        ));

        let mut ad = p.bob_pk.to_vec();
        ad.extend_from_slice(&p.alice_pk);
        let responder = Session {
            ratchet: DoubleRatchet::init_bob_v3(&[1; 32], StaticSecret::random_from_rng(&mut os_rng())),
            ad,
            peer_identity_pk: p.bob_pk,
            protocol_version: SESSION_PROTOCOL_VERSION,
        };
        let rec =
            encode_session_checkpoint(&responder, SessionRole::Responder, &p.alice_pk, 0).unwrap();
        db.put(&key, &rec).unwrap();
        assert!(matches!(
            commit_against(&mut db, &mut s),
            Err(CommitError::Conflict(Conflict::RoleMismatch))
        ));

        // Another session with the same peer, identities, role and generation:
        // what a removal followed by a new creation leaves.
        let replacement = pair();
        let mut ad = p.alice_pk.to_vec();
        ad.extend_from_slice(&p.bob_pk);
        let replacement = Session {
            ad,
            peer_identity_pk: p.bob_pk,
            protocol_version: SESSION_PROTOCOL_VERSION,
            ..replacement.alice
        };
        let rec = encode_session_checkpoint(&replacement, SessionRole::Initiator, &p.alice_pk, 0)
            .unwrap();
        db.put(&key, &rec).unwrap();
        assert!(matches!(
            commit_against(&mut db, &mut s),
            Err(CommitError::Conflict(Conflict::Superseded))
        ));
        assert_eq!(db.get(&key).unwrap(), *rec);
        assert_eq!(s.generation(), 0);
    }

    /// A row the store cannot authenticate is never a match. (Producing one
    /// through S1 needs raw SQL access, so the decision is tested directly.)
    #[test]
    fn an_unreadable_record_satisfies_no_precondition() {
        let b = binding([1; 32], [2; 32]);
        assert!(matches!(
            check_precondition(Current::Unreadable, &Expect::Absent),
            Err(Conflict::RecordExists)
        ));
        assert!(matches!(
            check_precondition(
                Current::Unreadable,
                &Expect::Predecessor {
                    generation: 0,
                    role: SessionRole::Initiator,
                    binding: &b,
                    digest: &[0; 32],
                }
            ),
            Err(Conflict::StoredRecordUnreadable)
        ));
    }

    // ── Transitions ───────────────────────────────────────────────────────────

    /// Alice and Bob each keep their session only in their own encrypted
    /// store, and are rebuilt from it before every message.
    #[test]
    fn conversation_survives_reloading_both_sides_from_the_store() {
        let p = pair();
        let (mut da, mut dbb) = (memdb(), memdb());
        let (ba, bb) = (binding(p.alice_pk, p.bob_pk), binding(p.bob_pk, p.alice_pk));
        DurableSession::create(
            &mut s1(&mut da),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();
        DurableSession::create(&mut s1(&mut dbb), p.bob, SessionRole::Responder, p.bob_pk).unwrap();

        for i in 0u8..4 {
            let mut a = DurableSession::load(&mut s1(&mut da), &ba)
                .unwrap()
                .unwrap();
            let msg = send(&mut a, &mut s1(&mut da), &[i]);
            let mut b = DurableSession::load(&mut s1(&mut dbb), &bb)
                .unwrap()
                .unwrap();
            assert_eq!(recv(&mut b, &mut s1(&mut dbb), &msg), [i]);
            drop((a, b));

            let mut b = DurableSession::load(&mut s1(&mut dbb), &bb)
                .unwrap()
                .unwrap();
            assert_eq!(b.role(), SessionRole::Responder);
            let reply = send(&mut b, &mut s1(&mut dbb), &[i, i]);
            let mut a = DurableSession::load(&mut s1(&mut da), &ba)
                .unwrap()
                .unwrap();
            assert_eq!(recv(&mut a, &mut s1(&mut da), &reply), [i, i]);
            assert_eq!(a.generation(), 2 * u64::from(i) + 2);
        }
    }

    #[test]
    fn staging_does_not_touch_installed_or_stored_state() {
        let p = pair();
        let mut db = memdb();
        let s = DurableSession::create(
            &mut s1(&mut db),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();
        let (mem, disk) = (installed(&s), stored(&mut s1(&mut db), &s));
        let staged = s.stage_encrypt(b"x").unwrap();
        assert_eq!(staged.generation(), 1);
        assert_eq!(*installed(&s), *mem);
        assert_eq!(*stored(&mut s1(&mut db), &s), *disk);
        drop(staged);
        assert_eq!(*installed(&s), *mem);
        assert_eq!(s.generation(), 0);
    }

    /// S1 atomicity: a checkpoint written in a transaction that is dropped
    /// without `commit` is not visible, and the previous generation loads.
    #[test]
    fn uncommitted_s1_transaction_leaves_the_previous_generation() {
        let p = pair();
        let mut db = memdb();
        let b = binding(p.alice_pk, p.bob_pk);
        let mut s = DurableSession::create(
            &mut s1(&mut db),
            p.alice,
            SessionRole::Initiator,
            p.alice_pk,
        )
        .unwrap();
        send(&mut s, &mut s1(&mut db), b"one");
        let committed = stored(&mut s1(&mut db), &s);

        let staged = s.stage_encrypt(b"two").unwrap();
        {
            let tx = db.transaction().unwrap();
            tx.put(&s.key, &staged.record).unwrap();
            // dropped without commit
        }
        drop(staged);
        assert_eq!(*stored(&mut s1(&mut db), &s), *committed);
        let reloaded = DurableSession::load(&mut s1(&mut db), &b).unwrap().unwrap();
        assert_eq!(reloaded.generation(), 1);
        assert_eq!(*installed(&reloaded), *installed(&s));
    }

    #[test]
    fn not_committed_keeps_the_installed_state_and_withholds_output() {
        let p = pair();
        let mut store = FakeStore::default();
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let (mem, disk) = (installed(&s), stored(&mut store, &s));

        store.next_write = Some(Fault::NotCommitted);
        let staged = s.stage_encrypt(b"lost").unwrap();
        assert!(matches!(
            s.commit(&mut store, staged),
            Err(CommitError::NotCommitted(_))
        ));
        assert_eq!(*installed(&s), *mem);
        assert_eq!(*stored(&mut store, &s), *disk);
        assert_eq!(s.generation(), 0);
        assert_eq!(s.unresolved_generation(), None);
        assert!(!s.is_conflicted());

        // The session remains usable; the caller decides whether to try again.
        let mut bob_store = FakeStore::default();
        let mut bob =
            DurableSession::create(&mut bob_store, p.bob, SessionRole::Responder, p.bob_pk)
                .unwrap();
        let msg = send(&mut s, &mut store, b"sent");
        assert_eq!(msg.0.n, 0, "the discarded attempt consumed no counter");
        assert_eq!(recv(&mut bob, &mut bob_store, &msg), b"sent");
    }

    #[test]
    fn unknown_outcome_leaves_the_session_unresolved_whatever_was_stored() {
        for fault in [Fault::UnknownStored, Fault::UnknownLost] {
            let p = pair();
            let mut store = FakeStore::default();
            let mut s =
                DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
                    .unwrap();
            let mem = installed(&s);

            store.next_write = Some(fault);
            let staged = s.stage_encrypt(b"maybe").unwrap();
            assert!(matches!(
                s.commit(&mut store, staged),
                Err(CommitError::OutcomeUnknown(_))
            ));
            assert_eq!(s.unresolved_generation(), Some(1));
            assert_eq!(*installed(&s), *mem, "staged state is not installed");
            assert_eq!(s.generation(), 0);

            assert!(matches!(
                s.stage_encrypt(b"next"),
                Err(StageError::Unresolved {
                    attempted_generation: 1
                })
            ));
            assert!(matches!(
                s.stage_decrypt(
                    &Header {
                        dh: [0; 32],
                        pn: 0,
                        n: 0
                    },
                    &[]
                ),
                Err(StageError::Unresolved { .. })
            ));
        }
    }

    #[test]
    fn a_transition_commits_only_onto_the_state_it_was_staged_from() {
        let p = pair();
        let mut store = FakeStore::default();
        let b = binding(p.alice_pk, p.bob_pk);
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let first = s.stage_encrypt(b"a").unwrap();
        let second = s.stage_encrypt(b"b").unwrap();
        s.commit(&mut store, first).unwrap();
        let after_first = stored(&mut store, &s);
        assert!(matches!(
            s.commit(&mut store, second),
            Err(CommitError::StaleTransition)
        ));
        assert_eq!(*stored(&mut store, &s), *after_first);

        // A transition staged by one instance cannot be committed by another.
        let mut other = DurableSession::load(&mut store, &b).unwrap().unwrap();
        let staged = s.stage_encrypt(b"c").unwrap();
        assert!(matches!(
            other.commit(&mut store, staged),
            Err(CommitError::StaleTransition)
        ));
    }

    #[test]
    fn a_failed_decrypt_stages_nothing() {
        let p = pair();
        let mut store = FakeStore::default();
        let s =
            DurableSession::create(&mut store, p.bob, SessionRole::Responder, p.bob_pk).unwrap();
        let mem = installed(&s);
        let forged = Header {
            dh: [7; 32],
            pn: 0,
            n: 0,
        };
        assert!(matches!(
            s.stage_decrypt(&forged, &[0u8; 40]),
            Err(StageError::Ratchet(RatchetError::Decryption))
        ));
        assert_eq!(*installed(&s), *mem);
    }

    // ── Staged output: who owns it, and when it is destroyed ─────────────────
    //
    // A staged decrypt owns the plaintext until a commit hands it to the
    // caller. These tests pin two things without reading freed memory: the
    // plaintext is held in a wiping type, and the transition drops its output
    // exactly when the ownership rules say — never before a successful commit
    // has returned it, and no later than the end of a commit that fails.

    fn is_wiping<T: zeroize::ZeroizeOnDrop>(_: &T) {}

    /// Compile-time pin: the output of a staged decrypt is a wiping type, on
    /// both the established-session and the first-message paths.
    #[test]
    fn staged_plaintext_is_held_in_a_wiping_type() {
        let p = pair();
        let mut a_store = FakeStore::default();
        let mut b_store = FakeStore::default();
        let mut alice =
            DurableSession::create(&mut a_store, p.alice, SessionRole::Initiator, p.alice_pk)
                .unwrap();
        let msg = send(&mut alice, &mut a_store, b"first");

        let provisional = ProvisionalSession::new(
            Session {
                ratchet: p.bob.ratchet.staged_copy(),
                ad: p.bob.ad.clone(),
                peer_identity_pk: p.bob.peer_identity_pk,
                protocol_version: SESSION_PROTOCOL_VERSION,
            },
            SessionRole::Responder,
            p.bob_pk,
        )
        .unwrap();
        let first = provisional.stage_first_decrypt(&msg.0, &msg.1).unwrap();
        is_wiping(first.output());

        let bob =
            DurableSession::create(&mut b_store, p.bob, SessionRole::Responder, p.bob_pk).unwrap();
        let staged = bob.stage_decrypt(&msg.0, &msg.1).unwrap();
        is_wiping(staged.output());
        assert_eq!(staged.output().as_slice(), b"first");
    }

    /// Records how often, and therefore when, its owner is dropped.
    struct DropProbe(std::rc::Rc<std::cell::Cell<u32>>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    fn drops() -> std::rc::Rc<std::cell::Cell<u32>> {
        std::rc::Rc::new(std::cell::Cell::new(0))
    }

    /// A staged transition whose output is a probe instead of plaintext: the
    /// ownership of the output is the same whatever its type.
    fn staged_probe(
        s: &DurableSession,
        count: &std::rc::Rc<std::cell::Cell<u32>>,
    ) -> StagedTransition<DropProbe> {
        s.stage(|r, ad| {
            r.encrypt(b"probe", ad)
                .map(|_| DropProbe(std::rc::Rc::clone(count)))
        })
        .unwrap()
    }

    /// The plaintext a commit releases is the buffer the staged transition
    /// held: it was moved, not copied, so no second owner was made between
    /// staging and release. Compared by heap address, which a move of a `Vec`
    /// does not change and a copy always does. This does not cover the step
    /// before staging (the ratchet's buffer into the transition), which no test
    /// observes.
    #[test]
    fn the_released_plaintext_is_the_staged_buffer_not_a_copy() {
        let p = pair();
        let mut a_store = FakeStore::default();
        let mut b_store = FakeStore::default();
        let mut alice =
            DurableSession::create(&mut a_store, p.alice, SessionRole::Initiator, p.alice_pk)
                .unwrap();
        let first = send(
            &mut alice,
            &mut a_store,
            b"a message long enough to allocate",
        );

        // Established-session path.
        let mut bob =
            DurableSession::create(&mut b_store, p.bob, SessionRole::Responder, p.bob_pk).unwrap();
        let staged = bob.stage_decrypt(&first.0, &first.1).unwrap();
        let staged_at = staged.output().as_ptr();
        let released = bob.commit(&mut b_store, staged).unwrap();
        assert_eq!(released.as_ptr(), staged_at, "commit released a copy");
        assert_eq!(released.as_slice(), b"a message long enough to allocate");

        // First-message path: a provisional responder promoted by its first
        // message.
        let mut c_store = FakeStore::default();
        let other = pair();
        let mut sender = DurableSession::create(
            &mut c_store,
            other.alice,
            SessionRole::Initiator,
            other.alice_pk,
        )
        .unwrap();
        let msg = send(&mut sender, &mut c_store, b"the first message, long enough");
        let provisional =
            ProvisionalSession::new(other.bob, SessionRole::Responder, other.bob_pk).unwrap();
        let staged = provisional.stage_first_decrypt(&msg.0, &msg.1).unwrap();
        let staged_at = staged.output().as_ptr();
        let mut d_store = FakeStore::default();
        let (_, released) = provisional.promote_with(&mut d_store, staged, &[]).unwrap();
        assert_eq!(released.as_ptr(), staged_at, "promotion released a copy");
    }

    /// STAGE -> COMMIT -> SUCCESS: the output is not dropped by the commit; it
    /// belongs to the caller, who is the one to drop it.
    #[test]
    fn a_successful_commit_hands_the_output_to_the_caller_undestroyed() {
        let p = pair();
        let mut store = FakeStore::default();
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let count = drops();
        let staged = staged_probe(&s, &count);
        let released = s.commit(&mut store, staged).unwrap();
        assert_eq!(
            count.get(),
            0,
            "the commit must not destroy what it releases"
        );
        assert_eq!(s.generation(), 1);
        drop(released);
        assert_eq!(count.get(), 1);
    }

    /// STAGE -> DROP: a transition that is never committed drops its output
    /// with it, and changes nothing.
    #[test]
    fn an_abandoned_transition_drops_its_output_and_changes_nothing() {
        let p = pair();
        let mut store = FakeStore::default();
        let s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let (mem, disk) = (installed(&s), stored(&mut store, &s));
        let count = drops();
        let staged = staged_probe(&s, &count);
        assert_eq!(count.get(), 0, "staging alone does not destroy the output");
        drop(staged);
        assert_eq!(count.get(), 1);
        assert_eq!(*installed(&s), *mem);
        assert_eq!(*stored(&mut store, &s), *disk);
    }

    /// STAGE -> COMMIT -> REJECTION / OUTCOME UNKNOWN: every way a commit can
    /// fail drops the output before the error reaches the caller, and releases
    /// nothing.
    #[test]
    fn every_failed_commit_drops_the_staged_output() {
        // The store reports the write as not committed.
        let p = pair();
        let mut store = FakeStore::default();
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let count = drops();
        let staged = staged_probe(&s, &count);
        store.next_write = Some(Fault::NotCommitted);
        assert!(matches!(
            s.commit(&mut store, staged),
            Err(CommitError::NotCommitted(_))
        ));
        assert_eq!(count.get(), 1, "NotCommitted");

        // The store reports an unknown outcome, whether or not it stored the
        // record; a transition staged earlier is then refused as unresolved.
        for (fault, name) in [
            (Fault::UnknownStored, "OutcomeUnknown (stored)"),
            (Fault::UnknownLost, "OutcomeUnknown (lost)"),
        ] {
            let p = pair();
            let mut store = FakeStore::default();
            let mut s =
                DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
                    .unwrap();
            let (count, later) = (drops(), drops());
            let staged = staged_probe(&s, &count);
            let queued = staged_probe(&s, &later);
            store.next_write = Some(fault);
            assert!(matches!(
                s.commit(&mut store, staged),
                Err(CommitError::OutcomeUnknown(_))
            ));
            assert_eq!(count.get(), 1, "{name}");
            assert!(matches!(
                s.commit(&mut store, queued),
                Err(CommitError::Unresolved { .. })
            ));
            assert_eq!(later.get(), 1, "{name}: refused as unresolved");
        }

        // The session record moved on under this instance.
        let p = pair();
        let mut store = FakeStore::default();
        let b = binding(p.alice_pk, p.bob_pk);
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let mut rival = DurableSession::load(&mut store, &b).unwrap().unwrap();
        let advance = rival.stage_encrypt(b"other").unwrap();
        rival.commit(&mut store, advance).unwrap();
        let (count, held) = (drops(), drops());
        let staged = staged_probe(&s, &count);
        let queued = staged_probe(&s, &held);
        assert!(matches!(
            s.commit(&mut store, staged),
            Err(CommitError::Conflict(_))
        ));
        assert_eq!(count.get(), 1, "Conflict");
        // The instance is now conflicted: a transition staged before that is
        // refused, and dropped.
        assert!(matches!(
            s.commit(&mut store, queued),
            Err(CommitError::Conflicted)
        ));
        assert_eq!(held.get(), 1, "Conflicted");

        // A transition from another instance, and one from an older state.
        let p = pair();
        let mut store = FakeStore::default();
        let b = binding(p.alice_pk, p.bob_pk);
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let mut other = DurableSession::load(&mut store, &b).unwrap().unwrap();
        let (foreign, old) = (drops(), drops());
        let staged = staged_probe(&s, &foreign);
        assert!(matches!(
            other.commit(&mut store, staged),
            Err(CommitError::StaleTransition)
        ));
        assert_eq!(foreign.get(), 1, "StaleTransition (other instance)");
        let first = staged_probe(&s, &old);
        let advance = s.stage_encrypt(b"x").unwrap();
        s.commit(&mut store, advance).unwrap();
        assert!(matches!(
            s.commit(&mut store, first),
            Err(CommitError::StaleTransition)
        ));
        assert_eq!(old.get(), 1, "StaleTransition (older state)");

        // A side write that cannot be batched with the checkpoint.
        let count = drops();
        let staged = staged_probe(&s, &count);
        let side = [
            SideWrite::insert("dup:1".into(), Zeroizing::new(vec![1])).unwrap(),
            SideWrite::insert("dup:1".into(), Zeroizing::new(vec![2])).unwrap(),
        ];
        assert!(matches!(
            s.commit_with(&mut store, staged, &side),
            Err(CommitError::SideWrite(_))
        ));
        assert_eq!(count.get(), 1, "SideWrite");

        // A side precondition that fails: the transition is rejected, and the
        // session stays usable.
        let taken = SideWrite::insert("taken:1".into(), Zeroizing::new(vec![1])).unwrap();
        let staged = s.stage_encrypt(b"y").unwrap();
        s.commit_with(&mut store, staged, &[taken]).unwrap();
        let count = drops();
        let staged = staged_probe(&s, &count);
        let absent = SideWrite::require_absent("taken:1".into()).unwrap();
        assert!(matches!(
            s.commit_with(&mut store, staged, &[absent]),
            Err(CommitError::SideConflict { .. })
        ));
        assert_eq!(count.get(), 1, "SideConflict");
    }

    /// A first message staged by one provisional session cannot be promoted
    /// by another, even though both are at generation 0: only the instance
    /// tells them apart. Nothing is written and nothing is released.
    #[test]
    fn a_first_message_staged_by_another_provisional_session_is_refused() {
        let fresh = || {
            let p = pair();
            let mut a_store = FakeStore::default();
            let mut alice =
                DurableSession::create(&mut a_store, p.alice, SessionRole::Initiator, p.alice_pk)
                    .unwrap();
            let msg = send(&mut alice, &mut a_store, b"the first message");
            let provisional =
                ProvisionalSession::new(p.bob, SessionRole::Responder, p.bob_pk).unwrap();
            (provisional, msg)
        };
        let (staging, msg) = fresh();
        let (other, _) = fresh();
        let staged = staging.stage_first_decrypt(&msg.0, &msg.1).unwrap();
        assert_eq!(staged.base_generation, 0);
        let mut store = FakeStore::default();
        assert!(matches!(
            other.promote_with(&mut store, staged, &[]),
            Err(OpenError::StaleTransition)
        ));
        assert!(store.records.is_empty(), "nothing was written");
    }

    /// `commit_with` reports a side precondition that fails by its position
    /// in `side`, which callers match on (in `messaging.rs`, a conflict at
    /// side index 0 or 1 is a duplicate message). Both positions are tried on
    /// the same instance: the second pass also shows that a side conflict
    /// leaves the instance usable, and it catches an index fixed at 0. Found
    /// by mutation testing: the step from the store's write index (the
    /// session record is 0) to the side index was never checked, so
    /// `index - 1` turned into `index + 1` or `index / 1` passed every test
    /// of this crate.
    #[test]
    fn a_side_conflict_names_the_side_write_that_conflicted() {
        let p = pair();
        let mut store = FakeStore::default();
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        let taken = SideWrite::insert("taken:1".into(), Zeroizing::new(vec![1])).unwrap();
        let staged = s.stage_encrypt(b"x").unwrap();
        s.commit_with(&mut store, staged, &[taken]).unwrap();
        for at in 0..2 {
            let mut side = vec![SideWrite::require_absent("free:1".into()).unwrap()];
            side.insert(at, SideWrite::require_absent("taken:1".into()).unwrap());
            let staged = s.stage_encrypt(b"y").unwrap();
            let result = s.commit_with(&mut store, staged, &side);
            assert!(
                matches!(result, Err(CommitError::SideConflict { index, .. }) if index == at),
                "the conflict is reported at side index {at}"
            );
        }
    }

    /// A transition staged on one unsaved session cannot be stored by
    /// another through `create_staged`, even though both are at generation
    /// 0: only the instance tells them apart. Nothing is written. Found by
    /// mutation testing: with `||` turned into `&&` in that check, the
    /// transition of another instance was stored, and no test noticed.
    #[test]
    fn a_transition_staged_on_another_unsaved_session_is_refused() {
        let unsaved = || {
            let p = pair();
            DurableSession::unsaved(p.alice, SessionRole::Initiator, p.alice_pk).unwrap()
        };
        let staging = unsaved();
        let other = unsaved();
        let staged = staging.stage_encrypt(b"the first message").unwrap();
        assert_eq!(staged.base_generation, 0);
        let mut store = FakeStore::default();
        assert!(matches!(
            DurableSession::create_staged(&mut store, other, staged, &[]),
            Err(OpenError::StaleTransition)
        ));
        assert!(store.records.is_empty(), "nothing was written");
    }

    /// The first-message path releases plaintext only through a successful
    /// promotion, and a rejected promotion returns none.
    #[test]
    fn a_first_message_is_released_only_by_a_successful_promotion() {
        let fresh = || {
            let p = pair();
            let mut a_store = FakeStore::default();
            let mut alice =
                DurableSession::create(&mut a_store, p.alice, SessionRole::Initiator, p.alice_pk)
                    .unwrap();
            let msg = send(&mut alice, &mut a_store, b"the first message");
            let provisional =
                ProvisionalSession::new(p.bob, SessionRole::Responder, p.bob_pk).unwrap();
            (provisional, msg)
        };

        // Success: the plaintext arrives intact.
        let (provisional, msg) = fresh();
        let mut store = FakeStore::default();
        let staged = provisional.stage_first_decrypt(&msg.0, &msg.1).unwrap();
        let (session, plaintext): (DurableSession, Zeroizing<Vec<u8>>) =
            provisional.promote_with(&mut store, staged, &[]).unwrap();
        assert_eq!(plaintext.as_slice(), b"the first message");
        assert_eq!(session.generation(), 1);

        // Rejection: a record already exists for the peer.
        let (provisional, msg) = fresh();
        let mut store = FakeStore::default();
        let staged = provisional.stage_first_decrypt(&msg.0, &msg.1).unwrap();
        let other = pair();
        let existing = DurableSession::create(
            &mut store,
            Session {
                ratchet: other.bob.ratchet,
                ad: provisional.inner.session.ad.clone(),
                peer_identity_pk: provisional.inner.session.peer_identity_pk,
                protocol_version: SESSION_PROTOCOL_VERSION,
            },
            SessionRole::Responder,
            provisional.inner.our_identity_pk,
        )
        .unwrap();
        let before = stored(&mut store, &existing);
        assert!(matches!(
            provisional.promote_with(&mut store, staged, &[]),
            Err(OpenError::AlreadyExists)
        ));
        assert_eq!(
            *stored(&mut store, &existing),
            *before,
            "nothing was written"
        );

        // Rejection: the store reports the write as not committed, or unknown.
        for fault in [
            Fault::NotCommitted,
            Fault::UnknownStored,
            Fault::UnknownLost,
        ] {
            let (provisional, msg) = fresh();
            let mut store = FakeStore::default();
            let staged = provisional.stage_first_decrypt(&msg.0, &msg.1).unwrap();
            store.next_write = Some(fault);
            assert!(matches!(
                provisional.promote_with(&mut store, staged, &[]),
                Err(OpenError::NotCommitted(_) | OpenError::OutcomeUnknown(_))
            ));
        }
    }

    /// F-1 at the session level: a stored record whose `nr` could overflow is
    /// refused when loaded (decode), while a message that would carry a valid
    /// state past the limit is refused when staged (transition) — without
    /// touching the installed or stored state.
    #[test]
    fn receive_counter_limit_is_enforced_on_load_and_on_stage() {
        use core_crypto::ratchet::{CheckpointError, MAX_SKIP};
        const LIMIT: u32 = u32::MAX - MAX_SKIP - 1;

        let p = pair();
        let (mut alice, mut bob_r) = (p.alice.ratchet, p.bob.ratchet);
        let (h, c) = alice.encrypt(b"sync", &p.alice.ad).unwrap();
        bob_r.decrypt(&h, &c, &p.bob.ad).unwrap();
        // Move both counters, leaving the chain keys in step.
        let with_counter = |r: &DoubleRatchet, off: usize, v: u32| {
            let mut rec = r.to_checkpoint_v3().unwrap().to_vec();
            rec[off..off + 4].copy_from_slice(&v.to_be_bytes());
            DoubleRatchet::from_checkpoint_v3(&rec)
        };
        let Ok(mut alice) = with_counter(&alice, 162, LIMIT) else {
            panic!("ns")
        };
        let Ok(bob_r) = with_counter(&bob_r, 166, LIMIT) else {
            panic!("nr")
        };
        assert!(matches!(
            with_counter(&bob_r, 166, LIMIT + 1),
            Err(CheckpointError::CounterExhausted("nr"))
        ));

        let mut db = memdb();
        let bob = Session {
            ratchet: bob_r,
            ad: p.bob.ad.clone(),
            peer_identity_pk: p.alice_pk,
            protocol_version: SESSION_PROTOCOL_VERSION,
        };
        let s = DurableSession::create(&mut s1(&mut db), bob, SessionRole::Responder, p.bob_pk)
            .unwrap();
        let (mem, disk) = (installed(&s), stored(&mut s1(&mut db), &s));

        // Transition: an authentic message at n = LIMIT decrypts in the
        // staged copy, but the resulting nr = LIMIT + 1 cannot be persisted.
        let (h, c) = alice.encrypt(b"over", &p.alice.ad).unwrap();
        assert_eq!(h.n, LIMIT);
        assert!(matches!(
            s.stage_decrypt(&h, &c),
            Err(StageError::Checkpoint(SessionCheckpointError::Ratchet(
                CheckpointError::CounterExhausted("nr")
            )))
        ));
        // A forged header at n = u32::MAX fails the skip limit, no overflow.
        let forged = Header {
            dh: h.dh,
            pn: 0,
            n: u32::MAX,
        };
        assert!(matches!(
            s.stage_decrypt(&forged, &[0u8; 40]),
            Err(StageError::Ratchet(RatchetError::SkipLimit))
        ));
        assert_eq!(*installed(&s), *mem);
        assert_eq!(*stored(&mut s1(&mut db), &s), *disk);

        // Decode: a stored record past the limit is refused by load.
        let mut rec = disk.to_vec();
        rec[150 + 166..150 + 170].copy_from_slice(&(LIMIT + 1).to_be_bytes());
        db.put(&s.key, &rec).unwrap();
        assert!(matches!(
            DurableSession::load(&mut s1(&mut db), &binding(p.bob_pk, p.alice_pk)),
            Err(OpenError::Invalid(SessionCheckpointError::Ratchet(
                CheckpointError::CounterExhausted("nr")
            )))
        ));
    }

    #[test]
    fn generation_does_not_wrap() {
        let p = pair();
        let mut store = FakeStore::default();
        let mut s = DurableSession::create(&mut store, p.alice, SessionRole::Initiator, p.alice_pk)
            .unwrap();
        s.generation = u64::MAX;
        assert!(matches!(
            s.stage_encrypt(b"x"),
            Err(StageError::GenerationExhausted)
        ));
    }
}
