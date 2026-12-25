//! Optional durable storage for the relay: one SQLite file
//! ([`RelayConfig::db`](crate::server::RelayConfig::db)).
//!
//! The relay keeps serving from memory. This file is written through before
//! a request that changes stored state is answered, so an envelope the relay
//! accepted (`SEND` answered OK) survives a restart, and so does a deletion
//! (`DELETE` answered OK) and a bundle (`PUT_BUNDLE` answered OK). A `SEND`
//! of bytes already stored changes nothing but, on V2, the period noted as
//! that of its last SEND, and is answered only after a
//! commit too ([`Disk::rewrite_envelope`]), as a new envelope is. If a
//! write fails, the request is not answered and the connection is closed:
//! the client sees a network error and retries, as after any lost answer.
//!
//! Stored as received: envelopes are end-to-end encrypted by the endpoints;
//! their recipient keys, sizes and arrival times are not. Encrypting the disk
//! is left to the host. The file (and SQLite's `-wal` and `-shm` beside it) is
//! readable by its owner only. When an envelope is deleted or expires,
//! `secure_delete` overwrites its row in the database file, and the
//! write-ahead log, which still holds the pages written when it was stored,
//! is checkpointed and cut to nothing before the deletion is answered
//! ([`Disk::truncate_log`]); so is a log a relay that was killed left behind,
//! when the relay next starts. What this does not give: SQLite can keep a
//! copy of a row in the unused part of a page it rearranged, which
//! `secure_delete` does not reach, until it uses that space again (a review
//! of this change found whole deleted envelopes in the database file that
//! way); the log is cut, not overwritten, so the blocks it had are free space
//! of the file system, which may keep their bytes; and a cut that fails (the
//! file is being read by another process) is tried again later, not at
//! once. A replaced or dropped bundle (public data) may stay in the log
//! until the next cut.
//!
//! While the disk refuses writes (full, failing), every SEND and DELETE, and
//! every PUT_BUNDLE that changes a bundle, is refused this way until the disk
//! is fixed; reads keep working, and a PUT_BUNDLE of the bundle already
//! stored is answered without a write.
//!
//! A V2 relay also keeps a row for each envelope a recipient deleted, until
//! its sender has the room back (tracker R-93, `State::kept`): until the
//! first request after the daily mark it waits for, the first or second to
//! come, or sooner if the envelope would have expired and a sweep or a start
//! finds that. It holds a hash of the recipient and the envelope's
//! SHA-256, the sender's key, the envelope's length and the time it was
//! stored, and the number of the period in which the room comes back; not the
//! envelope, its recipient or when it was deleted (the period says at most
//! between which two daily marks). An envelope sent again while it is stored
//! has the period of that beside it. Who has the file can
//! test a guess at the recipient only with the envelope's bytes at hand. The
//! table is added to a file from before it; an older build ignores it.
//!
//! Ages are kept with the monotonic clock while the relay runs, and with the
//! wall clock in the file: a restart computes each envelope's age from the
//! wall clock. If the host's clock jumped forward by more than the TTL
//! between two runs, envelopes the relay had accepted are dropped at load;
//! if it went back, they are kept longer. The host needs a correct clock.
//!
//! Sequence numbers are `u64` and stored bit for bit in SQLite's signed
//! 64-bit `INTEGER`; nothing here orders by them in SQL.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};

use crate::protocol::Key;
use crate::server::Tag;

/// The layout this build writes and reads.
const SCHEMA_VERSION: i64 = 1;

/// The relay's durable state.
pub(crate) struct Disk {
    conn: Connection,
    /// An envelope was deleted since the write-ahead log was last cut
    /// ([`Disk::truncate_log`]): the log may still hold its bytes.
    log_holds_deleted: bool,
    /// When a cut of the log last failed, if none has succeeded since.
    cut_failed: Option<Instant>,
}

/// How long this connection waits for another one's lock, as SQLite's
/// default for a connection made here. Not for the cut of the log
/// ([`Disk::truncate_log`]).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// How soon at the earliest a cut of the log that failed is tried again.
pub(crate) const CUT_RETRY: Duration = Duration::from_secs(60);

/// One envelope [`Disk::load`] found.
pub(crate) struct LoadedEnvelope {
    pub recipient: Key,
    pub seq: u64,
    pub age: Duration,
    pub bytes: Vec<u8>,
    /// The wall clock when it was stored.
    pub stored_at_ms: u64,
    /// The period it was last sent in, if that is recorded: only once it was
    /// sent again.
    pub sent: Option<u64>,
}

/// What [`Disk::load`] found: envelopes still within the TTL, with their age.
pub(crate) struct Loaded {
    pub next_seq: u64,
    pub envelopes: Vec<LoadedEnvelope>,
    /// In the order they were first stored.
    pub bundles: Vec<(Key, Vec<u8>)>,
}

/// A deleted envelope whose room is kept for its sender.
pub(crate) struct KeptRow {
    /// The number it had.
    pub seq: u64,
    pub tag: Tag,
    pub sender: Key,
    pub len: usize,
    /// The period at whose start the room comes back.
    pub until: u64,
}

/// The room [`Disk::load_kept`] found kept for one deleted envelope.
pub(crate) struct LoadedKept {
    pub tag: Tag,
    pub sender: Key,
    pub len: usize,
    /// The envelope's age.
    pub age: Duration,
    /// The period at whose start the room comes back.
    pub until: u64,
}

fn io_err(e: rusqlite::Error) -> io::Error {
    io::Error::other(format!("relay database: {e}"))
}

fn key_of(bytes: Vec<u8>) -> io::Result<Key> {
    bytes
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "relay database: bad key length"))
}

/// Makes `path` readable and writable by its owner only, creating it empty
/// if missing, before SQLite opens it (SQLite gives `-wal` and `-shm` the
/// database file's permissions); existing `-wal` and `-shm` files are
/// restricted too. One that is gone by the time it is restricted needs
/// nothing: another connection to the same file removed it as it closed
/// (the last connection of a relay that is stopping, while the next one
/// starts).
#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::fs::{OpenOptions, Permissions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?
        .set_permissions(Permissions::from_mode(0o600))?;
    for suffix in ["-wal", "-shm"] {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        let side = PathBuf::from(side);
        match std::fs::set_permissions(&side, Permissions::from_mode(0o600)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Milliseconds since the Unix epoch, now.
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Disk {
    /// Test aid: opens the database at `path`, ready to load and store.
    #[cfg(test)]
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let mut disk = Self::open_as_it_is(path)?;
        disk.add_kept_room()?;
        Ok(disk)
    }

    /// Opens (or creates) the database at `path`. Refuses a file written by
    /// another schema version. A file from before the room kept
    /// (`State::kept`) is left without the table and the column for it, so
    /// that one this relay then refuses stays as it was:
    /// [`Disk::add_kept_room`] comes before anything is loaded or stored.
    pub(crate) fn open_as_it_is(path: &Path) -> io::Result<Self> {
        restrict(path)?;
        let conn = Connection::open(path).map_err(io_err)?;
        Self::init(conn)
    }

    /// Adds what the file lacks of the table for the room kept and of the
    /// column for the period in which an envelope was last sent, set if it
    /// was sent again. An earlier build ignores both, and its own rows have
    /// no such period.
    pub(crate) fn add_kept_room(&mut self) -> io::Result<()> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS kept_room (
                     tag BLOB PRIMARY KEY,
                     sender BLOB NOT NULL,
                     len INTEGER NOT NULL,
                     stored_at_ms INTEGER NOT NULL,
                     until_period INTEGER NOT NULL
                 ) WITHOUT ROWID;",
            )
            .map_err(io_err)?;
        let has_sent: bool = self
            .conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM pragma_table_info('envelopes') WHERE name = 'sent_period')",
                [],
                |r| r.get(0),
            )
            .map_err(io_err)?;
        if !has_sent {
            self.conn
                .execute_batch("ALTER TABLE envelopes ADD COLUMN sent_period INTEGER;")
                .map_err(io_err)?;
        }
        Ok(())
    }

    fn init(conn: Connection) -> io::Result<Self> {
        // WAL with FULL sync: a committed transaction survives a crash or a
        // power loss of the host, as far as the disk keeps its promises. In
        // a rollback journal, FULL could lose the last commit on power loss,
        // so a database that does not switch to WAL is refused.
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
            .map_err(io_err)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(io::Error::other(format!(
                "relay database: journal mode is {mode}, not WAL"
            )));
        }
        conn.busy_timeout(BUSY_TIMEOUT).map_err(io_err)?;
        conn.pragma_update(None, "synchronous", "FULL").map_err(io_err)?;
        conn.pragma_update(None, "secure_delete", "ON").map_err(io_err)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS envelopes (
                 seq INTEGER PRIMARY KEY,
                 recipient BLOB NOT NULL,
                 stored_at_ms INTEGER NOT NULL,
                 bytes BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS bundles (owner BLOB PRIMARY KEY, bytes BLOB NOT NULL);",
        )
        .map_err(io_err)?;
        let version: Option<i64> = conn
            .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| r.get(0))
            .optional()
            .map_err(io_err)?;
        match version {
            None => {
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('schema', ?1)",
                    params![SCHEMA_VERSION],
                )
                .map_err(io_err)?;
            }
            Some(SCHEMA_VERSION) => {}
            Some(other) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("relay database has schema {other}, this build reads {SCHEMA_VERSION}"),
                ))
            }
        }
        Ok(Self {
            conn,
            log_holds_deleted: false,
            cut_failed: None,
        })
    }

    /// Records that a V2 relay (authenticated mailboxes) serves this file.
    pub(crate) fn mark_v2(&mut self) -> io::Result<()> {
        self.conn
            .execute(
                "INSERT INTO meta (key, value) VALUES ('protocol', 2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )
            .map(|_| ())
            .map_err(io_err)
    }

    /// Whether a V2 relay has served this file.
    pub(crate) fn is_v2(&self) -> io::Result<bool> {
        let protocol: Option<i64> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'protocol'", [], |r| r.get(0))
            .optional()
            .map_err(io_err)?;
        Ok(protocol == Some(2))
    }

    /// Whether the file holds anything a relay stored in it: an envelope, a
    /// bundle, or the sequence counter the first accepted SEND leaves (it
    /// stays when every envelope is gone). A file that was only opened holds
    /// none of them.
    pub(crate) fn holds_data(&self) -> io::Result<bool> {
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM envelopes)
                     OR EXISTS (SELECT 1 FROM bundles)
                     OR EXISTS (SELECT 1 FROM meta WHERE key = 'next_seq')",
                [],
                |r| r.get(0),
            )
            .map_err(io_err)
    }

    /// Everything stored, without envelopes older than `ttl` (which are
    /// deleted from the file now). `next_seq` is never below 1 or below any
    /// stored sequence number plus one. The next [`Disk::truncate_log`] cuts
    /// the write-ahead log whatever was deleted here: a relay that was
    /// killed may have left one that holds envelopes deleted in its run.
    pub(crate) fn load(&mut self, ttl: Duration) -> io::Result<Loaded> {
        let now = now_ms();
        let cutoff = now.saturating_sub(ttl.as_millis().min(u64::MAX as u128) as u64);
        self.conn
            .execute("DELETE FROM envelopes WHERE stored_at_ms < ?1", params![cutoff as i64])
            .map_err(io_err)?;
        self.log_holds_deleted = true;
        let mut next_seq: u64 = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'next_seq'", [], |r| r.get::<_, i64>(0))
            .optional()
            .map_err(io_err)?
            .map_or(1, |v| v as u64)
            .max(1);
        let mut stmt = self
            .conn
            .prepare("SELECT recipient, seq, stored_at_ms, bytes, sent_period FROM envelopes")
            .map_err(io_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<i64>>(4)?.map(|p| p as u64),
                ))
            })
            .map_err(io_err)?;
        let mut envelopes = Vec::new();
        for row in rows {
            let (recipient, seq, stored_at_ms, bytes, sent) = row.map_err(io_err)?;
            if let Some(after) = seq.checked_add(1) {
                next_seq = next_seq.max(after);
            } else {
                // `u64::MAX` is stored: nothing more can be numbered.
                next_seq = u64::MAX;
            }
            // A stored time in the future (the clock moved back) counts as now.
            let age = Duration::from_millis(now.saturating_sub(stored_at_ms));
            envelopes.push(LoadedEnvelope {
                recipient: key_of(recipient)?,
                seq,
                age,
                bytes,
                stored_at_ms,
                sent,
            });
        }
        let mut stmt = self
            .conn
            .prepare("SELECT owner, bytes FROM bundles ORDER BY rowid")
            .map_err(io_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map_err(io_err)?;
        let mut bundles = Vec::new();
        for row in rows {
            let (owner, bytes) = row.map_err(io_err)?;
            bundles.push((key_of(owner)?, bytes));
        }
        drop(stmt);
        Ok(Loaded {
            next_seq,
            envelopes,
            bundles,
        })
    }

    /// How far this file's daily marks lie from midnight UTC, in
    /// milliseconds: `fresh` for a file that has none yet, which keeps it.
    pub(crate) fn room_phase(&mut self, fresh: u64) -> io::Result<u64> {
        self.conn
            .execute(
                "INSERT INTO meta (key, value) VALUES ('room_phase_ms', ?1) ON CONFLICT(key) DO NOTHING",
                params![fresh as i64],
            )
            .map_err(io_err)?;
        self.conn
            .query_row("SELECT value FROM meta WHERE key = 'room_phase_ms'", [], |r| r.get::<_, i64>(0))
            .map(|v| v as u64)
            .map_err(io_err)
    }

    /// The room still kept in `period` for envelopes within the TTL. Every
    /// other row is deleted.
    pub(crate) fn load_kept(&mut self, period: u64, ttl: Duration) -> io::Result<Vec<LoadedKept>> {
        self.delete_kept_until(period)?;
        let now = now_ms();
        let cutoff = now.saturating_sub(ttl.as_millis().min(u64::MAX as u128) as u64);
        self.conn
            .execute("DELETE FROM kept_room WHERE stored_at_ms < ?1", params![cutoff as i64])
            .map_err(io_err)?;
        let mut stmt = self
            .conn
            .prepare("SELECT tag, sender, len, stored_at_ms, until_period FROM kept_room")
            .map_err(io_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)? as usize,
                    r.get::<_, i64>(3)? as u64,
                    r.get::<_, i64>(4)? as u64,
                ))
            })
            .map_err(io_err)?;
        let mut kept = Vec::new();
        for row in rows {
            let (tag, sender, len, stored_at, until) = row.map_err(io_err)?;
            let age = Duration::from_millis(now.saturating_sub(stored_at));
            kept.push(LoadedKept {
                tag: key_of(tag)?,
                sender: key_of(sender)?,
                len,
                age,
                until,
            });
        }
        Ok(kept)
    }

    /// Deletes the room that comes back at the start of `period` or came back
    /// before.
    pub(crate) fn delete_kept_until(&mut self, period: u64) -> io::Result<()> {
        let deleted = self
            .conn
            .execute("DELETE FROM kept_room WHERE until_period <= ?1", params![period as i64])
            .map_err(io_err)?;
        self.log_holds_deleted |= deleted > 0;
        Ok(())
    }

    /// Deletes the room kept under `tags`, in one transaction. Tags without a
    /// row are ignored.
    pub(crate) fn delete_kept(&mut self, tags: &[Tag]) -> io::Result<()> {
        if tags.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(io_err)?;
        let mut deleted = 0;
        {
            let mut stmt = tx.prepare("DELETE FROM kept_room WHERE tag = ?1").map_err(io_err)?;
            for tag in tags {
                deleted += stmt.execute(params![&tag[..]]).map_err(io_err)?;
            }
        }
        tx.commit().map_err(io_err)?;
        self.log_holds_deleted |= deleted > 0;
        Ok(())
    }

    /// As [`Disk::store_envelope`], for an envelope whose room is kept under
    /// `tag`, sent now in period `sent`: deletes that room's row, if there is
    /// one, in the same transaction. With `resumes` the envelope goes on with
    /// the time in that row. Without a row (the envelope expired in its
    /// mailbox, or a commit took effect that was reported as failed) it is
    /// stored at `stored_at_ms`: an error would refuse it for as long as its
    /// room is kept.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_again(
        &mut self,
        seq: u64,
        recipient: &Key,
        tag: &Tag,
        resumes: bool,
        stored_at_ms: u64,
        bytes: &[u8],
        next_seq: u64,
        sent: u64,
    ) -> io::Result<()> {
        let tx = self.conn.transaction().map_err(io_err)?;
        let had: Option<i64> = tx
            .query_row("SELECT stored_at_ms FROM kept_room WHERE tag = ?1", params![&tag[..]], |r| r.get(0))
            .optional()
            .map_err(io_err)?;
        tx.execute("DELETE FROM kept_room WHERE tag = ?1", params![&tag[..]])
            .map_err(io_err)?;
        let stored_at = had.filter(|_| resumes).unwrap_or(stored_at_ms as i64);
        Self::store_in(&tx, seq, recipient, stored_at, bytes, next_seq, Some(sent))?;
        tx.commit().map_err(io_err)
    }

    /// Stores an accepted envelope and the next sequence number, in one
    /// transaction.
    pub(crate) fn store_envelope(
        &mut self,
        seq: u64,
        recipient: &Key,
        stored_at_ms: u64,
        bytes: &[u8],
        next_seq: u64,
    ) -> io::Result<()> {
        let tx = self.conn.transaction().map_err(io_err)?;
        Self::store_in(&tx, seq, recipient, stored_at_ms as i64, bytes, next_seq, None)?;
        tx.commit().map_err(io_err)
    }

    fn store_in(
        tx: &rusqlite::Transaction<'_>,
        seq: u64,
        recipient: &Key,
        stored_at_ms: i64,
        bytes: &[u8],
        next_seq: u64,
        sent: Option<u64>,
    ) -> io::Result<()> {
        tx.execute(
            "INSERT INTO envelopes (seq, recipient, stored_at_ms, bytes, sent_period) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![seq as i64, &recipient[..], stored_at_ms, bytes, sent.map(|p| p as i64)],
        )
        .map_err(io_err)?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('next_seq', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![next_seq as i64],
        )
        .map(|_| ())
        .map_err(io_err)
    }

    /// Writes the stored envelope `seq` of `recipient` again, unchanged but
    /// for `sent`, and
    /// the next sequence number, in one transaction: the same kind of commit
    /// as [`Disk::store_envelope`] (but for the period `sent`, recorded on
    /// V2), made for a SEND of bytes already stored so
    /// that its answer too waits for a commit to reach the disk. The row is
    /// deleted and inserted again with its number, recipient, time and bytes
    /// (an UPDATE to identical values can leave every page clean and write
    /// nothing). An error if no such row is stored.
    pub(crate) fn rewrite_envelope(
        &mut self,
        seq: u64,
        recipient: &Key,
        bytes: &[u8],
        next_seq: u64,
        sent: Option<u64>,
    ) -> io::Result<()> {
        let tx = self.conn.transaction().map_err(io_err)?;
        let stored_at: i64 = tx
            .query_row(
                "SELECT stored_at_ms FROM envelopes WHERE seq = ?1 AND recipient = ?2",
                params![seq as i64, &recipient[..]],
                |r| r.get(0),
            )
            .map_err(io_err)?;
        tx.execute("DELETE FROM envelopes WHERE seq = ?1", params![seq as i64])
            .map_err(io_err)?;
        Self::store_in(&tx, seq, recipient, stored_at, bytes, next_seq, sent)?;
        tx.commit().map_err(io_err)
    }

    /// Deletes `recipient`'s envelopes numbered `seqs`, in one transaction.
    /// Numbers not stored are ignored, as by `DELETE`.
    pub(crate) fn delete_envelopes(&mut self, recipient: &Key, seqs: &[u64]) -> io::Result<()> {
        self.delete_and_keep(recipient, seqs, &[])
    }

    /// As [`Disk::delete_envelopes`], and in the same transaction keeps the
    /// room of those of them that `kept` names, with the time
    /// each envelope was stored.
    pub(crate) fn delete_and_keep(
        &mut self,
        recipient: &Key,
        seqs: &[u64],
        kept: &[KeptRow],
    ) -> io::Result<()> {
        if seqs.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(io_err)?;
        let mut deleted = 0;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO kept_room (tag, sender, len, stored_at_ms, until_period)
                     SELECT ?1, ?2, ?3, stored_at_ms, ?4 FROM envelopes WHERE seq = ?5 AND recipient = ?6",
                )
                .map_err(io_err)?;
            for k in kept {
                stmt.execute(params![
                    &k.tag[..],
                    &k.sender[..],
                    k.len as i64,
                    k.until as i64,
                    k.seq as i64,
                    &recipient[..]
                ])
                .map_err(io_err)?;
            }
            let mut stmt = tx
                .prepare("DELETE FROM envelopes WHERE seq = ?1 AND recipient = ?2")
                .map_err(io_err)?;
            for seq in seqs {
                deleted += stmt.execute(params![*seq as i64, &recipient[..]]).map_err(io_err)?;
            }
        }
        tx.commit().map_err(io_err)?;
        self.log_holds_deleted |= deleted > 0;
        Ok(())
    }

    /// Deletes the envelopes `rows` names, each by its recipient and number,
    /// in one transaction (one commit for a relay-wide expiry, however many
    /// mailboxes it touches). Rows not stored are ignored, as by `DELETE`.
    pub(crate) fn delete_rows(&mut self, rows: &[(Key, u64)]) -> io::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(io_err)?;
        let mut deleted = 0;
        {
            let mut stmt = tx
                .prepare("DELETE FROM envelopes WHERE seq = ?1 AND recipient = ?2")
                .map_err(io_err)?;
            for (recipient, seq) in rows {
                deleted += stmt.execute(params![*seq as i64, &recipient[..]]).map_err(io_err)?;
            }
        }
        tx.commit().map_err(io_err)?;
        self.log_holds_deleted |= deleted > 0;
        Ok(())
    }

    /// Takes deleted envelopes out of the write-ahead log, if one was deleted
    /// since this last succeeded: moves the log's pages into the database
    /// file and cuts the log to nothing (`wal_checkpoint(TRUNCATE)`). Without
    /// it the log keeps the pages written when an envelope was stored for as
    /// long as SQLite does not write over them, however the row was deleted.
    /// Called after every deletion and after a load.
    ///
    /// It does not wait for another connection that is reading the file (a
    /// backup, a shell): every request would wait with it. Then, and on any
    /// other error, the deletion stays committed, the log keeps what it
    /// held, and the cut is tried again by the first call made
    /// [`CUT_RETRY`] or more later; the calls until then do nothing and
    /// return no error, so the failure is reported once per try.
    pub(crate) fn truncate_log(&mut self) -> io::Result<()> {
        if !self.log_holds_deleted || self.cut_failed.is_some_and(|at| at.elapsed() < CUT_RETRY) {
            return Ok(());
        }
        self.conn.busy_timeout(Duration::ZERO).map_err(io_err)?;
        let cut = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0));
        let restored = self.conn.busy_timeout(BUSY_TIMEOUT);
        let cut = match cut {
            Ok(0) => restored.map_err(io_err),
            Ok(_) => Err(io::Error::other(
                "relay database: the write-ahead log is in use by another connection and was not cut",
            )),
            Err(e) => Err(io_err(e)),
        };
        self.log_holds_deleted = cut.is_err();
        self.cut_failed = cut.is_err().then(Instant::now);
        cut
    }

    /// Stores (or replaces) `owner`'s bundle and deletes the bundles of
    /// `dropped`, in one transaction.
    pub(crate) fn put_bundle(&mut self, owner: &Key, bytes: &[u8], dropped: &[Key]) -> io::Result<()> {
        let tx = self.conn.transaction().map_err(io_err)?;
        tx.execute(
            "INSERT INTO bundles (owner, bytes) VALUES (?1, ?2)
             ON CONFLICT(owner) DO UPDATE SET bytes = excluded.bytes",
            params![&owner[..], bytes],
        )
        .map_err(io_err)?;
        Self::delete_bundles_in(&tx, dropped)?;
        tx.commit().map_err(io_err)
    }

    /// Deletes the bundles of `owners`, in one transaction.
    pub(crate) fn delete_bundles(&mut self, owners: &[Key]) -> io::Result<()> {
        if owners.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(io_err)?;
        Self::delete_bundles_in(&tx, owners)?;
        tx.commit().map_err(io_err)
    }

    fn delete_bundles_in(tx: &rusqlite::Transaction<'_>, owners: &[Key]) -> io::Result<()> {
        let mut stmt = tx.prepare("DELETE FROM bundles WHERE owner = ?1").map_err(io_err)?;
        for owner in owners {
            stmt.execute(params![&owner[..]]).map_err(io_err)?;
        }
        Ok(())
    }

    /// Test aid: a database that refuses every write, as a full or failing
    /// disk would.
    #[cfg(test)]
    pub(crate) fn read_only(path: &Path) -> io::Result<Self> {
        use rusqlite::OpenFlags;
        Self::open(path)?; // create the schema first
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(io_err)?;
        Ok(Self {
            conn,
            log_holds_deleted: false,
            cut_failed: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sequence numbers above `i64::MAX` survive the signed column, and the
    /// counter never restarts below a stored number.
    #[test]
    fn sequence_numbers_near_the_top_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let mut disk = Disk::open(&path).unwrap();
        disk.store_envelope(u64::MAX - 1, &[3; 32], now_ms(), b"x", u64::MAX).unwrap();
        disk.store_envelope(5, &[3; 32], now_ms(), b"y", 6).unwrap();
        drop(disk);
        let loaded = Disk::open(&path).unwrap().load(Duration::from_secs(60)).unwrap();
        assert_eq!(loaded.next_seq, u64::MAX, "the larger stored number wins over a lower counter");
        let mut seqs: Vec<u64> = loaded.envelopes.iter().map(|e| e.seq).collect();
        seqs.sort_unstable();
        assert_eq!(seqs, vec![5, u64::MAX - 1]);
    }

    /// Each kind of row a relay stores counts as data by itself; a file that
    /// was only opened, or only marked V2, holds none.
    #[test]
    fn holds_data_sees_each_kind_of_stored_row() {
        let dir = tempfile::tempdir().unwrap();
        let fresh = |name: &str| Disk::open(&dir.path().join(name)).unwrap();
        let mut disk = fresh("opened.db");
        assert!(!disk.holds_data().unwrap(), "only opened");
        disk.mark_v2().unwrap();
        assert!(!disk.holds_data().unwrap(), "only marked V2");

        let disk = fresh("envelope.db");
        disk.conn
            .execute(
                "INSERT INTO envelopes (seq, recipient, stored_at_ms, bytes) VALUES (1, x'01', 0, x'02')",
                [],
            )
            .unwrap();
        assert!(disk.holds_data().unwrap(), "an envelope");

        let mut disk = fresh("bundle.db");
        disk.put_bundle(&[1; 32], b"b", &[]).unwrap();
        assert!(disk.holds_data().unwrap(), "a bundle");

        // What is left once every envelope a relay stored is deleted.
        let mut disk = fresh("counter.db");
        disk.store_envelope(1, &[1; 32], now_ms(), b"a", 2).unwrap();
        disk.delete_envelopes(&[1; 32], &[1]).unwrap();
        assert!(disk.holds_data().unwrap(), "the sequence counter");
    }

    /// Room kept is loaded for the period it belongs to and for envelopes
    /// still within the TTL, with the envelope's age; other rows go. Deleting
    /// it has the write-ahead log cut, as deleting an envelope does.
    #[test]
    fn room_kept_is_loaded_by_period_and_age_and_leaves_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let ttl = Duration::from_secs(60);
        let mut disk = Disk::open(&path).unwrap();
        let mut keep = |seq: u64, age_ms: u64, until: u64| {
            disk.store_envelope(seq, &[9; 32], now_ms() - age_ms, b"abc", seq + 1).unwrap();
            let row = KeptRow {
                seq,
                tag: [seq as u8; 32],
                sender: [1; 32],
                len: 3,
                until,
            };
            disk.delete_and_keep(&[9; 32], &[seq], &[row]).unwrap();
        };
        keep(1, 30_000, 8);
        keep(2, 61_000, 8);
        keep(3, 30_000, 6);
        keep(4, 30_000, 7);
        let loaded = disk.load_kept(7, ttl).unwrap();
        assert_eq!(loaded.len(), 1);
        let LoadedKept { tag, sender, len, age, until } = loaded[0];
        assert_eq!((tag, sender, len, until), ([1; 32], [1; 32], 3, 8));
        assert!((30..60).contains(&age.as_secs()), "{age:?}");

        let log = || std::fs::metadata(dir.path().join("relay.db-wal")).unwrap().len();
        disk.truncate_log().unwrap();
        disk.delete_kept(&[[1; 32], [5; 32]]).unwrap();
        assert!(log() > 0);
        disk.truncate_log().unwrap();
        assert_eq!(log(), 0, "one room given back");
        keep_one(&mut disk);
        disk.truncate_log().unwrap();
        disk.delete_kept_until(8).unwrap();
        assert!(log() > 0);
        disk.truncate_log().unwrap();
        assert_eq!(log(), 0, "a mark");
        assert!(disk.load_kept(7, ttl).unwrap().is_empty());
    }

    fn keep_one(disk: &mut Disk) {
        disk.store_envelope(10, &[9; 32], now_ms(), b"abc", 11).unwrap();
        let row = KeptRow {
            seq: 10,
            tag: [10; 32],
            sender: [1; 32],
            len: 3,
            until: 8,
        };
        disk.delete_and_keep(&[9; 32], &[10], &[row]).unwrap();
    }

    /// Room kept whose row is missing does not refuse its envelope, and with a
    /// row the envelope resumes its time only if it should; the row goes.
    #[test]
    fn storing_into_kept_room_needs_no_row_and_leaves_none() {
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Disk::open(&dir.path().join("relay.db")).unwrap();
        let (now, tag) = (now_ms(), [10; 32]);
        for (row, resumes, at) in [(false, true, now), (true, false, now), (true, true, 1)] {
            if row {
                keep_one(&mut disk);
                disk.conn.execute("UPDATE kept_room SET stored_at_ms = 1", []).unwrap();
            }
            disk.store_again(20, &[9; 32], &tag, resumes, now, b"abc", 21, 5).unwrap();
            let count = "SELECT stored_at_ms, sent_period, (SELECT COUNT(*) FROM kept_room) FROM envelopes";
            let found: (i64, i64, i64) =
                disk.conn.query_row(count, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
            assert_eq!(found, (at as i64, 5, 0), "row {row}, resumes {resumes}");
            disk.delete_envelopes(&[9; 32], &[20]).unwrap();
        }
    }

    /// A file written by another schema version is refused, not reinterpreted.
    #[test]
    fn another_schema_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        drop(Disk::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE meta SET value = 2 WHERE key = 'schema'", [])
            .unwrap();
        let err = Disk::open(&path).err().expect("refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// The file and SQLite's files beside it are readable by their owner only.
    #[cfg(unix)]
    #[test]
    fn the_database_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let mut disk = Disk::open(&path).unwrap();
        disk.store_envelope(1, &[1; 32], now_ms(), b"a", 2).unwrap();
        for name in ["relay.db", "relay.db-wal", "relay.db-shm"] {
            let mode = std::fs::metadata(dir.path().join(name)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}: {mode:o}");
        }
    }

    /// A `-wal` or `-shm` file left with wider permissions is restricted
    /// before SQLite opens the store; one that is not there is no error (it
    /// may have been removed meanwhile by a closing connection).
    #[cfg(unix)]
    #[test]
    fn a_side_file_left_open_is_restricted_and_a_missing_one_is_no_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let wal = dir.path().join("relay.db-wal");
        std::fs::write(&wal, b"").unwrap();
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644)).unwrap();
        restrict(&path).unwrap();
        for file in [&path, &wal] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}: {mode:o}", file.display());
        }
        assert!(!dir.path().join("relay.db-shm").exists());
    }

    /// Rewriting a stored envelope keeps its number, recipient, time and
    /// bytes, and appends to the write-ahead log (a commit was written, not
    /// skipped). A row that is not stored is an error and changes nothing.
    #[test]
    fn rewriting_an_envelope_commits_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let wal = dir.path().join("relay.db-wal");
        let mut disk = Disk::open(&path).unwrap();
        let at = now_ms() - 5000;
        disk.store_envelope(7, &[1; 32], at, b"abc", 8).unwrap();
        let rows = |disk: &Disk| -> Vec<(i64, Vec<u8>, i64, Vec<u8>)> {
            let mut stmt = disk
                .conn
                .prepare("SELECT seq, recipient, stored_at_ms, bytes FROM envelopes ORDER BY seq")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let before = rows(&disk);
        let wal_before = std::fs::metadata(&wal).unwrap().len();
        disk.rewrite_envelope(7, &[1; 32], b"abc", 8, None).unwrap();
        assert_eq!(rows(&disk), before);
        assert_eq!(before, vec![(7, vec![1; 32], at as i64, b"abc".to_vec())]);
        assert!(std::fs::metadata(&wal).unwrap().len() > wal_before, "a commit was written");
        assert!(disk.rewrite_envelope(7, &[2; 32], b"abc", 8, None).is_err(), "another recipient's");
        assert!(disk.rewrite_envelope(9, &[1; 32], b"abc", 8, None).is_err(), "not stored");
        assert_eq!(rows(&disk), before);
        assert_eq!(disk.load(Duration::from_secs(60)).unwrap().next_seq, 8);
    }

    /// `delete_rows` deletes exactly the rows it names, across recipients,
    /// and ignores a number stored for another recipient or not at all.
    #[test]
    fn delete_rows_deletes_exactly_the_named_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Disk::open(&dir.path().join("relay.db")).unwrap();
        disk.store_envelope(1, &[1; 32], now_ms(), b"a", 2).unwrap();
        disk.store_envelope(2, &[2; 32], now_ms(), b"b", 3).unwrap();
        disk.store_envelope(3, &[2; 32], now_ms(), b"c", 4).unwrap();
        disk.delete_rows(&[([1; 32], 1), ([2; 32], 3), ([1; 32], 2), ([9; 32], 99)]).unwrap();
        let loaded = disk.load(Duration::from_secs(60)).unwrap();
        let left: Vec<(Key, u64)> = loaded.envelopes.iter().map(|e| (e.recipient, e.seq)).collect();
        assert_eq!(left, vec![([2; 32], 2)]);
    }

    /// How often `needle` is in the database file and in its write-ahead
    /// log.
    fn copies(path: &Path, needle: &[u8]) -> (usize, usize) {
        let count = |path: PathBuf| match std::fs::read(path) {
            Ok(bytes) => bytes.windows(needle.len()).filter(|w| *w == needle).count(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => panic!("{e}"),
        };
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        (count(path.to_owned()), count(wal.into()))
    }

    /// Once an envelope is deleted, by its recipient or as expired, and the
    /// log is cut as the relay does after every deletion, the log holds
    /// nothing of it. Before the cut the log still holds its bytes:
    /// `secure_delete` alone does not reach it. Another envelope stays. (In
    /// a file this small the database file holds no copy either; a larger
    /// one can keep some in unused page space, see the module
    /// documentation.)
    #[test]
    fn a_deleted_envelope_is_cut_from_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let mut disk = Disk::open(&path).unwrap();
        let (gone, kept): (&[u8], &[u8]) = (b"GONE-0123456789-GONE", b"KEPT-0123456789-KEPT");
        let total = |needle| {
            let (db, wal) = copies(&path, needle);
            db + wal
        };
        for (n, delete) in [(1u64, 0), (2, 1), (3, 0)] {
            disk.store_envelope(n, &[1; 32], now_ms(), gone, n + 1).unwrap();
            disk.store_envelope(n + 10, &[2; 32], now_ms(), kept, n + 11).unwrap();
            assert!(total(gone) > 0);
            if delete == 0 {
                disk.delete_envelopes(&[1; 32], &[n, 99]).unwrap();
            } else {
                disk.delete_rows(&[([1; 32], n), ([9; 32], 99)]).unwrap();
            }
            assert!(copies(&path, gone).1 > 0, "the log still holds what was stored");
            disk.truncate_log().unwrap();
            assert_eq!(copies(&path, gone), (0, 0));
            assert_eq!(std::fs::metadata(dir.path().join("relay.db-wal")).unwrap().len(), 0);
            disk.delete_envelopes(&[2; 32], &[n + 10]).unwrap();
            disk.truncate_log().unwrap();
            disk.store_envelope(n + 20, &[2; 32], now_ms(), kept, n + 21).unwrap();
            assert!(total(kept) > 0);
        }
        let loaded = disk.load(Duration::from_secs(60)).unwrap();
        assert_eq!(loaded.envelopes.len(), 3);
        assert!(loaded.envelopes.iter().all(|e| e.bytes == kept));
    }

    /// A deletion that names nothing stored leaves the log as it is: nothing
    /// to take out, and no checkpoint for whoever sends such requests.
    #[test]
    fn a_deletion_of_nothing_does_not_cut_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let wal = dir.path().join("relay.db-wal");
        let mut disk = Disk::open(&path).unwrap();
        disk.store_envelope(1, &[1; 32], now_ms(), b"a", 2).unwrap();
        let before = std::fs::metadata(&wal).unwrap().len();
        assert!(before > 0);
        disk.delete_envelopes(&[2; 32], &[1, 99]).unwrap();
        disk.delete_rows(&[([2; 32], 1)]).unwrap();
        disk.truncate_log().unwrap();
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), before);
        // A deletion of nothing after one of something does not undo it.
        disk.delete_envelopes(&[1; 32], &[1]).unwrap();
        disk.delete_envelopes(&[2; 32], &[1, 99]).unwrap();
        disk.delete_rows(&[([2; 32], 1)]).unwrap();
        disk.truncate_log().unwrap();
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
    }

    /// While another connection reads the file, the log cannot be cut. The
    /// cut then fails at once, without waiting for that reader, and is not
    /// tried again before [`CUT_RETRY`]; the deletion stands. Once the
    /// reader is gone, the next try takes the deleted envelope out.
    #[test]
    fn a_cut_another_reader_blocks_fails_at_once_and_is_tried_again_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let gone: &[u8] = b"GONE-0123456789-GONE";
        let mut disk = Disk::open(&path).unwrap();
        disk.store_envelope(1, &[1; 32], now_ms(), gone, 2).unwrap();
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let seen: i64 = reader.query_row("SELECT count(*) FROM envelopes", [], |r| r.get(0)).unwrap();
        assert_eq!(seen, 1);
        disk.delete_envelopes(&[1; 32], &[1]).unwrap();
        let started = Instant::now();
        assert!(disk.truncate_log().is_err());
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(copies(&path, gone).1 > 0, "not cut");
        let left: i64 = disk.conn.query_row("SELECT count(*) FROM envelopes", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0, "the deletion stands");
        disk.truncate_log().unwrap();
        assert!(copies(&path, gone).1 > 0, "not tried again so soon");
        reader.execute_batch("COMMIT").unwrap();
        drop(reader);
        disk.truncate_log().unwrap();
        assert!(copies(&path, gone).1 > 0, "nor now: the time has not passed");
        disk.cut_failed = disk.cut_failed.map(|at| at.checked_sub(CUT_RETRY).expect("an older instant"));
        disk.truncate_log().unwrap();
        assert_eq!(copies(&path, gone), (0, 0));
        // A cut that succeeded ends the wait: the next deletion is cut at once.
        assert!(disk.cut_failed.is_none());
        disk.store_envelope(2, &[1; 32], now_ms(), gone, 3).unwrap();
        disk.delete_envelopes(&[1; 32], &[2]).unwrap();
        disk.truncate_log().unwrap();
        assert_eq!(copies(&path, gone), (0, 0));
        // Other connections are waited for again, as before the cut.
        let timeout: i64 = disk.conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap();
        assert_eq!(timeout, 5000);
    }

    /// Loading, with the cut that follows it, takes out of both files what
    /// expired while the relay was down, and what a relay that was killed
    /// (its log never cut) had deleted.
    #[test]
    fn loading_and_a_cut_take_expired_and_deleted_envelopes_out_of_a_log_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let (old, deleted): (&[u8], &[u8]) = (b"OLD-0123456789-OLD", b"DELETED-0123456789");
        let mut disk = Disk::open(&path).unwrap();
        disk.store_envelope(1, &[1; 32], now_ms() - 120_000, old, 2).unwrap();
        disk.store_envelope(2, &[1; 32], now_ms(), deleted, 3).unwrap();
        disk.delete_envelopes(&[1; 32], &[2]).unwrap();
        assert!(copies(&path, old).1 > 0 && copies(&path, deleted).1 > 0);
        // Killed: the connection is never closed, so SQLite does not
        // checkpoint, and the log stays as it is.
        std::mem::forget(disk);
        let mut disk = Disk::open(&path).unwrap();
        assert!(copies(&path, deleted).1 > 0, "still in the log the killed relay left");
        let loaded = disk.load(Duration::from_secs(60)).unwrap();
        assert!(loaded.envelopes.is_empty());
        disk.truncate_log().unwrap();
        assert_eq!(copies(&path, old), (0, 0));
        assert_eq!(copies(&path, deleted), (0, 0));
    }

    /// A bundle is replaced, and the bundles named with it deleted, in one
    /// commit; the rest are loaded in the order they were first stored.
    #[test]
    fn bundles_are_dropped_with_the_put_and_loaded_in_the_order_stored() {
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Disk::open(&dir.path().join("relay.db")).unwrap();
        for owner in [5u8, 9, 1, 3] {
            disk.put_bundle(&[owner; 32], &[owner], &[]).unwrap();
        }
        disk.put_bundle(&[1; 32], b"new", &[[5; 32], [7; 32]]).unwrap();
        disk.delete_bundles(&[[3; 32]]).unwrap();
        disk.delete_bundles(&[]).unwrap();
        let loaded = disk.load(Duration::from_secs(60)).unwrap();
        assert_eq!(loaded.bundles, vec![([9; 32], vec![9]), ([1; 32], b"new".to_vec())]);
    }

    /// Deleting numbers that are not stored, or another recipient's, changes
    /// nothing.
    #[test]
    fn deletes_touch_only_the_named_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let mut disk = Disk::open(&path).unwrap();
        disk.store_envelope(1, &[1; 32], now_ms(), b"a", 2).unwrap();
        disk.delete_envelopes(&[2; 32], &[1, 99]).unwrap();
        let loaded = disk.load(Duration::from_secs(60)).unwrap();
        assert_eq!(loaded.envelopes.len(), 1);
        assert_eq!(loaded.next_seq, 2);
    }

    /// A `-wal` file (the `-shm` goes through the same loop) whose
    /// permissions cannot be set for any reason but its absence fails the
    /// open: here a link to a path under a plain file (not a directory).
    #[cfg(unix)]
    #[test]
    fn a_side_file_that_cannot_be_restricted_fails_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        std::fs::write(dir.path().join("plain"), b"").unwrap();
        std::os::unix::fs::symlink(dir.path().join("plain").join("x"), dir.path().join("relay.db-wal")).unwrap();
        let err = restrict(&path).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::NotFound, "{err}");
        // A side file that is simply missing needs nothing.
        std::fs::remove_file(dir.path().join("relay.db-wal")).unwrap();
        restrict(&path).unwrap();
    }
}
