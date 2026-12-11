//! The per-contact version floor and the hold before confirmation
//! (`docs/PQ-VERSION-FLOOR-DESIGN.md`; owner's decision Р66 б).
//!
//! Each pinned contact has a floor: the lowest version this device starts a
//! session at with that contact. It is raised only in the transactions that
//! make a session (`ArciumCore::initiate`, `responder::accept_first_message`),
//! as a conditional side write, and lowered only by `delete_contact`. A
//! session this device started below its own version is held until the
//! contact has confirmed it: the outbox sends its handshake and its OPEN and
//! nothing else (`NetworkMessenger::publish_pending`).
//!
//! In this build, which knows only version 3, none of it changes anything a
//! user can see: the floor of every contact is 3 from the first start, no
//! record is ever written, and no session is held (design section 1; the
//! weak point `docs/PQ-REKEY-V3-DESIGN.md` section 10 names). The rules
//! take effect in the first build that knows two versions; the tests run
//! them on a core set to act as a build of versions 4 and 3
//! (`ArciumCore::set_versions_for_test`).
//!
//! A session's version is read from the session record
//! (`core_protocol::checkpoint`, `Session::protocol_version`), which names
//! the version its root key was derived under: the hold asks the session,
//! and a raise is given the version of the session being stored.

use super::*;

/// The namespace of the floor records (`switch::STORE_NAMESPACES`).
pub(crate) const VERSION_FLOOR_NAMESPACE: &str = "vfloor:";

/// The floor record of `peer`: one byte, the version. Local, never sent.
/// No record means nothing above the build's lowest version was seen (design
/// section 3). It goes with the contact (`delete_contact`); a reset of the
/// session keeps it.
pub(crate) fn version_floor_key(peer: &[u8; 32]) -> String {
    let hex: String = peer.iter().map(|b| format!("{b:02x}")).collect();
    format!("{VERSION_FLOOR_NAMESPACE}v1/{hex}")
}

/// The versions a build knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Versions {
    /// The build's own version: the one it publishes and answers.
    pub(crate) own: u8,
    /// The lowest version it can start a session at (`BUILD_MIN` of the
    /// design). Never more than one below `own` (rule 3).
    pub(crate) min: u8,
}

/// This build's versions: it knows version 3 only.
pub(crate) const BUILD_VERSIONS: Versions = Versions {
    own: PROTOCOL_VERSION_V3,
    min: PROTOCOL_VERSION_V3,
};
const _: () = assert!(BUILD_VERSIONS.own == WIRE_VERSION.protocol_version());

/// The stored floor record of one contact, as read.
pub(crate) enum StoredFloor {
    /// No record.
    Absent,
    /// A record of one byte: the version, and the bytes read (the
    /// precondition of a raise).
    Value {
        version: u8,
        bytes: Zeroizing<Vec<u8>>,
    },
    /// A record that does not decrypt, or is not one byte long.
    Unreadable,
}

impl StoredFloor {
    /// Reads the floor record of `peer`. Only a store that cannot be read
    /// at all is an error.
    pub(crate) fn read(store: &EncryptedStore, peer: &[u8; 32]) -> Result<Self, CoreError> {
        match store.get(&version_floor_key(peer)) {
            Ok(bytes) if bytes.len() == 1 => Ok(Self::Value {
                version: bytes[0],
                bytes: Zeroizing::new(bytes),
            }),
            Ok(_) | Err(StorageError::Decryption) => Ok(Self::Unreadable),
            Err(StorageError::NotFound) => Ok(Self::Absent),
            Err(e) => Err(e.into()),
        }
    }

    /// The effective floor under `v` (design sections 3 and 3.3): the
    /// greater of the stored value and `v.min`; `v.own` for a record that
    /// cannot be read. A record above `v.own` (an older build installed
    /// over a newer one) is its own value: every start is below it.
    pub(crate) fn effective(&self, v: Versions) -> u8 {
        match self {
            Self::Absent => v.min,
            Self::Value { version, .. } => (*version).max(v.min),
            Self::Unreadable => v.own,
        }
    }

    /// The stored value when it is above `v.own` (design section 3.3).
    pub(crate) fn above_own(&self, v: Versions) -> Option<u8> {
        match self {
            Self::Value { version, .. } if *version > v.own => Some(*version),
            _ => None,
        }
    }

    /// The side write that raises the record of `peer` to `version`, for
    /// the transaction that makes a session of `version` with `peer`
    /// (design section 3.1), or `None` when `version` is not above the
    /// effective floor. Its precondition is exactly what was read: no
    /// record, or the bytes read. If another `ArciumCore` on the same store
    /// changed the record meanwhile, the precondition fails and so does the
    /// whole transaction: a raise never overwrites a value it did not read.
    /// An unreadable record reads as `v.own`, which no raise exceeds, so it
    /// gets no write.
    pub(crate) fn raise(&self, v: Versions, peer: &[u8; 32], version: u8) -> Result<Option<SideWrite>, CoreError> {
        #[cfg(test)]
        hooks::before_raise();
        if version <= self.effective(v) {
            return Ok(None);
        }
        let key = version_floor_key(peer);
        let value = Zeroizing::new(vec![version]);
        let write = match self {
            Self::Absent => SideWrite::insert(key, value),
            Self::Value { bytes, .. } => SideWrite::replace(key, bytes.clone(), value),
            Self::Unreadable => return Ok(None),
        };
        write.map(Some).map_err(|_| CoreError::Storage {
            msg: "version floor key is reserved".into(),
        })
    }
}

/// Whether a session may be started from a bundle of `version` (and
/// `suite`) with a contact whose stored floor is `floor` (design section 4):
/// `effective floor <= version <= own`, and `version` at most one below
/// `own`. With `may_hold` false (the exported `establish_session_initiator`,
/// which makes a session the hold cannot work on: no OPEN, and the raw
/// `send_message` hands its ciphertext to the caller), also not below `own`
/// (design section 5).
///
/// It reads only the version byte, before any signature is checked. That
/// is safe because it can only refuse.
///
/// - Above `own`, or below what the build can start at:
///   `UnsupportedProtocolVersion`, as before (the contact, or this app, has
///   to update).
/// - Below an unreadable record, which reads as `own`:
///   `UnsupportedProtocolVersion` too: until the contact updates, no session
///   with it (design section 3.3).
/// - Below the effective floor: `BelowVersionFloor`. With the floor above
///   `own` (an older build installed over a newer one), every start.
pub(crate) fn check_start(
    v: Versions,
    floor: &StoredFloor,
    version: u8,
    suite: u8,
    may_hold: bool,
) -> Result<(), CoreError> {
    let unsupported = CoreError::UnsupportedProtocolVersion { version, suite };
    if version > v.own || version < v.min || version.saturating_add(1) < v.own {
        return Err(unsupported);
    }
    let effective = floor.effective(v);
    if version < effective && matches!(floor, StoredFloor::Unreadable) {
        return Err(unsupported);
    }
    if version < effective {
        return Err(CoreError::BelowVersionFloor {
            version,
            floor: effective,
        });
    }
    if !may_hold && version < v.own {
        return Err(unsupported);
    }
    Ok(())
}

/// Whether a handshake of `version` from a contact whose stored floor is
/// `floor` may be answered (design section 4, "Answering a handshake"), and
/// a session made from it. Refused, and the network layer refuses the
/// handshake with reason 4:
///
/// - with a stored floor above `v.own` (an older build installed over a
///   newer one, design section 3.3), every handshake;
/// - a handshake of a version below the contact's effective floor: this
///   device already made a session with the contact at the floor, so a
///   session below it is what a replayed old handshake, or a contact held
///   on an old version, would give. (A record that cannot be read counts as
///   `v.own`, as for a start.)
///
/// In a build that answers one version, which is its floor's lowest value,
/// only the first can happen; the second is decided here for the first
/// build that parses two (the note left open by PR #318).
pub(crate) fn check_answer(v: Versions, floor: &StoredFloor, version: u8) -> Result<(), CoreError> {
    if let Some(stored) = floor.above_own(v) {
        return Err(CoreError::BelowVersionFloor {
            version,
            floor: stored,
        });
    }
    let effective = floor.effective(v);
    if version < effective {
        return Err(CoreError::BelowVersionFloor {
            version,
            floor: effective,
        });
    }
    Ok(())
}

/// Whether a session of `session_version` is held (design section 5): one
/// started below the build's own version, until the contact confirmed it.
/// A session at the build's own version is never held.
pub(crate) fn held(v: Versions, session_version: u8, confirmed: bool) -> bool {
    !confirmed && session_version < v.own
}

/// Test aid, per thread, one-shot: a closure run when a session-making
/// transaction computes its raise, after the floor record was read and
/// before the transaction commits (another process changing the record
/// meanwhile).
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;

    type Hook = Box<dyn FnOnce()>;

    thread_local! {
        static BEFORE_RAISE: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set_before_raise(hook: impl FnOnce() + 'static) {
        BEFORE_RAISE.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn before_raise() {
        if let Some(hook) = BEFORE_RAISE.with(|h| h.borrow_mut().take()) {
            hook();
        }
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    /// A build that knows one version, and one that knows two. The numbers
    /// are those the unit tests were written with; the rules read only
    /// their order.
    const V2: Versions = Versions { own: 2, min: 2 };
    const V3: Versions = Versions { own: 3, min: 2 };

    fn value(version: u8) -> StoredFloor {
        StoredFloor::Value {
            version,
            bytes: Zeroizing::new(vec![version]),
        }
    }

    #[test]
    fn this_build_knows_version_3_only() {
        assert_eq!(BUILD_VERSIONS, Versions { own: 3, min: 3 });
        assert_eq!(
            (WIRE_VERSION.protocol_version(), WIRE_VERSION.cipher_suite()),
            (3, 3)
        );
        assert_eq!(core_protocol::checkpoint::SESSION_PROTOCOL_VERSION, 3);
    }

    #[test]
    fn the_key_names_the_contact_in_lowercase_hex() {
        let peer = [0xabu8; 32];
        assert_eq!(version_floor_key(&peer), format!("vfloor:v1/{}", "ab".repeat(32)));
        assert!(version_floor_key(&peer).starts_with(VERSION_FLOOR_NAMESPACE));
    }

    #[test]
    fn effective_floor() {
        assert_eq!(StoredFloor::Absent.effective(V3), 2);
        assert_eq!(value(3).effective(V3), 3);
        // Below the build's lowest: read as the lowest.
        assert_eq!(value(1).effective(V3), 2);
        // Unreadable: read as the build's own version.
        assert_eq!(StoredFloor::Unreadable.effective(V3), 3);
        // Above the build's own version: its own value.
        assert_eq!(value(4).effective(V3), 4);
        assert_eq!(value(4).above_own(V3), Some(4));
        assert_eq!(value(3).above_own(V3), None);
        assert_eq!(StoredFloor::Unreadable.above_own(V3), None);
    }

    #[test]
    fn start_check() {
        let ok = |v, f: &StoredFloor, n, hold| check_start(v, f, n, n, hold).is_ok();
        let below = |v, f: &StoredFloor, n| {
            matches!(check_start(v, f, n, n, true), Err(CoreError::BelowVersionFloor { .. }))
        };
        let unsupported = |v, f: &StoredFloor, n, hold| {
            matches!(
                check_start(v, f, n, n, hold),
                Err(CoreError::UnsupportedProtocolVersion { .. })
            )
        };
        // A build that knows one version.
        assert!(ok(V2, &StoredFloor::Absent, 2, true));
        assert!(ok(V2, &StoredFloor::Absent, 2, false));
        assert!(unsupported(V2, &StoredFloor::Absent, 1, true));
        assert!(unsupported(V2, &StoredFloor::Absent, 3, true));
        // A two-version build: one below its own, within the floor.
        assert!(ok(V3, &StoredFloor::Absent, 2, true));
        assert!(ok(V3, &StoredFloor::Absent, 3, true));
        // ... but not where the session cannot be held.
        assert!(unsupported(V3, &StoredFloor::Absent, 2, false));
        assert!(ok(V3, &StoredFloor::Absent, 3, false));
        // Below the stored floor, below an unreadable one, below one above
        // the build's own version.
        assert!(below(V3, &value(3), 2));
        assert!(unsupported(V3, &StoredFloor::Unreadable, 2, true));
        assert!(ok(V3, &StoredFloor::Unreadable, 3, true));
        assert!(below(V3, &value(4), 3));
        assert!(below(V3, &value(4), 2));
        // Two below its own: never, whatever the floor.
        let wide = Versions { own: 3, min: 1 };
        assert!(unsupported(wide, &StoredFloor::Absent, 1, true));
        assert!(ok(wide, &StoredFloor::Absent, 2, true));
    }

    #[test]
    fn answer_check() {
        assert!(check_answer(V3, &StoredFloor::Absent, 3).is_ok());
        assert!(check_answer(V3, &value(3), 3).is_ok());
        assert!(check_answer(V3, &StoredFloor::Unreadable, 3).is_ok());
        assert!(matches!(
            check_answer(V3, &value(4), 3),
            Err(CoreError::BelowVersionFloor { version: 3, floor: 4 })
        ));
        // Below the stored floor, and below an unreadable one (read as the
        // build's own version): refused. At or above it, and below a floor
        // that is itself below the build's lowest version: answered.
        assert!(matches!(
            check_answer(V3, &value(3), 2),
            Err(CoreError::BelowVersionFloor { version: 2, floor: 3 })
        ));
        assert!(matches!(
            check_answer(V3, &StoredFloor::Unreadable, 2),
            Err(CoreError::BelowVersionFloor { version: 2, floor: 3 })
        ));
        assert!(check_answer(V3, &StoredFloor::Absent, 2).is_ok());
        assert!(check_answer(V3, &value(2), 2).is_ok());
        assert!(check_answer(V3, &value(1), 2).is_ok());
        // This build: one version, which is its floor.
        assert!(check_answer(BUILD_VERSIONS, &StoredFloor::Absent, 3).is_ok());
        assert!(check_answer(BUILD_VERSIONS, &StoredFloor::Unreadable, 3).is_ok());
    }

    #[test]
    fn raise_only_above_the_effective_floor() {
        let peer = [7u8; 32];
        let wide = Versions { own: 3, min: 1 };
        assert!(StoredFloor::Absent.raise(V2, &peer, 2).unwrap().is_none());
        assert!(StoredFloor::Absent.raise(V3, &peer, 2).unwrap().is_none());
        assert!(StoredFloor::Absent.raise(V3, &peer, 3).unwrap().is_some());
        assert!(StoredFloor::Absent.raise(wide, &peer, 2).unwrap().is_some());
        assert!(value(3).raise(V3, &peer, 3).unwrap().is_none());
        assert!(value(3).raise(V3, &peer, 2).unwrap().is_none());
        assert!(value(1).raise(V3, &peer, 3).unwrap().is_some());
        assert!(StoredFloor::Unreadable.raise(V3, &peer, 3).unwrap().is_none());
        assert!(value(4).raise(V3, &peer, 3).unwrap().is_none());
    }

    #[test]
    fn hold() {
        assert!(!held(V2, 2, false));
        assert!(!held(V2, 2, true));
        assert!(!held(BUILD_VERSIONS, 3, false));
        assert!(held(V3, 2, false));
        assert!(!held(V3, 2, true));
        assert!(!held(V3, 3, false));
    }
}
