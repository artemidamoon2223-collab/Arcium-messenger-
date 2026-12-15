//! The switch to version 2 (`switch.rs`): every session and every record
//! that exists for one is retired, texts not yet delivered are given up as
//! abandoned, the records that describe messages stay, and the caller's
//! records are committed in the same transaction or not at all.

use std::collections::BTreeMap;

use super::*;
use crate::durable::SideWrite;

/// The caller's record of a completed switch, which each transaction of
/// the retirement requires absent.
const SWITCHED: &str = "app:v1/switched";

/// Every namespace these tests write, plus unrelated application data.
const NAMESPACES: [&str; 9] = [
    "session:", "handle:", "hsin:", "hsout:", "outbox:", "inbox:", "seen:", "sendid:", "app:",
];

fn snapshot(store: &EncryptedStore) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for ns in NAMESPACES {
        for key in store.list_keys_with_prefix(ns).unwrap() {
            let value = store.get(&key).unwrap();
            out.insert(key, value);
        }
    }
    out
}

fn in_namespaces(snap: &BTreeMap<String, Vec<u8>>, namespaces: &[&str]) -> BTreeMap<String, Vec<u8>> {
    snap.iter()
        .filter(|(k, _)| namespaces.iter().any(|ns| k.starts_with(ns)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Alice holds an initiator session with Bob, her handshake, a handshake
/// recorded under another handle, a text pending, a text acknowledged, a
/// message from Bob not yet acknowledged and one acknowledged, and
/// application data.
struct Before {
    p: Peers,
    pending: OutgoingMessage,
    acked: OutgoingMessage,
}

fn before() -> Before {
    let mut p = memory_peers();
    let pending = new_message(
        p.am.send(&mut p.a, p.alice_pk, ALICE_HANDLE, b"pending", b"one")
            .unwrap(),
    );
    let acked = new_message(
        p.am.send(&mut p.a, p.alice_pk, ALICE_HANDLE, b"acked", b"two")
            .unwrap(),
    );
    accepted(p.bob_receives(&pending.wire).unwrap());
    accepted(p.bob_receives(&acked.wire).unwrap());
    assert!(p
        .am
        .acknowledge_outgoing(&mut p.a, ALICE_HANDLE, &acked.message_id)
        .unwrap());
    let r1 = p.bob_sends(b"unread");
    let r2 = p.bob_sends(b"read");
    accepted(p.alice_receives(&r1.wire).unwrap());
    accepted(p.alice_receives(&r2.wire).unwrap());
    assert!(p
        .am
        .acknowledge_incoming(&mut p.a, ALICE_HANDLE, &r2.message_id)
        .unwrap());
    p.a.put(&handshake_key(&p.bob_pk), b"alice's handshake").unwrap();
    let provisional = ProvisionalHandshake {
        peer_identity_pk: [5; 32],
        handshake: vec![2; 1652],
    };
    p.a.put(&provisional_key(0x77), &encode_provisional(&provisional).unwrap())
        .unwrap();
    p.a.put("app:v1/data", b"application data").unwrap();
    Before { p, pending, acked }
}

#[test]
fn every_session_record_goes_and_every_message_record_stays() {
    let Before {
        mut p,
        pending,
        acked,
    } = before();
    let snap = snapshot(&p.a);
    for ns in SWITCH_DELETED_NAMESPACES {
        assert!(snap.keys().any(|k| k.starts_with(ns)), "the store holds a record in {ns}");
    }
    p.a.put("own:v1/gone", b"a record of the caller's").unwrap();
    let marker = SideWrite::insert("app:v1/marker".into(), Zeroizing::new(vec![1])).unwrap();
    p.am.retire_for_switch(&mut p.a, &["own:"], &[marker], SWITCHED).unwrap();
    assert!(p.a.list_keys_with_prefix("own:").unwrap().is_empty(), "the caller's namespace is emptied");

    let after = snapshot(&p.a);
    assert!(
        in_namespaces(&after, &SWITCH_DELETED_NAMESPACES).is_empty(),
        "nothing is left of a session: {:?}",
        after.keys().collect::<Vec<_>>()
    );
    assert_eq!(p.am.peer_of(&p.a, ALICE_HANDLE).unwrap(), None);
    // The records that describe messages stay, but for the send-id of the
    // pending text, which now reads abandoned.
    let pending_sendid = sendid_key(&p.bob_pk, b"pending");
    let mut kept = in_namespaces(&snap, &SWITCH_KEPT_NAMESPACES);
    kept.insert(
        pending_sendid.clone(),
        encode_id_record(ABANDONED_MAGIC, &pending.message_id).to_vec(),
    );
    assert_eq!(in_namespaces(&after, &SWITCH_KEPT_NAMESPACES), kept);
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, b"pending").unwrap(),
        Some(SendOutcome::Abandoned {
            message_id: pending.message_id
        })
    );
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, b"acked").unwrap(),
        Some(SendOutcome::AlreadyAcknowledged {
            message_id: acked.message_id
        })
    );
    // Other records stay, and the caller's record is there.
    assert_eq!(after["app:v1/data"], b"application data");
    assert_eq!(after["app:v1/marker"], [1]);

    // Again: nothing is left to retire, and nothing changes.
    p.am.retire_for_switch(&mut p.a, &["own:"], &[], SWITCHED).unwrap();
    assert_eq!(snapshot(&p.a), after);
}

#[test]
fn a_failed_precondition_of_the_callers_records_writes_nothing() {
    let Before { mut p, .. } = before();
    let snap = snapshot(&p.a);
    // Expects a record that is not there.
    let stale = SideWrite::replace(
        "app:v1/data".into(),
        Zeroizing::new(b"something else".to_vec()),
        Zeroizing::new(b"new".to_vec()),
    )
    .unwrap();
    assert!(matches!(
        p.am.retire_for_switch(&mut p.a, &[], &[stale], SWITCHED),
        Err(MessagingError::ExtraConflict { index: 0, .. })
    ));
    assert_eq!(snapshot(&p.a), snap, "nothing was written");

    // A record of the caller's that names a key the switch deletes.
    let clash = SideWrite::insert(handshake_key(&p.bob_pk), Zeroizing::new(vec![1])).unwrap();
    assert!(matches!(
        p.am.retire_for_switch(&mut p.a, &[], &[clash], SWITCHED),
        Err(MessagingError::SideWrite(SideWriteError::DuplicateKey))
    ));
    assert_eq!(snapshot(&p.a), snap, "nothing was written");
}

/// Another instance on the same store completed its switch: its marker is
/// there, and the retirement writes nothing, in its first transaction (the
/// marker was written before it) as in its second (the marker and a record
/// of a new session were written after the first committed).
#[test]
fn a_switch_another_instance_completed_meanwhile_is_not_undone() {
    let Before { mut p, .. } = before();
    p.a.put(SWITCHED, &[1]).unwrap();
    let snap = snapshot(&p.a);
    let side = SideWrite::insert("app:v1/meta".into(), Zeroizing::new(vec![1])).unwrap();
    assert!(matches!(
        p.am.retire_for_switch(&mut p.a, &[], &[side], SWITCHED),
        Err(MessagingError::Conflict(_))
    ));
    assert_eq!(snapshot(&p.a), snap, "nothing was written");
    assert!(p.a.get("app:v1/meta").is_err());

    let Before { mut p, .. } = before();
    crate::messaging::switch::hooks::set_after_first(|store| {
        store.put(SWITCHED, &[1]).unwrap();
        store.put(&handle_key(9), b"a session of the other instance").unwrap();
    });
    assert!(matches!(
        p.am.retire_for_switch(&mut p.a, &[], &[], SWITCHED),
        Err(MessagingError::Conflict(_))
    ));
    assert_eq!(p.a.get(&handle_key(9)).unwrap(), b"a session of the other instance");
    assert!(in_namespaces(&snapshot(&p.a), &SWITCH_DELETED_NAMESPACES)
        .keys()
        .all(|k| *k == handle_key(9)));
}

/// An outbox record that cannot be read names its message only in its
/// key; the send-id record naming that message is rewritten as abandoned
/// all the same.
#[test]
fn a_damaged_outbox_record_still_leaves_its_text_abandoned() {
    let Before {
        mut p, pending, ..
    } = before();
    p.a.put(&outbox_key(&p.bob_pk, &pending.message_id), b"not a record")
        .unwrap();
    p.am.retire_for_switch(&mut p.a, &[], &[], SWITCHED).unwrap();
    assert!(in_namespaces(&snapshot(&p.a), &SWITCH_DELETED_NAMESPACES).is_empty());
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, b"pending").unwrap(),
        Some(SendOutcome::Abandoned {
            message_id: pending.message_id
        })
    );
}

/// A damaged outbox record gives up only the text it names: the send-id
/// record of a text already acknowledged, of the same peer, keeps saying
/// so.
#[test]
fn a_damaged_outbox_record_gives_up_only_its_own_text() {
    let Before {
        mut p, pending, acked,
    } = before();
    p.a.put(&outbox_key(&p.bob_pk, &pending.message_id), b"not a record")
        .unwrap();
    p.am.retire_for_switch(&mut p.a, &[], &[], SWITCHED).unwrap();
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, b"acked").unwrap(),
        Some(SendOutcome::AlreadyAcknowledged {
            message_id: acked.message_id
        })
    );
}

/// The namespaces named for the switch are exactly the ones this module
/// writes: every key function of `records.rs` lands in one of them, and no
/// namespace is both kept and deleted.
#[test]
fn every_namespace_of_this_module_is_named_once() {
    let peer = [3u8; 32];
    let id = [4u8; 32];
    let keys = [
        crate::checkpoint::session_storage_key(&peer),
        handle_key(7),
        handshake_key(&peer),
        provisional_key(7),
        outbox_key(&peer, &id),
        inbox_key(&peer, &id),
        seen_key(&peer, &id),
        sendid_key(&peer, b"c"),
    ];
    for key in &keys {
        let named = SWITCH_DELETED_NAMESPACES
            .iter()
            .chain(SWITCH_KEPT_NAMESPACES.iter())
            .filter(|ns| key.starts_with(*ns))
            .count();
        assert_eq!(named, 1, "{key}");
    }
}
