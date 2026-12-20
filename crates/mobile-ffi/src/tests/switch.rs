//! The switch to version 3 (`switch.rs`; docs/PQ-REKEY-V3-DESIGN.md,
//! section 10, and docs/PQ-HANDSHAKE-V2-DESIGN.md, section 7, whose rules
//! it repeats) on stores written by the last build of version 2
//! (`fixtures/v2-287eebe`), by the last build of version 1
//! (`fixtures/v1-6fd7e5c`; a device that skipped the update to version 2),
//! each by that build's own code (`generator.rs`, run by `generate.sh`),
//! and by an older one (`fixtures/legacy-590c936e`).
//!
//! - every record of those stores is in a namespace the switch names, and
//!   the names are those of the design;
//! - the switch deletes every record that exists for a session, keeps the
//!   rest byte for byte, but for the chat records' flags and notes and the
//!   send-id records of texts given up, and writes its marker last;
//! - nothing that sends or receives runs before the marker;
//! - a switch stopped before its marker runs again and ends the same;
//! - texts committed and not delivered are given up (Р71 а, as Р57 а), and
//!   the first session after the switch is started by one device only
//!   (Р72 а, as Р58 а), the other waiting at most a day from the first
//!   sighting of the contact at version 3 (Р73 а, as Р63 б and Р64 б).

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use super::net_harness::*;
use super::restart::{chat, key, round, rounds, session};
use super::*;
use crate::network::chat::{ChatEntryState as S, ChatSessionState};
use crate::network::wire::{client_id, Payload};
use crate::network::NetworkMessenger;
use crate::network::chat::switch_seen_key;
use crate::switch::{switch_hooks, Fate, STORE_NAMESPACES, SWITCH_MARKER_KEY, SWITCH_V2_MARKER_KEY};
use core_protocol::messaging::{SWITCH_DELETED_NAMESPACES, SWITCH_KEPT_NAMESPACES};

const V2: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/v2-287eebe");
const V1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/v1-6fd7e5c");
const LEGACY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/legacy-590c936e");

/// The two sets of "every record" stores: the version-2 build's and the
/// version-1 build's (a device that skipped an update).
const EVERY: [&str; 2] = [V2, V1];

/// The byte of the master key of each "waiting" store (`generator.rs`: the
/// key of the version-1 store it was made from; Alice's key is the greater).
const WAITING_GREATER: u8 = 1;
const WAITING_SMALLER: u8 = 2;

/// Every store fixture, with the byte of its master key (`key32`).
const STORES: [(&str, &str, u8); 12] = [
    (V2, "every-alice.db", 1),
    (V2, "every-bob.db", 2),
    (V2, "waiting-greater.db", WAITING_GREATER),
    (V2, "waiting-smaller.db", WAITING_SMALLER),
    (V1, "every-alice.db", 1),
    (V1, "every-bob.db", 2),
    (V1, "queued-alice.db", 1),
    (V1, "queued-bob.db", 2),
    (LEGACY, "t1-alice.db", 1),
    (LEGACY, "t1-bob.db", 2),
    (LEGACY, "t2-alice.db", 1),
    (LEGACY, "t2-bob.db", 2),
];

/// The flags of a chat record (`network::chat`), restated so a change
/// there shows here: every one describes a session.
const FLAG_ACCEPT_ONLY: u8 = 4;
const FLAG_RESTART: u8 = 64;
const FLAG_SWITCH_WAIT: u8 = 128;
const SESSION_FLAGS: u8 = 0xff;

/// How long the switch's wait lasts after the contact is seen updated: a
/// day (Р73 а), written out, so that a change of the code's constant shows.
const DAY: u64 = 86_400;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A copy of the fixture `name`, at a new path.
fn copy_of(dir: &str, name: &str) -> String {
    let path = tempdir().unwrap().keep().join(name);
    std::fs::copy(format!("{dir}/{name}"), &path).unwrap();
    path.to_str().unwrap().to_string()
}

/// Every record of the store at `path`, read without a core (no switch
/// runs), by listing each namespace the switch names; the per-contact
/// namespaces of the chat history for every pinned contact.
fn all_records(path: &str, byte: u8) -> BTreeMap<String, Vec<u8>> {
    let store = EncryptedStore::open(path, [byte; 32]).unwrap();
    let mut namespaces: Vec<String> = Vec::new();
    for (ns, _) in STORE_NAMESPACES {
        if *ns == "chat-e.v1." {
            for key in store.list_keys_with_prefix("contact:").unwrap() {
                namespaces.push(format!("chat-e.v1.{}:", key.strip_prefix("contact:v1/").unwrap()));
            }
        } else {
            namespaces.push(ns.to_string());
        }
    }
    let mut out = BTreeMap::new();
    for ns in namespaces {
        for key in store.list_keys_with_prefix(&ns).unwrap() {
            let value = store.get(&key).unwrap();
            assert!(out.insert(key, value).is_none(), "listed once");
        }
    }
    out
}

/// How many rows the store file holds, whatever their keys.
fn row_count(path: &str) -> usize {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT COUNT(*) FROM kv", [], |r| r.get::<_, i64>(0))
        .unwrap() as usize
}

/// What the switch does with `key`, by the namespace it is in.
fn fate_of(key: &str) -> Fate {
    let found: Vec<Fate> = STORE_NAMESPACES
        .iter()
        .filter(|(ns, _)| key.starts_with(ns))
        .map(|(_, fate)| *fate)
        .collect();
    assert_eq!(found.len(), 1, "{key}: in exactly one named namespace");
    found[0]
}

/// The pinned contacts of a record set.
fn contacts(records: &BTreeMap<String, Vec<u8>>) -> Vec<[u8; 32]> {
    records
        .keys()
        .filter_map(|k| k.strip_prefix("contact:v1/"))
        .map(|h| {
            let mut pk = [0u8; 32];
            for (i, b) in pk.iter_mut().enumerate() {
                *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
            }
            pk
        })
        .collect()
}

/// The identity key of the store at `path`, read without a core (making
/// one runs the switch).
fn identity_of(path: &str, byte: u8) -> [u8; 32] {
    let store = EncryptedStore::open(path, [byte; 32]).unwrap();
    let identity = identity_from_record(store.get(IDENTITY_KEY)).unwrap().unwrap();
    PublicKey::from(&identity.dh_key).to_bytes()
}

/// `(flags, name, note)` of a chat record.
fn meta_parts(meta: &[u8]) -> (u8, Vec<u8>, Vec<u8>) {
    let name_len = u16::from_be_bytes([meta[18], meta[19]]) as usize;
    let name = meta[20..20 + name_len].to_vec();
    let at = 20 + name_len;
    let note_len = u16::from_be_bytes([meta[at], meta[at + 1]]) as usize;
    (meta[17], name, meta[at + 2..at + 2 + note_len].to_vec())
}

fn switched(path: &str, byte: u8) {
    let core = ArciumCore::new(path.to_string(), key32(byte)).unwrap();
    core.require_switched().unwrap();
}

#[test]
fn the_fixtures_are_the_ones_the_old_builds_wrote() {
    for dir in [V2, V1] {
        let sums = std::fs::read_to_string(format!("{dir}/SHA256SUMS")).unwrap();
        assert_eq!(sums.lines().count(), 4, "{dir}");
        for line in sums.lines() {
            let (sum, name) = line.split_once("  ").unwrap();
            let bytes = std::fs::read(format!("{dir}/{name}")).unwrap();
            assert_eq!(hex(&Sha256::digest(bytes)), sum, "{dir}/{name}");
        }
    }
}

/// The table of every namespace of the store is the design's
/// (docs/PQ-REKEY-V3-DESIGN.md, section 10, which takes the table of
/// docs/PQ-HANDSHAKE-V2-DESIGN.md, section 7), written out here on its own, so
/// that a change of either shows; and it agrees with `core-protocol`'s own
/// lists.
#[test]
fn the_namespace_table_is_the_designs() {
    use Fate::*;
    let design: BTreeMap<&str, Fate> = [
        ("identity/v1", Kept),
        ("contact:", Kept),
        ("chat-meta:", Rewritten),
        ("chat-e.v1.", Kept),
        ("chat-open:", Kept),
        ("chat-o:", Kept),
        ("chat-r:", Kept),
        ("chat-i:", Kept),
        ("inbox:", Kept),
        ("seen:", Kept),
        ("sendid:", Rewritten),
        ("session:", Deleted),
        ("handle:", Deleted),
        ("hsout:", Deleted),
        ("hsin:", Deleted),
        ("outbox:", Deleted),
        ("hsacc:", Deleted),
        ("farwait:", Deleted),
        ("prekeys/v2", Deleted),
        ("prekeys/renewed-b0", Kept),
        ("switchseen:", Deleted),
        ("hsfail:", Deleted),
        ("prekeys/early-rotation", Kept),
        ("switch/v2", Kept),
        ("switch/v3", New),
        ("vfloor:", New),
        // The withdrawal owed after a conflict resolution (D1,
        // docs/NET-MESSAGING.md section 6, reason 5), written only by a
        // build with it.
        ("withdraw:", New),
    ]
    .into_iter()
    .collect();
    let table: BTreeMap<&str, Fate> = STORE_NAMESPACES.iter().copied().collect();
    assert_eq!(table.len(), STORE_NAMESPACES.len(), "each namespace named once");
    assert_eq!(table, design);
    for ns in SWITCH_DELETED_NAMESPACES {
        assert_eq!(table[ns], Deleted, "{ns}");
    }
    for ns in SWITCH_KEPT_NAMESPACES {
        assert!(matches!(table[ns], Kept | Rewritten), "{ns}");
    }
    // The keys this crate makes land in the namespace named for them.
    let peer = [7u8; 32];
    for (key, ns) in [
        (crate::contacts::contact_key(&peer), "contact:"),
        (accepted_handshake_key(&peer), "hsacc:"),
        (crate::network::far_wait_key(9), "farwait:"),
        (crate::failed_first::failed_first_key(&peer), "hsfail:"),
        (PREKEYS_KEY.to_string(), "prekeys/v2"),
        (PREKEY_RENEWED_KEY.to_string(), "prekeys/renewed-b0"),
        (IDENTITY_KEY.to_string(), "identity/v1"),
        (SWITCH_MARKER_KEY.to_string(), "switch/v3"),
        (SWITCH_V2_MARKER_KEY.to_string(), "switch/v2"),
        (switch_seen_key(&peer), "switchseen:"),
        (crate::failed_first::EARLY_ROTATION_KEY.to_string(), "prekeys/early-rotation"),
        (crate::version_floor::version_floor_key(&peer), "vfloor:"),
        (crate::network::chat::withdrawal_key(&peer), "withdraw:"),
    ] {
        assert!(key.starts_with(ns), "{key}");
        assert_eq!(fate_of(&key), table[ns], "{key}");
    }
}

/// The namespaces a version-2 build writes and a version-1 build does not.
const SINCE_V2: [&str; 4] = ["switchseen:", "hsfail:", "prekeys/early-rotation", "switch/v2"];

/// Every row of every store an earlier build wrote is in a namespace the
/// switch names: a store holding a record in any other namespace fails
/// here (its rows outnumber the records listed by name). None is in a
/// namespace only this build writes, and a store of version 1 holds none
/// of version 2's.
#[test]
fn every_record_of_an_earlier_store_is_in_a_named_namespace() {
    for (dir, name, byte) in STORES {
        let path = copy_of(dir, name);
        let records = all_records(&path, byte);
        assert_eq!(records.len(), row_count(&path), "{dir}/{name}: a record outside the named namespaces");
        for key in records.keys() {
            assert_ne!(fate_of(key), Fate::New, "{dir}/{name}: {key} is written by version 3 only");
            if dir != V2 {
                assert!(!SINCE_V2.iter().any(|ns| key.starts_with(ns)), "{dir}/{name}: {key}");
            }
        }
    }
}

/// Each fixture of every record holds a record in every namespace its
/// build writes (but the sighting of the switch's wait, which the
/// "waiting" store holds), so the tests above and below see each kind.
#[test]
fn the_every_record_fixtures_hold_every_kind_of_record() {
    for (dir, all_flags) in [(V2, 0xff), (V1, 0x7f)] {
        let records = all_records(&copy_of(dir, "every-alice.db"), 1);
        for (ns, fate) in STORE_NAMESPACES {
            let written = *fate != Fate::New && *ns != "switchseen:" && (dir == V2 || !SINCE_V2.contains(ns));
            if written {
                assert!(records.keys().any(|k| k.starts_with(ns)), "{dir}: a record in {ns}");
            }
        }
        let flags: Vec<u8> = records
            .iter()
            .filter(|(k, _)| k.starts_with("chat-meta:"))
            .map(|(_, v)| meta_parts(v).0)
            .collect();
        assert!(flags.contains(&all_flags), "{dir}: every flag bit set on one contact: {flags:?}");
        assert!(
            records
                .iter()
                .filter(|(k, _)| k.starts_with("chat-meta:"))
                .any(|(_, v)| !meta_parts(v).2.is_empty()),
            "{dir}: a note"
        );
    }
}

/// The "waiting" stores are the two devices of the version-1 `queued`
/// stores after the version-2 build's switch and before any session: the
/// one with the smaller key holds the sighting of the other at version 2,
/// its wait flags and its queued text; neither holds a session.
#[test]
fn the_waiting_fixtures_hold_a_wait_of_the_version_2_switch() {
    let (g, s) = (copy_of(V2, "waiting-greater.db"), copy_of(V2, "waiting-smaller.db"));
    let (g_pk, s_pk) = (identity_of(&g, WAITING_GREATER), identity_of(&s, WAITING_SMALLER));
    assert!(g_pk > s_pk);
    let (g_records, s_records) = (all_records(&g, WAITING_GREATER), all_records(&s, WAITING_SMALLER));
    assert!(s_records.contains_key(&switch_seen_key(&g_pk)), "the sighting");
    assert!(!g_records.keys().any(|k| k.starts_with("switchseen:")));
    let flags = meta_parts(&s_records[&format!("chat-meta:v1/{}", hex(&g_pk))]).0;
    assert_eq!(flags, FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT);
    for records in [&g_records, &s_records] {
        assert!(!records.keys().any(|k| k.starts_with("session:")));
        assert!(records.contains_key(SWITCH_V2_MARKER_KEY));
        assert!(records.keys().any(|k| k.starts_with("chat-e.v1.")), "the queued text");
    }
}

/// The switch deletes every record that exists for a session, keeps every
/// other record byte for byte, rewrites only the chat records (every
/// session flag and the note cleared, the flag of who starts the first
/// session set) and the send-id records of texts given up (as abandoned),
/// and adds nothing but its marker (and a chat record for a contact that
/// had none).
#[test]
fn the_switch_deletes_what_exists_for_a_session_and_keeps_the_rest() {
    for (dir, name, byte) in STORES {
        let path = copy_of(dir, name);
        let before = all_records(&path, byte);
        let our = identity_of(&path, byte);
        switched(&path, byte);
        let after = all_records(&path, byte);
        assert_eq!(after.len(), row_count(&path), "{name}");

        for (key, value) in &before {
            match fate_of(key) {
                Fate::Deleted => assert!(!after.contains_key(key), "{name}: {key} deleted"),
                Fate::Kept => assert_eq!(after.get(key), Some(value), "{name}: {key} kept"),
                Fate::Rewritten => assert!(after.contains_key(key), "{name}: {key} kept"),
                Fate::New => panic!("{name}: {key}"),
            }
        }
        for key in after.keys().filter(|k| !before.contains_key(*k)) {
            assert!(key == SWITCH_MARKER_KEY || key.starts_with("chat-meta:"), "{name}: {key} added");
        }
        assert_eq!(after.get(SWITCH_MARKER_KEY).map(Vec::as_slice), Some(&[1u8][..]), "{name}");

        for peer in contacts(&before) {
            let key = format!("chat-meta:v1/{}", hex(&peer));
            let (flags, name_after, note) = meta_parts(&after[&key]);
            let first = if our > peer {
                FLAG_RESTART
            } else {
                FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT
            };
            // Every bit of the flags byte is a session flag: all of them are
            // cleared but the one of who starts the first session.
            assert_eq!(SESSION_FLAGS, 0xff);
            assert_eq!(flags, first, "{name}: {key}");
            assert!(note.is_empty(), "{name}: {key}: the note is cleared");
            if let Some(old) = before.get(&key) {
                assert_eq!(old[..17], after[&key][..17], "{name}: {key}: counters kept");
                assert_eq!(meta_parts(old).1, name_after, "{name}: {key}: name kept");
            }
        }

        let outbox = before.keys().filter(|k| k.starts_with("outbox:")).count();
        let mut abandoned = 0;
        for (key, value) in before.iter().filter(|(k, _)| k.starts_with("sendid:")) {
            if &after[key] != value {
                assert!(value.starts_with(b"ARCSNDI"), "{name}: {key} was sent");
                assert!(after[key].starts_with(b"ARCSNDX"), "{name}: {key} reads abandoned");
                assert_eq!(value[8..], after[key][8..], "{name}: {key} names the same message");
                abandoned += 1;
            }
        }
        assert_eq!(abandoned, outbox, "{name}: one send-id per text given up, and no other");
    }
}

/// A send and a receive attempted before the marker are refused, and so
/// is every round: while the switch fails, nothing is read from or written
/// to the earlier version's session, and nothing is sent or fetched. Once
/// the switch has run, that session is gone, and the message made under it
/// is not read.
#[test]
fn send_and_receive_before_the_marker_are_refused() {
    for dir in EVERY {
        send_and_receive_before_the_marker(dir);
    }
}

fn send_and_receive_before_the_marker(dir: &str) {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let path_a = copy_of(dir, "every-alice.db");
    let path_b = copy_of(dir, "every-bob.db");
    let (alice_pk, bob_pk) = (identity_of(&path_a, 1), identity_of(&path_b, 2));
    let (to_bob, to_alice) = (
        core_crypto::session_handle::local_session_handle(&bob_pk),
        core_crypto::session_handle::local_session_handle(&alice_pk),
    );
    // A message of Bob's session of the earlier version that Alice never
    // fetched, read from his outbox without a core.
    let wire = {
        let store = EncryptedStore::open(&path_b, [2; 32]).unwrap();
        core_protocol::messaging::Messenger::new()
            .pending_outgoing(&store, to_alice)
            .unwrap()
            .pop()
            .expect("a pending text of Bob's")
            .wire
    };
    let raw = |path: &str| -> Vec<(Vec<u8>, Vec<u8>)> {
        let conn = rusqlite::Connection::open(path).unwrap();
        let mut stmt = conn.prepare("SELECT k, v FROM kv ORDER BY k").unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    };
    let untouched = raw(&path_a);
    let card = {
        let carol = fresh_core(9);
        carol.save_identity(Identity::generate()).unwrap();
        carol.contact_card().unwrap()
    };

    switch_hooks::set_failing(true);
    let alice = ArciumCore::new(path_a.clone(), key32(1)).unwrap();
    let refused = |r: Result<(), CoreError>, what: &str| {
        assert!(
            matches!(&r, Err(CoreError::Storage { msg }) if msg.contains("switch fails")),
            "{what}: {r:?}"
        );
    };
    refused(alice.receive_message(to_bob, wire.clone()).map(|_| ()), "receive");
    refused(alice.send_message(to_bob, b"x".to_vec(), b"y".to_vec()).map(|_| ()), "send");
    refused(alice.has_session(to_bob).map(|_| ()), "has_session");
    refused(alice.pending_incoming(to_bob).map(|_| ()), "pending_incoming");
    refused(alice.export_prekey_bundle().map(|_| ()), "export");
    refused(alice.establish_prekeys(), "establish_prekeys");
    // A contact added now would be taken for one of the earlier version by
    // the switch's choice of who starts the first session.
    refused(alice.add_contact(card.clone()).map(|_| ()), "add_contact");
    let net = NetworkMessenger::new(alice.clone(), addr.clone(), 0, 2000);
    for r in [net.sync(), net.sync_conversations()] {
        assert!(r.errors.iter().any(|e| e.contains("switch fails")), "{:?}", r.errors);
        assert_eq!((r.published, r.fetched, r.accepted), (0, 0, 0));
    }
    refused(net.chat_send(bob_pk.to_vec(), b"z".to_vec(), "t".into()).map(|_| ()), "chat_send");
    refused(net.send_text(bob_pk.to_vec(), b"z".to_vec(), b"t".to_vec()).map(|_| ()), "send_text");
    refused(net.received_texts(bob_pk.to_vec()).map(|_| ()), "received_texts");
    refused(net.publish_prekeys(), "publish_prekeys");
    refused(net.reset_session(bob_pk.to_vec()), "reset_session");
    // The identity and the cards are not held back.
    assert!(alice.load_identity().unwrap().is_some());
    assert!(!alice.contacts().unwrap().is_empty());
    assert_eq!(raw(&path_a), untouched, "nothing was written");
    assert!(relay.stored(&bob_pk).is_empty() && relay.stored(&alice_pk).is_empty());

    switch_hooks::set_failing(false);
    assert!(!alice.has_session(to_bob).unwrap(), "{dir}: switched: the earlier session is gone");
    alice.add_contact(card).unwrap();
    assert!(matches!(
        alice.receive_message(to_bob, wire),
        Err(CoreError::NoSession { .. })
    ));
    relay.stop();
}

/// Before the marker the three calls that make a session are refused too
/// (`establish_session_responder`, `establish_session_initiator`,
/// `start_session`), and so are `mark_read` and `undelivered`. Each is
/// called twice: with arguments that pass its own checks as far as the
/// store (a well-formed handshake and bundle of version 3, made by devices
/// this one has not pinned; the pinned contact's key), and with ones it
/// refuses at once for a reason of its own (no handshake, no bundle, a key
/// of 31 bytes). Both end in the switch's error: the gate is the first
/// thing each call does (`ArciumCore::require_switched`), before it reads
/// an argument or the store, and nothing is written. The first kind is
/// also stopped by the gate of `ArciumCore::lock`; only the second tells
/// that the call's own gate is there.
#[test]
fn making_a_session_before_the_marker_is_refused() {
    for dir in EVERY {
        making_a_session_before_the_marker(dir);
    }
}

fn making_a_session_before_the_marker(dir: &str) {
    let relay = start_relay();
    let path_a = copy_of(dir, "every-alice.db");
    let bob_pk = identity_of(&copy_of(dir, "every-bob.db"), 2);
    let to_bob = core_crypto::session_handle::local_session_handle(&bob_pk);
    // A bundle and a handshake of version 3, made by two other devices
    // before the hook below makes every switch on this thread fail.
    let (dave, bundle) = peer_with_prekeys(8);
    let carol = fresh_core(9);
    carol.save_identity(Identity::generate()).unwrap();
    pin_both(&carol, &dave);
    let handshake = carol.establish_session_initiator(1, bundle.clone()).unwrap();
    let raw = |path: &str| -> Vec<(Vec<u8>, Vec<u8>)> {
        let conn = rusqlite::Connection::open(path).unwrap();
        let mut stmt = conn.prepare("SELECT k, v FROM kv ORDER BY k").unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    };
    let untouched = raw(&path_a);

    switch_hooks::set_failing(true);
    let alice = ArciumCore::new(path_a.clone(), key32(1)).unwrap();
    let net = NetworkMessenger::new(alice.clone(), relay.addr().to_string(), 0, 2000);
    let refused = |r: Result<(), CoreError>, what: &str| {
        assert!(
            matches!(&r, Err(CoreError::Storage { msg }) if msg.contains("switch fails")),
            "{dir}: {what}: {r:?}"
        );
    };
    let (pinned, short) = (bob_pk.to_vec(), vec![0u8; 31]);
    refused(alice.establish_session_responder(to_bob, handshake), "establish_session_responder");
    refused(
        alice.establish_session_responder(to_bob, Vec::new()),
        "establish_session_responder, no handshake",
    );
    refused(
        alice.establish_session_initiator(to_bob, bundle).map(|_| ()),
        "establish_session_initiator",
    );
    refused(
        alice.establish_session_initiator(to_bob, Vec::new()).map(|_| ()),
        "establish_session_initiator, no bundle",
    );
    refused(net.start_session(pinned.clone()), "start_session");
    refused(net.start_session(short.clone()), "start_session, a short key");
    refused(net.mark_read(pinned.clone(), vec![0; 32]).map(|_| ()), "mark_read");
    refused(net.mark_read(short.clone(), vec![0; 32]).map(|_| ()), "mark_read, a short key");
    refused(net.undelivered(pinned).map(|_| ()), "undelivered");
    refused(net.undelivered(short).map(|_| ()), "undelivered, a short key");
    assert_eq!(raw(&path_a), untouched, "{dir}: nothing was written");
    assert!(relay.stored(&bob_pk).is_empty(), "{dir}: nothing was sent");

    switch_hooks::set_failing(false);
    relay.stop();
}

/// A switch stopped after its retirement and before its marker (as a
/// process death there) leaves the gate closed; the next start runs it
/// again, and the store ends as one switched in one go.
#[test]
fn a_switch_stopped_before_its_marker_runs_again_and_ends_the_same() {
    for dir in EVERY {
        a_switch_stopped_before_its_marker(dir);
    }
}

fn a_switch_stopped_before_its_marker(dir: &str) {
    let (once, twice) = (copy_of(dir, "every-alice.db"), copy_of(dir, "every-alice.db"));
    switched(&once, 1);

    switch_hooks::stop_next_before_marker();
    let core = ArciumCore::new(twice.clone(), key32(1)).unwrap();
    assert!(!core.switched.load(std::sync::atomic::Ordering::Acquire), "the gate is closed");
    drop(core);
    let mid = all_records(&twice, 1);
    assert!(!mid.contains_key(SWITCH_MARKER_KEY), "no marker yet");
    assert!(!mid.keys().any(|k| fate_of(k) == Fate::Deleted), "retired already");

    switched(&twice, 1);
    assert_eq!(all_records(&twice, 1), all_records(&once, 1));
}

/// Two processes on one file: the second read the marker absent, and the
/// first then completed the switch and wrote a record the switch deletes
/// (its new prekey record). The second's retirement requires the marker
/// absent, so it deletes nothing, and its switch ends finding the marker.
/// (A store without contacts: with contacts, the second's chat records
/// would conflict with the first's anyway.)
#[test]
fn a_switch_another_process_completed_meanwhile_is_not_undone() {
    let path = tempdir().unwrap().keep().join("db").to_str().unwrap().to_string();
    {
        let store = EncryptedStore::open(&path, [1; 32]).unwrap();
        store.put(PREKEYS_KEY, b"an earlier prekey record").unwrap();
    }
    let first = path.clone();
    let written = std::rc::Rc::new(std::cell::RefCell::new(None));
    let seen = written.clone();
    switch_hooks::set_before_retirement(move || {
        let core = ArciumCore::new(first, key32(1)).unwrap();
        core.save_identity(Identity::generate()).unwrap();
        core.establish_prekeys().unwrap();
        *seen.borrow_mut() = Some(read_record(&core));
    });
    let second = ArciumCore::new(path.clone(), key32(1)).unwrap();
    assert!(second.switched.load(std::sync::atomic::Ordering::Acquire), "it found the marker");
    let record = written.borrow().clone().expect("the first process wrote its record");
    assert_eq!(read_record(&second), record, "the first process's record is kept");
    assert!(all_records(&path, 1).contains_key(SWITCH_MARKER_KEY));
}

/// The switch deletes the earlier build's prekey record (a version-2
/// build's holds a previous pair, and its signature covers a version-2
/// object); the first round makes a new one (a fresh pair, PQ prekey and
/// one-time prekey, no previous pair) and publishes a version-3 bundle
/// from it.
#[test]
fn the_first_round_after_the_switch_publishes_a_version_3_bundle_from_a_fresh_record() {
    for (dir, len, first) in [(V2, PREKEY_RECORD_V4_LEN, 0x03), (V1, 186, 0x02)] {
        first_round_after_the_switch(dir, len, first);
    }
}

fn first_round_after_the_switch(dir: &str, old_len: usize, old_first: u8) {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let path = copy_of(dir, "every-alice.db");
    let old = {
        let store = EncryptedStore::open(&path, [1; 32]).unwrap();
        store.get(PREKEYS_KEY).unwrap()
    };
    assert_eq!((old.len(), old[0]), (old_len, old_first), "{dir}: the earlier build's record");
    if dir == V2 {
        assert!(unpack_prekeys(&old).unwrap().prev.is_some(), "with a previous pair");
    }
    let alice = Device::reopen(&path, 1, &addr);
    alice.core.require_switched().unwrap();
    assert!(matches!(
        alice.core.store.lock().unwrap().get(PREKEYS_KEY),
        Err(core_storage::StorageError::NotFound)
    ));
    alice.net.publish_prekeys().unwrap();
    let record = read_record(&alice.core);
    assert_eq!(record.len(), PREKEY_RECORD_V4_LEN);
    assert_ne!(record, old, "{dir}: a new record");
    let record = unpack_prekeys(&record).unwrap();
    assert!(record.prev.is_none());
    assert_ne!(record.published_at, PUBLISHED_NOT_YET);
    let served = relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2))
        .unwrap()
        .get_bundle(key(&alice))
        .unwrap()
        .expect("a bundle on the relay");
    assert_eq!((served.len(), served[0], served[1]), (PREKEY_BUNDLE_LEN, 3, 3));
    let served = unpack_prekey_bundle(&served).unwrap().bundle;
    assert_eq!(prekey_id_for(WIRE_VERSION, &served.signed_prekey_pk, &served.pq_prekey_pk), record.current.id());
    relay.stop();
}

/// Р71 а (as Р57 а): the texts this device committed and nobody
/// acknowledged before the switch read `NotDelivered`, and a later send
/// under their ids returns `Abandoned`; the user sends them again under a
/// new id ("Send again"). The text still in the inbox at the switch (stored
/// there by the earlier build, in its own padding) is shown once the new
/// session exists. Texts delivered before stay delivered. The new session
/// is one of version 3, by its record.
#[test]
fn texts_not_delivered_at_the_switch_are_given_up() {
    for dir in EVERY {
        texts_not_delivered_at_the_switch(dir);
    }
}

fn texts_not_delivered_at_the_switch(dir: &str) {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let alice = Device::reopen(&copy_of(dir, "every-alice.db"), 1, &addr);
    let bob = Device::reopen(&copy_of(dir, "every-bob.db"), 2, &addr);
    let state = |d: &Device, peer: &Device, app_id: &str| -> S {
        d.net
            .chat_entries(peer.pk.clone())
            .unwrap()
            .into_iter()
            .find(|e| e.outgoing && e.app_id == app_id.as_bytes())
            .unwrap()
            .state
    };
    assert_eq!(state(&alice, &bob, "a2"), S::NotDelivered);
    assert_eq!(state(&alice, &bob, "a1"), S::Delivered);
    assert_eq!(state(&alice, &bob, "a-cancel"), S::Cancelled);
    assert_eq!(state(&bob, &alice, "b3"), S::NotDelivered);
    let a2 = client_id::text(b"a2");
    assert!(matches!(
        alice.core.prior_send(&key(&bob), &a2).unwrap(),
        Some(SendResult::Abandoned { .. })
    ));

    rounds(&[&alice, &bob], 4);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert_eq!(session(&bob, &alice), ChatSessionState::Established);
    for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
        let status = d.core.rekey_status(local_session_handle(peer.pk.clone()).unwrap(), 0).unwrap();
        assert_eq!(status.protocol_version, 3, "{dir}");
    }
    let payload = Payload::Text(Zeroizing::new(b"again".to_vec())).encode().unwrap();
    assert!(matches!(
        alice.core.send_committed(local_session_handle(bob.pk.clone()).unwrap(), &a2, &payload).unwrap(),
        SendResult::Abandoned { .. }
    ));
    let again = alice
        .net
        .chat_send(bob.pk.clone(), b"a2".to_vec(), "pending from alice".into())
        .unwrap();
    assert_eq!(again.state, S::NotDelivered, "the same id reports the entry as it stands");

    // "Send again": a new id.
    alice
        .net
        .chat_send(bob.pk.clone(), b"a2-again".to_vec(), "pending from alice".into())
        .unwrap();
    rounds(&[&alice, &bob], 3);
    assert_eq!(state(&alice, &bob, "a2-again"), S::Delivered);
    let received = |d: &Device, from: &Device, text: &str| {
        chat(d, from).iter().filter(|(out, s, t)| !out && *s == S::Received && t == text).count()
    };
    assert_eq!(received(&bob, &alice, "pending from alice"), 1, "once, under the new id");
    assert_eq!(received(&alice, &bob, "unread by the app"), 1, "the inbox text, once");
    relay.stop();
}

/// The flags of `d`'s chat record for `peer`, read without the network
/// layer.
fn flags_of(d: &Device, peer: &Device) -> u8 {
    let store = d.core.store.lock().unwrap();
    meta_parts(&store.get(&format!("chat-meta:v1/{}", hex(&peer.pk))).unwrap()).0
}

/// The two devices of the queued fixtures, as this build opens them, the
/// one whose identity key is the greater first.
fn queued(addr: &str) -> (Device, Device) {
    let alice = Device::reopen(&copy_of(V1, "queued-alice.db"), 1, addr);
    let bob = Device::reopen(&copy_of(V1, "queued-bob.db"), 2, addr);
    if alice.pk > bob.pk {
        (alice, bob)
    } else {
        (bob, alice)
    }
}

/// The two devices of the "waiting" fixtures (the same two after the
/// version-2 build's switch, before any session), as this build opens
/// them, the one whose identity key is the greater first.
pub(super) fn waiting(addr: &str) -> (Device, Device) {
    (
        Device::reopen(&copy_of(V2, "waiting-greater.db"), WAITING_GREATER, addr),
        Device::reopen(&copy_of(V2, "waiting-smaller.db"), WAITING_SMALLER, addr),
    )
}

/// Р72 а (as Р58 а): both devices hold a text queued for the other at the
/// switch, so both would start a session at their next round, and the two
/// sessions would conflict. Only the device with the greater identity key
/// starts one (at once, text or not); the other waits for its handshake,
/// starts nothing of its own, and sends its text on the session it
/// accepts. One session, no conflict, both texts delivered, in either
/// order of rounds; from stores of version 2 and of version 1.
#[test]
fn after_the_switch_one_device_starts_one_session_and_nothing_conflicts() {
    type Pair = fn(&str) -> (Device, Device);
    let pairs: [Pair; 2] = [waiting, queued];
    for (pair, smaller_first) in pairs.into_iter().flat_map(|p| [(p, true), (p, false)]) {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (greater, smaller) = pair(&addr);
        assert!(greater.pk > smaller.pk);
        assert_eq!(seen_record(&smaller, &greater), None, "no sighting of an earlier wait");
        assert_eq!(session(&greater, &smaller), ChatSessionState::None);
        assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession);
        let order: [&Device; 2] = if smaller_first { [&smaller, &greater] } else { [&greater, &smaller] };
        for _ in 0..4 {
            for d in order {
                let r = d.net.sync_conversations();
                assert!(r.errors.is_empty(), "{:?}", r.errors);
                for (a, b) in [(&greater, &smaller), (&smaller, &greater)] {
                    assert!(
                        !matches!(session(a, b), ChatSessionState::Conflict { .. }),
                        "smaller first {smaller_first}: no conflict"
                    );
                }
            }
        }
        let started = |d: &Device, peer: &Device| {
            d.core
                .initiator_handshake(local_session_handle(peer.pk.clone()).unwrap())
                .unwrap()
                .is_some()
        };
        assert!(started(&greater, &smaller), "the greater key started it");
        assert!(!started(&smaller, &greater), "the smaller key started nothing");
        for (a, b) in [(&greater, &smaller), (&smaller, &greater)] {
            assert_eq!(session(a, b), ChatSessionState::Established);
            let entries = chat(a, b);
            assert_eq!(entries.iter().filter(|(out, s, _)| *out && *s == S::Delivered).count(), 1);
            assert_eq!(entries.iter().filter(|(out, s, _)| !*out && *s == S::Received).count(), 1);
        }
        assert_eq!(
            flags_of(&smaller, &greater) & (FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT),
            0,
            "a session the contact holds ends the wait"
        );
        relay.stop();
    }
}

/// A bundle of `version` (1 or 2) for `of`'s identity on the relay, as
/// its build before the update published it: the length and the version
/// bytes of that version, and the identity key; nothing else is read
/// before the version is refused.
fn publish_old_bundle(addr: &str, of: &Device, version: u8) {
    let len = match version {
        1 => 204,
        2 => PREKEY_BUNDLE_LEN,
        _ => panic!("an earlier version"),
    };
    let mut old = vec![0u8; len];
    old[..2].copy_from_slice(&[version, version]);
    old[4..36].copy_from_slice(&key(of));
    relay::client::Connection::connect(addr, std::time::Duration::from_secs(2))
        .unwrap()
        .put_bundle(key(of), old)
        .unwrap();
}

/// A clock reading two days after now: past a day from any switch the
/// devices of a test made (so the expiry rule of 516dfcb, counted from the
/// switch, would have lifted the wait by then).
fn two_days_on() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 2 * DAY
}

fn set_now(devices: &[&Device], now: u64) {
    for d in devices {
        d.net.set_now(Some(now));
    }
}

/// `d`'s record of when it first saw `peer` updated, if any is stored.
fn seen_record(d: &Device, peer: &Device) -> Option<Vec<u8>> {
    let store = d.core.store.lock().unwrap();
    store.get(&switch_seen_key(&key(peer))).ok()
}

/// Rounds of `devices`, in turn, `n` times; no round reports an error, and
/// no conversation is in conflict at any point.
fn rounds_without_conflict(devices: &[&Device], pair: (&Device, &Device), n: usize) {
    for _ in 0..n {
        for d in devices {
            let r = d.net.sync_conversations();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
            for (a, b) in [(pair.0, pair.1), (pair.1, pair.0)] {
                assert!(!matches!(session(a, b), ChatSessionState::Conflict { .. }), "no conflict");
            }
        }
    }
}

/// Р73 а (as Р64 б; review of round 4 of version 2, finding F1): the device with the smaller key
/// updated first, more than a day before the device with the greater key,
/// and has a text queued; until the greater one updates, the relay holds
/// its bundle of the earlier version. Its wait counts from the first round in which it
/// sees the contact updated, not from its own switch, so the greater one's
/// first start reaches it first:
/// - case A: a round of the smaller one runs between the greater one's
///   publication of its version-3 bundle and its start;
/// - case B: the greater one starts, and its next round (which sends the
///   handshake and OPEN) comes only after rounds of the smaller one.
///
/// Both end as one session, no conflict, the smaller one's text delivered.
/// (At 516dfcb, which counted the day from the switch, case B conflicted;
/// case A did not, since the greater one's next round read its mailbox
/// before starting, but the smaller one then started the session itself.)
#[test]
fn a_contact_that_updates_more_than_a_day_later_starts_the_only_session() {
    for case_b in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (greater, smaller) = queued(&addr);
        // The smaller one's rounds just after its switch, while the greater
        // one still runs version 2; the greater one updates two days later.
        let later = two_days_on();
        set_now(&[&greater, &smaller], later - 2 * DAY);
        publish_old_bundle(&addr, &greater, 2);
        rounds(&[&smaller], 2);
        assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession);
        assert_eq!(seen_record(&smaller, &greater), None, "a version-2 bundle is not an update");
        set_now(&[&greater, &smaller], later);

        // The greater one's first round, in two parts.
        greater.net.sync(); // publishes its version-3 bundle
        if case_b {
            greater.net.start_session(smaller.pk.clone()).unwrap(); // its round's start, not yet sent
            rounds(&[&smaller], 3);
        } else {
            rounds(&[&smaller], 1);
        }
        assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession, "case B {case_b}");
        assert_eq!(seen_record(&smaller, &greater), Some(later.to_be_bytes().to_vec()), "seen now");

        rounds_without_conflict(&[&greater, &smaller], (&greater, &smaller), 4);
        for (a, b) in [(&greater, &smaller), (&smaller, &greater)] {
            assert_eq!(session(a, b), ChatSessionState::Established, "case B {case_b}");
        }
        assert_eq!(
            chat(&smaller, &greater).iter().filter(|(out, s, _)| *out && *s == S::Delivered).count(),
            1,
            "case B {case_b}: its text delivered"
        );
        assert_eq!(seen_record(&smaller, &greater), None, "a session the contact holds ends the wait");
        relay.stop();
    }
}

/// Р73 а (as Р63 б and Р64 б; Arcium 2 finding R309-1): the device with the greater key
/// deletes the contact and pins it again after its switch, so it has no
/// flag that makes it start the first session, and no text. The device
/// with the smaller key, with its text queued, first sees the contact
/// updated (its version-3 bundle) at T1 and waits until a day from then;
/// from exactly a day, in either direction of the clock, the usual rule
/// applies: its text starts the session, one session, no conflict, the text
/// delivered.
#[test]
fn the_switch_wait_expires_a_day_after_the_contact_is_seen_updated() {
    for after in [DAY, 0u64.wrapping_sub(DAY)] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (greater, smaller) = queued(&addr);
        greater.net.delete_contact(smaller.pk.clone()).unwrap();
        greater
            .net
            .add_named_contact(smaller.core.contact_card().unwrap(), "again".into())
            .unwrap();
        let t1 = two_days_on();
        set_now(&[&greater, &smaller], t1);
        rounds(&[&greater], 1); // its version-3 bundle on the relay, nothing started
        let started = |d: &Device, peer: &Device| {
            d.core
                .initiator_handshake(local_session_handle(peer.pk.clone()).unwrap())
                .ok()
                .flatten()
                .is_some()
        };
        for now in [t1, t1 + DAY - 1, t1 - (DAY - 1)] {
            set_now(&[&greater, &smaller], now);
            rounds(&[&smaller, &greater], 2);
            assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession, "{now}");
            assert_eq!(session(&greater, &smaller), ChatSessionState::None, "{now}");
            assert!(!started(&smaller, &greater) && !started(&greater, &smaller), "{now}: nothing started");
        }
        assert_eq!(seen_record(&smaller, &greater), Some(t1.to_be_bytes().to_vec()), "the first sighting stays");

        set_now(&[&greater, &smaller], t1.wrapping_add(after));
        rounds_without_conflict(&[&smaller, &greater], (&greater, &smaller), 4);
        assert!(started(&smaller, &greater), "the smaller key started it");
        assert!(!started(&greater, &smaller), "the greater key started nothing");
        for (a, b) in [(&greater, &smaller), (&smaller, &greater)] {
            assert_eq!(session(a, b), ChatSessionState::Established);
        }
        assert_eq!(
            chat(&smaller, &greater).iter().filter(|(out, s, _)| *out && *s == S::Delivered).count(),
            1
        );
        assert_eq!(seen_record(&smaller, &greater), None, "the expiry deletes the record");
        relay.stop();
    }
}

/// A version-3 bundle served for the contact's identity key but with
/// another signing key (a relay, or anyone on a relay without uploads
/// bound to an account, can serve one before the contact updates) is not a
/// sighting: both of the pinned card's keys must match, as `start_session`
/// compares them. (Review of round 5, finding F1.)
#[test]
fn a_bundle_with_another_signing_key_is_not_a_sighting() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (greater, smaller) = queued(&addr);
    let carol = Device::new(&addr, 3);
    round(&[&carol]); // its version-3 bundle on the relay
    let mut conn = relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2)).unwrap();
    let mut forged = conn.get_bundle(key(&carol)).unwrap().expect("carol's bundle");
    forged[4..36].copy_from_slice(&key(&greater));
    // A bundle the parser takes, naming the contact's X25519 key and
    // another signing key: only the signing-key comparison refuses it.
    let parsed = crate::unpack_prekey_bundle(&forged).expect("parses").bundle;
    assert_eq!(parsed.identity_pk.to_bytes(), key(&greater));
    let card = crate::contacts::Card::decode(&greater.core.contact_card().unwrap()).unwrap();
    assert_ne!(parsed.signing_pk.to_bytes(), card.signing_pk);
    conn.put_bundle(key(&greater), forged).unwrap();
    round(&[&smaller]);
    assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession);
    assert_eq!(seen_record(&smaller, &greater), None, "not the pinned signing key");
    relay.stop();
}

/// A sighting record that is short or cannot be decrypted (one ciphertext
/// byte flipped, as `restart.rs` damages records) counts as not seen yet:
/// the round goes on without an error, and the record is written anew when
/// the contact is seen updated.
#[test]
fn an_unreadable_or_short_sighting_record_counts_as_not_seen() {
    for undecryptable in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (greater, smaller) = queued(&addr);
        greater.net.delete_contact(smaller.pk.clone()).unwrap();
        greater
            .net
            .add_named_contact(smaller.core.contact_card().unwrap(), "again".into())
            .unwrap();
        let t1 = two_days_on();
        set_now(&[&greater, &smaller], t1);
        rounds(&[&greater], 1);
        let record = switch_seen_key(&key(&greater));
        if undecryptable {
            // The record's row is the only one that changes when it is
            // written twice; one ciphertext byte of it is then flipped, so it
            // no longer decrypts.
            let rows = || -> Vec<(Vec<u8>, Vec<u8>)> {
                let conn = rusqlite::Connection::open(&smaller.path).unwrap();
                let mut stmt = conn.prepare("SELECT k, v FROM kv ORDER BY k").unwrap();
                let all = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                all
            };
            smaller.core.store.lock().unwrap().put(&record, &[1; 8]).unwrap();
            let before = rows();
            smaller.core.store.lock().unwrap().put(&record, &[2; 8]).unwrap();
            let changed: Vec<_> = before.iter().zip(&rows()).filter(|(b, a)| b != a).map(|(_, a)| a.clone()).collect();
            assert_eq!(changed.len(), 1, "exactly the record's row");
            let (k, mut v) = changed.into_iter().next().unwrap();
            v[30] ^= 0x01; // past the 24-byte nonce
            let conn = rusqlite::Connection::open(&smaller.path).unwrap();
            assert_eq!(conn.execute("UPDATE kv SET v = ?1 WHERE k = ?2", (v, k)).unwrap(), 1);
            assert!(matches!(
                smaller.core.store.lock().unwrap().get(&record),
                Err(core_storage::StorageError::Decryption)
            ));
        } else {
            smaller.core.store.lock().unwrap().put(&record, b"short").unwrap();
        }
        let r = smaller.net.sync_conversations();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession, "not seen before: waits");
        assert_eq!(seen_record(&smaller, &greater), Some(t1.to_be_bytes().to_vec()), "written anew");
        relay.stop();
    }
}

/// With no text queued for the contact, nothing is fetched and nothing is
/// recorded: the wait asks the relay for the contact's bundle only when a
/// text waits. (A proxy in front of the relay notes a GET_BUNDLE.)
#[test]
fn with_no_text_queued_the_switch_wait_fetches_nothing() {
    const GET_BUNDLE: u8 = 2;
    let relay = start_relay();
    let proxy = Proxy::start(&relay.addr().to_string());
    let (greater, smaller) = queued(&proxy.addr);
    let s_app = smaller.net.chat_entries(greater.pk.clone()).unwrap()[0].app_id.clone();
    smaller.net.cancel_text(greater.pk.clone(), s_app).unwrap();
    greater.net.delete_contact(smaller.pk.clone()).unwrap();
    greater
        .net
        .add_named_contact(smaller.core.contact_card().unwrap(), "again".into())
        .unwrap();
    rounds(&[&greater], 1); // its version-3 bundle on the relay
    proxy.arm(GET_BUNDLE, Cut::Refuse);
    set_now(&[&smaller], two_days_on());
    rounds(&[&smaller], 2);
    assert!(!proxy.fired(), "no bundle fetched");
    assert_eq!(seen_record(&smaller, &greater), None, "nothing recorded");
    assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession);

    // A text: the next round fetches the bundle (refused here, so nothing is
    // recorded, and the failure is reported).
    smaller.net.chat_send(greater.pk.clone(), b"now".to_vec(), "a text".into()).unwrap();
    let r = smaller.net.sync_conversations();
    assert!(proxy.fired(), "the bundle was asked for");
    assert!(r.errors.iter().any(|e| e.contains("checking whether the contact updated")), "{:?}", r.errors);
    assert_eq!(seen_record(&smaller, &greater), None);
    relay.stop();
}

/// Tracker R-67: past the round budget of a `sync_conversations` round (here
/// a budget of zero), the switch wait fetches nothing, records nothing and
/// reports the budget line once; the next round within its budget asks the
/// relay for the contact's bundle. (A proxy in front of the relay notes a
/// GET_BUNDLE.)
#[test]
fn past_the_round_budget_the_switch_wait_fetches_nothing() {
    use crate::network::BUDGET_EXHAUSTED;
    use std::time::Duration;
    const GET_BUNDLE: u8 = 2;
    let relay = start_relay();
    let proxy = Proxy::start(&relay.addr().to_string());
    let (greater, smaller) = queued(&proxy.addr);
    greater.net.delete_contact(smaller.pk.clone()).unwrap();
    greater
        .net
        .add_named_contact(smaller.core.contact_card().unwrap(), "again".into())
        .unwrap();
    rounds(&[&greater], 1); // its version-3 bundle on the relay
    proxy.arm(GET_BUNDLE, Cut::Refuse);
    set_now(&[&smaller], two_days_on());
    smaller.net.set_limits(Duration::from_secs(30), Duration::ZERO, Duration::from_secs(300));
    let r = smaller.net.sync_conversations();
    assert_eq!(r.errors, [BUDGET_EXHAUSTED]);
    assert!(!proxy.fired(), "no bundle fetched");
    assert_eq!(seen_record(&smaller, &greater), None, "nothing recorded");
    assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession);

    smaller.net.set_limits(Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(300));
    let r = smaller.net.sync_conversations();
    assert!(proxy.fired(), "the bundle was asked for");
    assert!(r.errors.iter().any(|e| e.contains("checking whether the contact updated")), "{:?}", r.errors);
    relay.stop();
}

/// The write that lifts the switch's wait reads the flags again (review
/// finding F4): when a conflict resolution's wait replaced the switch's
/// between the check and the write, that wait stays.
#[test]
fn the_lift_of_the_switch_wait_keeps_a_wait_set_meanwhile() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (greater, smaller) = queued(&addr);
    greater.net.delete_contact(smaller.pk.clone()).unwrap();
    greater
        .net
        .add_named_contact(smaller.core.contact_card().unwrap(), "again".into())
        .unwrap();
    let t1 = two_days_on();
    set_now(&[&greater, &smaller], t1);
    rounds(&[&greater], 1);
    rounds(&[&smaller], 1); // first sighting
    smaller.net.set_now(Some(t1 + DAY));
    // As a conflict resolution would leave the record: its own wait only.
    let net = smaller.net.clone();
    let peer = greater.pk.clone();
    crate::network::chat::test_hooks::set_before_wait_lift(move || {
        net.clear_flags_for_test(&peer, FLAG_SWITCH_WAIT);
    });
    rounds(&[&smaller], 1);
    assert_eq!(flags_of(&smaller, &greater) & (FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT), FLAG_ACCEPT_ONLY);
    assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession, "nothing started");
    relay.stop();
}

/// The sighting record goes with the contact and with a reset.
#[test]
fn the_sighting_record_goes_with_the_contact_and_with_a_reset() {
    for reset in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (greater, smaller) = queued(&addr);
        rounds(&[&greater], 1); // its version-3 bundle; it starts too, never sent here
        rounds(&[&smaller], 1);
        assert!(seen_record(&smaller, &greater).is_some() || session(&smaller, &greater) == ChatSessionState::Established);
        let record = switch_seen_key(&key(&greater));
        smaller.core.store.lock().unwrap().put(&record, &[0; 8]).unwrap();
        if reset {
            smaller.net.reset_session(greater.pk.clone()).unwrap();
        } else {
            smaller.net.delete_contact(greater.pk.clone()).unwrap();
        }
        assert_eq!(seen_record(&smaller, &greater), None, "reset {reset}");
        relay.stop();
    }
}

/// A wait set by a conflict resolution is not the switch's, and does not
/// expire, however long after the contact is seen updated: the device that
/// resolved, with a text queued and the contact's session not yet arrived,
/// starts nothing. (Its chat record is given the switch's wait bit by hand
/// first: the resolution clears it.)
#[test]
fn a_wait_a_conflict_resolution_set_does_not_expire() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    let t0 = two_days_on();
    for d in [&alice, &bob] {
        d.net.set_now(Some(t0));
        d.net.publish_prekeys().unwrap();
    }
    alice.net.start_session(bob.pk.clone()).unwrap();
    bob.net.start_session(alice.pk.clone()).unwrap();
    rounds(&[&alice, &bob], 2);
    let (g, s) = if alice.pk > bob.pk { (&alice, &bob) } else { (&bob, &alice) };
    assert_eq!(session(g, s), ChatSessionState::Conflict { can_resolve: true });
    g.net.set_flags_for_test(&s.pk, FLAG_SWITCH_WAIT);
    g.net.resolve_session_conflict(s.pk.clone()).unwrap();
    assert_eq!(flags_of(g, s) & (FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT), FLAG_ACCEPT_ONLY);
    // The contact's session never reaches g here: its mailbox is emptied,
    // and the contact makes no more rounds; its bundle stays on the relay.
    let g_key: [u8; 32] = g.pk.as_slice().try_into().unwrap();
    let seqs: Vec<u64> = relay.stored(&g_key).into_iter().map(|(seq, _)| seq).collect();
    if !seqs.is_empty() {
        relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2))
            .unwrap()
            .delete(g_key, seqs)
            .unwrap();
    }
    g.net
        .chat_send(s.pk.clone(), b"later".to_vec(), "after the resolution".into())
        .unwrap();
    for now in [t0, t0 + 2 * DAY] {
        g.net.set_now(Some(now));
        for _ in 0..2 {
            let r = g.net.sync_conversations();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
        }
    }
    assert_eq!(session(g, s), ChatSessionState::AwaitingPeerSession, "still waiting");
    assert!(!g.core.has_session(local_session_handle(s.pk.clone()).unwrap()).unwrap(), "nothing started");
    assert_eq!(chat(g, s).last().unwrap().1, S::Queued);
    assert_eq!(seen_record(g, s), None, "not the switch's wait: nothing fetched or recorded");
    relay.stop();
}

/// Р72 а (as Р58 а) when the device with the greater key dies inside its first start,
/// before its one commit (`start_before_commit`), with no text queued:
/// nothing of the session is stored, the flag that makes it start stays,
/// and after the restart the next round starts it again; the session
/// forms on both devices.
#[cfg(unix)]
#[test]
fn a_first_start_cut_before_its_commit_is_started_again() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (greater, smaller) = queued(&addr);
    let g_app = greater.net.chat_entries(smaller.pk.clone()).unwrap()[0].app_id.clone();
    greater.net.cancel_text(smaller.pk.clone(), g_app).unwrap();
    round(&[&smaller]); // its version-3 bundle on the relay
    super::network_crash::run_child(&greater, &addr, "chat_sync", Some("start_before_commit"), &smaller.pk);

    let greater = greater.restart(&addr);
    let handle = local_session_handle(smaller.pk.clone()).unwrap();
    assert!(!greater.core.has_session(handle).unwrap(), "nothing stored");
    for _ in 0..4 {
        for d in [&smaller, &greater] {
            let r = d.net.sync_conversations();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
        }
    }
    for (a, b) in [(&greater, &smaller), (&smaller, &greater)] {
        assert_eq!(session(a, b), ChatSessionState::Established);
    }
    assert!(chat(&smaller, &greater).iter().any(|(out, s, _)| *out && *s == S::Delivered));
    relay.stop();
}

/// The details of Р72 а (as Р58 а): the device with the greater key retries its start
/// every round while the contact's bundle is still of version 1 or 2 (the note
/// says the contact has to update), and starts once a version-3 bundle is
/// there; and the user's reset lifts the wait on the device with the
/// smaller key, which then starts at its next round.
#[test]
fn the_first_start_waits_for_a_version_3_bundle_and_a_reset_lifts_the_wait() {
    for old in [2, 1] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (greater, smaller) = queued(&addr);
        // A bundle of the earlier version for the smaller key's device, as
        // its build before the update published it.
        publish_old_bundle(&addr, &smaller, old);
        for _ in 0..2 {
            greater.net.sync_conversations();
            let c = greater.net.conversation(smaller.pk.clone()).unwrap();
            assert!(c.note.contains("older version") && c.note.contains("they have to update"), "{}", c.note);
            assert_eq!(c.session, ChatSessionState::None, "version {old}");
        }
        round(&[&smaller]); // publishes its version-3 bundle, starts nothing
        assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession);
        rounds(&[&greater, &smaller], 3);
        assert_eq!(session(&greater, &smaller), ChatSessionState::Established);
        assert!(greater.net.conversation(smaller.pk.clone()).unwrap().note.is_empty());
        relay.stop();
    }

    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (greater, smaller) = queued(&addr);
    assert_eq!(flags_of(&smaller, &greater), FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT);
    smaller.net.reset_session(greater.pk.clone()).unwrap();
    assert_eq!(session(&smaller, &greater), ChatSessionState::None, "no longer waiting");
    assert_eq!(
        flags_of(&smaller, &greater) & (FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT),
        0,
        "the reset ends the switch's wait"
    );
    smaller.net.sync_conversations();
    let note = smaller.net.conversation(greater.pk.clone()).unwrap().note;
    assert!(note.contains("not on the relay"), "it tried to start: {note}");
    relay.stop();
}
/// Р72 а (as Р58 а) when the first start is refused and the restart fails once: the
/// device with the smaller key refuses the greater one's first handshake
/// (its prekeys changed meanwhile), and the greater one's restart cannot
/// start at that moment (the relay serves a version-2 bundle once). The
/// greater one keeps starting at every round until the contact holds a
/// session, so once the relay is honest again one session is made, the
/// smaller one's text goes out, and the note of the failed restart goes.
/// (Found by review: the restart flag was cleared at the first start.)
#[test]
fn a_refused_first_start_whose_restart_fails_is_started_again() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (greater, smaller) = queued(&addr);
    let g_app = greater.net.chat_entries(smaller.pk.clone()).unwrap()[0].app_id.clone();
    greater.net.cancel_text(smaller.pk.clone(), g_app).unwrap();
    round(&[&smaller, &greater]);
    assert_eq!(session(&greater, &smaller), ChatSessionState::AwaitingPeer, "started, no text");
    // A round of the greater one with its own session still unconfirmed.
    round(&[&greater]);
    smaller.core.establish_prekeys().unwrap();
    let r = smaller.net.sync_conversations();
    assert!(r.errors.iter().any(|e| e.contains("stale")), "refused: {:?}", r.errors);
    publish_old_bundle(&addr, &smaller, 2);
    let r = greater.net.sync_conversations();
    assert!(r.errors.iter().any(|e| e.contains("restarting the session")), "{:?}", r.errors);
    assert_eq!(session(&greater, &smaller), ChatSessionState::None);
    let note = greater.net.conversation(smaller.pk.clone()).unwrap().note;
    assert!(note.contains("they have to update"), "{note}");

    // The relay is honest from here on.
    for _ in 0..4 {
        for d in [&smaller, &greater] {
            d.net.sync_conversations();
        }
    }
    for (a, b) in [(&greater, &smaller), (&smaller, &greater)] {
        assert_eq!(session(a, b), ChatSessionState::Established);
    }
    assert!(greater.net.conversation(smaller.pk.clone()).unwrap().note.is_empty(), "no stale note");
    assert!(chat(&smaller, &greater).iter().any(|(out, s, _)| *out && *s == S::Delivered));
    assert!(chat(&greater, &smaller).iter().any(|(out, s, _)| !*out && *s == S::Received));
    relay.stop();
}

/// The sighting the version-2 switch's wait left is deleted by this
/// switch and not carried over: the device with the smaller key saw the
/// contact at version 2 long ago, and waits anew for it at version 3, from
/// the first round in which it sees a version-3 bundle. More than a day
/// after the old sighting, with the contact's version-2 bundle still on the
/// relay, it starts nothing; once the contact updates it accepts the
/// contact's session, and both texts are delivered.
#[test]
fn a_sighting_of_the_version_2_wait_is_not_carried_over() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let old = {
        let path = copy_of(V2, "waiting-smaller.db");
        let greater = identity_of(&copy_of(V2, "waiting-greater.db"), WAITING_GREATER);
        all_records(&path, WAITING_SMALLER)[&switch_seen_key(&greater)].clone()
    };
    let (greater, smaller) = waiting(&addr);
    assert_eq!(seen_record(&smaller, &greater), None, "deleted by the switch");
    assert_eq!(flags_of(&smaller, &greater), FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT);

    let seen_at_v2 = u64::from_be_bytes(old.as_slice().try_into().unwrap());
    let later = two_days_on();
    assert!(later > seen_at_v2 + DAY);
    set_now(&[&greater, &smaller], later);
    publish_old_bundle(&addr, &greater, 2);
    rounds(&[&smaller], 2);
    assert_eq!(session(&smaller, &greater), ChatSessionState::AwaitingPeerSession);
    assert_eq!(seen_record(&smaller, &greater), None, "a version-2 bundle is not an update");
    assert!(
        !smaller.core.has_session(local_session_handle(greater.pk.clone()).unwrap()).unwrap(),
        "nothing started"
    );

    greater.net.sync(); // publishes its version-3 bundle
    rounds(&[&smaller], 1);
    assert_eq!(seen_record(&smaller, &greater), Some(later.to_be_bytes().to_vec()), "seen now");
    rounds_without_conflict(&[&greater, &smaller], (&greater, &smaller), 4);
    for (a, b) in [(&greater, &smaller), (&smaller, &greater)] {
        assert_eq!(session(a, b), ChatSessionState::Established);
        let entries = chat(a, b);
        assert_eq!(entries.iter().filter(|(out, s, _)| *out && *s == S::Delivered).count(), 1);
        assert_eq!(entries.iter().filter(|(out, s, _)| !*out && *s == S::Received).count(), 1);
    }
    relay.stop();
}

/// A session record a version-2 build stored is not loaded by this
/// build's code, with or without the switch: its record format names
/// version 2's ratchet state, which no rule of version 3 applies to. (The
/// switch deletes it; this is what stands behind the gate if a record of
/// it were ever left.)
#[test]
fn a_session_record_of_a_version_2_build_is_not_loaded() {
    let path = copy_of(V2, "every-bob.db");
    let alice = identity_of(&copy_of(V2, "every-alice.db"), 1);
    let our = identity_of(&path, 2);
    let to_alice = core_crypto::session_handle::local_session_handle(&alice);
    let mut store = EncryptedStore::open(&path, [2; 32]).unwrap();
    assert!(
        !store.list_keys_with_prefix("session:").unwrap().is_empty(),
        "the fixture holds his session"
    );
    let loaded = core_protocol::messaging::Messenger::new().rekey_status(&mut store, our, to_alice, 0);
    let refused = format!("{:?}", loaded.expect_err("not loaded"));
    assert!(refused.contains("UnsupportedVersion(1)"), "{refused}");
}

/// Р72 а decides for every contact, once: a read of a card that fails (a
/// fault of the store, not a damaged record) ends the switch before it
/// changes anything (no marker, nothing deleted), and the next start runs
/// it again and ends as a switch in one go, every contact with its role
/// (review finding S-1).
#[test]
fn a_failed_read_of_a_card_stops_the_switch_before_it_changes_anything() {
    let (once, twice) = (copy_of(V2, "every-alice.db"), copy_of(V2, "every-alice.db"));
    switched(&once, 1);
    let before = all_records(&twice, 1);
    switch_hooks::fail_next_card_read();
    let core = ArciumCore::new(twice.clone(), key32(1)).unwrap();
    assert!(!core.switched.load(std::sync::atomic::Ordering::Acquire), "the gate is closed");
    drop(core);
    assert_eq!(all_records(&twice, 1), before, "nothing changed");
    switched(&twice, 1);
    assert_eq!(all_records(&twice, 1), all_records(&once, 1));
}

/// A text the round commits after its pass over the contacts is sent by the
/// round's second `sync` even when the pass started no session (D-441,
/// mutants: the round's `committed +=` → `*=`, `committed > 0` → `< 0`,
/// `refresh`'s `result.committed += 1` → `*=`). Here a session appears
/// during the pass, as another thread's `start_session` would make it (the
/// hook before the switch wait's lift starts it), so the pass's own start
/// finds it there and counts nothing; the refresh after the pass commits
/// the queued text. The test asserts that the hook ran: without it the
/// pass's own start would succeed and send the text by itself.
#[test]
fn a_text_committed_after_the_pass_is_sent_in_the_same_round() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (greater, smaller) = queued(&addr);
    greater.net.delete_contact(smaller.pk.clone()).unwrap();
    greater
        .net
        .add_named_contact(smaller.core.contact_card().unwrap(), "again".into())
        .unwrap();
    let t1 = two_days_on();
    set_now(&[&greater, &smaller], t1);
    rounds(&[&greater], 1);
    rounds(&[&smaller], 1); // first sighting
    smaller.net.set_now(Some(t1 + DAY));
    let net = smaller.net.clone();
    let peer = greater.pk.clone();
    let ran = std::rc::Rc::new(std::cell::Cell::new(false));
    let hook_ran = ran.clone();
    crate::network::chat::test_hooks::set_before_wait_lift(move || {
        net.start_session(peer).unwrap();
        hook_ran.set(true);
    });
    let r = smaller.net.sync_conversations();
    assert!(ran.get(), "the session appeared during the pass");
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let mine: Vec<S> = chat(&smaller, &greater).into_iter().filter(|e| e.0).map(|e| e.1).collect();
    assert!(!mine.is_empty());
    assert!(mine.iter().all(|s| *s == S::Transmitted), "sent in this round: {mine:?}");
    relay.stop();
}
