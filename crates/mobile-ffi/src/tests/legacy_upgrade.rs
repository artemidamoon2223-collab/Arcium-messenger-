//! Databases written by the build of commit 590c936e, which stored a
//! responder session as soon as a handshake arrived, opened by this build:
//! the switch to version 3 (`switch.rs`) retires every session they hold,
//! and the conversation continues on a new session of version 3.
//!
//! The databases are `fixtures/legacy-590c936e/*.db`, written by that build's
//! own code (`generator.rs`, run by `generate.sh` in a checkout of the
//! commit) with legitimate peers only. Each test opens copies of them with
//! this build, exactly as an upgraded installation would. (Until the switch
//! to version 2 these tests showed how a version-1 build retired such a
//! session for a new first contact; a build of version 2 or later retires
//! every version-1 session at once instead, so that path is never reached.)
//!
//! - T1 (`t1-*`): Bob's old build stored a responder session for Alice's
//!   genuine handshake, and no message from her ever reached it. A text Bob
//!   queued meanwhile could not be encrypted.
//! - T2 (`t2-*`): Bob's old build accepted Alice's session and authenticated
//!   her messages: one acknowledged (seen record), one text pending.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use super::net_harness::*;
use super::*;
use crate::network::chat::{ChatEntryState, ChatSessionState};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/legacy-590c936e");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}

/// Copies of Alice's (device 1) and Bob's (device 2) databases from `case`,
/// opened by this build.
fn open_fixture(case: &str, relay: &str) -> (Device, Device) {
    let dir = tempdir().unwrap().keep();
    let open = |who: &str, byte: u8| {
        let path = dir.join(format!("{case}-{who}.db"));
        std::fs::write(&path, fixture(&format!("{case}-{who}.db"))).unwrap();
        Device::reopen(path.to_str().unwrap(), byte, relay)
    };
    (open("alice", 1), open("bob", 2))
}

fn handle(d: &Device) -> u64 {
    local_session_handle(d.pk.clone()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The records of `core` in the namespaces the switch keeps unchanged.
fn kept(core: &ArciumCore) -> BTreeMap<String, Vec<u8>> {
    let store = core.store.lock().unwrap();
    let mut out = BTreeMap::new();
    for ns in ["inbox:", "seen:", "chat-o:", "chat-i:", "contact:"] {
        for key in store.list_keys_with_prefix(ns).unwrap() {
            out.insert(key.clone(), store.get(&key).unwrap());
        }
    }
    out
}

/// Whether `core` holds any record of a session.
fn holds_a_session_record(core: &ArciumCore) -> bool {
    let store = core.store.lock().unwrap();
    ["session:", "handle:", "hsin:", "hsout:", "hsacc:", PREKEYS_KEY]
        .iter()
        .any(|ns| !store.list_keys_with_prefix(ns).unwrap().is_empty())
}

fn rounds(devices: &[&Device], n: usize) {
    for _ in 0..n {
        for d in devices {
            let r = d.net.sync_conversations();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
            for c in d.net.conversations().unwrap() {
                assert!(!matches!(c.session, ChatSessionState::Conflict { .. }), "no conflict");
            }
        }
    }
}

#[test]
fn the_fixtures_are_the_ones_the_old_build_wrote() {
    for line in String::from_utf8(fixture("SHA256SUMS")).unwrap().lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        assert_eq!(hex(&Sha256::digest(fixture(name))), sum, "{name}");
    }
}

/// T1: the switch retires the old responder session (and Alice's
/// unanswered start, on her side), keeps the text Bob queued under the old
/// build, and the first session after the switch, which the device with
/// the greater identity key starts, carries it, sent once under its
/// original id.
#[test]
fn t1_the_switch_retires_the_old_sessions_and_the_queued_text_follows() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = open_fixture("t1", &addr);
    for d in [&alice, &bob] {
        assert!(!holds_a_session_record(&d.core), "every session record is gone");
    }
    let entries = bob.net.chat_entries(alice.pk.clone()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        (entries[0].state, entries[0].app_id.as_slice(), entries[0].text.0.as_str()),
        (ChatEntryState::Queued, &b"q1"[..], "queued before the upgrade")
    );

    rounds(&[&alice, &bob], 4);
    let initiators = [(&alice, &bob), (&bob, &alice)]
        .iter()
        .filter(|(d, peer)| d.core.initiator_handshake(handle(peer)).unwrap().is_some())
        .count();
    assert_eq!(initiators, 1, "one session, started by one device");
    let texts = alice.net.chat_entries(bob.pk.clone()).unwrap();
    assert_eq!(texts.len(), 1);
    assert_eq!(texts[0].text.0, "queued before the upgrade");
    let outgoing = bob.net.chat_entries(alice.pk.clone()).unwrap();
    assert_eq!(
        (outgoing[0].state, outgoing[0].app_id.as_slice()),
        (ChatEntryState::Delivered, &b"q1"[..])
    );
    relay.stop();
}

/// T2: the old authenticated session is retired too; the history stays
/// (the acknowledged message's seen record, the text still in Bob's inbox),
/// and once the new session exists the conversation continues both ways,
/// with the pending text shown once.
#[test]
fn t2_the_switch_keeps_the_history_and_a_new_session_continues() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let dir = tempdir().unwrap().keep();
    let raw = |who: &str, byte: u8| {
        let path = dir.join(format!("t2-{who}.db"));
        std::fs::write(&path, fixture(&format!("t2-{who}.db"))).unwrap();
        let store = EncryptedStore::open(&path, [byte; 32]).unwrap();
        let mut out = BTreeMap::new();
        for ns in ["inbox:", "seen:", "chat-o:", "chat-i:", "contact:"] {
            for key in store.list_keys_with_prefix(ns).unwrap() {
                out.insert(key.clone(), store.get(&key).unwrap());
            }
        }
        drop(store);
        (path, out)
    };
    let (alice_path, _) = raw("alice", 1);
    let (bob_path, bob_before) = raw("bob", 2);
    assert!(bob_before.keys().any(|k| k.starts_with("seen:")), "acknowledged history");
    assert!(bob_before.keys().any(|k| k.starts_with("inbox:")), "pending text");
    let alice = Device::reopen(alice_path.to_str().unwrap(), 1, &addr);
    let bob = Device::reopen(bob_path.to_str().unwrap(), 2, &addr);
    assert_eq!(kept(&bob.core), bob_before, "kept as it was");
    assert!(!holds_a_session_record(&bob.core));

    // The rounds start a session, and the first round with it takes the
    // pending text into Bob's history.
    rounds(&[&alice, &bob], 4);
    let received = |d: &Device, from: &Device| -> Vec<String> {
        d.net
            .chat_entries(from.pk.clone())
            .unwrap()
            .into_iter()
            .filter(|e| !e.outgoing)
            .map(|e| e.text.0.trim_end_matches(std::str::from_utf8(CANARY).unwrap()).to_string())
            .collect()
    };
    assert_eq!(received(&bob, &alice), ["pending before the upgrade"]);
    alice.send(&bob, "t2", "after the upgrade");
    bob.send(&alice, "r2", "reply after the upgrade");
    settle(&[&alice, &bob]);
    assert_eq!(bob.texts(&alice), ["after the upgrade"]);
    assert_eq!(alice.texts(&bob), ["reply after the upgrade"]);
    assert_eq!(received(&bob, &alice), ["pending before the upgrade", "after the upgrade"]);
    let now = kept(&bob.core);
    for (k, v) in bob_before.iter().filter(|(k, _)| k.starts_with("seen:")) {
        assert_eq!(now.get(k), Some(v), "{k}");
    }
    relay.stop();
}
