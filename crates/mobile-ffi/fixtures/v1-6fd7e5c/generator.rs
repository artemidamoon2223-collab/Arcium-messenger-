//! Writes the databases in this directory. It is NOT part of this build:
//! `generate.sh` copies it into a copy of commit 6fd7e5c (the last build
//! of version 1 of the first contact) as `src/tests/v1_fixture_gen.rs` and
//! runs it there, so every record in the output was written by that
//! build's own code. Only that build's API is used, with one exception
//! named where it happens: the flags and the note of one contact's chat
//! record are set by hand, because no single run sets every flag (the
//! conflict bit of builds before option A no version-1 build sets at all).
//!
//! Master keys are the test harness's `[byte; 32]`: Alice is device 1, Bob
//! device 2 (in both cases).

use super::net_harness::*;
use super::*;
use crate::network::wire::Envelope;
use core_crypto::ratchet::{Header, MAX_SKIP};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn out_dir() -> Option<PathBuf> {
    std::env::var("ARCIUM_V1_FIXTURE_OUT").ok().map(PathBuf::from)
}

/// Closes the device's database and copies the file to `out/name`.
fn save(dev: Device, out: &Path, name: &str) {
    let path = dev.path.clone();
    drop(dev);
    let dir = Path::new(&path).parent().unwrap();
    for entry in std::fs::read_dir(dir).unwrap() {
        let file = entry.unwrap().file_name();
        assert_eq!(file, "db", "only the database file may remain: {file:?}");
    }
    std::fs::copy(&path, out.join(name)).unwrap();
}

fn handle(dev: &Device) -> u64 {
    local_session_handle(dev.pk.clone()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn named(a: &Device, b: &Device, name: &str) {
    a.net.add_named_contact(b.core.contact_card().unwrap(), name.into()).unwrap();
}

fn rounds(devices: &[&Device], n: usize) {
    for _ in 0..n {
        for d in devices {
            d.net.sync_conversations();
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Every kind of record a version-1 store holds, in Alice's database:
/// - Bob: a session Bob started and Alice accepted (her responder session
///   and its accepted-handshake record), history both ways, a text sent
///   with `send_text` (its claim), a cancelled text, a text from Bob still
///   in her inbox (not taken into the history), a text of hers committed
///   and published that Bob never fetched, and a far-skip wait;
/// - Carol: Alice's own unconfirmed session (her stored handshake), with
///   Carol's handshake recorded beside it, whose first message
///   authenticated there: a conflict;
/// - Dave: Dave's handshake recorded as provisional, with no first message;
/// - Eve: pinned with another signing key, so her bundle does not match
///   (identity mismatch) and Alice's text to her stays queued; then every
///   flag bit and a note set by hand;
/// - the prekey record with a previous signed prekey, and the option-B mark.
///
/// And Bob's database: his initiator session with Alice, confirmed, and a
/// text of his committed and never published.
#[test]
#[ignore = "fixture generator; run by fixtures/v1-6fd7e5c/generate.sh"]
fn generate_every_record() {
    let Some(out) = out_dir() else { return };
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let alice = Device::new(&addr, 1);
    let bob = Device::new(&addr, 2);
    let carol = Device::new(&addr, 3);
    let dave = Device::new(&addr, 4);
    let eve = Device::new(&addr, 5);
    let mallory = Device::new(&addr, 6);
    named(&alice, &bob, "Bob");
    named(&bob, &alice, "Alice");
    named(&alice, &carol, "Carol");
    named(&carol, &alice, "Alice");
    named(&alice, &dave, "Dave");
    named(&dave, &alice, "Alice");
    for d in [&alice, &bob, &carol, &eve] {
        d.net.publish_prekeys().unwrap();
    }

    // Bob starts; both write; everything is delivered.
    bob.net.chat_send(alice.pk.clone(), b"b1".to_vec(), "hello alice".into()).unwrap();
    rounds(&[&bob, &alice], 4);
    alice.net.chat_send(bob.pk.clone(), b"a1".to_vec(), "hello bob".into()).unwrap();
    rounds(&[&alice, &bob], 4);
    alice.net.send_text(bob.pk.clone(), b"raw1".to_vec(), b"sent raw".to_vec()).unwrap();
    rounds(&[&alice, &bob], 4);
    assert!(bob.core.has_session(handle(&alice)).unwrap());
    assert_eq!(alice.net.chat_entries(bob.pk.clone()).unwrap().len(), 2);
    // A text cancelled before it was sent.
    alice.net.chat_send(bob.pk.clone(), b"a-cancel".to_vec(), "never mind".into()).unwrap();
    alice.net.cancel_text(bob.pk.clone(), b"a-cancel".to_vec()).unwrap();

    // Eve, pinned with Mallory's signing key: her bundle does not match.
    let mut card = eve.core.contact_card().unwrap();
    card[33..65].copy_from_slice(&mallory.core.contact_card().unwrap()[33..65]);
    alice.net.add_named_contact(card, "Eve".into()).unwrap();
    alice.net.chat_send(eve.pk.clone(), b"e1".to_vec(), "to eve".into()).unwrap();
    alice.net.sync_conversations();
    let eve_conversation = alice.net.conversation(eve.pk.clone()).unwrap();
    assert!(eve_conversation.identity_mismatch);

    // Carol: Alice starts, then Carol starts too, and Carol's first message
    // authenticates beside Alice's unconfirmed session.
    alice.net.chat_send(carol.pk.clone(), b"c1".to_vec(), "to carol".into()).unwrap();
    alice.net.sync_conversations();
    assert!(alice.core.initiator_handshake(handle(&carol)).unwrap().is_some());
    carol.net.start_session(alice.pk.clone()).unwrap();
    carol.sync();
    alice.sync();
    assert!(matches!(
        alice.net.conversation(carol.pk.clone()).unwrap().session,
        crate::network::chat::ChatSessionState::Conflict { .. }
    ));

    // A text from Bob, published; then a text of Alice's, committed; then
    // Alice's round publishes hers (Bob never fetches it) and accepts Bob's,
    // which no conversation call takes into her history: it stays in her
    // inbox. (A conversation call after it would move it to the history.)
    bob.net.chat_send(alice.pk.clone(), b"b2".to_vec(), "unread by the app".into()).unwrap();
    bob.sync();
    alice.net.chat_send(bob.pk.clone(), b"a2".to_vec(), "pending from alice".into()).unwrap();
    alice.sync();
    assert_eq!(alice.net.received_texts(bob.pk.clone()).unwrap().len(), 1);
    assert_eq!(alice.net.undelivered(bob.pk.clone()).unwrap().len(), 1);

    // A far message "from" Bob: Alice notes the wait (R-14). After the
    // texts above: a message accepted on the session deletes the wait.
    let far = Header {
        dh: [7; 32],
        pn: 0,
        n: MAX_SKIP + 10,
    };
    let env = Envelope::Message {
        sender: bob.pk.as_slice().try_into().unwrap(),
        wire: [&far.to_bytes()[..], &[0u8; 40][..]].concat(),
    }
    .encode();
    inject(&addr, &alice, env);
    alice.sync();
    assert!(alice
        .core
        .store
        .lock()
        .unwrap()
        .get(&crate::network::far_wait_key(handle(&bob)))
        .is_ok());

    // Dave's handshake, recorded as provisional; no message follows.
    dave.net.start_session(alice.pk.clone()).unwrap();
    let hs = dave.core.initiator_handshake(handle(&alice)).unwrap().unwrap();
    alice.core.establish_session_responder(handle(&dave), hs).unwrap();

    // A text of Bob's, committed and never published.
    bob.net.chat_send(alice.pk.clone(), b"b3".to_vec(), "pending from bob".into()).unwrap();
    assert!(!bob.net.undelivered(alice.pk.clone()).unwrap().is_empty());

    // A previous signed prekey: the round's maintenance, a period on.
    let t = now();
    alice.core.maintain_prekeys(t).unwrap();
    let current = |c: &ArciumCore| {
        let record = unpack_prekeys(&c.store.lock().unwrap().get(PREKEYS_KEY).unwrap()).unwrap();
        (spk_id(record.signed_prekey_pk().as_bytes()), record.prev.is_some())
    };
    alice.core.note_prekeys_published(&current(&alice.core).0, t).unwrap();
    alice.core.maintain_prekeys(t + SIGNED_PREKEY_PERIOD_SECS).unwrap();
    assert!(current(&alice.core).1, "a previous signed prekey is held");
    assert!(alice.core.store.lock().unwrap().get(PREKEY_RENEWED_KEY).is_ok());

    // By hand: every flag bit of Eve's chat record, and a note.
    {
        let store = alice.core.store.lock().unwrap();
        let key = format!("chat-meta:v1/{}", hex(&eve.pk));
        let mut meta = store.get(&key).unwrap();
        meta[17] = 0x7f;
        let name_len = u16::from_be_bytes([meta[18], meta[19]]) as usize;
        meta.truncate(20 + name_len);
        let note = b"this contact uses a newer version of the app: update this app to write to them";
        meta.extend_from_slice(&(note.len() as u16).to_be_bytes());
        meta.extend_from_slice(note);
        store.put(&key, &meta).unwrap();
    }

    save(alice, &out, "every-alice.db");
    save(bob, &out, "every-bob.db");
}

/// Alice and Bob, contacts of each other with no session yet, each with a
/// text queued for the other: both would start a session at their next
/// round.
#[test]
#[ignore = "fixture generator; run by fixtures/v1-6fd7e5c/generate.sh"]
fn generate_queued_both_ways() {
    let Some(out) = out_dir() else { return };
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let alice = Device::new(&addr, 1);
    let bob = Device::new(&addr, 2);
    named(&alice, &bob, "Bob");
    named(&bob, &alice, "Alice");
    alice.net.chat_send(bob.pk.clone(), b"qa".to_vec(), "queued by alice".into()).unwrap();
    bob.net.chat_send(alice.pk.clone(), b"qb".to_vec(), "queued by bob".into()).unwrap();
    for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
        let entries = d.net.chat_entries(peer.pk.clone()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].state, crate::network::chat::ChatEntryState::Queued);
        assert!(!d.core.has_session(handle(peer)).unwrap());
    }
    save(alice, &out, "queued-alice.db");
    save(bob, &out, "queued-bob.db");
}
