//! Writes the databases in this directory. It is NOT part of this build:
//! `generate.sh` copies it into a copy of commit 287eebe (the last build
//! of version 2 of the first contact) as `src/tests/v2_fixture_gen.rs` and
//! runs it there, so every record in the output was written by that
//! build's own code. Only that build's API is used, with one exception
//! named where it happens: the flags and the note of one contact's chat
//! record are set by hand, because no single run sets every flag.
//!
//! Master keys are the test harness's `[byte; 32]`: Alice is device 1, Bob
//! device 2. The two "waiting" stores are the version-1 fixtures
//! `v1-6fd7e5c/queued-*.db` (master keys 1 and 2) after that build's own
//! switch to version 2.

use super::net_harness::*;
use super::*;
use crate::network::wire::Envelope;
use core_crypto::ratchet::{Header, MAX_SKIP};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn out_dir() -> Option<PathBuf> {
    std::env::var("ARCIUM_V2_FIXTURE_OUT").ok().map(PathBuf::from)
}

/// Closes the device's database and copies the file to `out/name`.
fn save(dev: Device, out: &Path, name: &str) {
    let path = dev.path.clone();
    drop(dev);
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

fn has(dev: &Device, key: &str) -> bool {
    dev.core.store.lock().unwrap().get(key).is_ok()
}

/// A message envelope "from" `from` whose ratchet header is `header` and
/// whose ciphertext is 40 zero bytes: it authenticates under nothing.
fn forged(from: &Device, header: Header) -> Vec<u8> {
    Envelope::Message {
        sender: from.pk.as_slice().try_into().unwrap(),
        wire: [&header.to_bytes()[..], &[0u8; 40][..]].concat(),
    }
    .encode()
}

/// Every kind of record a version-2 store holds, in Alice's database:
/// - Bob: a session Bob started and Alice accepted (her responder session
///   and its accepted-handshake record), history both ways, a text sent
///   with `send_text` (its claim), a cancelled text, a text from Bob still
///   in her inbox (not taken into the history), a text of hers committed
///   and published that Bob never fetched, and a far-skip wait;
/// - Carol: Alice's own unconfirmed session (her stored handshake), with
///   Carol's handshake recorded beside it, whose first message
///   authenticated there: a conflict;
/// - Dave: Dave's handshake recorded as provisional, with first messages
///   that did not authenticate: a count of failed first messages that
///   reached its bound, and the early rotation it caused;
/// - Eve: pinned with another signing key, so her bundle does not match
///   (identity mismatch) and Alice's text to her stays queued; then every
///   flag bit and a note set by hand;
/// - the prekey record with a previous pair, the option-B mark and the
///   marker of the switch to version 2.
///
/// And Bob's database: his initiator session with Alice, confirmed, and a
/// text of his committed and never published.
#[test]
#[ignore = "fixture generator; run by fixtures/v2-287eebe/generate.sh"]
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

    // Dave's handshake, recorded as provisional; then first messages
    // "from" Dave that do not authenticate under it, up to the bound, and
    // the early rotation of the pair they wore out. First of all: the
    // early rotation keeps no previous pair and makes every bundle
    // fetched before it stale.
    dave.net.start_session(alice.pk.clone()).unwrap();
    let hs = dave.core.initiator_handshake(handle(&alice)).unwrap().unwrap();
    alice.core.establish_session_responder(handle(&dave), hs).unwrap();
    for i in 0..crate::failed_first::FAILED_FIRST_BOUND {
        let mut dh = [9u8; 32];
        dh[0] = i as u8;
        inject(&addr, &alice, forged(&dave, Header { dh, pn: 0, n: 0 }));
    }
    alice.sync();
    assert!(has(&alice, &crate::failed_first::failed_first_key(dave.pk.as_slice().try_into().unwrap())));
    alice.sync();
    assert!(has(&alice, crate::failed_first::EARLY_ROTATION_KEY));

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
    inject(&addr, &alice, forged(&bob, far));
    alice.sync();
    assert!(has(&alice, &crate::network::far_wait_key(handle(&bob))));

    // A text of Bob's, committed and never published.
    bob.net.chat_send(alice.pk.clone(), b"b3".to_vec(), "pending from bob".into()).unwrap();
    assert!(!bob.net.undelivered(alice.pk.clone()).unwrap().is_empty());

    // A previous pair: the round's maintenance, a period on.
    let t = now();
    alice.core.maintain_prekeys(t).unwrap();
    let current = |c: &ArciumCore| {
        let record = unpack_prekeys(&c.store.lock().unwrap().get(PREKEYS_KEY).unwrap()).unwrap();
        (record.current.id(), record.prev.is_some())
    };
    alice.core.note_prekeys_published(&current(&alice.core).0, t).unwrap();
    alice.core.maintain_prekeys(t + SIGNED_PREKEY_PERIOD_SECS).unwrap();
    assert!(current(&alice.core).1, "a previous pair is held");
    assert!(has(&alice, PREKEY_RENEWED_KEY));
    assert!(has(&alice, crate::switch::SWITCH_MARKER_KEY));

    // By hand: every flag bit of Eve's chat record, and a note.
    {
        let store = alice.core.store.lock().unwrap();
        let key = format!("chat-meta:v1/{}", hex(&eve.pk));
        let mut meta = store.get(&key).unwrap();
        meta[17] = 0xff;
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

/// The two devices of the version-1 fixture `queued-*.db` (contacts of each
/// other, each with a text queued for the other) after this build's switch
/// to version 2, before any session exists: the device with the greater
/// identity key published its version-2 bundle and nothing else; the one
/// with the smaller key, which waits for it, made a round, saw that bundle
/// and recorded the sighting. Saved as `waiting-greater.db` and
/// `waiting-smaller.db`, each with the master key of the store it came
/// from (1 for Alice's, 2 for Bob's; the test reads which is which from the
/// identity keys).
#[test]
#[ignore = "fixture generator; run by fixtures/v2-287eebe/generate.sh"]
fn generate_waiting_after_the_switch() {
    let Some(out) = out_dir() else { return };
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let v1 = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/v1-6fd7e5c");
    let open = |name: &str, byte: u8| {
        let path = tempdir().unwrap().keep().join("db");
        std::fs::copy(format!("{v1}/{name}"), &path).unwrap();
        Device::reopen(path.to_str().unwrap(), byte, &addr)
    };
    let alice = open("queued-alice.db", 1);
    let bob = open("queued-bob.db", 2);
    let (greater, smaller) = if alice.pk > bob.pk { (alice, bob) } else { (bob, alice) };
    greater.net.publish_prekeys().unwrap();
    smaller.net.sync_conversations();
    let peer: [u8; 32] = greater.pk.as_slice().try_into().unwrap();
    assert!(has(&smaller, &crate::network::chat::switch_seen_key(&peer)));
    for (d, peer) in [(&greater, &smaller), (&smaller, &greater)] {
        assert!(!d.core.has_session(handle(peer)).unwrap());
    }
    save(greater, &out, "waiting-greater.db");
    save(smaller, &out, "waiting-smaller.db");
}
