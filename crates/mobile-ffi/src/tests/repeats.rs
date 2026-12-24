//! What messages that arrive again cost their recipient (tracker R-37):
//! one receipt for all of a round's, and answers ever further apart while
//! the contact sends nothing new, for receipts and for GONE messages alike
//! (`docs/NET-MESSAGING.md` section 5).

use super::net_harness::*;
use crate::network::wire::Envelope;
use crate::network::{SyncReport, ANSWER_CAP_MINUTES};

/// The minute the recipient's clock starts at.
const M: u64 = 1_000;

/// The minutes after the first answer at which one goes when a message
/// arrives again every minute: waits of 1, 2, 4, 8, 16 and 32 minutes, then
/// of 60.
const ANSWERED_AT: [u64; 8] = [0, 1, 3, 7, 15, 31, 63, 123];

fn sync(d: &Device) -> SyncReport {
    let r = d.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    r
}

/// How many `sendid:` records `d` holds: one per message it ever committed.
fn send_ids(d: &Device) -> usize {
    d.core.store.lock().unwrap().list_keys_with_prefix("sendid:").unwrap().len()
}

/// How many receipts for messages that arrived again `d` ever committed: a
/// receipt's client id with a round is 41 bytes, `b'r'` first.
fn receipts_again(d: &Device) -> usize {
    let store = d.core.store.lock().unwrap();
    let keys = store.list_keys_with_prefix("sendid:").unwrap();
    let ids = keys.iter().map(|k| k.rsplit('/').next().unwrap());
    ids.filter(|id| id.len() == 2 * 41 && id.starts_with("72")).count()
}

/// Alice's envelope of her pending text `app_id`, as it goes to the relay.
fn envelope(alice: &Device, bob: &Device, app_id: &str) -> Vec<u8> {
    Envelope::Message {
        sender: alice.core.our_identity_pk().unwrap(),
        wire: pending_text_wire(alice, bob, app_id).expect("pending"),
    }
    .encode()
}

/// Alice and Bob, settled, Bob's clock at [`M`], and the envelope of a text
/// of Alice's that Bob has read and receipted.
fn delivered(addr: &str) -> (Device, Device, Vec<u8>) {
    let (alice, bob) = connected(addr);
    bob.net.set_minute(Some(M));
    alice.send(&bob, "t1", "hello");
    let env = envelope(&alice, &bob, "t1");
    settle(&[&alice, &bob]);
    assert_eq!(alice.undelivered(&bob), 0);
    (alice, bob, env)
}

/// The relay loses the receipts of 300 texts. Alice sends the texts again;
/// Bob answers the round with one receipt for 256 of them, which delivers
/// them, and a minute later with one for the other 44.
#[test]
fn one_receipt_answers_all_messages_that_arrived_again() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    // Alice accepted the session, so she offers no new keys (version 3) and
    // only her texts count here.
    let (bob, alice) = connected(&addr);
    settle(&[&alice, &bob]);
    bob.net.set_minute(Some(M));
    for i in 0..300 {
        alice.send(&bob, &format!("t{i}"), "x");
    }
    sync(&alice);
    assert_eq!(sync(&bob).accepted, 300);
    let key: [u8; 32] = alice.pk.as_slice().try_into().unwrap();
    let mut conn = relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2)).unwrap();
    let lost: Vec<u64> = relay.stored(&key).into_iter().map(|(seq, _)| seq).collect();
    assert!(lost.len() >= 300, "the receipts");
    conn.delete(key, lost).unwrap();
    assert_eq!(alice.undelivered(&bob), 300);

    for (minute, left) in [(M, 44), (M, 44), (M + 1, 0)] {
        bob.net.set_minute(Some(minute));
        sync(&alice);
        sync(&bob);
        sync(&alice);
        assert_eq!(alice.undelivered(&bob), left, "minute {minute}");
    }
    assert_eq!(receipts_again(&bob), 2, "two receipts in all");
    assert_eq!(bob.texts(&alice).len(), 300, "each text once");
    relay.stop();
}

/// A text that arrives again every minute is answered at [`ANSWERED_AT`]
/// only: what the repeats cost Bob grows with the logarithm of the time,
/// and then by one receipt an hour.
#[test]
fn receipts_for_a_message_that_keeps_arriving_come_ever_further_apart() {
    assert_eq!(ANSWER_CAP_MINUTES, 60);
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (_alice, bob, env) = delivered(&addr);
    let before = send_ids(&bob);
    let mut answered = Vec::new();
    for after in 0..=ANSWERED_AT[7] {
        bob.net.set_minute(Some(M + after));
        inject(&addr, &bob, env.clone());
        let r = sync(&bob);
        assert_eq!((r.duplicates, r.accepted), (1, 0));
        if r.published > 0 {
            assert_eq!(r.published, 1);
            answered.push(after);
        }
    }
    assert_eq!(answered, ANSWERED_AT);
    assert_eq!(send_ids(&bob) - before, ANSWERED_AT.len());
    relay.stop();
}

/// The same for GONE messages: each minute another message of a chain Bob's
/// session does not know arrives twice, as whoever writes his mailbox can
/// make one.
#[test]
fn gone_messages_come_ever_further_apart() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, _) = delivered(&addr);
    let before = send_ids(&bob);
    let mut answered = Vec::new();
    for after in 0..=ANSWERED_AT[7] {
        bob.net.set_minute(Some(M + after));
        let header = core_crypto::ratchet::Header { dh: [7; 32], pn: 0, n: after as u32 };
        let env = Envelope::Message {
            sender: alice.core.our_identity_pk().unwrap(),
            wire: [&header.to_bytes()[..], &[0u8; FORGED_BODY][..]].concat(),
        }
        .encode();
        inject(&addr, &bob, env.clone());
        assert_eq!(sync(&bob).published, 0, "noted at its first arrival");
        inject(&addr, &bob, env);
        if sync(&bob).published > 0 {
            answered.push(after);
        }
    }
    assert_eq!(answered, ANSWERED_AT);
    assert_eq!(send_ids(&bob) - before, ANSWERED_AT.len());
    relay.stop();
}

/// A new message of the contact starts the waits again at one minute: a
/// contact that is there is answered soon, and not at once.
#[test]
fn a_new_message_starts_the_waits_again_at_a_minute() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, env) = delivered(&addr);
    let repeat = |minute: u64| {
        bob.net.set_minute(Some(minute));
        inject(&addr, &bob, env.clone());
        sync(&bob).published
    };
    // Three answers: the next is due four minutes after the last.
    assert_eq!([0, 1, 3].map(|after| repeat(M + after)), [1, 1, 1]);
    assert_eq!(repeat(M + 4), 0);
    alice.send(&bob, "t2", "new");
    settle(&[&alice, &bob]);
    assert_eq!(repeat(M + 3), 0, "not within the minute of the last one");
    assert_eq!(repeat(M + 4), 1, "one minute after it");
    assert_eq!(repeat(M + 5), 0, "then two");
    assert_eq!(repeat(M + 6), 1);
    relay.stop();
}

/// The waits belong to the session: they go when it is given up, so the
/// first repeat of the next session is answered at once.
#[test]
fn the_waits_go_with_the_session() {
    use super::restart::{key, meet, rounds, say};
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    meet(&alice, &bob);
    rounds(&[&alice, &bob], 1);
    let sent_again = |id: &str| {
        say(&alice, &bob, id, "hello");
        rounds(&[&alice], 1);
        let copies: Vec<Vec<u8>> = relay.stored(&key(&bob)).into_iter().map(|(_, e)| e).collect();
        rounds(&[&bob, &alice, &bob, &alice, &bob], 1);
        let before = send_ids(&bob);
        for env in copies.into_iter().filter(|e| matches!(Envelope::decode(e), Some(Envelope::Message { .. }))) {
            inject(&addr, &bob, env);
        }
        let r = sync(&bob);
        assert!(r.duplicates >= 1, "{r:?}");
        send_ids(&bob) - before
    };
    bob.net.set_minute(Some(M));
    assert_eq!(sent_again("a1"), 1, "answered");
    assert_eq!(sent_again("a2"), 0, "within the minute");
    alice.net.reset_session(bob.pk.clone()).unwrap();
    rounds(&[&alice, &bob], 3);
    assert_eq!(sent_again("a3"), 1, "another session: answered at once");
    relay.stop();
}
