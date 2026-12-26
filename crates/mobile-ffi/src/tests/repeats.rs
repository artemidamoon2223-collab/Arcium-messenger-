//! What messages that arrive again cost their recipient (tracker R-37):
//! one receipt for all of a round's, and answers ever further apart while
//! the contact sends nothing new, for receipts and for GONE messages alike
//! (`docs/NET-MESSAGING.md` section 5).

use super::net_harness::*;
use crate::network::wire::{client_id, Envelope, Payload};
use crate::network::{Answer, SyncReport, ANSWER_CAP_MINUTES, NOTED_PER_SESSION};
use crate::SendResult;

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

/// The relay loses the two receipts of 300 texts. Alice sends the texts again;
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
    assert_eq!(lost.len(), 3, "one receipt for 256 texts, one for 44, and Bob's rekey offer");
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
        let first = sync(&bob).published;
        if after == 0 {
            assert_eq!(first, 0, "not named at its first arrival");
        }
        inject(&addr, &bob, env);
        match first + sync(&bob).published {
            0 => {}
            n => {
                assert_eq!(n, 1, "minute {after}");
                answered.push(after);
            }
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
    assert_eq!(repeat(M + 3), 0);
    alice.send(&bob, "t2", "new");
    settle(&[&alice, &bob]);
    assert_eq!(receipts_again(&bob), 3, "not within the minute of the last one");
    assert_eq!(repeat(M + 4), 1, "one minute after it");
    assert_eq!(repeat(M + 5), 0, "then two");
    assert_eq!(repeat(M + 6), 1);
    relay.stop();
}

/// So does a new message read with a far skip, the first after a long gap.
/// Alice accepted the session, so no rekey offer of hers reads as something
/// new.
#[test]
fn a_message_read_with_a_far_skip_starts_the_waits_again_too() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (bob, alice) = connected(&addr);
    settle(&[&alice, &bob]);
    bob.net.set_minute(Some(M));
    bob.net.set_far_skip_wait(std::time::Duration::ZERO);
    alice.send(&bob, "t1", "hello");
    let env = envelope(&alice, &bob, "t1");
    settle(&[&alice, &bob]);
    let repeat = |minute: u64| {
        bob.net.set_minute(Some(minute));
        inject(&addr, &bob, env.clone());
        sync(&bob);
        receipts_again(&bob)
    };
    assert_eq!([0, 1, 3, 4].map(|after| repeat(M + after)), [1, 2, 3, 3]);
    bob.net.set_minute(Some(M + 3));
    super::far_skip::advance_sending_chain(&alice, &bob, 1_500);
    alice.send(&bob, "t2", "after the gap");
    settle(&[&alice, &bob]);
    assert_eq!(bob.texts(&alice).last().map(String::as_str), Some("after the gap"));
    assert_eq!(repeat(M + 4), 4, "one minute after the last answer");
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

/// A relay repeats an old text in each direction every minute. Each
/// device's receipts are new messages to the other, but no sign of a new
/// text: the waits go on growing on both, as with repeats one way.
#[test]
fn repeats_in_both_directions_do_not_shorten_each_others_waits() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, to_bob) = delivered(&addr);
    bob.send(&alice, "t2", "hello back");
    let to_alice = envelope(&bob, &alice, "t2");
    settle(&[&bob, &alice]);
    assert_eq!(receipts_again(&alice) + receipts_again(&bob), 0);
    for after in 0..=ANSWERED_AT[7] {
        for (d, env) in [(&bob, &to_bob), (&alice, &to_alice)] {
            d.net.set_minute(Some(M + after));
            inject(&addr, d, env.clone());
            sync(d);
        }
    }
    assert_eq!(receipts_again(&bob), ANSWERED_AT.len());
    assert_eq!(receipts_again(&alice), ANSWERED_AT.len());
    relay.stop();
}

/// Two messages whose repeats never arrive in the same round, one of them
/// always in the round that may answer: the other waits in the notes and is
/// named by the next answer all the same.
#[test]
fn a_message_that_arrives_between_two_answers_is_named_by_the_next() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, first) = delivered(&addr);
    let id = alice.send(&bob, "t2", "second");
    let second = envelope(&alice, &bob, "t2");
    // Its receipt is lost: Alice still waits for one.
    sync(&alice);
    sync(&bob);
    let key: [u8; 32] = alice.pk.as_slice().try_into().unwrap();
    let mut conn = relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2)).unwrap();
    conn.delete(key, relay.stored(&key).into_iter().map(|(seq, _)| seq).collect()).unwrap();
    let repeat = |minute: u64, env: &Vec<u8>| {
        bob.net.set_minute(Some(minute));
        inject(&addr, &bob, env.clone());
        sync(&bob).published
    };
    assert_eq!(repeat(M, &first), 1);
    assert_eq!(repeat(M, &second), 0, "within the minute");
    assert_eq!(bob.net.receipts_waiting(), (0, 1), "noted");
    assert_eq!(repeat(M + 1, &first), 1);
    assert_eq!(bob.net.receipts_waiting(), (0, 0), "both named");
    let pending = || alice.core.pending_outgoing(crate::local_session_handle(bob.pk.clone()).unwrap()).unwrap();
    assert!(pending().iter().any(|m| m.message_id == id));
    alice.net.sync();
    assert!(!pending().iter().any(|m| m.message_id == id), "the second one is receipted");
    // With nothing left to name, a round commits nothing.
    bob.net.set_minute(Some(M + 100));
    let before = receipts_again(&bob);
    sync(&bob);
    assert_eq!(receipts_again(&bob), before);
    relay.stop();
}

/// Rounds that fail after the read keep nothing of what they found, and
/// the notes of one session are bounded: the oldest [`NOTED_PER_SESSION`]
/// stay.
#[test]
fn notes_of_repeats_are_bounded() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, env) = delivered(&addr);
    let proxy = Proxy::start(&addr);
    let bob = bob.restart(&proxy.addr);
    inject(&addr, &bob, env);
    for round in 0..3 {
        proxy.arm(5, Cut::Request); // DELETE never arrives: the round fails.
        let r = bob.sync();
        assert!(!r.errors.is_empty() && proxy.fired(), "round {round}: {r:?}");
        assert_eq!(bob.net.receipts_waiting(), (0, 0), "round {round}");
    }
    assert_eq!(NOTED_PER_SESSION, 1024);
    let handle = crate::local_session_handle(alice.pk.clone()).unwrap();
    bob.net.set_minute(Some(M));
    let id = |n: u32| {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    };
    let note = |ids: std::ops::Range<u32>| {
        bob.net.note_repeats(handle, ids.map(id).collect());
        bob.net.commit_answers(Answer::Receipt, &mut SyncReport::default());
        bob.net.receipts_waiting().1
    };
    assert_eq!(note(0..1), 0, "answered at once");
    assert_eq!(note(1..1001), 1000);
    assert_eq!(note(1..1001), 1000, "each once");
    assert_eq!(note(1001..2001), 1024);
    bob.net.set_minute(Some(M + 1));
    assert_eq!(note(0..0), 1024 - 256, "the next answer names 256");
    bob.net.forget_forgotten_notes(handle);
    assert_eq!(bob.net.receipts_waiting(), (0, 0), "they go with the session");
    relay.stop();
}

/// A clock set back to before the last answer ends the wait: a wait is not
/// made longer by a change of the clock.
#[test]
fn a_clock_set_back_does_not_make_a_wait_longer() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (_alice, bob, env) = delivered(&addr);
    let repeat = |minute: u64| {
        bob.net.set_minute(Some(minute));
        inject(&addr, &bob, env.clone());
        sync(&bob).published
    };
    assert_eq!([0, 1, 3, 7].map(|after| repeat(M + after)), [1; 4]);
    assert_eq!(repeat(M + 8), 0);
    assert_eq!(repeat(M - 50), 1);
    assert_eq!(repeat(M - 49), 0, "and the waits go on from there");
    relay.stop();
}

/// An answer the clock makes the second under one id (set back to a minute
/// in which the same message was answered) commits nothing: it does not
/// count, the message stays noted, and the next minute answers it.
#[test]
fn an_answer_already_committed_in_that_minute_does_not_count() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (_alice, bob, env) = delivered(&addr);
    let round = |minute: u64, repeat: bool| {
        bob.net.set_minute(Some(minute));
        if repeat {
            inject(&addr, &bob, env.clone());
        }
        sync(&bob).published
    };
    assert_eq!([0, 1, 3, 7].map(|after| round(M + after, true)), [1; 4]);
    assert_eq!(round(M + 3, true), 0, "answered in that minute before");
    assert_eq!(bob.net.receipts_waiting(), (0, 1));
    assert_eq!(round(M + 4, false), 1, "the next minute");
    assert_eq!(bob.net.receipts_waiting(), (0, 0));
    relay.stop();
}

/// An answer whose commit fails does not count: it is reported, the message
/// stays noted, and the next round answers it, in the same minute.
#[test]
fn an_answer_that_failed_to_commit_goes_in_the_next_round() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, _) = delivered(&addr);
    let handle = crate::local_session_handle(alice.pk.clone()).unwrap();
    bob.net.note_repeats(handle, vec![[9; 32]]);
    let blocked = super::unresolved::block_commits(&bob);
    let mut report = SyncReport::default();
    bob.net.commit_answers(Answer::Receipt, &mut report);
    super::unresolved::release(blocked);
    assert_eq!(report.errors.len(), 1, "{report:?}");
    assert_eq!((bob.net.receipts_waiting(), receipts_again(&bob)), ((0, 1), 0));
    sync(&bob);
    assert_eq!((bob.net.receipts_waiting(), receipts_again(&bob)), ((0, 0), 1));
    relay.stop();
}

/// When the store cannot be read as a round's finds are noted, it is not
/// known which session they are of. Messages to receipt again are kept all
/// the same and answered later; one beyond recall is kept only beside
/// notes, which name the session, and is otherwise found again when the
/// contact sends it again.
#[test]
fn finds_of_a_round_whose_session_cannot_be_read() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, _) = delivered(&addr);
    let handle = crate::local_session_handle(alice.pk.clone()).unwrap();
    let waiting = |kind| bob.net.answers_noted(handle, kind);
    let commit = |kind, minute: u64| {
        bob.net.set_minute(Some(minute));
        let mut report = SyncReport::default();
        bob.net.commit_answers(kind, &mut report);
        report.errors.len()
    };
    let unreadable = |kind| {
        let blocked = super::unresolved::block_reads(&bob);
        let errors = commit(kind, M);
        super::unresolved::release(blocked);
        errors
    };
    bob.net.note_repeats(handle, vec![[1; 32], [2; 32]]);
    assert_eq!((unreadable(Answer::Receipt), waiting(Answer::Receipt)), (1, 2), "kept");
    assert_eq!((commit(Answer::Receipt, M), waiting(Answer::Receipt)), (0, 0));
    assert_eq!(receipts_again(&bob), 1, "one receipt for both");

    bob.net.note_gone(handle, vec![[3; 32]]);
    assert_eq!((unreadable(Answer::Gone), waiting(Answer::Gone)), (1, 0), "not kept alone");
    bob.net.note_gone(handle, vec![[3; 32]]);
    assert_eq!((commit(Answer::Gone, M), waiting(Answer::Gone)), (0, 0), "answered");
    bob.net.note_gone(handle, vec![[4; 32]]);
    assert_eq!((commit(Answer::Gone, M), waiting(Answer::Gone)), (0, 1), "within the wait");
    bob.net.note_gone(handle, vec![[5; 32]]);
    assert_eq!((unreadable(Answer::Gone), waiting(Answer::Gone)), (1, 2), "beside the other");
    assert_eq!((commit(Answer::Gone, M + 1), waiting(Answer::Gone)), (0, 0));
    relay.stop();
}

/// Finds noted while the session could not be read, under the session of
/// earlier notes, go with them: another process replaced the session, and a
/// GONE of theirs on the new one could give up a text that can still be
/// read.
#[test]
fn finds_of_an_unread_session_are_not_answered_on_the_next_one() {
    use super::restart::{handle, talking};
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking(&addr);
    let other = crate::network::NetworkMessenger::new(bob.core.clone(), addr.clone(), 0, 2000);
    let alices = handle(&alice);
    bob.net.set_minute(Some(M));
    let gone = |id: u8, blocked: bool| {
        bob.net.note_gone(alices, vec![[id; 32]]);
        let lock = blocked.then(|| super::unresolved::block_reads(&bob));
        let mut report = SyncReport::default();
        bob.net.commit_answers(Answer::Gone, &mut report);
        if let Some(lock) = lock {
            super::unresolved::release(lock);
        }
        assert_eq!(report.errors.is_empty(), !blocked, "{report:?}");
        bob.net.answers_noted(alices, Answer::Gone)
    };
    assert_eq!([gone(1, false), gone(2, false), gone(3, true)], [0, 1, 2]);
    alice.net.reset_session(bob.pk.clone()).unwrap();
    assert!(alice.net.sync_conversations().errors.is_empty());
    assert_eq!(other.sync_conversations().sessions_accepted, 1);
    bob.net.set_minute(Some(M + 100));
    let mut report = SyncReport::default();
    bob.net.commit_answers(Answer::Gone, &mut report);
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(bob.net.answers_noted(alices, Answer::Gone), 0, "dropped");
    let pending = bob.core.pending_outgoing(alices).unwrap();
    assert!(!pending.iter().any(|m| m.client_message_id.starts_with(b"g")), "and not named");
    relay.stop();
}

/// Another messenger on the same database gives the session up, or replaces
/// it by the contact's next one. What this one had noted belongs to the old
/// session: it is dropped, without an error, and never named on the new one,
/// where a GONE could give up a text that can still be read.
#[test]
fn notes_are_not_answered_on_another_session() {
    use super::restart::{handle, rounds, talking};
    let relay = start_relay();
    let addr = relay.addr().to_string();
    for replaced in [false, true] {
        let (alice, bob) = talking(&addr);
        let other = crate::network::NetworkMessenger::new(bob.core.clone(), addr.clone(), 0, 2000);
        let answers = |ids: Vec<[u8; 32]>, minute: u64| {
            bob.net.set_minute(Some(minute));
            bob.net.note_repeats(handle(&alice), ids);
            let mut report = SyncReport::default();
            bob.net.commit_answers(Answer::Receipt, &mut report);
            assert!(report.errors.is_empty(), "{report:?}");
            (bob.net.receipts_waiting().1, receipts_again(&bob))
        };
        assert_eq!(answers(vec![[1; 32]], M), (0, 1));
        assert_eq!(answers(vec![[2; 32]], M), (1, 1), "noted");
        if replaced {
            alice.net.reset_session(bob.pk.clone()).unwrap();
            rounds(&[&alice], 1);
            let r = other.sync_conversations();
            assert_eq!(r.sessions_accepted, 1, "{r:?}");
        } else {
            other.reset_session(alice.pk.clone()).unwrap();
        }
        assert_eq!(answers(vec![], M + 100), (0, 1), "replaced: {replaced}");
        if replaced {
            // Set back to within the old session's wait, had it stayed.
            assert_eq!(answers(vec![[2; 32]], M), (0, 2), "the waits went too");
        }
        drop((alice, bob));
    }
    relay.stop();
}

/// A GONE given up with its session before the relay took it does not keep
/// the same message from being named on the next one.
#[test]
fn a_gone_given_up_with_its_session_does_not_stop_the_next() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, _) = delivered(&addr);
    let handle = crate::local_session_handle(alice.pk.clone()).unwrap();
    let ids = [[7u8; 32]];
    let payload = Payload::Gone(ids.to_vec()).encode().unwrap();
    let Ok(SendResult::Sent { message }) = bob.core.send_committed(handle, &client_id::gone(&ids, 0), &payload) else {
        panic!("the first GONE");
    };
    bob.core.abandon_outgoing(handle, message.message_id).unwrap();
    bob.net.note_gone(handle, ids.to_vec());
    let mut report = SyncReport::default();
    bob.net.commit_answers(Answer::Gone, &mut report);
    assert!(report.errors.is_empty(), "{report:?}");
    let pending = bob.core.pending_outgoing(handle).unwrap();
    assert!(pending.iter().any(|m| m.client_message_id == client_id::gone(&ids, M + 1)), "named");
    relay.stop();
}

/// The client id of a receipt committed again, byte for byte: for one
/// message as before, for several over the SHA-256 of their ids.
#[test]
fn the_client_ids_of_receipts_committed_again() {
    use sha2::{Digest, Sha256};
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let round = 7u64.to_be_bytes();
    assert_eq!(client_id::receipts(&[a], 7), [&b"r"[..], &a, &round].concat());
    let both: [u8; 32] = Sha256::digest([a, b].concat()).into();
    assert_eq!(client_id::receipts(&[a, b], 7), [&b"r"[..], &both, &round].concat());
}
