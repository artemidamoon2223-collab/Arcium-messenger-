//! DRAFT, NOT PART OF THE BUILD: not registered in `tests/mod.rs`, never
//! compiled or run. To finish: add `mod rekey;` there, make
//! `NetworkMessenger::rekey_pass` `pub(crate)`, add `pq_epoch` to
//! `core_protocol::messaging::RekeyStatus`, then compile, run and fix.
//!
//! The post-quantum rekey of version 3 through the network layer
//! (`network/rekey.rs`; docs/PQ-REKEY-V3-DESIGN.md, sections 4.3, 8.3 and
//! 8.5), on two devices and a relay: the carriers, the schedule, and the
//! note of a rekey that does not happen. The ratchet's own rules are tested
//! in `core-crypto` (`ratchet/rekey_tests.rs`) and the durable layer's in
//! `core-protocol` (`messaging/tests/rekey.rs`).

use super::net_harness::*;
use super::restart::{handle, key, meet, round, rounds, say, session};
use super::*;
use crate::network::chat::{ChatSessionState, NOTE_REKEY_OVERDUE};
use crate::network::wire::{client_id, Envelope, Payload};
use core_protocol::messaging::RekeyStatus;
use relay::server::RelayHandle;

/// The reading of both clocks when a session of these tests is made.
const T0: u64 = 1_800_000_000;
const DAY: u64 = 24 * 60 * 60;
const WEEK: u64 = 7 * DAY;

/// Alice and Bob, contacts of each other, both clocks at `T0`, with a
/// session Alice started (so she offers) and Bob accepted, and one round
/// trip done: Alice has sent one message, her OPEN.
fn pair(addr: &str) -> (Device, Device) {
    let (alice, bob) = (Device::new(addr, 1), Device::new(addr, 2));
    for d in [&alice, &bob] {
        d.net.set_now(Some(T0));
    }
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    settle(&[&alice, &bob]);
    (alice, bob)
}

fn status(d: &Device, peer: &Device, now: u64) -> RekeyStatus {
    d.core.rekey_status(handle(peer), now).unwrap()
}

/// The message ids of the carriers pending in `d`'s outbox for `peer`:
/// (offers, answers).
fn carriers(d: &Device, peer: &Device) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let pending = d.core.pending_outgoing_all(handle(peer)).unwrap();
    let of = |prefix: &[u8]| -> Vec<Vec<u8>> {
        pending
            .iter()
            .filter(|m| m.client_message_id.starts_with(prefix))
            .map(|m| m.message_id.clone())
            .collect()
    };
    (of(client_id::OFFER_CARRIER), of(client_id::ANSWER_CARRIER))
}

/// The sizes of the message envelopes in `to`'s mailbox, sorted.
fn message_sizes(relay: &RelayHandle, to: &Device) -> Vec<usize> {
    let mut sizes: Vec<usize> = relay
        .stored(&key(to))
        .into_iter()
        .filter(|(_, e)| matches!(Envelope::decode(e), Some(Envelope::Message { .. })))
        .map(|(_, e)| e.len())
        .collect();
    sizes.sort_unstable();
    sizes
}

/// Deletes from `of`'s mailbox every envelope whose length `which` takes,
/// as a relay that loses them; how many.
fn lose(addr: &str, relay: &RelayHandle, of: &Device, which: impl Fn(usize) -> bool) -> usize {
    let seqs: Vec<u64> = relay
        .stored(&key(of))
        .into_iter()
        .filter(|(_, e)| which(e.len()))
        .map(|(seq, _)| seq)
        .collect();
    if !seqs.is_empty() {
        relay::client::Connection::connect(addr, std::time::Duration::from_secs(2))
            .unwrap()
            .delete(key(of), seqs.clone())
            .unwrap();
    }
    seqs.len()
}

/// A text each way and the rounds that deliver them: what completes a
/// switch once the answer was accepted (the responder's message makes the
/// initiator's root step, and the initiator's next message shows it).
fn a_text_each_way(alice: &Device, bob: &Device, tag: &str) {
    bob.send(alice, &format!("b-{tag}"), "from bob");
    settle(&[bob, alice]);
    alice.send(bob, &format!("a-{tag}"), "from alice");
    settle(&[alice, bob]);
}

/// Rounds alone run a rekey. Nothing is due on a new session. Seven days
/// on by the initiator's clock, its round commits an offer and sends it in
/// a carrier of 2048 bytes; the responder's round answers with a receipt
/// (256) and a carrier of its own (2048); the initiator's next round takes
/// the answer and its offer carrier is gone. A text each way then makes the
/// switch: both sides are at epoch 1, the answer carrier is gone, and
/// nothing is due. A second rekey runs the same way, to epoch 2. An offer
/// that arrives again is a duplicate: no second answer.
#[test]
fn an_offer_an_answer_and_the_switch_run_by_rounds_alone() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    assert_eq!(status(&alice, &bob, T0).protocol_version, 3);
    assert!(!status(&alice, &bob, T0).offer_due);
    assert_eq!(carriers(&alice, &bob), (vec![], vec![]));
    assert_eq!(carriers(&bob, &alice), (vec![], vec![]));

    let mut now = T0;
    for epoch in 1..=2u32 {
        // One second short of seven days: nothing.
        now += WEEK;
        alice.net.set_now(Some(now - 1));
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(carriers(&alice, &bob).0.len(), 0, "epoch {epoch}: not yet due");
        assert!(message_sizes(&relay, &bob).is_empty());

        alice.net.set_now(Some(now));
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(carriers(&alice, &bob).0.len(), 1, "epoch {epoch}: the offer is committed");
        assert!(status(&alice, &bob, now).offer_outstanding);
        assert_eq!(message_sizes(&relay, &bob), [2048], "and sent in the same round");
        let offer = relay.stored(&key(&bob)).pop().unwrap().1;

        let r = bob.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!((r.accepted, r.duplicates), (1, 0));
        assert_eq!(carriers(&bob, &alice).1.len(), 1, "the answer is committed");
        assert!(status(&bob, &alice, now).pending_secret_held);
        assert!(!status(&bob, &alice, now).answer_owed);
        assert_eq!(message_sizes(&relay, &alice), [256, 2048], "a receipt and the answer");

        // The offer again, as a relay that repeats it: a duplicate, and no
        // second answer.
        let answer = carriers(&bob, &alice).1;
        inject(&addr, &bob, offer);
        let r = bob.sync();
        assert_eq!((r.accepted, r.duplicates), (0, 1), "{r:?}");
        assert_eq!(carriers(&bob, &alice).1, answer);

        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(carriers(&alice, &bob).0.len(), 0, "the offer carrier is gone");
        assert!(!status(&alice, &bob, now).offer_outstanding, "the answer was accepted");
        assert_eq!(status(&alice, &bob, now).pq_epoch, epoch - 1, "not yet switched");

        a_text_each_way(&alice, &bob, &epoch.to_string());
        for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
            let s = status(d, peer, now);
            assert_eq!(s.pq_epoch, epoch, "both switched");
            assert!(!s.offer_due && !s.offer_outstanding && !s.answer_owed && !s.pending_secret_held && !s.overdue);
            assert_eq!(carriers(d, peer), (vec![], vec![]));
        }
    }
    assert_eq!(bob.texts(&alice), ["from alice", "from alice"]);
    assert_eq!(alice.texts(&bob), ["from bob", "from bob"]);
    assert_eq!(alice.undelivered(&bob) + bob.undelivered(&alice), 0);
    relay.stop();
}

/// The schedule (design section 6, owner's decision Т4 а): an offer is due
/// at the initiator's 50th message since the session began, not at its
/// 49th, whatever the clock reads; and seven days from the session's
/// start in either direction of the clock, not a second less.
#[test]
fn an_offer_is_due_at_50_messages_or_7_days_in_either_direction() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    // Alice's OPEN was her first message: 48 texts make 49.
    for i in 0..48 {
        alice.send(&bob, &format!("m{i}"), "x");
    }
    assert!(!status(&alice, &bob, T0).offer_due, "49 messages");
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(carriers(&alice, &bob).0.len(), 0);
    alice.send(&bob, "m48", "x");
    assert!(status(&alice, &bob, T0).offer_due, "50 messages");
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(carriers(&alice, &bob).0.len(), 1);
    // The responder never offers, however many messages it sends.
    for i in 0..60 {
        bob.send(&alice, &format!("r{i}"), "x");
    }
    settle(&[&bob, &alice]);
    assert!(!status(&bob, &alice, T0 + WEEK).offer_due);
    assert_eq!(carriers(&bob, &alice).0.len(), 0);
    relay.stop();

    for back in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = pair(&addr);
        let at = |d: u64| if back { T0 - d } else { T0 + d };
        alice.net.set_now(Some(at(WEEK - 1)));
        alice.sync();
        assert_eq!(carriers(&alice, &bob).0.len(), 0, "back {back}: a second short");
        alice.net.set_now(Some(at(WEEK)));
        alice.sync();
        assert_eq!(carriers(&alice, &bob).0.len(), 1, "back {back}: seven days");
        relay.stop();
    }
}

/// An outstanding offer is made again a day after it was made, in either
/// direction of the clock, and the new carrier replaces the pending one:
/// one offer carrier is pending however many offers went unanswered. A
/// GONE message that names a carrier abandons it, as it abandons a text;
/// the offer stays outstanding and is made again a day on. The contact
/// then answers the newest offer, and the rekey completes.
#[test]
fn the_newest_offer_replaces_the_pending_one_and_gone_abandons_a_carrier() {
    for back in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = pair(&addr);
        let at = |d: u64| if back { T0 - d } else { T0 + d };
        let mut now = at(WEEK);
        alice.net.set_now(Some(now));
        alice.sync();
        let first = carriers(&alice, &bob).0;
        assert_eq!(first.len(), 1);

        // A day short of a second: the same carrier, sent again.
        alice.net.set_now(Some(at(WEEK + DAY - 1)));
        alice.sync();
        assert_eq!(carriers(&alice, &bob).0, first, "back {back}: not yet made again");
        now = at(WEEK + DAY);
        alice.net.set_now(Some(now));
        alice.sync();
        let second = carriers(&alice, &bob).0;
        assert_eq!(second.len(), 1, "back {back}: one carrier pending");
        assert_ne!(second, first, "back {back}: the newer offer's");

        // Bob never saw either (the relay lost them). He names the second
        // carrier in a GONE message, as he would had its key gone.
        assert_eq!(lose(&addr, &relay, &bob, |_| true), 2);
        let id: [u8; 32] = second[0].as_slice().try_into().unwrap();
        let gone = Payload::Gone(vec![id]).encode().unwrap();
        bob.core
            .send_committed(handle(&alice), &client_id::gone(&[id], 0), &gone)
            .unwrap();
        bob.sync();
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(carriers(&alice, &bob).0.len(), 0, "back {back}: the named carrier is abandoned");
        assert!(status(&alice, &bob, now).offer_outstanding, "the offer stays outstanding");
        alice.sync();
        assert_eq!(carriers(&alice, &bob).0.len(), 0, "and is not made again before a day");
        assert!(message_sizes(&relay, &bob).iter().all(|s| *s != 2048), "nothing of it is sent");

        now = at(WEEK + 2 * DAY);
        alice.net.set_now(Some(now));
        alice.sync();
        let third = carriers(&alice, &bob).0;
        assert_eq!(third.len(), 1, "back {back}: made again a day on");
        settle(&[&bob, &alice]);
        a_text_each_way(&alice, &bob, "t");
        for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
            assert_eq!(status(d, peer, now).pq_epoch, 1, "back {back}");
            assert_eq!(carriers(d, peer), (vec![], vec![]));
        }
        relay.stop();
    }
}

/// A carrier the state no longer needs leaves the outbox whether or not its
/// receipt came: the offer's once its answer was accepted, the answer's
/// once the responder made the switch. (The relay loses every receipt
/// here: the 256-byte envelopes.)
#[test]
fn a_carrier_the_state_no_longer_needs_leaves_the_outbox_without_a_receipt() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let now = T0 + WEEK;
    alice.net.set_now(Some(now));
    alice.sync();
    bob.sync();
    assert_eq!(lose(&addr, &relay, &alice, |len| len == 256), 1, "Bob's receipt for the offer");
    assert_eq!(carriers(&alice, &bob).0.len(), 1);
    alice.sync();
    assert_eq!(carriers(&alice, &bob).0.len(), 0, "no receipt, but the answer was accepted");

    // Alice's receipt for the answer is lost too. A text of Bob's makes her
    // root step; a text of hers, long enough for a 512-byte envelope, shows
    // it to Bob, whose receipts from her are all lost.
    lose(&addr, &relay, &bob, |len| len == 256);
    bob.send(&alice, "b1", "from bob");
    bob.sync();
    assert_eq!(carriers(&bob, &alice).1.len(), 1, "still pending: no receipt came");
    alice.sync();
    alice.send(&bob, "a1", &"long ".repeat(40));
    alice.sync();
    lose(&addr, &relay, &bob, |len| len == 256);
    assert!(message_sizes(&relay, &bob).contains(&512));
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(status(&bob, &alice, now).pq_epoch, 1, "Bob switched");
    assert!(!status(&bob, &alice, now).pending_secret_held);
    assert_eq!(carriers(&bob, &alice).1.len(), 0, "no receipt, but the switch happened");
    relay.stop();
}

/// No carrier is made on a session that has not received: no offer is due
/// there, however many messages it sent and whatever the clock reads. (So
/// none is made on a session the version floor holds back.)
#[test]
fn no_carrier_is_made_on_a_session_that_has_not_received() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.net.set_now(Some(T0));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    for i in 0..60 {
        alice.send(&bob, &format!("m{i}"), "x");
    }
    let now = T0 + WEEK + DAY;
    alice.net.set_now(Some(now));
    for _ in 0..2 {
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }
    let s = status(&alice, &bob, now);
    assert!(!s.has_received && !s.offer_due && !s.offer_outstanding);
    assert_eq!(carriers(&alice, &bob), (vec![], vec![]));
    assert!(message_sizes(&relay, &bob).iter().all(|s| *s == 256), "her OPEN and her texts only");
    relay.stop();
}

/// In a round that was cut short before it read its mailbox to the end, an
/// outstanding offer is not made again (its answer may wait in the part
/// not read); an offer that is due with none outstanding is made in any
/// round.
#[test]
fn an_outstanding_offer_is_not_made_again_in_a_round_cut_short() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let sessions = [(key(&bob), handle(&bob))];
    let mut report = SyncReport::default();
    alice.net.set_now(Some(T0 + WEEK));
    alice.net.rekey_pass(&sessions, false, &mut report);
    let first = carriers(&alice, &bob).0;
    assert_eq!(first.len(), 1, "due and none outstanding: made, cut short or not");

    alice.net.set_now(Some(T0 + WEEK + DAY));
    alice.net.rekey_pass(&sessions, false, &mut report);
    assert_eq!(carriers(&alice, &bob).0, first, "cut short: not made again");
    alice.net.rekey_pass(&sessions, true, &mut report);
    let second = carriers(&alice, &bob).0;
    assert_eq!(second.len(), 1);
    assert_ne!(second, first, "read to the end: made again");
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    relay.stop();
}

/// Alice and Bob as `restart::talking` makes them (named contacts, a
/// session Alice started, a text delivered each way), both clocks at `T0`.
fn talking_at_t0(addr: &str) -> (Device, Device) {
    let (alice, bob) = (Device::new(addr, 1), Device::new(addr, 2));
    for d in [&alice, &bob] {
        d.net.set_now(Some(T0));
    }
    meet(&alice, &bob);
    round(&[&alice, &bob]);
    say(&alice, &bob, "a1", "hello bob");
    rounds(&[&alice, &bob], 3);
    say(&bob, &alice, "b1", "hello alice");
    rounds(&[&bob, &alice], 3);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert_eq!(session(&bob, &alice), ChatSessionState::Established);
    (alice, bob)
}

fn note(d: &Device, peer: &Device) -> String {
    d.net.conversation(peer.pk.clone()).unwrap().note
}

/// The rekey that does not happen (design section 8.5). A relay drops
/// every offer on its way to Bob, and passes his texts. The conversation
/// gets its note only when three offers in a row stayed unanswered and Bob
/// was heard after the last of them: not after two, and not after three
/// while he is silent. Once the offer reaches Bob and his answer is
/// accepted, the note goes.
#[test]
fn three_unanswered_offers_with_the_peer_heard_set_the_note_and_an_answer_clears_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    // A round of Bob's that sees nothing of what Alice sent: the relay
    // lost it.
    let bob_round_deaf = || {
        lose(&addr, &relay, &bob, |_| true);
        round(&[&bob]);
    };
    let mut now = T0 + WEEK;
    for offers in 1..=3 {
        alice.net.set_now(Some(now));
        round(&[&alice]);
        assert_eq!(carriers(&alice, &bob).0.len(), 1, "offer {offers}");
        assert!(!status(&alice, &bob, now).overdue, "offer {offers}: Bob is silent since it");
        assert_eq!(note(&alice, &bob), "", "offer {offers}: Bob is silent since it");
        if offers < 3 {
            // Bob is heard after the first and the second: still no note.
            say(&bob, &alice, &format!("heard-{offers}"), "still here");
            bob_round_deaf();
            round(&[&alice]);
            assert!(!status(&alice, &bob, now).overdue, "{offers} unanswered offers are not three");
            assert_eq!(note(&alice, &bob), "");
            now += DAY;
        }
    }
    say(&bob, &alice, "heard-3", "still here");
    bob_round_deaf();
    round(&[&alice]);
    assert!(status(&alice, &bob, now).overdue, "three unanswered, and Bob was heard");
    assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE);
    assert_eq!(note(&bob, &alice), "", "only the initiator can know");
    assert_eq!(session(&alice, &bob), ChatSessionState::Established, "the session goes on");

    // The relay passes the offer at last: Bob answers, Alice accepts.
    rounds(&[&alice, &bob], 2);
    round(&[&alice]);
    assert!(!status(&alice, &bob, now).overdue);
    assert_eq!(note(&alice, &bob), "", "an accepted answer clears the note");
    relay.stop();
}

/// A reset gives up every pending message of the session, a carrier
/// included, and the session that replaces it starts at epoch 0 with
/// nothing outstanding.
#[test]
fn a_reset_gives_up_a_pending_carrier() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let now = T0 + WEEK;
    for d in [&alice, &bob] {
        d.net.set_now(Some(now));
    }
    round(&[&alice]);
    let offer = carriers(&alice, &bob).0;
    assert_eq!(offer.len(), 1);
    lose(&addr, &relay, &bob, |_| true);
    alice.net.reset_session(bob.pk.clone()).unwrap();
    say(&alice, &bob, "a2", "after the reset");
    rounds(&[&alice, &bob], 4);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    let s = status(&alice, &bob, now);
    assert_eq!((s.pq_epoch, s.offer_outstanding, s.offer_due), (0, false, false));
    assert_eq!(carriers(&alice, &bob), (vec![], vec![]));
    assert!(matches!(
        alice.core.prior_send(&key(&bob), &[client_id::OFFER_CARRIER, &offer[0][..]].concat()).unwrap(),
        Some(crate::SendResult::Abandoned { .. })
    ));
    relay.stop();
}

/// The exported `send_message` refuses a carrier's id space (first byte
/// `q`), as it refuses the network layer's other ids.
#[test]
fn the_carrier_ids_are_reserved() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    for id in [&b"q"[..], b"qo", b"qa", b"qx-anything"] {
        assert!(matches!(
            alice.core.send_message(handle(&bob), id.to_vec(), b"x".to_vec()),
            Err(CoreError::InvalidClientMessageId)
        ));
    }
    relay.stop();
}

/// The initiator dies right after committing an offer (before anything of
/// it is sent), the responder right after committing its answer, and the
/// responder again after committing the receipt for a carrier and before
/// acknowledging the carrier. After each restart the stored state is the
/// committed one, nothing is made twice, and the rekey completes. (The
/// offer is due by the message count here: a child process reads the real
/// clock.)
#[cfg(unix)]
#[test]
fn a_death_right_after_a_carrier_is_committed_loses_nothing() {
    use super::network_crash::run_child;
    for point in ["rekey_after_offer", "rekey_after_answer", "rekey_receipted"] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = connected(&addr);
        let now = 0;
        for i in 0..49 {
            alice.send(&bob, &format!("m{i}"), "x");
        }
        assert!(status(&alice, &bob, now).offer_due);
        let (alice, bob) = if point == "rekey_after_offer" {
            run_child(&alice, &addr, "sync", Some(point), &bob.pk);
            let alice = alice.restart(&addr);
            assert_eq!(carriers(&alice, &bob).0.len(), 1, "{point}: the offer and its carrier");
            assert!(status(&alice, &bob, now).offer_outstanding);
            assert!(message_sizes(&relay, &bob).iter().all(|s| *s != 2048), "{point}: not sent yet");
            (alice, bob)
        } else {
            alice.sync();
            run_child(&bob, &addr, "sync", Some(point), &alice.pk);
            let bob = bob.restart(&addr);
            if point == "rekey_after_answer" {
                assert_eq!(carriers(&bob, &alice).1.len(), 1, "{point}: the answer and its carrier");
            }
            assert!(status(&bob, &alice, now).pending_secret_held || status(&bob, &alice, now).answer_owed);
            (alice, bob)
        };
        settle(&[&alice, &bob]);
        a_text_each_way(&alice, &bob, "t");
        for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
            assert_eq!(status(d, peer, now).pq_epoch, 1, "{point}: one rekey, completed");
            assert_eq!(carriers(d, peer), (vec![], vec![]), "{point}");
        }
        assert_eq!(bob.texts(&alice).len(), 50, "{point}: every text once");
        relay.stop();
    }
}
