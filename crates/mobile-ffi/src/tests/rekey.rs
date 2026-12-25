//! The post-quantum rekey of version 3 through the network layer
//! (`network/rekey.rs`; docs/PQ-REKEY-V3-DESIGN.md, sections 4.3, 8.3 and
//! 8.5), on two devices and a relay: the carriers, the schedule, and the
//! note of a rekey that does not happen. The ratchet's own rules (the exact
//! thresholds among them: 49 and 50 messages, the 24-hour re-offer) are
//! tested in `core-crypto` (`ratchet/rekey_tests.rs`), the durable layer's
//! (failed and unknown commit outcomes among them) in `core-protocol`
//! (`messaging/tests/rekey.rs`).
//!
//! The switch of a rekey needs, after the answer was accepted, a message of
//! the initiator, then one of the responder, then one of the initiator
//! (design section 5): [`complete`] makes them.

use super::net_harness::*;
use super::restart::{handle, key, meet, round, rounds, say, session};
use super::*;
use crate::network::chat::{test_hooks, ChatSessionState, NOTE_REKEY_OVERDUE};
use crate::network::wire::{client_id, Envelope, Payload};
use crate::network::{NetworkMessenger, BUDGET_EXHAUSTED};
use crate::version_floor::Versions;
use core_protocol::messaging::RekeyStatus;
use relay::server::RelayHandle;
use std::time::Duration;

/// The reading of both clocks when a session of these tests is made.
const T0: u64 = 1_800_000_000;
const DAY: u64 = 24 * 60 * 60;
const WEEK: u64 = 7 * DAY;

/// Alice and Bob, contacts of each other, both clocks at `T0`, with a
/// session Alice started (so she makes the offers) and Bob accepted, and
/// one round trip done.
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

fn set_clocks(devices: &[&Device], now: u64) {
    for d in devices {
        d.net.set_now(Some(now));
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

/// The client id of the carrier whose message id is `id`.
fn carrier_id(prefix: &[u8], id: &[u8]) -> Vec<u8> {
    [prefix, id].concat()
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
        relay::client::Connection::connect(addr, Duration::from_secs(2))
            .unwrap()
            .delete(key(of), seqs.clone())
            .unwrap();
    }
    seqs.len()
}

/// The switch of a rekey whose answer the initiator `alice` accepted: the
/// rounds that deliver what is in flight (her next message reaches Bob),
/// then a text of Bob's (her root step mixes), then one of hers (his
/// mixing-first attempt succeeds). `tag` keeps the texts' ids apart.
fn complete(alice: &Device, bob: &Device, tag: &str) {
    settle(&[alice, bob]);
    bob.send(alice, &format!("b-{tag}"), "from bob");
    settle(&[bob, alice]);
    alice.send(bob, &format!("a-{tag}"), "from alice");
    settle(&[alice, bob]);
}

/// Rounds alone run a rekey. Nothing is due on a new session. Seven days
/// on by the initiator's clock (not a second less), its round commits an
/// offer and sends it in the same round, in a carrier of 2048 bytes; the
/// responder's round answers with a receipt (256) and a carrier of its own
/// (2048); the offer sent again is a duplicate (a receipt, no second
/// answer); the initiator's next round takes the answer, and its offer
/// carrier is gone. The switch then leaves both sides at epoch 1 with
/// nothing pending and nothing due. A second rekey runs the same way, to
/// epoch 2.
#[test]
fn an_offer_an_answer_and_the_switch_run_by_rounds_alone() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let s = status(&alice, &bob, T0);
    assert_eq!((s.protocol_version, s.pq_epoch, s.offer_due), (3, 0, false));
    assert_eq!(carriers(&alice, &bob), (vec![], vec![]));
    assert_eq!(carriers(&bob, &alice), (vec![], vec![]));

    let mut now = T0;
    for epoch in 1..=2u32 {
        now += WEEK;
        alice.net.set_now(Some(now - 1));
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(carriers(&alice, &bob).0.is_empty(), "epoch {epoch}: a second short of seven days");
        assert!(message_sizes(&relay, &bob).is_empty());

        alice.net.set_now(Some(now));
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        let offer = carriers(&alice, &bob).0;
        assert_eq!(offer.len(), 1, "epoch {epoch}: the offer is committed");
        assert!(status(&alice, &bob, now).offer_outstanding);
        assert_eq!(message_sizes(&relay, &bob), [2048], "and sent in the same round");
        let offer_envelope = relay.stored(&key(&bob)).pop().unwrap().1;

        bob.net.set_now(Some(now));
        let r = bob.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!((r.accepted, r.duplicates), (1, 0));
        let answer = carriers(&bob, &alice).1;
        assert_eq!(answer.len(), 1, "the answer is committed");
        let s = status(&bob, &alice, now);
        assert!(s.pending_secret_held && !s.answer_owed);
        assert_eq!(message_sizes(&relay, &alice), [256, 2048], "a receipt and the answer");
        assert!(
            bob.core
                .prior_send(&key(&alice), &client_id::receipt(offer[0].as_slice().try_into().unwrap(), 0))
                .unwrap()
                .is_some(),
            "the receipt names the offer carrier"
        );

        // The offer again, as a relay that repeats it: a duplicate, and no
        // second answer.
        inject(&addr, &bob, offer_envelope);
        let r = bob.sync();
        assert_eq!((r.accepted, r.duplicates), (0, 1), "{r:?}");
        assert_eq!(carriers(&bob, &alice).1, answer);
        assert!(!status(&bob, &alice, now).answer_owed);

        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(carriers(&alice, &bob).0.is_empty(), "the offer carrier is gone");
        let s = status(&alice, &bob, now);
        assert!(!s.offer_outstanding, "the answer was accepted");
        assert_eq!(s.pq_epoch, epoch - 1, "not yet switched");

        complete(&alice, &bob, &epoch.to_string());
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

/// The schedule through rounds (design section 6, owner's decision Т4 а).
/// The message count makes an offer due with the clock standing still, and
/// a round makes it at once; before, no round makes one. (Which message is
/// the 50th is the ratchet's count, pinned in `core-crypto`: it counts
/// every message sent and received on the session, receipts included.)
/// The responder never offers. Seven days from the session's start, in
/// either direction of the clock, make one due; a second less does not.
#[test]
fn an_offer_is_due_by_the_message_count_or_by_seven_days_in_either_direction() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let mut sent = 0;
    while !status(&alice, &bob, T0).offer_due {
        assert!(sent < 50, "due by the count within 50 messages");
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(carriers(&alice, &bob).0.is_empty(), "not due after {sent} texts");
        alice.send(&bob, &format!("m{sent}"), "x");
        sent += 1;
    }
    assert!(sent >= 40, "the count is the session's, not a few messages: {sent}");
    alice.sync();
    assert_eq!(carriers(&alice, &bob).0.len(), 1, "made by the next round");
    // The responder never offers, however many messages it sends, nor
    // after a week.
    for i in 0..60 {
        bob.send(&alice, &format!("r{i}"), "x");
    }
    bob.net.set_now(Some(T0 + WEEK));
    settle(&[&bob, &alice]);
    assert!(!status(&bob, &alice, T0 + WEEK).offer_due);
    assert!(carriers(&bob, &alice).0.is_empty());
    relay.stop();

    for back in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = pair(&addr);
        let at = |d: u64| if back { T0 - d } else { T0 + d };
        alice.net.set_now(Some(at(WEEK - 1)));
        alice.sync();
        assert!(carriers(&alice, &bob).0.is_empty(), "back {back}: a second short");
        alice.net.set_now(Some(at(WEEK)));
        alice.sync();
        assert_eq!(carriers(&alice, &bob).0.len(), 1, "back {back}: seven days");
        relay.stop();
    }
}

/// An outstanding offer is made again a day after it was made, in either
/// direction of the clock (not a second less), and the new carrier
/// replaces the pending one: one offer carrier is pending however many
/// offers went unanswered. A GONE message that names a carrier abandons
/// it, as it abandons a text: the offer stays outstanding, nothing of it
/// is sent again, and it is made again a day on. The contact then answers
/// the newest offer, and the rekey completes.
#[test]
fn the_newest_offer_replaces_the_pending_one_and_gone_abandons_an_offer_carrier() {
    for back in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = pair(&addr);
        let at = |d: u64| if back { T0 - d } else { T0 + d };
        alice.net.set_now(Some(at(WEEK)));
        alice.sync();
        let first = carriers(&alice, &bob).0;
        assert_eq!(first.len(), 1);

        alice.net.set_now(Some(at(WEEK + DAY - 1)));
        alice.sync();
        assert_eq!(carriers(&alice, &bob).0, first, "back {back}: a second short of a day");
        let now = at(WEEK + DAY);
        alice.net.set_now(Some(now));
        alice.sync();
        let second = carriers(&alice, &bob).0;
        assert_eq!(second.len(), 1, "back {back}: one carrier pending");
        assert_ne!(second, first, "back {back}: the newer offer's");
        assert!(matches!(
            alice.core.prior_send(&key(&bob), &carrier_id(client_id::OFFER_CARRIER, &first[0])).unwrap(),
            Some(SendResult::Abandoned { .. })
        ));

        // Bob never saw either (the relay lost them). He names the second
        // carrier in a GONE message, as he would had its key gone.
        assert!(lose(&addr, &relay, &bob, |_| true) >= 2);
        let id: [u8; 32] = second[0].as_slice().try_into().unwrap();
        let gone = Payload::Gone(vec![id]).encode().unwrap();
        bob.core
            .send_committed(handle(&alice), &client_id::gone(&[id], 0), &gone)
            .unwrap();
        bob.sync();
        let r = alice.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(carriers(&alice, &bob).0.is_empty(), "back {back}: the named carrier is abandoned");
        assert!(matches!(
            alice.core.prior_send(&key(&bob), &carrier_id(client_id::OFFER_CARRIER, &second[0])).unwrap(),
            Some(SendResult::Abandoned { .. })
        ));
        assert!(status(&alice, &bob, now).offer_outstanding, "the offer stays outstanding");
        // That round sent it once more before it read the GONE; nothing
        // after.
        lose(&addr, &relay, &bob, |_| true);
        alice.sync();
        assert!(carriers(&alice, &bob).0.is_empty(), "not made again before a day");
        assert!(message_sizes(&relay, &bob).is_empty(), "back {back}: nothing of it is sent");

        let later = at(WEEK + 2 * DAY);
        alice.net.set_now(Some(later));
        alice.sync();
        assert_eq!(carriers(&alice, &bob).0.len(), 1, "back {back}: made again a day on");
        complete(&alice, &bob, "t");
        for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
            assert_eq!(status(d, peer, later).pq_epoch, 1, "back {back}");
            assert_eq!(carriers(d, peer), (vec![], vec![]));
        }
        relay.stop();
    }
}

/// GONE abandons an answer carrier too: the responder keeps its pending
/// secret, owes nothing and makes no new answer; a text of its own that is
/// pending stays.
#[test]
fn gone_abandons_an_answer_carrier_and_nothing_else() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let now = T0 + WEEK;
    set_clocks(&[&alice, &bob], now);
    alice.sync();
    bob.sync();
    let answer = carriers(&bob, &alice).1;
    assert_eq!(answer.len(), 1);
    assert_eq!(lose(&addr, &relay, &alice, |_| true), 2, "the receipt and the answer are lost");
    bob.send(&alice, "keep", "a text of Bob's");

    let id: [u8; 32] = answer[0].as_slice().try_into().unwrap();
    let gone = Payload::Gone(vec![id]).encode().unwrap();
    alice
        .core
        .send_committed(handle(&bob), &client_id::gone(&[id], 0), &gone)
        .unwrap();
    alice.sync();
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(carriers(&bob, &alice).1.is_empty(), "abandoned, and no new answer");
    assert!(matches!(
        bob.core.prior_send(&key(&alice), &carrier_id(client_id::ANSWER_CARRIER, &answer[0])).unwrap(),
        Some(SendResult::Abandoned { .. })
    ));
    let s = status(&bob, &alice, now);
    assert!(s.pending_secret_held && !s.answer_owed);
    assert_eq!(bob.undelivered(&alice), 1, "Bob's own text stays");
    relay.stop();
}

/// A carrier the state no longer needs leaves the outbox whether or not its
/// receipt came: the offer's once its answer was accepted, the answer's
/// once the responder made the switch. Every receipt is lost here (the
/// 256-byte envelopes); texts are long enough for 512 bytes.
#[test]
fn a_carrier_the_state_no_longer_needs_leaves_the_outbox_without_a_receipt() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let now = T0 + WEEK;
    set_clocks(&[&alice, &bob], now);
    let long = "long ".repeat(40);
    let bob_round = || {
        lose(&addr, &relay, &bob, |len| len == 256);
        let r = bob.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    };
    alice.sync();
    bob_round();
    assert_eq!(lose(&addr, &relay, &alice, |len| len == 256), 1, "Bob's receipt for the offer");
    assert_eq!(carriers(&alice, &bob).0.len(), 1);
    alice.sync();
    assert!(carriers(&alice, &bob).0.is_empty(), "no receipt, but the answer was accepted");

    // Alice's next message reaches Bob, his reaches her (her root step),
    // and her next one reaches him (his switch); none of her receipts does.
    alice.send(&bob, "a1", &long);
    alice.sync();
    bob_round();
    assert_eq!(carriers(&bob, &alice).1.len(), 1, "still pending: no receipt came");
    assert_eq!(status(&bob, &alice, now).pq_epoch, 0);
    alice.sync();
    assert_eq!(status(&alice, &bob, now).pq_epoch, 1, "Alice switched");
    alice.send(&bob, "a2", &long);
    alice.sync();
    bob_round();
    let s = status(&bob, &alice, now);
    assert_eq!(s.pq_epoch, 1, "Bob switched");
    assert!(!s.pending_secret_held);
    assert!(carriers(&bob, &alice).1.is_empty(), "no receipt, but the switch happened");
    relay.stop();
}

/// No carrier is made on a session that has not received: no offer is due
/// there, however many messages it sent and whatever the clock reads.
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
    let sizes = message_sizes(&relay, &bob);
    assert_eq!(sizes.len(), 61, "her OPEN and her texts");
    assert!(sizes.iter().all(|s| *s == 256));
    relay.stop();
}

/// Nor on a session the version floor holds back (made-up build of version
/// 4 that also starts version 3: its session of version 3 is held until
/// the contact is heard on it). Once the contact confirms it, the rekey
/// runs: the round that hears it makes the offer that is due.
#[test]
fn a_held_session_makes_no_carrier_until_the_contact_confirms_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.core.set_versions_for_test(Versions { own: 4, min: 3 });
    set_clocks(&[&alice, &bob], T0);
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
    assert!(alice.core.hold(handle(&bob)).unwrap().is_some(), "held");
    assert_eq!(carriers(&alice, &bob), (vec![], vec![]));
    assert_eq!(message_sizes(&relay, &bob), [256], "only its OPEN leaves");

    bob.net.set_now(Some(now));
    bob.sync();
    alice.sync();
    assert!(alice.core.hold(handle(&bob)).unwrap().is_none(), "confirmed");
    assert_eq!(carriers(&alice, &bob).0.len(), 1, "the offer due is made");
    relay.stop();
}

/// In a round cut short by its budget before it read the mailbox to the
/// end, an outstanding offer is not made again (its answer may wait in the
/// part not read); the round that reads to the end makes it. (Every round
/// here is cut short, by its reading or by its publishing; only the
/// reading counts.) Alice's offer
/// was lost; a day later 300 texts of Bob's wait in her mailbox behind a
/// relay that takes 150 ms per answer, and a round may spend 1 s on it.
#[test]
fn an_outstanding_offer_is_not_made_again_in_a_round_cut_short() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    alice.net.set_now(Some(T0 + WEEK));
    alice.sync();
    let first = carriers(&alice, &bob).0;
    assert_eq!(first.len(), 1);
    lose(&addr, &relay, &bob, |_| true);
    for i in 0..300 {
        bob.send(&alice, &format!("m{i}"), &format!("text {i}"));
    }
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);

    let slow = super::net_limits::slow_relay(&addr, Duration::from_millis(150));
    let net = NetworkMessenger::new(alice.core.clone(), slow, 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::from_secs(1), Duration::from_secs(300));
    net.set_now(Some(T0 + WEEK + DAY));
    let r = net.sync();
    assert!(r.errors.iter().any(|e| e == BUDGET_EXHAUSTED), "cut short: {:?}", r.errors);
    assert_eq!(carriers(&alice, &bob).0, first, "cut short: not made again");
    // Later rounds read on (their publishing of 300 receipts is cut by
    // the budget too, after the rekey pass). The offer is made again only
    // in the round that read the last text.
    let mut rounds = 1;
    loop {
        let read_before = alice.texts(&bob).len();
        net.sync();
        rounds += 1;
        assert!(rounds < 30, "the offer is made again at last");
        let pending = carriers(&alice, &bob).0;
        assert_eq!(pending.len(), 1);
        if pending != first {
            assert_eq!(alice.texts(&bob).len(), 300, "made again only once the mailbox was read to the end");
            assert!(read_before < 300, "in the round that read the last of it");
            break;
        }
    }
    relay.stop();
}

fn note(d: &Device, peer: &Device) -> String {
    d.net.conversation(peer.pk.clone()).unwrap().note
}

/// The rekey that does not happen (design section 8.5). A relay drops
/// every offer on its way to Bob, and passes his texts. Each offer is a new
/// one, a day after the last. The conversation gets its note only when
/// three offers in a row stayed unanswered and Bob was heard after the
/// last of them: not after two, and not after three while he is silent.
/// Only the initiator shows it, and the session goes on. Once an offer
/// reaches Bob and his answer is accepted, the note goes.
#[test]
fn three_unanswered_offers_with_the_peer_heard_set_the_note_and_an_answer_clears_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    // A round of Bob's that sees nothing of what Alice sent.
    let bob_round_deaf = || {
        lose(&addr, &relay, &bob, |_| true);
        round(&[&bob]);
    };
    let mut now = T0 + WEEK;
    let mut offers: Vec<Vec<u8>> = Vec::new();
    for n in 1..=3 {
        alice.net.set_now(Some(now));
        round(&[&alice]);
        let pending = carriers(&alice, &bob).0;
        assert_eq!(pending.len(), 1, "offer {n}");
        assert!(!offers.contains(&pending[0]), "offer {n} is a new one");
        offers.push(pending[0].clone());
        assert!(!status(&alice, &bob, now).overdue, "offer {n}: Bob is silent since it");
        assert_eq!(note(&alice, &bob), "", "offer {n}: Bob is silent since it");
        if n < 3 {
            say(&bob, &alice, &format!("heard-{n}"), "still here");
            bob_round_deaf();
            round(&[&alice]);
            assert!(!status(&alice, &bob, now).overdue, "{n} unanswered offers are not three");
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

/// Tracker R-49. Alice's phone makes one round a day, in which it reads
/// Bob's text of the day and makes the outstanding offer again, and the
/// relay drops every offer. The note shows from the round that makes the
/// fourth offer (three went unanswered, and Bob was heard after the third),
/// also in the one round of a day in which Bob wrote nothing, until his
/// answer is accepted. On the last day a session with Carol is started, so
/// the round has a second `sync`: the note stays through it.
#[test]
fn a_phone_that_syncs_once_a_day_shows_the_note() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let carol = Device::new(&addr, 3);
    meet(&alice, &carol);
    round(&[&carol]); // Carol's bundle on the relay.
    let deaf_text = |n: u64| {
        lose(&addr, &relay, &bob, |_| true);
        say(&bob, &alice, &format!("day-{n}"), "still here");
        round(&[&bob]);
    };
    for day in 0..6 {
        let now = T0 + WEEK + day * DAY;
        alice.net.set_now(Some(now));
        if day != 4 {
            deaf_text(day);
        }
        if day == 5 {
            say(&alice, &carol, "c1", "hello carol");
        }
        round(&[&alice]);
        assert_eq!(carriers(&alice, &bob).0.len(), 1, "day {day}: an offer is out");
        assert!(!status(&alice, &bob, now).overdue, "day {day}: made again in this round");
        let want = if day < 3 { "" } else { NOTE_REKEY_OVERDUE };
        assert_eq!(note(&alice, &bob), want, "day {day}");
    }
    assert_eq!(note(&bob, &alice), "");
    // The relay passes the newest offer; the answer ends it.
    rounds(&[&alice, &bob], 2);
    round(&[&alice]);
    assert!(!status(&alice, &bob, T0 + WEEK + 5 * DAY).offer_outstanding);
    assert_eq!(note(&alice, &bob), "");
    relay.stop();
}

/// Offers made day after day to a contact that is away, the fourth and later
/// ones too, set no note: he was never heard.
#[test]
fn a_silent_contact_gets_offers_and_no_note() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let mut last = Vec::new();
    for day in 0..6 {
        alice.net.set_now(Some(T0 + WEEK + day * DAY));
        round(&[&alice]);
        let offer = carriers(&alice, &bob).0;
        assert!(offer.len() == 1 && offer != last, "day {day}: a new offer");
        assert_eq!(note(&alice, &bob), "", "day {day}");
        last = offer;
    }
    relay.stop();
}

/// A relay that never lets a round read the mailbox to its end, and drops
/// the offer, keeps the count of offers at one: an offer is not made again
/// in a round cut short. The note shows all the same once the offer is two
/// days old and Bob was heard, and not before.
#[test]
fn an_offer_never_made_again_because_rounds_are_cut_short_shows_the_note() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    alice.net.set_now(Some(T0 + WEEK));
    round(&[&alice]);
    let first = carriers(&alice, &bob).0;
    assert_eq!(first.len(), 1);
    lose(&addr, &relay, &bob, |_| true);
    // A round without budget still reads the first page of each pass.
    let net = NetworkMessenger::new(alice.core.clone(), addr.clone(), 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::ZERO, Duration::from_secs(300));
    for (after, want) in [(DAY, ""), (2 * DAY - 1, ""), (2 * DAY, NOTE_REKEY_OVERDUE)] {
        for i in 0..300 {
            bob.send(&alice, &format!("m{after}-{i}"), "text");
        }
        lose(&addr, &relay, &bob, |_| true);
        let r = bob.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        net.set_now(Some(T0 + WEEK + after));
        let r = net.sync_conversations();
        assert!(r.errors.iter().any(|e| e == BUDGET_EXHAUSTED), "cut short: {:?}", r.errors);
        assert!(r.accepted > 0, "Bob is heard");
        assert_eq!(carriers(&alice, &bob).0, first, "not made again");
        assert_eq!(note(&alice, &bob), want, "{after} s after the offer");
    }
    relay.stop();
}

/// An honest case of a stalled rekey: Alice's phone was off for two days
/// with an offer out, Bob wrote before he read it and is away since, and her
/// first round back is cut short by the backlog. The note goes with the
/// first round that reads to the end, which makes the offer again; it does
/// not wait for Bob. So also when that offer is the third in a row, after
/// which the count alone would be enough once Bob is heard.
#[test]
fn a_note_from_a_backlog_goes_once_the_mailbox_is_read() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    for before in [1, 2] {
        let (alice, bob) = talking_at_t0(&addr);
        let mut now = T0 + WEEK;
        for n in 0..before {
            now = T0 + WEEK + n * DAY;
            alice.net.set_now(Some(now));
            round(&[&alice]);
        }
        let last = carriers(&alice, &bob).0;
        assert_eq!(last.len(), 1);
        lose(&addr, &relay, &bob, |_| true);
        for i in 0..300 {
            bob.send(&alice, &format!("m{i}"), "text");
        }
        let r = bob.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        now += 2 * DAY;
        let net = NetworkMessenger::new(alice.core.clone(), addr.clone(), 0, 2000);
        net.set_limits(Duration::from_secs(2), Duration::ZERO, Duration::from_secs(300));
        net.set_now(Some(now));
        let r = net.sync_conversations();
        assert!(r.errors.iter().any(|e| e == BUDGET_EXHAUSTED), "cut short: {:?}", r.errors);
        assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE);
        alice.net.set_now(Some(now));
        round(&[&alice]);
        let again = carriers(&alice, &bob).0;
        assert!(again.len() == 1 && again != last, "read to the end, so made again; Bob is away");
        assert_eq!(note(&alice, &bob), "", "after {before} offers");
    }
    relay.stop();
}

/// Tracker R-96. A note the clock set goes with the offer that was due,
/// also when that offer is made where the conversation is not updated (a
/// plain `sync` here; a round that ends early, or another process, does the
/// same). Left there, it would pass for a note set by the count from the
/// fourth offer on, and stay for as long as Bob is silent: he was never
/// heard after three offers.
#[test]
fn a_note_set_by_the_clock_goes_with_the_offer_and_is_not_kept_by_the_count() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    for n in 0..2 {
        alice.net.set_now(Some(T0 + WEEK + n * DAY));
        round(&[&alice]);
    }
    let second = carriers(&alice, &bob).0;
    lose(&addr, &relay, &bob, |_| true);
    for i in 0..300 {
        bob.send(&alice, &format!("m{i}"), "text");
    }
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    // Two days after the second offer a round is cut short by the backlog:
    // the offer is not made again, Bob was heard, the clock sets the note.
    let now = T0 + WEEK + 3 * DAY;
    let net = NetworkMessenger::new(alice.core.clone(), addr.clone(), 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::ZERO, Duration::from_secs(300));
    net.set_now(Some(now));
    let r = net.sync_conversations();
    assert!(r.errors.iter().any(|e| e == BUDGET_EXHAUSTED), "cut short: {:?}", r.errors);
    assert_eq!(carriers(&alice, &bob).0, second, "not made again");
    assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE);

    // The third offer, by a `sync` that reads to the end.
    alice.net.set_now(Some(now));
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let third = carriers(&alice, &bob).0;
    assert!(third.len() == 1 && third != second, "the third offer");
    let s = status(&alice, &bob, now);
    assert!(!s.overdue && !s.offered_past_overdue && !s.stalled);
    assert_eq!(note(&alice, &bob), "", "gone with the offer");

    // Bob is away. The fourth offer and the later ones bring no note.
    let mut last = third;
    for day in 1..4 {
        alice.net.set_now(Some(now + day * DAY));
        round(&[&alice]);
        let offer = carriers(&alice, &bob).0;
        assert!(offer.len() == 1 && offer != last, "day {day}: a new offer");
        assert_eq!(note(&alice, &bob), "", "day {day}");
        last = offer;
    }
    assert!(status(&alice, &bob, now + 3 * DAY).offered_past_overdue);
    relay.stop();
}

/// The other side of R-96: a note the count set is not dropped by an offer.
/// It shows with three offers unanswered and Bob heard. The fourth offer is
/// made by another process on the same store, which alone knows that the
/// rekey was overdue as it made it; the note stays, here too, while Bob is
/// silent (tracker R-49: a note already up stays).
#[test]
fn a_note_set_by_the_count_stays_through_an_offer_of_another_process() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let mut now = T0 + WEEK;
    for n in 0..3 {
        now = T0 + WEEK + n * DAY;
        alice.net.set_now(Some(now));
        round(&[&alice]);
    }
    let third = carriers(&alice, &bob).0;
    lose(&addr, &relay, &bob, |_| true);
    say(&bob, &alice, "b2", "still here");
    round(&[&bob]);
    round(&[&alice]);
    assert!(status(&alice, &bob, now).overdue);
    assert_eq!(carriers(&alice, &bob).0, third, "no offer was due in that round");
    assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE);

    now += DAY;
    let other = NetworkMessenger::new(alice.core.clone(), addr.clone(), 0, 2000);
    other.set_now(Some(now));
    let r = other.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let fourth = carriers(&alice, &bob).0;
    assert!(fourth.len() == 1 && fourth != third, "the fourth offer");
    let s = status(&alice, &bob, now);
    assert!(!s.overdue && s.offered_past_overdue, "Bob is silent since it");
    assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE, "not dropped with the offer");
    alice.net.set_now(Some(now));
    round(&[&alice]);
    assert_eq!(carriers(&alice, &bob).0, fourth);
    assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE, "kept by the round");
    relay.stop();
}

/// Rounds are not serialized. After a round read that Bob is silent since
/// the third offer, another accepts a text of his and sets the note by the
/// count; the first then makes the fourth offer. The note shows after the
/// round all the same: the offer ends only one the clock set.
#[test]
fn an_offer_does_not_take_a_note_another_round_set_by_the_count_meanwhile() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let mut now = T0 + WEEK;
    for n in 0..3 {
        now = T0 + WEEK + n * DAY;
        alice.net.set_now(Some(now));
        round(&[&alice]);
    }
    let third = carriers(&alice, &bob).0;
    lose(&addr, &relay, &bob, |_| true);
    say(&bob, &alice, "b2", "still here");
    // The other round, by a clock at which no offer is due yet.
    let other = NetworkMessenger::new(alice.core.clone(), addr.clone(), 0, 2000);
    other.set_now(Some(now));
    let bobs = bob.pk.clone();
    let ran = std::rc::Rc::new(std::cell::Cell::new(false));
    let done = ran.clone();
    let bobs_net = NetworkMessenger::new(bob.core.clone(), addr.clone(), 0, 2000);
    bobs_net.set_now(Some(now));
    test_hooks::set_before_note_drop(move || {
        assert!(bobs_net.sync_conversations().errors.is_empty());
        assert_eq!(other.sync_conversations().accepted, 1, "Bob is heard");
        assert_eq!(other.conversation(bobs).unwrap().note, NOTE_REKEY_OVERDUE);
        done.set(true);
    });
    alice.net.set_now(Some(now + DAY));
    round(&[&alice]);
    assert!(ran.get());
    let fourth = carriers(&alice, &bob).0;
    assert!(fourth.len() == 1 && fourth != third, "the fourth offer");
    assert!(!status(&alice, &bob, now + DAY).overdue, "Bob is silent since it");
    assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE);
    relay.stop();
}

/// A record of the conversation that cannot be read, so that its note cannot
/// be dropped, is reported and does not keep the offer from being made.
#[test]
fn a_damaged_conversation_record_does_not_stop_the_offer() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let hex: String = bob.pk.iter().map(|x| format!("{x:02x}")).collect();
    let record = format!("chat-meta:v1/{hex}");
    alice.core.store.lock().unwrap().put(&record, &[0xff; 3]).unwrap();
    alice.net.set_now(Some(T0 + WEEK));
    let r = alice.sync();
    assert!(r.errors.iter().any(|e| e.starts_with("renewing a session's keys")), "{:?}", r.errors);
    assert_eq!(carriers(&alice, &bob).0.len(), 1);
    relay.stop();
}

/// Alice's phone has no way to the relay for days, with an offer out and Bob
/// heard since. It makes no offer, but nobody stops one: no note. A note
/// that a reached relay caused stays through such rounds.
#[test]
fn a_phone_without_a_connection_gets_no_note_and_loses_none() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    alice.net.set_now(Some(T0 + WEEK));
    round(&[&alice]);
    lose(&addr, &relay, &bob, |_| true);
    say(&bob, &alice, "b2", "still here");
    round(&[&bob, &alice]);
    let offline = NetworkMessenger::new(alice.core.clone(), "127.0.0.1:1".into(), 0, 2000);
    let try_round = |day: u64| {
        offline.set_now(Some(T0 + WEEK + day * DAY));
        let r = offline.sync_conversations();
        assert!(!r.errors.is_empty(), "no connection");
        assert!(status(&alice, &bob, T0 + WEEK + day * DAY).stalled, "day {day}");
        note(&alice, &bob)
    };
    assert_eq!([2, 3, 5].map(try_round), ["", "", ""]);

    // The relay is reached again, but fails each round before the mailbox is
    // read: still nobody stops an offer alone.
    let proxy = Proxy::start(&addr);
    let broken = NetworkMessenger::new(alice.core.clone(), proxy.addr.clone(), 0, 2000);
    broken.set_now(Some(T0 + WEEK + 6 * DAY));
    proxy.arm(1, Cut::Request); // PUT_BUNDLE, the round's first request.
    assert!(!broken.sync_conversations().errors.is_empty() && proxy.fired());
    assert_eq!(note(&alice, &bob), "");

    // Now each round breaks once it read Bob's text.
    broken.set_now(Some(T0 + WEEK + 6 * DAY));
    lose(&addr, &relay, &bob, |_| true); // The offer, sent again meanwhile.
    say(&bob, &alice, "b3", "still here");
    round(&[&bob]);
    proxy.arm(5, Cut::Request); // DELETE never arrives.
    assert!(!broken.sync_conversations().errors.is_empty() && proxy.fired());
    assert_eq!(note(&alice, &bob), NOTE_REKEY_OVERDUE);
    assert_eq!(try_round(7), NOTE_REKEY_OVERDUE, "kept");
    relay.stop();
}

/// The offer due can be made by the second `sync` of a round, which runs
/// after the notes were set: here the first one breaks after it read Bob's
/// text, and a session with Carol is started in between. The note goes in
/// the same round, and the fourth offer a day later does not bring it back
/// for Bob, who is away.
#[test]
fn a_note_goes_in_the_round_whose_second_sync_makes_the_offer() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let carol = Device::new(&addr, 3);
    meet(&alice, &carol);
    round(&[&carol]); // Carol's bundle on the relay.
    for day in 0..2 {
        alice.net.set_now(Some(T0 + WEEK + day * DAY));
        round(&[&alice]);
    }
    lose(&addr, &relay, &bob, |_| true);
    say(&bob, &alice, "b2", "still here");
    round(&[&bob]);
    let second = carriers(&alice, &bob).0;

    let proxy = Proxy::start(&addr);
    let net = NetworkMessenger::new(alice.core.clone(), proxy.addr.clone(), 0, 2000);
    say(&alice, &carol, "c1", "hello carol");
    net.set_now(Some(T0 + WEEK + 3 * DAY));
    proxy.arm(5, Cut::Request); // The first `sync`'s DELETE never arrives.
    let r = net.sync_conversations();
    assert!(!r.errors.is_empty() && proxy.fired() && r.accepted == 1, "{r:?}");
    let third = carriers(&alice, &bob).0;
    assert!(third.len() == 1 && third != second, "made in the second sync");
    assert_eq!(note(&alice, &bob), "");
    for day in 4..7 {
        alice.net.set_now(Some(T0 + WEEK + day * DAY));
        round(&[&alice]);
        assert_eq!(note(&alice, &bob), "", "day {day}");
    }
    relay.stop();
}

/// A relay that breaks every round once it passed Bob's texts lets no offer
/// be made at all: a round makes it after the mailbox. There is no offer to
/// count, and the note shows once one was due for a day, eight days after
/// the session's start.
#[test]
fn an_offer_never_made_because_rounds_break_shows_the_note() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let proxy = Proxy::start(&addr);
    let net = NetworkMessenger::new(alice.core.clone(), proxy.addr.clone(), 0, 2000);
    for (after, want) in [(WEEK, ""), (WEEK + DAY - 1, ""), (WEEK + DAY, NOTE_REKEY_OVERDUE)] {
        say(&bob, &alice, &format!("b-{after}"), "still here");
        round(&[&bob]);
        net.set_now(Some(T0 + after));
        proxy.arm(5, Cut::Request); // DELETE never arrives: the round fails.
        let r = net.sync_conversations();
        assert!(!r.errors.is_empty() && proxy.fired(), "{r:?}");
        assert_eq!(r.accepted, 1, "Bob's text is read");
        let s = status(&alice, &bob, T0 + after);
        assert!(s.offer_due && !s.offer_outstanding);
        assert_eq!(note(&alice, &bob), want, "{after} s after the start");
    }
    // A round that goes through makes the offer, and the note goes.
    alice.net.set_now(Some(T0 + WEEK + DAY));
    round(&[&alice]);
    assert_eq!(carriers(&alice, &bob).0.len(), 1);
    assert_eq!(note(&alice, &bob), "");
    relay.stop();
}

/// A reset gives up every pending message of the session, a carrier
/// included, and the session that replaces it starts at epoch 0 with
/// nothing outstanding (the old one had completed a rekey).
#[test]
fn a_reset_gives_up_a_pending_carrier_and_the_new_session_starts_at_epoch_0() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let now = T0 + WEEK;
    set_clocks(&[&alice, &bob], now);
    round(&[&alice]);
    settle(&[&alice, &bob]);
    complete(&alice, &bob, "1");
    assert_eq!(status(&alice, &bob, now).pq_epoch, 1);

    let now = T0 + 2 * WEEK;
    set_clocks(&[&alice, &bob], now);
    round(&[&alice]);
    let offer = carriers(&alice, &bob).0;
    assert_eq!(offer.len(), 1);
    lose(&addr, &relay, &bob, |_| true);
    alice.net.reset_session(bob.pk.clone()).unwrap();
    say(&alice, &bob, "a2", "after the reset");
    rounds(&[&alice, &bob], 4);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
        let s = status(d, peer, now);
        assert_eq!((s.pq_epoch, s.offer_outstanding, s.offer_due), (0, false, false));
        assert_eq!(carriers(d, peer), (vec![], vec![]));
    }
    assert!(matches!(
        alice.core.prior_send(&key(&bob), &carrier_id(client_id::OFFER_CARRIER, &offer[0])).unwrap(),
        Some(SendResult::Abandoned { .. })
    ));
    relay.stop();
}

/// The contact restarts the session (its reset, or a reinstall: either
/// reaches this device as a new first contact beside the established
/// session, design section 9). This device's pending carrier goes with its
/// session, and the new session, which the contact started, is at epoch 0
/// on both sides with this device its responder: it makes no offer.
#[test]
fn a_restart_by_the_contact_gives_up_a_pending_carrier() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking_at_t0(&addr);
    let now = T0 + WEEK;
    set_clocks(&[&alice, &bob], now);
    round(&[&alice]);
    let offer = carriers(&alice, &bob).0;
    assert_eq!(offer.len(), 1);
    lose(&addr, &relay, &bob, |_| true);
    bob.net.reset_session(alice.pk.clone()).unwrap();
    say(&bob, &alice, "b2", "a new session");
    rounds(&[&bob, &alice], 4);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert!(matches!(
        alice.core.prior_send(&key(&bob), &carrier_id(client_id::OFFER_CARRIER, &offer[0])).unwrap(),
        Some(SendResult::Abandoned { .. })
    ));
    let later = now + 2 * WEEK;
    for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
        let s = status(d, peer, later);
        assert_eq!((s.pq_epoch, s.offer_outstanding), (0, false));
        assert_eq!(carriers(d, peer), (vec![], vec![]));
    }
    assert!(!status(&alice, &bob, later).offer_due, "Alice is the responder now");
    assert!(status(&bob, &alice, later).offer_due, "Bob started it");
    relay.stop();
}

/// A REKEY payload without a control block (the exported `send_message`
/// can send one; the network layer never does) changes no rekey state: it
/// is answered with a receipt and acknowledged, as OPEN is (design section
/// 4.3), and leaves the sender's outbox on that receipt.
#[test]
fn a_rekey_payload_without_a_control_block_is_answered_and_changes_nothing() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let plaintext = Payload::Rekey.encode().unwrap().to_vec();
    let sent = match alice.core.send_message(handle(&bob), b"app-rekey".to_vec(), plaintext).unwrap() {
        SendResult::Sent { message } => message.message_id,
        other => panic!("{other:?}"),
    };
    let before = status(&bob, &alice, T0);
    alice.sync();
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.accepted, 1);
    let after = status(&bob, &alice, T0);
    assert_eq!(
        (after.answer_owed, after.pending_secret_held, after.pq_epoch),
        (before.answer_owed, before.pending_secret_held, before.pq_epoch)
    );
    assert!(!after.answer_owed && carriers(&bob, &alice) == (vec![], vec![]));
    assert!(bob.core.pending_committed(handle(&alice)).unwrap().is_empty(), "acknowledged");
    assert!(bob
        .core
        .prior_send(&key(&alice), &client_id::receipt(sent.as_slice().try_into().unwrap(), 0))
        .unwrap()
        .is_some());
    alice.sync();
    assert!(
        !alice.core.pending_outgoing_all(handle(&bob)).unwrap().iter().any(|m| m.message_id == sent),
        "its receipt took it out of Alice's outbox"
    );
    relay.stop();
}

/// A carrier that arrives again is answered again at most once a minute,
/// as a text is (`commit_answers`): the first delivery draws a receipt; the
/// first repeat in that minute another; further repeats in that minute
/// none; the first in the next minute one, then none. No repeat draws an
/// answer.
#[test]
fn a_repeated_carrier_draws_at_most_one_receipt_a_minute() {
    const M: u64 = 1_000;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let now = T0 + WEEK;
    set_clocks(&[&alice, &bob], now);
    alice.sync();
    let offer = relay.stored(&key(&bob)).pop().unwrap().1;
    assert_eq!(offer.len(), 2048);
    bob.net.set_minute(Some(M));
    let receipts = |what: &str, want: usize| {
        let r = bob.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(lose(&addr, &relay, &alice, |len| len == 256), want, "{what}");
    };
    receipts("the delivery", 1);
    let answer = carriers(&bob, &alice).1;
    for (minute, want) in [(M, 1), (M, 0), (M, 0), (M + 1, 1), (M + 1, 0)] {
        bob.net.set_minute(Some(minute));
        inject(&addr, &bob, offer.clone());
        receipts(&format!("a repeat in minute {minute}"), want);
    }
    assert_eq!(carriers(&bob, &alice).1, answer, "no second answer");
    relay.stop();
}

/// The exported `send_message` refuses a carrier's id space (first byte
/// `q`, as the carriers' own ids of 34 bytes), as it refuses the network
/// layer's other ids; an id of the application's passes.
#[test]
fn the_carrier_ids_are_reserved() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let offer_like = carrier_id(client_id::OFFER_CARRIER, &[7; 32]);
    let answer_like = carrier_id(client_id::ANSWER_CARRIER, &[7; 32]);
    for id in [&b"q"[..], b"qo", b"qa", &offer_like, &answer_like, b"qx-anything"] {
        assert!(
            matches!(
                alice.core.send_message(handle(&bob), id.to_vec(), b"x".to_vec()),
                Err(CoreError::InvalidClientMessageId)
            ),
            "{id:?}"
        );
    }
    assert!(matches!(
        alice.core.send_message(handle(&bob), b"app-1".to_vec(), b"x".to_vec()),
        Ok(SendResult::Sent { .. })
    ));
    relay.stop();
}

/// The death of a process right after a carrier's commit, at each crash
/// point of the network layer's rekey, loses nothing and makes nothing
/// twice. Each death is told apart from a missing crash point by what the
/// store holds afterwards (what the rest of that round would have changed
/// is unchanged). The offer is due by the message count: a child process
/// reads the real clock.
#[cfg(unix)]
#[test]
fn a_death_right_after_a_carrier_is_committed_loses_nothing() {
    use super::network_crash::run_child;
    for point in ["rekey_after_offer", "rekey_after_answer", "rekey_receipted"] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = connected(&addr);
        let mut texts = Vec::new();
        while !status(&alice, &bob, unix_now()).offer_due {
            assert!(texts.len() < 50, "{point}: due by the count");
            let text = format!("t{}", texts.len());
            alice.send(&bob, &text, &text);
            texts.push(text);
        }
        let (alice, bob) = if point == "rekey_after_offer" {
            run_child(&alice, &addr, "sync", Some(point), &bob.pk);
            let alice = alice.restart(&addr);
            assert_eq!(carriers(&alice, &bob).0.len(), 1, "{point}: the offer and its carrier");
            assert!(status(&alice, &bob, unix_now()).offer_outstanding);
            assert!(!message_sizes(&relay, &bob).contains(&2048), "{point}: not sent yet");
            (alice, bob)
        } else {
            alice.sync();
            let offer = carriers(&alice, &bob).0;
            assert_eq!(offer.len(), 1);
            run_child(&bob, &addr, "sync", Some(point), &alice.pk);
            let bob = bob.restart(&addr);
            let s = status(&bob, &alice, unix_now());
            assert!(!message_sizes(&relay, &alice).contains(&2048), "{point}: no answer sent yet");
            if point == "rekey_after_answer" {
                assert_eq!(carriers(&bob, &alice).1.len(), 1, "{point}: the answer and its carrier");
                assert!(s.pending_secret_held && !s.answer_owed, "{point}");
            } else {
                let id: [u8; 32] = offer[0].as_slice().try_into().unwrap();
                assert!(carriers(&bob, &alice).1.is_empty(), "{point}: no answer yet");
                assert!(s.answer_owed && !s.pending_secret_held, "{point}");
                assert!(
                    bob.core.prior_send(&key(&alice), &client_id::receipt(&id, 0)).unwrap().is_some(),
                    "{point}: the receipt is committed"
                );
                assert!(
                    bob.core
                        .pending_committed(handle(&alice))
                        .unwrap()
                        .iter()
                        .any(|m| m.message_id[..] == offer[0][..]),
                    "{point}: the carrier waits to be acknowledged"
                );
            }
            (alice, bob)
        };
        complete(&alice, &bob, "t");
        for (d, peer) in [(&alice, &bob), (&bob, &alice)] {
            assert_eq!(status(d, peer, unix_now()).pq_epoch, 1, "{point}: one rekey, completed");
            assert_eq!(carriers(d, peer), (vec![], vec![]), "{point}");
        }
        texts.push("from alice".into());
        assert_eq!(bob.texts(&alice), texts, "{point}: every text once, in order");
        relay.stop();
    }
}
