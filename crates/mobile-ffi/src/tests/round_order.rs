//! The order of a round's sends (`NetworkMessenger::sync_round`,
//! docs/NET-MESSAGING.md section 7, "What a round sends before it reads"):
//! before the mailbox is read, only what the relay never accepted in this
//! process; what is due again, after the read. These tests pin what that
//! order must keep:
//!
//! - what was never sent goes before the read, also in a round whose read
//!   then fails or is cut short by the budget;
//! - after a restart, what is pending counts as never sent;
//! - a repeat is not held back by rounds that all begin their first
//!   publishing and end before their last one (an error in a send or in the
//!   read, or a budget a mailbox kept full uses up): the round after such a
//!   round sends what is due again before it reads (`repeats_owed`);
//! - a session's handshake follows the same rule as its OPEN;
//! - once a round has run to its end, the next one again sends no repeat
//!   before it reads.
//!
//! Test devices wait 0 before a repeat (`Device::new`), so every pending
//! message is due again in every round.

use std::time::Duration;

use super::net_harness::*;
use crate::network::wire::Envelope;
use crate::network::{scan_hook, Pass, BUDGET_EXHAUSTED};

/// The relay operation byte of FETCH_AFTER (`relay::protocol`): the first
/// request of a round's read.
const FETCH_AFTER: u8 = 6;

/// The relay operation byte of SEND (`relay::protocol`).
const SEND: u8 = 3;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

/// What is stored for `to`: (handshakes, message wires).
fn on_relay(relay: &relay::server::RelayHandle, to: &Device) -> (usize, Vec<Vec<u8>>) {
    let mut handshakes = 0;
    let mut messages = Vec::new();
    for (_, e) in relay.stored(&key(to)) {
        match Envelope::decode(&e) {
            Some(Envelope::Handshake { .. }) => handshakes += 1,
            Some(Envelope::Message { wire, .. }) => messages.push(wire),
            _ => {}
        }
    }
    (handshakes, messages)
}

/// Deletes everything stored for `to`, as a relay that lost it.
fn lose_all(relay: &relay::server::RelayHandle, addr: &str, to: &Device) {
    let seqs: Vec<u64> = relay.stored(&key(to)).into_iter().map(|(s, _)| s).collect();
    if !seqs.is_empty() {
        relay::client::Connection::connect(addr, Duration::from_secs(2))
            .unwrap()
            .delete(key(to), seqs)
            .unwrap();
    }
    assert!(relay.stored(&key(to)).is_empty());
}

/// Alice through `proxy`, Bob directly, with a session Alice started and
/// Bob accepted, settled.
fn through_proxy(addr: &str, proxy: &Proxy) -> (Device, Device) {
    let (alice, bob) = (Device::new(&proxy.addr, 1), Device::new(addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    settle(&[&alice, &bob]);
    (alice, bob)
}

/// One round of Alice whose read fails: the proxy drops its first
/// FETCH_AFTER, so the round ends with an error before its last publishing.
fn round_failing_at_the_read(alice: &Device, proxy: &Proxy) {
    proxy.arm(FETCH_AFTER, Cut::Request);
    let r = alice.sync();
    assert!(proxy.fired(), "the round reached its read");
    assert!(!r.errors.is_empty(), "the round failed at its read");
}

/// A text never sent goes before the read, though the read then fails. The
/// relay loses it; Alice's next rounds fail at the read too, before their
/// last publishing, and still send it again, each of them. Then a round
/// runs to its end: the text is delivered, and with that round the next
/// text is again sent once and not repeated before Bob's receipt is read.
#[test]
fn a_repeat_goes_when_every_round_fails_at_its_read() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let proxy = Proxy::start(&addr);
    let (alice, bob) = through_proxy(&addr, &proxy);

    alice.send(&bob, "t1", "never sent");
    let wire = pending_text_wire(&alice, &bob, "t1").expect("pending");
    round_failing_at_the_read(&alice, &proxy);
    assert_eq!(on_relay(&relay, &bob).1, vec![wire.clone()], "sent before the read");

    for i in 0..3 {
        lose_all(&relay, &addr, &bob);
        round_failing_at_the_read(&alice, &proxy);
        assert_eq!(
            on_relay(&relay, &bob).1,
            vec![wire.clone()],
            "round {i}: sent again, though no round reached its last publishing"
        );
    }

    settle(&[&bob, &alice]);
    assert_eq!(alice.undelivered(&bob), 0);
    assert_eq!(bob.texts(&alice), vec!["never sent"]);

    // That round ran to its end: what Alice sent before is again sent only
    // after her read, which here holds Bob's receipt.
    alice.send(&bob, "t2", "after a whole round");
    let wire2 = pending_text_wire(&alice, &bob, "t2").expect("pending");
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let r = bob.sync();
    assert_eq!((r.accepted, r.duplicates), (1, 0));
    let r = alice.sync();
    assert_eq!(r.delivered, 1, "the receipt was read");
    assert!(
        !on_relay(&relay, &bob).1.contains(&wire2),
        "not sent again before the read"
    );
    let r = bob.sync();
    assert_eq!((r.accepted, r.duplicates), (0, 0), "no duplicate for Bob");
    relay.stop();
}

/// Every round of Alice fails at its first send, before the read: the
/// proxy drops the relay's answer to the round's first SEND (the relay
/// stored the envelope; Alice sees the connection fail). A text she sent
/// before, which the relay then lost, is still sent again: a round that
/// began its first publishing and ended there owes its repeats as much as
/// one that ended in the read.
#[test]
fn a_repeat_goes_when_every_round_fails_at_its_first_send() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let proxy = Proxy::start(&addr);
    let (alice, bob) = through_proxy(&addr, &proxy);

    alice.send(&bob, "t1", "sent before");
    let t1 = pending_text_wire(&alice, &bob, "t1").expect("pending");
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(on_relay(&relay, &bob).1, vec![t1.clone()]);
    lose_all(&relay, &addr, &bob);

    alice.send(&bob, "t2", "never sent");
    let t2 = pending_text_wire(&alice, &bob, "t2").expect("pending");
    let failing_round = || {
        proxy.arm(SEND, Cut::Response);
        let r = alice.sync();
        assert!(proxy.fired(), "the round reached a send");
        assert!(!r.errors.is_empty(), "the round failed at that send");
    };
    // The round after a whole one sends only what was never sent: t2, whose
    // answer is lost, so the round ends there.
    failing_round();
    assert_eq!(on_relay(&relay, &bob).1, vec![t2.clone()], "only the new text");
    // That round ended before its last publishing: the next one sends t1
    // again before anything else, though it fails at that send too; and so
    // does each round after, whose copy the relay loses again.
    for i in 0..3 {
        failing_round();
        assert!(on_relay(&relay, &bob).1.contains(&t1), "round {i}: t1 sent again");
        lose_all(&relay, &addr, &bob);
    }

    settle(&[&bob, &alice]);
    assert_eq!(alice.undelivered(&bob), 0);
    let mut texts = bob.texts(&alice);
    texts.sort();
    assert_eq!(texts, vec!["never sent", "sent before"], "each read once");
    relay.stop();
}

/// A mailbox a stranger keeps from being read in one round's budget (here:
/// one message of a contact with no session, which stays on the relay, and
/// a read slowed past the budget) cuts every round of Alice short before
/// its last publishing. A text she sent is still sent again in each of
/// those rounds, and Bob's receipt, read in a round that is cut short too,
/// delivers it.
#[test]
fn a_repeat_goes_when_the_budget_cuts_every_round_short() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let carol = Device::new(&addr, 3);
    alice.knows(&carol);
    let wire = [&[0u8; 4][..], &[7u8; 36 + FORGED_BODY]].concat();
    inject(&addr, &alice, Envelope::Message { sender: key(&carol), wire }.encode());

    alice
        .net
        .set_limits(Duration::from_secs(2), Duration::from_millis(400), Duration::from_secs(300));
    scan_hook::set(|pass, page| {
        if pass == Pass::Handshakes && page == 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
    });
    let cut_round = || {
        let r = alice.sync();
        assert_eq!(r.errors, vec![BUDGET_EXHAUSTED.to_string()], "cut short");
        r
    };

    alice.send(&bob, "t1", "behind a slow mailbox");
    let text = pending_text_wire(&alice, &bob, "t1").expect("pending");
    cut_round();
    assert_eq!(on_relay(&relay, &bob).1, vec![text.clone()], "sent before the read");
    for i in 0..2 {
        lose_all(&relay, &addr, &bob);
        cut_round();
        assert_eq!(on_relay(&relay, &bob).1, vec![text.clone()], "round {i}: sent again");
    }

    let r = bob.sync();
    assert_eq!((r.accepted, r.duplicates), (1, 0));
    let r = cut_round();
    assert_eq!(r.delivered, 1, "the receipt is read in a round cut short");
    assert_eq!(alice.undelivered(&bob), 0);
    scan_hook::clear();
    relay.stop();
}

/// After a restart nothing counts as sent: the first round sends what is
/// pending before it reads, though its read then fails.
#[test]
fn after_a_restart_the_first_round_sends_what_is_pending_before_the_read() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let proxy = Proxy::start(&addr);
    let (alice, bob) = through_proxy(&addr, &proxy);
    alice.send(&bob, "t1", "sent before the restart");
    let wire = pending_text_wire(&alice, &bob, "t1").expect("pending");
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    lose_all(&relay, &addr, &bob);

    let alice = alice.restart(&proxy.addr);
    round_failing_at_the_read(&alice, &proxy);
    assert_eq!(on_relay(&relay, &bob).1, vec![wire]);
    settle(&[&bob, &alice]);
    assert_eq!(alice.undelivered(&bob), 0);
    relay.stop();
}

/// A new session's handshake and its OPEN go before the read, as anything
/// never sent; sent again, both go in the same publishing, also when every
/// round fails at its read. The session is then made as usual.
#[test]
fn a_handshake_and_its_open_go_together_before_and_after_the_read() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let proxy = Proxy::start(&addr);
    let (alice, bob) = (Device::new(&proxy.addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();

    round_failing_at_the_read(&alice, &proxy);
    let (handshakes, messages) = on_relay(&relay, &bob);
    assert_eq!((handshakes, messages.len()), (1, 1), "handshake and OPEN before the read");
    for i in 0..2 {
        lose_all(&relay, &addr, &bob);
        round_failing_at_the_read(&alice, &proxy);
        let (handshakes, messages) = on_relay(&relay, &bob);
        assert_eq!((handshakes, messages.len()), (1, 1), "round {i}: both sent again");
    }

    settle(&[&alice, &bob]);
    alice.send(&bob, "t1", "on the new session");
    settle(&[&alice, &bob]);
    assert_eq!(bob.texts(&alice), vec!["on the new session"]);
    assert_eq!(alice.undelivered(&bob), 0);
    relay.stop();
}
