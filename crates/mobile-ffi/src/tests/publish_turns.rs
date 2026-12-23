//! The contacts take turns in what a round sends (`outbox::publish_pending`,
//! docs/NET-MESSAGING.md section 7, "The contacts take turns"). A contact
//! with more due than a round's budget sends must not keep the contacts
//! after it waiting round after round:
//!
//! - a publishing the budget cuts among the messages of the contact it
//!   started with has the next one start at the contact after it, whether
//!   it sends repeats or what was never sent; so has one an error ends
//!   there;
//! - one that ends at a contact it reached later has the next start with
//!   that contact;
//! - one that reaches its end has the next start at the first contact.
//!
//! Test devices wait 0 before a repeat (`Device::new`), so everything Alice
//! sent before is due again in every round. Her first contact, `busy`, never
//! reads its mailbox, and her sends are slowed so that a round's budget
//! cannot send all that waits for it.

use std::time::Duration;

use super::net_harness::*;
use crate::network::BUDGET_EXHAUSTED;

/// Texts waiting for `busy`: at 40 ms a send or more, at least four times a
/// 300 ms budget.
const BACKLOG: usize = 30;

/// Rounds within which every contact must have had its turn. Three are
/// enough unless the machine is so loaded that a round's budget ends before
/// its first send.
const ROUNDS: usize = 20;

/// Alice, reached through `via`, with a settled session to each of `n`
/// contacts, which are returned in the order Alice's rounds take them.
fn alice_and(n: u8, addr: &str, via: &str) -> (Device, Vec<Device>) {
    let alice = Device::new(via, 1);
    let mut others: Vec<Device> = (2..2 + n).map(|byte| Device::new(addr, byte)).collect();
    for o in &others {
        alice.knows(o);
        o.knows(&alice);
        o.net.publish_prekeys().unwrap();
        alice.net.start_session(o.pk.clone()).unwrap();
    }
    settle(&std::iter::once(&alice).chain(&others).collect::<Vec<_>>());
    let order = alice.core.contacts().unwrap();
    others.sort_by_key(|o| order.iter().position(|pk| *pk == o.pk));
    (alice, others)
}

/// Commits `BACKLOG` texts for `busy`, `b0` first.
fn queue_backlog(alice: &Device, busy: &Device) {
    for i in 0..BACKLOG {
        alice.send(busy, &format!("b{i}"), "for a contact that is away");
    }
}

/// From now on a send of Alice takes at least 40 ms and her round has
/// 300 ms.
fn slow_rounds(alice: &Device, log: &SendLog) {
    log.slow_sends(Duration::from_millis(40));
    alice
        .net
        .set_limits(Duration::from_secs(2), Duration::from_millis(300), Duration::from_secs(300));
}

/// Back to sends that do not wait and a budget no round here uses up.
fn fast_rounds(alice: &Device, log: &SendLog) {
    log.slow_sends(Duration::ZERO);
    alice
        .net
        .set_limits(Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(300));
}

/// The message wires one round of Alice sent, in order, and its errors.
fn round(alice: &Device, log: &SendLog) -> (Vec<Vec<u8>>, Vec<String>) {
    let before = log.messages().len();
    let r = alice.sync();
    (log.messages().split_off(before), r.errors)
}

/// One round of Alice, which its budget must cut short; what it sent.
fn cut_round(alice: &Device, log: &SendLog) -> Vec<Vec<u8>> {
    let (sent, errors) = round(alice, log);
    assert_eq!(errors, [BUDGET_EXHAUSTED], "cut short");
    sent
}

/// Rounds of Alice, each cut short, until `done`.
fn cut_rounds_until(alice: &Device, log: &SendLog, what: &str, done: impl Fn() -> bool) {
    for _ in 0..ROUNDS {
        if done() {
            return;
        }
        cut_round(alice, log);
    }
    assert!(done(), "{what}: not in {ROUNDS} rounds");
}

/// Alice's `BACKLOG` texts for `busy` were all sent once, and her last
/// round was cut short among their repeats.
fn cut_among_repeats(alice: &Device, busy: &Device, log: &SendLog) {
    queue_backlog(alice, busy);
    assert!(alice.sync().errors.is_empty());
    slow_rounds(alice, log);
    for _ in 0..ROUNDS {
        if !cut_round(alice, log).is_empty() {
            return;
        }
    }
    panic!("no round sent a repeat");
}

/// The finding: while `busy` is away with more texts than a round's budget
/// sends again, a new text for each contact after it still goes, and is
/// delivered.
#[test]
fn a_new_text_is_not_held_back_by_another_contacts_repeats() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, others) = alice_and(3, &addr, &log.addr);
    let (busy, after) = others.split_first().unwrap();
    cut_among_repeats(&alice, busy, &log);

    for o in after {
        alice.send(o, "t1", "new, for another contact");
    }
    cut_rounds_until(&alice, &log, "the new texts", || {
        after.iter().all(|o| !stored_messages(&relay, o).is_empty())
    });
    for o in after {
        assert!(o.sync().errors.is_empty());
        assert_eq!(o.texts(&alice), vec!["new, for another contact"]);
    }
    assert_eq!(alice.undelivered(busy), BACKLOG, "still waiting for the contact that is away");
    relay.stop();
}

/// Alice's receipts go too: a text of `late` reads delivered there, though
/// every round of Alice is cut short.
#[test]
fn a_receipt_is_not_held_back_by_another_contacts_repeats() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, others) = alice_and(2, &addr, &log.addr);
    let [busy, late] = &others[..] else { unreachable!() };
    cut_among_repeats(&alice, busy, &log);

    late.send(&alice, "q1", "do you read me");
    assert!(late.sync().errors.is_empty());
    cut_rounds_until(&alice, &log, "the receipt", || {
        assert!(late.sync().errors.is_empty());
        late.undelivered(&alice) == 0
    });
    assert_eq!(alice.texts(late), vec!["do you read me"]);
    relay.stop();
}

/// A repeat has its turn too: the relay lost a text Alice had sent to
/// `late`, and she sends it again though `busy`'s repeats alone are more
/// than a round sends.
#[test]
fn a_repeat_is_not_held_back_by_another_contacts_repeats() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, others) = alice_and(2, &addr, &log.addr);
    let [busy, late] = &others[..] else { unreachable!() };
    alice.send(late, "r1", "sent once, then lost");
    let text = pending_text_wire(&alice, late, "r1").expect("pending");
    queue_backlog(&alice, busy);
    assert!(alice.sync().errors.is_empty());
    assert_eq!(stored_messages(&relay, late), vec![text.clone()]);
    let key: [u8; 32] = late.pk.as_slice().try_into().unwrap();
    let stored = relay.stored(&key).into_iter().map(|(seq, _)| seq).collect();
    relay::client::Connection::connect(&addr, Duration::from_secs(2))
        .unwrap()
        .delete(key, stored)
        .unwrap();
    assert!(stored_messages(&relay, late).is_empty(), "the relay lost it");

    slow_rounds(&alice, &log);
    cut_rounds_until(&alice, &log, "the repeat", || !stored_messages(&relay, late).is_empty());
    assert_eq!(stored_messages(&relay, late), vec![text]);
    relay.stop();
}

/// What was never sent takes turns as well (after a restart everything
/// pending counts as that): a text for `late` is on the relay before
/// `busy`'s are all there.
#[test]
fn what_was_never_sent_takes_turns_too() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, others) = alice_and(2, &addr, &log.addr);
    let [busy, late] = &others[..] else { unreachable!() };
    queue_backlog(&alice, busy);
    alice.send(late, "n1", "never sent");

    slow_rounds(&alice, &log);
    cut_rounds_until(&alice, &log, "the text", || !stored_messages(&relay, late).is_empty());
    let of_busy = stored_messages(&relay, busy).len();
    assert!(of_busy < BACKLOG, "before the other contact's were all sent: {of_busy}");
    relay.stop();
}

/// One whole round of Alice: what it sent before its read and after it. The
/// round after a cut one sends what is due before its read too
/// (`repeats_owed`), so here everything pending goes in each half.
fn whole_round(alice: &Device, log: &SendLog) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    fast_rounds(alice, log);
    let (mut sent, errors) = round(alice, log);
    assert!(errors.is_empty(), "{errors:?}");
    let after = sent.split_off(sent.len() / 2);
    (sent, after)
}

/// The wires of `busy`'s texts, in the order they were committed.
fn backlog_wires(alice: &Device, busy: &Device) -> Vec<Vec<u8>> {
    (0..BACKLOG)
        .map(|i| pending_text_wire(alice, busy, &format!("b{i}")).expect("pending"))
        .collect()
}

/// After a cut among the messages of the contact the publishing started
/// with, the next one takes the second contact, the third, then the first;
/// as it reaches its end, the round's other publishing starts at the first
/// contact again, and so does the next round.
#[test]
fn a_cut_at_the_contact_that_started_passes_the_turn_on() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, others) = alice_and(3, &addr, &log.addr);
    let [busy, second, third] = &others[..] else { unreachable!() };
    queue_backlog(&alice, busy);
    alice.send(second, "t2", "for the second");
    alice.send(third, "t3", "for the third");
    let t2 = pending_text_wire(&alice, second, "t2").expect("pending");
    let t3 = pending_text_wire(&alice, third, "t3").expect("pending");
    let backlog = backlog_wires(&alice, busy);
    assert!(alice.sync().errors.is_empty());

    // Rounds, each cut short, until one that started with `busy`.
    slow_rounds(&alice, &log);
    let started_there = (0..ROUNDS).any(|_| cut_round(&alice, &log).first() == Some(&backlog[0]));
    assert!(started_there, "no round started with the contact that is away");

    let (before_the_read, after_the_read) = whole_round(&alice, &log);
    assert!(
        before_the_read == [&[t2.clone(), t3.clone()], &backlog[..]].concat(),
        "from the contact after the one that started"
    );
    let in_order = [&backlog[..], &[t2, t3]].concat();
    assert!(after_the_read == in_order, "from the first contact again");
    // Nothing owed now: this round sends again only after its read.
    let (sent, errors) = round(&alice, &log);
    assert!(errors.is_empty(), "{errors:?}");
    assert!(sent == in_order, "and in the next round");
    relay.stop();
}

/// A contact reached after others, with what was left of the budget,
/// is not passed over when the budget ends among its messages: the next
/// publishing starts with it. (Passed over each time, a contact whose texts
/// are due again by its next turn would send the same first few for ever,
/// and never the new ones behind them.)
#[test]
fn a_cut_at_a_contact_reached_later_gives_it_the_next_start() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, others) = alice_and(3, &addr, &log.addr);
    let [first, second, busy] = &others[..] else { unreachable!() };
    alice.send(first, "t1", "for the first");
    alice.send(second, "t2", "for the second");
    queue_backlog(&alice, busy);
    let t1 = pending_text_wire(&alice, first, "t1").expect("pending");
    let t2 = pending_text_wire(&alice, second, "t2").expect("pending");
    let backlog = backlog_wires(&alice, busy);
    assert!(alice.sync().errors.is_empty());

    // Rounds, each cut short, until one that started with the first contact
    // ended among `busy`'s texts. Slower sends and a longer budget than
    // elsewhere, so that the two sends before those leave it room on a
    // loaded machine too; still at most half of the backlog fits.
    log.slow_sends(Duration::from_millis(100));
    alice
        .net
        .set_limits(Duration::from_secs(2), Duration::from_millis(1500), Duration::from_secs(300));
    let ended_there = (0..ROUNDS).any(|_| {
        let sent = cut_round(&alice, &log);
        sent.first() == Some(&t1) && sent.iter().any(|w| backlog.contains(w))
    });
    assert!(ended_there, "no round reached the texts of the contact that is away");

    let (before_the_read, after_the_read) = whole_round(&alice, &log);
    assert!(
        before_the_read == [&backlog[..], &[t1.clone(), t2.clone()]].concat(),
        "from the contact it ended at"
    );
    assert!(after_the_read == [&[t1, t2], &backlog[..]].concat(), "from the first contact again");
    relay.stop();
}

/// The contact whose turn it was is deleted: the next publishing starts at
/// the first contact.
#[test]
fn the_turn_of_a_deleted_contact_is_the_first_contacts() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, others) = alice_and(2, &addr, &log.addr);
    let [busy, late] = &others[..] else { unreachable!() };
    cut_among_repeats(&alice, busy, &log);
    alice.net.delete_contact(late.pk.clone()).unwrap();
    let backlog = backlog_wires(&alice, busy);
    let (before_the_read, after_the_read) = whole_round(&alice, &log);
    assert!(before_the_read == backlog && after_the_read == backlog);
    relay.stop();
}

/// An error passes the turn on like the budget: every round of Alice fails
/// at its first send (the relay's answer to it is lost), and still the
/// second contact's text goes in the round after the first contact's, and
/// the first contact's again in the one after that.
#[test]
fn an_error_among_one_contacts_messages_passes_the_turn_on() {
    /// The relay operation byte of SEND (`relay::protocol`).
    const SEND: u8 = 3;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let proxy = Proxy::start(&addr);
    let (alice, others) = alice_and(2, &addr, &proxy.addr);
    let [first, second] = &others[..] else { unreachable!() };
    alice.send(first, "t1", "for the first");
    alice.send(second, "t2", "for the second");
    let on_relay = || (stored_messages(&relay, first).len(), stored_messages(&relay, second).len());
    let failing_round = || {
        proxy.arm(SEND, Cut::Response);
        let r = alice.sync();
        assert!(proxy.fired(), "the round reached a send");
        assert!(!r.errors.is_empty(), "and failed there");
    };

    failing_round();
    assert_eq!(on_relay(), (1, 0));
    failing_round();
    assert_eq!(on_relay(), (1, 1), "the second contact's turn");
    let key: [u8; 32] = first.pk.as_slice().try_into().unwrap();
    let stored = relay.stored(&key).into_iter().map(|(seq, _)| seq).collect();
    relay::client::Connection::connect(&addr, Duration::from_secs(2))
        .unwrap()
        .delete(key, stored)
        .unwrap();
    failing_round();
    assert_eq!(on_relay(), (1, 1), "the first contact's again");

    settle(&[first, second, &alice]);
    assert_eq!(first.texts(&alice), vec!["for the first"]);
    assert_eq!(second.texts(&alice), vec!["for the second"]);
    relay.stop();
}
