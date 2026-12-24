//! What a contact can make this device spend: the unread count of the
//! contact list, a GONE message, the envelopes of one mailbox page, and a
//! refusal (docs/NET-MESSAGING.md, sections 7 and 10).

use std::time::Duration;

use super::net_harness::*;
use super::restart::{meet, round, rounds, say, session, talking, waiting};
use crate::messaging_api::outbox_reads;
use crate::network::chat::{test_hooks, ChatSessionState, FLAG_RESTART, MAX_UNREAD};
use crate::network::wire::{client_id, Payload};
use crate::network::{envelope_hook, NetworkMessenger, Pass, BUDGET_EXHAUSTED};

/// A contact piles up more unread texts than the count shows. The count
/// stops at its cap, and so do the entries read for it: opening the contact
/// list costs the same however many there are.
#[test]
fn the_unread_count_stops_at_its_cap_and_reads_no_further() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    meet(&alice, &bob);
    round(&[&alice, &bob]);
    let cap = MAX_UNREAD as usize;
    let sent = cap + 30;
    for i in 0..sent {
        say(&bob, &alice, &format!("b{i}"), &format!("text {i}"));
        if i % 20 == 19 || i + 1 == sent {
            rounds(&[&bob, &alice], 2);
        }
    }
    let history = alice.net.chat_entries(bob.pk.clone()).unwrap();
    assert_eq!(history.len(), sent);

    test_hooks::take_unread_reads();
    let c = alice.net.conversation(bob.pk.clone()).unwrap();
    assert_eq!(c.unread, MAX_UNREAD, "the cap: this many or more");
    assert_eq!(test_hooks::take_unread_reads(), cap, "and nothing read past it");
    assert_eq!(c.seen_seq, 0);
    assert_eq!(c.last.map(|e| e.seq), Some(sent as u64), "the newest entry, read by its number");

    alice.net.mark_seen(bob.pk.clone()).unwrap();
    let c = alice.net.conversation(bob.pk.clone()).unwrap();
    assert_eq!((c.unread, c.seen_seq), (0, sent as u64));
    assert_eq!(test_hooks::take_unread_reads(), 0);

    // Below the cap the count is exact, own texts among them not counted.
    say(&alice, &bob, "a0", "own");
    for i in 0..3 {
        say(&bob, &alice, &format!("more{i}"), "more");
    }
    rounds(&[&bob, &alice], 2);
    let c = alice.net.conversation(bob.pk.clone()).unwrap();
    assert_eq!((c.unread, c.seen_seq), (3, sent as u64));
    assert_eq!(test_hooks::take_unread_reads(), 4);
    relay.stop();
}

/// One round of Alice in which `gones` GONE messages of Bob arrive, the
/// first naming a text she has pending: how often the round read her whole
/// outbox.
fn outbox_reads_of_a_round_with(gones: u8) -> usize {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    settle(&[&alice, &bob]);
    let to_alice = crate::local_session_handle(alice.pk.clone()).unwrap();
    let named = <[u8; 32]>::try_from(alice.send(&bob, "n", "named").as_slice()).unwrap();
    let kept = alice.send(&bob, "k", "kept");
    for i in 0..gones {
        let ids = if i == 0 { vec![named, [0x55; 32]] } else { vec![[i; 32]] };
        bob.core
            .send_committed(to_alice, &client_id::gone(&ids, 0), &Payload::Gone(ids.clone()).encode().unwrap())
            .unwrap();
    }
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    outbox_reads::take();
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let reads = outbox_reads::take();
    assert_eq!(r.accepted, u32::from(gones), "every GONE was read");
    assert_eq!(alice.net.undelivered(bob.pk.clone()).unwrap(), vec![kept], "the named text is given up");
    relay.stop();
    reads
}

/// A GONE message looks each id it names up by itself. Reading the whole
/// outbox for each GONE let a contact that sends many of them make a round
/// cost their number times the outbox's size.
#[test]
fn a_gone_message_does_not_read_the_whole_outbox() {
    assert_eq!(outbox_reads_of_a_round_with(1), outbox_reads_of_a_round_with(6));
}

/// The envelopes of one page are worked through past the round's budget for
/// a bounded time only. Each of Bob's envelopes here takes 60 ms, the budget
/// and the time a page gets past it are 300 ms: a round stops within its
/// first page, says so, and the next rounds go on from there. Before, a page
/// in hand was always finished, whatever its envelopes cost.
#[test]
fn a_page_of_costly_envelopes_is_cut_and_the_next_rounds_finish_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (bob, alice) = connected(&addr);
    const N: usize = 30;
    for i in 0..N {
        alice.send(&bob, &format!("m{i}"), &format!("text {i}"));
    }
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);

    let net = NetworkMessenger::new(bob.core.clone(), addr, 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::from_millis(300), Duration::from_secs(300));
    net.set_page_grace(Duration::from_millis(300));
    envelope_hook::set(|pass| {
        if pass == Pass::Messages {
            std::thread::sleep(Duration::from_millis(60));
        }
    });
    let (mut accepted, mut duplicates, mut rounds) = (0, 0, 0);
    while accepted < N as u32 && rounds < 40 {
        let r = net.sync();
        rounds += 1;
        assert!(r.accepted >= 1, "every round moves on: {r:?}");
        assert!(r.accepted <= 8, "a round stops within its page: {r:?}");
        accepted += r.accepted;
        duplicates += r.duplicates;
        // Only the round that finds little enough left runs to its end.
        if accepted < N as u32 {
            assert_eq!(r.errors, [BUDGET_EXHAUSTED], "and says so");
        }
    }
    envelope_hook::clear();
    assert_eq!((accepted, duplicates), (N as u32, 0), "every text once, in {rounds} rounds");
    let texts = bob.texts(&alice);
    assert_eq!(texts.len(), N);
    for i in 0..N {
        assert!(texts.contains(&format!("text {i}")), "text {i}");
    }
    relay.stop();
}

/// A refusal read in a round whose budget is spent gives the refused session
/// up and opens no connection for a new one: the next conversation round
/// starts it, also with no text queued. (The scene is that of
/// `restart::a_restart_the_contact_can_no_longer_answer_is_refused_and_made_again`.)
#[test]
fn a_refusal_read_past_the_budget_leaves_the_new_start_to_the_next_round() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking(&addr);
    let carol = Device::new(&addr, 3);
    meet(&carol, &bob);
    say(&carol, &bob, "c1", "hello bob");
    round(&[&carol]);
    alice.net.reset_session(bob.pk.clone()).unwrap();
    round(&[&alice]);
    round(&[&bob]);
    rounds(&[&alice, &bob], 1);
    assert!(waiting(&relay, &alice).1 >= 1, "the restart is refused");
    assert_eq!(session(&alice, &bob), ChatSessionState::AwaitingPeer, "the refused one");
    // The reset asked for a start at every round; without that, only the
    // refusal can.
    alice.net.clear_flags_for_test(&bob.pk, FLAG_RESTART);
    let handshakes = waiting(&relay, &bob).0;

    let spent = NetworkMessenger::new(alice.core.clone(), addr.clone(), 0, 2000);
    spent.set_limits(Duration::from_secs(2), Duration::ZERO, Duration::from_secs(300));
    let r = spent.sync();
    assert_eq!(r.errors, [BUDGET_EXHAUSTED], "{r:?}");
    assert_eq!(waiting(&relay, &alice).1, 0, "the refusal was read");
    assert_eq!(session(&alice, &bob), ChatSessionState::None, "given up, and none started");
    assert_eq!(waiting(&relay, &bob).0, handshakes, "nothing sent");

    round(&[&alice]);
    assert_eq!(session(&alice, &bob), ChatSessionState::AwaitingPeer, "started by the next round");
    rounds(&[&bob, &alice], 4);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert_eq!(session(&bob, &alice), ChatSessionState::Established);
    relay.stop();
}
