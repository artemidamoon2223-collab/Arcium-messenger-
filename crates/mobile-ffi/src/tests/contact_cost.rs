//! What a contact can make this device spend: the unread count of the
//! contact list, a GONE message, the envelopes of one mailbox page, and a
//! refusal (docs/NET-MESSAGING.md, sections 7 and 10).

use std::time::Duration;

use core_storage::StorageError;

use super::net_harness::*;
use super::restart::{key, meet, round, rounds, say, session, talking, waiting};
use crate::messaging_api::outbox_reads;
use crate::network::chat::{switch_seen_key, test_hooks, ChatSessionState, MAX_UNREAD};
use crate::network::wire::{client_id, Envelope, Payload};
use crate::network::{envelope_hook, NetworkMessenger, Pass, BUDGET_EXHAUSTED};

// Flag bits of a stored chat record (`network/chat.rs`).
const FLAG_ACCEPT_ONLY: u8 = 4;
const FLAG_CONFLICT: u8 = 16;
const FLAG_RESTART: u8 = 64;
const FLAG_SWITCH_WAIT: u8 = 128;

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

/// With no time at all left, a round still works one envelope through, and
/// the next one goes on behind it, also when that envelope stays on the
/// relay. Bob's mailbox starts with messages "from" Carol, who has no session
/// with him, so each is kept; Alice's text lies behind them.
#[test]
fn a_round_cut_within_a_page_goes_on_behind_what_it_kept() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let carol = Device::new(&addr, 3);
    bob.knows(&carol);
    let sender: [u8; 32] = carol.pk.as_slice().try_into().unwrap();
    const KEPT: u32 = 4;
    for i in 0..KEPT {
        let wire = [&i.to_be_bytes()[..], &[7u8; 36 + FORGED_BODY]].concat();
        inject(&addr, &bob, Envelope::Message { sender, wire }.encode());
    }
    alice.send(&bob, "a1", "behind the kept ones");
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);

    let net = NetworkMessenger::new(bob.core.clone(), addr, 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::ZERO, Duration::from_secs(300));
    net.set_page_grace(Duration::ZERO);
    for i in 0..KEPT {
        let r = net.sync();
        assert_eq!((r.deferred, r.accepted), (1, 0), "round {i}: one kept envelope: {r:?}");
    }
    let r = net.sync();
    assert_eq!((r.deferred, r.accepted), (0, 1), "then the text: {r:?}");
    assert_eq!(bob.texts(&alice), ["behind the kept ones"]);
    relay.stop();
}

/// The handshake pass is cut the same way: three handshakes of strangers lie
/// ahead of Alice's, and her first message ahead of them all. With no time
/// left each round takes one handshake. Her message is read without its
/// handshake and kept, and read again once hers was reached: then the session
/// opens.
#[test]
fn a_cut_handshake_pass_goes_on_and_loses_no_first_message() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    alice.sync();
    let (mut first, mut handshake) = (None, None);
    for (_, env) in relay.stored(&bob.pk.as_slice().try_into().unwrap()) {
        let env = env.as_slice().to_vec();
        match Envelope::decode(&env) {
            Some(Envelope::Message { .. }) => first = Some(env),
            Some(Envelope::Handshake { handshake: h, .. }) => handshake = Some((env, h)),
            _ => panic!("unexpected envelope"),
        }
    }
    let (genuine, bytes) = handshake.expect("a handshake");
    const STRANGERS: u8 = 3;
    // A mailbox of its own, in the order this test needs.
    let other = start_relay();
    let addr = other.addr().to_string();
    inject(&addr, &bob, first.expect("a first message"));
    for i in 1..=STRANGERS {
        inject(&addr, &bob, Envelope::Handshake { sender: [i; 32], handshake: bytes.clone() }.encode());
    }
    inject(&addr, &bob, genuine);

    let net = NetworkMessenger::new(bob.core.clone(), addr, 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::ZERO, Duration::from_secs(300));
    net.set_page_grace(Duration::ZERO);
    for i in 0..STRANGERS {
        let r = net.sync();
        assert_eq!((r.dropped, r.sessions_accepted), (1, 0), "round {i}: one handshake: {r:?}");
    }
    let mut accepted = 0;
    for _ in 0..3 {
        accepted += net.sync().sessions_accepted;
    }
    assert_eq!(accepted, 1, "her first message opens the session");
    relay.stop();
    other.stop();
}

/// A round with budget left works a page through to its end, whatever the
/// time past the budget is: that time is added to the budget, not a bound of
/// its own.
#[test]
fn a_page_is_not_cut_while_the_round_has_budget() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (bob, alice) = connected(&addr);
    for i in 0..5 {
        alice.send(&bob, &format!("m{i}"), &format!("text {i}"));
    }
    alice.sync();
    let net = NetworkMessenger::new(bob.core.clone(), addr, 0, 2000);
    net.set_page_grace(Duration::ZERO);
    let r = net.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.accepted, 5);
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
    // What a conflict resolution cut off by a crash leaves beside a session
    // of our own: the start this refusal causes must not wait for Bob's.
    alice.net.set_flags_for_test(&bob.pk, FLAG_CONFLICT | FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT);
    let seen = switch_seen_key(&key(&bob));
    alice.core.store.lock().unwrap().put(&seen, &1u64.to_be_bytes()).unwrap();
    let handshakes = waiting(&relay, &bob).0;

    let spent = NetworkMessenger::new(alice.core.clone(), addr.clone(), 0, 2000);
    spent.set_limits(Duration::from_secs(2), Duration::ZERO, Duration::from_secs(300));
    let r = spent.sync();
    assert_eq!(r.errors, [BUDGET_EXHAUSTED], "{r:?}");
    assert_eq!(waiting(&relay, &alice).1, 0, "the refusal was read");
    assert_eq!(session(&alice, &bob), ChatSessionState::None, "given up, and none started");
    assert_eq!(waiting(&relay, &bob).0, handshakes, "nothing sent");
    let left = alice.core.store.lock().unwrap().get(&seen);
    assert!(matches!(left, Err(StorageError::NotFound)), "the wait ended, and its record with it");
    let hex: String = bob.pk.iter().map(|b| format!("{b:02x}")).collect();
    let meta = alice.core.store.lock().unwrap().get(&format!("chat-meta:v1/{hex}")).unwrap();
    assert_eq!(meta[17], FLAG_RESTART, "of the stored flags, only the new start is left");

    round(&[&alice]);
    assert_eq!(
        session(&alice, &bob),
        ChatSessionState::AwaitingPeer,
        "started by the next round, and no conflict left"
    );
    rounds(&[&bob, &alice], 4);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert_eq!(session(&bob, &alice), ChatSessionState::Established);
    relay.stop();
}
