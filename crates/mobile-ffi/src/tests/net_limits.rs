//! R-4 and R-5: time bounds of the network layer and retransmission backoff
//! (docs/NET-MESSAGING.md, section 7). The bounds are scaled down here with
//! `NetworkMessenger::set_limits`; the production values are 30 s per
//! request, 120 s per round and 5 minutes between retransmissions.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::net_harness::*;
use crate::network::wire::Envelope;
use crate::network::{scan_hook, NetworkMessenger, Pass, BUDGET_EXHAUSTED};
use relay::protocol::{read_frame, write_frame, MAX_FETCH};
use sha2::{Digest, Sha256};

/// A relay that answers every request with a frame header announcing 1 MiB
/// and then sends one byte every 100 ms: each read succeeds within any
/// per-read timeout, so only a bound on the request as a whole ends it.
fn trickle_relay() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&(1024u32 * 1024).to_be_bytes());
                loop {
                    std::thread::sleep(Duration::from_millis(100));
                    if s.write_all(&[0]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// A transparent proxy to `relay` that holds every response for `delay`.
pub(super) fn slow_relay(relay: &str, delay: Duration) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let target = relay.to_string();
    std::thread::spawn(move || {
        for mut client in listener.incoming().flatten() {
            let target = target.clone();
            std::thread::spawn(move || {
                let Ok(mut server) = TcpStream::connect(&target) else {
                    return;
                };
                while let Ok(Some(req)) = read_frame(&mut client) {
                    if write_frame(&mut server, &req).is_err() {
                        break;
                    }
                    let Ok(Some(resp)) = read_frame(&mut server) else {
                        break;
                    };
                    std::thread::sleep(delay);
                    if write_frame(&mut client, &resp).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// L1. The trickling relay of the 2026-11-10 review: before the per-request
/// deadline, a sync with a 300 ms timeout did not return within 20 s (one
/// 1 MiB frame at this rate takes about 29 hours). Now it returns, with an
/// error, within the deadline (1 s here) plus a margin.
#[test]
fn a_trickling_relay_cannot_hold_a_round_past_the_request_deadline() {
    let addr = trickle_relay();
    let device = Device::new(&addr, 9);
    let net = NetworkMessenger::new(device.core.clone(), addr, 0, 300);
    net.set_limits(Duration::from_secs(1), Duration::from_secs(120), Duration::from_secs(300));
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    std::thread::spawn(move || {
        let _ = tx.send(net.sync().errors);
    });
    let errors = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("sync must return within the request deadline plus a margin");
    let took = started.elapsed();
    assert!(!errors.is_empty(), "a request that ran out is an error");
    assert!(took < Duration::from_secs(3), "took {took:?}");
}

/// L2 and progress on a slow link. Every relay answer takes 150 ms and a
/// round may spend 1 s on the relay. 300 texts wait in the mailbox (two
/// pages). A round runs out of budget, says so in its report, and keeps what
/// it processed; the following rounds continue. Every text arrives exactly
/// once. The report line is not a network error: the application treats a
/// line starting with `network:` as an unreachable relay (shows the link as
/// offline and slows its rounds down, `MessengerService.NETWORK_ERROR`).
#[test]
fn a_slow_relay_ends_rounds_at_the_budget_and_every_text_still_arrives_once() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    // The device that starts the session is the one that offers new keys
    // (version 3), and it offers them once it has sent 50 messages. The
    // sender of the many texts here is therefore the one that accepted the
    // session, so no rekey message joins the ones this test counts.
    let (bob, alice) = connected(&addr);
    const N: usize = 300;
    for i in 0..N {
        alice.send(&bob, &format!("m{i}"), &format!("text {i}"));
    }
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(stored_messages(&relay, &bob).len(), N);

    let slow = slow_relay(&addr, Duration::from_millis(150));
    let net = NetworkMessenger::new(bob.core.clone(), slow, 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::from_secs(1), Duration::from_secs(300));
    let (mut accepted, mut duplicates, mut budget_errors, mut rounds) = (0, 0, 0, 0);
    while accepted < N as u32 && rounds < 20 {
        let r = net.sync();
        rounds += 1;
        accepted += r.accepted;
        duplicates += r.duplicates;
        budget_errors += r.errors.len();
        for e in &r.errors {
            assert_eq!(e, BUDGET_EXHAUSTED, "unexpected error");
            assert!(!e.starts_with("network:"), "the relay was reached: {e}");
        }
    }
    assert_eq!(accepted, N as u32, "every text accepted, in {rounds} rounds");
    assert_eq!(duplicates, 0, "nothing processed twice");
    assert!(budget_errors >= 1, "at least one round ran out of budget");
    let texts = bob.texts(&alice);
    assert_eq!(texts.len(), N, "each text once");
    for i in 0..N {
        assert!(texts.contains(&format!("text {i}")), "text {i}");
    }
    println!("{N} texts over a slow relay: {rounds} rounds, {budget_errors} ran out of budget");
    relay.stop();
}

/// L2, progress past kept envelopes. Bob's mailbox starts with a full page
/// of envelopes that stay there (messages "from" a pinned contact without a
/// session, which anyone who knows both keys can store), and Alice's text
/// lies behind them. Every message pass spends more than the round's budget
/// on its first page, so no round reads a second one. Before the passes
/// continued from where they stopped, every round read that same first page
/// again and the text was never processed (review of 2026-11-12). Now the
/// round after a cut one starts behind the page already read.
#[test]
fn a_cut_round_continues_past_a_page_of_kept_envelopes() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let carol = Device::new(&addr, 3);
    bob.knows(&carol);
    let carol_key: [u8; 32] = carol.pk.as_slice().try_into().unwrap();
    const KEPT: u32 = MAX_FETCH as u32;
    for i in 0..KEPT {
        let wire = [&i.to_be_bytes()[..], &[7u8; 36 + FORGED_BODY]].concat();
        inject(&addr, &bob, Envelope::Message { sender: carol_key, wire }.encode());
    }
    alice.send(&bob, "a1", "behind the kept page");
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);

    let net = NetworkMessenger::new(bob.core.clone(), addr, 0, 2000);
    net.set_limits(Duration::from_secs(2), Duration::from_millis(400), Duration::from_secs(300));
    scan_hook::set(|pass, page| {
        if pass == Pass::Messages && page == 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
    });
    let (mut accepted, mut cut, mut rounds) = (0, 0, 0);
    while accepted == 0 && rounds < 5 {
        let r = net.sync();
        rounds += 1;
        accepted += r.accepted;
        cut += r.errors.len();
        for e in &r.errors {
            assert_eq!(e, BUDGET_EXHAUSTED, "unexpected error");
        }
    }
    scan_hook::clear();
    assert_eq!(accepted, 1, "the text behind the kept page, in {rounds} rounds");
    assert!(cut >= 1, "at least one round was cut short");
    assert_eq!(bob.texts(&alice), ["behind the kept page"]);

    // Both passes reached the end, so the next round reads the mailbox from
    // the beginning again: every kept envelope is seen once more. That round
    // must run to its end to show it; its time is not what is checked, so it
    // gets the usual 120 s budget (a loaded machine took more than 400 ms).
    net.set_limits(Duration::from_secs(2), Duration::from_secs(120), Duration::from_secs(300));
    let r = net.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!((r.fetched, r.deferred), (KEPT, KEPT), "{r:?}");
    relay.stop();
}

/// L3. A peer that never answers: one text is retransmitted after 50 ms, then
/// after twice as long each time, up to 3 s (the production 5 s and 5 min,
/// scaled by 1/100). Over 6 s (10 minutes scaled) it is sent at most 9 times.
/// With the wait held at 50 ms (the old fixed interval) it is sent far more.
#[test]
fn retransmissions_back_off_to_the_cap() {
    let mut counts = Vec::new();
    for cap in [Duration::from_secs(3), Duration::from_millis(50)] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = connected(&addr);
        let net = NetworkMessenger::new(alice.core.clone(), addr.clone(), 50, 2000);
        net.set_limits(Duration::from_secs(30), Duration::from_secs(120), cap);
        net.send_text(bob.pk.clone(), b"backoff".to_vec(), [b"never answered".as_slice(), CANARY].concat())
            .unwrap();
        // The relay stores an identical envelope once, so the sends are
        // counted from the reports: nothing else is pending for Alice.
        let started = Instant::now();
        let mut sends = 0;
        while started.elapsed() < Duration::from_secs(6) {
            let r = net.sync();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
            sends += r.published as usize;
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(stored_messages(&relay, &bob).len(), 1);
        counts.push(sends);
        relay.stop();
    }
    println!("sends over 10 scaled minutes: with backoff {}, fixed interval {}", counts[0], counts[1]);
    assert!((5..=9).contains(&counts[0]), "with backoff: {}", counts[0]);
    assert!(counts[1] > 3 * counts[0], "fixed interval: {}", counts[1]);
}

/// L3 with the production values: the waits after each send.
#[test]
fn the_retransmit_waits_double_from_five_seconds_to_five_minutes() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let device = Device::new(&addr, 7);
    let net = NetworkMessenger::new(device.core.clone(), addr, 5_000, 10_000);
    let cap = crate::network::RETRANSMIT_CAP;
    let waits: Vec<u64> = (1..=10).map(|n| net.retransmit_wait(n, cap).as_secs()).collect();
    assert_eq!(waits, vec![5, 10, 20, 40, 80, 160, 300, 300, 300, 300]);
    assert_eq!(net.retransmit_wait(u32::MAX, cap).as_secs(), 300);
    relay.stop();
}

/// R-22. The record of what the relay accepted keeps only what is still
/// read: a pending message (for its backoff) and the initiator's handshake.
/// Delivered texts, the receipts for them, and everything of a deleted
/// contact are dropped by the next round.
#[test]
fn sent_records_are_dropped_once_nothing_reads_them() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let key = |id: &[u8]| <[u8; 32]>::try_from(id).unwrap();

    let first = key(&alice.send(&bob, "r22-0", "pending"));
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(alice.net.sent_keys().contains(&first), "pending: kept for its backoff");

    for i in 1..20 {
        alice.send(&bob, &format!("r22-{i}"), &format!("a{i}"));
        bob.send(&alice, &format!("r22-b{i}"), &format!("b{i}"));
    }
    settle(&[&alice, &bob]);
    assert_eq!((alice.undelivered(&bob), bob.undelivered(&alice)), (0, 0));
    // At most the initiator's handshake is left; the responder has none.
    assert!(alice.net.sent_keys().len() <= 1, "{}", alice.net.sent_keys().len());
    assert!(!alice.net.sent_keys().contains(&first));
    assert!(bob.net.sent_keys().is_empty(), "{}", bob.net.sent_keys().len());

    // A contact deleted with a text still pending: dropped by the next round.
    let last = key(&alice.send(&bob, "r22-last", "never delivered"));
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(alice.net.sent_keys().contains(&last));
    alice.net.delete_contact(bob.pk.clone()).unwrap();
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(alice.net.sent_keys().is_empty(), "{}", alice.net.sent_keys().len());
    relay.stop();
}

/// R-22. While the contact has not answered, the initiator's handshake and
/// its pending messages keep their records: their retransmission backs off.
#[test]
fn an_unanswered_handshake_and_its_messages_keep_their_records() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 31), Device::new(&addr, 32));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    let text = <[u8; 32]>::try_from(alice.send(&bob, "r22-u", "unanswered").as_slice()).unwrap();
    for _ in 0..3 {
        let r = alice.sync(); // Bob never syncs.
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }
    let handle = crate::local_session_handle(bob.pk.clone()).unwrap();
    let hs = alice.core.initiator_handshake(handle).unwrap().expect("unconfirmed initiator");
    let hs_key: [u8; 32] = Sha256::digest(&hs).into();
    let keys = alice.net.sent_keys();
    assert!(keys.contains(&hs_key), "the handshake keeps its backoff");
    assert!(keys.contains(&text), "the pending text keeps its backoff");
    relay.stop();
}

/// The round's report counts the handshake it publishes, as it counts each
/// message: a session started with its first message (the OPEN), on a
/// messenger that waits a minute before any resend, publishes the handshake
/// and the OPEN once each in its first round, and the report says two. (A
/// round publishes twice; with the harness's wait of zero each would go
/// twice and the report would say four.)
#[test]
fn the_report_counts_the_handshake_a_round_publishes() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 33), Device::new(&addr, 34));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    let net = NetworkMessenger::new(alice.core.clone(), addr, 60_000, 120_000);
    net.start_session(bob.pk.clone()).unwrap();
    let r = net.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let kinds: Vec<&str> = relay
        .stored(&bob.pk.as_slice().try_into().unwrap())
        .iter()
        .map(|(_, e)| match Envelope::decode(e) {
            Some(Envelope::Handshake { .. }) => "handshake",
            Some(Envelope::Message { .. }) => "message",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, ["handshake", "message"]);
    assert_eq!(r.published, 2, "the handshake and the OPEN");
    relay.stop();
}

/// R-22. The record is pruned after a round that fails, too: here the relay
/// is gone, and the deleted contact's entries are dropped all the same.
#[test]
fn sent_records_are_pruned_after_a_failed_round() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let id = <[u8; 32]>::try_from(alice.send(&bob, "r22-f", "pending").as_slice()).unwrap();
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(alice.net.sent_keys().contains(&id));
    relay.stop();
    alice.net.delete_contact(bob.pk.clone()).unwrap();
    let r = alice.sync();
    assert!(!r.errors.is_empty(), "the relay is gone, the round fails");
    assert!(alice.net.sent_keys().is_empty(), "{}", alice.net.sent_keys().len());
}

/// The texts `from` shows in its conversation with `with`, and whether each
/// is delivered.
fn delivered_texts(from: &Device, with: &Device) -> Vec<(String, bool)> {
    use crate::network::chat::ChatEntryState;
    from.net
        .chat_entries(with.pk.clone())
        .unwrap()
        .into_iter()
        .filter(|e| e.outgoing)
        .map(|e| {
            let text = e.text.0;
            (text, e.state == ChatEntryState::Delivered)
        })
        .collect()
}

/// `alice` and `others`, each pinning the other under a name; each of the
/// others has its bundle on the relay, and `alice` has one text queued for
/// each, with no session yet.
fn queued_for_all(addr: &str, others: usize) -> (Device, Vec<Device>) {
    let alice = Device::new(addr, 40);
    let others: Vec<Device> = (0..others).map(|i| Device::new(addr, 41 + i as u8)).collect();
    for o in &others {
        alice.net.add_named_contact(o.core.contact_card().unwrap(), "peer".into()).unwrap();
        o.net.add_named_contact(alice.core.contact_card().unwrap(), "peer".into()).unwrap();
        o.net.publish_prekeys().unwrap();
        alice.net.chat_send(o.pk.clone(), o.pk.clone(), format!("for {}", o.byte)).unwrap();
    }
    (alice, others)
}

/// Rounds of `sync_conversations` for every device until the texts `alice`
/// queued all read delivered; none may report an error.
fn deliver_all(alice: &Device, others: &[Device]) {
    for _ in 0..10 {
        for d in std::iter::once(alice).chain(others) {
            let r = d.net.sync_conversations();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
        }
        if others.iter().all(|o| delivered_texts(alice, o) == [(format!("for {}", o.byte), true)]) {
            for o in others {
                let texts: Vec<String> = o
                    .net
                    .chat_entries(alice.pk.clone())
                    .unwrap()
                    .into_iter()
                    .filter(|e| !e.outgoing)
                    .map(|e| e.text.0)
                    .collect();
                assert_eq!(texts, [format!("for {}", o.byte)], "each text once");
            }
            return;
        }
    }
    panic!("not every text was delivered");
}

/// Tracker R-67: a `sync_conversations` round has the round budget as a
/// whole. Past it (here at once: a budget of zero), the round starts no
/// session and no second `sync`, reports the budget line once (from the
/// check before its first start: its first `sync` has nothing to cut here),
/// and loses nothing: the next rounds, within their budget, start the
/// sessions and deliver every text once.
#[test]
fn a_conversation_round_past_its_budget_starts_nothing_and_the_next_rounds_do() {
    use crate::network::chat::ChatSessionState;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, others) = queued_for_all(&addr, 3);
    alice.net.set_limits(Duration::from_secs(30), Duration::ZERO, Duration::from_secs(300));
    let r = alice.net.sync_conversations();
    assert_eq!(r.errors, [BUDGET_EXHAUSTED]);
    for o in &others {
        assert_eq!(alice.net.conversation(o.pk.clone()).unwrap().session, ChatSessionState::None);
        assert!(stored_messages(&relay, o).is_empty(), "nothing sent to {}", o.byte);
        assert_eq!(delivered_texts(&alice, o), [(format!("for {}", o.byte), false)]);
    }

    alice.net.set_limits(Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(300));
    deliver_all(&alice, &others);
    relay.stop();
}

/// Tracker R-67: the budget is checked before every session start and
/// before the second `sync`. A start that ends past the budget (the hook
/// waits past it) is the round's last relay work: no connection is opened
/// after it, so the other contacts' starts and the second `sync` wait for
/// the next round, and the started session's first message is not sent in
/// this one. The next rounds deliver every text.
#[test]
fn a_start_that_ends_past_the_budget_is_the_rounds_last_relay_work() {
    use crate::network::chat::{test_hooks, ChatSessionState};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, others) = queued_for_all(&addr, 3);
    let opened = Arc::new(AtomicUsize::new(0));
    let net = over(&alice, &addr, Direct { opened: Arc::clone(&opened), ..Default::default() });
    let budget = Duration::from_secs(2);
    net.set_limits(Duration::from_secs(30), budget, Duration::from_secs(300));
    let at_start = Arc::new(AtomicUsize::new(0));
    let (count, seen) = (Arc::clone(&opened), Arc::clone(&at_start));
    test_hooks::set_after_start(move || {
        seen.store(count.load(Ordering::SeqCst), Ordering::SeqCst);
        std::thread::sleep(budget + Duration::from_millis(200));
    });
    let r = net.sync_conversations();
    assert_eq!(r.errors, [BUDGET_EXHAUSTED]);
    assert_eq!(opened.load(Ordering::SeqCst), at_start.load(Ordering::SeqCst), "no connection after the start");
    let started: Vec<u8> = others
        .iter()
        .filter(|o| net.conversation(o.pk.clone()).unwrap().session != ChatSessionState::None)
        .map(|o| o.byte)
        .collect();
    assert_eq!(started.len(), 1, "one start, then the budget had passed: {started:?}");
    for o in &others {
        assert!(stored_messages(&relay, o).is_empty(), "no second sync: nothing sent to {}", o.byte);
    }
    drop(net);

    alice.net.set_limits(Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(300));
    deliver_all(&alice, &others);
    relay.stop();
}

/// Tracker R-67, the work: every relay answer takes 300 ms, and eight
/// contacts each need a session started (a connection and a GET_BUNDLE
/// each) and their texts sent. Without a bound on the round as a whole, the
/// round would open a connection for its first `sync`, one for each start
/// and one for its second `sync` (ten here, about 5 s; about a minute per
/// contact on a relay that stalls each request to its deadline). With the
/// round budget at 1 s, starts begin only within that second, after the
/// first `sync`'s connection opened, and each waits at least 300 ms for its
/// answer: at most four start, and the budget is gone before the second
/// `sync`. So at most five connections, and the budget line; the later
/// rounds deliver every text.
#[test]
fn a_slow_relay_cannot_stretch_a_conversation_round_by_its_contacts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, others) = queued_for_all(&addr, 8);
    let slow = slow_relay(&addr, Duration::from_millis(300));
    let opened = Arc::new(AtomicUsize::new(0));
    let net = over(&alice, &slow, Direct { opened: Arc::clone(&opened), ..Default::default() });
    net.set_limits(Duration::from_secs(2), Duration::from_secs(1), Duration::from_secs(300));
    let started = Instant::now();
    let r = net.sync_conversations();
    let took = started.elapsed();
    assert!(r.errors.iter().any(|e| e == BUDGET_EXHAUSTED), "{:?}", r.errors);
    let opened = opened.load(Ordering::SeqCst);
    assert!(opened <= 5, "{opened} connections: one per contact");
    assert!(took < Duration::from_secs(5), "took {took:?}");
    println!("a conversation round over a slow relay with 8 starts due: {took:?}, {opened} connections");
    drop(net);
    deliver_all(&alice, &others);
    relay.stop();
}

/// Never asked: the relays of these tests are not onions.
struct NoTor;

impl crate::network::tor::OnionPath for NoTor {
    fn connector(&self) -> Result<Box<dyn relay::client::Connector>, crate::CoreError> {
        panic!("a relay that is not an onion asked for Tor");
    }
}

/// Plain TCP, after waiting the number of milliseconds `wait` holds;
/// counts the connections asked for in `opened`.
#[derive(Default)]
struct Direct {
    wait: Arc<std::sync::atomic::AtomicU64>,
    opened: Arc<std::sync::atomic::AtomicUsize>,
}

impl relay::client::Connector for Direct {
    fn connect(&self, addr: &str, timeout: Duration) -> std::io::Result<Box<dyn relay::client::RelayStream>> {
        use std::sync::atomic::Ordering;
        self.opened.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(self.wait.load(Ordering::SeqCst)));
        relay::client::TcpConnector.connect(addr, timeout)
    }
}

/// `d`'s messenger over `direct`, with no onion path.
fn over(d: &Device, addr: &str, direct: Direct) -> Arc<NetworkMessenger> {
    NetworkMessenger::with_paths(d.core.clone(), addr.to_string(), 0, 2000, Arc::new(NoTor), Arc::new(direct))
}

/// Tracker R-67: the second `sync` of a round has a budget that ends with
/// the round's. Here it starts in time, but its connection opens only after
/// the round's budget has run out (from the session's start on, every
/// connection waits longer than the whole budget): it reads its mailbox's
/// first page, sends nothing (not the new session's first message, not the
/// text), and the round reports the budget line once. With a budget of its
/// own it would have sent both. Its connection is counted, so the test
/// fails if the second `sync` did not run at all. The next rounds deliver
/// the text.
#[test]
fn the_second_sync_of_a_round_ends_with_the_rounds_budget() {
    use crate::network::chat::{test_hooks, ChatSessionState};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, others) = queued_for_all(&addr, 1);
    let wait = Arc::new(AtomicU64::new(0));
    let opened = Arc::new(AtomicUsize::new(0));
    let net = over(&alice, &addr, Direct { wait: Arc::clone(&wait), opened: Arc::clone(&opened) });
    let budget = Duration::from_secs(3);
    net.set_limits(Duration::from_secs(10), budget, Duration::from_secs(300));
    let later = Arc::clone(&wait);
    test_hooks::set_after_start(move || later.store(3500, Ordering::SeqCst));
    let r = net.sync_conversations();
    assert_eq!(r.errors, [BUDGET_EXHAUSTED]);
    assert_ne!(net.conversation(others[0].pk.clone()).unwrap().session, ChatSessionState::None, "started");
    assert!(stored_messages(&relay, &others[0]).is_empty(), "nothing sent past the round's budget");
    assert_eq!(opened.load(Ordering::SeqCst), 3, "the first sync, the start and the second sync");
    drop(net);
    deliver_all(&alice, &others);
    relay.stop();
}

/// Tracker R-67: a round whose first `sync` runs out (here before resending
/// the first messages of two sessions) and which then finds the budget gone
/// before a third contact's start reports the budget line once, not once
/// for each.
#[test]
fn a_round_that_runs_out_in_its_first_sync_reports_the_budget_line_once() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, mut others) = queued_for_all(&addr, 2);
    let r = alice.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    for o in &others {
        assert!(!stored_messages(&relay, o).is_empty(), "sent to {}", o.byte);
    }
    let carol = Device::new(&addr, 50);
    alice.net.add_named_contact(carol.core.contact_card().unwrap(), "peer".into()).unwrap();
    carol.net.add_named_contact(alice.core.contact_card().unwrap(), "peer".into()).unwrap();
    carol.net.publish_prekeys().unwrap();
    alice.net.chat_send(carol.pk.clone(), carol.pk.clone(), format!("for {}", carol.byte)).unwrap();
    alice.net.set_limits(Duration::from_secs(30), Duration::ZERO, Duration::from_secs(300));
    let r = alice.net.sync_conversations();
    assert_eq!(r.errors, [BUDGET_EXHAUSTED]);
    assert_eq!(
        alice.net.conversation(carol.pk.clone()).unwrap().session,
        crate::network::chat::ChatSessionState::None,
        "no start for carol"
    );

    alice.net.set_limits(Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(300));
    others.push(carol);
    deliver_all(&alice, &others);
    relay.stop();
}
