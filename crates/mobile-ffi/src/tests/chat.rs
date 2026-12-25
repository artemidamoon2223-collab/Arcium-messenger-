//! Conversations (`network/chat.rs`) between independent devices over a real
//! relay: what an application shows, across restarts, offline peers, repeats,
//! duplicates, a forged bundle and a session conflict. Process deaths are in
//! `network_crash.rs`.

use super::net_harness::*;
use super::*;
use crate::network::chat::{ChatEntry, ChatEntryState as S, ChatSessionState};
use crate::network::wire::Envelope;

fn canary() -> String {
    String::from_utf8(CANARY.to_vec()).unwrap()
}

/// One `sync_conversations` per device, in order; none may report an error.
fn round(devices: &[&Device]) {
    for d in devices {
        let r = d.net.sync_conversations();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }
}

fn rounds(devices: &[&Device], n: usize) {
    for _ in 0..n {
        round(devices);
    }
}

/// Both pin each other's card under a name, as after an out-of-band exchange.
fn meet(a: &Device, b: &Device) {
    a.net
        .add_named_contact(b.core.contact_card().unwrap(), "peer".into())
        .unwrap();
    b.net
        .add_named_contact(a.core.contact_card().unwrap(), "peer".into())
        .unwrap();
}

fn say(from: &Device, to: &Device, app_id: &str, text: &str) -> ChatEntry {
    from.net
        .chat_send(
            to.pk.clone(),
            app_id.as_bytes().to_vec(),
            format!("{text}{}", canary()),
        )
        .unwrap()
}

/// `from`'s conversation with `with`: (outgoing, state, text without canary).
fn chat(from: &Device, with: &Device) -> Vec<(bool, S, String)> {
    from.net
        .chat_entries(with.pk.clone())
        .unwrap()
        .into_iter()
        .map(|e| (e.outgoing, e.state, e.text.0.replace(&canary(), "")))
        .collect()
}

fn invalid<T>(r: Result<T, CoreError>) -> bool {
    matches!(r, Err(CoreError::InvalidArgument { .. }))
}

fn session(from: &Device, with: &Device) -> ChatSessionState {
    from.net.conversation(with.pk.clone()).unwrap().session
}

/// Alice and Bob after one exchange started from the chat: a session exists
/// and both have one delivered text.
fn talking(addr: &str) -> (Device, Device) {
    let (alice, bob) = (Device::new(addr, 1), Device::new(addr, 2));
    meet(&alice, &bob);
    round(&[&bob]);
    say(&alice, &bob, "a0", "hi");
    rounds(&[&alice, &bob], 2);
    say(&bob, &alice, "b0", "hi back");
    rounds(&[&bob, &alice], 2);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert_eq!(session(&bob, &alice), ChatSessionState::Established);
    (alice, bob)
}

#[test]
fn the_first_text_starts_a_session_and_both_histories_survive_restarts() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    meet(&alice, &bob);
    round(&[&bob]); // Bob's bundle reaches the relay.

    let first = say(&alice, &bob, "a1", "hello bob");
    assert_eq!(first.state, S::Queued, "no session yet: nothing encrypted");
    assert_eq!(session(&alice, &bob), ChatSessionState::None);

    round(&[&alice]);
    assert_eq!(
        chat(&alice, &bob),
        vec![(true, S::Transmitted, "hello bob".into())]
    );
    assert_eq!(session(&alice, &bob), ChatSessionState::AwaitingPeer);

    round(&[&bob]);
    assert_eq!(
        chat(&bob, &alice),
        vec![(false, S::Received, "hello bob".into())]
    );
    assert_eq!(bob.net.conversation(alice.pk.clone()).unwrap().unread, 1);
    bob.net.mark_seen(alice.pk.clone()).unwrap();
    assert_eq!(bob.net.conversation(alice.pk.clone()).unwrap().unread, 0);

    round(&[&alice]);
    assert_eq!(
        chat(&alice, &bob)[0].1,
        S::Delivered,
        "Bob's receipt arrived"
    );
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);

    say(&bob, &alice, "b1", "hi alice");
    rounds(&[&bob, &alice, &bob], 1);
    let alice_before = chat(&alice, &bob);
    let bob_before = chat(&bob, &alice);
    assert_eq!(
        alice_before,
        vec![
            (true, S::Delivered, "hello bob".into()),
            (false, S::Received, "hi alice".into()),
        ]
    );
    assert_eq!(bob_before[1], (true, S::Delivered, "hi alice".into()));

    let (alice, bob) = (alice.restart(&addr), bob.restart(&addr));
    assert_eq!(chat(&alice, &bob), alice_before);
    assert_eq!(chat(&bob, &alice), bob_before);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert_eq!(alice.net.conversation(bob.pk.clone()).unwrap().name, "peer");

    say(&bob, &alice, "b2", "after restart");
    rounds(&[&bob, &alice, &bob], 1);
    assert_eq!(
        chat(&alice, &bob)[2],
        (false, S::Received, "after restart".into())
    );
    assert_eq!(
        chat(&bob, &alice)[2],
        (true, S::Delivered, "after restart".into())
    );
    assert_eq!(relay.canary_hits(), 0, "no plaintext reached the relay");
    relay.stop();
}

#[test]
fn repeating_a_send_never_records_or_encrypts_it_twice() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking(&addr);
    let before = chat(&alice, &bob).len();

    let first = say(&alice, &bob, "x", "once");
    let again = say(&alice, &bob, "x", "a different text under the same id");
    assert_eq!(again.seq, first.seq);
    assert_eq!(again.text.0, first.text.0, "the first text stands");
    assert_eq!(chat(&alice, &bob).len(), before + 1);
    assert_eq!(
        alice.undelivered(&bob),
        1,
        "one ciphertext for the logical message"
    );

    // A text committed by `send_text` is not one the history may adopt: the
    // same app id is refused rather than linked to that message.
    alice
        .net
        .send_text(bob.pk.clone(), b"y".to_vec(), b"committed".to_vec())
        .unwrap();
    assert!(invalid(alice.net.chat_send(
        bob.pk.clone(),
        b"y".to_vec(),
        "committed".into()
    )));

    // State left by a crash between the outbox commit and the history update
    // (a real process death at that point): the outbox holds the text, the
    // history only the queued record. Sending again reuses the message.
    #[cfg(unix)]
    let alice = {
        super::network_crash::run_child(&alice, &addr, "chat_send", Some("chat_after_outbox"), &bob.pk);
        let alice = alice.restart(&addr);
        // The child died between the two writes: the entry is still queued
        // (`conversation` reads it without bringing the history up to date).
        let last = alice.net.conversation(bob.pk.clone()).unwrap().last.unwrap();
        assert_eq!((last.app_id.as_slice(), last.state), (&b"crash"[..], S::Queued));
        assert_eq!(alice.undelivered(&bob), 3, "once, y and the crashed text");
        alice
            .net
            .chat_send(bob.pk.clone(), b"crash".to_vec(), "ignored on a repeat".into())
            .unwrap();
        assert_eq!(alice.undelivered(&bob), 3, "the committed message was reused");
        alice
    };

    rounds(&[&alice, &bob, &alice], 1);
    let texts: Vec<_> = chat(&bob, &alice).into_iter().map(|e| e.2).collect();
    assert_eq!(texts.iter().filter(|t| *t == "once").count(), 1);
    #[cfg(unix)]
    assert_eq!(
        texts.iter().filter(|t| t.starts_with("sent from the chat")).count(),
        1
    );
    assert_eq!(chat(&alice, &bob)[before].1, S::Delivered);
    #[cfg(unix)]
    assert_eq!(chat(&alice, &bob)[before + 1].1, S::Delivered);
    relay.stop();
}

#[test]
fn an_offline_contact_gets_every_text_once_and_delivered_waits_for_its_receipt() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking(&addr);
    for i in 1..=3 {
        say(&alice, &bob, &format!("q{i}"), &format!("queued {i}"));
    }
    rounds(&[&alice], 3); // Bob stays offline.
    let states: Vec<_> = chat(&alice, &bob)[2..].iter().map(|e| e.1).collect();
    assert_eq!(
        states,
        vec![S::Transmitted; 3],
        "the relay's acceptance is not a receipt"
    );

    round(&[&bob]);
    let received: Vec<_> = chat(&bob, &alice)[2..]
        .iter()
        .map(|e| e.2.clone())
        .collect();
    assert_eq!(received, vec!["queued 1", "queued 2", "queued 3"]);

    rounds(&[&alice, &bob], 2);
    let states: Vec<_> = chat(&alice, &bob)[2..].iter().map(|e| e.1).collect();
    assert_eq!(states, vec![S::Delivered; 3]);
    assert_eq!(chat(&bob, &alice).len(), 5, "each text appears once");
    relay.stop();
}

#[test]
fn a_replayed_message_does_not_repeat_in_the_history() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking(&addr);
    say(&alice, &bob, "d", "only once");
    round(&[&alice]);
    let wires = stored_messages(&relay, &bob);
    round(&[&bob]);
    for wire in wires {
        inject(
            &addr,
            &bob,
            Envelope::Message {
                sender: alice.pk.as_slice().try_into().unwrap(),
                wire,
            }
            .encode(),
        );
    }
    let r = bob.net.sync_conversations();
    assert!(r.duplicates > 0, "{r:?}");
    let texts: Vec<_> = chat(&bob, &alice).into_iter().map(|e| e.2).collect();
    assert_eq!(texts.iter().filter(|t| *t == "only once").count(), 1);
    relay.stop();
}

#[test]
fn a_bundle_that_does_not_match_the_verified_card_is_refused_and_shown() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, carol, mallory) = (
        Device::new(&addr, 1),
        Device::new(&addr, 3),
        Device::new(&addr, 4),
    );
    alice
        .net
        .add_named_contact(carol.core.contact_card().unwrap(), "carol".into())
        .unwrap();
    // Carol has never been online; Mallory publishes her bundle under
    // Carol's key.
    mallory.core.establish_prekeys().unwrap();
    relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2))
        .unwrap()
        .put_bundle(
            carol.pk.as_slice().try_into().unwrap(),
            mallory.core.export_prekey_bundle().unwrap(),
        )
        .unwrap();

    say(&alice, &carol, "m", "for carol only");
    rounds(&[&alice], 2);
    let conversation = alice.net.conversation(carol.pk.clone()).unwrap();
    assert!(conversation.identity_mismatch);
    assert_eq!(conversation.session, ChatSessionState::None);
    assert_eq!(
        chat(&alice, &carol)[0].1,
        S::Queued,
        "nothing was encrypted"
    );
    assert!(stored_messages(&relay, &carol).is_empty());
    assert_eq!(relay.canary_hits(), 0);
    relay.stop();
}

#[test]
fn a_contact_that_never_came_online_keeps_the_text_queued_until_it_does() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    meet(&alice, &bob);
    say(&alice, &bob, "w", "waiting");
    round(&[&alice]);
    let conversation = alice.net.conversation(bob.pk.clone()).unwrap();
    assert_eq!(conversation.session, ChatSessionState::None);
    assert!(!conversation.note.is_empty(), "the reason is shown");
    assert_eq!(chat(&alice, &bob)[0].1, S::Queued);

    rounds(&[&bob, &alice, &bob, &alice], 1);
    assert_eq!(
        chat(&bob, &alice),
        vec![(false, S::Received, "waiting".into())]
    );
    assert_eq!(chat(&alice, &bob)[0].1, S::Delivered);
    assert!(alice
        .net
        .conversation(bob.pk.clone())
        .unwrap()
        .note
        .is_empty());
    relay.stop();
}

#[test]
fn a_session_conflict_is_shown_and_resolved_on_one_device_without_losing_texts() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    meet(&alice, &bob);
    rounds(&[&alice, &bob], 1); // Both bundles on the relay.
    say(&alice, &bob, "a", "from alice");
    say(&bob, &alice, "b", "from bob");
    // Both start before either sees the other's handshake.
    alice.net.start_session(bob.pk.clone()).unwrap();
    bob.net.start_session(alice.pk.clone()).unwrap();
    rounds(&[&alice, &bob], 2);

    let (g, s) = if alice.pk > bob.pk {
        (&alice, &bob)
    } else {
        (&bob, &alice)
    };
    assert_eq!(
        session(g, s),
        ChatSessionState::Conflict { can_resolve: true }
    );
    assert_eq!(
        session(s, g),
        ChatSessionState::Conflict { can_resolve: false }
    );
    assert!(
        chat(g, s).iter().all(|e| e.0),
        "nothing decrypts across the two sessions"
    );
    assert!(matches!(
        s.net.resolve_session_conflict(g.pk.clone()),
        Err(CoreError::InvalidArgument { .. })
    ));
    // The one-time prekey s holds now is the one g's handshake named: g's
    // first message authenticated with it beside s's session.
    let opk_id = |d: &Device| d.core.export_prekey_bundle().unwrap()[164..172].to_vec();
    let s_opk = opk_id(s);

    g.net.resolve_session_conflict(s.pk.clone()).unwrap();
    g.net.resolve_session_conflict(s.pk.clone()).unwrap_err(); // Already resolved.
    assert_eq!(session(g, s), ChatSessionState::AwaitingPeerSession);
    assert_eq!(
        chat(g, s)[0].1,
        S::NotDelivered,
        "its session's texts were given up"
    );

    rounds(&[g, s, g, s], 2);
    assert_eq!(session(g, s), ChatSessionState::Established);
    assert_eq!(session(s, g), ChatSessionState::Established);
    assert_ne!(
        opk_id(s),
        s_opk,
        "s's session won: the one-time prekey g's given-up handshake named is replaced (R-6)"
    );
    let g_text = chat(g, s)[0].2.clone();
    let s_text = chat(s, g)[0].2.clone();
    assert!(chat(g, s).contains(&(false, S::Received, s_text.clone())));
    assert_eq!(chat(s, g)[0], (true, S::Delivered, s_text));

    // The user resends the text given up on, as a new message.
    g.net
        .chat_send(
            s.pk.clone(),
            b"again".to_vec(),
            format!("{g_text}{}", canary()),
        )
        .unwrap();
    rounds(&[g, s, g], 1);
    assert!(chat(s, g).contains(&(false, S::Received, g_text.clone())));
    assert_eq!(chat(g, s).last().unwrap(), &(true, S::Delivered, g_text));
    assert_eq!(relay.canary_hits(), 0);
    relay.stop();
}

#[test]
fn names_texts_and_ids_are_checked_and_unknown_contacts_refused() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, stranger) = (
        Device::new(&addr, 1),
        Device::new(&addr, 2),
        Device::new(&addr, 3),
    );
    let card = bob.core.contact_card().unwrap();
    assert!(invalid(
        alice.net.add_named_contact(card.clone(), "  ".into())
    ));
    assert!(invalid(
        alice.net.add_named_contact(card.clone(), "x".repeat(129))
    ));
    alice
        .net
        .add_named_contact(card.clone(), " Bob ".into())
        .unwrap();
    assert_eq!(alice.net.conversation(bob.pk.clone()).unwrap().name, "Bob");

    let mut changed = card.clone();
    changed[40] ^= 1; // Same X25519 key, another signing key.
    assert!(matches!(
        alice.net.add_named_contact(changed, "Bob".into()),
        Err(CoreError::ContactIdentityChanged)
    ));
    assert_eq!(
        alice.net.conversation(bob.pk.clone()).unwrap().fingerprint,
        crate::contacts::contact_card_fingerprint(card).unwrap(),
        "the pinned card is unchanged"
    );

    let send = |id: &[u8], text: &str| {
        alice
            .net
            .chat_send(bob.pk.clone(), id.to_vec(), text.into())
    };
    assert!(invalid(send(b"", "x")));
    assert!(invalid(send(&[1; 64], "x")));
    assert!(invalid(send(b"i", "")));
    assert!(invalid(send(b"i", &"x".repeat(16 * 1024 + 1))));
    assert!(matches!(
        alice
            .net
            .chat_send(stranger.pk.clone(), b"i".to_vec(), "x".into()),
        Err(CoreError::UnknownContact)
    ));
    assert!(invalid(alice.net.resolve_session_conflict(bob.pk.clone())));
    assert_eq!(alice.net.chat_entries(bob.pk.clone()).unwrap(), vec![]);
    relay.stop();
}

/// A text `chat_send` committed whose process died before its history
/// entry moved on (`chat_after_outbox`) is still `Queued`. Given up with
/// its session (here by a reset; the switch to version 3 gives it up the
/// same way: its send record abandoned, the session deleted, Р71 а), it
/// shows `NotDelivered` at once, with no session, not only once a new
/// session is made (review finding S-2).
#[cfg(unix)]
#[test]
fn a_committed_text_still_queued_shows_not_delivered_once_its_session_is_given_up() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = super::restart::talking(&addr);
    super::network_crash::run_child(&alice, &addr, "chat_send", Some("chat_after_outbox"), &bob.pk);
    let alice = alice.restart(&addr);
    let last = alice.net.conversation(bob.pk.clone()).unwrap().last.unwrap();
    assert_eq!((last.app_id.as_slice(), last.state), (&b"crash"[..], S::Queued));
    alice.net.reset_session(bob.pk.clone()).unwrap();
    let to_bob = crate::local_session_handle(bob.pk.clone()).unwrap();
    assert!(!alice.core.has_session(to_bob).unwrap());
    let entry = alice
        .net
        .chat_entries(bob.pk.clone())
        .unwrap()
        .into_iter()
        .find(|e| e.app_id == b"crash")
        .unwrap();
    assert_eq!(entry.state, S::NotDelivered);
    assert!(!alice.core.has_session(to_bob).unwrap(), "no session was needed for it");
    relay.stop();
}

/// The longest app id and the longest text are accepted, and each entry
/// carries the local time it was recorded.
#[test]
fn the_longest_id_and_text_are_accepted_and_entries_are_timestamped() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    meet(&alice, &bob);
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let before = now();
    let long_id = alice.net.chat_send(bob.pk.clone(), vec![1; 63], "x".into()).unwrap();
    let long_text = alice
        .net
        .chat_send(bob.pk.clone(), b"long".to_vec(), "x".repeat(16 * 1024))
        .unwrap();
    let after = now();
    for e in [&long_id, &long_text] {
        assert!(
            (before..=after).contains(&e.timestamp_ms),
            "{} not in {before}..={after}",
            e.timestamp_ms
        );
    }
    relay.stop();
}

/// One device writes to two contacts at once, and the contact written to
/// second reads first: each text is shown delivered (the entries still open
/// are kept per contact).
#[test]
fn texts_to_two_contacts_are_each_shown_delivered() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = (Device::new(&addr, 1), Device::new(&addr, 2), Device::new(&addr, 3));
    meet(&alice, &bob);
    meet(&alice, &carol);
    round(&[&bob, &carol]);
    say(&alice, &bob, "b1", "to bob");
    say(&alice, &carol, "c1", "to carol");
    rounds(&[&alice, &carol, &alice], 2);
    assert_eq!(chat(&alice, &carol), [(true, S::Delivered, "to carol".into())]);
    rounds(&[&bob, &alice], 2);
    assert_eq!(chat(&bob, &alice), [(false, S::Received, "to bob".into())]);
    assert_eq!(chat(&alice, &bob), [(true, S::Delivered, "to bob".into())]);
    relay.stop();
}

/// The longest name, 128 bytes, is accepted and shown.
#[test]
fn the_longest_name_is_accepted() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice
        .net
        .add_named_contact(bob.core.contact_card().unwrap(), "x".repeat(128))
        .unwrap();
    assert_eq!(alice.net.conversation(bob.pk.clone()).unwrap().name, "x".repeat(128));
    relay.stop();
}

/// Bob's round with Alice's first text waiting and his own text queued:
/// the report counts what the round's sync took. Fetched: Alice's
/// handshake and two messages; accepted: the two messages and one session;
/// published: two envelopes, not Bob's text, which this round commits once
/// it holds Alice's session and the next round sends.
#[test]
fn a_round_reports_what_its_sync_took() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    meet(&alice, &bob);
    round(&[&bob]);
    say(&bob, &alice, "b1", "queued by bob");
    say(&alice, &bob, "a1", "first from alice");
    round(&[&alice]);
    let r = bob.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(
        (r.published, r.fetched, r.accepted, r.sessions_accepted),
        (1, 3, 2, 1),
        "one receipt for the OPEN and the text: {r:?}"
    );
    assert!(chat(&bob, &alice).contains(&(true, S::Pending, "queued by bob".into())));
    relay.stop();
}

/// A text the relay refused to store (the contact's mailbox is full) is
/// shown pending, not transmitted.
#[test]
fn a_text_the_relay_refused_is_not_shown_transmitted() {
    let relay = relay::server::serve(
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        relay::server::RelayConfig {
            max_mailbox: 8,
            ..relay::server::RelayConfig::default()
        },
    )
    .unwrap();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking(&addr);
    let bob_key: [u8; 32] = bob.pk.clone().try_into().unwrap();
    let free = 8 - relay.stored(&bob_key).len();
    for i in 0..free {
        inject(&addr, &bob, vec![i as u8; 10]);
    }
    say(&alice, &bob, "a1", "refused");
    let r = alice.net.sync_conversations();
    assert!(r.errors.iter().any(|e| e == "relay refused 1 recipient: Full"), "{:?}", r.errors);
    assert_eq!(chat(&alice, &bob).last().unwrap(), &(true, S::Pending, "refused".into()));
    relay.stop();
}

/// A conversation round reports the counts of the `sync` it runs (D-441,
/// mutants of `merge` in `network/chat.rs`, `+=` → `*=`): the receipt it
/// took, and the envelopes it kept because their session is not known yet
/// (Carol's first message, its handshake taken off the relay).
#[test]
fn a_conversation_round_reports_the_receipts_and_kept_envelopes_of_its_sync() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = talking(&addr);
    say(&alice, &bob, "a1", "one more");
    round(&[&alice, &bob]);
    let r = alice.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.delivered, 1, "{r:?}");

    let carol = Device::new(&addr, 3);
    meet(&carol, &bob);
    say(&carol, &bob, "c1", "before its handshake");
    round(&[&carol]);
    let bob_key: [u8; 32] = bob.pk.clone().try_into().unwrap();
    let all = relay.stored(&bob_key);
    let mut conn = relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2)).unwrap();
    conn.delete(bob_key, all.iter().map(|(seq, _)| *seq).collect()).unwrap();
    let kept: Vec<Vec<u8>> = all
        .into_iter()
        .map(|(_, env)| env)
        .filter(|env| matches!(Envelope::decode(env), Some(Envelope::Message { sender, .. }) if sender.to_vec() == carol.pk))
        .collect();
    assert!(!kept.is_empty());
    for env in &kept {
        inject(&addr, &bob, env.clone());
    }
    let r = bob.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.deferred as usize, kept.len(), "{r:?}");
    relay.stop();
}
