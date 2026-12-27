//! What one contact can make this device send (tracker R-97, R-98): receipts
//! for its messages, answers to its repeats and to its rekey offers, and the
//! sessions this device starts with it, all take from one room per contact (`docs/NET-MESSAGING.md`, section 5, "The room
//! for answers"), and what the room does not allow waits without being lost.

use super::net_harness::*;
use crate::network::chat::ChatEntryState;
use crate::network::wire::{client_id, ids_envelope_len, ids_fitting, Envelope, Payload, BUCKETS, MAX_RECEIPT_IDS};
use crate::network::{
    ids_a_size_below, relay_charge, Answer, SyncReport, ANSWER_CARRIER_CHARGE, ANSWER_ROOM_AT_START,
    ANSWER_ROOM_FOR_RECEIPTS, ANSWER_ROOM_PER_WINDOW, ANSWER_ROOM_SAVED, ANSWER_WINDOW, SESSION_START_CHARGE,
};
use crate::SendResult;
use relay::server::RelayHandle;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

fn handle(d: &Device) -> u64 {
    crate::local_session_handle(d.pk.clone()).unwrap()
}

fn sync(d: &Device) -> SyncReport {
    let r = d.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    r
}

/// Alice and Bob, settled; Alice accepted the session, so she makes no rekey
/// offer. Bob's room for answers to her does not grow until the test says.
fn pair(addr: &str) -> (Device, Device) {
    let (bob, alice) = connected(addr);
    settle(&[&alice, &bob]);
    bob.net.set_room_clock(Some(0));
    (alice, bob)
}

/// Deletes all that waits for `of`, and returns the sizes of what answers
/// her there: a contact that takes the receipts off the relay and never uses
/// them. `from`'s own messages that wait for a receipt of hers (a rekey offer
/// after 50 messages, sent again in every round of a test) are left out.
fn take_all(addr: &str, relay: &RelayHandle, of: &Device, from: &Device) -> Vec<usize> {
    let own: Vec<Vec<u8>> =
        from.core.pending_outgoing_all(handle(of)).unwrap().into_iter().map(|m| m.wire).collect();
    let stored = relay.stored(&key(of));
    if !stored.is_empty() {
        relay::client::Connection::connect(addr, std::time::Duration::from_secs(2))
            .unwrap()
            .delete(key(of), stored.iter().map(|(seq, _)| *seq).collect())
            .unwrap();
    }
    let answers = stored.into_iter().map(|(_, env)| env).filter(|env| !own.iter().any(|w| env.ends_with(w)));
    answers.map(|env| env.len()).collect()
}

/// Puts the text `n` of Alice's, never sent by her own rounds, in Bob's
/// mailbox.
fn text(addr: &str, alice: &Device, bob: &Device, n: usize) {
    let app_id = format!("t{n}");
    alice.send(bob, &app_id, "x");
    let env = Envelope::Message {
        sender: key(alice),
        wire: pending_text_wire(alice, bob, &app_id).expect("pending"),
    };
    inject(addr, bob, env.encode());
}

/// Milliseconds in which the room grows by `bytes`.
fn growth(bytes: u64) -> u64 {
    (bytes * ANSWER_WINDOW.as_millis() as u64).div_ceil(ANSWER_ROOM_PER_WINDOW)
}

/// The figures the documents give: a sixteenth of the relay's cap for one
/// sender in two of its periods, and what the sizes of answers cost.
#[test]
fn the_figures_of_the_room() {
    assert_eq!(ANSWER_WINDOW.as_secs(), 48 * 3600);
    assert_eq!(ANSWER_ROOM_PER_WINDOW, 4 << 20);
    assert_eq!((ANSWER_ROOM_SAVED, ANSWER_ROOM_AT_START), (512 << 10, 64 << 10));
    assert_eq!([1, 4, 5, 252, 256].map(ids_envelope_len), [256, 256, 512, 8192, 16384]);
    assert_eq!(BUCKETS.map(ids_fitting), [4, 12, 28, 60, 124, 252, 256, 256]);
    assert_eq!(ids_a_size_below(), 252);
    assert_eq!(ANSWER_ROOM_FOR_RECEIPTS, 16_128);
    assert_eq!(SESSION_START_CHARGE, 7168);
    assert_eq!((relay_charge(256), relay_charge(8192), ANSWER_CARRIER_CHARGE), (2688, 10_624, 4480));
    // A receipt for all it can name costs this device less than a
    // thirty-sixth of what its messages cost the contact at the least.
    let named = MAX_RECEIPT_IDS as u64 * relay_charge(256);
    assert!(36 * relay_charge(ids_envelope_len(MAX_RECEIPT_IDS)) < named);
}

/// The attack of R-97, one text at a time: Alice sends a text, takes the
/// receipt, sends the next. Bob sends 24 receipts and no more; the texts are
/// all accepted. Once the room has grown, one receipt names all that wait.
#[test]
fn texts_one_at_a_time_draw_receipts_only_within_the_room() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    bob.net.set_answer_room(handle(&alice), ANSWER_ROOM_AT_START);
    let mut drawn = Vec::new();
    for n in 0..60 {
        text(&addr, &alice, &bob, n);
        assert_eq!(sync(&bob).accepted, 1);
        drawn.extend(take_all(&addr, &relay, &alice, &bob));
    }
    assert_eq!(drawn, vec![256; (ANSWER_ROOM_AT_START / relay_charge(256)) as usize]);
    assert_eq!(drawn.len(), 24);
    assert_eq!(bob.texts(&alice).len(), 60, "every text is there, receipted or not");

    // 36 wait: a receipt of 2048 bytes. A moment too early, then in time.
    let left = bob.net.answer_room(handle(&alice));
    let due = growth(relay_charge(2048) - left);
    bob.net.set_room_clock(Some(due - 100));
    sync(&bob);
    assert!(take_all(&addr, &relay, &alice, &bob).is_empty());
    bob.net.set_room_clock(Some(due + 100));
    sync(&bob);
    alice.net.sync();
    assert_eq!(alice.undelivered(&bob), 24, "all but those whose receipts she threw away");
    assert!(bob.net.answer_room(handle(&alice)) < relay_charge(256), "it took what one of 2048 bytes costs");
    assert_eq!(bob.texts(&alice).len(), 60, "each once");
    relay.stop();
}

/// A receipt that names as many messages as one can takes no room and waits
/// for none: 256 texts in a round are receipted with no room at all, and
/// also when they came in two rounds.
#[test]
fn a_full_receipt_needs_no_room() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    bob.net.set_answer_room(handle(&alice), 0);
    // Alice's answer to the rekey offer Bob makes after 50 messages is one of
    // the 301 that wait then, and is named first.
    for (texts, waiting) in [(0..100, 100), (100..300, 45)] {
        for n in texts {
            text(&addr, &alice, &bob, n);
        }
        sync(&bob);
        assert_eq!(bob.net.answer_room(handle(&alice)), 0);
        alice.net.sync();
        assert_eq!(alice.undelivered(&bob), waiting);
    }
    relay.stop();
}

/// Room for less than the largest receipt: 253 texts wait, one receipt for
/// 252 of them is allowed.
#[test]
fn a_receipt_is_a_size_smaller_when_the_room_asks_for_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    bob.net.set_answer_room(handle(&alice), relay_charge(8192));
    for n in 0..253 {
        text(&addr, &alice, &bob, n);
    }
    sync(&bob);
    assert_eq!(take_all(&addr, &relay, &alice, &bob), [8192]);
    assert_eq!(bob.net.answer_room(handle(&alice)), 0);
    relay.stop();
}

/// Without room a text's receipt is owed from the inbox: the process dies,
/// the chat is read, the text is shown once and sent again by Alice, and
/// nothing is lost; the receipt goes when there is room.
#[test]
fn an_owed_receipt_survives_a_restart_and_the_chat() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    alice.net.chat_send(bob.pk.clone(), b"c".to_vec(), "owed".into()).unwrap();
    bob.net.set_answer_room(handle(&alice), 0);
    alice.net.sync_conversations();
    let shown = |bob: &Device| bob.net.chat_entries(alice.pk.clone()).unwrap().len();
    for _ in 0..3 {
        bob.net.sync_conversations();
        alice.net.sync_conversations();
        assert_eq!(shown(&bob), 1);
    }
    let bob = bob.restart(&addr);
    bob.net.set_room_clock(Some(0));
    bob.net.set_answer_room(handle(&alice), 0);
    let id = bob.net.received_texts(alice.pk.clone()).unwrap().remove(0).message_id;
    assert!(!bob.net.mark_read(alice.pk.clone(), id.clone()).unwrap(), "not marked without a receipt");
    let r = bob.net.sync_conversations();
    assert_eq!((r.accepted, r.published), (0, 0), "{r:?}");
    alice.net.sync_conversations();
    let state = |d: &Device| d.net.chat_entries(bob.pk.clone()).unwrap()[0].state;
    assert_eq!(state(&alice), ChatEntryState::Transmitted);

    bob.net.set_answer_room(handle(&alice), relay_charge(256));
    bob.net.sync_conversations();
    alice.net.sync_conversations();
    assert_eq!(state(&alice), ChatEntryState::Delivered);
    assert_eq!(shown(&bob), 1);
    assert!(bob.net.received_texts(alice.pk.clone()).unwrap().is_empty(), "taken from the inbox");
    assert!(!bob.net.mark_read(alice.pk.clone(), id).unwrap());
    relay.stop();
}

/// Rounds that all fail after the read never come to the receipts at their
/// end: the next round commits what is owed at its start, and sends it.
#[test]
fn rounds_that_all_fail_still_receipt() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let proxy = Proxy::start(&addr);
    let bob = bob.restart(&proxy.addr);
    for n in 0..3 {
        text(&addr, &alice, &bob, n);
        proxy.arm(5, Cut::Request); // DELETE never arrives: the round fails.
        let r = bob.sync();
        assert!(!r.errors.is_empty() && proxy.fired(), "round {n}: {r:?}");
        alice.net.sync();
        assert_eq!(alice.undelivered(&bob), 1, "round {n}: all but the one of this round");
    }
    relay.stop();
}

/// OPENs and rekey payloads take from the same room as texts: a modified
/// app can send any number of them, and the user sees none.
#[test]
fn opens_and_rekey_payloads_draw_no_more_than_texts() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    bob.net.set_answer_room(handle(&alice), 3 * relay_charge(256));
    let mut drawn = 0;
    for n in 0..10 {
        let payload = if n % 2 == 0 { Payload::Open } else { Payload::Rekey };
        let sent = alice
            .core
            .send_committed(handle(&bob), format!("modified{n}").as_bytes(), &payload.encode().unwrap())
            .unwrap();
        let SendResult::Sent { message } = sent else { panic!("{sent:?}") };
        inject(&addr, &bob, Envelope::Message { sender: key(&alice), wire: message.wire }.encode());
        assert_eq!(sync(&bob).accepted, 1);
        drawn += take_all(&addr, &relay, &alice, &bob).len();
    }
    assert_eq!(drawn, 3);
    assert_eq!(bob.core.pending_committed(handle(&alice)).unwrap().len(), 7, "owed from the inbox");
    bob.net.set_answer_room(handle(&alice), relay_charge(512));
    assert_eq!(sync(&bob).published, 1);
    assert!(bob.core.pending_committed(handle(&alice)).unwrap().is_empty(), "receipted, so they leave it");
    relay.stop();
}

/// The cheap way of R-97: the same old messages again and again, which cost
/// the contact no new room. The answers to them stop with the room and leave
/// that of six first receipts, and none goes while a first receipt waits.
#[test]
fn answers_to_repeats_stop_with_the_room() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let a = handle(&alice);
    let ids: Vec<[u8; 32]> = (0..256u32)
        .map(|n| {
            let mut id = [7u8; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            id
        })
        .collect();
    for kind in [Answer::Receipt, Answer::Gone] {
        bob.net.set_answer_room(a, 2 * relay_charge(16384) + relay_charge(8192) + ANSWER_ROOM_FOR_RECEIPTS);
        let mut drawn = Vec::new();
        for minute in 0..6 {
            // Something new from Alice each minute keeps the waits short.
            bob.net.contact_heard(a, &Payload::Open.encode().unwrap());
            bob.net.set_minute(Some(1_000 + minute));
            match kind {
                Answer::Receipt => bob.net.note_repeats(a, ids.clone()),
                Answer::Gone => bob.net.note_gone(a, ids.clone()),
            }
            sync(&bob);
            drawn.extend(take_all(&addr, &relay, &alice, &bob));
        }
        assert_eq!(drawn, [16384, 16384, 8192], "{kind:?}");
        assert_eq!(bob.net.answer_room(a), ANSWER_ROOM_FOR_RECEIPTS, "{kind:?}: left for first receipts");
        bob.net.forget_forgotten_notes(a);
    }

    // Five texts wait for a receipt of 512 bytes; room for one of 256 is no
    // answer's to take.
    bob.net.set_answer_room(a, relay_charge(256));
    bob.net.set_minute(Some(5_000));
    for n in 0..5 {
        text(&addr, &alice, &bob, n);
    }
    bob.net.note_repeats(a, ids[..1].to_vec());
    assert_eq!(sync(&bob).published, 0);
    bob.net.set_answer_room(a, relay_charge(512));
    sync(&bob);
    assert_eq!(take_all(&addr, &relay, &alice, &bob), [512], "the first receipt, then nothing");

    // With enough room for an answer to a repeat, none goes while a first
    // receipt waits: 125 texts wait for one of 8192 bytes.
    bob.net.set_answer_room(a, 0);
    bob.net.set_minute(Some(6_000));
    for n in 5..130 {
        text(&addr, &alice, &bob, n);
    }
    sync(&bob);
    bob.net.settle_inbox(a, &mut SyncReport::default()).unwrap();
    bob.net.note_repeats(a, ids[..1].to_vec());
    bob.net.commit_receipts(&mut SyncReport::default());
    bob.net.set_answer_room(a, ANSWER_ROOM_FOR_RECEIPTS + relay_charge(256));
    bob.net.commit_answers(Answer::Receipt, &mut SyncReport::default());
    assert_eq!(bob.net.answers_noted(a, Answer::Receipt), 1, "noted, not answered");
    relay.stop();
}

/// An answer to a rekey offer waits for the room and is then made; receipts
/// leave it its room.
#[test]
fn an_answer_to_an_offer_waits_for_the_room_and_receipts_leave_it() {
    const T0: u64 = 1_800_000_000;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    // Alice started the session: she makes the offers.
    let (alice, bob) = connected(&addr);
    settle(&[&alice, &bob]);
    let status = |d: &Device, peer: &Device| d.core.rekey_status(handle(peer), T0).unwrap();
    for d in [&alice, &bob] {
        d.net.set_now(Some(T0));
    }
    bob.net.set_room_clock(Some(0));
    bob.net.set_answer_room(handle(&alice), ANSWER_CARRIER_CHARGE - 1);
    alice.send(&bob, "t", "x");
    for _ in 0..3 {
        alice.sync();
        bob.sync();
    }
    let s = status(&bob, &alice);
    assert!(s.answer_owed && !s.pending_secret_held, "{s:?}");
    assert_eq!(bob.net.answer_room(handle(&alice)), ANSWER_CARRIER_CHARGE - 1, "nor a receipt");
    assert!(alice.undelivered(&bob) == 1 && status(&alice, &bob).offer_outstanding);

    bob.net.set_answer_room(handle(&alice), ANSWER_CARRIER_CHARGE);
    bob.sync();
    assert!(!status(&bob, &alice).answer_owed && status(&bob, &alice).pending_secret_held);
    assert_eq!(bob.net.answer_room(handle(&alice)), 0);
    bob.net.set_answer_room(handle(&alice), relay_charge(256));
    for _ in 0..3 {
        bob.sync();
        alice.sync();
    }
    assert!(!status(&alice, &bob).offer_outstanding, "the answer was accepted");
    assert_eq!(alice.undelivered(&bob), 0);
    relay.stop();
}

/// One contact's room is its own, deleting the session does not refill it,
/// and it grows evenly up to what may be saved.
#[test]
fn the_room_is_per_contact_and_outlives_the_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let (a, other) = (handle(&alice), 12345);
    bob.net.set_answer_room(a, 0);
    assert_eq!(bob.net.answer_room(other), ANSWER_ROOM_AT_START);
    bob.net.reset_session(alice.pk.clone()).unwrap();
    assert_eq!(bob.net.answer_room(a), 0);
    bob.net.set_room_clock(Some(growth(1000)));
    assert_eq!(bob.net.answer_room(a), 1000);
    bob.net.set_room_clock(Some(0));
    assert_eq!(bob.net.answer_room(a), 1000, "a clock that reads less gives nothing and takes nothing");
    bob.net.set_room_clock(Some(u64::MAX));
    assert_eq!(bob.net.answer_room(a), ANSWER_ROOM_SAVED);

    // Without the test's clock it is the device's, which goes on while a
    // phone sleeps, not one that counts from the start of the process: from
    // 0 to now is far more than two days.
    bob.net.set_room_clock(Some(0));
    bob.net.set_answer_room(a, 0);
    bob.net.set_room_clock(None);
    assert_eq!(bob.net.answer_room(a), ANSWER_ROOM_SAVED);
    relay.stop();
}

/// All one contact can draw in any two days, spent as fast as it grows: the
/// saved room and one window's growth, about a fourteenth of the relay's cap
/// for one sender. (Full receipts come on top; they cost the contact 36
/// times as much of its own cap.)
#[test]
fn two_days_of_spending_stay_within_a_fourteenth_of_the_cap() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let a = handle(&alice);
    bob.net.set_answer_room(a, ANSWER_ROOM_SAVED);
    for cost in [relay_charge(256), relay_charge(8192), relay_charge(16384), ANSWER_CARRIER_CHARGE] {
        bob.net.set_room_clock(Some(0));
        bob.net.set_answer_room(a, ANSWER_ROOM_SAVED);
        let mut spent = 0;
        for second in 0..=ANSWER_WINDOW.as_secs() {
            bob.net.set_room_clock(Some(second * 1000));
            for _ in 0..bob.net.answer_room(a) / cost {
                bob.net.spend_room_for_test(a, cost);
                spent += cost;
            }
        }
        assert!(spent <= ANSWER_ROOM_SAVED + ANSWER_ROOM_PER_WINDOW, "{cost}: {spent}");
        assert!(spent + cost > ANSWER_ROOM_SAVED + ANSWER_ROOM_PER_WINDOW - cost, "{cost}: {spent}, and no less");
        assert!(14 * spent < relay::server::DEFAULT_MAX_SENDER_BYTES as u64);
    }
    relay.stop();
}

/// A message receipted after it was noted for the round's receipt (the
/// application marked it read, or another instance on this store) is left
/// out of it: the others get theirs, and it gets no second one.
#[test]
fn a_message_receipted_meanwhile_is_left_out() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    let a = handle(&alice);
    bob.net.set_answer_room(a, 0);
    for n in 0..3 {
        text(&addr, &alice, &bob, n);
    }
    sync(&bob);
    bob.net.set_answer_room(a, ANSWER_ROOM_AT_START);
    let mut report = SyncReport::default();
    bob.net.settle_inbox(a, &mut report).unwrap();
    let ids: Vec<Vec<u8>> =
        bob.net.received_texts(alice.pk.clone()).unwrap().into_iter().map(|t| t.message_id).collect();
    assert!(bob.net.mark_read(alice.pk.clone(), ids[1].clone()).unwrap());
    bob.net.commit_receipts(&mut report);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(bob.net.answer_room(a), ANSWER_ROOM_AT_START - 2 * relay_charge(256));
    let sent = |n: usize| {
        let id: [u8; 32] = ids[n].as_slice().try_into().unwrap();
        match bob.core.prior_send(&key(&alice), &client_id::receipt(&id, 0)).unwrap() {
            Some(SendResult::AlreadyPending { message }) => message.message_id,
            other => panic!("text {n}: {other:?}"),
        }
    };
    assert_eq!(sent(0), sent(2), "one receipt for the two others");
    assert_ne!(sent(0), sent(1));
    alice.net.sync();
    sync(&bob);
    alice.net.sync();
    assert_eq!(alice.undelivered(&bob), 0);
    relay.stop();
}

/// The receipt for several messages is found under the receipt id of each,
/// so each is answered again when it arrives again.
#[test]
fn a_message_receipted_with_others_is_answered_again() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = pair(&addr);
    for n in 0..3 {
        text(&addr, &alice, &bob, n);
    }
    let again: Vec<Vec<u8>> = (0..3).map(|n| pending_text_wire(&alice, &bob, &format!("t{n}")).unwrap()).collect();
    sync(&bob);
    assert_eq!(take_all(&addr, &relay, &alice, &bob), [256], "the one receipt, lost");
    for wire in again {
        let id = core_protocol::messaging::message_id(&wire);
        let sent = bob.core.prior_send(&key(&alice), &client_id::receipt(&id, 0)).unwrap();
        assert!(matches!(sent, Some(SendResult::AlreadyAcknowledged { .. })), "{sent:?}");
        inject(&addr, &bob, Envelope::Message { sender: key(&alice), wire }.encode());
    }
    assert_eq!(sync(&bob).duplicates, 3);
    alice.net.sync();
    assert_eq!(alice.undelivered(&bob), 0);
    relay.stop();
}

/// Alice and Bob, contacts of each other by name, no session yet; Bob's
/// bundle is on the relay, and Alice's room does not grow until the test
/// says.
fn strangers(addr: &str) -> (Device, Device) {
    let (alice, bob) = (Device::new(addr, 1), Device::new(addr, 2));
    alice.net.add_named_contact(bob.core.contact_card().unwrap(), "bob".into()).unwrap();
    bob.net.add_named_contact(alice.core.contact_card().unwrap(), "alice".into()).unwrap();
    bob.net.publish_prekeys().unwrap();
    alice.net.set_room_clock(Some(0));
    (alice, bob)
}

/// The handshake of Alice's own session with Bob, if she has one.
fn own_start(alice: &Device, bob: &Device) -> Option<Vec<u8>> {
    alice.core.initiator_handshake(handle(bob)).ok().flatten()
}

/// Bob refuses the handshake of Alice's session, as a modified app can as
/// often as it likes.
fn refuse(addr: &str, alice: &Device, bob: &Device) {
    let hs = own_start(alice, bob).expect("a session of Alice's own");
    let refusal = bob
        .core
        .make_handshake_refusal(key(alice), &hs, crate::RefusalReason::StaleSignedPrekey)
        .unwrap()
        .unwrap();
    inject(addr, alice, Envelope::Refusal { sender: key(bob), refusal }.encode());
}

/// What the relay counts for the distinct envelopes stored for `of`, which
/// are then deleted.
fn counted(addr: &str, relay: &RelayHandle, of: &Device, seen: &mut std::collections::HashSet<Vec<u8>>) -> u64 {
    let stored = relay.stored(&key(of));
    if !stored.is_empty() {
        relay::client::Connection::connect(addr, std::time::Duration::from_secs(2))
            .unwrap()
            .delete(key(of), stored.iter().map(|(seq, _)| *seq).collect())
            .unwrap();
    }
    stored.into_iter().filter(|(_, env)| seen.insert(env.clone())).map(|(_, env)| relay_charge(env.len())).sum()
}

/// R-98: Bob refuses the handshake of every session Alice starts, and
/// deletes what she sent. She starts nine and no more, in whole rounds as in
/// single syncs; each costs what `SESSION_START_CHARGE` says. Her text stays
/// queued meanwhile. Once there is room she starts one more, and with a Bob
/// who refuses nothing the text arrives.
#[test]
fn a_contact_that_refuses_every_handshake_draws_only_what_the_room_allows() {
    for whole_rounds in [true, false] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = strangers(&addr);
        let round = |alice: &Device| match whole_rounds {
            true => alice.net.sync_conversations(),
            false => alice.net.sync(),
        };
        // The first round starts the session for the text.
        alice.net.chat_send(bob.pk.clone(), b"first".to_vec(), "hello".into()).unwrap();
        alice.net.sync_conversations();
        let (mut seen, mut drawn, mut starts) = (std::collections::HashSet::new(), 0, 0);
        for n in 0..30 {
            drawn += counted(&addr, &relay, &bob, &mut seen);
            if own_start(&alice, &bob).is_none() {
                assert_eq!(round(&alice).published, 0, "round {n}: no start, nothing sent");
                continue;
            }
            starts += 1;
            refuse(&addr, &alice, &bob);
            round(&alice);
            // Written again: the one before went with the session refused.
            let id = format!("t{n}").into_bytes();
            alice.net.chat_send(bob.pk.clone(), id, "hello".into()).unwrap();
        }
        assert_eq!(starts, ANSWER_ROOM_AT_START / SESSION_START_CHARGE);
        assert_eq!(starts, 9);
        let left = ANSWER_ROOM_AT_START - 9 * SESSION_START_CHARGE;
        assert_eq!(alice.net.answer_room(handle(&bob)), left);
        assert!(drawn >= 9 * SESSION_START_CHARGE, "{drawn}");

        // A moment too early, then in time.
        let due = growth(SESSION_START_CHARGE - left);
        alice.net.set_room_clock(Some(due - 100));
        alice.net.sync_conversations();
        assert_eq!(own_start(&alice, &bob), None);
        alice.net.set_room_clock(Some(due + 100));
        alice.net.sync_conversations();
        assert!(own_start(&alice, &bob).is_some());
        for _ in 0..4 {
            bob.net.sync_conversations();
            alice.net.sync_conversations();
        }
        let entries = alice.net.chat_entries(bob.pk.clone()).unwrap();
        assert_eq!(entries.last().unwrap().state, ChatEntryState::Delivered, "whole rounds {whole_rounds}");
        relay.stop();
    }
}

/// A start this device makes for another reason takes from the same room:
/// after a reset, and after the contact withdrew its session. Without room it
/// waits, asked for in the store, so also across a restart of the app.
#[test]
fn a_start_after_a_reset_or_a_withdrawal_waits_for_the_room_too() {
    for withdrawn in [false, true] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = strangers(&addr);
        // Bob starts the session, so that he can withdraw it.
        alice.net.publish_prekeys().unwrap();
        bob.net.chat_send(alice.pk.clone(), b"b".to_vec(), "hi".into()).unwrap();
        for _ in 0..3 {
            bob.net.sync_conversations();
            alice.net.sync_conversations();
        }
        assert!(alice.core.has_session(handle(&bob)).unwrap() && own_start(&alice, &bob).is_none());
        alice.net.set_answer_room(handle(&bob), SESSION_START_CHARGE - 1);
        if withdrawn {
            let held = bob.core.initiator_handshake(handle(&alice)).unwrap().unwrap();
            let refusal =
                bob.core.make_withdrawal_notice(key(&alice), crate::handshake_identity(&held)).unwrap().unwrap();
            inject(&addr, &alice, Envelope::Refusal { sender: key(&bob), refusal }.encode());
        } else {
            alice.net.reset_session(bob.pk.clone()).unwrap();
        }
        for _ in 0..3 {
            alice.net.sync_conversations();
            assert!(!alice.core.has_session(handle(&bob)).unwrap(), "withdrawn {withdrawn}: given up, none started");
        }
        let alice = alice.restart(&addr);
        alice.net.set_room_clock(Some(0));
        alice.net.set_answer_room(handle(&bob), SESSION_START_CHARGE - 1);
        alice.net.sync_conversations();
        assert_eq!(own_start(&alice, &bob), None, "withdrawn {withdrawn}: still waiting after a restart");
        alice.net.set_answer_room(handle(&bob), SESSION_START_CHARGE);
        alice.net.sync_conversations();
        assert!(own_start(&alice, &bob).is_some(), "withdrawn {withdrawn}");
        assert_eq!(alice.net.answer_room(handle(&bob)), 0);
        relay.stop();
    }
}

/// A refusal without room gives the refused session up at once and leaves
/// the start to a later round, which is not a round cut short; another
/// contact's session is not held back.
#[test]
fn a_refusal_without_room_gives_the_session_up_and_holds_nobody_else() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = strangers(&addr);
    let carol = Device::new(&addr, 3);
    alice.net.add_named_contact(carol.core.contact_card().unwrap(), "carol".into()).unwrap();
    carol.net.add_named_contact(alice.core.contact_card().unwrap(), "alice".into()).unwrap();
    carol.net.publish_prekeys().unwrap();
    alice.net.chat_send(bob.pk.clone(), b"b".to_vec(), "hello".into()).unwrap();
    alice.net.sync_conversations();
    refuse(&addr, &alice, &bob);
    alice.net.set_answer_room(handle(&bob), 0);
    // As a conflict resolution cut off by a crash leaves it: a wait for
    // Bob's session, which would hold every later start back.
    const ACCEPT_ONLY_AND_SWITCH_WAIT: u8 = 4 | 128;
    alice.net.set_flags_for_test(&bob.pk, ACCEPT_ONLY_AND_SWITCH_WAIT);
    alice.net.chat_send(carol.pk.clone(), b"c".to_vec(), "hello".into()).unwrap();
    let r = alice.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(!alice.core.has_session(handle(&bob)).unwrap(), "given up");
    assert!(own_start(&alice, &carol).is_some(), "Carol's was started");
    assert_eq!(alice.net.answer_room(handle(&bob)), 0);
    // The start is asked for in the store, so it comes with no text queued:
    // the one there was went with the refused session.
    alice.net.set_answer_room(handle(&bob), SESSION_START_CHARGE);
    alice.net.sync_conversations();
    assert!(own_start(&alice, &bob).is_some(), "started once there is room");
    relay.stop();
}

/// Only a session that was made takes from the room: a contact whose bundle
/// is not on the relay costs nothing, however often a start is tried, in the
/// round's own start and in the one after a refusal.
#[test]
fn a_start_that_fails_takes_no_room() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = strangers(&addr);
    let carol = Device::new(&addr, 3);
    alice.net.add_named_contact(carol.core.contact_card().unwrap(), "carol".into()).unwrap();
    alice.net.chat_send(carol.pk.clone(), b"c".to_vec(), "hello".into()).unwrap();
    for _ in 0..12 {
        alice.net.sync_conversations();
        assert_eq!(own_start(&alice, &carol), None);
    }
    assert_eq!(alice.net.answer_room(handle(&carol)), ANSWER_ROOM_AT_START);

    // Bob refuses on a relay that has lost his bundle.
    alice.net.chat_send(bob.pk.clone(), b"b".to_vec(), "hello".into()).unwrap();
    alice.net.sync_conversations();
    let empty = start_relay();
    let addr = empty.addr().to_string();
    let alice = alice.restart(&addr);
    alice.net.set_room_clock(Some(0));
    refuse(&addr, &alice, &bob);
    let r = alice.net.sync();
    assert!(r.errors.iter().any(|e| e.starts_with("restarting the session")), "{:?}", r.errors);
    assert_eq!(own_start(&alice, &bob), None);
    assert_eq!(alice.net.answer_room(handle(&bob)), ANSWER_ROOM_AT_START);
    empty.stop();
    relay.stop();
}
