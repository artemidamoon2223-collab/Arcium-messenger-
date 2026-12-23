//! Two contacts whose keys have the same session handle
//! (`local_session_handle`: 8 bytes of a hash of the key), between
//! independent devices over a real relay.
//!
//! Two real keys with one handle cost about 2^32 tries, so the tests cut the
//! handle to no bits at all (`handle_hook`): on the test's thread every
//! contact of every device has handle 0. `add_contact` refuses the second
//! such card; a store that holds two (pinned by a build before that check)
//! is made by writing the second card as that build did.
//!
//! In each test Alice holds a session with Bob, under the handle, and has
//! Carol pinned too. What must hold: with Carol there is no session, nothing
//! is sent, read, given up or removed on Bob's session in Carol's name, and
//! Carol can be deleted.

use super::net_harness::*;
use super::*;
use crate::handshake::RefusalReason;
use crate::network::chat::{ChatEntryState, ChatSessionState};
use crate::network::handle_hook;
use crate::network::wire::Envelope;

/// The handle of every contact on this thread.
const SHARED: u64 = 0;
const FLAG_ACCEPT_ONLY: u8 = 4;
const FLAG_CONFLICT: u8 = 16;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

/// Pins `other`'s card in `d`'s store as `add_contact` did before it refused
/// a card that shares a handle.
fn pinned_by_an_earlier_build(d: &Device, other: &Device) {
    let card = other.core.contact_card().unwrap();
    let store = d.core.store.lock().unwrap();
    store.put(&crate::contacts::contact_key(&key(other)), &card).unwrap();
}

/// Alice, Bob and Carol, all handles shared from here on: Alice has both
/// pinned, each of them has Alice.
fn three(addr: &str) -> (Device, Device, Device) {
    handle_hook::set_mask(SHARED);
    let (alice, bob, carol) = (Device::new(addr, 1), Device::new(addr, 2), Device::new(addr, 3));
    alice.knows(&bob);
    bob.knows(&alice);
    carol.knows(&alice);
    pinned_by_an_earlier_build(&alice, &carol);
    (alice, bob, carol)
}

/// [`three`], with a session Alice started and Bob accepted.
fn talking(addr: &str) -> (Device, Device, Device) {
    let (alice, bob, carol) = three(addr);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    settle(&[&alice, &bob]);
    assert_eq!(alice.core.session_peer(SHARED).unwrap(), Some(key(&bob)));
    (alice, bob, carol)
}

fn no_session<T: std::fmt::Debug>(r: Result<T, CoreError>) -> bool {
    matches!(r, Err(CoreError::NoSession { session_id: SHARED }))
}

fn stored_for(relay: &relay::server::RelayHandle, d: &Device) -> Vec<Envelope> {
    relay
        .stored(&key(d))
        .iter()
        .map(|(_, e)| Envelope::decode(e).expect("an envelope"))
        .collect()
}

/// `d`'s conversation with `with`: (outgoing, state, text).
fn chat(d: &Device, with: &Device) -> Vec<(bool, ChatEntryState, String)> {
    d.net
        .chat_entries(with.pk.clone())
        .unwrap()
        .into_iter()
        .map(|e| (e.outgoing, e.state, e.text.0))
        .collect()
}

/// A card whose handle a pinned contact has is refused, by both ways to add
/// one, and nothing is pinned. The same card again, and another card for a
/// pinned identity, are answered as before; so is a card with a handle of
/// its own.
#[test]
fn a_card_that_shares_a_handle_with_a_contact_is_refused() {
    handle_hook::set_mask(SHARED);
    let addr = "127.0.0.1:1";
    let (alice, bob, carol) = (Device::new(addr, 1), Device::new(addr, 2), Device::new(addr, 3));
    alice.knows(&bob);
    let card = carol.core.contact_card().unwrap();
    assert!(matches!(
        alice.core.add_contact(card.clone()),
        Err(CoreError::SessionIdCollision { session_id: SHARED })
    ));
    assert!(matches!(
        alice.net.add_named_contact(card.clone(), "carol".into()),
        Err(CoreError::SessionIdCollision { session_id: SHARED })
    ));
    assert_eq!(alice.core.contacts().unwrap(), vec![bob.pk.clone()]);

    alice.knows(&bob);
    let mut changed = bob.core.contact_card().unwrap();
    changed[40] ^= 1;
    assert!(matches!(alice.core.add_contact(changed), Err(CoreError::ContactIdentityChanged)));

    handle_hook::set_mask(u64::MAX);
    assert_eq!(alice.core.add_contact(card).unwrap(), carol.pk);
    assert_eq!(alice.core.contacts().unwrap().len(), 2);
}

/// With the contact that shares the handle there is no session: nothing is
/// committed, read or marked on the other contact's session in its name, no
/// session is started under the handle, and nothing of that session goes to
/// its mailbox.
#[test]
fn nothing_is_sent_or_read_on_another_contacts_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = talking(&addr);
    assert!(alice.net.has_session_with(&key(&bob)).unwrap());
    assert!(!alice.net.has_session_with(&key(&carol)).unwrap());
    assert_eq!(
        alice.net.conversation(carol.pk.clone()).unwrap().session,
        ChatSessionState::None
    );

    let pending = alice.core.pending_outgoing_all(SHARED).unwrap().len();
    assert!(no_session(alice.net.send_text(carol.pk.clone(), b"c1".to_vec(), b"for carol".to_vec())));
    assert_eq!(alice.core.pending_outgoing_all(SHARED).unwrap().len(), pending, "nothing committed");
    assert!(no_session(alice.net.undelivered(carol.pk.clone())));
    // Carol has published nothing: the refusal comes before the relay is asked.
    assert!(matches!(
        alice.net.start_session(carol.pk.clone()),
        Err(CoreError::SessionIdCollision { session_id: SHARED })
    ));

    bob.send(&alice, "b1", "for alice");
    bob.sync();
    alice.sync();
    assert!(no_session(alice.net.received_texts(carol.pk.clone())));
    let received = alice.net.received_texts(bob.pk.clone()).unwrap();
    assert_eq!(alice.texts(&bob), ["for alice"]);
    assert!(no_session(alice.net.mark_read(carol.pk.clone(), received[0].message_id.clone())));
    // Whatever the id: the session is asked for before anything else.
    assert!(no_session(alice.net.mark_read(carol.pk.clone(), vec![1, 2, 3])));
    assert_eq!(alice.texts(&bob), ["for alice"], "still unread");

    alice.send(&bob, "a1", "for bob");
    settle(&[&alice, &bob]);
    assert_eq!(bob.texts(&alice), ["for bob"]);
    assert!(stored_for(&relay, &carol).is_empty(), "nothing of Bob's session went to Carol");
    relay.stop();
}

/// From the chat: a text for the contact that shares the handle stays
/// queued, the round says why no session can be started, the other contact
/// receives nothing of it, and that contact's texts enter its own
/// conversation only.
#[test]
fn a_text_for_a_contact_sharing_a_handle_stays_queued() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = talking(&addr);
    alice
        .net
        .chat_send(carol.pk.clone(), b"c1".to_vec(), "for carol".into())
        .unwrap();
    let r = alice.net.sync_conversations();
    assert_eq!(r.errors, ["session id 0 is already held by a different peer"]);
    assert_eq!(chat(&alice, &carol), [(true, ChatEntryState::Queued, "for carol".into())]);
    assert_eq!(
        alice.net.conversation(carol.pk.clone()).unwrap().session,
        ChatSessionState::None
    );
    assert!(bob.net.sync_conversations().errors.is_empty());
    assert!(chat(&bob, &alice).is_empty(), "Bob got nothing");
    assert!(stored_for(&relay, &carol).is_empty());

    bob.net
        .chat_send(alice.pk.clone(), b"b1".to_vec(), "for alice".into())
        .unwrap();
    assert!(bob.net.sync_conversations().errors.is_empty());
    // Accepted, and not yet taken into any history.
    assert_eq!(alice.sync().accepted, 1);
    assert_eq!(chat(&alice, &carol).len(), 1, "Bob's text is not in Carol's conversation");
    assert_eq!(chat(&alice, &bob), [(false, ChatEntryState::Received, "for alice".into())]);
    relay.stop();
}

/// Resetting the session with the contact that shares the handle, or
/// resolving a conflict with it, leaves the other contact's session where
/// it is: an established one, and one of our own not yet confirmed.
#[test]
fn a_reset_or_a_resolved_conflict_leaves_the_other_contacts_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = talking(&addr);
    alice.net.reset_session(carol.pk.clone()).unwrap();
    assert!(alice.net.has_session_with(&key(&bob)).unwrap());
    alice.send(&bob, "a1", "still here");
    settle(&[&alice, &bob]);
    assert_eq!(bob.texts(&alice), ["still here"]);
    relay.stop();

    // Our own unconfirmed session with Bob; the conflict is Alice's to
    // resolve only if her key is the greater one.
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = loop {
        let (alice, bob, carol) = three(&addr);
        if key(&alice) > key(&carol) {
            break (alice, bob, carol);
        }
    };
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    let handshake = alice.core.initiator_handshake(SHARED).unwrap().expect("ours");
    alice.net.set_flags_for_test(&carol.pk, FLAG_CONFLICT);
    alice.net.resolve_session_conflict(carol.pk.clone()).unwrap();
    assert_eq!(alice.core.initiator_handshake(SHARED).unwrap(), Some(handshake));
    let owed = crate::network::chat::withdrawal_key(&key(&carol));
    assert!(
        alice.core.store.lock().unwrap().get(&owed).is_err(),
        "no handshake of Bob's session withdrawn"
    );
    assert_eq!(
        alice.net.conversation(carol.pk.clone()).unwrap().session,
        ChatSessionState::AwaitingPeerSession
    );
    relay.stop();
}

/// A refusal from the contact that shares the handle, naming the handshake
/// of our unconfirmed session with the other contact (which a relay shows
/// it), is dropped: that session stays.
#[test]
fn a_refusal_from_a_contact_sharing_a_handle_gives_up_no_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = three(&addr);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    let handshake = alice.core.initiator_handshake(SHARED).unwrap().expect("ours");
    let refusal = carol
        .core
        .make_handshake_refusal(key(&alice), &handshake, RefusalReason::OneTimePrekeyUnavailable)
        .unwrap()
        .expect("a refusal");
    let sender = key(&carol);
    inject(&addr, &alice, Envelope::Refusal { sender, refusal }.encode());
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.dropped, 1);
    assert_eq!(alice.core.initiator_handshake(SHARED).unwrap(), Some(handshake));
    settle(&[&bob, &alice]);
    assert!(alice.core.rekey_status(SHARED, 0).unwrap().has_received, "Bob accepted the session");
    relay.stop();
}

/// A withdrawal notice from the contact that shares the handle, naming a
/// handshake recorded as accepted from it, is dropped: the session Alice
/// holds as responder is the other contact's, and stays.
#[test]
fn a_withdrawal_from_a_contact_sharing_a_handle_gives_up_no_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = three(&addr);
    alice.net.publish_prekeys().unwrap();
    bob.net.start_session(alice.pk.clone()).unwrap();
    settle(&[&bob, &alice]);
    assert_eq!(alice.core.initiator_handshake(SHARED).unwrap(), None, "Alice is the responder");
    let named = [9u8; 32];
    {
        let store = alice.core.store.lock().unwrap();
        store
            .put(&crate::prekeys::accepted_handshake_key(&key(&carol)), &named)
            .unwrap();
    }
    let refusal = carol
        .core
        .make_withdrawal_notice(key(&alice), named)
        .unwrap()
        .expect("a notice");
    let sender = key(&carol);
    inject(&addr, &alice, Envelope::Refusal { sender, refusal }.encode());
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.dropped, 1);
    assert!(alice.net.has_session_with(&key(&bob)).unwrap());
    bob.send(&alice, "b1", "still here");
    settle(&[&bob, &alice]);
    assert_eq!(alice.texts(&bob), ["still here"]);
    relay.stop();
}

/// A withdrawal Alice owes the contact that shares the handle is sent,
/// though a session is stored under the handle: it is not that contact's.
#[test]
fn a_withdrawal_owed_to_a_contact_sharing_a_handle_is_sent() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, _bob, carol) = talking(&addr);
    {
        let store = alice.core.store.lock().unwrap();
        store
            .put(&crate::network::chat::withdrawal_key(&key(&carol)), &[7u8; 32])
            .unwrap();
    }
    alice.net.set_flags_for_test(&carol.pk, FLAG_ACCEPT_ONLY);
    let r = alice.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(
        matches!(stored_for(&relay, &carol)[..], [Envelope::Refusal { sender, .. }] if sender == key(&alice)),
        "the notice is in Carol's mailbox"
    );
    relay.stop();
}

/// A handshake and a first message from the contact that shares the handle:
/// the handshake is refused by the core (the handle is taken) and reported,
/// and the message is not read under the other contact's session: it waits
/// on the relay, and that session goes on.
#[test]
fn a_message_from_a_contact_sharing_a_handle_is_not_read_under_the_other_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = talking(&addr);
    carol.net.start_session(alice.pk.clone()).unwrap();
    carol.sync();
    let from_carol = |relay: &relay::server::RelayHandle| {
        stored_for(relay, &alice)
            .into_iter()
            .filter(|e| e.sender() == key(&carol))
            .collect::<Vec<_>>()
    };
    assert!(matches!(
        from_carol(&relay)[..],
        [Envelope::Handshake { .. }, Envelope::Message { .. }]
    ));
    let r = alice.sync();
    assert_eq!(r.errors, ["handshake refused: session id 0 is already held by a different peer"]);
    assert_eq!((r.accepted, r.deferred), (0, 1));
    assert!(matches!(from_carol(&relay)[..], [Envelope::Message { .. }]), "the message waits");
    // Nothing was committed on Bob's session for it (no GONE, no receipt).
    assert!(alice.core.pending_outgoing_all(SHARED).unwrap().is_empty());
    bob.send(&alice, "b1", "still here");
    bob.sync();
    alice.sync();
    assert_eq!(alice.texts(&bob), ["still here"]);
    relay.stop();
}

/// Deleting the contact that shares the handle removes its card and its
/// conversation, and nothing stored under the handle, which is the other
/// contact's session; that session goes on.
#[test]
fn deleting_a_contact_sharing_a_handle_leaves_the_other_contacts_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = talking(&addr);
    alice
        .net
        .chat_send(carol.pk.clone(), b"c1".to_vec(), "for carol".into())
        .unwrap();
    let far_wait = crate::network::far_wait_key(SHARED);
    alice.core.store.lock().unwrap().put(&far_wait, b"Bob's session's").unwrap();
    // A new process: it has not read that record yet.
    let alice = alice.restart(&addr);

    alice.net.delete_contact(carol.pk.clone()).unwrap();
    assert_eq!(alice.core.contacts().unwrap(), vec![bob.pk.clone()]);
    assert!(matches!(
        alice.net.chat_entries(carol.pk.clone()),
        Err(CoreError::UnknownContact)
    ));
    let hex: String = carol.pk.iter().map(|b| format!("{b:02x}")).collect();
    {
        let store = alice.core.store.lock().unwrap();
        let left: Vec<String> = ["contact:", "chat-meta:", "chat-open:", "chat-o:", "chat-e."]
            .iter()
            .flat_map(|ns| store.list_keys_with_prefix(ns).unwrap())
            .filter(|k| k.contains(&hex))
            .collect();
        assert_eq!(left, Vec::<String>::new());
        assert!(store.get(&far_wait).is_ok(), "what is stored under the handle stays");
    }
    // Nor does this process take that record for deleted: asked to forget
    // the session's waits, it still deletes it.
    alice.net.forget_far_waits(SHARED).unwrap();
    assert!(alice.core.store.lock().unwrap().get(&far_wait).is_err());
    assert_eq!(alice.core.session_peer(SHARED).unwrap(), Some(key(&bob)));
    alice.send(&bob, "a1", "still here");
    settle(&[&alice, &bob]);
    assert_eq!(bob.texts(&alice), ["still here"]);
    relay.stop();
}

/// What this process notes under the handle is the other contact's session's
/// too: a message of a chain that session no longer knows, seen once before
/// the contact that shares the handle is deleted, is named on its second
/// arrival after it.
#[test]
fn deleting_a_contact_sharing_a_handle_keeps_the_notes_of_the_other_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = talking(&addr);
    let forged = || {
        let header = core_crypto::ratchet::Header { dh: [7; 32], pn: 0, n: 0 };
        Envelope::Message {
            sender: key(&bob),
            wire: [&header.to_bytes()[..], &[0u8; FORGED_BODY][..]].concat(),
        }
        .encode()
    };
    inject(&addr, &alice, forged());
    let r = alice.sync();
    assert_eq!((r.dropped, r.published), (1, 0), "noted: {r:?}");
    alice.net.delete_contact(carol.pk.clone()).unwrap();
    inject(&addr, &alice, forged());
    let r = alice.sync();
    assert_eq!((r.dropped, r.published), (1, 1), "named to Bob: {r:?}");
    relay.stop();
}

/// Deleting the contact whose session holds the handle frees it: the other
/// contact can then have a session.
#[test]
fn deleting_the_contact_that_holds_the_handle_frees_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = talking(&addr);
    alice.net.delete_contact(bob.pk.clone()).unwrap();
    assert_eq!(alice.core.session_peer(SHARED).unwrap(), None);
    assert_eq!(alice.core.contacts().unwrap(), vec![carol.pk.clone()]);
    carol.net.publish_prekeys().unwrap();
    alice.net.start_session(carol.pk.clone()).unwrap();
    settle(&[&alice, &carol]);
    assert!(alice.net.has_session_with(&key(&carol)).unwrap());
    alice.send(&carol, "a1", "for carol");
    settle(&[&alice, &carol]);
    assert_eq!(carol.texts(&alice), ["for carol"]);
    relay.stop();
}
