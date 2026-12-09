//! `NetworkMessenger::start_session` commits the session and its OPEN in
//! one transaction (`Messenger::create_session_with_first`): the OPEN is
//! always the session's first message (`pn` = 0, `n` = 0), the only one the
//! contact makes the session from, and a start that fails leaves nothing.

use super::net_harness::*;
use super::*;
use crate::network::chat::{ChatEntryState, ChatSessionState};
use crate::network::wire::client_id;

fn met(addr: &str) -> (Device, Device) {
    let (alice, bob) = (Device::new(addr, 1), Device::new(addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    (alice, bob)
}

fn rounds(devices: &[&Device], n: usize) {
    for _ in 0..n {
        for d in devices {
            let r = d.net.sync_conversations();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
        }
    }
}

fn canary() -> String {
    String::from_utf8(CANARY.to_vec()).unwrap()
}

/// Right after `start_session`, before anything else, the session's only
/// pending message is its OPEN, and it is the session's first message.
#[test]
fn a_started_session_holds_its_open_as_its_first_message() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.net.start_session(bob.pk.clone()).unwrap();
    let handle = local_session_handle(bob.pk.clone()).unwrap();
    let handshake = alice.core.initiator_handshake(handle).unwrap().unwrap();
    let pending = alice.core.pending_outgoing(handle).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].client_message_id, client_id::open(&handshake));
    assert!(crate::can_be_first(&pending[0].wire), "pn = 0, n = 0");
    relay.stop();
}

/// A failure of the one commit (a precondition of its transaction that does
/// not hold) leaves neither the session nor the OPEN; the round reports it,
/// and the next round starts the session again.
#[test]
fn a_failed_commit_of_the_start_leaves_nothing_and_the_next_round_starts_again() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), format!("after a failed start{}", canary()))
        .unwrap();
    crate::initiator_hooks::fail_next_commit();
    let r = alice.net.sync_conversations();
    assert!(!r.errors.is_empty(), "the failed start is reported");
    let handle = local_session_handle(bob.pk.clone()).unwrap();
    assert!(!alice.core.has_session(handle).unwrap());
    {
        let store = alice.core.store.lock().unwrap();
        for ns in ["session:", "handle:", "hsout:", "outbox:", "sendid:"] {
            assert!(store.list_keys_with_prefix(ns).unwrap().is_empty(), "nothing in {ns}");
        }
    }
    assert!(stored_messages(&relay, &bob).is_empty(), "nothing was sent");
    assert_eq!(alice.net.chat_entries(bob.pk.clone()).unwrap()[0].state, ChatEntryState::Queued);

    rounds(&[&alice, &bob, &alice], 3);
    for (a, b) in [(&alice, &bob), (&bob, &alice)] {
        assert_eq!(a.net.conversation(b.pk.clone()).unwrap().session, ChatSessionState::Established);
    }
    assert_eq!(alice.net.chat_entries(bob.pk.clone()).unwrap()[0].state, ChatEntryState::Delivered);
    relay.stop();
}

/// A text committed right after `start_session` and cancelled before it was
/// transmitted: the OPEN is still the pending first message, so the contact
/// makes the session from it, and the next text is delivered; the cancelled
/// one never arrives.
#[test]
fn a_text_cancelled_right_after_the_start_leaves_the_open_first() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.net.start_session(bob.pk.clone()).unwrap();
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), format!("cancelled{}", canary()))
        .unwrap();
    alice.net.cancel_text(bob.pk.clone(), b"t1".to_vec()).unwrap();
    let handle = local_session_handle(bob.pk.clone()).unwrap();
    let handshake = alice.core.initiator_handshake(handle).unwrap().unwrap();
    let pending = alice.core.pending_outgoing(handle).unwrap();
    assert_eq!(pending[0].client_message_id, client_id::open(&handshake));
    assert!(crate::can_be_first(&pending[0].wire));
    alice
        .net
        .chat_send(bob.pk.clone(), b"t2".to_vec(), format!("after the cancel{}", canary()))
        .unwrap();
    rounds(&[&alice, &bob, &alice], 3);

    for (a, b) in [(&alice, &bob), (&bob, &alice)] {
        assert_eq!(a.net.conversation(b.pk.clone()).unwrap().session, ChatSessionState::Established);
    }
    let received = bob.net.chat_entries(alice.pk.clone()).unwrap();
    assert_eq!(received.len(), 1, "the cancelled text never arrives");
    assert!(received[0].text.0.starts_with("after the cancel"));
    assert_eq!(
        alice
            .net
            .chat_entries(bob.pk.clone())
            .unwrap()
            .iter()
            .map(|e| e.state)
            .collect::<Vec<_>>(),
        [ChatEntryState::Cancelled, ChatEntryState::Delivered]
    );
    relay.stop();
}
