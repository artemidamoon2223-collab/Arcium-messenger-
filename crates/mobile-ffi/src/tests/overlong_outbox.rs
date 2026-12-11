//! Tracker R-26: a message longer than the relay stores must not stay in the
//! outbox forever. The exported raw `send_message` refuses one; a message an
//! older build committed (which bounded neither `send_text` nor
//! `send_message`) is given up unsent, shown as such, and neither holds up
//! the messages after it to that contact nor ends the round before the
//! mailbox is read. The old builds' commits are made here with
//! `send_committed`, which bounds nothing; the relay runs in this process,
//! over TCP.

use super::net_harness::*;
use super::*;
use crate::network::wire::{client_id, MAX_CONTENT};
use crate::network::{TextState, TOO_LARGE_GIVEN_UP};
use zeroize::Zeroizing;

fn handle(with: &Device) -> u64 {
    core_crypto::session_handle::local_session_handle(with.pk.as_slice().try_into().unwrap())
}

/// A text as a build before padding committed it (`PAYLOAD_V1`, type 1),
/// `len` bytes of content.
fn v1_text(len: usize) -> Zeroizing<Vec<u8>> {
    let mut p = vec![1u8];
    p.resize(1 + len, b'x');
    Zeroizing::new(p)
}

/// The raw call refuses a plaintext longer than `MAX_CONTENT` and commits
/// nothing; one exactly that long is committed.
#[test]
fn an_over_long_raw_send_message_is_refused() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let to_bob = handle(&bob);
    let before = alice.core.pending_outgoing(to_bob).unwrap().len();
    for len in [MAX_CONTENT + 1, 70 * 1024, 2 << 20] {
        let r = alice.core.send_message(to_bob, b"big-raw".to_vec(), vec![b'x'; len]);
        assert!(matches!(r, Err(CoreError::InvalidArgument { .. })), "{len}: {r:?}");
    }
    assert_eq!(alice.core.pending_outgoing(to_bob).unwrap().len(), before, "nothing committed");
    let r = alice.core.send_message(to_bob, b"big-raw".to_vec(), vec![b'x'; MAX_CONTENT]);
    assert!(matches!(r, Ok(SendResult::Sent { .. })), "{r:?}");
    relay.stop();
}

/// A 70 KiB text an older build committed is refused by the relay
/// (TOO_LARGE) on every try. It is given up unsent instead: the round says
/// so, the text reads `Abandoned`, and the text committed after it reaches
/// Bob.
#[test]
fn a_stored_text_the_relay_refuses_as_too_large_is_given_up_and_the_next_goes_out() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let to_bob = handle(&bob);
    alice
        .core
        .send_committed(to_bob, &client_id::text(b"old-big"), &v1_text(70 * 1024))
        .unwrap();
    alice.send(&bob, "after", "the next text");

    let r = alice.sync();
    bob.sync();
    assert_eq!(bob.texts(&alice), ["the next text"], "not held up behind it");
    assert_eq!(r.errors, [TOO_LARGE_GIVEN_UP], "given up, not refused by the relay");
    settle(&[&alice, &bob]);
    assert_eq!(alice.undelivered(&bob), 0, "out of the outbox");
    let state = alice
        .net
        .send_text(bob.pk.clone(), b"old-big".to_vec(), b"again".to_vec())
        .unwrap()
        .state;
    assert_eq!(state, TextState::Abandoned);
    relay.stop();
}

/// The edge: a stored text whose envelope is exactly as long as the relay
/// stores is still sent and stored; one byte more and it is given up.
#[test]
fn a_stored_text_at_the_relay_limit_is_still_sent() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let to_bob = handle(&bob);
    // 37 clear bytes, 40 of ratchet header, 24 of nonce, 16 of tag, the
    // control prefix byte of version 3, and the type byte of a `PAYLOAD_V1`.
    let fits = relay::protocol::MAX_ENVELOPE - 119;
    alice.core.send_committed(to_bob, &client_id::text(b"edge"), &v1_text(fits)).unwrap();
    alice.core.send_committed(to_bob, &client_id::text(b"over"), &v1_text(fits + 1)).unwrap();
    let r = alice.sync();
    assert_eq!(r.errors, [TOO_LARGE_GIVEN_UP]);
    let sizes: Vec<usize> = relay
        .stored(bob.pk.as_slice().try_into().unwrap())
        .into_iter()
        .map(|(_, e)| e.len())
        .collect();
    assert_eq!(sizes, [relay::protocol::MAX_ENVELOPE]);
    relay.stop();
}

/// A 2 MiB message an older build committed (raw `send_message`) makes a
/// frame past the limit, an error that ended every round before the mailbox
/// was read. It is given up unsent: in the same round Alice receives Carol's
/// text, and the raw call reports the message `Abandoned`.
#[test]
fn a_stored_message_past_the_frame_limit_no_longer_stops_the_round() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let carol = Device::new(&addr, 3);
    carol.knows(&alice);
    alice.knows(&carol);
    alice.net.publish_prekeys().unwrap();
    carol.net.start_session(alice.pk.clone()).unwrap();
    settle(&[&alice, &bob, &carol]);

    let to_bob = handle(&bob);
    let raw = Zeroizing::new(vec![b'x'; 2 << 20]);
    alice.core.send_committed(to_bob, b"x-big", &raw).unwrap();
    carol.send(&alice, "c1", "from carol");
    carol.sync();

    let r = alice.sync();
    assert_eq!(alice.texts(&carol), ["from carol"], "{:?}", r.errors);
    assert!(r.fetched > 0, "the mailbox was read");
    assert_eq!(r.errors, [TOO_LARGE_GIVEN_UP], "the round goes on");
    let again = alice.core.send_message(to_bob, b"x-big".to_vec(), b"small".to_vec());
    assert!(matches!(again, Ok(SendResult::Abandoned { .. })), "{again:?}");
    settle(&[&alice, &bob, &carol]);
    relay.stop();
}
