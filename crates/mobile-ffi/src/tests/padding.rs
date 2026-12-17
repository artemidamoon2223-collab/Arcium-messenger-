//! Length padding over a real relay (`network::wire`, `BUCKETS`): every
//! envelope the relay stores is exactly one of the bucket sizes, a
//! retransmission of the same bytes is stored once, and every text still
//! arrives byte for byte. The relay runs in this process, over TCP.

use super::net_harness::*;
use super::*;
use crate::network::chat::MAX_TEXT_LEN;
use crate::network::wire::{client_id, Envelope, Payload, BUCKETS, MAX_CONTENT};
use relay::server::RelayHandle;
use zeroize::Zeroizing;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

fn handle(with: &Device) -> u64 {
    core_crypto::session_handle::local_session_handle(&key(with))
}

/// The kind byte and length of each envelope the relay holds for `to`.
fn stored_sizes(relay: &RelayHandle, to: &Device) -> Vec<(u8, usize)> {
    relay
        .stored(&key(to))
        .into_iter()
        .map(|(_, e)| (e[4], e.len()))
        .collect()
}

/// The envelope a text of `n` bytes should make, worked out apart from the
/// code under test: 37 clear bytes, 40 of ratchet header, 24 of nonce, 16 of
/// tag, 1 of control prefix (version 3), 3 of `type || len`, then the next
/// power of two from 256.
fn want_text_envelope(n: usize) -> usize {
    (121 + n).next_power_of_two().max(256)
}

/// Alice starts a session with Bob and sends texts at both edges of every
/// bucket, up to the largest a message holds. The relay stores her
/// handshake, her OPEN and each text at exactly the expected bucket; sending
/// them all again stores nothing new; Bob's receipts are 256 bytes each;
/// every text arrives byte for byte; a text too long for the largest bucket
/// is refused before it reaches the outbox.
#[test]
fn every_stored_envelope_is_a_bucket_long_and_a_resend_is_stored_once() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();

    let mut lens = vec![1, 2, 27, 1000, MAX_TEXT_LEN, MAX_CONTENT];
    for b in BUCKETS {
        lens.extend([b - 121, b - 120].into_iter().filter(|n| (1..=MAX_CONTENT).contains(n)));
    }
    lens.sort_unstable();
    lens.dedup();
    let texts: Vec<Vec<u8>> = lens
        .iter()
        .map(|&n| CANARY.iter().copied().cycle().take(n).collect())
        .collect();
    for (i, text) in texts.iter().enumerate() {
        alice
            .net
            .send_text(bob.pk.clone(), format!("p{i}").into_bytes(), text.clone())
            .unwrap();
    }
    let refused = alice
        .net
        .send_text(bob.pk.clone(), b"too-long".to_vec(), vec![b'x'; MAX_CONTENT + 1]);
    assert!(matches!(refused, Err(CoreError::InvalidArgument { .. })), "{refused:?}");
    assert_eq!(alice.undelivered(&bob), texts.len(), "the long text is not in the outbox");

    // One round of Alice's: her handshake, her OPEN and every text.
    alice.sync();
    let first = relay.stored(&key(&bob));
    // The handshake (version 3, 1652 bytes) fills the 2048-byte bucket.
    let mut want: Vec<(u8, usize)> = vec![(1, 2048), (2, 256)];
    want.extend(lens.iter().map(|&n| (2, want_text_envelope(n))));
    let mut got = stored_sizes(&relay, &bob);
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(got, want);

    // Every one is sent again (here a round publishes everything pending,
    // before and after it reads the mailbox), and the relay finds each the
    // same bytes it holds.
    let again = alice.sync();
    assert!(again.published as usize >= 2 + texts.len(), "all of it sent again: {}", again.published);
    assert_eq!(relay.stored(&key(&bob)), first, "stored once, byte for byte");

    // Bob's round: his receipts (for the OPEN and each text) wait for Alice.
    bob.sync();
    let receipts = stored_sizes(&relay, &alice);
    assert_eq!(receipts.len(), 1 + texts.len());
    assert!(receipts.iter().all(|&s| s == (2, 256)), "{receipts:?}");

    settle(&[&alice, &bob]);
    let received: Vec<Vec<u8>> = bob
        .net
        .received_texts(alice.pk.clone())
        .unwrap()
        .into_iter()
        .map(|t| t.text.0)
        .collect();
    assert_eq!(received, texts);
    assert_eq!(alice.undelivered(&bob), 0);
    assert_eq!(relay.canary_hits(), 0);
    relay.stop();
}

/// Two contacts write to Bob for the first time from the one one-time
/// prekey of his bundle: he accepts one and refuses the other. Every
/// envelope the relay holds meanwhile is a bucket long, the refusal 256
/// bytes, and it decodes as a refusal.
#[test]
fn a_refusal_is_stored_a_bucket_long() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = (Device::new(&addr, 1), Device::new(&addr, 2), Device::new(&addr, 3));
    for w in [&alice, &carol] {
        w.knows(&bob);
        bob.knows(w);
    }
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    carol.net.start_session(bob.pk.clone()).unwrap();
    let mut refusal = None;
    for _ in 0..4 {
        alice.sync();
        carol.sync();
        bob.sync();
        for d in [&alice, &bob, &carol] {
            for (_, e) in relay.stored(&key(d)) {
                assert!(BUCKETS.contains(&e.len()), "kind {} of {} bytes", e[4], e.len());
                if e[4] == 3 {
                    refusal = Some(e);
                }
            }
        }
        if refusal.is_some() {
            break;
        }
    }
    let refusal = refusal.expect("one of the two was refused");
    assert_eq!(refusal.len(), 256);
    assert!(matches!(Envelope::decode(&refusal), Some(Envelope::Refusal { .. })));
    relay.stop();
}

/// A handshake counts only under its own initiator key (`inbox.rs`, the one
/// check that binds it to the pinned sender): Carol's genuine handshake
/// delivered under Alice's sender is dropped and deleted, and no session or
/// handshake is recorded for either.
#[test]
fn a_handshake_under_another_contacts_sender_is_dropped() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob, carol) = (Device::new(&addr, 1), Device::new(&addr, 2), Device::new(&addr, 3));
    for w in [&alice, &carol] {
        w.knows(&bob);
        bob.knows(w);
    }
    bob.net.publish_prekeys().unwrap();
    carol.net.start_session(bob.pk.clone()).unwrap();
    let carols = carol.core.initiator_handshake(handle(&bob)).unwrap().expect("Carol's handshake");
    inject(&addr, &bob, Envelope::Handshake { sender: key(&alice), handshake: carols }.encode());
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!((r.fetched, r.dropped, r.sessions_accepted), (1, 1, 0));
    assert!(relay.stored(&key(&bob)).is_empty(), "deleted from the relay");
    assert!(relay.stored(&key(&alice)).is_empty(), "no refusal");
    for d in [&alice, &carol] {
        assert!(!bob.core.has_session(handle(d)).unwrap());
    }
    relay.stop();
}

/// Through the relay: a handshake and a refusal envelope with a fill that is
/// not zero, or at the length they had before padding, are dropped and
/// deleted, and change nothing: no refusal is made, and the genuine
/// handshake still forms the session afterwards.
#[test]
fn malformed_handshake_and_refusal_envelopes_are_dropped_and_deleted() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    let hs = alice.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
    let handshake = Envelope::Handshake { sender: key(&alice), handshake: hs.clone() }.encode();
    let refusal = Envelope::Refusal {
        sender: key(&alice),
        refusal: vec![6; crate::HANDSHAKE_REFUSAL_V1_LEN],
    }
    .encode();
    let (mut handshake_fill, mut refusal_fill) = (handshake.clone(), refusal.clone());
    handshake_fill[2047] = 1;
    refusal_fill[200] = 1;
    for e in [
        handshake_fill,
        [b"ARN1".as_slice(), &[1], &key(&alice), &hs].concat(),
        refusal_fill,
        refusal[..37 + crate::HANDSHAKE_REFUSAL_V1_LEN].to_vec(),
    ] {
        inject(&addr, &bob, e);
    }
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!((r.fetched, r.dropped, r.sessions_accepted), (4, 4, 0));
    assert!(relay.stored(&key(&bob)).is_empty(), "all deleted");
    assert!(relay.stored(&key(&alice)).is_empty(), "no refusal");
    assert!(!bob.core.has_session(handle(&alice)).unwrap());

    settle(&[&alice, &bob]);
    assert!(bob.core.has_session(handle(&alice)).unwrap(), "the genuine handshake still works");
    relay.stop();
}

/// Through the relay, with the real session keys: a message whose plaintext
/// has a fill that is not zero is authenticated, then discarded as an
/// unknown payload; one whose plaintext is not a bucket long makes an
/// envelope that is not a bucket long, which is deleted before any key
/// touches it (version 3: the size is a rule of the envelope). Neither gets
/// a receipt (they stay pending at the sender), and an honest text after
/// them still arrives.
#[test]
fn a_message_with_bad_padding_is_discarded_without_a_receipt() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let to_bob = handle(&bob);
    let good = Payload::Text(Zeroizing::new(b"fill".to_vec())).encode().unwrap().to_vec();
    let mut nonzero = good.clone();
    *nonzero.last_mut().unwrap() = 1;
    let off_bucket = good[..good.len() - 1].to_vec();
    let mut bad = Vec::new();
    for (id, plaintext) in [(&b"bad-fill"[..], nonzero), (b"bad-size", off_bucket)] {
        match alice.core.send_message(to_bob, id.to_vec(), plaintext).unwrap() {
            SendResult::Sent { message } => bad.push(message.message_id),
            other => panic!("{other:?}"),
        }
    }
    alice.sync();
    let r = bob.sync();
    assert_eq!((r.fetched, r.accepted, r.dropped), (2, 1, 2), "{r:?}");
    assert_eq!(r.errors, ["unknown payload type discarded"]);
    assert!(relay.stored(&key(&bob)).is_empty(), "both deleted from the mailbox");

    alice.send(&bob, "after", "honest");
    for _ in 0..3 {
        alice.sync();
        let r = bob.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }
    assert_eq!(bob.texts(&alice), ["honest"]);
    let pending: Vec<Vec<u8>> = alice
        .core
        .pending_outgoing(to_bob)
        .unwrap()
        .into_iter()
        .map(|m| m.message_id)
        .collect();
    assert_eq!(pending, bad, "no receipt for either");
    relay.stop();
}

/// GONE messages of 1, 5, 13 and 256 ids are stored at 256, 512, 1024 and
/// 16384 bytes.
#[test]
fn gone_messages_are_stored_a_bucket_long() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let to_alice = handle(&alice);
    for (i, n) in [1usize, 5, 13, 256].into_iter().enumerate() {
        let ids = vec![[i as u8 + 1; 32]; n];
        let payload = Payload::Gone(ids.clone()).encode().unwrap();
        bob.core.send_committed(to_alice, &client_id::gone(&ids, 0), &payload).unwrap();
    }
    bob.sync();
    let mut sizes: Vec<usize> = relay.stored(&key(&alice)).into_iter().map(|(_, e)| e.len()).collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [256, 512, 1024, 16384]);
    relay.stop();
}

/// A `send_text` too long for the largest bucket is refused before its app
/// id is taken: the same id can then be used by the conversation.
#[test]
fn a_refused_over_long_send_text_takes_no_id() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let refused = alice.net.send_text(bob.pk.clone(), b"big".to_vec(), vec![b'x'; MAX_CONTENT + 1]);
    assert!(matches!(refused, Err(CoreError::InvalidArgument { .. })), "{refused:?}");
    alice.net.chat_send(bob.pk.clone(), b"big".to_vec(), "fits".into()).unwrap();
    relay.stop();
}

/// A text payload of 134 bytes with no fill: 137 bytes of plaintext, so its
/// message envelope is 118 + 137 = 255 bytes, one short of a bucket.
fn unpadded_text() -> (Vec<u8>, Vec<u8>) {
    let content: Vec<u8> = CANARY.iter().copied().cycle().take(134).collect();
    let plaintext = [&[5u8, 0, 134][..], &content].concat();
    (content, plaintext)
}

/// Version 3's size rule is the envelope's (design section 4.3): a message
/// envelope that is not one of the eight sizes is deleted before any key
/// touches it. A real message of the session, 255 bytes long (sent by the
/// exported `send_message`, which pads nothing), is dropped: no receipt,
/// the session's state (its generation and its rekey state) unchanged. The
/// gap it leaves is skipped by the next message, which is read.
#[test]
fn an_envelope_that_is_not_a_bucket_long_is_dropped_before_decryption() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let (_, plaintext) = unpadded_text();
    match alice.core.send_message(handle(&bob), b"app-h".to_vec(), plaintext).unwrap() {
        SendResult::Sent { .. } => {}
        other => panic!("{other:?}"),
    }
    alice.sync();
    assert_eq!(stored_sizes(&relay, &bob), [(2, 255)]);
    let generation = bob.generation_with(&alice);
    let rekey = bob.core.rekey_status(handle(&alice), 0).unwrap();
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!((r.fetched, r.dropped, r.accepted, r.published), (1, 1, 0, 0), "{r:?}");
    assert!(relay.stored(&key(&bob)).is_empty(), "deleted");
    assert!(relay.stored(&key(&alice)).is_empty(), "no receipt");
    assert_eq!(bob.generation_with(&alice), generation, "no key was used");
    assert_eq!(bob.core.rekey_status(handle(&alice), 0).unwrap(), rekey);

    // Not `settle`: the dropped message stays in Alice's outbox (no
    // receipt) and goes out again in each of her rounds.
    alice.send(&bob, "after", "honest");
    for _ in 0..2 {
        alice.sync();
        bob.sync();
    }
    assert_eq!(bob.texts(&alice), ["honest"]);
    relay.stop();
}

/// A message that enters the inbox through the exported `receive_message`
/// has no envelope, so no size rule (design section 4.3): the 255-byte
/// message of the test above, which the network layer dropped, is
/// accepted that way under the key its gap left, read as a text, and a
/// second call is a duplicate that uses no key.
#[test]
fn a_message_given_to_receive_message_has_no_size_rule() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = connected(&addr);
    let (content, plaintext) = unpadded_text();
    let wire = match alice.core.send_message(handle(&bob), b"app-i".to_vec(), plaintext.clone()).unwrap() {
        SendResult::Sent { message } => message.wire,
        other => panic!("{other:?}"),
    };
    alice.sync();
    bob.sync(); // drops the 255-byte envelope
    // Not `settle`: the dropped message stays in Alice's outbox (no
    // receipt) and goes out again in each of her rounds.
    alice.send(&bob, "after", "honest");
    for _ in 0..2 {
        alice.sync();
        bob.sync();
    }

    let id = match bob.core.receive_message(handle(&alice), wire.clone()).unwrap() {
        ReceiveResult::Accepted { message } => {
            assert_eq!(message.plaintext.0, plaintext);
            message.message_id
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(id, core_protocol::messaging::message_id(&wire).to_vec());
    let texts = bob.net.received_texts(alice.pk.clone()).unwrap();
    assert!(texts.iter().any(|t| t.message_id == id && t.text.0 == content), "read as a text");
    let generation = bob.generation_with(&alice);
    assert!(matches!(
        bob.core.receive_message(handle(&alice), wire).unwrap(),
        ReceiveResult::Duplicate { .. }
    ));
    assert_eq!(bob.generation_with(&alice), generation, "a duplicate uses no key");
    relay.stop();
}
