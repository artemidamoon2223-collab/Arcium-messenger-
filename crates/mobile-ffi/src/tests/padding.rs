//! Length padding over a real relay (`network::wire`, `BUCKETS`): every
//! envelope the relay stores is exactly one of the bucket sizes, a
//! retransmission of the same bytes is stored once, and every text still
//! arrives byte for byte. The relay runs in this process, over TCP.

use super::net_harness::*;
use super::*;
use crate::network::chat::MAX_TEXT_LEN;
use crate::network::wire::{Envelope, BUCKETS, MAX_CONTENT};
use relay::server::RelayHandle;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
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
/// tag, 3 of `type || len`, then the next power of two from 256.
fn want_text_envelope(n: usize) -> usize {
    (120 + n).next_power_of_two().max(256)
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
        lens.extend([b - 120, b - 119].into_iter().filter(|n| (1..=MAX_CONTENT).contains(n)));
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
    let mut want: Vec<(u8, usize)> = vec![(1, 256), (2, 256)];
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
