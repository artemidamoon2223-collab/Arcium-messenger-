//! The core's own session entry points refuse a peer that is not pinned
//! (docs/PQ-HANDSHAKE-V2-DESIGN.md section 5; docs/NET-MESSAGING.md section
//! 2, "The core checks the card too"), whoever calls them: the network layer
//! checks the card itself, but the entry points are exported too.

use super::*;

/// Two devices with identities and prekeys, neither pinning the other.
fn strangers(seed: u8) -> (Arc<ArciumCore>, Arc<ArciumCore>, Vec<u8>) {
    let (bob, bob_bundle) = peer_with_prekeys(seed);
    let (alice, _) = peer_with_prekeys(seed + 1);
    (alice, bob, bob_bundle)
}

#[test]
fn the_initiator_refuses_a_bundle_of_a_peer_that_is_not_pinned() {
    let (alice, _bob, bob_bundle) = strangers(250);
    let handle = 1;
    assert!(matches!(
        alice.establish_session_initiator(handle, bob_bundle),
        Err(CoreError::UnknownContact)
    ));
    assert!(!alice.has_session(handle).unwrap());
    assert!(matches!(
        alice.initiator_handshake(handle),
        Err(CoreError::NoSession { .. })
    ));
}

#[test]
fn the_initiator_refuses_a_bundle_whose_signing_key_differs_from_the_pinned_card() {
    let (alice, bob, bob_bundle) = strangers(252);
    pin(&bob, &alice);
    // Alice pinned Bob's DH key with another signing key: the bundle, signed
    // genuinely by Bob, does not match the card she verified.
    let other = Identity::generate().public_key_bytes();
    pin_card(&alice, &bob_bundle[4..36], &other);
    let handle = 2;
    assert!(matches!(
        alice.establish_session_initiator(handle, bob_bundle),
        Err(CoreError::PeerIdentityMismatch)
    ));
    assert!(!alice.has_session(handle).unwrap());
    assert!(matches!(
        alice.initiator_handshake(handle),
        Err(CoreError::NoSession { .. })
    ));
}

#[test]
fn the_responder_refuses_a_handshake_from_a_peer_that_is_not_pinned() {
    let (alice, bob, bob_bundle) = strangers(254);
    // Alice pinned Bob; Bob never pinned Alice.
    pin(&alice, &bob);
    let handle = 3;
    let handshake = alice.establish_session_initiator(handle, bob_bundle).unwrap();
    let record = read_record(&bob);
    assert!(matches!(
        bob.establish_session_responder(handle, handshake),
        Err(CoreError::UnknownContact)
    ));
    assert!(!has_provisional(&bob, handle));
    assert!(!bob.has_session(handle).unwrap());
    assert_eq!(read_record(&bob), record, "no prekey consumed or replaced");
}

#[test]
fn a_handshake_recorded_beside_a_session_needs_a_pinned_initiator() {
    let (alice, bob, bob_bundle) = strangers(246);
    pin(&alice, &bob);
    let handle = 4;
    let handshake = alice.establish_session_initiator(handle, bob_bundle).unwrap();
    let record = read_record(&bob);
    assert!(matches!(
        bob.record_handshake_beside(handle, &handshake),
        Err(CoreError::UnknownContact)
    ));
    assert_eq!(read_record(&bob), record);
}
