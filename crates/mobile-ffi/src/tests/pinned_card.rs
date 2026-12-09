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

/// Removes `peer`'s pinned card from `core`'s store directly, as another
/// core open on the same file deleting the contact would: what a check
/// under this core's lock cannot exclude, and what a record kept under a
/// handle other than the contact's own outlives.
fn card_gone(core: &ArciumCore, peer: &[u8]) {
    let key = crate::contacts::contact_key(peer.try_into().unwrap());
    core.store.lock().unwrap().delete(&key).unwrap();
}

#[test]
fn a_handshake_recorded_beside_a_session_needs_a_pinned_initiator() {
    // Both start at once, pinned; then Bob's card leaves Alice's store.
    let (alice, alice_bundle) = peer_with_prekeys(246);
    let (bob, bob_bundle) = peer_with_prekeys(247);
    pin_both(&alice, &bob);
    alice.establish_session_initiator(1, bob_bundle.clone()).unwrap();
    let bob_hs = bob.establish_session_initiator(1, alice_bundle).unwrap();
    let bob_pk: [u8; 32] = bob_bundle[4..36].try_into().unwrap();
    card_gone(&alice, &bob_pk);

    assert!(matches!(
        alice.record_handshake_beside(1, &bob_hs),
        Err(CoreError::UnknownContact)
    ));
    // Nothing was recorded beside Alice's session: Bob's first message does
    // not authenticate there.
    let bob_first = bob.encrypt_message(1, b"under bob's session".to_vec()).unwrap();
    assert!(!matches!(alice.beside_authenticates(1, &bob_pk, &bob_first), Ok(true)));
}

#[test]
fn a_first_message_creates_no_session_once_the_initiator_is_no_longer_pinned() {
    let (alice, _) = peer_with_prekeys(244);
    let (bob, bob_bundle) = peer_with_prekeys(245);
    pin_both(&alice, &bob);
    let handshake = alice.establish_session_initiator(1, bob_bundle).unwrap();
    // Recorded under a handle other than Alice's derived one, which
    // `delete_contact` would not reach; then the card goes.
    let handle = 999;
    bob.establish_session_responder(handle, handshake).unwrap();
    card_gone(&bob, &alice.contact_card().unwrap()[1..33]);

    let first = alice.encrypt_message(1, b"hello".to_vec()).unwrap();
    let record = read_record(&bob);
    assert!(matches!(
        bob.receive_message(handle, first),
        Err(CoreError::UnknownContact)
    ));
    assert!(!bob.has_session(handle).unwrap());
    assert!(has_provisional(&bob, handle), "the record is left as it was");
    assert_eq!(read_record(&bob), record, "no prekey consumed");
}

/// N5 (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 10, step 3): a responder
/// that pinned a card with the initiator's DH key and another signing key
/// makes no session from the initiator's genuine handshake and first
/// message. Version 2 puts the initiator's signing key, from each side's
/// own pinned card, into the transcript, so the two sides derive different
/// root keys and the first message does not authenticate. (Version 1 bound
/// the initiator's signing key to nothing, so such a card attributed one
/// person's session to another.) The control: with the genuine card, the
/// same handshake and message make the session.
#[test]
fn a_responder_that_pinned_another_signing_key_for_the_initiator_makes_no_session() {
    let (alice, bob, bob_bundle) = strangers(240);
    pin(&alice, &bob);
    let alice_dh = alice.our_identity_pk().unwrap();
    let mallory = Identity::generate().public_key_bytes();
    pin_card(&bob, &alice_dh, &mallory);
    let handshake = alice.establish_session_initiator(1, bob_bundle).unwrap();
    let first = alice.encrypt_message(1, b"from alice".to_vec()).unwrap();

    bob.establish_session_responder(5, handshake.clone()).unwrap();
    assert!(
        matches!(bob.receive_message(5, first.clone()), Err(CoreError::Crypto { .. })),
        "the first message does not authenticate"
    );
    assert!(!bob.has_session(5).unwrap(), "no session");

    // Control: Bob's store with Alice's genuine card.
    let control = fresh_core(242);
    control.save_identity(bob.load_identity().unwrap().unwrap()).unwrap();
    control
        .store
        .lock()
        .unwrap()
        .put(PREKEYS_KEY, &read_record(&bob))
        .unwrap();
    pin(&control, &alice);
    control.establish_session_responder(5, handshake).unwrap();
    assert_eq!(control.decrypt_message(5, first).unwrap(), b"from alice");
}

/// One signature covers the signed prekey and the PQ prekey together
/// (`SIGNED_PREKEY_OBJECT_V2`): a bundle whose PQ prekey was replaced by
/// another, valid one (a relay's, or another bundle's) no longer verifies,
/// and no key is derived from it.
#[test]
fn a_bundle_whose_pq_prekey_was_replaced_is_refused() {
    let (alice, bob, bob_bundle) = strangers(244);
    let (_carol, carol_bundle) = peer_with_prekeys(246);
    pin(&alice, &bob);
    let mut mixed = bob_bundle.clone();
    mixed[205..].copy_from_slice(&carol_bundle[205..]);
    assert!(unpack_prekey_bundle(&mixed).is_ok(), "a well-formed bundle");
    assert!(matches!(
        alice.establish_session_initiator(1, mixed),
        Err(CoreError::BadSignedPrekeySignature)
    ));
    assert!(!alice.has_session(1).unwrap());
    assert!(alice.establish_session_initiator(1, bob_bundle).is_ok(), "the genuine bundle works");
}
