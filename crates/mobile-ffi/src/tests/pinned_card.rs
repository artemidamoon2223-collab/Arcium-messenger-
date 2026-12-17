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

// ── R-84: a pinned card whose signing key is not the contact's ─────────────
//
// docs/SECURITY-FINDINGS.md, "Update 2026-12-17: ProVerif re-run, R-84".
// These tests show, by running the program, what it does in the situation
// the row describes; they change nothing in it.

/// The attacker of R-84 as one device: Mallory's signing key with the
/// contact's X25519 identity secret, which only the row's need (3b), a theft
/// of that secret, gives her. The bundle it exports names the contact's
/// X25519 key and Mallory's signing key, and is signed by Mallory; the
/// tests check that its signature is computed from public values and
/// Mallory's key alone, so making that bundle does not need the stolen
/// secret: only reading the texts does.
fn mallory_with(contact_dh: &StaticSecret, seed: u8) -> (Arc<ArciumCore>, SigningKey, Vec<u8>) {
    let signing = SigningKey::generate(&mut core_crypto::rng::os_rng());
    let core = fresh_core(seed);
    core.save_identity(Arc::new(Identity {
        signing_key: signing.clone(),
        dh_key: contact_dh.clone(),
    }))
    .unwrap();
    core.establish_prekeys().unwrap();
    let bundle = core.export_prekey_bundle().unwrap();
    (core, signing, bundle)
}

/// The bundle's signature is the one Mallory's key alone gives over the
/// bundle's public values (Ed25519 signatures are deterministic): no secret
/// of the contact went into the bundle.
fn assert_signed_from_public_values(bundle: &[u8], signing: &SigningKey) {
    let parsed = unpack_prekey_bundle(bundle).unwrap();
    let object = core_crypto::x3dh_v2::signed_prekey_object_for(
        parsed.version,
        &parsed.bundle.identity_pk,
        &signing.verifying_key(),
        &parsed.bundle.signed_prekey_pk,
        &parsed.bundle.pq_prekey_pk,
    );
    assert_eq!(
        signing.sign(&object).to_bytes(),
        parsed.bundle.signed_prekey_signature.to_bytes(),
        "the bundle's signature needs only Mallory's key and public values"
    );
}

/// R-84, as the row states it: a device that pinned a card with the
/// contact's X25519 key and Mallory's Ed25519 key accepts a bundle Mallory
/// signed, whose prekeys are all Mallory's: it stores the session, and
/// its handshake and the texts it encrypts are under the root key it
/// derives (that they are sent: the relay test below). The contact cannot
/// answer that handshake, so no confirmed session results. Whoever made the bundle and kept the traffic reads the texts
/// once the contact's X25519 identity secret is stolen (need (3b), without
/// a quantum computer).
#[test]
fn r84_a_card_with_another_signing_key_accepts_its_bundle_and_the_texts_are_read_after_a_theft() {
    let (bob, _) = peer_with_prekeys(230);
    let alice = fresh_core(231);
    alice.save_identity(Identity::generate()).unwrap();
    pin(&bob, &alice);
    let bob_identity = bob.require_identity().unwrap();
    let bob_dh = bob.our_identity_pk().unwrap();
    let (mallory, signing, bundle) = mallory_with(&bob_identity.dh_key, 232);
    assert_signed_from_public_values(&bundle, &signing);
    assert_eq!(bundle[4..36], bob_dh, "the bundle names the contact's X25519 key");
    assert_ne!(
        bundle[36..68],
        bob_identity.signing_key.verifying_key().to_bytes(),
        "and another signing key"
    );
    // (1) The wrong card is pinned: Bob's X25519 key, Mallory's signing key.
    pin_card(&alice, &bob_dh, &signing.verifying_key().to_bytes());

    // The device accepts Mallory's bundle and stores the session.
    let handle = local_session_handle(bob_dh.to_vec()).unwrap();
    let handshake = alice
        .establish_session_initiator(handle, bundle)
        .expect("R-84: the bundle signed by the pinned (wrong) key is accepted");
    assert!(alice.has_session(handle).unwrap());
    assert_eq!(alice.initiator_handshake(handle).unwrap(), Some(handshake.clone()));
    // Its texts are encrypted under that session.
    let first = alice.encrypt_message(handle, b"first text".to_vec()).unwrap();
    let second = alice.encrypt_message(handle, b"second text".to_vec()).unwrap();

    // The real contact cannot answer that handshake: it names prekeys Bob
    // never had.
    assert!(matches!(
        bob.establish_session_responder(handle, handshake.clone()),
        Err(CoreError::StaleSignedPrekey)
    ));

    // Later, with Bob's X25519 identity secret stolen: the kept handshake
    // and texts are read.
    pin(&mallory, &alice);
    mallory.establish_session_responder(9, handshake).unwrap();
    assert_eq!(mallory.decrypt_message(9, first).unwrap(), b"first text");
    assert_eq!(mallory.decrypt_message(9, second).unwrap(), b"second text");
}

/// The row's "Why LOW": while the contact's genuine card is pinned, a card
/// with the same X25519 key and another signing key is refused, the stored
/// card stays, and Mallory's bundle makes no session.
#[test]
fn r84_with_the_genuine_card_pinned_the_other_card_and_its_bundle_are_refused() {
    let (bob, _) = peer_with_prekeys(234);
    let alice = fresh_core(235);
    alice.save_identity(Identity::generate()).unwrap();
    pin(&alice, &bob);
    let bob_dh = bob.our_identity_pk().unwrap();
    let genuine = bob.contact_card().unwrap();
    let (_mallory, signing, bundle) = mallory_with(&bob.require_identity().unwrap().dh_key, 236);
    let other = crate::contacts::Card {
        dh_pk: bob_dh,
        signing_pk: signing.verifying_key().to_bytes(),
    }
    .encode();

    assert!(matches!(alice.add_contact(other), Err(CoreError::ContactIdentityChanged)));
    let stored = crate::contacts::pinned(&alice.store.lock().unwrap(), &bob_dh)
        .unwrap()
        .unwrap();
    assert_eq!(stored.encode(), genuine, "the genuine card stays pinned");

    let handle = local_session_handle(bob_dh.to_vec()).unwrap();
    assert!(matches!(
        alice.establish_session_initiator(handle, bundle),
        Err(CoreError::PeerIdentityMismatch)
    ));
    assert!(!alice.has_session(handle).unwrap());
}

/// R-84 over a relay, through the network layer the application uses: with
/// the wrong card pinned and Mallory's bundle published under the contact's
/// key, the device's round sends its handshake and every pending text of
/// the session (and the session's first message, its OPEN), which stays
/// unconfirmed (`AwaitingPeer`), its texts not delivered. The relay here
/// is a test relay without keys, so publishing
/// under the contact's key needs no authentication; a production relay
/// needs need (2) of the row for that. Then, with the contact's X25519
/// identity secret stolen, Mallory's device reads every text from the
/// relay.
#[test]
fn r84_over_a_relay_the_device_sends_every_pending_text_and_after_a_theft_they_are_read() {
    use super::net_harness::*;
    use crate::network::chat::{ChatEntryState, ChatSessionState};
    use crate::network::wire::Envelope;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let alice = Device::new(&addr, 237);
    // The genuine contact; it never takes part.
    let bob = Device::new(&addr, 238);
    let bob_identity = bob.core.require_identity().unwrap();
    let signing = SigningKey::generate(&mut core_crypto::rng::os_rng());
    let mallory = {
        let path = tempdir().unwrap().keep().join("db").to_str().unwrap().to_string();
        let core = ArciumCore::new(path.clone(), key32(239)).unwrap();
        core.save_identity(Arc::new(Identity {
            signing_key: signing.clone(),
            dh_key: bob_identity.dh_key.clone(),
        }))
        .unwrap();
        drop(core);
        Device::reopen(&path, 239, &addr)
    };
    assert_eq!(mallory.pk, bob.pk, "Mallory's device answers for Bob's key");
    mallory.net.add_named_contact(alice.core.contact_card().unwrap(), "alice".into()).unwrap();
    // Mallory's round publishes her bundle under Bob's key.
    assert!(mallory.net.sync_conversations().errors.is_empty());

    let card = crate::contacts::Card {
        dh_pk: bob.pk.clone().try_into().unwrap(),
        signing_pk: signing.verifying_key().to_bytes(),
    };
    alice.net.add_named_contact(card.encode(), "bob".into()).unwrap();
    let texts = ["first text", "second text", "third text"];
    for (i, t) in texts.iter().enumerate() {
        alice.net.chat_send(bob.pk.clone(), format!("t{i}").into_bytes(), t.to_string()).unwrap();
    }
    let r = alice.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    // On the relay for Bob: the handshake, and as messages the session's
    // first message (its OPEN, committed with the session) and every text.
    // These are the distinct envelopes stored: a round publishes twice, and
    // with this harness's retransmit wait of zero sends each again, but the
    // relay keeps one copy of byte-identical envelopes.
    let bob_key: [u8; 32] = bob.pk.clone().try_into().unwrap();
    let stored: Vec<Envelope> = relay
        .stored(&bob_key)
        .iter()
        .map(|(_, e)| Envelope::decode(e).expect("an envelope"))
        .collect();
    let handshakes = stored.iter().filter(|e| matches!(e, Envelope::Handshake { .. })).count();
    let messages = stored.iter().filter(|e| matches!(e, Envelope::Message { .. })).count();
    assert_eq!((handshakes, messages, stored.len()), (1, 1 + texts.len(), 2 + texts.len()));
    assert_eq!(alice.net.conversation(bob.pk.clone()).unwrap().session, ChatSessionState::AwaitingPeer);
    let mine = alice.net.chat_entries(bob.pk.clone()).unwrap();
    assert_eq!(mine.len(), texts.len());
    assert!(mine.iter().all(|e| e.outgoing && e.state != ChatEntryState::Delivered));

    // Later, with Bob's identity secret: every text is read.
    assert!(mallory.net.sync_conversations().errors.is_empty());
    let read: Vec<String> = mallory
        .net
        .chat_entries(alice.pk.clone())
        .unwrap()
        .into_iter()
        .filter(|e| !e.outgoing)
        .map(|e| e.text.0)
        .collect();
    assert_eq!(read, texts);
}
