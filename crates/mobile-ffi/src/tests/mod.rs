use super::*;
use core_crypto::ratchet::HEADER_SIZE;

/// Test shorthands that keep the pre-S2-B2 tests below unchanged while
/// running them on the durable path: `encrypt_message` is the committed
/// wire bytes of a `send_message` with a fresh client message id,
/// `decrypt_message` the plaintext of a
/// newly accepted `receive_message`. Test-only; not part of the FFI.
impl ArciumCore {
    fn encrypt_message(&self, session_id: u64, plaintext: Vec<u8>) -> Result<Vec<u8>, CoreError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let client_id = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes().to_vec();
        match self.send_message(session_id, client_id, plaintext)? {
            SendResult::Sent { message } => Ok(message.wire),
            other => panic!("expected a new message, got {other:?}"),
        }
    }

    fn decrypt_message(&self, session_id: u64, message: Vec<u8>) -> Result<Vec<u8>, CoreError> {
        match self.receive_message(session_id, message)? {
            ReceiveResult::Accepted { message } => Ok(message.plaintext.0),
            other => panic!("expected a new message, got {other:?}"),
        }
    }
}
use tempfile::tempdir;

fn key32(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

#[test]
fn identity_generates_keys() {
    let id = Identity::generate();
    assert_ne!(id.public_key_bytes(), vec![0u8; 32], "public key must not be all zeros");
}

#[test]
fn identity_public_key_correct_size() {
    assert_eq!(Identity::generate().public_key_bytes().len(), 32);
}

#[test]
fn identity_dh_public_key_correct_size_and_distinct_from_signing_key() {
    let id = Identity::generate();
    let dh_pk = id.dh_public_key_bytes();
    assert_eq!(dh_pk.len(), 32);
    assert_ne!(dh_pk, id.public_key_bytes(), "DH key and signing key must differ");
}

#[test]
fn core_saves_and_loads_identity() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db").to_str().unwrap().to_string();

    let core = ArciumCore::new(path, key32(0)).unwrap();
    let id = Identity::generate();
    let pk = id.public_key_bytes();
    core.save_identity(id).unwrap();

    let loaded = core.load_identity().unwrap().expect("identity must be present after save");
    assert_eq!(loaded.public_key_bytes(), pk);
}

#[test]
fn core_with_wrong_key_fails() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db").to_str().unwrap().to_string();

    // Save with key 0x00…
    let core = ArciumCore::new(path.clone(), key32(0)).unwrap();
    core.save_identity(Identity::generate()).unwrap();

    // Open same file with key 0x01…: records are found by a name derived
    // from the master key, so this key finds no identity record at all.
    let core2 = ArciumCore::new(path, key32(1)).unwrap();
    assert!(matches!(core2.load_identity(), Ok(None)));
}

#[test]
fn core_new_rejects_short_master_key() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db").to_str().unwrap().to_string();
    let result = ArciumCore::new(path, vec![0u8; 16]);
    assert!(matches!(result, Err(CoreError::InvalidKey { .. })));
}

/// `new` borrows the key it is given: every wrong length is refused with
/// the same error, and a right-length key opens a store that the by-value
/// `EncryptedStore::open` reads back — the construction path changed, the
/// store did not.
#[test]
fn core_new_checks_key_length_and_opens_the_same_store() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db").to_str().unwrap().to_string();
    for len in [0usize, 1, 31, 33, 64] {
        match ArciumCore::new(path.clone(), vec![0u8; len]) {
            Err(CoreError::InvalidKey { msg }) => {
                assert_eq!(msg, "expected exactly 32 bytes", "length {len}")
            }
            other => panic!("length {len}: expected InvalidKey, got {:?}", other.err()),
        }
    }
    let core = ArciumCore::new(path.clone(), key32(5)).unwrap();
    let id = Identity::generate();
    let pk = id.public_key_bytes();
    core.save_identity(id).unwrap();
    drop(core);
    let store = EncryptedStore::open(&path, [5u8; 32]).unwrap();
    assert_eq!(store.get(IDENTITY_KEY).unwrap().len(), 64);
    drop(store);
    let again = ArciumCore::new(path, key32(5)).unwrap();
    assert_eq!(again.load_identity().unwrap().unwrap().public_key_bytes(), pk);
}

#[test]
fn save_identity_returns_ok_on_success() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db").to_str().unwrap().to_string();
    let core = ArciumCore::new(path, key32(0)).unwrap();
    let result = core.save_identity(Identity::generate());
    assert!(result.is_ok(), "save_identity must return Ok on success");
}

#[test]
fn save_identity_returns_err_on_poisoned_mutex() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db").to_str().unwrap().to_string();
    let core = Arc::new(ArciumCore::new(path, key32(0)).unwrap());
    // Poison the mutex by panicking while holding the lock in another thread.
    let core2 = Arc::clone(&core);
    let _ = std::thread::spawn(move || {
        let _guard = core2.store.lock().unwrap();
        panic!("poison");
    })
    .join();
    // The mutex is now poisoned; save_identity must return Err, not panic.
    let result = core.save_identity(Identity::generate());
    assert!(
        matches!(result, Err(CoreError::Storage { .. })),
        "poisoned mutex must surface as CoreError::Storage, got {:?}",
        result
    );
}

#[test]
fn load_identity_returns_err_on_poisoned_mutex() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("db").to_str().unwrap().to_string();
    let core = Arc::new(ArciumCore::new(path, key32(0)).unwrap());
    core.save_identity(Identity::generate()).unwrap();
    // Poison the mutex by panicking while holding the lock in another thread.
    let core2 = Arc::clone(&core);
    let _ = std::thread::spawn(move || {
        let _guard = core2.store.lock().unwrap();
        panic!("poison");
    })
    .join();
    // The mutex is now poisoned; load_identity must return Err — not
    // panic across FFI, and not report "no identity".
    assert!(
        matches!(core.load_identity(), Err(CoreError::Storage { .. })),
        "poisoned mutex must surface as CoreError::Storage"
    );
}

// ── Messaging FFI surface ────────────────────────────────────────────────

/// A structurally valid version-2 handshake for a peer, naming a pair and a
/// one-time prekey that exist nowhere. Used where a test needs the parser to
/// pass so a *later* stage is what fails; the identity is real, the
/// ephemeral key and the ciphertext are arbitrary.
fn synthetic_handshake(identity_pk: &[u8]) -> Vec<u8> {
    let mut hs = vec![0u8; INITIATOR_HANDSHAKE_LEN];
    hs[0] = WIRE_VERSION.protocol_version();
    hs[1] = WIRE_VERSION.cipher_suite();
    hs[4..36].copy_from_slice(identity_pk);
    hs[36..68].copy_from_slice(&[9u8; 32]);
    hs
}

/// A version-2 handshake "from" the identity key `from`, built from public
/// bytes only: `from`, a fresh ephemeral key, the pair and the one-time
/// prekey a peer's `bundle` names, and a random ML-KEM ciphertext (any
/// ciphertext of the right length decapsulates, to a secret nobody else
/// knows). It passes the peer's prekey rules, but no one can make a message
/// that authenticates under it without the secret of `from`'s identity key
/// (or the peer's own secrets).
pub(super) fn handshake_from_public(from: &[u8; 32], bundle: &[u8]) -> Vec<u8> {
    let bundle = unpack_prekey_bundle(bundle).unwrap().bundle;
    let ephemeral = PublicKey::from(&StaticSecret::random_from_rng(&mut core_crypto::rng::os_rng()));
    let mut ct = [0u8; PQ_CIPHERTEXT_LEN];
    OsRng.fill_bytes(&mut ct);
    pack_initiator_handshake(
        WIRE_VERSION,
        &PublicKey::from(*from),
        &ephemeral,
        &prekey_id_for(WIRE_VERSION, &bundle.signed_prekey_pk, &bundle.pq_prekey_pk),
        bundle.one_time_prekey_id,
        &ct,
    )
}

fn fresh_core(byte: u8) -> Arc<ArciumCore> {
    let dir = tempdir().unwrap();
    // Leak the tempdir so the DB file survives for the life of the test
    // (the harness's short-lived arcium-msgffi scratch clone is disposed
    // separately; this only needs to survive one test function).
    let path = dir.keep().join("db").to_str().unwrap().to_string();
    ArciumCore::new(path, key32(byte)).unwrap()
}

/// `core` pins `peer`'s contact card, as after an out-of-band exchange:
/// `establish_session_initiator` and `establish_session_responder` refuse a
/// peer that is not pinned (`UnknownContact`). Both need an identity.
pub(super) fn pin(core: &ArciumCore, peer: &ArciumCore) {
    core.add_contact(peer.contact_card().unwrap()).unwrap();
}

/// Each of `a` and `b` pins the other's card, as two users do before they
/// talk.
pub(super) fn pin_both(a: &ArciumCore, b: &ArciumCore) {
    pin(a, b);
    pin(b, a);
}

/// `core` pins the card naming `dh_pk` and `signing_pk`, which need not be
/// one device's: for a test whose bundle pairs one device's key with
/// another's and must pass the pinned-card check to reach a later one.
pub(super) fn pin_card(core: &ArciumCore, dh_pk: &[u8], signing_pk: &[u8]) {
    let card = crate::contacts::Card {
        dh_pk: dh_pk.try_into().unwrap(),
        signing_pk: signing_pk.try_into().unwrap(),
    };
    core.add_contact(card.encode()).unwrap();
}

#[test]
fn establish_prekeys_then_export_bundle_round_trips_stably() {
    let core = fresh_core(1);
    core.save_identity(Identity::generate()).unwrap();
    core.establish_prekeys().unwrap();

    let bundle1 = core.export_prekey_bundle().unwrap();
    let bundle2 = core.export_prekey_bundle().unwrap();
    assert_eq!(bundle1, bundle2, "export_prekey_bundle must be a pure read (D3), not regenerate");
    assert_eq!(
        bundle1.len(),
        PREKEY_BUNDLE_LEN,
        "bundles are always {PREKEY_BUNDLE_LEN} bytes"
    );
}

#[test]
fn export_prekey_bundle_fails_before_establish_prekeys() {
    let core = fresh_core(2);
    core.save_identity(Identity::generate()).unwrap();
    assert!(core.export_prekey_bundle().is_err());
}

#[test]
fn alice_to_bob_full_round_trip_recovers_exact_plaintext() {
    let session_id: u64 = 42;

    let bob = fresh_core(10);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let bob_bundle = bob.export_prekey_bundle().unwrap();

    let alice = fresh_core(20);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let alice_handshake_bytes = alice.establish_session_initiator(session_id, bob_bundle).unwrap();
    assert_eq!(alice_handshake_bytes.len(), INITIATOR_HANDSHAKE_LEN);

    bob.establish_session_responder(session_id, alice_handshake_bytes.clone())
        .unwrap();

    let plaintext = b"hello arcium".to_vec();
    let message = alice.encrypt_message(session_id, plaintext.clone()).unwrap();

    // Ciphertext must not equal the plaintext — this is not a stub echo.
    assert_ne!(&message[HEADER_SIZE..], plaintext.as_slice());

    let recovered = bob.decrypt_message(session_id, message).unwrap();
    assert_eq!(recovered, plaintext, "Bob must recover exactly what Alice sent");
}

#[test]
fn forged_message_fails_and_does_not_desync_the_session() {
    let session_id: u64 = 7;

    let bob = fresh_core(30);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let bob_bundle = bob.export_prekey_bundle().unwrap();

    let alice = fresh_core(40);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let handshake = alice.establish_session_initiator(session_id, bob_bundle).unwrap();
    bob.establish_session_responder(session_id, handshake.clone())
        .unwrap();

    let genuine = alice.encrypt_message(session_id, b"real message".to_vec()).unwrap();

    // Tamper one byte of the ciphertext (not the header) before Bob ever
    // sees a genuine message — this is Bob's very first decrypt, so it
    // also exercises the F-1 path at the "no dhr set yet" boundary.
    let mut forged = genuine.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;

    assert!(bob.decrypt_message(session_id, forged).is_err(), "forged ciphertext must fail authentication");

    // The genuine message, unmodified, must still decrypt correctly —
    // proof the failed forged attempt did not desync Bob's session.
    let recovered = bob.decrypt_message(session_id, genuine).unwrap();
    assert_eq!(recovered, b"real message");
}

#[test]
fn multi_message_both_directions_ratchet_advances() {
    let session_id: u64 = 99;

    let bob = fresh_core(50);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let bob_bundle = bob.export_prekey_bundle().unwrap();

    let alice = fresh_core(60);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let handshake = alice.establish_session_initiator(session_id, bob_bundle).unwrap();
    bob.establish_session_responder(session_id, handshake.clone())
        .unwrap();

    // Alice must send first: Bob's sending chain key isn't derived until
    // his receiving DH ratchet step runs on the first inbound message.
    let m1 = alice.encrypt_message(session_id, b"one".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(session_id, m1).unwrap(), b"one");

    let m2 = alice.encrypt_message(session_id, b"two".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(session_id, m2).unwrap(), b"two");

    // Now Bob can reply — his cks was derived by the DH step above.
    let r1 = bob.encrypt_message(session_id, b"reply one".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(session_id, r1).unwrap(), b"reply one");

    let r2 = bob.encrypt_message(session_id, b"reply two".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(session_id, r2).unwrap(), b"reply two");

    let m3 = alice.encrypt_message(session_id, b"three".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(session_id, m3).unwrap(), b"three");
}

#[test]
fn encrypt_and_decrypt_fail_with_no_session() {
    let core = fresh_core(70);
    core.save_identity(Identity::generate()).unwrap();
    assert!(matches!(
        core.encrypt_message(1, b"x".to_vec()),
        Err(CoreError::NoSession { session_id: 1 })
    ));
    assert!(matches!(
        core.decrypt_message(1, vec![0u8; HEADER_SIZE]),
        Err(CoreError::NoSession { session_id: 1 })
    ));
}

/// `session_id` is a purely local lookup handle, not part of the protocol.
/// The two peers here deliberately pick *different* ids for the same
/// cryptographic session — Alice 42, Bob 77 — and still exchange messages
/// in both directions.
///
/// The other round-trip tests all happen to use one id on both sides, so
/// they cannot distinguish "the id is local" from "the id must match".
/// This one can: if the id were bound into the handshake, the header, or
/// the associated data, the mismatch would surface as an authentication
/// failure rather than exact plaintext recovery.
#[test]
fn asymmetric_session_ids_still_round_trip_both_directions() {
    let alice_session_id: u64 = 42;
    let bob_session_id: u64 = 77;
    assert_ne!(alice_session_id, bob_session_id, "the point of this test is that they differ");

    let bob = fresh_core(80);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let bob_bundle = bob.export_prekey_bundle().unwrap();

    let alice = fresh_core(90);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let handshake = alice
        .establish_session_initiator(alice_session_id, bob_bundle)
        .unwrap();
    bob.establish_session_responder(bob_session_id, handshake.clone())
    .unwrap();

    // Alice must send first: Bob's sending chain key isn't derived until
    // his receiving DH ratchet step runs on the first inbound message.
    let outbound = b"from alice under id 42".to_vec();
    let message = alice
        .encrypt_message(alice_session_id, outbound.clone())
        .unwrap();
    assert_eq!(
        bob.decrypt_message(bob_session_id, message).unwrap(),
        outbound,
        "Bob must recover Alice's plaintext exactly while looking the session up under a different id",
    );

    let reply = b"from bob under id 77".to_vec();
    let reply_message = bob.encrypt_message(bob_session_id, reply.clone()).unwrap();
    assert_eq!(
        alice.decrypt_message(alice_session_id, reply_message).unwrap(),
        reply,
        "Alice must recover Bob's reply exactly under her own unrelated id",
    );

    // Each side's id is meaningless to the other: the peer's id resolves to
    // nothing locally, which is what "local handle" means in practice.
    assert!(matches!(
        alice.encrypt_message(bob_session_id, b"x".to_vec()),
        Err(CoreError::NoSession { session_id }) if session_id == bob_session_id
    ));
    assert!(matches!(
        bob.encrypt_message(alice_session_id, b"x".to_vec()),
        Err(CoreError::NoSession { session_id }) if session_id == alice_session_id
    ));
}

// ── local_session_handle ─────────────────────────────────────────────────

#[test]
fn local_session_handle_is_deterministic_and_key_dependent() {
    assert_eq!(
        local_session_handle(key32(3)).unwrap(),
        local_session_handle(key32(3)).unwrap()
    );
    assert_ne!(
        local_session_handle(key32(3)).unwrap(),
        local_session_handle(key32(4)).unwrap()
    );
}

#[test]
fn local_session_handle_rejects_wrong_length() {
    for len in [0usize, 31, 33, 64] {
        assert!(
            matches!(
                local_session_handle(vec![1u8; len]),
                Err(CoreError::InvalidKey { .. })
            ),
            "a {len}-byte key must be rejected, not silently truncated or padded"
        );
    }
}

/// A handle derived for a real peer must actually address that peer's session
/// end to end: establish under it, then encrypt/decrypt through it.
#[test]
fn derived_handle_addresses_a_real_session() {
    let bob = fresh_core(120);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let bob_bundle = bob.export_prekey_bundle().unwrap();
    // Bob's X25519 identity public key sits after the 4-byte header.
    let bob_identity_pk = bob_bundle[4..36].to_vec();

    let alice = fresh_core(130);
    let alice_identity = Identity::generate();
    let alice_identity_dh_pk = alice_identity.dh_public_key_bytes();
    alice.save_identity(alice_identity).unwrap();
    pin_both(&alice, &bob);

    // Each side derives a handle for the *other* peer; the two differ, which
    // is fine — handles are local and need not agree (see PR #75).
    let alice_handle = local_session_handle(bob_identity_pk).unwrap();
    let bob_handle = local_session_handle(alice_identity_dh_pk).unwrap();
    assert_ne!(alice_handle, bob_handle);

    let handshake = alice.establish_session_initiator(alice_handle, bob_bundle).unwrap();
    bob.establish_session_responder(bob_handle, handshake.clone())
    .unwrap();

    let plaintext = b"addressed by derived handle".to_vec();
    let message = alice.encrypt_message(alice_handle, plaintext.clone()).unwrap();
    assert_eq!(bob.decrypt_message(bob_handle, message).unwrap(), plaintext);
}

// ── Session ownership: no silent replacement ─────────────────────────────

/// Builds a peer that is ready to be established against, returning its core
/// and its exported prekey bundle.
fn peer_with_prekeys(byte: u8) -> (Arc<ArciumCore>, Vec<u8>) {
    let core = fresh_core(byte);
    core.save_identity(Identity::generate()).unwrap();
    core.establish_prekeys().unwrap();
    let bundle = core.export_prekey_bundle().unwrap();
    (core, bundle)
}

/// Re-establishing the same peer under a live handle must be refused, and —
/// the part that matters — the existing ratchet must survive intact. Before
/// this guard the second call replaced the session outright, discarding
/// message keys and desynchronising both devices without any error.
#[test]
fn duplicate_establishment_is_refused_and_the_live_ratchet_keeps_working() {
    let (bob, bob_bundle) = peer_with_prekeys(140);

    let alice = fresh_core(141);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let handle: u64 = 42;

    let handshake = alice
        .establish_session_initiator(handle, bob_bundle.clone())
        .unwrap();
    bob.establish_session_responder(handle, handshake.clone())
        .unwrap();

    // Move the ratchet forward so a reset would be observable.
    let first = b"first message, advances the ratchet".to_vec();
    let ct = alice.encrypt_message(handle, first.clone()).unwrap();
    assert_eq!(bob.decrypt_message(handle, ct).unwrap(), first);

    // Second establishment for the same peer under the same handle.
    let err = alice
        .establish_session_initiator(handle, bob_bundle)
        .expect_err("re-establishing a live session must fail");
    assert!(
        matches!(err, CoreError::SessionAlreadyExists { session_id } if session_id == handle),
        "expected SessionAlreadyExists, got {err:?}"
    );

    // The original session must still be the one in place and still usable.
    let second = b"sent after the rejected duplicate".to_vec();
    let ct2 = alice.encrypt_message(handle, second.clone()).unwrap();
    assert_eq!(
        bob.decrypt_message(handle, ct2).unwrap(),
        second,
        "the surviving session must still decrypt on the peer — a silent reset would break this"
    );
}

/// Two different peers deliberately given the same local id. Real SHA-256
/// collisions are not searched for; supplying the id directly is how the
/// insertion semantics are exercised.
#[test]
fn same_handle_for_a_different_peer_is_refused_and_the_first_peer_is_untouched() {
    let (bob, bob_bundle) = peer_with_prekeys(150);
    let (carol, carol_bundle) = peer_with_prekeys(151);

    let alice = fresh_core(152);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    // Alice knows Carol too, so her bundle passes the pinned-card check and
    // reaches the handle.
    pin_both(&alice, &carol);
    let handle: u64 = 77;

    let handshake = alice.establish_session_initiator(handle, bob_bundle).unwrap();
    bob.establish_session_responder(handle, handshake.clone())
        .unwrap();

    let err = alice
        .establish_session_initiator(handle, carol_bundle)
        .expect_err("a different peer must not take an occupied handle");
    assert!(
        matches!(err, CoreError::SessionIdCollision { session_id } if session_id == handle),
        "expected SessionIdCollision, got {err:?}"
    );

    // Bob's session must be exactly the one still installed.
    let msg = b"bob still owns this handle".to_vec();
    let ct = alice.encrypt_message(handle, msg.clone()).unwrap();
    assert_eq!(bob.decrypt_message(handle, ct).unwrap(), msg);
}

/// A handshake that fails must leave no ownership behind: the id stays free,
/// which `encrypt_message` reports as NoSession rather than as a session
/// belonging to someone.
#[test]
fn failed_initiator_leaves_no_session() {
    let (bob, mut bundle) = peer_with_prekeys(160);
    // Corrupt the prekey signature (at 100..164) so the bundle is
    // structurally valid and carries a real identity, but the signed-prekey
    // object fails to verify.
    bundle[100] ^= 0xFF;

    let alice = fresh_core(161);
    alice.save_identity(Identity::generate()).unwrap();
    // Bob's card is pinned, so the bundle passes that check and reaches the
    // signature.
    pin_both(&alice, &bob);
    let handle: u64 = 88;

    let err = alice
        .establish_session_initiator(handle, bundle)
        .expect_err("a bad signature must fail the handshake");
    assert!(
        matches!(err, CoreError::BadSignedPrekeySignature),
        "expected BadSignedPrekeySignature, got {err:?}"
    );

    assert!(
        matches!(
            alice.encrypt_message(handle, b"x".to_vec()),
            Err(CoreError::NoSession { session_id }) if session_id == handle
        ),
        "a failed handshake must not leave an owned session behind"
    );
}

/// Same invariant on the responder side: failing before insertion (here,
/// because prekeys were never established) leaves the id unowned.
#[test]
fn failed_responder_leaves_no_session() {
    let (alice_peer, alice_bundle) = peer_with_prekeys(170);
    let alice_identity_pk = alice_bundle[4..36].to_vec();

    // Bob has an identity but never called establish_prekeys, so the
    // responder path fails when it reads the missing prekey record.
    let bob = fresh_core(171);
    bob.save_identity(Identity::generate()).unwrap();
    // Alice's card is pinned, so the handshake passes that check and reaches
    // the prekey record.
    pin_both(&bob, &alice_peer);
    let handle: u64 = 99;

    let err = bob
        .establish_session_responder(handle, synthetic_handshake(&alice_identity_pk))
        .expect_err("responder without prekeys must fail");
    assert!(
        matches!(err, CoreError::Storage { .. }),
        "expected Storage error from the missing prekey record, got {err:?}"
    );

    assert!(
        matches!(
            bob.encrypt_message(handle, b"x".to_vec()),
            Err(CoreError::NoSession { session_id }) if session_id == handle
        ),
        "a failed responder handshake must not leave an owned session behind"
    );
}

/// Encrypting or decrypting on an unused id must not create ownership as a
/// side effect — a later genuine handshake on that id has to succeed.
#[test]
fn encrypt_or_decrypt_before_handshake_creates_no_ownership() {
    let (bob, bob_bundle) = peer_with_prekeys(180);
    let alice = fresh_core(181);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let handle: u64 = 123;

    assert!(matches!(
        alice.encrypt_message(handle, b"x".to_vec()),
        Err(CoreError::NoSession { session_id }) if session_id == handle
    ));
    assert!(matches!(
        alice.decrypt_message(handle, vec![0u8; HEADER_SIZE + 16]),
        Err(CoreError::NoSession { session_id }) if session_id == handle
    ));

    // The id must still be free, so a real handshake now works.
    let handshake = alice
        .establish_session_initiator(handle, bob_bundle)
        .expect("the id must not have been claimed by the failed calls");
    bob.establish_session_responder(handle, handshake.clone())
        .unwrap();

    let msg = b"works after the earlier failures".to_vec();
    let ct = alice.encrypt_message(handle, msg.clone()).unwrap();
    assert_eq!(bob.decrypt_message(handle, ct).unwrap(), msg);
}

/// Two threads racing to establish the same handle on one core: the check
/// and the insertion happen under a single mutex, so exactly one wins and
/// the other is refused rather than overwriting.
#[test]
fn concurrent_duplicate_establishment_admits_exactly_one() {
    use std::sync::mpsc;
    use std::thread;

    let (bob, bob_bundle) = peer_with_prekeys(190);
    let alice = fresh_core(191);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let handle: u64 = 4242;

    let (tx, rx) = mpsc::channel();
    let mut handles = Vec::new();
    for _ in 0..2 {
        let core = Arc::clone(&alice);
        let bundle = bob_bundle.clone();
        let tx = tx.clone();
        handles.push(thread::spawn(move || {
            tx.send(core.establish_session_initiator(handle, bundle)).unwrap();
        }));
    }
    drop(tx);
    for h in handles {
        h.join().unwrap();
    }

    let results: Vec<_> = rx.iter().collect();
    assert_eq!(results.len(), 2);
    let successes = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(successes, 1, "exactly one establishment may win the race");
    assert!(
        results.iter().any(|r| matches!(
            r,
            Err(CoreError::SessionAlreadyExists { session_id }) if *session_id == handle
        )),
        "the loser must be refused as a duplicate, not silently overwrite: {results:?}"
    );
}

// ── Version 2 on the wire ────────────────────────────────────────────────

/// Reads the persisted record straight out of the store, so a test can assert
/// on durable state instead of inferring it from later behaviour.
fn read_record(core: &ArciumCore) -> Vec<u8> {
    core.store.lock().unwrap().get(PREKEYS_KEY).unwrap()
}

fn current_opk_id(core: &ArciumCore) -> Option<u64> {
    unpack_prekeys(&read_record(core)).unwrap().opk.map(|(id, _)| id)
}

/// Whether a handshake is recorded, unauthenticated, under `handle`.
fn has_provisional(core: &ArciumCore, handle: u64) -> bool {
    let (store, messenger) = core.lock().unwrap();
    messenger.provisional_handshake(&store, handle).unwrap().is_some()
}

// ── Parsing ──────────────────────────────────────────────────────────────

#[test]
fn v2_lengths_are_exactly_as_designed() {
    assert_eq!(PREKEY_BUNDLE_LEN, 1773);
    assert_eq!(INITIATOR_HANDSHAKE_LEN, 1652);
    assert_eq!(PREKEY_RECORD_V4_LEN, 314);
    assert_eq!((WIRE_VERSION.protocol_version(), WIRE_VERSION.cipher_suite(), KEY_TYPE_ML_KEM_1024), (3, 3, 3));
    assert_eq!(PREKEYS_KEY, "prekeys/v2");
    assert_eq!(IDENTITY_KEY, "identity/v1", "identity storage must not change");
}

/// The fields of a `PREKEY_BUNDLE_V2` and an `INITIATOR_HANDSHAKE_V2` sit at
/// the offsets of design section 4, the first 204 and 84 bytes at those of
/// version 1.
#[test]
fn v2_layouts_are_as_designed() {
    let (bob, bundle) = peer_with_prekeys(198);
    let identity = bob.require_identity().unwrap();
    let record = unpack_prekeys(&read_record(&bob)).unwrap();
    let (opk_id, opk_sk) = record.opk.as_ref().unwrap();
    assert_eq!(&bundle[..4], &[3, 3, 0, 0]);
    assert_eq!(&bundle[4..36], PublicKey::from(&identity.dh_key).as_bytes());
    assert_eq!(bundle[36..68], identity.signing_key.verifying_key().to_bytes());
    assert_eq!(&bundle[68..100], record.signed_prekey_pk().as_bytes());
    assert_eq!(bundle[100..164], record.signature.to_bytes());
    assert_eq!(bundle[164..172], opk_id.to_be_bytes());
    assert_eq!(&bundle[172..204], PublicKey::from(opk_sk).as_bytes());
    assert_eq!(bundle[204], 0x03);
    assert_eq!(&bundle[205..], &record.current.pq_public_key().as_bytes()[..]);

    let alice = fresh_core(199);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let hs = alice.establish_session_initiator(1, bundle).unwrap();
    assert_eq!(&hs[..4], &[3, 3, 0, 0]);
    assert_eq!(hs[4..36], alice.our_identity_pk().unwrap());
    assert_eq!(hs[68..76], record.current.id());
    assert_eq!(hs[76..84], opk_id.to_be_bytes());
    let parsed = unpack_initiator_handshake(&hs).unwrap();
    assert_eq!(&hs[36..68], parsed.ephemeral_pk.as_bytes());
    assert_eq!(hs[84..], parsed.kem_ciphertext);
}

/// Neighbouring lengths, and the lengths of version 1 with this version's
/// header, must be refused as malformed.
#[test]
fn bundle_of_any_other_length_is_rejected() {
    let (_bob, bundle) = peer_with_prekeys(200);
    let alice = fresh_core(201);
    alice.save_identity(Identity::generate()).unwrap();

    for len in [0usize, 32, 161, 193, 203, 204, 205, 408, 1772, 1774, 3546] {
        let mut malformed = bundle.clone();
        malformed.resize(len, 0);
        let err = alice
            .establish_session_initiator(1, malformed)
            .expect_err("a wrong-length bundle must be refused");
        assert!(
            matches!(err, CoreError::InvalidPrekeyBundle { .. }),
            "expected InvalidPrekeyBundle for length {len}, got {err:?}"
        );
    }
}

/// A version-2 header on a handshake of any other length.
fn v2_handshake_of(len: usize) -> Vec<u8> {
    let mut hs = vec![0u8; len];
    hs.iter_mut().zip([WIRE_VERSION.protocol_version(), WIRE_VERSION.cipher_suite()]).for_each(|(b, v)| *b = v);
    hs
}

#[test]
fn handshake_of_any_other_length_is_rejected() {
    let (bob, _bundle) = peer_with_prekeys(202);
    for len in [0usize, 32, 64, 83, 84, 85, 168, 1651, 1653, 3304] {
        // The version is checked before the length.
        let err = bob
            .establish_session_responder(1, v2_handshake_of(len))
            .expect_err("a wrong-length handshake must be refused");
        assert!(
            matches!(err, CoreError::InvalidHandshake { .. }),
            "expected InvalidHandshake for length {len}, got {err:?}"
        );
    }
}

/// Versions 1 and 2 (a contact that has not updated yet), a later version,
/// and another suite of this version are each reported as unsupported, never
/// parsed as this version (design section 8, rule 2).
#[test]
fn another_protocol_version_or_suite_is_reported_as_unsupported() {
    let (bob, bundle) = peer_with_prekeys(203);
    let alice = fresh_core(204);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let genuine = alice.establish_session_initiator(2, bundle.clone()).unwrap();

    for (version, suite) in [(1u8, 1u8), (2, 2), (4, 4), (3, 2), (3, 4), (2, 3)] {
        let mut b = bundle.clone();
        (b[0], b[1]) = (version, suite);
        let err = alice.establish_session_initiator(1, b).expect_err("refused");
        assert!(
            matches!(err, CoreError::UnsupportedProtocolVersion { version: v, suite: s } if (v, s) == (version, suite)),
            "bundle {version}/{suite}: expected UnsupportedProtocolVersion, got {err:?}"
        );

        let mut hs = genuine.clone();
        (hs[0], hs[1]) = (version, suite);
        let err = bob.establish_session_responder(1, hs).expect_err("refused");
        assert!(
            matches!(err, CoreError::UnsupportedProtocolVersion { .. }),
            "handshake {version}/{suite}: expected UnsupportedProtocolVersion, got {err:?}"
        );
    }
}

/// The version and suite are checked before the length: a bundle or a
/// handshake of another version is unsupported at any length (version 1's
/// lengths included), while a version-2 one of any wrong length is still
/// invalid, and so is one too short to carry a version.
#[test]
fn version_is_checked_before_length() {
    let (bob, bundle) = peer_with_prekeys(209);
    let alice = fresh_core(210);
    alice.save_identity(Identity::generate()).unwrap();

    for (v, s) in [(1u8, 1u8), (2, 2), (4, WIRE_VERSION.cipher_suite()), (WIRE_VERSION.protocol_version(), 2)] {
        for len in [204usize, 205, 300, 1773, 2048] {
            let mut b = bundle.clone();
            b.resize(len, 0);
            (b[0], b[1]) = (v, s);
            let err = alice.establish_session_initiator(1, b).expect_err("refused");
            assert!(
                matches!(err, CoreError::UnsupportedProtocolVersion { version, suite } if (version, suite) == (v, s)),
                "bundle {v}/{s} of {len} bytes: {err:?}"
            );
        }
        for len in [84usize, 85, 200, 1652, 2048] {
            let mut hs = vec![0u8; len];
            (hs[0], hs[1]) = (v, s);
            let err = bob.establish_session_responder(1, hs).expect_err("refused");
            assert!(
                matches!(err, CoreError::UnsupportedProtocolVersion { .. }),
                "handshake {v}/{s} of {len} bytes: {err:?}"
            );
        }
    }
    for b in [vec![], vec![3u8], vec![WIRE_VERSION.protocol_version()]] {
        let err = alice.establish_session_initiator(1, b.clone()).expect_err("refused");
        assert!(matches!(err, CoreError::InvalidPrekeyBundle { .. }), "bundle {b:?}: {err:?}");
        let err = bob.establish_session_responder(1, b.clone()).expect_err("refused");
        assert!(matches!(err, CoreError::InvalidHandshake { .. }), "handshake {b:?}: {err:?}");
    }
    for len in (2..=1800usize).filter(|&l| l != PREKEY_BUNDLE_LEN) {
        let mut b = bundle.clone();
        b.resize(len, 0);
        let err = alice.establish_session_initiator(1, b).expect_err("refused");
        assert!(matches!(err, CoreError::InvalidPrekeyBundle { .. }), "v2 bundle of {len} bytes: {err:?}");
    }
    for len in (2..=1700usize).filter(|&l| l != INITIATOR_HANDSHAKE_LEN) {
        let err = bob.establish_session_responder(1, v2_handshake_of(len)).expect_err("refused");
        assert!(matches!(err, CoreError::InvalidHandshake { .. }), "v2 handshake of {len} bytes: {err:?}");
    }
}

/// Two bytes are the shortest bundle or handshake that carries a version
/// and a suite: one of another version is unsupported already at that
/// length, and one of this version is invalid (too short). One byte is too
/// short to carry a version (`version_is_checked_before_length`).
#[test]
fn two_bytes_already_carry_a_version() {
    let (bob, _) = peer_with_prekeys(211);
    let alice = fresh_core(212);
    alice.save_identity(Identity::generate()).unwrap();

    for (v, s) in [(2u8, 2u8), (4, WIRE_VERSION.cipher_suite()), (WIRE_VERSION.protocol_version(), 2)] {
        let err = alice.establish_session_initiator(1, vec![v, s]).expect_err("refused");
        assert!(
            matches!(err, CoreError::UnsupportedProtocolVersion { version, suite } if (version, suite) == (v, s)),
            "bundle {v}/{s} of 2 bytes: {err:?}"
        );
        let err = bob.establish_session_responder(1, vec![v, s]).expect_err("refused");
        assert!(
            matches!(err, CoreError::UnsupportedProtocolVersion { version, suite } if (version, suite) == (v, s)),
            "handshake {v}/{s} of 2 bytes: {err:?}"
        );
    }
    let this = vec![WIRE_VERSION.protocol_version(), WIRE_VERSION.cipher_suite()];
    let err = alice.establish_session_initiator(1, this.clone()).expect_err("refused");
    assert!(matches!(err, CoreError::InvalidPrekeyBundle { .. }), "bundle of 2 bytes: {err:?}");
    let err = bob.establish_session_responder(1, this).expect_err("refused");
    assert!(matches!(err, CoreError::InvalidHandshake { .. }), "handshake of 2 bytes: {err:?}");
}

/// A refusal whose fields name another refuser, or another initiator, does
/// not open, even with a tag that checks: the refuser can make that tag over
/// any fields. Each of the two keys is compared on its own.
#[test]
fn a_refusal_naming_another_refuser_or_initiator_does_not_open() {
    let public = |sk: &StaticSecret| PublicKey::from(sk).to_bytes();
    let (alice, bob, carol) = (
        StaticSecret::from([1; 32]),
        StaticSecret::from([2; 32]),
        StaticSecret::from([3; 32]),
    );
    let (alice_pk, bob_pk, carol_pk) = (public(&alice), public(&bob), public(&carol));
    // Bob's refusal of a handshake from Alice, with the keys `fields` names
    // and his genuine tag over those fields.
    let refusal = |refuser_dh_pk: [u8; 32], initiator_dh_pk: [u8; 32]| {
        let fields = HandshakeRefusal {
            refuser_dh_pk,
            initiator_dh_pk,
            handshake_hash: [7; 32],
            reason: RefusalReason::StaleSignedPrekey,
        }
        .fields();
        let tag = core_crypto::refusal_mac::refusal_tag(&bob, &alice_pk, &bob_pk, &alice_pk, &fields)
            .expect("not of low order");
        [&fields[..], &tag[..]].concat()
    };

    let genuine = refusal(bob_pk, alice_pk);
    let another_refuser = refusal(carol_pk, alice_pk);
    let another_initiator = refusal(bob_pk, carol_pk);
    // Each tag checks under the key `open` uses for a refusal by Bob of
    // Alice's handshake: only the keys named in the fields differ.
    let tag_checks = |bytes: &[u8]| {
        let (fields, tag) = bytes.split_at(bytes.len() - core_crypto::refusal_mac::REFUSAL_TAG_LEN);
        core_crypto::refusal_mac::verify_refusal_tag(&alice, &bob_pk, &bob_pk, &alice_pk, fields, tag)
    };
    assert!(tag_checks(&genuine), "genuine tag");
    assert!(tag_checks(&another_refuser), "tag naming another refuser");
    assert!(tag_checks(&another_initiator), "tag naming another initiator");

    let opened = HandshakeRefusal::open(&genuine, &alice, &bob_pk).expect("opens");
    assert_eq!((opened.refuser_dh_pk, opened.initiator_dh_pk), (bob_pk, alice_pk));
    assert!(HandshakeRefusal::open(&another_refuser, &alice, &bob_pk).is_none(), "another refuser named");
    assert!(HandshakeRefusal::open(&another_initiator, &alice, &bob_pk).is_none(), "another initiator named");
}

/// The reserved byte and every flag bit are refused rather than ignored:
/// version 2 defines no flag (not even version 1's "one-time prekey
/// present"), and a future version that uses them must not be silently
/// downgraded into this one. A wrong key type byte before the PQ prekey is
/// refused too (design section 8, rule 4).
#[test]
fn reserved_byte_flag_bits_and_a_wrong_key_type_are_rejected() {
    let (bob, bundle) = peer_with_prekeys(205);
    let alice = fresh_core(206);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let genuine_hs = alice.establish_session_initiator(2, bundle.clone()).unwrap();

    for (idx, value) in [(3usize, 0x01u8), (2usize, 0x01), (2, 0x80), (2, 0b1000_0001)] {
        let mut b = bundle.clone();
        b[idx] = value;
        assert!(
            matches!(
                alice.establish_session_initiator(1, b),
                Err(CoreError::InvalidPrekeyBundle { .. })
            ),
            "bundle byte {idx} = {value:#04x} must be refused"
        );

        let mut hs = genuine_hs.clone();
        hs[idx] = value;
        assert!(
            matches!(
                bob.establish_session_responder(1, hs),
                Err(CoreError::InvalidHandshake { msg }) if !msg.contains("low order")
            ),
            "handshake byte {idx} = {value:#04x} must be refused"
        );
    }
    for key_type in [0x00u8, 0x01, 0x02, 0x04, 0xFF] {
        let mut b = bundle.clone();
        b[204] = key_type;
        assert!(
            matches!(
                alice.establish_session_initiator(1, b),
                Err(CoreError::InvalidPrekeyBundle { msg }) if msg.contains("key type")
            ),
            "key type {key_type:#04x} must be refused"
        );
    }
    // The genuine handshake passes.
    bob.establish_session_responder(1, genuine_hs).unwrap();
}

/// The ML-KEM-1024 encapsulation key of a bundle is checked as FIPS 203
/// requires: a coefficient that is not reduced modulo q makes the bundle
/// invalid, before its signature is looked at (design section 4).
#[test]
fn a_bundle_whose_pq_prekey_fails_the_fips_203_check_is_refused() {
    let (bob, bundle) = peer_with_prekeys(207);
    let alice = fresh_core(208);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let mut b = bundle.clone();
    // The first 12-bit coefficient set to 4095 > q = 3329.
    b[205] = 0xFF;
    b[206] |= 0x0F;
    let err = alice.establish_session_initiator(1, b).expect_err("refused");
    assert!(
        matches!(&err, CoreError::InvalidPrekeyBundle { msg } if msg.contains("ML-KEM")),
        "expected InvalidPrekeyBundle (ML-KEM), got {err:?}"
    );
    assert!(alice.establish_session_initiator(1, bundle).is_ok(), "the genuine bundle works");
}

/// R-24: a handshake whose initiator identity or ephemeral key has low
/// order is refused on receipt, as a malformed one is.
#[test]
fn handshake_with_a_low_order_key_is_rejected() {
    let (bob, _bundle) = peer_with_prekeys(214);
    let good = PublicKey::from(&StaticSecret::random_from_rng(&mut core_crypto::rng::os_rng()));
    let mut low = [0u8; 32];
    low[0] = 1; // u = 1, order 4
    for (identity, ephemeral) in [(low, good.to_bytes()), (good.to_bytes(), low), ([0u8; 32], good.to_bytes())] {
        let mut hs = v2_handshake_of(INITIATOR_HANDSHAKE_LEN);
        hs[4..36].copy_from_slice(&identity);
        hs[36..68].copy_from_slice(&ephemeral);
        let err = bob
            .establish_session_responder(1, hs)
            .expect_err("a low-order key must be refused");
        assert!(
            matches!(&err, CoreError::InvalidHandshake { msg } if msg.contains("low order")),
            "expected InvalidHandshake (low order), got {err:?}"
        );
    }
}

/// R-24: a contact card whose X25519 identity key has low order is
/// refused when it is added, and nothing is pinned. Every session keyed
/// from it would fail X3DH, so the card could never be used.
#[test]
fn a_contact_card_with_a_low_order_identity_key_is_refused() {
    let alice = fresh_core(216);
    alice.save_identity(Identity::generate()).unwrap();
    let card = fresh_core(217);
    card.save_identity(Identity::generate()).unwrap();
    let card = card.contact_card().unwrap();
    let mut low = [0u8; 32];
    low[0] = 1; // u = 1, order 4
    for key in [low, [0u8; 32]] {
        let mut forged = card.clone();
        forged[1..33].copy_from_slice(&key);
        let err = alice
            .add_contact(forged)
            .expect_err("a low-order identity key must be refused");
        assert!(
            matches!(&err, CoreError::InvalidContactCard { msg } if msg.contains("low order")),
            "expected InvalidContactCard (low order), got {err:?}"
        );
    }
    assert!(alice.contacts().unwrap().is_empty(), "nothing is pinned");
    alice.add_contact(card).expect("the genuine card is still accepted");
    assert_eq!(alice.contacts().unwrap().len(), 1);
}

/// Version 2 binds the ephemeral key's bytes (design section 5): a relay
/// that puts another encoding of the initiator's ephemeral key in its place,
/// one X25519 reads as the same point, gets the handshake recorded, but its
/// first message does not authenticate under it and no session is made; the
/// genuine bytes make one. So `hsacc:` can know a handshake by its bytes
/// ([`handshake_identity`]), as the design proposed for this step.
#[test]
fn a_reencoded_ephemeral_key_makes_no_session_and_another_handshake_identity() {
    use super::tests::net_harness::same_keys_other_encodings;
    let (bob, bundle) = peer_with_prekeys(212);
    let alice = fresh_core(213);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let hs = alice.establish_session_initiator(1, bundle).unwrap();
    let first = alice.encrypt_message(1, b"first".to_vec()).unwrap();
    let ephemeral: [u8; 32] = hs[36..68].try_into().unwrap();
    for other in same_keys_other_encodings(ephemeral) {
        let any = StaticSecret::random_from_rng(&mut core_crypto::rng::os_rng());
        assert_eq!(
            any.diffie_hellman(&PublicKey::from(other)).as_bytes(),
            any.diffie_hellman(&PublicKey::from(ephemeral)).as_bytes(),
            "the same keys"
        );
        let mut swapped = hs.clone();
        swapped[36..68].copy_from_slice(&other);
        assert_ne!(handshake_identity(&swapped), handshake_identity(&hs));
        bob.establish_session_responder(1, swapped).unwrap();
        assert!(
            matches!(bob.receive_message(1, first.clone()), Err(CoreError::Crypto { .. })),
            "the first message does not authenticate under the re-encoded handshake"
        );
        assert!(!bob.has_session(1).unwrap());
    }
    bob.establish_session_responder(1, hs).unwrap();
    assert_eq!(bob.decrypt_message(1, first).unwrap(), b"first");
}

/// [`handshake_identity`] by known vectors, computed outside this code
/// (Python's `hashlib` and `sha256sum`): SHA-256 of the 28 bytes
/// `ARCIUM-ACCEPTED-HANDSHAKE-V2` followed by the handshake's bytes, for a
/// handshake of 1652 bytes (byte `i` is `i % 251`) and for none. An `hsacc:`
/// record holds this value, so a change of the label or of what is hashed
/// would make every stored record name no handshake: the contact's late
/// copy of the handshake a session came from would be refused as a restart.
#[test]
fn handshake_identity_matches_known_vectors() {
    let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let handshake: Vec<u8> = (0..1652u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        hex(handshake_identity(&handshake)),
        "d00806b08eeccc9d5afbdb7c47966eed28ae8b7e8fc067fe4a8b75eef904a831"
    );
    assert_eq!(
        hex(handshake_identity(&[])),
        "a42551159c94d3b571320bd047c68c117c63044a73fc4a7c6bf869c9c3425abc"
    );
}

/// R-24: a bundle whose one-time prekey has low order is refused by the
/// initiator. That field is outside the signature, so anyone on the path
/// could set it; the signature still verifies.
#[test]
fn bundle_with_a_low_order_one_time_prekey_is_rejected() {
    let (bob, bundle) = peer_with_prekeys(215);
    let alice = fresh_core(216);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let mut forged = bundle.clone();
    forged[172..204].copy_from_slice(&[0u8; 32]);
    let err = alice
        .establish_session_initiator(1, forged)
        .expect_err("a low-order one-time prekey must be refused");
    assert!(
        matches!(&err, CoreError::Handshake { msg } if msg.contains("low order")),
        "expected Handshake (low order), got {err:?}"
    );
    assert!(alice.establish_session_initiator(1, bundle).is_ok(), "the genuine bundle works");
}

// ── Signed prekey ────────────────────────────────────────────────────────

/// The F-2 closure at the FFI boundary: pairing one peer's Ed25519 signing
/// key with another's X25519 identity no longer verifies.
#[test]
fn bundle_with_substituted_identity_key_is_rejected() {
    let (_bob, bob_bundle) = peer_with_prekeys(210);
    let (_carol, carol_bundle) = peer_with_prekeys(211);
    let alice = fresh_core(212);
    alice.save_identity(Identity::generate()).unwrap();

    // Bob's bundle carrying Carol's DH identity: structurally perfect, and
    // before v1 the signature would still have verified.
    let mut forged = bob_bundle.clone();
    forged[4..36].copy_from_slice(&carol_bundle[4..36]);
    // The card the forged bundle claims (Carol's DH identity, Bob's signing
    // key) is pinned, so the bundle passes the pinned-card check and the
    // signature is what refuses it.
    pin_card(&alice, &forged[4..36], &forged[36..68]);

    let err = alice
        .establish_session_initiator(1, forged)
        .expect_err("a mismatched identity must not verify");
    assert!(
        matches!(err, CoreError::BadSignedPrekeySignature),
        "expected BadSignedPrekeySignature, got {err:?}"
    );
}

// ── One-time prekey state machine ────────────────────────────────────────

/// The accepted path: recording the handshake consumes nothing; the
/// initiator's first message consumes the named prekey exactly once and a
/// fresh one takes its place, in the transaction that creates the session.
#[test]
fn matching_one_time_prekey_is_consumed_and_replaced() {
    let (bob, bob_bundle) = peer_with_prekeys(220);
    let alice = fresh_core(221);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let published = current_opk_id(&bob).expect("establish_prekeys publishes one");
    assert_eq!(
        u64::from_be_bytes(bob_bundle[164..172].try_into().unwrap()),
        published,
        "the bundle must advertise the id actually held"
    );

    let handshake = alice.establish_session_initiator(1, bob_bundle).unwrap();
    let before = read_record(&bob);
    bob.establish_session_responder(1, handshake).unwrap();
    assert_eq!(
        read_record(&bob),
        before,
        "an unauthenticated handshake must not consume the prekey"
    );

    // Round trip proves dh4 was actually included on both sides.
    let msg = b"through a one-time prekey".to_vec();
    let ct = alice.encrypt_message(1, msg.clone()).unwrap();
    assert_eq!(bob.decrypt_message(1, ct).unwrap(), msg);

    let replacement = current_opk_id(&bob).expect("a replacement must be published");
    assert_ne!(replacement, published, "the consumed prekey must be replaced");
}

/// Replay. The one property claimed: a handshake whose session was
/// created here names an identifier that is no longer current, so it is
/// refused — and the refusal happens before any state changes.
#[test]
fn replaying_an_accepted_handshake_is_rejected_and_changes_nothing() {
    let (bob, bob_bundle) = peer_with_prekeys(222);
    let alice = fresh_core(223);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let handshake = alice.establish_session_initiator(1, bob_bundle).unwrap();
    bob.establish_session_responder(1, handshake.clone()).unwrap();
    let first = alice.encrypt_message(1, b"first".to_vec()).unwrap();
    bob.decrypt_message(1, first).unwrap();

    let before = read_record(&bob);
    let err = bob
        .establish_session_responder(2, handshake)
        .expect_err("a replayed handshake must be refused");
    assert!(
        matches!(err, CoreError::OneTimePrekeyUnavailable { .. }),
        "expected OneTimePrekeyUnavailable, got {err:?}"
    );
    assert_eq!(read_record(&bob), before, "a refused replay must not touch the record");
    assert!(
        !has_provisional(&bob, 2),
        "a refused replay must not even be recorded"
    );

    assert!(
        matches!(
            bob.encrypt_message(2, b"x".to_vec()),
            Err(CoreError::NoSession { session_id: 2 })
        ),
        "a refused replay must leave no session"
    );
}

/// A wrong identifier must be refused *without* spending the prekey it failed
/// to name — otherwise anyone could burn prekeys by guessing.
#[test]
fn wrong_one_time_prekey_id_does_not_consume_the_current_one() {
    let (bob, bob_bundle) = peer_with_prekeys(224);
    let alice = fresh_core(225);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let mut tampered = bob_bundle.clone();
    tampered[164..172].copy_from_slice(&0xDEAD_BEEF_u64.to_be_bytes());
    // Re-sign is impossible, but the id is outside the signature, so the
    // bundle still verifies — which is exactly why the responder checks it
    // against its own record.
    let handshake = alice.establish_session_initiator(1, tampered).unwrap();

    let before = read_record(&bob);
    let err = bob
        .establish_session_responder(1, handshake)
        .expect_err("an unknown id must be refused");
    assert!(
        matches!(err, CoreError::OneTimePrekeyUnavailable { opk_id } if opk_id == 0xDEAD_BEEF),
        "expected OneTimePrekeyUnavailable{{0xDEADBEEF}}, got {err:?}"
    );
    assert_eq!(read_record(&bob), before, "the held prekey must survive untouched");
}

/// Anti-downgrade. Version 2 has no form without a one-time prekey: a
/// bundle whose one-time prekey is stripped in flight (zeroed, or cut out)
/// is refused by the initiator, so no weaker handshake is ever built from it
/// (design section 8, rule 1). Its signature still verifies: the one-time
/// prekey is outside it.
#[test]
fn stripping_the_one_time_prekey_leaves_no_weaker_handshake() {
    let (bob, bob_bundle) = peer_with_prekeys(226);
    let alice = fresh_core(227);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let mut zeroed = bob_bundle.clone();
    zeroed[164..204].fill(0);
    let err = alice.establish_session_initiator(1, zeroed).expect_err("refused");
    assert!(matches!(&err, CoreError::Handshake { msg } if msg.contains("low order")), "{err:?}");
    let cut = [&bob_bundle[..164], &bob_bundle[204..]].concat();
    let err = alice.establish_session_initiator(1, cut).expect_err("refused");
    assert!(matches!(err, CoreError::InvalidPrekeyBundle { .. }), "{err:?}");
    assert!(!alice.has_session(1).unwrap());
    assert!(alice.establish_session_initiator(1, bob_bundle).is_ok(), "the genuine bundle works");
}

/// A bundle from before a rotation names a signed prekey this device no
/// longer holds, and is refused explicitly rather than deriving a key the
/// peer cannot match.
#[test]
fn stale_signed_prekey_is_rejected() {
    let (bob, old_bundle) = peer_with_prekeys(228);
    let alice = fresh_core(229);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let handshake = alice.establish_session_initiator(1, old_bundle).unwrap();
    bob.establish_prekeys().unwrap(); // rotation

    let before = read_record(&bob);
    let err = bob
        .establish_session_responder(1, handshake)
        .expect_err("a stale signed prekey must be refused");
    assert!(
        matches!(err, CoreError::StaleSignedPrekey),
        "expected StaleSignedPrekey, got {err:?}"
    );
    assert_eq!(read_record(&bob), before);
}

/// X-6. A record that holds no one-time prekey (no writer leaves one) is
/// never published, and answers no handshake: one that names a one-time
/// prekey this device does not hold is refused as unavailable, never
/// answered on a path without it.
#[test]
fn without_a_one_time_prekey_nothing_is_published_or_answered() {
    let (bob, bob_bundle) = peer_with_prekeys(230);
    let alice = fresh_core(231);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let handshake = alice.establish_session_initiator(1, bob_bundle).unwrap();

    // Strip the one-time prekey from Bob's stored record.
    let mut record = unpack_prekeys(&read_record(&bob)).unwrap();
    record.opk = None;
    bob.store
        .lock()
        .unwrap()
        .put(PREKEYS_KEY, &pack_prekeys(&record))
        .unwrap();
    assert!(current_opk_id(&bob).is_none());
    assert!(matches!(bob.export_prekey_bundle(), Err(CoreError::Storage { .. })));

    let named = u64::from_be_bytes(handshake[76..84].try_into().unwrap());
    let before = read_record(&bob);
    for attempt in 0..2 {
        let err = bob
            .establish_session_responder(1, handshake.clone())
            .expect_err("no one-time prekey is held, so naming one must fail");
        assert!(
            matches!(err, CoreError::OneTimePrekeyUnavailable { opk_id } if opk_id == named),
            "attempt {attempt}: expected OneTimePrekeyUnavailable, got {err:?}"
        );
        assert_eq!(read_record(&bob), before, "the refusal must not touch the record");
        assert!(!has_provisional(&bob, 1), "attempt {attempt}: nothing is recorded");
    }
    assert!(matches!(
        bob.encrypt_message(1, b"x".to_vec()),
        Err(CoreError::NoSession { session_id: 1 })
    ));
}

/// Whether `wire` authenticates at `core` as the first message under
/// `handshake`, with the session derived from `core`'s identity, the
/// current pair of `record` and the one-time prekey `opk`: what someone
/// holding those secrets could read. Read-only.
fn first_message_opens(
    core: &ArciumCore,
    record: &PrekeyRecord,
    opk: &StaticSecret,
    handshake: &[u8],
    wire: &[u8],
) -> bool {
    let identity = core.require_identity().unwrap();
    let our = PublicKey::from(&identity.dh_key);
    let hs = unpack_initiator_handshake(handshake).unwrap();
    let (store, messenger) = core.lock().unwrap();
    let card = crate::contacts::pinned(&store, &hs.identity_pk.to_bytes()).unwrap().unwrap();
    let session = responder_session(&identity, &card, &record.current, opk, &hs).unwrap();
    messenger
        .first_message_authenticates(our.to_bytes(), session, wire)
        .unwrap()
}

fn held_opk(record: &PrekeyRecord) -> StaticSecret {
    record.opk.as_ref().map(|(_, sk)| sk.clone()).expect("a one-time prekey is held")
}

fn opk_id_of(record: &PrekeyRecord) -> Option<u64> {
    record.opk.as_ref().map(|(id, _)| *id)
}

/// R-6: the signed prekey is kept until the next round rotates it. The
/// secrets this device keeps after accepting a first contact must not
/// decrypt that contact's first message again meanwhile: its identity,
/// its signed prekey and its prekey record, with the one-time prekey
/// that replaced the used one or with none. The one-time prekey
/// the handshake used (one is required since X-6) is gone, and without
/// it the root key cannot be derived. The control shows that the check
/// does open the message with that prekey. (A first contact checked
/// only beside an own session: the next tests.)
#[test]
fn what_a_device_keeps_after_a_first_contact_does_not_read_it_again() {
    let (bob, bob_bundle) = peer_with_prekeys(233);
    let alice = fresh_core(234);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let handshake = alice.establish_session_initiator(1, bob_bundle.clone()).unwrap();
    bob.establish_session_responder(1, handshake.clone()).unwrap();
    let first = alice.encrypt_message(1, b"first contact".to_vec()).unwrap();
    let before = unpack_prekeys(&read_record(&bob)).unwrap();
    assert_eq!(bob.decrypt_message(1, first.clone()).unwrap(), b"first contact");
    let after = unpack_prekeys(&read_record(&bob)).unwrap();

    assert_eq!(
        after.signed_prekey_pk(),
        before.signed_prekey_pk(),
        "a promotion does not rotate the signed prekey; the next maintenance does (E)"
    );
    assert!(opk_id_of(&after).is_some(), "a new one-time prekey is published");
    assert_ne!(opk_id_of(&after), opk_id_of(&before), "the used one-time prekey is replaced");

    let opens = |record: &PrekeyRecord, opk: StaticSecret| {
        first_message_opens(&bob, record, &opk, &handshake, &first)
    };
    assert!(
        opens(&before, held_opk(&before)),
        "control: the one-time prekey it used opens the first message"
    );
    assert!(
        !opens(&after, held_opk(&after)),
        "what is kept, with the new one-time prekey, must not open it"
    );

    // Nor is the signed prekey the session's own ratchet key any more:
    // the first message moved it on (Bob's reply names his new one).
    let reply = bob.encrypt_message(1, b"reply".to_vec()).unwrap();
    assert_ne!(
        reply[..32],
        bob_bundle[68..100],
        "the session no longer uses the signed prekey"
    );
}

/// Alice and Bob start sessions with each other at once; each holds an
/// unconfirmed session of its own. Alice records Bob's handshake beside
/// hers, and Bob's first message authenticates there (read with Alice's
/// one-time prekey, never accepted). Bob gives his session up and
/// accepts Alice's, as the conflict resolution does.
struct SimultaneousStart {
    alice: Arc<ArciumCore>,
    bob: Arc<ArciumCore>,
    bob_hs: Vec<u8>,
    bob_first: Vec<u8>,
    /// Bob's answer under Alice's session, which confirms it at Alice.
    bob_answer: Vec<u8>,
}

fn simultaneous_start(seed: u8) -> SimultaneousStart {
    let (alice, alice_bundle) = peer_with_prekeys(seed);
    let (bob, bob_bundle) = peer_with_prekeys(seed + 1);
    pin_both(&alice, &bob);
    let alice_hs = alice.establish_session_initiator(1, bob_bundle.clone()).unwrap();
    let bob_hs = bob.establish_session_initiator(1, alice_bundle).unwrap();

    alice.record_handshake_beside(1, &bob_hs).unwrap();
    let bob_first = bob.encrypt_message(1, b"under bob's session".to_vec()).unwrap();
    let bob_pk: [u8; 32] = bob_bundle[4..36].try_into().unwrap();
    assert!(
        alice.beside_authenticates(1, &bob_pk, &bob_first).unwrap(),
        "Bob's first message authenticates beside Alice's session"
    );

    for m in bob.pending_outgoing(1).unwrap() {
        bob.abandon_outgoing(1, m.message_id).unwrap();
    }
    bob.remove_session(1).unwrap();
    bob.establish_session_responder(1, alice_hs).unwrap();
    let alice_first = alice.encrypt_message(1, b"under alice's session".to_vec()).unwrap();
    bob.decrypt_message(1, alice_first).unwrap();
    let bob_answer = bob.encrypt_message(1, b"answer".to_vec()).unwrap();
    SimultaneousStart {
        alice,
        bob,
        bob_hs,
        bob_first,
        bob_answer,
    }
}

/// R-6 at a simultaneous start (above). When Bob's answer confirms
/// Alice's session, the handshake beside it goes, and with it, in the
/// same transaction, the one-time prekey it named: Alice's kept secrets
/// no longer read the first message Bob gave up. The control shows that
/// they did before.
#[test]
fn a_one_time_prekey_read_beside_a_session_that_wins_is_replaced() {
    let s = simultaneous_start(237);
    let (alice, _bob) = (&s.alice, &s.bob);
    let before = unpack_prekeys(&read_record(alice)).unwrap();
    assert!(
        first_message_opens(alice, &before, &held_opk(&before), &s.bob_hs, &s.bob_first),
        "control: before the confirmation, what Alice keeps reads Bob's first message"
    );

    assert_eq!(alice.decrypt_message(1, s.bob_answer.clone()).unwrap(), b"answer");
    assert!(!has_provisional(alice, 1), "the handshake beside the session is gone");
    let after = unpack_prekeys(&read_record(alice)).unwrap();
    assert_eq!(after.signed_prekey_pk(), before.signed_prekey_pk());
    assert!(opk_id_of(&after).is_some(), "a new one-time prekey is published");
    assert_ne!(opk_id_of(&after), opk_id_of(&before), "the one Bob's handshake named is replaced");
    assert!(
        !first_message_opens(alice, &after, &held_opk(&after), &s.bob_hs, &s.bob_first),
        "what Alice keeps no longer reads Bob's given-up first message"
    );
    // The session goes on.
    let next = s.bob.encrypt_message(1, b"next".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(1, next).unwrap(), b"next");
}

/// The one-time prekey is replaced by every confirmation of an own
/// initiator session (option B), also when the handshake beside it names
/// a prekey another contact's first message already consumed, and by
/// nothing else: not by a receive on a responder session, nor by a later
/// receive on the confirmed session.
#[test]
fn a_confirmation_of_an_own_session_replaces_the_prekey_and_nothing_else_does() {
    let s = simultaneous_start(239);
    let alice = &s.alice;
    let carol = fresh_core(241);
    carol.save_identity(Identity::generate()).unwrap();
    pin_both(alice, &carol);
    // The bundle Bob used names the same one-time prekey.
    let bundle = alice.export_prekey_bundle().unwrap();
    let carol_hs = carol.establish_session_initiator(2, bundle).unwrap();
    alice.establish_session_responder(2, carol_hs).unwrap();
    let carol_first = carol.encrypt_message(2, b"carol".to_vec()).unwrap();
    let named = current_opk_id(alice);
    alice.decrypt_message(2, carol_first).unwrap();
    let after_carol = current_opk_id(alice);
    assert_ne!(after_carol, named, "Carol's first message consumed it");

    assert_eq!(alice.decrypt_message(1, s.bob_answer.clone()).unwrap(), b"answer");
    assert!(!has_provisional(alice, 1));
    let confirmed = current_opk_id(alice);
    assert!(confirmed.is_some());
    assert_ne!(confirmed, after_carol, "the confirmation replaced it all the same");

    let before = read_record(alice);
    // Alice's session with Carol is a responder session.
    let to_carol = alice.encrypt_message(2, b"to carol".to_vec()).unwrap();
    carol.decrypt_message(2, to_carol).unwrap();
    let carol_reply = carol.encrypt_message(2, b"reply".to_vec()).unwrap();
    alice.decrypt_message(2, carol_reply).unwrap();
    // And Bob's next message on the confirmed session.
    let next = s.bob.encrypt_message(1, b"next".to_vec()).unwrap();
    alice.decrypt_message(1, next).unwrap();
    assert_eq!(read_record(alice), before, "no other receive replaces it");
}

// ── Atomicity ────────────────────────────────────────────────────────────

/// Two cores on one database receive the same valid first message at
/// the same time, for one recorded handshake. The session is created once,
/// the one-time prekey is consumed once, and the loser reports the
/// winner's acceptance as a duplicate instead of creating a second session
/// or a second acceptance.
#[test]
fn concurrent_first_messages_create_one_session_and_consume_the_prekey_once() {
    use std::sync::mpsc;
    use std::thread;

    let path = tempdir().unwrap().keep().join("db").to_str().unwrap().to_string();
    let bob = ArciumCore::new(path.clone(), key32(240)).unwrap();
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let alice = fresh_core(241);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    let published = current_opk_id(&bob).unwrap();
    let handshake = alice
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    bob.establish_session_responder(10, handshake).unwrap();
    let first = alice.encrypt_message(1, b"first".to_vec()).unwrap();

    // Separate connections, released together by the barrier, so each
    // reads the provisional handshake and the prekeys before either
    // commits.
    let gate = Arc::new(std::sync::Barrier::new(2));
    let (tx, rx) = mpsc::channel();
    let mut joins = Vec::new();
    for _ in 0..2 {
        let core = ArciumCore::new(path.clone(), key32(240)).unwrap();
        let (wire, tx, gate) = (first.clone(), tx.clone(), Arc::clone(&gate));
        joins.push(thread::spawn(move || {
            gate.wait();
            tx.send(core.receive_message(10, wire)).unwrap();
        }));
    }
    drop(tx);
    for j in joins {
        j.join().unwrap();
    }

    let results: Vec<_> = rx.iter().collect();
    let accepted = results
        .iter()
        .filter(|r| matches!(r, Ok(ReceiveResult::Accepted { .. })))
        .count();
    assert_eq!(accepted, 1, "exactly one acceptance: {results:?}");
    for r in &results {
        assert!(
            matches!(
                r,
                Ok(ReceiveResult::Accepted { .. } | ReceiveResult::Duplicate { .. })
                    | Err(CoreError::Storage { .. })
            ),
            "the loser is a duplicate or a busy store, never a second session: {results:?}"
        );
    }
    let after = current_opk_id(&bob).unwrap();
    assert_ne!(after, published, "the durable state must have advanced");
    assert_eq!(bob.pending_incoming(10).unwrap().len(), 1, "accepted once");
    assert!(!has_provisional(&bob, 10));
    // A retry of a busy loser is a duplicate too, and changes nothing more.
    assert!(matches!(
        bob.receive_message(10, first).unwrap(),
        ReceiveResult::Duplicate { .. }
    ));
    assert_eq!(current_opk_id(&bob).unwrap(), after);
}

/// A handshake refused because the handle already belongs to another
/// peer's authenticated session consumes nothing and records nothing:
/// only an authenticated first message spends a one-time prekey.
#[test]
fn a_refused_handshake_consumes_no_prekey() {
    let (bob, first_bundle) = peer_with_prekeys(242);
    let alice = fresh_core(243);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);

    // Occupy the handle with an authenticated session first.
    let hs1 = alice.establish_session_initiator(1, first_bundle).unwrap();
    bob.establish_session_responder(7, hs1).unwrap();
    let m = alice.encrypt_message(1, b"first".to_vec()).unwrap();
    bob.decrypt_message(7, m).unwrap();

    // A second, different initiator aims at the same handle.
    let second_bundle = bob.export_prekey_bundle().unwrap();
    let carol = fresh_core(244);
    carol.save_identity(Identity::generate()).unwrap();
    // Bob knows Carol, so her handshake passes the pinned-card check and
    // reaches the handle.
    pin_both(&bob, &carol);
    let hs2 = carol.establish_session_initiator(1, second_bundle).unwrap();

    let before = read_record(&bob);
    let err = bob
        .establish_session_responder(7, hs2)
        .expect_err("the handle is taken by a different peer");
    assert!(
        matches!(err, CoreError::SessionIdCollision { session_id: 7 }),
        "expected SessionIdCollision, got {err:?}"
    );
    assert_eq!(read_record(&bob), before, "nothing was consumed");
    assert!(!has_provisional(&bob, 7), "nothing was recorded");
}

mod responder;
mod ack_probe;
mod cancel_text;
mod chat;
mod delete_contact;
mod durable;
mod net_harness;
mod network;
mod start_session;
mod network_crash;
mod delivery_consistency;
mod first_contact;
mod needs_update;
mod net_limits;
mod send_refusal;
mod history_paging;
mod net_peer;
mod legacy_upgrade;
mod mailbox_scan;
mod debug_redaction;
mod outgoing;
mod padding;
mod overlong_outbox;
mod identity;
mod unresolved;
mod false_conflict;
mod restart;
mod prekey_record;
mod spk_rotation;
mod relay_v2;
mod relay_onion;
mod relay_failure;
mod beyond_recall;
mod far_skip;
mod rollback;
mod pinned_card;
mod switch;
mod failed_first;
mod version_floor;
mod resend_cost;
mod round_order;
mod publish_turns;
mod rekey;
mod dead_end;
mod shared_handle;
mod contact_cost;
mod repeats;
mod answer_room;
// Kills child processes by abort(): Unix only, as `network_crash`.
#[cfg(unix)]
mod soak;
