//! S2-B2 tests: durable sessions and messages through the FFI, including
//! real process deaths.

use super::*;

// ── S2-B2: durable sessions and messages ─────────────────────────────────

/// The message of a first send of a logical message.
fn sent_new(r: SendResult) -> OutgoingMessage {
    match r {
        SendResult::Sent { message } => message,
        other => panic!("expected a new message, got {other:?}"),
    }
}

/// A database path that outlives the core, so a test can reopen it.
fn db_path() -> String {
    tempdir()
        .unwrap()
        .keep()
        .join("db")
        .to_str()
        .unwrap()
        .to_string()
}

fn open_at(path: &str, byte: u8) -> Arc<ArciumCore> {
    ArciumCore::new(path.to_string(), key32(byte)).unwrap()
}

/// Alice and Bob with an established session (handle 1 on both sides), each
/// in a file database. Bob's session is created by Alice's first message —
/// a handshake alone creates none — which both sides then acknowledge, so
/// nothing is left pending. Returns the two paths.
fn established_pair() -> (String, String) {
    let (pa, pb) = (db_path(), db_path());
    let bob = open_at(&pb, 1);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let alice = open_at(&pa, 2);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let hs = alice
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    bob.establish_session_responder(1, hs).unwrap();
    let first = sent_new(
        alice
            .send_message(1, b"first".to_vec(), b"first".to_vec())
            .unwrap(),
    );
    assert!(matches!(
        bob.receive_message(1, first.wire).unwrap(),
        ReceiveResult::Accepted { .. }
    ));
    assert!(bob
        .acknowledge_incoming(1, first.message_id.clone())
        .unwrap());
    assert!(alice.acknowledge_outgoing(1, first.message_id).unwrap());
    (pa, pb)
}

/// Before S2-B2 a session lived only in memory: a new `ArciumCore` on the
/// same database had none. Now both sides reopen and keep talking.
#[test]
fn sessions_survive_reopening_the_database() {
    let (pa, pb) = established_pair();
    for i in 0u8..3 {
        let (alice, bob) = (open_at(&pa, 2), open_at(&pb, 1));
        assert!(alice.has_session(1).unwrap() && bob.has_session(1).unwrap());
        let m = alice.encrypt_message(1, vec![i]).unwrap();
        drop(alice);
        assert_eq!(bob.decrypt_message(1, m).unwrap(), vec![i]);
        let r = bob.encrypt_message(1, vec![i, i]).unwrap();
        drop(bob);
        assert_eq!(open_at(&pa, 2).decrypt_message(1, r).unwrap(), vec![i, i]);
    }
}

#[test]
fn the_initiator_handshake_can_be_read_again_after_reopening() {
    let bob = fresh_core(3);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let pa = db_path();
    let alice = open_at(&pa, 4);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let hs = alice
        .establish_session_initiator(9, bob.export_prekey_bundle().unwrap())
        .unwrap();
    drop(alice);
    // Lost before sending: read it back from the reopened store.
    let alice = open_at(&pa, 4);
    let again = alice.initiator_handshake(9).unwrap();
    assert_eq!(again, Some(hs.clone()));
    bob.establish_session_responder(9, again.unwrap()).unwrap();
    let m = alice.encrypt_message(9, b"first".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(9, m).unwrap(), b"first");
    assert_eq!(bob.initiator_handshake(9).unwrap(), None);
}

#[test]
fn outgoing_messages_are_resent_byte_for_byte_and_accepted_once() {
    let (pa, pb) = established_pair();
    let alice = open_at(&pa, 2);
    let sent = sent_new(
        alice
            .send_message(1, b"c1".to_vec(), b"resend me".to_vec())
            .unwrap(),
    );
    drop(alice);

    let alice = open_at(&pa, 2);
    let pending = alice.pending_outgoing(1).unwrap();
    assert_eq!(
        pending,
        vec![sent.clone()],
        "same id, same bytes after reopening"
    );

    let bob = open_at(&pb, 1);
    match bob.receive_message(1, pending[0].wire.clone()).unwrap() {
        ReceiveResult::Accepted { message } => {
            assert_eq!(message.plaintext.0, b"resend me");
            assert_eq!(message.message_id, sent.message_id);
        }
        other => panic!("{other:?}"),
    }
    // The retransmission of the same bytes is a duplicate, still undelivered.
    match bob.receive_message(1, sent.wire.clone()).unwrap() {
        ReceiveResult::Duplicate {
            message_id,
            undelivered: Some(m),
        } => {
            assert_eq!(message_id, sent.message_id);
            assert_eq!(m.plaintext.0, b"resend me");
        }
        other => panic!("{other:?}"),
    }
    assert!(bob
        .acknowledge_incoming(1, sent.message_id.clone())
        .unwrap());
    assert!(!bob
        .acknowledge_incoming(1, sent.message_id.clone())
        .unwrap());
    assert_eq!(
        bob.receive_message(1, sent.wire.clone()).unwrap(),
        ReceiveResult::Duplicate {
            message_id: sent.message_id.clone(),
            undelivered: None
        }
    );
    assert!(alice
        .acknowledge_outgoing(1, sent.message_id.clone())
        .unwrap());
    assert!(alice.pending_outgoing(1).unwrap().is_empty());
    assert!(bob.pending_incoming(1).unwrap().is_empty());
}

/// Two `ArciumCore` objects on one database — what reopening the store
/// without closing the old handle produces. Neither caches a session, so
/// alternating between them never forks the ratchet.
#[test]
fn two_cores_on_one_database_share_one_session_state() {
    let (pa, pb) = established_pair();
    let (a1, a2) = (open_at(&pa, 2), open_at(&pa, 2));
    let bob = open_at(&pb, 1);
    for i in 0u8..6 {
        let core = if i % 2 == 0 { &a1 } else { &a2 };
        let m = core.encrypt_message(1, vec![i]).unwrap();
        assert_eq!(bob.decrypt_message(1, m).unwrap(), vec![i]);
    }
    assert_eq!(a1.pending_outgoing(1).unwrap().len(), 6);
    assert_eq!(
        a1.pending_outgoing(1).unwrap(),
        a2.pending_outgoing(1).unwrap()
    );
}

/// Two cores sending concurrently: every returned message has a distinct
/// chain position, is in the outbox, and is accepted by the peer; every
/// failure is a conflict or a busy store that released nothing.
#[test]
fn concurrent_cores_release_one_message_per_position() {
    let (pa, pb) = established_pair();
    let gate = Arc::new(std::sync::Barrier::new(2));
    let joins: Vec<_> = (0u8..2)
        .map(|t| {
            let (pa, gate) = (pa.clone(), gate.clone());
            std::thread::spawn(move || {
                let core = open_at(&pa, 2);
                gate.wait();
                (0u8..20)
                    .filter_map(|i| match core.send_message(1, vec![t, i], vec![t, i]) {
                        Ok(r) => Some(sent_new(r)),
                        Err(CoreError::SessionConflict { .. } | CoreError::Storage { .. }) => None,
                        Err(e) => panic!("{e:?}"),
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut released: Vec<_> = joins.into_iter().flat_map(|j| j.join().unwrap()).collect();
    let mut outbox = open_at(&pa, 2).pending_outgoing(1).unwrap();
    released.sort_by(|x, y| x.message_id.cmp(&y.message_id));
    outbox.sort_by(|x, y| x.message_id.cmp(&y.message_id));
    assert_eq!(
        released, outbox,
        "exactly the committed messages were released"
    );
    let mut positions: Vec<_> = released
        .iter()
        .map(|m| m.wire[..HEADER_SIZE].to_vec())
        .collect();
    positions.sort();
    positions.dedup();
    assert_eq!(
        positions.len(),
        released.len(),
        "no two messages share a header"
    );
    let bob = open_at(&pb, 1);
    for m in &released {
        assert!(matches!(
            bob.receive_message(1, m.wire.clone()).unwrap(),
            ReceiveResult::Accepted { .. }
        ));
    }
}

/// A corrupt stored session is reported and never replaced — neither by
/// messaging on it nor by establishing a new session with that peer.
#[test]
fn a_corrupt_session_record_is_reported_and_not_overwritten() {
    let (pa, _pb) = established_pair();
    let alice = open_at(&pa, 2);
    // Find the session record: the only `session:` key.
    let key = {
        let store = alice.store.lock().unwrap();
        let keys = store.list_keys_with_prefix("session:").unwrap();
        assert_eq!(keys.len(), 1);
        keys[0].clone()
    };
    alice.store.lock().unwrap().put(&key, b"corrupt").unwrap();
    assert!(matches!(
        alice.send_message(1, b"x".to_vec(), b"x".to_vec()),
        Err(CoreError::InvalidSessionState { session_id: 1, .. })
    ));
    assert!(matches!(
        alice.receive_message(1, vec![0u8; HEADER_SIZE + 40]),
        Err(CoreError::InvalidSessionState { session_id: 1, .. })
    ));
    assert_eq!(alice.store.lock().unwrap().get(&key).unwrap(), b"corrupt");
}

#[test]
fn acknowledging_an_unknown_message_is_reported() {
    let (_pa, pb) = established_pair();
    let bob = open_at(&pb, 1);
    assert!(matches!(
        bob.acknowledge_incoming(1, vec![0u8; 32]),
        Err(CoreError::UnknownMessage { session_id: 1 })
    ));
    assert!(matches!(
        bob.acknowledge_incoming(1, vec![0u8; 5]),
        Err(CoreError::UnknownMessage { session_id: 1 })
    ));
    assert!(!bob.acknowledge_outgoing(1, vec![0u8; 32]).unwrap());
}

// ── S2-B2: process termination ───────────────────────────────────────────
//
// The child is this test binary running only `ffi_crash_child`. It does one
// FFI call on a file database, records what it returned, and dies by
// `abort()` before acknowledging anything. Real process deaths on the host;
// not power-loss tests. Deaths inside the transaction are covered in
// `core_protocol::messaging`.

const FFI_CHILD_ENV: &str = "ARCIUM_FFI_CHILD";
const FFI_DIR_ENV: &str = "ARCIUM_FFI_DIR";

#[test]
fn ffi_crash_child() {
    let (Ok(scenario), Ok(dir)) = (std::env::var(FFI_CHILD_ENV), std::env::var(FFI_DIR_ENV)) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let read = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap();
    match scenario.as_str() {
        "send" => {
            let m = sent_new(
                open_at(&read("a"), 2)
                    .send_message(1, b"in-flight".to_vec(), b"in flight".to_vec())
                    .unwrap(),
            );
            std::fs::write(dir.join("published"), m.wire).unwrap();
        }
        "receive" => {
            let wire = std::fs::read(dir.join("wire")).unwrap();
            open_at(&read("b"), 1).decrypt_message(1, wire).unwrap();
        }
        "respond" => {
            let hs = std::fs::read(dir.join("handshake")).unwrap();
            open_at(&read("b"), 1)
                .establish_session_responder(5, hs)
                .unwrap();
        }
        "first" => {
            let wire = std::fs::read(dir.join("wire")).unwrap();
            open_at(&read("b"), 1).decrypt_message(5, wire).unwrap();
        }
        other => panic!("unknown scenario {other}"),
    }
    std::process::abort();
}

#[cfg(unix)]
fn run_ffi_child(dir: &std::path::Path, scenario: &str) {
    use std::os::unix::process::ExitStatusExt;
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::durable::ffi_crash_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(FFI_CHILD_ENV, scenario)
        .env(FFI_DIR_ENV, dir)
        .status()
        .unwrap();
    assert_eq!(
        status.signal(),
        Some(6),
        "child must die by abort(): {status:?}"
    );
}

fn crash_dir(pa: &str, pb: &str) -> std::path::PathBuf {
    let dir = tempdir().unwrap().keep();
    std::fs::write(dir.join("a"), pa).unwrap();
    std::fs::write(dir.join("b"), pb).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn killed_after_sending_the_message_is_resent_byte_for_byte() {
    let (pa, pb) = established_pair();
    let dir = crash_dir(&pa, &pb);
    run_ffi_child(&dir, "send");
    let published = std::fs::read(dir.join("published")).unwrap();
    let alice = open_at(&pa, 2);
    let pending = alice.pending_outgoing(1).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].wire, published);
    let bob = open_at(&pb, 1);
    assert_eq!(bob.decrypt_message(1, published).unwrap(), b"in flight");
    let r = bob.encrypt_message(1, b"ack".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(1, r).unwrap(), b"ack");
}

#[cfg(unix)]
#[test]
fn killed_before_delivering_the_message_it_is_still_pending() {
    let (pa, pb) = established_pair();
    let dir = crash_dir(&pa, &pb);
    let wire = open_at(&pa, 2)
        .encrypt_message(1, b"undelivered".to_vec())
        .unwrap();
    std::fs::write(dir.join("wire"), &wire).unwrap();
    run_ffi_child(&dir, "receive");
    let bob = open_at(&pb, 1);
    let pending = bob.pending_incoming(1).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].plaintext.0, b"undelivered");
    assert!(matches!(
        bob.receive_message(1, wire).unwrap(),
        ReceiveResult::Duplicate {
            undelivered: Some(_),
            ..
        }
    ));
    assert!(bob
        .acknowledge_incoming(1, pending[0].message_id.clone())
        .unwrap());
}

/// Killed right after recording a handshake. After the restart the handshake
/// is still recorded but is not a session: nothing was consumed and nothing
/// reads as established. The initiator's first message then creates the
/// session and consumes the prekey, after which the same handshake cannot be
/// answered again.
#[cfg(unix)]
#[test]
fn killed_after_recording_a_handshake_it_stays_provisional_until_the_first_message() {
    let pb = db_path();
    let bob = open_at(&pb, 1);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let published = current_opk_id(&bob).unwrap();
    let alice = fresh_core(6);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let hs = alice
        .establish_session_initiator(5, bob.export_prekey_bundle().unwrap())
        .unwrap();
    drop(bob);
    let dir = crash_dir("", &pb);
    std::fs::write(dir.join("handshake"), &hs).unwrap();
    run_ffi_child(&dir, "respond");

    let bob = open_at(&pb, 1);
    assert!(!bob.has_session(5).unwrap(), "a handshake is not a session");
    assert!(has_provisional(&bob, 5), "the recorded handshake survived");
    assert_eq!(current_opk_id(&bob).unwrap(), published, "nothing consumed");
    let m = alice.encrypt_message(5, b"after restart".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(5, m).unwrap(), b"after restart");
    assert!(bob.has_session(5).unwrap());
    assert_ne!(current_opk_id(&bob).unwrap(), published, "prekey consumed");
    // The same handshake cannot be answered twice.
    assert!(matches!(
        bob.establish_session_responder(6, hs),
        Err(CoreError::OneTimePrekeyUnavailable { .. })
    ));
    let r = bob.encrypt_message(5, b"reply".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(5, r).unwrap(), b"reply");
}

/// Killed right after the first message created the session: the session,
/// the message, the consumed prekey and the deleted handshake were one
/// transaction, so after the restart all of them are there, and the same
/// message is a duplicate. (Deaths inside that transaction are covered in
/// `core_protocol::messaging`.)
#[cfg(unix)]
#[test]
fn killed_after_the_first_message_the_session_is_complete() {
    let pb = db_path();
    let bob = open_at(&pb, 1);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let published = current_opk_id(&bob).unwrap();
    let alice = fresh_core(7);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let hs = alice
        .establish_session_initiator(5, bob.export_prekey_bundle().unwrap())
        .unwrap();
    bob.establish_session_responder(5, hs).unwrap();
    drop(bob);
    let wire = alice.encrypt_message(5, b"first".to_vec()).unwrap();
    let dir = crash_dir("", &pb);
    std::fs::write(dir.join("wire"), &wire).unwrap();
    run_ffi_child(&dir, "first");

    let bob = open_at(&pb, 1);
    assert!(bob.has_session(5).unwrap());
    assert!(!has_provisional(&bob, 5));
    assert_ne!(current_opk_id(&bob).unwrap(), published, "prekey consumed");
    let pending = bob.pending_incoming(5).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].plaintext.0, b"first");
    assert!(matches!(
        bob.receive_message(5, wire).unwrap(),
        ReceiveResult::Duplicate {
            undelivered: Some(_),
            ..
        }
    ));
    let r = bob.encrypt_message(5, b"reply".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(5, r).unwrap(), b"reply");
}

// ── Acceptance: idempotent sends and session removal through the FFI ─────────

/// After the process died holding a committed message, sending the same
/// logical message again returns those bytes instead of a new ciphertext.
#[cfg(unix)]
#[test]
fn resending_a_logical_message_after_a_crash_returns_the_same_bytes() {
    let (pa, pb) = established_pair();
    let dir = crash_dir(&pa, &pb);
    run_ffi_child(&dir, "send");
    let published = std::fs::read(dir.join("published")).unwrap();
    let alice = open_at(&pa, 2);
    match alice
        .send_message(1, b"in-flight".to_vec(), b"in flight".to_vec())
        .unwrap()
    {
        SendResult::AlreadyPending { message } => {
            assert_eq!(message.wire, published);
            assert_eq!(message.client_message_id, b"in-flight");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(alice.pending_outgoing(1).unwrap().len(), 1);
    let bob = open_at(&pb, 1);
    assert_eq!(bob.decrypt_message(1, published).unwrap(), b"in flight");
}

/// The responder refuses the initiator's handshake (its prekeys rotated
/// first). Before `remove_session` the initiator could never replace that
/// session; now it abandons what it sent, removes it and establishes a
/// working one.
#[test]
fn a_refused_handshake_can_be_replaced_after_removing_the_session() {
    let (pa, pb) = (db_path(), db_path());
    let bob = open_at(&pb, 1);
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let alice = open_at(&pa, 2);
    alice.save_identity(Identity::generate()).unwrap();
    pin_both(&alice, &bob);
    let hs = alice
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    let orphan = sent_new(
        alice
            .send_message(1, b"orphan".to_vec(), b"never read".to_vec())
            .unwrap(),
    );
    bob.establish_prekeys().unwrap();
    assert!(matches!(
        bob.establish_session_responder(1, hs),
        Err(CoreError::StaleSignedPrekey)
    ));
    let fresh = bob.export_prekey_bundle().unwrap();
    assert!(matches!(
        alice.establish_session_initiator(1, fresh.clone()),
        Err(CoreError::SessionAlreadyExists { session_id: 1 })
    ));

    assert!(matches!(
        alice.remove_session(1),
        Err(CoreError::PendingOutgoing {
            session_id: 1,
            count: 1
        })
    ));
    assert!(alice
        .abandon_outgoing(1, orphan.message_id.clone())
        .unwrap());
    alice.remove_session(1).unwrap();
    assert!(!alice.has_session(1).unwrap());
    let hs2 = alice.establish_session_initiator(1, fresh).unwrap();
    // The abandoned logical message is not encrypted again.
    assert_eq!(
        alice
            .send_message(1, b"orphan".to_vec(), b"never read".to_vec())
            .unwrap(),
        SendResult::Abandoned {
            message_id: orphan.message_id
        }
    );
    bob.establish_session_responder(1, hs2).unwrap();
    let m = alice.encrypt_message(1, b"works now".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(1, m).unwrap(), b"works now");
    let r = bob.encrypt_message(1, b"and back".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(1, r).unwrap(), b"and back");
}

/// Once a message from the peer was accepted, the peer holds the session
/// too: it is never removed, whether or not the message was acknowledged.
#[test]
fn an_established_session_is_not_removed() {
    let (pa, pb) = established_pair();
    let m = open_at(&pa, 2)
        .encrypt_message(1, b"unread".to_vec())
        .unwrap();
    let bob = open_at(&pb, 1);
    bob.decrypt_message(1, m).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            bob.remove_session(1),
            Err(CoreError::SessionEstablished { session_id: 1 })
        ));
        assert!(bob.has_session(1).unwrap());
        if let Some(m) = bob.pending_incoming(1).unwrap().pop() {
            bob.acknowledge_incoming(1, m.message_id).unwrap();
        }
    }
}

/// The initiator cannot tell a refused handshake from one whose delivery is
/// unknown. Replacing one the responder did accept forks nothing: the
/// responder keeps its session and refuses the new handshake.
#[test]
fn replacing_a_handshake_the_peer_accepted_is_refused_by_the_peer() {
    let (pa, pb) = established_pair();
    let alice = open_at(&pa, 2);
    let bob = open_at(&pb, 1);
    alice.remove_session(1).unwrap();
    let hs2 = alice
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    assert!(matches!(
        bob.establish_session_responder(1, hs2),
        Err(CoreError::SessionAlreadyExists { session_id: 1 })
    ));
    assert!(!has_provisional(&bob, 1), "nothing recorded for it either");
    let m = alice
        .encrypt_message(1, b"on the new session".to_vec())
        .unwrap();
    assert!(bob.decrypt_message(1, m).is_err());
    assert!(bob.pending_incoming(1).unwrap().is_empty());
}

#[test]
fn client_message_ids_are_bounded() {
    let (pa, _pb) = established_pair();
    let alice = open_at(&pa, 2);
    for bad in [vec![], vec![1u8; 65]] {
        assert!(matches!(
            alice.send_message(1, bad, b"x".to_vec()),
            Err(CoreError::InvalidClientMessageId)
        ));
    }
}
