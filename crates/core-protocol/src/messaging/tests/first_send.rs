//! `Messenger::create_session_with_first`: the initiator's session and its
//! first message in one transaction. The store holds what `create_session`
//! followed by `send` holds, or nothing; an unknown outcome is settled by
//! the handle record, as for `create_session`.

use super::*;

/// Alice with no session yet (an empty store), Bob with his responder
/// session, and the session Alice is to create.
fn fresh() -> (Peers, Session) {
    let p = pair();
    let mut peers = Peers {
        a: EncryptedStore::open_in_memory(KEY).unwrap(),
        b: EncryptedStore::open_in_memory(KEY).unwrap(),
        am: Messenger::new(),
        bm: Messenger::new(),
        alice_pk: p.alice_pk,
        bob_pk: p.bob_pk,
    };
    peers
        .bm
        .create_session(&mut peers.b, p.bob_pk, new_session(BOB_HANDLE, p.bob, SessionRole::Responder))
        .unwrap();
    (peers, p.alice)
}

fn initiator(session: Session) -> NewSession {
    NewSession {
        handle: ALICE_HANDLE,
        session,
        role: SessionRole::Initiator,
        initial_outbound: Some(b"handshake".to_vec()),
        extra: Vec::new(),
    }
}

/// Every record of the messaging layer, by namespace: how many, and each
/// one's length (the bytes differ: each run has its own ratchet keys).
fn layout(store: &EncryptedStore) -> Vec<(&'static str, Vec<usize>)> {
    ["session:", "handle:", "hsout:", "outbox:", "sendid:", "hsin:", "inbox:", "seen:"]
        .into_iter()
        .map(|ns| {
            let mut lens: Vec<usize> = store
                .list_keys_with_prefix(ns)
                .unwrap()
                .iter()
                .map(|k| store.get(k).unwrap().len())
                .collect();
            lens.sort();
            (ns, lens)
        })
        .collect()
}

#[test]
fn the_combined_creation_stores_what_creation_and_a_first_send_store() {
    let (mut two, session) = fresh();
    two.am.create_session(&mut two.a, two.alice_pk, initiator(session)).unwrap();
    let sent = new_message(
        two.am
            .send(&mut two.a, two.alice_pk, ALICE_HANDLE, b"open", b"OPEN")
            .unwrap(),
    );

    let (mut one, session) = fresh();
    let first = one
        .am
        .create_session_with_first(&mut one.a, one.alice_pk, initiator(session), b"open", b"OPEN")
        .unwrap();

    assert_eq!(layout(&one.a), layout(&two.a), "the same records, of the same lengths");
    assert_eq!((first.generation, first.wire.len()), (sent.generation, sent.wire.len()));
    assert_eq!(first.client_message_id, sent.client_message_id);
    let header = Header::from_bytes(&first.wire).unwrap();
    assert_eq!((header.pn, header.n), (0, 0), "the session's first message");
    assert_eq!(generation(&mut one.a, one.alice_pk, ALICE_HANDLE), 1);
    assert_eq!(one.am.pending_outgoing(&one.a, ALICE_HANDLE).unwrap(), vec![first.clone()]);
    assert_eq!(
        one.am.prior_send(&mut one.a, &one.bob_pk, b"open").unwrap(),
        Some(SendOutcome::AlreadyPending(first.clone()))
    );
    assert_eq!(
        one.am.initial_outbound(&one.a, ALICE_HANDLE).unwrap(),
        Some(b"handshake".to_vec())
    );
    // Bob reads it, and the conversation goes on both ways.
    assert_eq!(*accepted(one.bob_receives(&first.wire).unwrap()).plaintext, b"OPEN");
    let next = one.alice_sends(b"next");
    assert_eq!(Header::from_bytes(&next.wire).unwrap().n, 1);
    assert_eq!(*accepted(one.bob_receives(&next.wire).unwrap()).plaintext, b"next");
    let reply = one.bm.send(&mut one.b, one.bob_pk, BOB_HANDLE, &cid(), b"reply").map(new_message).unwrap();
    assert_eq!(*accepted(one.alice_receives(&reply.wire).unwrap()).plaintext, b"reply");
}

#[test]
fn the_combined_creation_is_refused_as_creation_is_and_writes_nothing() {
    let (mut p, session) = fresh();
    let other = pair();
    let mut ad = p.alice_pk.to_vec();
    ad.extend_from_slice(&p.bob_pk);
    p.am.create_session(
        &mut p.a,
        p.alice_pk,
        initiator(Session {
            ad,
            peer_identity_pk: p.bob_pk,
            protocol_version: SESSION_PROTOCOL_VERSION,
            ..other.alice
        }),
    )
    .unwrap();
    let before = layout(&p.a);
    assert!(matches!(
        p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(session), b"open", b"OPEN"),
        Err(MessagingError::AlreadyExists { handle: ALICE_HANDLE })
    ));
    assert_eq!(layout(&p.a), before);

    let (mut p, session) = fresh();
    assert!(matches!(
        p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(session), b"", b"OPEN"),
        Err(MessagingError::InvalidClientMessageId)
    ));
    assert!(p.a.list_keys_with_prefix("session:").unwrap().is_empty());
}

/// A commit that fails writes nothing: neither the session nor its first
/// message. Repeating the creation then succeeds.
#[test]
fn a_failed_combined_creation_writes_nothing_and_is_repeated() {
    let (mut p, session) = fresh();
    test_hooks::inject(CommitFault::NotCommitted);
    let staged = pair();
    let mut ad = p.alice_pk.to_vec();
    ad.extend_from_slice(&p.bob_pk);
    let retry = Session {
        ad,
        peer_identity_pk: p.bob_pk,
        protocol_version: SESSION_PROTOCOL_VERSION,
        ..staged.alice
    };
    assert!(matches!(
        p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(session), b"open", b"OPEN"),
        Err(MessagingError::NotCommitted(_))
    ));
    assert!(layout(&p.a).iter().all(|(_, lens)| lens.is_empty()), "nothing written");
    assert_eq!(p.am.peer_of(&p.a, ALICE_HANDLE).unwrap(), None);
    assert_eq!(p.am.prior_send(&mut p.a, &p.bob_pk, b"open").unwrap(), None);
    p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(retry), b"open", b"OPEN")
        .unwrap();
    assert_eq!(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap().len(), 1);
}

/// An unknown outcome leaves the handle unresolved; `recover` reads the
/// handle record: the one transaction either stored the session at
/// generation 1 with its first message, or nothing.
#[test]
fn an_unknown_outcome_of_the_combined_creation_is_settled_by_the_handle_record() {
    for fault in [CommitFault::UnknownStored, CommitFault::UnknownLost] {
        let (mut p, session) = fresh();
        test_hooks::inject(fault);
        assert!(matches!(
            p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(session), b"open", b"OPEN"),
            Err(MessagingError::OutcomeUnknown {
                attempted_generation: 1,
                ..
            })
        ));
        assert!(matches!(
            p.am.send(&mut p.a, p.alice_pk, ALICE_HANDLE, &cid(), b"next"),
            Err(MessagingError::Unresolved {
                attempted_generation: 1
            })
        ));
        let rec = p.am.recover(&mut p.a, p.alice_pk, ALICE_HANDLE).unwrap().unwrap();
        match fault {
            CommitFault::UnknownStored => {
                assert_eq!(
                    (rec.attempted_generation, rec.stored_generation, rec.artifact_committed),
                    (1, 1, true)
                );
                let pending = p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap();
                assert_eq!(pending.len(), 1, "the first message, with the session");
                assert_eq!(*accepted(p.bob_receives(&pending[0].wire).unwrap()).plaintext, b"OPEN");
            }
            _ => {
                assert_eq!((rec.stored_generation, rec.artifact_committed), (0, false));
                assert!(layout(&p.a).iter().all(|(_, lens)| lens.is_empty()), "nothing stored");
            }
        }
        assert_eq!(p.am.recover(&mut p.a, p.alice_pk, ALICE_HANDLE).unwrap(), None);
    }
}

/// A client id of the maximum length is taken; one byte more is refused
/// before anything is staged, as `send` refuses it. Found by mutation
/// testing: only an empty client id was tried here, so a check that also
/// refused the maximum length, or let a longer id through, passed every
/// test.
#[test]
fn the_combined_creation_takes_a_client_id_up_to_the_maximum_length() {
    let (mut p, session) = fresh();
    let too_long = [7u8; MAX_CLIENT_MESSAGE_ID_LEN + 1];
    assert!(matches!(
        p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(session), &too_long, b"OPEN"),
        Err(MessagingError::InvalidClientMessageId)
    ));
    assert!(layout(&p.a).iter().all(|(_, lens)| lens.is_empty()), "nothing written");

    let (mut p, session) = fresh();
    let longest = [7u8; MAX_CLIENT_MESSAGE_ID_LEN];
    let first = p
        .am
        .create_session_with_first(&mut p.a, p.alice_pk, initiator(session), &longest, b"OPEN")
        .unwrap();
    assert_eq!(first.client_message_id, longest);
}

/// A session that cannot be stored is refused as invalid, with nothing
/// written. Found by mutation testing: no test gave the combined creation
/// an invalid session, so reporting one as an inconsistent store passed
/// every test.
#[test]
fn the_combined_creation_of_an_invalid_session_is_refused_as_invalid() {
    let (mut p, mut session) = fresh();
    session.protocol_version = SESSION_PROTOCOL_VERSION + 1;
    assert!(matches!(
        p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(session), b"open", b"OPEN"),
        Err(MessagingError::InvalidSession(
            SessionCheckpointError::UnsupportedProtocolVersion(_)
        ))
    ));
    assert!(layout(&p.a).iter().all(|(_, lens)| lens.is_empty()), "nothing written");
}

/// A refused combined creation names the record that was already there:
/// a record of `new.extra` by its index there; a stored initial outbound
/// handshake, or a send-id record already stored under the client id, as
/// an inconsistent store (send-id records outlive sessions, so a reused
/// client id meets one; see `create_session_with_first`). Nothing is
/// written. Found by mutation testing: only a taken session was tried
/// here, so changes to how these conflicts are told apart passed every
/// test. Not tried: the first message's outbox record (side index
/// `records`), whose key comes from the message id of the wire this call
/// encrypts; so `index >= records` changed to `index > records` still
/// passes.
#[test]
fn a_refused_combined_creation_names_the_record_that_was_there() {
    // `new.extra` of one record and of two, the conflict at each position.
    for (len, at) in [(1, 0), (2, 0), (2, 1)] {
        let (mut p, session) = fresh();
        p.a.put("extra:taken", b"stored").unwrap();
        let mut new = initiator(session);
        new.extra = (1..len)
            .map(|i| SideWrite::insert(format!("extra:free{i}"), Zeroizing::new(b"new".to_vec())).unwrap())
            .collect();
        new.extra.insert(at, SideWrite::require_absent("extra:taken".into()).unwrap());
        let before = layout(&p.a);
        assert!(
            matches!(
                p.am.create_session_with_first(&mut p.a, p.alice_pk, new, b"open", b"OPEN"),
                Err(MessagingError::ExtraConflict {
                    index,
                    conflict: Conflict::RecordExists
                }) if index == at
            ),
            "the conflict is reported at extra index {at} of {len}"
        );
        assert_eq!(layout(&p.a), before, "nothing written");
        assert!(p.a.list_keys_with_prefix("extra:free").unwrap().is_empty(), "nothing written");
    }

    // The initial outbound handshake record, then the first message's
    // send-id record.
    for (handshake, reason) in [
        (true, "initial outbound record exists without a session"),
        (false, "a record of the first message exists without a session"),
    ] {
        let (mut p, session) = fresh();
        let key = if handshake {
            handshake_key(&p.bob_pk)
        } else {
            sendid_key(&p.bob_pk, b"open")
        };
        p.a.put(&key, b"left behind").unwrap();
        let before = layout(&p.a);
        assert!(
            matches!(
                p.am.create_session_with_first(&mut p.a, p.alice_pk, initiator(session), b"open", b"OPEN"),
                Err(MessagingError::InconsistentStore(r)) if r == reason
            ),
            "{reason}"
        );
        assert_eq!(layout(&p.a), before, "nothing written");
    }
}
