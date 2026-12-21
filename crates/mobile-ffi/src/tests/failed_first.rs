//! N2 (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 6; `failed_first.rs`):
//! first messages that fail to authenticate are counted per contact and per
//! prekey pair; at the bound nothing more is decapsulated for that contact
//! under that pair, and the next maintenance rotates the pair early, at
//! most once per period.

use super::net_harness::*;
use super::*;
use crate::failed_first::{failed_first_key, EARLY_ROTATION_KEY, FAILED_FIRST_BOUND};
use crate::responder::decapsulations;
use crate::network::chat::ChatSessionState;
use crate::network::wire::Envelope;
use crate::network::NetworkMessenger;

const P: u64 = SIGNED_PREKEY_PERIOD_SECS;
const T0: u64 = 1_800_000_000;

/// A "first message" anyone can make: a header with a random ratchet key
/// and message number 0, and random ciphertext.
fn forged_first() -> Vec<u8> {
    let mut wire = vec![0u8; 40 + FORGED_BODY];
    OsRng.fill_bytes(&mut wire);
    wire[32..40].fill(0);
    wire
}

/// The counts `core` holds for `peer`, read from the record's bytes
/// (version, number of counts, then the pair and the count of each), in
/// the order of the pairs' ids. Empty without a record.
fn counts(core: &ArciumCore, peer: &[u8]) -> Vec<([u8; 8], u32)> {
    let peer: [u8; 32] = peer.try_into().unwrap();
    let b = match core.store.lock().unwrap().get(&failed_first_key(&peer)) {
        Ok(b) => b,
        Err(core_storage::StorageError::NotFound) => return Vec::new(),
        Err(e) => panic!("{e}"),
    };
    assert_eq!(b[0], 1, "version");
    assert_eq!(b.len(), 2 + 12 * usize::from(b[1]));
    let mut out: Vec<_> = b[2..]
        .chunks(12)
        .map(|e| (e[..8].try_into().unwrap(), u32::from_be_bytes(e[8..].try_into().unwrap())))
        .collect();
    out.sort();
    out
}

fn record_of(core: &ArciumCore) -> PrekeyRecord {
    unpack_prekeys(&read_record(core)).unwrap()
}

fn early_rotation(core: &ArciumCore) -> Option<u64> {
    core.store
        .lock()
        .unwrap()
        .get(EARLY_ROTATION_KEY)
        .ok()
        .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
}

/// `who`, pinned by `bob` and pinning him, with a handshake built from
/// `bob`'s current bundle recorded at `bob` under `handle`.
fn recorded(bob: &ArciumCore, who: &ArciumCore, handle: u64) -> Vec<u8> {
    pin_both(who, bob);
    let hs = who
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    bob.establish_session_responder(handle, hs.clone()).unwrap();
    hs
}

/// Bob receives `n` forged first messages under the handshake recorded
/// under `handle`; each fails to authenticate.
fn fail_first(bob: &ArciumCore, handle: u64, n: u32) {
    for i in 0..n {
        assert!(
            matches!(bob.receive_message(handle, forged_first()), Err(CoreError::Crypto { .. })),
            "failure {i}"
        );
    }
}

#[test]
fn failed_first_messages_wear_a_pair_out_for_their_contact() {
    let (bob, _) = peer_with_prekeys(60);
    let alice = fresh_core(61);
    alice.save_identity(Identity::generate()).unwrap();
    let hs = recorded(&bob, &alice, 7);
    let pair = record_of(&bob).current.id();
    let alice_pk = alice.our_identity_pk().unwrap();

    fail_first(&bob, 7, FAILED_FIRST_BOUND - 1);
    assert_eq!(counts(&bob, &alice_pk), [(pair, FAILED_FIRST_BOUND - 1)]);
    fail_first(&bob, 7, 1);
    assert_eq!(counts(&bob, &alice_pk), [(pair, FAILED_FIRST_BOUND)]);

    // Worn out: no more decapsulation for Alice under this pair.
    let record = read_record(&bob);
    for _ in 0..3 {
        assert!(matches!(
            bob.receive_message(7, forged_first()),
            Err(CoreError::StaleSignedPrekey)
        ));
    }
    assert_eq!(counts(&bob, &alice_pk), [(pair, FAILED_FIRST_BOUND)], "not counted: not tried");
    let first = alice.encrypt_message(1, b"genuine".to_vec()).unwrap();
    assert!(matches!(bob.receive_message(7, first), Err(CoreError::StaleSignedPrekey)));
    assert!(!bob.has_session(7).unwrap());
    assert!(matches!(
        bob.establish_session_responder(8, hs),
        Err(CoreError::StaleSignedPrekey)
    ));
    assert_eq!(read_record(&bob), record, "nothing consumed or rotated yet");
}

/// The next maintenance replaces a worn pair at once, keeping no previous
/// pair, and records when; a pair worn out again within a period is not
/// replaced (and stays refused to the contact that wore it), and is once
/// the period has passed.
#[test]
fn the_next_maintenance_rotates_a_worn_pair_early_at_most_once_a_period() {
    let (bob, _) = peer_with_prekeys(62);
    let alice = fresh_core(63);
    alice.save_identity(Identity::generate()).unwrap();
    recorded(&bob, &alice, 7);
    assert!(!bob.maintain_prekeys(T0).unwrap(), "control: nothing due");
    fail_first(&bob, 7, FAILED_FIRST_BOUND);

    let before = record_of(&bob);
    assert!(bob.maintain_prekeys(T0).unwrap());
    let after = record_of(&bob);
    assert_ne!(after.current.id(), before.current.id(), "rotated early");
    assert!(after.prev.is_none(), "the worn pair is not kept");
    assert_eq!(after.published_at, PUBLISHED_NOT_YET);
    assert_eq!(after.opk_id(), before.opk_id());
    assert_eq!(early_rotation(&bob), Some(T0));
    assert!(!bob.maintain_prekeys(T0).unwrap(), "done");

    // Alice starts again from the new bundle; her count, for a pair that is
    // gone, stops nothing.
    alice.remove_session(1).unwrap();
    let hs = alice
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    bob.establish_session_responder(7, hs).unwrap();
    let first = alice.encrypt_message(1, b"after the rotation".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(7, first).unwrap(), b"after the rotation");
    // (E): Alice's first message consumed the one-time prekey.
    assert!(bob.maintain_prekeys(T0).unwrap());

    // Dave wears out the new pair within the period.
    let dave = fresh_core(64);
    dave.save_identity(Identity::generate()).unwrap();
    let hs = recorded(&bob, &dave, 9);
    fail_first(&bob, 9, FAILED_FIRST_BOUND);
    let worn = read_record(&bob);
    for now in [T0 + 1, T0 + P - 1, T0 - (P - 1)] {
        assert!(!bob.maintain_prekeys(now).unwrap(), "limited at {now}");
    }
    assert_eq!(read_record(&bob), worn);
    assert!(matches!(
        bob.establish_session_responder(10, hs),
        Err(CoreError::StaleSignedPrekey)
    ));
    assert!(bob.maintain_prekeys(T0 + P).unwrap(), "a period on");
    assert_ne!(record_of(&bob).current.id(), unpack_prekeys(&worn).unwrap().current.id());
    assert_eq!(early_rotation(&bob), Some(T0 + P));
}

/// A count is per contact: Carol's failures stop nothing for Alice under
/// the same pair. Checks beside an own session are counted too, and stop at
/// the bound. A contact's count goes with the contact.
#[test]
fn counts_are_per_contact_count_beside_a_session_and_go_with_the_contact() {
    let (bob, _) = peer_with_prekeys(65);
    let carol = fresh_core(66);
    carol.save_identity(Identity::generate()).unwrap();
    recorded(&bob, &carol, 9);
    fail_first(&bob, 9, FAILED_FIRST_BOUND);
    let alice = fresh_core(67);
    alice.save_identity(Identity::generate()).unwrap();
    recorded(&bob, &alice, 7);
    let first = alice.encrypt_message(1, b"alice".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(7, first).unwrap(), b"alice", "Alice is not stopped");

    // Beside Dave's own unconfirmed session with Erin: Erin's handshake,
    // and messages that do not authenticate under it.
    let (dave, dave_bundle) = peer_with_prekeys(68);
    let (erin, erin_bundle) = peer_with_prekeys(69);
    pin_both(&dave, &erin);
    dave.establish_session_initiator(1, erin_bundle).unwrap();
    let erin_hs = erin.establish_session_initiator(1, dave_bundle).unwrap();
    dave.record_handshake_beside(1, &erin_hs).unwrap();
    let erin_pk = erin.our_identity_pk().unwrap();
    for _ in 0..FAILED_FIRST_BOUND {
        assert!(!dave.beside_authenticates(1, &erin_pk, &forged_first()).unwrap());
    }
    let pair = record_of(&dave).current.id();
    assert_eq!(counts(&dave, &erin_pk), [(pair, FAILED_FIRST_BOUND)]);
    let genuine = erin.encrypt_message(1, b"erin".to_vec()).unwrap();
    assert!(!dave.beside_authenticates(1, &erin_pk, &genuine).unwrap(), "worn out: not tried");
    assert_eq!(counts(&dave, &erin_pk), [(pair, FAILED_FIRST_BOUND)]);
    assert!(matches!(
        dave.record_handshake_beside(1, &erin_hs),
        Err(CoreError::StaleSignedPrekey)
    ));

    // Deleting Carol deletes her count.
    let carol_pk = carol.our_identity_pk().unwrap();
    assert!(!counts(&bob, &carol_pk).is_empty());
    let net = NetworkMessenger::new(bob.clone(), "127.0.0.1:9".into(), 0, 2000);
    net.delete_contact(carol_pk.to_vec()).unwrap();
    assert!(counts(&bob, &carol_pk).is_empty());
}

/// The current and the previous pair can both be answered at once (after a
/// scheduled rotation, while the one-time prekey is unchanged). Failures
/// alternating between a handshake under each are counted apart, so each
/// pair is worn out at the bound and nothing more is decapsulated under
/// either; the early rotation then replaces both, and the next failure
/// drops the counts of the pairs no longer held.
#[test]
fn failures_alternating_between_the_current_and_the_previous_pair_reach_the_bound() {
    let (bob, _) = peer_with_prekeys(70);
    let alice = fresh_core(71);
    alice.save_identity(Identity::generate()).unwrap();
    recorded(&bob, &alice, 7);
    let old = record_of(&bob).current.id();
    bob.note_prekeys_published(&old, T0).unwrap();
    assert!(bob.maintain_prekeys(T0 + P).unwrap(), "the scheduled rotation");
    let record = record_of(&bob);
    let new = record.current.id();
    assert_eq!(record.prev.as_ref().map(PrekeyPair::id), Some(old), "the old pair is kept");
    alice.remove_session(1).unwrap();
    let hs = alice
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    bob.establish_session_responder(8, hs).unwrap();

    // Handle 7 holds a handshake under the previous pair, 8 one under the
    // current pair.
    for _ in 0..FAILED_FIRST_BOUND {
        fail_first(&bob, 7, 1);
        fail_first(&bob, 8, 1);
    }
    let mut both = vec![(old, FAILED_FIRST_BOUND), (new, FAILED_FIRST_BOUND)];
    both.sort();
    assert_eq!(counts(&bob, &alice.our_identity_pk().unwrap()), both);
    for handle in [7, 8] {
        assert!(matches!(
            bob.receive_message(handle, forged_first()),
            Err(CoreError::StaleSignedPrekey)
        ));
    }

    assert!(bob.maintain_prekeys(T0 + P).unwrap(), "rotated early");
    let after = record_of(&bob);
    assert!(after.prev.is_none());
    alice.remove_session(1).unwrap();
    let hs = alice
        .establish_session_initiator(1, bob.export_prekey_bundle().unwrap())
        .unwrap();
    bob.establish_session_responder(8, hs).unwrap();
    fail_first(&bob, 8, 1);
    assert_eq!(counts(&bob, &alice.our_identity_pk().unwrap()), [(after.current.id(), 1)]);
}

/// Over the relay: whoever can write to Bob's mailbox makes first messages
/// "from" Alice under her recorded handshake. Bob decapsulates at most the
/// bound of them, rotates his pair early at his next round, and Alice,
/// refused, starts again from the new bundle and gets through. Forging
/// again within the period wears the new pair out for Alice, which the
/// limit then keeps: no second early rotation.
#[test]
fn a_mailbox_writer_forging_first_messages_gets_one_early_rotation_per_period() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    bob.net.set_now(Some(T0));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    let served = |d: &Device| {
        let b = relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2))
            .unwrap()
            .get_bundle(d.pk.as_slice().try_into().unwrap())
            .unwrap()
            .unwrap();
        let b = unpack_prekey_bundle(&b).unwrap().bundle;
        prekey_id_for(WIRE_VERSION, &b.signed_prekey_pk, &b.pq_prekey_pk)
    };
    let first_pair = served(&bob);
    alice.net.start_session(bob.pk.clone()).unwrap();
    let hs = alice
        .core
        .initiator_handshake(local_session_handle(bob.pk.clone()).unwrap())
        .unwrap()
        .unwrap();
    let sender: [u8; 32] = alice.pk.as_slice().try_into().unwrap();
    let forge = |n: u32| {
        inject(&addr, &bob, Envelope::Handshake { sender, handshake: hs.clone() }.encode());
        for _ in 0..n {
            inject(&addr, &bob, Envelope::Message { sender, wire: forged_first() }.encode());
        }
    };
    forge(2 * FAILED_FIRST_BOUND);
    bob.net.sync();
    assert_eq!(counts(&bob.core, &alice.pk), [(first_pair, FAILED_FIRST_BOUND)]);
    assert!(relay.stored(&key_of(&bob)).is_empty(), "every forgery was read and deleted");

    bob.net.sync();
    assert_ne!(served(&bob), first_pair, "the next round rotated early and published");
    assert_eq!(early_rotation(&bob.core), Some(T0));

    // Alice's handshake names the worn pair: refused (stale), and she
    // starts again from the current bundle.
    for _ in 0..4 {
        alice.net.sync();
        bob.net.sync();
    }
    assert_eq!(
        bob.net.conversation(alice.pk.clone()).unwrap().session,
        ChatSessionState::Established
    );

    // Within the period: the new pair is not rotated again, however many
    // first messages fail. (Two more rounds first: Alice's first message
    // consumed the one-time prekey, which rotates the pair once more ((E)),
    // not early.)
    bob.net.sync();
    bob.net.sync();
    let second_pair = served(&bob);
    let carol = Device::new(&addr, 3);
    carol.knows(&bob);
    bob.knows(&carol);
    carol.net.start_session(bob.pk.clone()).unwrap();
    let carol_hs = carol
        .core
        .initiator_handshake(local_session_handle(bob.pk.clone()).unwrap())
        .unwrap()
        .unwrap();
    let carol_pk: [u8; 32] = carol.pk.as_slice().try_into().unwrap();
    inject(&addr, &bob, Envelope::Handshake { sender: carol_pk, handshake: carol_hs }.encode());
    for _ in 0..2 * FAILED_FIRST_BOUND {
        inject(&addr, &bob, Envelope::Message { sender: carol_pk, wire: forged_first() }.encode());
    }
    bob.net.set_now(Some(T0 + 3600));
    bob.net.sync();
    bob.net.sync();
    assert_eq!(served(&bob), second_pair, "limited to one early rotation per period");
    assert_eq!(early_rotation(&bob.core), Some(T0));
    relay.stop();
}

/// Both devices start a session at once: each records the other's
/// handshake beside its own unconfirmed session, and the other's first
/// message authenticates there, which records the conflict. From then on
/// nothing more is decapsulated beside that session: neither for the
/// contact's retransmissions of its first message, nor for copies of it
/// anyone stores. (Before, each one was decapsulated and authenticated
/// again, and none of them was counted.)
#[test]
fn once_a_conflict_is_recorded_nothing_more_is_decapsulated_beside_our_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    alice.net.publish_prekeys().unwrap();
    bob.net.publish_prekeys().unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    bob.net.start_session(alice.pk.clone()).unwrap();
    alice.net.sync();
    let copies = stored_messages(&relay, &bob);
    assert_eq!(copies.len(), 1, "Alice's first message");
    let bob_syncs = || {
        let before = decapsulations::count();
        bob.net.sync();
        decapsulations::count() - before
    };
    assert_eq!(bob_syncs(), 1, "checked once beside Bob's session");
    assert!(matches!(
        bob.net.conversation(alice.pk.clone()).unwrap().session,
        ChatSessionState::Conflict { .. }
    ));

    let sender = key_of(&alice);
    for _ in 0..3 {
        for _ in 0..FAILED_FIRST_BOUND {
            inject(&addr, &bob, Envelope::Message { sender, wire: copies[0].clone() }.encode());
        }
        alice.net.sync(); // retransmits it as well
        assert_eq!(bob_syncs(), 0, "the conflict is known: nothing is decapsulated");
    }
    assert!(relay.stored(&key_of(&bob)).is_empty(), "every copy was read and deleted");
    assert!(matches!(
        bob.net.conversation(alice.pk.clone()).unwrap().session,
        ChatSessionState::Conflict { .. }
    ));
    relay.stop();
}

/// Beside an established session (the restart path, option B): a
/// handshake "from" the contact that anyone can make from Bob's bundle,
/// and first messages under it that do not authenticate. Each check
/// decapsulates and is counted, until the bound; the session stays, and
/// the conversation goes on.
#[test]
fn failed_checks_beside_an_established_session_are_counted_up_to_the_bound() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.chat_send(bob.pk.clone(), b"hello".to_vec(), "hello".into()).unwrap();
    for _ in 0..3 {
        for d in [&alice, &bob] {
            assert!(d.net.sync_conversations().errors.is_empty());
        }
    }
    assert_eq!(bob.net.conversation(alice.pk.clone()).unwrap().session, ChatSessionState::Established);

    let bundle = relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2))
        .unwrap()
        .get_bundle(key_of(&bob))
        .unwrap()
        .unwrap();
    let sender = key_of(&alice);
    let forged = super::handshake_from_public(&sender, &bundle);
    inject(&addr, &bob, Envelope::Handshake { sender, handshake: forged }.encode());
    // Messages that cannot be a session's first one are not tried beside
    // it (`responder::can_be_first`).
    for n in 1..=FAILED_FIRST_BOUND {
        let mut wire = forged_first();
        wire[36..40].copy_from_slice(&n.to_be_bytes());
        inject(&addr, &bob, Envelope::Message { sender, wire }.encode());
    }
    let before = decapsulations::count();
    bob.net.sync();
    assert_eq!(decapsulations::count() - before, 0, "not tried");
    assert!(counts(&bob.core, &alice.pk).is_empty());

    for _ in 0..2 * FAILED_FIRST_BOUND {
        inject(&addr, &bob, Envelope::Message { sender, wire: forged_first() }.encode());
    }
    let pair = record_of(&bob.core).current.id();
    let before = decapsulations::count();
    bob.net.sync();
    assert_eq!(decapsulations::count() - before, u64::from(FAILED_FIRST_BOUND));
    assert_eq!(counts(&bob.core, &alice.pk), [(pair, FAILED_FIRST_BOUND)]);
    assert!(relay.stored(&key_of(&bob)).is_empty(), "every forgery was read and deleted");

    assert_eq!(bob.net.conversation(alice.pk.clone()).unwrap().session, ChatSessionState::Established);
    alice.net.chat_send(bob.pk.clone(), b"again".to_vec(), "still the session".into()).unwrap();
    alice.net.sync_conversations();
    bob.net.sync_conversations();
    assert!(bob
        .net
        .chat_entries(alice.pk.clone())
        .unwrap()
        .iter()
        .any(|e| !e.outgoing && e.text.0.starts_with("still the session")));
    relay.stop();
}

/// After this device's session with a contact is gone (as the switch to
/// version 2 retires every one), the relay still holds messages of it, and
/// the contact's handshake and first message of a new session come after
/// them, in one mailbox listing. Only a message that can be the first one
/// of a session is tried as one (`responder::can_be_first`): the old ones
/// wait, nothing is worn out, and the first message makes the session.
/// (Before, each old message was tried under the new handshake and
/// counted, and the eighth wore the pair out for the contact.)
#[test]
fn messages_of_an_older_session_waiting_with_a_new_start_wear_nothing_out() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.net.chat_send(bob.pk.clone(), b"hello".to_vec(), "hello".into()).unwrap();
    for _ in 0..3 {
        for d in [&alice, &bob] {
            assert!(d.net.sync_conversations().errors.is_empty());
        }
    }
    let established = |a: &Device, b: &Device| a.net.conversation(b.pk.clone()).unwrap().session;
    assert_eq!(established(&alice, &bob), ChatSessionState::Established);

    // Alice writes on; Bob fetches nothing, and then his session is gone.
    for i in 0..2 * FAILED_FIRST_BOUND {
        alice
            .net
            .chat_send(bob.pk.clone(), format!("old {i}").into_bytes(), format!("old {i}"))
            .unwrap();
    }
    alice.net.sync_conversations();
    assert_eq!(stored_messages(&relay, &bob).len(), 2 * FAILED_FIRST_BOUND as usize);
    // As the switch to version 2 retires it (`remove_session` keeps a
    // session the peer holds).
    let handle = local_session_handle(alice.pk.clone()).unwrap();
    {
        let store = bob.core.store.lock().unwrap();
        for ns in ["session:", "handle:"] {
            for key in store.list_keys_with_prefix(ns).unwrap() {
                store.delete(&key).unwrap();
            }
        }
    }
    assert!(!bob.core.has_session(handle).unwrap());
    // Alice starts again: a handshake and its first message, after them.
    alice.net.reset_session(bob.pk.clone()).unwrap();
    alice.net.sync_conversations();
    assert_eq!(stored_messages(&relay, &bob).len(), 2 * FAILED_FIRST_BOUND as usize + 1);

    let before = decapsulations::count();
    bob.net.sync();
    assert_eq!(decapsulations::count() - before, 1, "only the first message was tried");
    assert!(counts(&bob.core, &alice.pk).is_empty(), "nothing worn out");
    assert!(bob.core.has_session(handle).unwrap(), "the first message made the session");
    for _ in 0..3 {
        for d in [&alice, &bob] {
            d.net.sync_conversations();
        }
    }
    assert_eq!(established(&alice, &bob), ChatSessionState::Established);
    assert_eq!(established(&bob, &alice), ChatSessionState::Established);
    relay.stop();
}

/// Beside our own unconfirmed session, the check for a recorded conflict
/// reads the contact's chat record. One that cannot be decoded counts as no
/// conflict and is reported: the message pass goes on, and the message
/// that led to it is read and deleted like any other.
#[test]
fn an_unreadable_chat_record_does_not_end_the_message_pass() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    alice.net.publish_prekeys().unwrap();
    bob.net.start_session(alice.pk.clone()).unwrap();
    let meta = format!("chat-meta:v1/{}", alice.pk.iter().map(|b| format!("{b:02x}")).collect::<String>());
    bob.core.store.lock().unwrap().put(&meta, b"not a chat record").unwrap();
    let sender = key_of(&alice);
    inject(&addr, &bob, Envelope::Message { sender, wire: forged_first() }.encode());
    let r = bob.net.sync();
    assert!(r.errors.iter().any(|e| e.contains("reading the chat record")), "{:?}", r.errors);
    assert_eq!(r.dropped, 1, "{r:?}");
    assert!(stored_messages(&relay, &bob).is_empty(), "read and deleted");
    relay.stop();
}

/// As above, when the contact's genuine first message authenticates beside
/// our session (both started at once): the conflict cannot be recorded in
/// the unreadable chat record. That is reported, and the message pass goes
/// on: the message is read and deleted (the contact retransmits it).
#[test]
fn an_unreadable_chat_record_does_not_end_the_pass_when_a_conflict_is_found() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = (Device::new(&addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    alice.net.publish_prekeys().unwrap();
    bob.net.publish_prekeys().unwrap();
    bob.net.start_session(alice.pk.clone()).unwrap();
    alice.net.start_session(bob.pk.clone()).unwrap();
    alice.net.sync();
    assert_eq!(stored_messages(&relay, &bob).len(), 1, "Alice's first message");
    let meta = format!("chat-meta:v1/{}", alice.pk.iter().map(|b| format!("{b:02x}")).collect::<String>());
    bob.core.store.lock().unwrap().put(&meta, b"not a chat record").unwrap();
    let before = decapsulations::count();
    let r = bob.net.sync();
    assert_eq!(decapsulations::count() - before, 1, "checked beside Bob's session");
    assert!(r.errors.iter().any(|e| e.contains("recording a session conflict")), "{:?}", r.errors);
    assert!(stored_messages(&relay, &bob).is_empty(), "read and deleted");
    relay.stop();
}

fn key_of(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

/// The bound by its number: after 7 failed first messages the next one is
/// still tried, after 8 none is. The tests above count with
/// `FAILED_FIRST_BOUND` itself, not with the number.
#[test]
fn the_bound_is_eight_failed_first_messages() {
    assert_eq!(FAILED_FIRST_BOUND, 8);
    let (bob, _) = peer_with_prekeys(66);
    let alice = fresh_core(67);
    alice.save_identity(Identity::generate()).unwrap();
    recorded(&bob, &alice, 7);
    let pair = record_of(&bob).current.id();
    let alice_pk = alice.our_identity_pk().unwrap();

    fail_first(&bob, 7, 7);
    assert_eq!(counts(&bob, &alice_pk), [(pair, 7)]);
    assert!(
        matches!(bob.receive_message(7, forged_first()), Err(CoreError::Crypto { .. })),
        "after 7 failures the eighth is still tried"
    );
    assert_eq!(counts(&bob, &alice_pk), [(pair, 8)]);
    assert!(
        matches!(bob.receive_message(7, forged_first()), Err(CoreError::StaleSignedPrekey)),
        "after 8 failures nothing more is tried"
    );
    assert_eq!(counts(&bob, &alice_pk), [(pair, 8)]);
}
