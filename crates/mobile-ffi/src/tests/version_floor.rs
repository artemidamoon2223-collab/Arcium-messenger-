//! The per-contact version floor and the hold before confirmation
//! (docs/PQ-VERSION-FLOOR-DESIGN.md; the tests of its section 8).
//!
//! This build knows version 3 only, so nothing here changes what a user of
//! it sees. The two-version rules are tested on a made-up configuration
//! (design section 9; `docs/PQ-REKEY-V3-DESIGN.md` section 10): a core set
//! to act as a build of other versions (`set_versions_for_test`) while its
//! parsing and key derivation stay version 3. So version 3 is the only
//! version that ever makes a session here, and a "version-4 build" is one
//! that counts version 3 as one below its own. A session's version is read
//! from its record, so the hold and the raises see the real 3.

use super::net_harness::*;
use super::*;
use crate::network::chat::{switch_seen_key, ChatEntryState as S, ChatSessionState, NOTE_PEER_BELOW_FLOOR};
use crate::network::wire::{client_id, padded_handshake_body, Envelope};
use crate::version_floor::{hooks, version_floor_key, StoredFloor, Versions};
use crate::RefusalReason;

/// A version-3 build that could still start at version 2: a start or an
/// accept at version 3 is above its lowest version, so it raises the floor.
const V3_FROM_2: Versions = Versions { own: 3, min: 2 };
/// A version-4 build that still starts at version 3: version 3 is one below
/// its own, so a session it starts at 3 is held; no start at 3 raises.
const V4: Versions = Versions { own: 4, min: 3 };
/// A version-4 build that could start at version 2: a start at 3 is held
/// and raises the floor.
const V4_FROM_2: Versions = Versions { own: 4, min: 2 };

/// The chat flags the switch-wait sighting needs (`network::chat`).
const FLAG_ACCEPT_ONLY: u8 = 4;
const FLAG_SWITCH_WAIT: u8 = 128;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

fn handle(with: &Device) -> u64 {
    local_session_handle(with.pk.clone()).unwrap()
}

/// `d`'s floor record for `of`, as stored.
fn floor(d: &Device, of: &Device) -> Option<Vec<u8>> {
    match d.core.store.lock().unwrap().get(&version_floor_key(&key(of))) {
        Ok(bytes) => Some(bytes),
        Err(core_storage::StorageError::NotFound) => None,
        Err(e) => panic!("{e}"),
    }
}

fn put_floor(d: &Device, of: &Device, bytes: &[u8]) {
    d.core.store.lock().unwrap().put(&version_floor_key(&key(of)), bytes).unwrap();
}

/// Alice and Bob, contacts of each other; Bob's bundle is on the relay.
fn met(addr: &str) -> (Device, Device) {
    let (alice, bob) = (Device::new(addr, 1), Device::new(addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    (alice, bob)
}

fn note(d: &Device, with: &Device) -> String {
    d.net.conversation(with.pk.clone()).unwrap().note
}

fn entry_state(d: &Device, with: &Device) -> S {
    d.net.chat_entries(with.pk.clone()).unwrap()[0].state
}

fn session(d: &Device, with: &Device) -> ChatSessionState {
    d.net.conversation(with.pk.clone()).unwrap().session
}

/// The ids of `d`'s pending messages to `with` other than the OPEN, held
/// or not (the exported `pending_outgoing` leaves out what a held session
/// may not send yet).
fn pending_texts(d: &Device, with: &Device) -> Vec<[u8; 32]> {
    d.core
        .pending_outgoing_all(handle(with))
        .unwrap()
        .into_iter()
        .filter(|m| m.client_message_id.first() != Some(&client_id::OPEN))
        .map(|m| m.message_id.as_slice().try_into().unwrap())
        .collect()
}

/// Whether `d` ever handed one of `ids` to the relay in this process.
fn any_sent(d: &Device, ids: &[[u8; 32]]) -> bool {
    let sent = d.net.sent_keys();
    ids.iter().any(|id| sent.contains(id))
}

/// The reasons of the refusals waiting on the relay for `to`, as `to`
/// reads them: each must open as a refusal by `from` whose tag checks
/// (`HandshakeRefusal::open`), so a refusal of another reason, or one `to`
/// would drop, does not pass for a refusal with reason 4.
fn refusal_reasons(relay: &relay::server::RelayHandle, to: &Device, from: &Device) -> Vec<RefusalReason> {
    relay
        .stored(&key(to))
        .into_iter()
        .filter_map(|(_, e)| match Envelope::decode(&e) {
            Some(Envelope::Refusal { refusal, .. }) => Some(
                to.core
                    .open_handshake_refusal(&refusal, &key(from))
                    .unwrap()
                    .expect("a refusal whose tag checks")
                    .reason,
            ),
            _ => None,
        })
        .collect()
}

/// The error a round reports for a handshake, or a first message under
/// one, of version 3 when the contact's floor is 4.
fn below() -> String {
    CoreError::BelowVersionFloor { version: 3, floor: 4 }.to_string()
}

/// Removes the message envelopes from `of`'s mailbox and returns them, so
/// that `of` first sees only what else waits there (a handshake).
fn hold_back_messages(relay: &relay::server::RelayHandle, addr: &str, of: &Device) -> Vec<Vec<u8>> {
    let (seqs, held): (Vec<u64>, Vec<Vec<u8>>) = relay
        .stored(&key(of))
        .into_iter()
        .filter(|(_, e)| matches!(Envelope::decode(e), Some(Envelope::Message { .. })))
        .unzip();
    relay::client::Connection::connect(addr, std::time::Duration::from_secs(2))
        .unwrap()
        .delete(key(of), seqs)
        .unwrap();
    held
}

fn handshakes_for(relay: &relay::server::RelayHandle, to: &Device) -> usize {
    relay
        .stored(&key(to))
        .into_iter()
        .filter(|(_, e)| matches!(Envelope::decode(e), Some(Envelope::Handshake { .. })))
        .count()
}

/// A start at a version below the contact's stored floor is refused: no
/// session, nothing sent, the text stays queued, and the note does not
/// tell the user to update their own app (design section 4).
#[test]
fn a_start_below_the_stored_floor_is_refused_and_the_text_stays_queued() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V4);
    put_floor(&alice, &bob, &[4]);

    assert!(matches!(
        alice.net.start_session(bob.pk.clone()),
        Err(CoreError::BelowVersionFloor { version: 3, floor: 4 })
    ));
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "below the floor".into())
        .unwrap();
    alice.net.sync_conversations();
    assert!(!alice.core.has_session(handle(&bob)).unwrap());
    assert_eq!(entry_state(&alice, &bob), S::Queued);
    assert_eq!(note(&alice, &bob), NOTE_PEER_BELOW_FLOOR);
    assert!(!note(&alice, &bob).contains("update this app"));
    assert!(relay.stored(&key(&bob)).is_empty(), "nothing was sent");
    assert_eq!(floor(&alice, &bob), Some(vec![4]), "the floor is kept");
    relay.stop();
}

/// A start from a bundle above the effective floor raises it in the
/// transaction that stores the session: a commit that fails leaves neither
/// (design section 3.1). Both start paths raise it.
#[test]
fn a_start_raises_the_floor_with_the_session_and_only_with_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V3_FROM_2);
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "raise".into())
        .unwrap();
    crate::initiator_hooks::fail_next_commit();
    let r = alice.net.sync_conversations();
    assert!(!r.errors.is_empty(), "the failed start is reported");
    assert!(!alice.core.has_session(handle(&bob)).unwrap());
    assert_eq!(floor(&alice, &bob), None, "no raise without the session");

    alice.net.sync_conversations();
    assert!(alice.core.has_session(handle(&bob)).unwrap());
    assert_eq!(floor(&alice, &bob), Some(vec![3]));

    // The exported path, without an OPEN.
    let carol = Device::new(&addr, 3);
    carol.knows(&bob);
    carol.core.set_versions_for_test(V3_FROM_2);
    let bundle = bob.core.export_prekey_bundle().unwrap();
    carol.core.establish_session_initiator(handle(&bob), bundle).unwrap();
    assert_eq!(floor(&carol, &bob), Some(vec![3]));

    // This build: version 3 is its lowest, so nothing is ever written.
    let dave = Device::new(&addr, 4);
    dave.knows(&bob);
    dave.net.start_session(bob.pk.clone()).unwrap();
    assert_eq!(floor(&dave, &bob), None);
    relay.stop();
}

/// The exported `establish_session_initiator` makes a session the hold
/// cannot work on, so it refuses a bundle below the build's own version;
/// `start_session` accepts the same bundle within the floor, and holds the
/// session (design section 5).
#[test]
fn only_start_session_starts_below_the_own_version() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V4);
    let bundle = bob.core.export_prekey_bundle().unwrap();
    assert!(matches!(
        alice.core.establish_session_initiator(handle(&bob), bundle),
        Err(CoreError::UnsupportedProtocolVersion { version: 3, .. })
    ));
    assert!(!alice.core.has_session(handle(&bob)).unwrap());

    alice.net.start_session(bob.pk.clone()).unwrap();
    assert!(alice.core.has_session(handle(&bob)).unwrap());
    assert_eq!(floor(&alice, &bob), None, "2 is this build's lowest: no raise");
    relay.stop();
}

/// A raise loses to another process on the same store that changed the
/// record after it was read: the whole transaction fails, nothing is
/// lowered, and the next attempt reads the new value (design section 3.1).
/// The same on the accepting side, where the message is kept and accepted
/// at the next round.
#[test]
fn a_raise_loses_to_a_second_process_that_changed_the_record() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V4_FROM_2);
    let other = ArciumCore::new(alice.path.clone(), key32(alice.byte)).unwrap();
    let floor_key = version_floor_key(&key(&bob));
    hooks::set_before_raise(move || other.store.lock().unwrap().put(&floor_key, &[4]).unwrap());
    assert!(matches!(
        alice.net.start_session(bob.pk.clone()),
        Err(CoreError::Storage { .. })
    ));
    assert!(!alice.core.has_session(handle(&bob)).unwrap());
    assert_eq!(floor(&alice, &bob), Some(vec![4]), "not overwritten, not lowered");
    assert!(matches!(
        alice.net.start_session(bob.pk.clone()),
        Err(CoreError::BelowVersionFloor { version: 3, floor: 4 })
    ));

    // Accepting: Carol starts, Bob (a build that raises on accept) loses
    // the raise once, keeps the message, and accepts it next round.
    let carol = Device::new(&addr, 3);
    carol.knows(&bob);
    bob.knows(&carol);
    bob.core.set_versions_for_test(V3_FROM_2);
    carol.net.start_session(bob.pk.clone()).unwrap();
    carol.sync();
    let other = ArciumCore::new(bob.path.clone(), key32(bob.byte)).unwrap();
    let floor_key = version_floor_key(&key(&carol));
    hooks::set_before_raise(move || other.store.lock().unwrap().put(&floor_key, &[3]).unwrap());
    let r = bob.sync();
    assert!(!r.errors.is_empty(), "the lost raise is reported");
    assert!(!bob.core.has_session(handle(&carol)).unwrap());
    assert_eq!(floor(&bob, &carol), Some(vec![3]));
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(bob.core.has_session(handle(&carol)).unwrap());
    assert_eq!(floor(&bob, &carol), Some(vec![3]));
    relay.stop();
}

/// A record that cannot be read makes no raise and no failure: it reads as
/// the build's own version, which no start exceeds (design section 3.1).
#[test]
fn an_unreadable_record_makes_no_raise_and_no_failure() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V3_FROM_2);
    put_floor(&alice, &bob, &[2, 2]);
    alice.net.start_session(bob.pk.clone()).unwrap();
    assert_eq!(floor(&alice, &bob), Some(vec![2, 2]), "left as it was");
    relay.stop();
}

/// An accepted session raises the floor (design section 3.1, event 2),
/// and never lowers it.
#[test]
fn an_accepted_session_raises_the_floor_and_never_lowers_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    bob.core.set_versions_for_test(V3_FROM_2);
    alice.net.start_session(bob.pk.clone()).unwrap();
    settle(&[&alice, &bob]);
    assert_eq!(session(&bob, &alice), ChatSessionState::Established);
    assert_eq!(floor(&bob, &alice), Some(vec![3]));

    // An accept at the floor leaves it as it is: Carol's session at 3 with
    // a floor of 3 stored for her.
    let carol = Device::new(&addr, 3);
    carol.knows(&bob);
    bob.knows(&carol);
    put_floor(&bob, &carol, &[3]);
    carol.net.start_session(bob.pk.clone()).unwrap();
    settle(&[&carol, &bob]);
    assert_eq!(session(&bob, &carol), ChatSessionState::Established);
    assert_eq!(floor(&bob, &carol), Some(vec![3]));
    relay.stop();
}

/// The accept path of the floor (design section 4; the point PR #318 left
/// to the first build that parses two versions): a handshake of a version
/// below the contact's stored floor is not answered. A build of version 4
/// whose floor for the contact is 4 refuses the contact's handshake at 3
/// with reason 4, makes no session from it, and keeps its floor; the
/// contact takes the refusal and starts again. The version compared is the
/// parsed handshake's, which is the session's.
#[test]
fn a_handshake_below_the_stored_floor_is_not_answered() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (carol, bob) = met(&addr);
    bob.core.set_versions_for_test(V4);
    put_floor(&bob, &carol, &[4]);
    carol.net.start_session(bob.pk.clone()).unwrap();
    carol.sync();
    let first = carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
    // The exported call says why; the round refuses with reason 4.
    assert!(matches!(
        bob.core.establish_session_responder(handle(&carol), first.clone()),
        Err(CoreError::BelowVersionFloor { version: 3, floor: 4 })
    ));
    bob.sync();
    assert!(!bob.core.has_session(handle(&carol)).unwrap(), "no session below the floor");
    assert_eq!(
        refusal_reasons(&relay, &carol, &bob),
        vec![RefusalReason::UnsupportedVersion],
        "refused, with reason 4"
    );
    assert_eq!(floor(&bob, &carol), Some(vec![4]), "the floor is kept");
    carol.sync();
    assert_ne!(
        carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap(),
        first,
        "the refusal (reason 4) was taken: Carol started again"
    );
    relay.stop();

    // The floor rises between the handshake's recording and its first
    // message (another instance on the store made a session at 4): the
    // promotion reads the floor again, under the lock of its commit, and
    // makes no session.
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (carol, bob) = met(&addr);
    bob.core.set_versions_for_test(V4);
    carol.net.start_session(bob.pk.clone()).unwrap();
    let hs = carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
    let open = carol.core.pending_outgoing(handle(&bob)).unwrap().remove(0).wire;
    bob.core.establish_session_responder(handle(&carol), hs).unwrap();
    put_floor(&bob, &carol, &[4]);
    assert!(matches!(
        bob.core.receive_message(handle(&carol), open),
        Err(CoreError::BelowVersionFloor { version: 3, floor: 4 })
    ));
    assert!(!bob.core.has_session(handle(&carol)).unwrap());
    assert_eq!(floor(&bob, &carol), Some(vec![4]));
    relay.stop();

    // Beside an established session: the contact's restart at 3 against a
    // floor of 4 is refused the same way.
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (carol, bob) = connected(&addr);
    bob.core.set_versions_for_test(V4);
    put_floor(&bob, &carol, &[4]);
    carol.net.reset_session(bob.pk.clone()).unwrap();
    carol.net.sync_conversations();
    let first = carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
    bob.sync();
    assert_eq!(
        refusal_reasons(&relay, &carol, &bob),
        vec![RefusalReason::UnsupportedVersion],
        "the restart is refused, with reason 4"
    );
    assert_eq!(session(&bob, &carol), ChatSessionState::Established, "Bob's session stays");
    carol.sync();
    assert_ne!(carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap(), first);
    relay.stop();
}

/// The exported raw calls hand out nothing of a held session (the point
/// PR #318 made mandatory for the switch): `send_message` on it is refused
/// before anything is encrypted or committed, and `pending_outgoing` lists
/// only its OPEN, though a text is committed to it. Once the contact has
/// confirmed the session, both work as before. The session's version is
/// read from its record: 3, one below this made-up build's own.
#[test]
fn the_raw_calls_hand_out_nothing_of_a_held_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V4);
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "held".into())
        .unwrap();
    alice.net.sync_conversations();
    let h = handle(&bob);
    assert_eq!(pending_texts(&alice, &bob).len(), 1, "the text is committed");
    let listed = alice.core.pending_outgoing(h).unwrap();
    assert_eq!(listed.len(), 1);
    let hs = alice.core.initiator_handshake(h).unwrap().unwrap();
    assert_eq!(listed[0].client_message_id, client_id::open(&hs), "only the OPEN");
    // The text is committed all the same, and stays for the outbox.
    assert_eq!(alice.core.pending_outgoing_all(h).unwrap().len(), 2);
    let generation = alice.generation_with(&bob);
    assert!(matches!(
        alice.core.send_message(h, b"app-raw".to_vec(), b"would leave the device".to_vec()),
        Err(CoreError::InvalidArgument { .. })
    ));
    assert_eq!(alice.generation_with(&bob), generation, "nothing was encrypted");
    assert_eq!(alice.core.pending_outgoing_all(h).unwrap().len(), 2, "nothing was committed");

    // Bob accepts; Alice's session is confirmed: nothing is held any more.
    settle(&[&alice, &bob]);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert!(matches!(
        alice.core.send_message(h, b"app-raw".to_vec(), b"now it may".to_vec()),
        Ok(crate::SendResult::Sent { .. })
    ));
    assert_eq!(alice.core.pending_outgoing(h).unwrap().len(), 1, "the raw message is listed");

    // A session at the build's own version is never held: this build's.
    let (carol, dave) = (Device::new(&addr, 3), Device::new(&addr, 4));
    carol.knows(&dave);
    dave.knows(&carol);
    dave.net.publish_prekeys().unwrap();
    carol.net.start_session(dave.pk.clone()).unwrap();
    assert!(matches!(
        carol.core.send_message(handle(&dave), b"app-raw".to_vec(), b"x".to_vec()),
        Ok(crate::SendResult::Sent { .. })
    ));
    assert_eq!(carol.core.pending_outgoing(handle(&dave)).unwrap().len(), 2);
    relay.stop();
}

/// Every path that makes a session leaves it at or above the stored floor
/// (design section 4, "An existing session below the stored floor"): a
/// start, an accept, the contact's restart (option B) and a simultaneous
/// start resolved. In this test build every session is of version 3 and
/// both devices raise to 3, so the floor never exceeds the session's
/// version; the test pins that each path raises within its own
/// transaction and nothing else raises. It shows nothing about a build
/// whose sessions are of two versions.
#[test]
fn no_path_leaves_a_session_below_the_stored_floor() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.net.publish_prekeys().unwrap();
    for d in [&alice, &bob] {
        d.core.set_versions_for_test(V3_FROM_2);
    }
    let both_at_2 = |what: &str| {
        for (d, with) in [(&alice, &bob), (&bob, &alice)] {
            assert_eq!(session(d, with), ChatSessionState::Established, "{what}");
            assert_eq!(floor(d, with), Some(vec![3]), "{what}");
        }
    };
    // A start and an accept.
    alice.net.start_session(bob.pk.clone()).unwrap();
    settle(&[&alice, &bob]);
    both_at_2("start and accept");
    // Bob restarts; Alice accepts his session in place of hers. The records
    // are removed first, so that the restart's own start and accept raise.
    for (d, of) in [(&alice, &bob), (&bob, &alice)] {
        d.core.store.lock().unwrap().delete(&version_floor_key(&key(of))).unwrap();
    }
    bob.net.reset_session(alice.pk.clone()).unwrap();
    for _ in 0..3 {
        bob.net.sync_conversations();
        alice.net.sync_conversations();
    }
    settle(&[&alice, &bob]);
    both_at_2("restart");
    // Both start at once; the conflict is resolved.
    alice.net.delete_contact(bob.pk.clone()).unwrap();
    bob.net.delete_contact(alice.pk.clone()).unwrap();
    alice.knows(&bob);
    bob.knows(&alice);
    alice.net.start_session(bob.pk.clone()).unwrap();
    bob.net.start_session(alice.pk.clone()).unwrap();
    for _ in 0..2 {
        alice.sync();
        bob.sync();
    }
    let (g, s) = if alice.pk > bob.pk { (&alice, &bob) } else { (&bob, &alice) };
    assert_eq!(session(g, s), ChatSessionState::Conflict { can_resolve: true });
    g.net.resolve_session_conflict(s.pk.clone()).unwrap();
    settle(&[&alice, &bob]);
    both_at_2("simultaneous start");
    relay.stop();
}

/// A refusal of any reason, genuine or forged, leaves the floor as it was
/// (design section 3.1): the genuine ones give the session up and start
/// again, which at version 3 raises nothing in a version-4 build.
#[test]
fn a_refusal_of_any_reason_leaves_the_floor_as_it_was() {
    for stored in [None, Some(vec![3u8])] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (alice, bob) = met(&addr);
        alice.core.set_versions_for_test(V4);
        if let Some(bytes) = &stored {
            put_floor(&alice, &bob, bytes);
        }
        alice.net.start_session(bob.pk.clone()).unwrap();
        for reason in [
            crate::RefusalReason::OneTimePrekeyUnavailable,
            crate::RefusalReason::OneTimePrekeyRequired,
            crate::RefusalReason::StaleSignedPrekey,
            crate::RefusalReason::UnsupportedVersion,
        ] {
            let hs = alice.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
            let named = match reason {
                crate::RefusalReason::UnsupportedVersion => padded_handshake_body(&hs),
                _ => hs.clone(),
            };
            let refusal = bob.core.make_handshake_refusal(key(&alice), &named, reason).unwrap().unwrap();
            let mut forged = refusal.clone();
            forged[crate::HANDSHAKE_REFUSAL_V1_LEN - 1] ^= 1;
            for body in [forged, refusal] {
                inject(&addr, &alice, Envelope::Refusal { sender: key(&bob), refusal: body }.encode());
            }
            alice.sync();
            let now = alice.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
            assert_ne!(now, hs, "{reason:?}: the session was given up and started again");
            assert_eq!(floor(&alice, &bob), stored, "{reason:?}");
        }
        relay.stop();
    }
}

/// The switch-wait sighting compares the bundle's keys with the card but
/// does not verify its signature: it does not raise the floor (design
/// section 3.1).
#[test]
fn the_switch_wait_sighting_does_not_raise_the_floor() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V3_FROM_2);
    alice.net.set_flags_for_test(&bob.pk, FLAG_ACCEPT_ONLY | FLAG_SWITCH_WAIT);
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "waiting".into())
        .unwrap();
    alice.net.sync_conversations();
    assert!(
        alice.core.store.lock().unwrap().get(&switch_seen_key(&key(&bob))).is_ok(),
        "the contact was sighted"
    );
    assert!(!alice.core.has_session(handle(&bob)).unwrap());
    assert_eq!(floor(&alice, &bob), None);
    relay.stop();
}

/// The floor goes with the contact and stays through a reset (design
/// section 3.2); added again, the contact starts from the build's lowest
/// version.
#[test]
fn delete_contact_removes_the_floor_and_reset_session_keeps_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V3_FROM_2);
    alice.net.start_session(bob.pk.clone()).unwrap();
    settle(&[&alice, &bob]);
    assert_eq!(floor(&alice, &bob), Some(vec![3]));
    alice.net.reset_session(bob.pk.clone()).unwrap();
    assert_eq!(floor(&alice, &bob), Some(vec![3]), "a reset keeps it");
    alice.net.delete_contact(bob.pk.clone()).unwrap();
    assert_eq!(floor(&alice, &bob), None, "the delete removes it");
    alice.knows(&bob);
    assert_eq!(floor(&alice, &bob), None, "added again: from the lowest version");
    relay.stop();
}

/// Damaged and impossible records (design section 3.3): unreadable reads
/// as the build's own version; below the lowest reads as the lowest; above
/// the build's own version refuses every start ("update this app") and
/// every handshake, with reason 4, and is kept.
#[test]
fn damaged_and_impossible_records() {
    let relay = start_relay();
    let addr = relay.addr().to_string();

    // Unreadable, in a version-4 build: no start at 3, and the contact
    // has to update.
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V4);
    put_floor(&alice, &bob, &[9, 9]);
    assert!(matches!(
        alice.net.start_session(bob.pk.clone()),
        Err(CoreError::UnsupportedProtocolVersion { version: 3, .. })
    ));
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "damaged record".into())
        .unwrap();
    alice.net.sync_conversations();
    assert!(note(&alice, &bob).contains("they have to update"), "{}", note(&alice, &bob));
    assert_eq!(floor(&alice, &bob), Some(vec![9, 9]), "kept as it was");
    // Below the lowest: read as the lowest, so a start at 3 goes.
    put_floor(&alice, &bob, &[2]);
    alice.net.start_session(bob.pk.clone()).unwrap();
    assert_eq!(floor(&alice, &bob), Some(vec![2]), "a start at the lowest raises nothing");

    // Above this build's own version: Carol (this build) has floor 4 for
    // Dave. Her start is refused with "update this app"...
    let (carol, dave) = (Device::new(&addr, 3), Device::new(&addr, 4));
    carol.knows(&dave);
    dave.knows(&carol);
    for d in [&carol, &dave] {
        d.net.publish_prekeys().unwrap();
    }
    put_floor(&carol, &dave, &[4]);
    carol
        .net
        .chat_send(dave.pk.clone(), b"t1".to_vec(), "after a downgrade".into())
        .unwrap();
    carol.net.sync_conversations();
    assert!(!carol.core.has_session(handle(&dave)).unwrap());
    assert!(note(&carol, &dave).contains("update this app to write"), "{}", note(&carol, &dave));
    assert_eq!(entry_state(&carol, &dave), S::Queued);
    assert!(matches!(
        carol.core.establish_session_initiator(handle(&dave), dave.core.export_prekey_bundle().unwrap()),
        Err(CoreError::BelowVersionFloor { version: 3, floor: 4 })
    ));
    // ... and Dave's handshake is refused with reason 4, which Dave takes:
    // he gives his session up and starts again.
    dave.net.start_session(carol.pk.clone()).unwrap();
    dave.sync();
    let first = dave.core.initiator_handshake(handle(&carol)).unwrap().unwrap();
    assert_eq!(handshakes_for(&relay, &carol), 1);
    carol.sync();
    assert!(!carol.core.has_session(handle(&dave)).unwrap());
    assert_eq!(
        refusal_reasons(&relay, &dave, &carol),
        vec![RefusalReason::UnsupportedVersion],
        "refused, with reason 4"
    );
    assert!(note(&carol, &dave).contains("update this app to talk"), "{}", note(&carol, &dave));
    dave.sync();
    let second = dave.core.initiator_handshake(handle(&carol)).unwrap().unwrap();
    assert_ne!(first, second, "the refusal (reason 4) was taken");
    assert_eq!(floor(&carol, &dave), Some(vec![4]), "the record is kept");
    relay.stop();
}

/// A session started below the build's own version sends only its
/// handshake and its OPEN until the contact confirmed it; then the text
/// follows (design section 5).
#[test]
fn a_held_session_sends_only_its_handshake_and_open_until_confirmed() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V4);
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "held".into())
        .unwrap();
    alice.net.sync_conversations();
    // A message committed under an id that starts like an OPEN's is held
    // too: only this session's OPEN goes. (The exported `send_message`
    // refuses a held session; this is the core's own send.)
    alice
        .core
        .send_committed(handle(&bob), b"ox", &Zeroizing::new(b"not an open".to_vec()))
        .unwrap();
    alice.sync();
    let ox = alice
        .core
        .pending_outgoing_all(handle(&bob))
        .unwrap()
        .into_iter()
        .find(|m| m.client_message_id == b"ox")
        .unwrap();
    assert!(!any_sent(&alice, &[ox.message_id.as_slice().try_into().unwrap()]), "held");
    assert!(alice.core.has_session(handle(&bob)).unwrap());
    let texts = pending_texts(&alice, &bob);
    assert_eq!(texts.len(), 1, "the text is committed");
    assert!(!any_sent(&alice, &texts), "and not sent");
    assert_eq!(handshakes_for(&relay, &bob), 1);
    assert_eq!(stored_messages(&relay, &bob).len(), 1, "only the OPEN, once");
    // Not a payload Bob reads: given up before the session is confirmed.
    alice.core.abandon_outgoing(handle(&bob), ox.message_id).unwrap();
    assert_eq!(entry_state(&alice, &bob), S::Pending);

    settle(&[&bob, &alice, &bob]);
    assert_eq!(session(&alice, &bob), ChatSessionState::Established);
    assert_eq!(bob.net.chat_entries(alice.pk.clone()).unwrap().len(), 1, "Bob has the text");
    assert_eq!(entry_state(&alice, &bob), S::Delivered);
    relay.stop();
}

/// When the contact refuses a held session, its texts are shown as not
/// delivered, and they never left the device (design section 5).
///
/// "Never left" is read from a log of every SEND request Alice's device
/// made (`SendLog`), not from the outbox's own `last_sent` table
/// (`any_sent`): that table drops the entry of a message once it is no
/// longer pending (`prune_sent`, after every round), and the refusal
/// abandons the text and gives the session up with its OPEN, so after it
/// the table says "not sent" of both, the OPEN that did leave included
/// (shown below).
#[test]
fn a_refused_held_session_never_sent_its_texts() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let log = SendLog::start(&addr);
    let (alice, bob) = (Device::new(&log.addr, 1), Device::new(&addr, 2));
    alice.knows(&bob);
    bob.knows(&alice);
    bob.net.publish_prekeys().unwrap();
    alice.core.set_versions_for_test(V4);
    // Bob refuses Alice's handshakes with reason 4 (design section 3.3).
    put_floor(&bob, &alice, &[4]);
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "never sent".into())
        .unwrap();
    alice.net.sync_conversations();
    let texts = pending_texts(&alice, &bob);
    assert_eq!(texts.len(), 1);
    let text_wire = pending_text_wire(&alice, &bob, "t1").expect("the text is committed");
    // The first session's OPEN: all the raw call lists of a held session.
    let first_open = alice.core.pending_outgoing(handle(&bob)).unwrap().remove(0);
    let first_open_id: [u8; 32] = first_open.message_id.as_slice().try_into().unwrap();
    assert!(any_sent(&alice, &[first_open_id]), "while it is pending, the table knows the OPEN left");
    assert_eq!(stored_messages(&relay, &bob), vec![first_open.wire.clone()], "only the OPEN left");
    bob.sync();
    assert_eq!(refusal_reasons(&relay, &alice, &bob), vec![RefusalReason::UnsupportedVersion]);
    alice.sync();
    assert_eq!(entry_state(&alice, &bob), S::NotDelivered);
    // The refusal gave the session up and started another, held too: its
    // OPEN is the only other message Alice may have sent.
    let second_open = alice.core.pending_outgoing(handle(&bob)).unwrap().remove(0).wire;
    assert_ne!(second_open, first_open.wire);
    let sent = log.messages();
    assert!(sent.contains(&first_open.wire), "the log saw what did leave");
    assert!(!sent.contains(&text_wire), "the text never left Alice's device");
    assert!(
        sent.iter().all(|wire| *wire == first_open.wire || *wire == second_open),
        "nothing but the two OPENs ever left"
    );
    // What the table says now proves nothing: it forgot the first OPEN,
    // which did leave, with the session.
    assert!(!any_sent(&alice, &[first_open_id]), "pruned with its session");
    assert!(!any_sent(&alice, &texts));
    assert!(bob.net.chat_entries(alice.pk.clone()).unwrap().is_empty());
    relay.stop();
}

/// A session at the build's own version is not held: its first text goes
/// right behind the handshake, before the contact answers (today's
/// behaviour, pinned).
#[test]
fn a_session_at_the_own_version_is_not_held() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "not held".into())
        .unwrap();
    alice.net.sync_conversations();
    let texts = pending_texts(&alice, &bob);
    assert_eq!(texts.len(), 1);
    assert!(any_sent(&alice, &texts), "sent before any answer");
    assert_eq!(stored_messages(&relay, &bob).len(), 2, "the OPEN and the text");
    // A version-4 build's session at its own version: not held either. This
    // test build makes sessions at 3 only, so a build whose own version is
    // 3 and that could start at 2 stands for it.
    let carol = Device::new(&addr, 3);
    carol.knows(&bob);
    carol.core.set_versions_for_test(V3_FROM_2);
    carol
        .net
        .chat_send(bob.pk.clone(), b"t1".to_vec(), "not held".into())
        .unwrap();
    carol.net.sync_conversations();
    let texts = pending_texts(&carol, &bob);
    assert!(any_sent(&carol, &texts), "sent before any answer");
    relay.stop();
}

/// A handshake recorded beside a session, the contact's own simultaneous
/// start or its restart (option B), is refused with reason 4 too when the
/// stored floor is above this build's own version (design section 3.3,
/// "every handshake"); the contact takes the refusal and starts again.
#[test]
fn a_floor_above_own_refuses_handshakes_beside_a_session_too() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    // Beside Carol's own unconfirmed session: Dave starts too.
    let (carol, dave) = met(&addr);
    carol.net.publish_prekeys().unwrap();
    carol.net.start_session(dave.pk.clone()).unwrap();
    put_floor(&carol, &dave, &[4]);
    dave.net.start_session(carol.pk.clone()).unwrap();
    dave.sync();
    let first = dave.core.initiator_handshake(handle(&carol)).unwrap().unwrap();
    carol.sync();
    assert_eq!(
        refusal_reasons(&relay, &dave, &carol),
        vec![RefusalReason::UnsupportedVersion],
        "refused beside Carol's session, with reason 4"
    );
    assert!(note(&carol, &dave).contains("update this app to talk"), "{}", note(&carol, &dave));
    dave.sync();
    assert_ne!(dave.core.initiator_handshake(handle(&carol)).unwrap().unwrap(), first);
    relay.stop();

    // Beside an established session: Dave restarts it.
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (carol, dave) = connected(&addr);
    carol.net.publish_prekeys().unwrap();
    put_floor(&carol, &dave, &[4]);
    dave.net.reset_session(carol.pk.clone()).unwrap();
    dave.net.sync_conversations();
    let first = dave.core.initiator_handshake(handle(&carol)).unwrap().unwrap();
    carol.sync();
    assert_eq!(
        refusal_reasons(&relay, &dave, &carol),
        vec![RefusalReason::UnsupportedVersion],
        "the restart is refused, with reason 4"
    );
    dave.sync();
    assert_ne!(dave.core.initiator_handshake(handle(&carol)).unwrap().unwrap(), first);
    assert_eq!(floor(&carol, &dave), Some(vec![4]));
    relay.stop();
}

/// The floor rises after a restart's handshake was recorded beside the
/// established session and before the contact's first message under it
/// arrives (made-up build of version 4, which starts 3). The first message
/// does not replace the established session: a handshake below the floor
/// makes no session, so it must not retire the one that exists either
/// (fresh review of step 4, F3).
#[test]
fn a_restart_below_a_floor_raised_after_its_handshake_leaves_the_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (carol, bob) = connected(&addr);
    bob.core.set_versions_for_test(V4);
    carol.net.reset_session(bob.pk.clone()).unwrap();
    carol.net.sync_conversations();
    // Bob first sees only the handshake: the first message is held back.
    let held: Vec<(u64, Vec<u8>)> = relay
        .stored(&key(&bob))
        .into_iter()
        .filter(|(_, e)| matches!(Envelope::decode(e), Some(Envelope::Message { .. })))
        .collect();
    assert!(!held.is_empty());
    relay::client::Connection::connect(&addr, std::time::Duration::from_secs(2))
        .unwrap()
        .delete(key(&bob), held.iter().map(|(seq, _)| *seq).collect())
        .unwrap();
    bob.sync();
    assert!(super::restart::hsin(&bob, &carol).is_some(), "recorded beside the session");
    assert_eq!(session(&bob, &carol), ChatSessionState::Established);

    put_floor(&bob, &carol, &[4]);
    for (_, envelope) in held {
        inject(&addr, &bob, envelope);
    }
    let r = bob.sync();
    assert_eq!(session(&bob, &carol), ChatSessionState::Established, "the session stays");
    assert!(bob.core.has_session(handle(&carol)).unwrap());

    // What follows (pinned as it is). The round of that first message sent
    // no refusal and reported nothing: the message did not decrypt under
    // the established session, the handshake beside it no longer counts
    // (`beside_authenticates`, `Ok(false)`), and it was deleted like any
    // message that does not decrypt.
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(refusal_reasons(&relay, &carol, &bob).is_empty(), "no refusal in that round");
    assert!(stored_messages(&relay, &bob).is_empty(), "the first message was deleted");
    // Carol's next round sends her handshake again (her restart is not
    // confirmed); recording it beside Bob's session now fails on the floor,
    // and that is refused with reason 4. Carol takes it and starts again.
    let first = carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
    carol.sync();
    assert_eq!(carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap(), first, "nothing told Carol yet");
    bob.sync();
    assert_eq!(
        refusal_reasons(&relay, &carol, &bob),
        vec![RefusalReason::UnsupportedVersion],
        "refused at the next copy of the handshake"
    );
    carol.sync();
    assert_ne!(carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap(), first);
    assert_eq!(session(&bob, &carol), ChatSessionState::Established, "Bob's session stays");
    relay.stop();
}

/// What follows when the floor rises between a handshake's recording and
/// its first message (the case above, `a_handshake_below_the_stored_floor_
/// is_not_answered`, over the network). Pinned as the code behaves; not a
/// statement of what it should do:
///
/// - the round in which the first message arrives sends no refusal: the
///   message makes no session, the round reports the error, and the
///   message is kept on the relay (`inbox.rs`, the last arm of
///   `take_message`);
/// - the contact is refused with reason 4 at the next copy of its
///   handshake, which it sends again while its session is unconfirmed, and
///   then starts again;
/// - Bob never deletes the kept message while the floor stands, reports it
///   in every round, and each refused restart of the contact leaves one
///   more (at most one refusal per `REFUSAL_INTERVAL`). They go when Bob
///   deletes the contact; on the relay, when its retention time has passed
///   (`relay::server::RelayConfig::ttl`), which this test does not run.
#[test]
fn a_floor_raised_after_the_recording_refuses_at_the_next_handshake_and_keeps_the_first_message() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (carol, bob) = met(&addr);
    bob.core.set_versions_for_test(V4);
    carol.net.start_session(bob.pk.clone()).unwrap();
    carol.sync();
    let first = carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
    let held = hold_back_messages(&relay, &addr, &bob);
    assert_eq!(held.len(), 1, "Carol's OPEN");
    let r = bob.sync();
    assert!(r.errors.is_empty(), "the handshake is recorded: {:?}", r.errors);
    put_floor(&bob, &carol, &[4]);
    for envelope in held {
        inject(&addr, &bob, envelope);
    }

    // The round of the first message.
    let r = bob.sync();
    assert_eq!(r.errors, vec![below()]);
    assert!(!bob.core.has_session(handle(&carol)).unwrap());
    assert!(refusal_reasons(&relay, &carol, &bob).is_empty(), "no refusal in that round");
    assert_eq!(stored_messages(&relay, &bob).len(), 1, "the first message is kept");

    // Carol's next round: the same handshake again.
    carol.sync();
    assert_eq!(carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap(), first, "nothing told Carol yet");
    let r = bob.sync();
    assert_eq!(
        refusal_reasons(&relay, &carol, &bob),
        vec![RefusalReason::UnsupportedVersion],
        "refused at the next copy of the handshake, with reason 4"
    );
    assert_eq!(r.errors.iter().filter(|e| **e == below()).count(), 1, "{:?}", r.errors);
    assert_eq!(stored_messages(&relay, &bob).len(), 1, "still kept");
    carol.sync();
    let second = carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap();
    assert_ne!(second, first, "Carol took the refusal and started again");
    assert_eq!(stored_messages(&relay, &bob).len(), 2, "her new OPEN beside the kept one");

    // Within the refusal interval Bob refuses nothing more, Carol's second
    // session waits, and both first messages stay, reported every round.
    for _ in 0..3 {
        let r = bob.sync();
        assert!(refusal_reasons(&relay, &carol, &bob).is_empty());
        assert_eq!(r.errors.iter().filter(|e| **e == below()).count(), 2, "{:?}", r.errors);
        carol.sync();
        assert_eq!(carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap(), second);
        assert_eq!(stored_messages(&relay, &bob).len(), 2);
    }
    assert!(!bob.core.has_session(handle(&carol)).unwrap());

    // Once the interval has passed: refused again, and one more is kept.
    bob.net.set_refusal_interval(std::time::Duration::ZERO);
    bob.sync();
    assert_eq!(refusal_reasons(&relay, &carol, &bob), vec![RefusalReason::UnsupportedVersion]);
    carol.sync();
    assert_ne!(carol.core.initiator_handshake(handle(&bob)).unwrap().unwrap(), second);
    assert_eq!(stored_messages(&relay, &bob).len(), 3, "one more with each refused restart");
    assert_eq!(floor(&bob, &carol), Some(vec![4]));

    // Deleting the contact is what makes Bob delete them.
    bob.net.delete_contact(carol.pk.clone()).unwrap();
    bob.sync();
    assert!(relay.stored(&key(&bob)).is_empty(), "a stranger's envelopes are deleted");
    relay.stop();
}

/// A floor record that does not decrypt (`StorageError::Decryption`: local
/// damage, or someone who can write the store) is read as unreadable, not
/// as a store that cannot be read: no error, no raise, and the record is
/// left as it is (design section 3.3). It counts as the build's own
/// version: a build of version 4 starts nothing at 3 with that contact
/// ("they have to update") and refuses the contact's handshake at 3 with
/// reason 4.
#[test]
fn a_record_that_does_not_decrypt_reads_as_the_own_version() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    // A record whose ciphertext has one byte flipped (what it held does
    // not matter: it no longer decrypts).
    let damage = |d: &Device, of: &Device| super::restart::corrupt_record(d, &version_floor_key(&key(of)));
    let undecryptable = |d: &Device, of: &Device| {
        let store = d.core.store.lock().unwrap();
        matches!(
            store.get(&version_floor_key(&key(of))),
            Err(core_storage::StorageError::Decryption)
        )
    };
    let read_as_unreadable = |d: &Device, of: &Device| {
        let store = d.core.store.lock().unwrap();
        matches!(StoredFloor::read(&store, &key(of)), Ok(StoredFloor::Unreadable))
    };

    // A build whose own version is 3: the start at 3 goes, nothing is
    // raised, the record is not written over.
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V3_FROM_2);
    damage(&alice, &bob);
    assert!(undecryptable(&alice, &bob));
    assert!(read_as_unreadable(&alice, &bob), "not as a store that cannot be read");
    alice.net.start_session(bob.pk.clone()).unwrap();
    assert!(alice.core.has_session(handle(&bob)).unwrap());
    assert!(undecryptable(&alice, &bob), "left as it was");

    // A build of version 4: no start at 3.
    let (carol, dave) = met(&addr);
    carol.net.publish_prekeys().unwrap();
    carol.core.set_versions_for_test(V4);
    damage(&carol, &dave);
    assert!(matches!(
        carol.net.start_session(dave.pk.clone()),
        Err(CoreError::UnsupportedProtocolVersion { version: 3, .. })
    ));
    carol
        .net
        .chat_send(dave.pk.clone(), b"t1".to_vec(), "damaged record".into())
        .unwrap();
    carol.net.sync_conversations();
    assert!(!carol.core.has_session(handle(&dave)).unwrap());
    assert!(note(&carol, &dave).contains("they have to update"), "{}", note(&carol, &dave));
    // ... and Dave's handshake at 3 is refused with reason 4.
    dave.net.start_session(carol.pk.clone()).unwrap();
    dave.sync();
    let r = carol.sync();
    assert_eq!(r.errors, vec![format!("handshake refused: {}", below())]);
    assert!(!carol.core.has_session(handle(&dave)).unwrap());
    assert_eq!(refusal_reasons(&relay, &dave, &carol), vec![RefusalReason::UnsupportedVersion]);
    assert!(undecryptable(&carol, &dave), "left as it was");
    relay.stop();
}

/// The exported `establish_session_initiator` (no first message) raises
/// the floor in its session's transaction too: when that commit fails,
/// here because another instance on the store made the session meanwhile,
/// nothing of it is written, the raise included. (The commit-failure hook
/// of `initiate` fires only for a start with a first message, so this path
/// is failed by a real second instance.)
#[test]
fn a_direct_start_whose_commit_fails_writes_no_floor() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V3_FROM_2);
    let bundle = bob.core.export_prekey_bundle().unwrap();
    // The other instance is this build (version 3 only): it raises nothing.
    let other = ArciumCore::new(alice.path.clone(), key32(alice.byte)).unwrap();
    let (h, theirs) = (handle(&bob), bundle.clone());
    hooks::set_before_raise(move || {
        other.establish_session_initiator(h, theirs).unwrap();
    });
    assert!(
        matches!(
            alice.core.establish_session_initiator(h, bundle.clone()),
            Err(CoreError::SessionAlreadyExists { .. })
        ),
        "the commit lost to the other instance"
    );
    assert_eq!(floor(&alice, &bob), None, "no raise without its session");

    // The same call where the commit goes through: the raise is written.
    let carol = Device::new(&addr, 3);
    carol.knows(&bob);
    carol.core.set_versions_for_test(V3_FROM_2);
    carol.core.establish_session_initiator(handle(&bob), bundle).unwrap();
    assert_eq!(floor(&carol, &bob), Some(vec![3]));
    relay.stop();
}

/// A raise that replaces an existing record (`SideWrite::replace`, whose
/// precondition is the bytes read) writes exactly the session's version,
/// and loses to a second process that changed the record after it was
/// read, like a raise that inserts one (`a_raise_loses_to_a_second_process_
/// that_changed_the_record`): nothing is written over, nothing is lowered.
/// On both sides. The record replaced holds 2: what a build that could
/// start at a version below 2 would have left.
#[test]
fn a_raise_that_replaces_a_record_loses_to_a_second_process_too() {
    let relay = start_relay();
    let addr = relay.addr().to_string();

    // Undisturbed: 2 is replaced by exactly 3, with the session.
    let (alice, bob) = met(&addr);
    alice.core.set_versions_for_test(V3_FROM_2);
    put_floor(&alice, &bob, &[2]);
    alice.net.start_session(bob.pk.clone()).unwrap();
    assert_eq!(floor(&alice, &bob), Some(vec![3]));

    // Starting: the record becomes 4 after Carol read 2. Her write of 3
    // would lower it.
    let (carol, dave) = met(&addr);
    carol.core.set_versions_for_test(V4_FROM_2);
    put_floor(&carol, &dave, &[2]);
    let other = ArciumCore::new(carol.path.clone(), key32(carol.byte)).unwrap();
    let floor_key = version_floor_key(&key(&dave));
    hooks::set_before_raise(move || other.store.lock().unwrap().put(&floor_key, &[4]).unwrap());
    assert!(matches!(
        carol.net.start_session(dave.pk.clone()),
        Err(CoreError::Storage { .. })
    ));
    assert!(!carol.core.has_session(handle(&dave)).unwrap());
    assert_eq!(floor(&carol, &dave), Some(vec![4]), "not written over, not lowered");
    assert!(matches!(
        carol.net.start_session(dave.pk.clone()),
        Err(CoreError::BelowVersionFloor { version: 3, floor: 4 })
    ));

    // Accepting: Erin starts; Frank, with 2 stored for her, loses the raise
    // once to an instance that wrote 3, keeps the message, and accepts it
    // at the next round.
    let (erin, frank) = met(&addr);
    frank.core.set_versions_for_test(V3_FROM_2);
    put_floor(&frank, &erin, &[2]);
    erin.net.start_session(frank.pk.clone()).unwrap();
    erin.sync();
    let other = ArciumCore::new(frank.path.clone(), key32(frank.byte)).unwrap();
    let floor_key = version_floor_key(&key(&erin));
    hooks::set_before_raise(move || other.store.lock().unwrap().put(&floor_key, &[3]).unwrap());
    let r = frank.sync();
    assert!(
        r.errors.iter().any(|e| e.contains("version floor changed meanwhile")),
        "the lost raise is reported: {:?}",
        r.errors
    );
    assert!(!frank.core.has_session(handle(&erin)).unwrap());
    assert_eq!(floor(&frank, &erin), Some(vec![3]));
    assert_eq!(stored_messages(&relay, &frank).len(), 1, "the first message is kept");
    let r = frank.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(frank.core.has_session(handle(&erin)).unwrap());
    assert_eq!(floor(&frank, &erin), Some(vec![3]));
    relay.stop();
}

/// A restart after the contact withdrew its handshake (D1) goes through
/// the floor like every start: with the contact's floor above the version
/// its bundle offers, no session is started, nothing is sent, and the note
/// names the contact's app, not this one.
#[test]
fn a_restart_after_a_withdrawal_is_refused_below_the_floor() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = super::dead_end::into_dead_end(&relay, &addr);
    let round = |d: &Device| {
        let r = d.net.sync_conversations();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    };
    round(&b);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "B took A's given-up session");
    // B is now a build of version 4 that made a session at 4 with A.
    b.core.set_versions_for_test(V4);
    put_floor(&b, &a, &[4]);
    round(&a);
    assert_eq!(super::dead_end::notices(&relay, &b).len(), 1, "A sent the withdrawal");
    for _ in 0..3 {
        round(&b);
        assert!(!b.core.has_session(handle(&a)).unwrap(), "given up, and not started again");
        assert_eq!(handshakes_for(&relay, &a), 0, "nothing was sent");
    }
    assert!(b.net.conversation(a.pk.clone()).unwrap().peer_reset, "the withdrawal was taken");
    assert_eq!(note(&b, &a), NOTE_PEER_BELOW_FLOOR);
    assert_eq!(floor(&b, &a), Some(vec![4]), "the floor is kept");
    relay.stop();
}

/// The first start after the switch to version 3 (the device with the
/// greater key starts at once, `FLAG_RESTART`) goes through the floor too:
/// with the contact's floor above the version its bundle offers, no
/// session is started and nothing is sent, round after round.
#[test]
fn the_first_start_after_the_switch_is_refused_below_the_floor() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (greater, smaller) = super::switch::waiting(&addr);
    // The contact's bundle is on the relay: the start gets as far as the
    // floor.
    assert!(smaller.net.sync_conversations().errors.is_empty());
    greater.core.set_versions_for_test(V4);
    put_floor(&greater, &smaller, &[4]);
    for _ in 0..3 {
        let r = greater.net.sync_conversations();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(!greater.core.has_session(handle(&smaller)).unwrap());
        assert_eq!(handshakes_for(&relay, &smaller), 0, "nothing was sent");
    }
    assert_eq!(note(&greater, &smaller), NOTE_PEER_BELOW_FLOOR);
    assert_eq!(floor(&greater, &smaller), Some(vec![4]), "the floor is kept");

    // The same store without the floor record: the start goes.
    let (greater, smaller) = super::switch::waiting(&addr);
    assert!(smaller.net.sync_conversations().errors.is_empty());
    greater.core.set_versions_for_test(V4);
    assert!(greater.net.sync_conversations().errors.is_empty());
    assert!(greater.core.has_session(handle(&smaller)).unwrap());
    assert_eq!(handshakes_for(&relay, &smaller), 1);
    relay.stop();
}
