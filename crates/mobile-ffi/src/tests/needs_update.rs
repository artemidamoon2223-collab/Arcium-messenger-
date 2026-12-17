//! A contact on another build: an earlier one (version 1, a contact that
//! has not updated yet) or a later one (docs/NET-MESSAGING.md, sections 3,
//! 6 and 8; docs/PQ-HANDSHAKE-V2-DESIGN.md, section 8).
//!
//! A bundle or a handshake of another version or cipher suite is reported
//! as unsupported whatever its length. A pinned contact's handshake of
//! another version is answered with a refusal of reason 4 instead of being
//! deleted in silence, within the per-contact refusal limit, and the user
//! is told who has to update: the contact, for version 1 ("older"); this
//! app, for a later version ("newer").

use std::time::Duration;

use super::net_harness::*;
use relay::client::{ClientError, Connection};
use relay::protocol::ErrorCode;
use crate::network::chat::{ChatEntryState as S, ChatSessionState};
use crate::network::wire::{padded_handshake_body, Envelope};

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

fn handle(with: &Device) -> u64 {
    core_crypto::session_handle::local_session_handle(&key(with))
}

/// The handshake of `d`'s own session with `with`, if it has one.
fn handshake_of(d: &Device, with: &Device) -> Option<Vec<u8>> {
    if !d.core.has_session(handle(with)).unwrap() {
        return None;
    }
    d.core.initiator_handshake(handle(with)).unwrap()
}

fn note(d: &Device, with: &Device) -> String {
    d.net.conversation(with.pk.clone()).unwrap().note
}

fn meet(a: &Device, b: &Device) {
    a.net.add_named_contact(b.core.contact_card().unwrap(), "peer".into()).unwrap();
    b.net.add_named_contact(a.core.contact_card().unwrap(), "peer".into()).unwrap();
}

/// The refusal bodies stored for `to`, from anyone.
fn refusals_for(relay: &relay::server::RelayHandle, to: &Device) -> Vec<Vec<u8>> {
    relay
        .stored(&key(to))
        .into_iter()
        .filter_map(|(_, e)| match Envelope::decode(&e) {
            Some(Envelope::Refusal { refusal, .. }) => Some(refusal),
            _ => None,
        })
        .collect()
}

/// A handshake envelope "from" `sender` whose body starts with `version`
/// (suite 1), `fill` making it differ from another one, in the bucket
/// `total`.
fn other_version_handshake(sender: &Device, version: u8, total: usize, fill: u8) -> Vec<u8> {
    let mut env = [b"ARN1".as_slice(), &[1], &key(sender), &[version, 1, fill]].concat();
    env.resize(total, fill);
    env
}

/// The words the note of a contact on `version` holds.
fn note_says(version: u8) -> &'static str {
    if version < 3 {
        "older version"
    } else {
        "newer version"
    }
}

/// The refusal fields of `refuser` for `initiator`, naming `hash`.
fn fields(refuser: &Device, initiator: &Device, hash: &[u8; 32], reason: u8) -> Vec<u8> {
    [&key(refuser)[..], &key(initiator)[..], &hash[..], &[reason]].concat()
}

/// `fields` with the tag `refuser` computes for `initiator`.
fn tagged(refuser: &Device, initiator: &Device, fields: &[u8]) -> Vec<u8> {
    let identity = refuser.core.load_identity().unwrap().unwrap();
    let tag = core_crypto::refusal_mac::refusal_tag(
        &identity.dh_key,
        &key(initiator),
        &key(refuser),
        &key(initiator),
        fields,
    )
    .expect("not a low-order key");
    [fields, &tag[..]].concat()
}

fn refusal_env(sender: &Device, refusal: Vec<u8>) -> Vec<u8> {
    Envelope::Refusal {
        sender: key(sender),
        refusal,
    }
    .encode()
}

/// Puts `bundle` on the relay as `owner`'s, as anyone can on a V1 relay.
fn put_bundle(addr: &str, owner: &Device, bundle: Vec<u8>) {
    relay::client::Connection::connect(addr, Duration::from_secs(2))
        .unwrap()
        .put_bundle(key(owner), bundle)
        .unwrap();
}

/// `owner`'s current bundle (published first, so it exists) with its
/// version byte set to `version`: for version 1, cut to version 1's 204
/// bytes with its suite, as a build that has not updated publishes one.
fn bundle_of_version(owner: &Device, version: u8) -> Vec<u8> {
    owner.net.publish_prekeys().unwrap();
    let mut b = owner.core.export_prekey_bundle().unwrap();
    b[0] = version;
    if version == 1 {
        b[1] = 1;
        b.truncate(204);
    }
    b
}

/// Reason 4 opens like reasons 1 to 3, and so does reason 5 (the
/// withdrawal notice of D1, `tests::dead_end`); reasons 0, 6 and 255 do
/// not, whatever the tag.
#[test]
fn refusal_reasons_4_and_5_open_and_0_and_6_do_not() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (bob, carol) = (Device::new(&addr, 2), Device::new(&addr, 3));
    let body = vec![3u8; 219];
    let made = bob
        .core
        .make_handshake_refusal(key(&carol), &body, crate::RefusalReason::UnsupportedVersion)
        .unwrap()
        .unwrap();
    assert_eq!(made[96], 4);
    let opened = carol.core.open_handshake_refusal(&made, &key(&bob)).unwrap().expect("reason 4 opens");
    assert_eq!(opened.reason, crate::RefusalReason::UnsupportedVersion);
    assert_eq!(opened.handshake_hash, crate::handshake_hash(&body));
    for reason in 1..=5u8 {
        let r = tagged(&bob, &carol, &fields(&bob, &carol, &[7; 32], reason));
        assert!(carol.core.open_handshake_refusal(&r, &key(&bob)).unwrap().is_some(), "reason {reason}");
    }
    for reason in [0u8, 6, 255] {
        let r = tagged(&bob, &carol, &fields(&bob, &carol, &[7; 32], reason));
        assert_eq!(carol.core.open_handshake_refusal(&r, &key(&bob)).unwrap(), None, "reason {reason}");
    }
    relay.stop();
}

/// A pinned contact's handshake of another version, version 1 (84 bytes,
/// in the smallest bucket, as a build that has not updated sends it) or a
/// later one, draws exactly one refusal of reason 4, naming the whole
/// envelope body, and the note saying who has to update; a second one
/// within the refusal interval draws none. A stranger's draws nothing, and
/// no note anywhere.
#[test]
fn a_pinned_contacts_handshake_of_another_version_gets_one_refusal_of_reason_4() {
    for version in [1u8, 2, 4] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (bob, carol, eve) = (Device::new(&addr, 2), Device::new(&addr, 3), Device::new(&addr, 4));
        meet(&bob, &carol);
        bob.net.publish_prekeys().unwrap();

        // Eve is no contact of Bob's.
        inject(&addr, &bob, other_version_handshake(&eve, version, 256, 0));
        let r = bob.sync();
        assert!(r.dropped >= 1);
        assert!(refusals_for(&relay, &eve).is_empty(), "a stranger gets no answer");
        assert!(bob.net.conversations().unwrap().iter().all(|c| c.note.is_empty()), "and sets no note");
        assert!(relay.stored(&key(&bob)).is_empty(), "deleted");

        // Carol's: an 84-byte handshake of `version`, filled to the
        // smallest bucket.
        let mut hs = vec![0u8; 84];
        hs[0] = version;
        hs[1] = 1;
        hs[4..36].copy_from_slice(&carol.pk);
        let env = Envelope::Handshake { sender: key(&carol), handshake: hs.clone() }.encode();
        assert_eq!(env.len(), 256);
        assert!(matches!(Envelope::decode(&env), Some(Envelope::UnsupportedHandshake { .. })));
        inject(&addr, &bob, env.clone());
        let r = bob.sync();
        assert_eq!(r.dropped, 1, "the handshake is counted as dropped");
        let refusals = refusals_for(&relay, &carol);
        assert_eq!(refusals.len(), 1, "one refusal");
        let opened = carol
            .core
            .open_handshake_refusal(&refusals[0], &key(&bob))
            .unwrap()
            .expect("Carol can check it");
        assert_eq!(opened.reason, crate::RefusalReason::UnsupportedVersion);
        assert_eq!(opened.handshake_hash, crate::handshake_hash(&env[37..]), "the whole body, fill included");
        assert_eq!(opened.handshake_hash, crate::handshake_hash(&padded_handshake_body(&hs)));
        assert!(note(&bob, &carol).contains(note_says(version)), "{}", note(&bob, &carol));
        assert!(relay.stored(&key(&bob)).is_empty(), "the handshake was deleted");

        // The user resets the session, which clears the note. Another one, of
        // 512 bytes, within the interval: no second refusal, and no note
        // written, since none is queued.
        bob.net.reset_session(carol.pk.clone()).unwrap();
        assert!(note(&bob, &carol).is_empty());
        inject(&addr, &bob, other_version_handshake(&carol, version, 512, 1));
        bob.sync();
        assert_eq!(refusals_for(&relay, &carol).len(), 1, "no second refusal within the interval");
        assert!(note(&bob, &carol).is_empty(), "the note is written only with a refusal");
        assert!(relay.stored(&key(&bob)).iter().all(|(_, e)| e[4] != 1), "deleted all the same");

        // Once the interval has passed, the next one is answered again.
        bob.net.set_refusal_interval(Duration::ZERO);
        inject(&addr, &bob, other_version_handshake(&carol, version, 512, 2));
        bob.sync();
        assert_eq!(refusals_for(&relay, &carol).len(), 2);
        assert!(note(&bob, &carol).contains(note_says(version)));
        relay.stop();
    }
}

/// Carol, with an unconfirmed session of her own, acts on a refusal of
/// reason 4 only when its tag checks and it names her handshake by the hash
/// of its whole envelope body; then she restarts once, and a replay changes
/// nothing. If Bob's bundle is then of another version (version 1, or a
/// later one), she is told who has to update instead, and her text stays
/// queued.
#[test]
fn the_initiator_acts_on_reason_4_only_for_its_own_handshake_and_restarts_once() {
    for other_bundle in [None, Some(1u8), Some(2), Some(4)] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (bob, carol) = (Device::new(&addr, 2), Device::new(&addr, 3));
        meet(&bob, &carol);
        bob.net.publish_prekeys().unwrap();
        carol.net.chat_send(bob.pk.clone(), b"t1".to_vec(), "hello".into()).unwrap();
        carol.net.sync_conversations();
        let hs = handshake_of(&carol, &bob).expect("Carol's own session");
        let body_hash = crate::handshake_hash(&padded_handshake_body(&hs));

        let valid = tagged(&bob, &carol, &fields(&bob, &carol, &body_hash, 4));
        let mut bad_tag = valid.clone();
        bad_tag[crate::HANDSHAKE_REFUSAL_V1_LEN - 1] ^= 1;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("wrong tag", bad_tag),
            (
                "another handshake",
                tagged(&bob, &carol, &fields(&bob, &carol, &crate::handshake_hash(&[3; 219]), 4)),
            ),
            (
                "the bare handshake's hash, as reasons 1 to 3 name it",
                tagged(&bob, &carol, &fields(&bob, &carol, &crate::handshake_hash(&hs), 4)),
            ),
            ("reason 1 naming the padded body", tagged(&bob, &carol, &fields(&bob, &carol, &body_hash, 1))),
            ("reason 2 naming the padded body", tagged(&bob, &carol, &fields(&bob, &carol, &body_hash, 2))),
            ("reason 3 naming the padded body", tagged(&bob, &carol, &fields(&bob, &carol, &body_hash, 3))),
        ];
        for (what, refusal) in cases {
            inject(&addr, &carol, refusal_env(&bob, refusal));
            assert!(carol.sync().dropped >= 1, "{what}: dropped");
            assert_eq!(handshake_of(&carol, &bob).as_deref(), Some(hs.as_slice()), "{what}: session kept");
            assert!(note(&carol, &bob).is_empty(), "{what}: no note");
        }

        if let Some(version) = other_bundle {
            put_bundle(&addr, &bob, bundle_of_version(&bob, version));
        }
        inject(&addr, &carol, refusal_env(&bob, valid.clone()));
        carol.sync();
        let restarted = handshake_of(&carol, &bob);
        assert_ne!(restarted.as_deref(), Some(hs.as_slice()), "the refused session is gone");
        if let Some(version) = other_bundle {
            assert_eq!(restarted, None, "no session from a bundle of another version");
            assert!(note(&carol, &bob).contains(note_says(version)), "{}", note(&carol, &bob));
        } else {
            assert!(restarted.is_some(), "restarted from the current bundle");
            assert!(note(&carol, &bob).is_empty());
        }

        // Replayed: names a handshake that is gone, so no second restart.
        inject(&addr, &carol, refusal_env(&bob, valid));
        assert!(carol.sync().dropped >= 1);
        assert_eq!(handshake_of(&carol, &bob), restarted, "at most one restart per refusal");
        relay.stop();
    }
}

/// `sync_conversations` against a bundle of another version: the text
/// stays queued with the note saying who has to update ("they have to
/// update it" for version 1, "update this app" for a later one) and no
/// session; once the bundle is one this build supports, the session starts,
/// the note goes, and the text is delivered.
#[test]
fn a_bundle_of_another_version_leaves_the_text_queued_with_a_note() {
    for (version, says) in [
        (1u8, "they have to update it"),
        (2, "they have to update it"),
        (4, "update this app"),
    ] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (bob, alice) = (Device::new(&addr, 2), Device::new(&addr, 3));
        meet(&bob, &alice);
        put_bundle(&addr, &bob, bundle_of_version(&bob, version));
        alice.net.chat_send(bob.pk.clone(), b"t1".to_vec(), "hello".into()).unwrap();
        for _ in 0..2 {
            alice.net.sync_conversations();
            let c = alice.net.conversation(bob.pk.clone()).unwrap();
            assert!(c.note.contains(note_says(version)) && c.note.contains(says), "{}", c.note);
            assert_eq!(c.session, ChatSessionState::None);
            let entries = alice.net.chat_entries(bob.pk.clone()).unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].state, S::Queued);
        }

        // Bob's round publishes his real bundle.
        bob.net.sync_conversations();
        for _ in 0..3 {
            alice.net.sync_conversations();
            bob.net.sync_conversations();
        }
        assert!(note(&alice, &bob).is_empty());
        let entries = alice.net.chat_entries(bob.pk.clone()).unwrap();
        assert_eq!(entries[0].state, S::Delivered);
        relay.stop();
    }
}

/// Over a V2 relay: Carol, authenticated as herself, stores a handshake of
/// a later version and draws exactly one refusal of reason 4. Neither a third
/// party authenticated as itself nor an unauthenticated connection can
/// store one naming Carol (`Unauthorized`), so nothing answers them.
#[test]
fn over_a_v2_relay_only_the_contact_itself_draws_a_refusal_of_reason_4() {
    const TIMEOUT: Duration = Duration::from_secs(5);
    let (relay, addr) = start_relay_v2();
    let text = addr.to_string();
    let (bob, carol, mallory) = (Device::new(&text, 2), Device::new(&text, 3), Device::new(&text, 4));
    meet(&bob, &carol);
    bob.net.publish_prekeys().unwrap();
    let auth_as = |conn: &mut Connection, d: &Device| {
        conn.authenticate(key(d), |auth_pk, out| assert!(d.core.identity_dh(auth_pk, out).unwrap()))
    };
    let unauthorized = |r: Result<(), ClientError>| matches!(r, Err(ClientError::Refused(ErrorCode::Unauthorized)));

    let forged = other_version_handshake(&carol, 3, 256, 0);
    let mut anonymous = Connection::connect_v2(&addr, TIMEOUT).unwrap();
    assert!(unauthorized(anonymous.send(key(&bob), forged.clone())));
    let mut as_mallory = Connection::connect_v2(&addr, TIMEOUT).unwrap();
    auth_as(&mut as_mallory, &mallory).unwrap();
    assert!(unauthorized(as_mallory.send(key(&bob), forged.clone())));
    assert!(relay.stored(&key(&bob)).is_empty());
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(refusals_for(&relay, &carol).is_empty() && refusals_for(&relay, &mallory).is_empty());
    assert!(note(&bob, &carol).is_empty());

    let mut as_carol = Connection::connect_v2(&addr, TIMEOUT).unwrap();
    auth_as(&mut as_carol, &carol).unwrap();
    as_carol.send(key(&bob), forged.clone()).unwrap();
    let r = bob.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let refusals = refusals_for(&relay, &carol);
    assert_eq!(refusals.len(), 1);
    let opened = carol.core.open_handshake_refusal(&refusals[0], &key(&bob)).unwrap().expect("checks");
    assert_eq!(opened.reason, crate::RefusalReason::UnsupportedVersion);
    assert_eq!(opened.handshake_hash, crate::handshake_hash(&forged[37..]));
    assert!(note(&bob, &carol).contains("newer version"));
    relay.stop();
}

/// Bob has an established session with Carol when a handshake of version 1
/// "from" her arrives: it is still refused with reason 4, the session
/// survives on both sides, Carol drops the refusal (it names no handshake
/// of hers), and Bob's note, written by the round's `sync`, is cleared by
/// the same `sync_conversations` round because a session exists, as every
/// note is.
#[test]
fn beside_an_established_session_reason_4_is_sent_and_the_session_survives() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (bob, carol) = (Device::new(&addr, 2), Device::new(&addr, 3));
    meet(&bob, &carol);
    bob.net.publish_prekeys().unwrap();
    carol.net.chat_send(bob.pk.clone(), b"t1".to_vec(), "hello".into()).unwrap();
    for _ in 0..4 {
        carol.net.sync_conversations();
        bob.net.sync_conversations();
    }
    let session = |a: &Device, b: &Device| a.net.conversation(b.pk.clone()).unwrap().session;
    assert_eq!(session(&bob, &carol), ChatSessionState::Established);
    assert_eq!(session(&carol, &bob), ChatSessionState::Established);

    // `sync` alone: the refusal is queued and sent, the note written.
    inject(&addr, &bob, other_version_handshake(&carol, 1, 256, 0));
    bob.sync();
    assert_eq!(refusals_for(&relay, &carol).len(), 1);
    assert!(note(&bob, &carol).contains("older version"));
    assert_eq!(session(&bob, &carol), ChatSessionState::Established);

    // A whole round: another one is refused once the interval allows, and
    // the note is set by its `sync`, then cleared in the same round.
    bob.net.set_refusal_interval(Duration::ZERO);
    inject(&addr, &bob, other_version_handshake(&carol, 1, 256, 1));
    bob.net.sync_conversations();
    assert_eq!(refusals_for(&relay, &carol).len(), 2);
    assert!(note(&bob, &carol).is_empty(), "cleared in the same round: a session exists");
    assert_eq!(session(&bob, &carol), ChatSessionState::Established);

    // Carol drops both refusals; texts still flow both ways.
    let r = carol.sync();
    assert!(r.dropped >= 2);
    assert_eq!(session(&carol, &bob), ChatSessionState::Established);
    carol.net.chat_send(bob.pk.clone(), b"t2".to_vec(), "again".into()).unwrap();
    for _ in 0..3 {
        carol.net.sync_conversations();
        bob.net.sync_conversations();
    }
    let delivered = carol
        .net
        .chat_entries(bob.pk.clone())
        .unwrap()
        .iter()
        .filter(|e| e.state == S::Delivered)
        .count();
    assert_eq!(delivered, 2);
    relay.stop();
}
