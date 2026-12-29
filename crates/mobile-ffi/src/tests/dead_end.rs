//! The dead end of `docs/PRE-CONFIRMATION-DESIGN.md` section 3 and its fix,
//! option D1 (section 3.4): when the user resolves a session conflict, the
//! phone gives up its own session and owes the contact a withdrawal notice
//! (`docs/NET-MESSAGING.md` section 6, reason 5). The contact, if its
//! session is a responder session made from exactly that handshake, gives
//! it up as a reset would, and the next round starts a session the first
//! phone accepts.
//!
//! The dead end, as the long test found it (seed 2729): B starts a session
//! and resets it; A starts its own; B's first message reaches A afterwards
//! and authenticates beside A's session, so A shows a conflict; A's user
//! resolves it, giving A's session up; B, which holds nothing, accepts A's
//! handshake still on the relay. Before D1 nothing told B, and each phone
//! waited on the session the other had given up.

use super::net_harness::*;
use super::*;
use crate::network::chat::{withdrawal_key, ChatEntryState as S, ChatSessionState};
use crate::network::wire::Envelope;

fn canary() -> String {
    String::from_utf8(CANARY.to_vec()).unwrap()
}

/// One `sync_conversations` per device, in order; none may report an error.
fn round(devices: &[&Device]) {
    for d in devices {
        let r = d.net.sync_conversations();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }
}

fn rounds(devices: &[&Device], n: usize) {
    for _ in 0..n {
        round(devices);
    }
}

fn meet(a: &Device, b: &Device) {
    a.net
        .add_named_contact(b.core.contact_card().unwrap(), "peer".into())
        .unwrap();
    b.net
        .add_named_contact(a.core.contact_card().unwrap(), "peer".into())
        .unwrap();
}

fn say(from: &Device, to: &Device, app_id: &str, text: &str) {
    from.net
        .chat_send(
            to.pk.clone(),
            app_id.as_bytes().to_vec(),
            format!("{text}{}", canary()),
        )
        .unwrap();
}

/// `from`'s conversation with `with`: (outgoing, state, text without canary).
fn chat(from: &Device, with: &Device) -> Vec<(bool, S, String)> {
    from.net
        .chat_entries(with.pk.clone())
        .unwrap()
        .into_iter()
        .map(|e| (e.outgoing, e.state, e.text.0.replace(&canary(), "")))
        .collect()
}

fn session(from: &Device, with: &Device) -> ChatSessionState {
    from.net.conversation(with.pk.clone()).unwrap().session
}

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

fn handle(of: &Device) -> u64 {
    core_crypto::session_handle::local_session_handle(&key(of))
}

/// Two fresh devices, the first with the greater identity key: the one
/// that may resolve a conflict.
fn two(addr: &str) -> (Device, Device) {
    let (x, y) = (Device::new(addr, 1), Device::new(addr, 2));
    if x.pk > y.pk {
        (x, y)
    } else {
        (y, x)
    }
}

/// The withdrawal `d` owes `to`, raw, if any.
fn owed(d: &Device, to: &Device) -> Option<Vec<u8>> {
    let store = d.core.store.lock().unwrap();
    match store.get(&withdrawal_key(&key(to))) {
        Ok(bytes) => Some(bytes),
        Err(StorageError::NotFound) => None,
        Err(e) => panic!("{e}"),
    }
}

/// Removes from `to`'s mailbox, and returns, the envelopes `pick` selects:
/// what anyone can do on the relay (no authentication, R-9).
fn take(
    relay: &relay::server::RelayHandle,
    addr: &str,
    to: &Device,
    pick: impl Fn(&Envelope) -> bool,
) -> Vec<Vec<u8>> {
    let (seqs, taken): (Vec<u64>, Vec<Vec<u8>>) = relay
        .stored(&key(to))
        .into_iter()
        .filter(|(_, e)| Envelope::decode(e).is_some_and(|e| pick(&e)))
        .unzip();
    relay::client::Connection::connect(addr, std::time::Duration::from_secs(2))
        .unwrap()
        .delete(key(to), seqs)
        .unwrap();
    taken
}

fn any(_: &Envelope) -> bool {
    true
}

/// A withdrawal notice: a refusal envelope whose reason byte is 5.
fn is_notice(e: &Envelope) -> bool {
    matches!(e, Envelope::Refusal { refusal, .. } if refusal.get(96) == Some(&5))
}

pub(super) fn notices(relay: &relay::server::RelayHandle, to: &Device) -> Vec<Vec<u8>> {
    relay
        .stored(&key(to))
        .into_iter()
        .filter(|(_, e)| Envelope::decode(e).is_some_and(|e| is_notice(&e)))
        .map(|(_, e)| e)
        .collect()
}

/// A and B (A the greater key) with an established session and a text
/// each way, as before the scenario's resets.
fn established(addr: &str) -> (Device, Device) {
    let (a, b) = two(addr);
    meet(&a, &b);
    round(&[&a, &b]);
    say(&a, &b, "a0", "before");
    say(&b, &a, "b0", "before");
    rounds(&[&a, &b], 3);
    assert_eq!(session(&a, &b), ChatSessionState::Established);
    assert_eq!(session(&b, &a), ChatSessionState::Established);
    (a, b)
}

/// Seed 2729's six events, made deterministic ("reset A, reset B, round B,
/// A holds, reset B, round A", D-416), then the calm that follows: A shows
/// the conflict and its user resolves it. Returns when A waits for B's
/// session and owes B the withdrawal of the handshake it gave up (named
/// in the record); B holds nothing yet, and A's handshake and first
/// message are on the relay for B.
pub(super) fn into_dead_end(relay: &relay::server::RelayHandle, addr: &str) -> (Device, Device, [u8; 32]) {
    let (a, b) = established(addr);
    a.net.reset_session(b.pk.clone()).unwrap();
    b.net.reset_session(a.pk.clone()).unwrap();
    // B starts a session; the relay holds back what B sent A.
    round(&[&b]);
    let held = take(relay, addr, &a, any);
    assert!(!held.is_empty(), "B sent its handshake and first message");
    b.net.reset_session(a.pk.clone()).unwrap();
    // A starts its own session before B's arrives.
    round(&[&a]);
    assert_eq!(session(&a, &b), ChatSessionState::AwaitingPeer);
    let hs = a.core.initiator_handshake(handle(&b)).unwrap().expect("A's own session");
    for env in held {
        inject(addr, &a, env);
    }
    round(&[&a]);
    assert_eq!(session(&a, &b), ChatSessionState::Conflict { can_resolve: true });
    a.net.resolve_session_conflict(b.pk.clone()).unwrap();
    assert_eq!(session(&a, &b), ChatSessionState::AwaitingPeerSession);
    let named = crate::handshake_identity(&hs);
    assert_eq!(owed(&a, &b), Some(named.to_vec()), "recorded before the session went");
    assert!(!b.core.has_session(handle(&a)).unwrap());
    (a, b, named)
}

/// Both established on one session, with a new text each way delivered.
fn both_talk(a: &Device, b: &Device, tag: &str) {
    assert_eq!(session(a, b), ChatSessionState::Established, "{tag}");
    assert_eq!(session(b, a), ChatSessionState::Established, "{tag}");
    say(a, b, &format!("a-{tag}"), &format!("from a {tag}"));
    say(b, a, &format!("b-{tag}"), &format!("from b {tag}"));
    rounds(&[a, b], 3);
    assert_eq!(
        chat(a, b).iter().find(|e| e.0 && e.2 == format!("from a {tag}")).map(|e| e.1),
        Some(S::Delivered),
        "{tag}"
    );
    assert_eq!(
        chat(b, a).iter().find(|e| e.0 && e.2 == format!("from b {tag}")).map(|e| e.1),
        Some(S::Delivered),
        "{tag}"
    );
    assert!(chat(b, a).contains(&(false, S::Received, format!("from a {tag}"))), "{tag}");
    assert!(chat(a, b).contains(&(false, S::Received, format!("from b {tag}"))), "{tag}");
}

/// Seed 2729 as a scripted test. B accepts A's given-up session; A's next
/// round sends the withdrawal; B gives that session up, shows that the
/// contact started again, and starts a new one, which A accepts. The
/// record is gone once A holds B's session, and a text goes each way.
#[test]
fn the_dead_end_of_seed_2729_ends_with_both_established() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);

    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "B took A's given-up session");
    round(&[&a]);
    assert_eq!(notices(&relay, &b).len(), 1, "A sent the withdrawal");
    round(&[&b]);
    assert!(b.net.conversation(a.pk.clone()).unwrap().peer_reset, "B shows the contact started again");
    rounds(&[&a, &b], 3);
    assert_eq!(owed(&a, &b), None, "A holds B's session: nothing owed");
    both_talk(&a, &b, "after");
    assert_eq!(relay.canary_hits(), 0);
    relay.stop();
}

/// Five of the ten dead-end seeds, with the shortest event lists found for
/// them (`docs/PRE-CONFIRMATION-DESIGN.md` section 3.1), in the test that
/// runs on every build. Before D1 each ended A `AwaitingPeerSession`, B
/// `Established`, and the calm never settled.
#[cfg(unix)]
#[test]
fn five_dead_end_seeds_pass() {
    use super::soak::{generate, run, shape};
    let seeds: [(u64, &[usize]); 5] = [
        (1179, &[29, 176, 193, 199, 200, 201, 202, 212, 213, 216, 222]),
        (2729, &[55, 56, 60, 382, 385, 386]),
        (3103, &[120, 201, 207, 208, 229, 235, 237, 238]),
        (12358, &[31, 73, 199, 208, 278, 280, 298]),
        (12816, &[1, 2, 6, 8, 28, 157, 240, 247]),
    ];
    for (seed, keep) in seeds {
        let shape = shape(seed, 400);
        let all = generate(seed, shape);
        let events: Vec<_> = keep.iter().map(|&i| all[i]).collect();
        if let Err(f) = run(seed, shape, &events) {
            panic!("seed {seed}: {}: {}", f.kind, f.detail);
        }
    }
}

/// The relay loses the notice: A, still holding no session with B, sends
/// it again in a later round, and B acts on that one.
#[test]
fn a_notice_the_relay_lost_is_sent_again() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    round(&[&b, &a]);
    let lost = take(&relay, &addr, &b, is_notice);
    assert_eq!(lost.len(), 1);
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "nothing told B");
    round(&[&a]);
    assert_eq!(notices(&relay, &b).len(), 1, "sent again");
    rounds(&[&b, &a], 3);
    both_talk(&a, &b, "after");
    relay.stop();
}

/// Seed 3103's start: the relay holds A's envelopes to B, so both start at
/// the same time; B's first message reaches A, A's user resolves, and A's
/// next round sends the withdrawal. Returns A's held envelopes to B (its
/// handshake and first message), and B's mailbox holds only the notice.
fn both_started_and_resolved(relay: &relay::server::RelayHandle, addr: &str) -> (Device, Device, Vec<Vec<u8>>) {
    let (a, b) = established(addr);
    a.net.reset_session(b.pk.clone()).unwrap();
    b.net.reset_session(a.pk.clone()).unwrap();
    round(&[&b]);
    let to_a = take(relay, addr, &a, any);
    round(&[&a]);
    let mut to_b = take(relay, addr, &b, any);
    assert!(!to_b.is_empty(), "A's handshake and first message, held");
    for env in to_a {
        inject(addr, &a, env);
    }
    round(&[&a]);
    assert_eq!(session(&a, &b), ChatSessionState::Conflict { can_resolve: true });
    // Still held: what A sent again in that round.
    to_b.extend(take(relay, addr, &b, any));
    a.net.resolve_session_conflict(b.pk.clone()).unwrap();
    round(&[&a]);
    assert_eq!(notices(relay, &b).len(), 1);
    assert_eq!(relay.stored(&key(&b)).len(), 1, "only the notice");
    (a, b, to_b)
}

/// The notice reaches B before B holds the session it names (seed 3103:
/// B reset only after A's Resolve). B drops it: its session is still its
/// own. B's user then resets, and B accepts A's handshake, released now.
/// A sends the notice again while it holds no session, and B acts on that
/// one.
#[test]
fn a_notice_before_the_session_it_names_is_sent_again() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, to_b) = both_started_and_resolved(&relay, &addr);
    let r = b.net.sync_conversations();
    assert!(r.dropped >= 1, "B's session is its own: {r:?}");
    assert!(b.core.initiator_handshake(handle(&a)).unwrap().is_some(), "kept");
    assert!(notices(&relay, &b).is_empty(), "taken off the relay");
    // The relay also holds what B sent A in that round (B's handshake again):
    // otherwise A accepts B's session before B gives it up (the next test).
    take(&relay, &addr, &a, any);

    b.net.reset_session(a.pk.clone()).unwrap();
    for env in to_b {
        inject(&addr, &b, env);
    }
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "B took A's given-up session");
    round(&[&a]);
    assert_eq!(notices(&relay, &b).len(), 1, "sent again");
    rounds(&[&b, &a], 4);
    both_talk(&a, &b, "after");
    relay.stop();
}

/// As above, but B's handshake, sent again while B still held its session,
/// is still in A's mailbox when B's user resets and B accepts A's given-up
/// handshake. A's next round sends the notice before it reads the mailbox,
/// then accepts that late copy of B's given-up session, which ends the
/// record. B acts on the notice and starts again, and A takes B's new
/// session as a restart of the one it holds.
#[test]
fn a_late_copy_of_the_contacts_given_up_session_does_not_stop_the_notice() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, to_b) = both_started_and_resolved(&relay, &addr);
    round(&[&b]);
    assert!(!relay.stored(&key(&a)).is_empty(), "B's handshake again, for A");
    b.net.reset_session(a.pk.clone()).unwrap();
    for env in to_b {
        inject(&addr, &b, env);
    }
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "B took A's given-up session");
    round(&[&a]);
    assert_eq!(owed(&a, &b), None, "A took B's given-up session");
    assert_eq!(notices(&relay, &b).len(), 1, "sent before the mailbox was read");
    rounds(&[&b, &a], 6);
    both_talk(&a, &b, "after");
    relay.stop();
}

/// What D1 does not end (`docs/NET-MESSAGING.md` section 8): as above, but
/// the notice does not reach B (the relay withholds it; with a real
/// retransmission interval it may also simply not be due again in that
/// round). Each phone holds the session the other gave up, both show it
/// established, and no text is read: A owes nothing any more (it holds a
/// session B's message authenticated on), and B gave up its own session by
/// a reset, which sends no notice. A reset on either phone ends it, as
/// before D1.
#[test]
fn two_given_up_sessions_held_crosswise_still_need_a_reset() {
    for who_resets in ["b", "a"] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (a, b, to_b) = both_started_and_resolved(&relay, &addr);
        round(&[&b]);
        b.net.reset_session(a.pk.clone()).unwrap();
        for env in to_b {
            inject(&addr, &b, env);
        }
        round(&[&b]);
        round(&[&a]);
        assert_eq!(owed(&a, &b), None, "{who_resets}: A holds B's given-up session");
        assert_eq!(take(&relay, &addr, &b, is_notice).len(), 1, "{who_resets}: withheld");
        say(&a, &b, "a1", "stuck a");
        say(&b, &a, "b1", "stuck b");
        rounds(&[&a, &b], 6);
        assert_eq!(session(&a, &b), ChatSessionState::Established, "{who_resets}");
        assert_eq!(session(&b, &a), ChatSessionState::Established, "{who_resets}");
        assert_eq!(chat(&a, &b).last().unwrap(), &(true, S::Transmitted, "stuck a".into()), "{who_resets}");
        assert_eq!(chat(&b, &a).last().unwrap(), &(true, S::Transmitted, "stuck b".into()), "{who_resets}");

        if who_resets == "b" {
            b.net.reset_session(a.pk.clone()).unwrap();
        } else {
            a.net.reset_session(b.pk.clone()).unwrap();
        }
        rounds(&[&a, &b], 6);
        both_talk(&a, &b, who_resets);
        relay.stop();
    }
}

/// A notice replayed after it was acted on changes nothing: B's session is
/// now its own (an initiator session) or one made from another handshake,
/// so the notice names nothing B holds. (The relay stores identical bytes
/// once, and a notice is the same bytes each time it is made, so a
/// duplicate in the mailbox is a replay after the first was deleted.)
#[test]
fn a_replayed_notice_changes_nothing() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    round(&[&b, &a]);
    let notice = notices(&relay, &b).pop().expect("sent");
    round(&[&b]);
    rounds(&[&a, &b], 3);
    both_talk(&a, &b, "first");
    let before = chat(&b, &a);

    inject(&addr, &b, notice.clone());
    let r = b.net.sync_conversations();
    assert!(r.dropped >= 1, "{r:?}");
    assert_eq!(session(&b, &a), ChatSessionState::Established);
    assert_eq!(chat(&b, &a), before, "no text given up");
    both_talk(&a, &b, "second");

    // Later B resets and A accepts B's new session; the old notice names
    // neither.
    b.net.reset_session(a.pk.clone()).unwrap();
    rounds(&[&b, &a], 3);
    inject(&addr, &b, notice);
    let r = b.net.sync_conversations();
    assert!(r.dropped >= 1, "{r:?}");
    both_talk(&a, &b, "third");
    relay.stop();
}

/// Notices B must drop while it holds the session A gave up: one naming
/// another handshake (A's genuine key); one "from" A whose tag was made
/// with another key (a third contact's); one from a third contact naming
/// A's handshake; one whose envelope names a sender that is no contact.
/// B keeps the session and the dead end stays (only A's own notice ends
/// it, which the relay here withholds), and then the genuine one ends it.
#[test]
fn a_forged_notice_changes_nothing() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, named) = into_dead_end(&relay, &addr);
    let c = Device::new(&addr, 3);
    meet(&b, &c);
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established);

    let mut other = named;
    other[0] ^= 1;
    let wrong_handshake = a.core.make_withdrawal_notice(key(&b), other).unwrap().unwrap();
    // C's tag over fields that name A as the sender.
    let mut wrong_key = c.core.make_withdrawal_notice(key(&b), named).unwrap().unwrap();
    wrong_key[..32].copy_from_slice(&key(&a));
    let from_c = c.core.make_withdrawal_notice(key(&b), named).unwrap().unwrap();
    let stranger = Device::new(&addr, 4);
    let unknown = stranger.core.make_withdrawal_notice(key(&b), named).unwrap().unwrap();
    for (sender, refusal) in [
        (key(&a), wrong_handshake),
        (key(&a), wrong_key),
        (key(&c), from_c.clone()),
        (key(&a), from_c),
        (key(&stranger), unknown),
    ] {
        inject(&addr, &b, Envelope::Refusal { sender, refusal }.encode());
    }
    let r = b.net.sync_conversations();
    assert!(r.dropped >= 5, "{r:?}");
    assert_eq!(session(&b, &a), ChatSessionState::Established);
    assert!(!b.net.conversation(a.pk.clone()).unwrap().peer_reset);
    assert_eq!(
        b.core.initiator_handshake(handle(&a)).unwrap(),
        None,
        "still the responder session made from A's handshake"
    );

    // The genuine notice, withheld until now.
    a.net.sync_conversations();
    take(&relay, &addr, &b, is_notice);
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "the dead end, as before D1");
    rounds(&[&a, &b], 4);
    both_talk(&a, &b, "after");
    relay.stop();
}

/// A withdrawal and a refusal share a format and a key (the refusal MAC of
/// the ordered pair), and cannot pass for each other or be returned to
/// their sender: the reason byte is under the tag; the fields name the
/// sender and the receiver, which `open` checks against the pinned key and
/// its own, and the tag covers them. (That the tag key's info orders the
/// two keys is tested in `core_crypto::refusal_mac`.)
#[test]
fn a_withdrawal_and_a_refusal_cannot_pass_for_each_other() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = two(&addr);
    meet(&a, &b);
    let named = [7u8; 32];

    let notice = a.core.make_withdrawal_notice(key(&b), named).unwrap().unwrap();
    let opened = b.core.open_handshake_refusal(&notice, &key(&a)).unwrap().expect("opens at B");
    assert_eq!(opened.reason, crate::RefusalReason::Withdrawn);
    assert_eq!(opened.handshake_hash, named);
    // Returned to its sender, as from B: the fields name A as the sender.
    assert_eq!(a.core.open_handshake_refusal(&notice, &key(&b)).unwrap(), None);
    // Its fields swapped to name B as the sender, the tag kept: the tag
    // covers the fields.
    let mut swapped = notice.clone();
    swapped[..32].copy_from_slice(&key(&b));
    swapped[32..64].copy_from_slice(&key(&a));
    assert_eq!(a.core.open_handshake_refusal(&swapped, &key(&b)).unwrap(), None);
    assert_eq!(b.core.open_handshake_refusal(&swapped, &key(&a)).unwrap(), None);
    // Its reason turned into a refusal's, and a refusal's into 5.
    for reason in 1..=4u8 {
        let mut flipped = notice.clone();
        flipped[96] = reason;
        assert_eq!(b.core.open_handshake_refusal(&flipped, &key(&a)).unwrap(), None, "{reason}");
    }
    let refusal = a
        .core
        .make_handshake_refusal(key(&b), b"any handshake", crate::RefusalReason::StaleSignedPrekey)
        .unwrap()
        .unwrap();
    assert!(b.core.open_handshake_refusal(&refusal, &key(&a)).unwrap().is_some());
    let mut as_notice = refusal.clone();
    as_notice[96] = 5;
    assert_eq!(b.core.open_handshake_refusal(&as_notice, &key(&a)).unwrap(), None);
    assert_eq!(b.core.open_handshake_refusal(&refusal, &key(&b)).unwrap(), None);

    // In a round: a withdrawal naming B's own unconfirmed session (an
    // initiator session) is dropped, where a refusal of it would restart it.
    round(&[&a, &b]);
    say(&b, &a, "b1", "hello");
    round(&[&b]);
    let hs = b.core.initiator_handshake(handle(&a)).unwrap().expect("B's own session");
    take(&relay, &addr, &a, any);
    let notice = a
        .core
        .make_withdrawal_notice(key(&b), crate::handshake_identity(&hs))
        .unwrap()
        .unwrap();
    // Named both ways: as a withdrawal names a handshake, and as a refusal
    // of it does.
    let as_refused = a
        .core
        .seal_refusal(key(&b), handshake_hash(&hs), crate::RefusalReason::Withdrawn)
        .unwrap()
        .unwrap();
    for refusal in [notice, as_refused] {
        inject(&addr, &b, Envelope::Refusal { sender: key(&a), refusal }.encode());
    }
    let r = b.net.sync_conversations();
    assert!(r.dropped >= 2, "{r:?}");
    assert_eq!(b.core.initiator_handshake(handle(&a)).unwrap(), Some(hs.clone()), "kept");
    assert!(!b.net.conversation(a.pk.clone()).unwrap().peer_reset);

    // And a refusal naming exactly the handshake a responder session came
    // from, by the identity a withdrawal would carry, gives nothing up: B,
    // the responder, keeps A's session.
    let relay2 = start_relay();
    let addr2 = relay2.addr().to_string();
    let (a2, b2, named2) = into_dead_end(&relay2, &addr2);
    round(&[&b2]);
    take(&relay2, &addr2, &b2, any);
    for reason in [
        crate::RefusalReason::StaleSignedPrekey,
        crate::RefusalReason::OneTimePrekeyUnavailable,
        crate::RefusalReason::UnsupportedVersion,
    ] {
        let refusal = a2.core.seal_refusal(key(&b2), named2, reason).unwrap().unwrap();
        inject(&addr2, &b2, Envelope::Refusal { sender: key(&a2), refusal }.encode());
    }
    let r = b2.net.sync_conversations();
    assert!(r.dropped >= 3, "{r:?}");
    assert_eq!(session(&b2, &a2), ChatSessionState::Established);
    assert!(!b2.net.conversation(a2.pk.clone()).unwrap().peer_reset);
    relay.stop();
    relay2.stop();
}

/// A build before D1 reads reason 5 as unknown and drops the notice: the
/// dead end stays as it was, and a reset on either phone still ends it.
#[test]
fn a_build_that_drops_the_notice_stays_in_the_dead_end_until_a_reset() {
    for who_resets in ["b", "a"] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (a, b, _) = into_dead_end(&relay, &addr);
        b.net.set_ignore_withdrawals(true);
        say(&b, &a, "b1", "unread");
        rounds(&[&b, &a], 6);
        assert_eq!(session(&a, &b), ChatSessionState::AwaitingPeerSession, "{who_resets}");
        assert_eq!(session(&b, &a), ChatSessionState::Established, "{who_resets}");
        assert!(!chat(&a, &b).contains(&(false, S::Received, "unread".into())), "{who_resets}");
        assert!(owed(&a, &b).is_some(), "{who_resets}: still owed, still sent");

        if who_resets == "b" {
            b.net.reset_session(a.pk.clone()).unwrap();
        } else {
            a.net.reset_session(b.pk.clone()).unwrap();
        }
        rounds(&[&a, &b], 6);
        both_talk(&a, &b, who_resets);
        relay.stop();
    }
}

/// A reset on the waiting phone ends the wait, and the notice with it: A's
/// new session replaces the one B holds (option B). Were the notice still
/// sent, B could read it before A's new handshake and start a session of
/// its own beside A's, a conflict for the users to resolve again. The
/// record stays until B holds A's new session.
#[test]
fn a_reset_on_the_waiting_phone_stops_the_notice() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established);
    round(&[&a]);
    assert_eq!(take(&relay, &addr, &b, is_notice).len(), 1, "withheld so far");
    round(&[&b]);
    a.net.reset_session(b.pk.clone()).unwrap();
    say(&a, &b, "a1", "after the reset");
    round(&[&a]);
    assert!(notices(&relay, &b).is_empty(), "no notice after the reset");
    assert!(owed(&a, &b).is_some(), "kept until B holds A's new session");
    // The relay holds A's new handshake back for one round of B: a notice
    // sent after the reset would be read first, and B would start a
    // session of its own beside A's new one.
    let held = take(&relay, &addr, &b, |e| !is_notice(e));
    assert!(!held.is_empty(), "A's new handshake");
    let r = b.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    for env in held {
        inject(&addr, &b, env);
    }
    for _ in 0..4 {
        round(&[&b]);
        round(&[&a]);
        for (x, y) in [(&a, &b), (&b, &a)] {
            assert!(
                !matches!(session(x, y), ChatSessionState::Conflict { .. }),
                "no conflict to resolve again"
            );
        }
    }
    assert_eq!(owed(&a, &b), None);
    assert!(chat(&a, &b).contains(&(true, S::Delivered, "after the reset".into())));
    both_talk(&a, &b, "after");
    relay.stop();
}

/// Deleting the contact deletes the withdrawal owed to it.
#[test]
fn the_withdrawal_goes_with_the_contact() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    a.net.delete_contact(b.pk.clone()).unwrap();
    assert_eq!(owed(&a, &b), None);
    let r = a.net.sync_conversations();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(notices(&relay, &b).is_empty(), "nothing sent to a deleted contact");
    relay.stop();
}

/// Process death at each new step that writes: on A, after the withdrawal
/// is recorded and at each step of giving the session up, and after the
/// notice is sent; on B, at each step of giving the session up. After the
/// restart the step repeats, or the next round completes it, and both end
/// established with a text each way.
#[cfg(unix)]
#[test]
fn process_death_at_each_new_step_repeats_safely() {
    use super::network_crash::run_child;
    for point in ["resolve_after_withdrawal", "resolve_after_mark", "resolve_after_abandon"] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (a, b) = established(&addr);
        a.net.reset_session(b.pk.clone()).unwrap();
        b.net.reset_session(a.pk.clone()).unwrap();
        round(&[&b]);
        let held = take(&relay, &addr, &a, any);
        b.net.reset_session(a.pk.clone()).unwrap();
        round(&[&a]);
        let hs = a.core.initiator_handshake(handle(&b)).unwrap().unwrap();
        for env in held {
            inject(&addr, &a, env);
        }
        round(&[&a]);
        assert_eq!(session(&a, &b), ChatSessionState::Conflict { can_resolve: true });
        run_child(&a, &addr, "resolve", Some(point), &b.pk);
        let a = a.restart(&addr);
        assert_eq!(
            owed(&a, &b),
            Some(crate::handshake_identity(&hs).to_vec()),
            "{point}: recorded before the death"
        );
        if a.core.has_session(handle(&b)).unwrap() {
            // The session not yet removed: the user resolves again.
            a.net.resolve_session_conflict(b.pk.clone()).unwrap();
        }
        assert_eq!(session(&a, &b), ChatSessionState::AwaitingPeerSession, "{point}");
        rounds(&[&b, &a], 6);
        both_talk(&a, &b, point);
        relay.stop();
    }

    // A dies right after sending the notice: it sends it again after the
    // restart (the schedule is in memory). The notice is the same bytes,
    // which the relay stores once; B acts on it once.
    {
        let point = "withdrawal_after_send";
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (a, b, _) = into_dead_end(&relay, &addr);
        round(&[&b]);
        run_child(&a, &addr, "chat_sync", Some(point), &b.pk);
        let a = a.restart(&addr);
        assert_eq!(notices(&relay, &b).len(), 1, "{point}: sent before the death");
        let r = a.net.sync_conversations();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(r.published >= 1, "{point}: sent again: {r:?}");
        assert_eq!(notices(&relay, &b).len(), 1, "{point}: the same bytes, stored once");
        rounds(&[&b, &a], 6);
        both_talk(&a, &b, point);
        relay.stop();
    }

    for point in ["withdrawn_after_mark", "withdrawn_after_abandon", "withdrawn_after_retire"] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (a, b, _) = into_dead_end(&relay, &addr);
        say(&b, &a, "b1", "on the given-up session");
        round(&[&b, &a]);
        assert_eq!(notices(&relay, &b).len(), 1);
        run_child(&b, &addr, "chat_sync", Some(point), &a.pk);
        let b = b.restart(&addr);
        rounds(&[&b, &a], 6);
        both_talk(&a, &b, point);
        assert_eq!(
            chat(&b, &a).iter().find(|e| e.2 == "on the given-up session").map(|e| e.1),
            Some(S::NotDelivered),
            "{point}: given up with the session"
        );
        relay.stop();
    }
}

/// A dies after the withdrawal is recorded but before its session goes,
/// and the user does not resolve again. While A still holds the session
/// the record names, no notice is sent: B, which accepts that session,
/// keeps it, its text on it is delivered, and the record ends once A reads
/// B on it (the conflict clears by itself, as before D1).
#[cfg(unix)]
#[test]
fn no_notice_while_the_session_it_names_is_still_held() {
    use super::network_crash::run_child;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = established(&addr);
    a.net.reset_session(b.pk.clone()).unwrap();
    b.net.reset_session(a.pk.clone()).unwrap();
    round(&[&b]);
    let held = take(&relay, &addr, &a, any);
    b.net.reset_session(a.pk.clone()).unwrap();
    round(&[&a]);
    let hs = a.core.initiator_handshake(handle(&b)).unwrap().unwrap();
    for env in held {
        inject(&addr, &a, env);
    }
    round(&[&a]);
    assert_eq!(session(&a, &b), ChatSessionState::Conflict { can_resolve: true });
    run_child(&a, &addr, "resolve", Some("resolve_after_withdrawal"), &b.pk);
    let a = a.restart(&addr);
    assert_eq!(owed(&a, &b), Some(crate::handshake_identity(&hs).to_vec()));
    assert_eq!(a.core.initiator_handshake(handle(&b)).unwrap(), Some(hs), "still held");

    round(&[&a]);
    assert!(notices(&relay, &b).is_empty(), "nothing while A holds the session");
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established);
    say(&b, &a, "b1", "on A's session");
    for _ in 0..3 {
        round(&[&a]);
        assert!(notices(&relay, &b).is_empty(), "still nothing");
        round(&[&b]);
    }
    assert_eq!(owed(&a, &b), None, "A read B on the session the record named");
    assert!(!b.net.conversation(a.pk.clone()).unwrap().peer_reset);
    assert!(chat(&b, &a).contains(&(true, S::Delivered, "on A's session".into())));
    both_talk(&a, &b, "after");
    relay.stop();
}

/// A meta record of the contact owed a notice that cannot be read counts as
/// no wait, and does not stop the round before the mailbox: no notice goes
/// out, and the round still fetches what another contact sent.
#[test]
fn a_damaged_record_of_the_contact_owed_a_notice_does_not_stop_the_round() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    let c = Device::new(&addr, 3);
    meet(&a, &c);
    say(&c, &a, "c1", "from c");
    round(&[&c]);
    let hex: String = b.pk.iter().map(|x| format!("{x:02x}")).collect();
    a.core
        .store
        .lock()
        .unwrap()
        .put(&format!("chat-meta:v1/{hex}"), &[0xff; 3])
        .unwrap();
    let r = a.net.sync_conversations();
    assert!(notices(&relay, &b).is_empty(), "{r:?}");
    assert!(chat(&a, &c).contains(&(false, S::Received, "from c".into())), "{r:?}");
    relay.stop();
}

/// Resolving a conflict leaves the conversation waiting for the contact's
/// session with no banner the user did not cause (identity changed,
/// handshake refused, the contact restarted), also after the next round.
#[test]
fn resolving_a_conflict_raises_no_other_banner() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    for when in ["after the resolve", "after a round"] {
        let c = a.net.conversation(b.pk.clone()).unwrap();
        assert_eq!(c.session, ChatSessionState::AwaitingPeerSession, "{when}");
        assert!(!c.identity_mismatch, "{when}");
        assert!(!c.handshake_refused, "{when}");
        assert!(!c.peer_reset, "{when}");
        round(&[&a]);
    }
    relay.stop();
}

/// A contact the relay refused (a full mailbox) gets no notice while its
/// wait lasts, as it gets no other envelope: one refused SEND, then nothing
/// until the wait is over. Then the notice goes out, B acts on it, and the
/// two start again. Waits here: 1.5 s, so the second round surely falls
/// within it.
#[test]
fn a_refused_contact_gets_no_notice_while_it_waits() {
    const LIMIT: usize = 8;
    let relay = relay::server::serve(
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        relay::server::RelayConfig {
            max_mailbox: LIMIT,
            canary: Some(CANARY.to_vec()),
            ..relay::server::RelayConfig::default()
        },
    )
    .unwrap();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    // B's mailbox, filled up with envelopes B drops as malformed.
    for i in relay.stored(&key(&b)).len()..LIMIT {
        inject(&addr, &b, vec![i as u8; 10]);
    }
    let net = crate::network::NetworkMessenger::new(a.core.clone(), addr.clone(), 1500, 2000);
    let r = net.sync();
    assert_eq!(r.errors, ["relay refused 1 recipient: Full"], "the notice, refused");
    assert_eq!(net.refusals_in_a_row(&key(&b)), 1);
    let r = net.sync();
    assert!(r.errors.is_empty(), "nothing sent to B while it waits: {r:?}");
    assert_eq!(net.refusals_in_a_row(&key(&b)), 1);
    assert!(notices(&relay, &b).is_empty());

    // B reads its mailbox, which empties it (and accepts A's given-up
    // session). Once the wait is over, A's next round sends the notice.
    round(&[&b]);
    std::thread::sleep(std::time::Duration::from_millis(1600));
    let r = net.sync();
    assert!(r.errors.is_empty(), "{r:?}");
    assert_eq!(notices(&relay, &b).len(), 1);
    rounds(&[&b, &a], 3);
    both_talk(&a, &b, "after");
    relay.stop();
}

/// A withdrawal owed in a round whose budget is spent is not sent in that
/// round, and is sent in the next.
#[test]
fn a_withdrawal_past_the_rounds_budget_goes_out_in_the_next_round() {
    use std::time::Duration;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b, _) = into_dead_end(&relay, &addr);
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "B took A's given-up session");

    a.net.set_limits(Duration::from_secs(30), Duration::ZERO, Duration::from_secs(300));
    let r = a.net.sync();
    assert_eq!(r.errors, vec![crate::network::BUDGET_EXHAUSTED], "only the budget ended it");
    assert!(owed(&a, &b).is_some(), "still owed");
    assert!(notices(&relay, &b).is_empty(), "not sent past the budget");

    a.net.set_limits(Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(300));
    let r = a.net.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(notices(&relay, &b).len(), 1, "sent in the next round");
    relay.stop();
}

/// A and B (B the smaller key, which may not resolve a conflict) start a
/// session each at once; B's user resets, and the app dies at `point`.
/// Returns the devices, B started again, before any further round of B.
#[cfg(unix)]
fn reset_cut_off(addr: &str, relay: &relay::server::RelayHandle, point: &str) -> (Device, Device) {
    let (a, b) = two(addr);
    meet(&a, &b);
    round(&[&a, &b]);
    say(&b, &a, "b1", "one");
    round(&[&b]);
    let late = take(relay, addr, &a, any);
    assert!(!late.is_empty());
    say(&a, &b, "a1", "two");
    round(&[&a]);
    for e in late {
        inject(addr, &a, e);
    }
    super::network_crash::run_child(&b, addr, "reset", Some(point), &a.pk);
    let b = b.restart(addr);
    (a, b)
}

/// Both hold one session and a text passes each way, with no user action
/// but A's resolution of a conflict it is shown.
#[cfg(unix)]
fn talks_again(a: &Device, b: &Device, what: &str) {
    let settle = |n| {
        for _ in 0..n {
            for d in [a, b] {
                d.net.set_refusal_interval(std::time::Duration::ZERO);
                d.net.set_restart_interval(std::time::Duration::ZERO);
                round(&[d]);
            }
            if session(a, b) == (ChatSessionState::Conflict { can_resolve: true }) {
                a.net.resolve_session_conflict(b.pk.clone()).unwrap();
            }
        }
    };
    settle(8);
    assert_eq!(session(a, b), ChatSessionState::Established, "{what}");
    assert_eq!(session(b, a), ChatSessionState::Established, "{what}");
    say(a, b, "a9", "from a");
    say(b, a, "b9", "from b");
    settle(3);
    assert!(chat(b, a).contains(&(false, S::Received, "from a".into())), "{what}");
    assert!(chat(a, b).contains(&(false, S::Received, "from b".into())), "{what}");
    assert!(chat(a, b).contains(&(true, S::Delivered, "from a".into())), "{what}");
    assert!(chat(b, a).contains(&(true, S::Delivered, "from b".into())), "{what}");
}

/// The app dies inside `reset_session` after the session's first message was
/// abandoned and before the session was removed, while the contact started
/// one too. The next round completes the reset by itself. Before this, the
/// round recorded a conflict only the contact may resolve, whose resolution
/// waited for that first message for good, and refused a second reset.
#[cfg(unix)]
#[test]
fn a_reset_cut_off_beside_the_contacts_own_start_is_completed_by_the_round() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = reset_cut_off(&addr, &relay, "reset_after_abandon");
    assert_eq!(session(&b, &a), ChatSessionState::AwaitingPeer, "the session is left");
    talks_again(&a, &b, "round");
    assert!(chat(&b, &a).contains(&(true, S::NotDelivered, "one".into())));
    relay.stop();
}

/// The same with the conflict already recorded, as a build before the fix
/// left it: the second reset is not refused, and the round alone is enough.
#[cfg(unix)]
#[test]
fn a_cut_off_reset_is_completed_also_under_a_recorded_conflict() {
    const FLAG_CONFLICT: u8 = 16;
    // The switch's wait can stay beside a session a refusal made start.
    const FLAG_ACCEPT_ONLY_AND_SWITCH_WAIT: u8 = 4 | 128;
    for (reset_again, flags) in [
        (true, FLAG_CONFLICT),
        (false, FLAG_CONFLICT),
        (false, FLAG_CONFLICT | FLAG_ACCEPT_ONLY_AND_SWITCH_WAIT),
    ] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (a, b) = reset_cut_off(&addr, &relay, "reset_after_abandon");
        b.net.set_flags_for_test(&a.pk, flags);
        assert_eq!(session(&b, &a), ChatSessionState::Conflict { can_resolve: false });
        if reset_again {
            b.net.reset_session(a.pk.clone()).unwrap();
            assert_eq!(session(&b, &a), ChatSessionState::None);
            // The conflict went with the session: with nothing from the
            // contact on the relay, the new start shows none.
            take(&relay, &addr, &b, any);
            round(&[&b]);
            assert_eq!(session(&b, &a), ChatSessionState::AwaitingPeer);
        }
        talks_again(&a, &b, &format!("reset again {reset_again}, flags {flags}"));
        relay.stop();
    }
}

/// A death before anything is abandoned leaves a session the contact can
/// still accept: the round does not give it up, and under a conflict the
/// reset stays refused.
#[cfg(unix)]
#[test]
fn a_reset_cut_off_before_the_first_message_goes_keeps_the_session() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = reset_cut_off(&addr, &relay, "reset_after_mark");
    let before = b.core.initiator_handshake(handle(&a)).unwrap().expect("our start");
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Conflict { can_resolve: false });
    assert_eq!(b.core.initiator_handshake(handle(&a)).unwrap(), Some(before));
    assert!(matches!(b.net.reset_session(a.pk.clone()), Err(CoreError::InvalidArgument { .. })));
    talks_again(&a, &b, "kept");
    relay.stop();
}

/// A conflict resolution cut off at the same place is not taken for a reset:
/// rounds leave it as it is, and calling it again completes it.
#[cfg(unix)]
#[test]
fn a_cut_off_resolution_is_not_completed_as_a_reset() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = two(&addr);
    meet(&a, &b);
    round(&[&a, &b]);
    say(&a, &b, "a1", "one");
    say(&b, &a, "b1", "two");
    a.net.sync_conversations();
    let late = take(&relay, &addr, &b, any);
    round(&[&b, &a]);
    assert!(!late.is_empty());
    assert_eq!(session(&a, &b), ChatSessionState::Conflict { can_resolve: true });
    super::network_crash::run_child(&a, &addr, "resolve", Some("resolve_after_abandon"), &b.pk);
    let a = a.restart(&addr);
    let before = a.core.initiator_handshake(handle(&b)).unwrap().expect("our start");
    round(&[&a]);
    assert_eq!(a.core.initiator_handshake(handle(&b)).unwrap(), Some(before), "left alone");
    a.net.resolve_session_conflict(b.pk.clone()).unwrap();
    assert_eq!(session(&a, &b), ChatSessionState::AwaitingPeerSession);
    talks_again(&a, &b, "resolved");
    relay.stop();
}

/// The contact had accepted the session before the reset was cut off, and
/// its answer is read before the next round: the session works, so the round
/// keeps it.
#[cfg(unix)]
#[test]
fn a_cut_off_reset_of_a_session_the_contact_confirms_is_not_completed() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = two(&addr);
    meet(&a, &b);
    round(&[&a, &b]);
    say(&b, &a, "b1", "one");
    round(&[&b, &a]);
    super::network_crash::run_child(&b, &addr, "reset", Some("reset_after_abandon"), &a.pk);
    let b = b.restart(&addr);
    assert_eq!(session(&b, &a), ChatSessionState::AwaitingPeer);
    assert!(b.net.sync().errors.is_empty());
    assert_eq!(session(&b, &a), ChatSessionState::Established, "confirmed by the answer");
    round(&[&b]);
    assert_eq!(session(&b, &a), ChatSessionState::Established, "kept");
    rounds(&[&b, &a], 2);
    assert!(!a.net.conversation(b.pk.clone()).unwrap().peer_reset, "nothing was restarted");
    talks_again(&a, &b, "confirmed");
    relay.stop();
}

/// A record of a contact with an unconfirmed session that cannot be read
/// (its chat record, or its OPEN's send record) stops no round: another
/// contact's text still arrives.
#[test]
fn a_damaged_record_beside_an_unconfirmed_session_does_not_stop_the_round() {
    let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
    for damaged in ["chat-meta", "sendid"] {
        let relay = start_relay();
        let addr = relay.addr().to_string();
        let (a, b) = two(&addr);
        let c = Device::new(&addr, 3);
        meet(&a, &b);
        meet(&a, &c);
        round(&[&a, &b, &c]);
        say(&a, &b, "a1", "one");
        round(&[&a]);
        assert_eq!(session(&a, &b), ChatSessionState::AwaitingPeer);
        say(&c, &a, "c1", "from c");
        round(&[&c]);
        let record = if damaged == "chat-meta" {
            format!("chat-meta:v1/{}", hex(&b.pk))
        } else {
            let handshake = a.core.initiator_handshake(handle(&b)).unwrap().unwrap();
            let open = crate::network::wire::client_id::open(&handshake);
            format!("sendid:v1/{}/{}", hex(&b.pk), hex(&open))
        };
        {
            let mut store = a.core.store.lock().unwrap();
            store.get(&record).expect("the record exists");
            store.put(&record, &[0xff; 3]).unwrap();
        }
        let r = a.net.sync_conversations();
        assert!(!r.errors.is_empty(), "{damaged}: reported");
        assert!(chat(&a, &c).contains(&(false, S::Received, "from c".into())), "{damaged}: {r:?}");
        relay.stop();
    }
}

/// A conflict resolution on another thread that runs while a round looks for
/// a cut-off reset is not taken for one: its wait stays.
#[cfg(unix)]
#[test]
fn a_resolution_during_the_rounds_check_keeps_its_wait() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = two(&addr);
    meet(&a, &b);
    round(&[&a, &b]);
    say(&a, &b, "a1", "one");
    say(&b, &a, "b1", "two");
    round(&[&a]);
    take(&relay, &addr, &b, any);
    round(&[&b, &a]);
    assert_eq!(session(&a, &b), ChatSessionState::Conflict { can_resolve: true });
    take(&relay, &addr, &a, any);
    let (net, pk) = (a.net.clone(), b.pk.clone());
    crate::network::chat::test_hooks::set_before_open_read(move || net.resolve_session_conflict(pk).unwrap());
    round(&[&a]);
    assert_eq!(session(&a, &b), ChatSessionState::AwaitingPeerSession);
    talks_again(&a, &b, "resolved");
    relay.stop();
}

/// The contact had accepted the session before the reset was cut off and its
/// answer is still on the relay: the round completes the reset the user
/// asked for, and the contact is told of the restart.
#[cfg(unix)]
#[test]
fn a_cut_off_reset_of_a_session_the_contact_accepted_restarts_it() {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (a, b) = two(&addr);
    meet(&a, &b);
    round(&[&a, &b]);
    say(&b, &a, "b1", "one");
    round(&[&b, &a]);
    super::network_crash::run_child(&b, &addr, "reset", Some("reset_after_abandon"), &a.pk);
    let b = b.restart(&addr);
    assert_eq!(session(&a, &b), ChatSessionState::Established);
    rounds(&[&b, &a], 2);
    assert!(a.net.conversation(b.pk.clone()).unwrap().peer_reset, "the restart is shown");
    talks_again(&a, &b, "restarted");
    relay.stop();
}
