//! `RELAY_PROTOCOL_V2` end to end: a relay from `serve_v2`, clients from
//! `Connection::connect_v2`, over real TLS on loopback.

use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use x25519_dalek::{PublicKey, StaticSecret};

use crate::address::RelayAddress;
use crate::auth::RelayKeys;
use crate::client::{ClientError, Connection};
use crate::protocol::*;
use crate::server::{serve, serve_v2, RelayConfig, RelayHandle};

struct Identity {
    sk: StaticSecret,
    pk: Key,
}

fn identity(byte: u8) -> Identity {
    let sk = StaticSecret::from([byte; 32]);
    let pk = PublicKey::from(&sk).to_bytes();
    Identity { sk, pk }
}

/// What the app's closure does: DH of its identity secret with the relay's
/// auth key.
fn dh(sk: &StaticSecret) -> impl FnOnce(&[u8; 32], &mut [u8; 32]) + '_ {
    move |auth_pk, out| *out = shared(sk, auth_pk)
}

fn shared(sk: &StaticSecret, auth_pk: &[u8; 32]) -> [u8; 32] {
    sk.diffie_hellman(&PublicKey::from(*auth_pk)).to_bytes()
}

fn start_v2(config: RelayConfig, keys: &RelayKeys) -> (RelayHandle, RelayAddress) {
    let relay = serve_v2(TcpListener::bind("127.0.0.1:0").unwrap(), config, keys).unwrap();
    let addr = keys.address("127.0.0.1", relay.addr().port()).unwrap();
    (relay, addr)
}

fn conn(addr: &RelayAddress) -> Connection {
    Connection::connect_v2(addr, Duration::from_secs(5)).unwrap()
}

fn unauthorized<T: std::fmt::Debug>(r: Result<T, ClientError>) -> bool {
    matches!(r, Err(ClientError::Refused(ErrorCode::Unauthorized)))
}

/// An envelope naming `sender` where a V2 relay reads it
/// ([`ENVELOPE_SENDER`]), in the app's layout: `"ARN1"`, a kind, the key.
fn env(sender: &Identity, body: &[u8]) -> Vec<u8> {
    let mut e = b"ARN1\x02".to_vec();
    e.extend_from_slice(&sender.pk);
    e.extend_from_slice(body);
    assert_eq!(&e[ENVELOPE_SENDER], &sender.pk);
    e
}

/// A connection that made AUTH as `who`.
fn authed(addr: &RelayAddress, who: &Identity) -> Connection {
    let mut c = conn(addr);
    c.authenticate(who.pk, dh(&who.sk)).unwrap();
    c
}

#[test]
fn v2_round_trip_send_auth_fetch_delete_and_bundle() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let (alice, bob) = (identity(1), identity(2));
    let (one, two) = (env(&alice, b"one"), env(&alice, b"two"));
    let mut sender = authed(&addr, &alice);
    sender.send(bob.pk, one.clone()).unwrap();
    sender.send(bob.pk, two.clone()).unwrap();
    sender.send(bob.pk, one.clone()).unwrap();
    let stored = relay.stored(&bob.pk);
    assert_eq!(stored.len(), 2, "the duplicate is stored once");
    let (s1, s2) = (stored[0].0, stored[1].0);
    assert_eq!(stored, vec![(s1, one.clone()), (s2, two.clone())]);

    let mut b = authed(&addr, &bob);
    assert_eq!(b.fetch(bob.pk, 10).unwrap(), vec![(s1, one), (s2, two.clone())]);
    assert_eq!(b.fetch_after(bob.pk, s1, 10).unwrap(), vec![(s2, two.clone())]);
    b.delete(bob.pk, vec![s1]).unwrap();
    assert_eq!(relay.stored(&bob.pk), vec![(s2, two)]);
    b.put_bundle(bob.pk, vec![5; 204]).unwrap();
    assert_eq!(sender.get_bundle(bob.pk).unwrap(), Some(vec![5; 204]));
    assert_eq!(sender.get_bundle([9; 32]).unwrap(), None);
    relay.stop();
}

#[test]
fn a_wrong_pin_fails_the_handshake() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let mut pin = *addr.tls_pin();
    pin[0] ^= 1;
    let wrong = RelayAddress::new(addr.host(), addr.port(), pin, *addr.auth_pk()).unwrap();
    let err = Connection::connect_v2(&wrong, Duration::from_secs(5)).err().expect("refused");
    assert!(
        matches!(err, ClientError::Tls(rustls::Error::InvalidCertificate(_))),
        "{err:?}"
    );
    assert!(err.key_not_proven(), "{err:?}");
    // The pin of another relay's key fails the same way.
    let other = RelayKeys::generate().unwrap().address(addr.host(), addr.port()).unwrap();
    let err = Connection::connect_v2(&other, Duration::from_secs(5)).err().expect("refused");
    assert!(matches!(err, ClientError::Tls(_)), "{err:?}");
    assert!(err.key_not_proven(), "{err:?}");
    // The right pin works.
    assert_eq!(conn(&addr).get_bundle([1; 32]).unwrap(), None);
    relay.stop();
}

#[test]
fn a_wrong_identity_or_auth_key_is_unauthorized_and_changes_nothing() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let (bob, mallory, carol) = (identity(2), identity(3), identity(4));
    let one = env(&carol, b"one");
    authed(&addr, &carol).send(bob.pk, one.clone()).unwrap();
    let s1 = relay.stored(&bob.pk)[0].0;

    // Bob's key, Mallory's secret.
    let mut m = conn(&addr);
    assert!(unauthorized(m.authenticate(bob.pk, dh(&mallory.sk))));
    assert!(unauthorized(m.fetch(bob.pk, 10)));
    assert!(unauthorized(m.fetch_after(bob.pk, 0, 10)));
    assert!(unauthorized(m.delete(bob.pk, vec![s1])));
    assert!(unauthorized(m.put_bundle(bob.pk, vec![6; 10])));

    // Bob's secret, but another relay's auth key (a wrong connection string
    // with the right pin): the relay computes another key and refuses.
    let other_auth = RelayKeys::generate().unwrap().auth_public();
    let misaddressed = RelayAddress::new(addr.host(), addr.port(), *addr.tls_pin(), other_auth).unwrap();
    let mut w = conn(&misaddressed);
    assert!(unauthorized(w.authenticate(bob.pk, dh(&bob.sk))));
    assert!(unauthorized(w.fetch(bob.pk, 10)));

    assert_eq!(relay.stored(&bob.pk), vec![(s1, one)], "nothing deleted");
    assert_eq!(conn(&addr).get_bundle(bob.pk).unwrap(), None, "no bundle published");
    relay.stop();
}

#[test]
fn after_auth_another_owners_mailbox_and_bundle_are_unauthorized() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let (alice, bob, carol) = (identity(1), identity(2), identity(4));
    let (for_alice, for_bob) = (env(&carol, b"for alice"), env(&carol, b"for bob"));
    let mut sender = authed(&addr, &carol);
    sender.send(alice.pk, for_alice.clone()).unwrap();
    sender.send(bob.pk, for_bob.clone()).unwrap();
    let to_alice = relay.stored(&alice.pk)[0].0;
    let to_bob = relay.stored(&bob.pk)[0].0;
    let mut a = conn(&addr);
    a.authenticate(alice.pk, dh(&alice.sk)).unwrap();
    a.put_bundle(alice.pk, vec![1; 100]).unwrap();

    let mut b = conn(&addr);
    b.authenticate(bob.pk, dh(&bob.sk)).unwrap();
    assert!(unauthorized(b.fetch(alice.pk, 10)));
    assert!(unauthorized(b.fetch_after(alice.pk, 0, 10)));
    assert!(unauthorized(b.delete(alice.pk, vec![to_alice])));
    assert!(unauthorized(b.put_bundle(alice.pk, vec![9; 100])));
    // Bob's own mailbox, on the same connection.
    assert_eq!(b.fetch(bob.pk, 10).unwrap(), vec![(to_bob, for_bob)]);

    assert_eq!(relay.stored(&alice.pk), vec![(to_alice, for_alice)]);
    assert_eq!(sender.get_bundle(alice.pk).unwrap(), Some(vec![1; 100]));
    relay.stop();
}

#[test]
fn without_auth_only_get_bundle_is_answered() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let (bob, carol) = (identity(2), identity(4));
    authed(&addr, &carol).send(bob.pk, env(&carol, b"x")).unwrap();
    let s = relay.stored(&bob.pk)[0].0;
    let mut c = conn(&addr);
    assert_eq!(c.get_bundle(bob.pk).unwrap(), None);
    assert!(unauthorized(c.send(bob.pk, env(&carol, b"y"))));
    assert!(unauthorized(c.fetch(bob.pk, 10)));
    assert!(unauthorized(c.fetch_after(bob.pk, 0, 10)));
    assert!(unauthorized(c.delete(bob.pk, vec![s])));
    assert!(unauthorized(c.put_bundle(bob.pk, vec![1; 10])));
    // The refusals did not close the connection.
    assert_eq!(c.get_bundle(bob.pk).unwrap(), None);
    assert_eq!(relay.stored(&bob.pk), vec![(s, env(&carol, b"x"))]);
    relay.stop();
}

/// Tracker R-59, over real TLS: before AUTH the relay refuses long frames
/// as before, and the connection goes on in step (what it reads at a time
/// is tested in `server::tests`, not here): the largest
/// SEND and PUT_BUNDLE and a long DELETE are answered UNAUTHORIZED, the
/// requests after them are answered as ever, the one AUTH is still accepted,
/// and after it the same SEND is stored. Likewise after a refused AUTH.
#[test]
fn long_frames_before_auth_are_refused_and_the_connection_goes_on() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let (bob, carol, mallory) = (identity(2), identity(4), identity(3));
    let largest = env(&carol, &vec![7; MAX_ENVELOPE - 37]);
    assert_eq!(largest.len(), MAX_ENVELOPE);
    let long_bundle = vec![1; MAX_FRAME - 33];
    let many: Vec<u64> = (0..u64::from(u16::MAX)).collect();

    let mut c = conn(&addr);
    assert!(unauthorized(c.send(bob.pk, largest.clone())));
    assert!(unauthorized(c.put_bundle(carol.pk, long_bundle.clone())));
    assert!(unauthorized(c.delete(bob.pk, many.clone())));
    assert_eq!(c.get_bundle(bob.pk).unwrap(), None);
    assert!(relay.stored(&bob.pk).is_empty(), "nothing stored");
    c.authenticate(carol.pk, dh(&carol.sk)).unwrap();
    c.send(bob.pk, largest.clone()).unwrap();
    c.put_bundle(carol.pk, vec![1; MAX_BUNDLE]).unwrap();
    assert_eq!(relay.stored(&bob.pk).len(), 1);
    assert_eq!(relay.stored(&bob.pk)[0].1, largest);
    assert_eq!(c.get_bundle(carol.pk).unwrap(), Some(vec![1; MAX_BUNDLE]));

    let mut refused = conn(&addr);
    assert!(unauthorized(refused.authenticate(carol.pk, dh(&mallory.sk))));
    assert!(unauthorized(refused.send(bob.pk, largest.clone())));
    assert!(unauthorized(refused.put_bundle(carol.pk, long_bundle)));
    assert!(unauthorized(refused.delete(bob.pk, many)));
    assert_eq!(refused.get_bundle(carol.pk).unwrap(), Some(vec![1; MAX_BUNDLE]));
    assert_eq!(relay.stored(&bob.pk).len(), 1, "nothing more stored");
    relay.stop();
}

/// R-9: a SEND is stored only from a connection that made a valid AUTH, and
/// only for an envelope that names that owner as its sender. Anyone else's
/// SEND is answered UNAUTHORIZED before the mailbox is looked at: it stores
/// nothing, and a full mailbox does not show in the answer.
#[test]
fn a_send_is_stored_only_for_an_envelope_naming_the_authenticated_owner() {
    let keys = RelayKeys::generate().unwrap();
    let config = RelayConfig {
        max_mailbox: 2,
        ..RelayConfig::default()
    };
    let (relay, addr) = start_v2(config, &keys);
    let (alice, bob, mallory) = (identity(1), identity(2), identity(3));

    // Without AUTH, whoever the envelope names.
    let mut anonymous = conn(&addr);
    assert!(unauthorized(anonymous.send(bob.pk, env(&alice, b"a"))));
    assert!(unauthorized(anonymous.send(bob.pk, env(&mallory, b"m"))));

    // As herself, Mallory cannot name Alice, nor send what names nobody.
    let mut m = authed(&addr, &mallory);
    assert!(unauthorized(m.send(bob.pk, env(&alice, b"forged"))));
    let mut short = env(&mallory, b"");
    short.pop();
    assert!(unauthorized(m.send(bob.pk, short)));
    assert!(unauthorized(m.send(bob.pk, b"ARN1".to_vec())));
    assert!(unauthorized(m.send(bob.pk, Vec::new())));
    assert!(relay.stored(&bob.pk).is_empty(), "nothing stored");

    // After a wrong AUTH, not even the claimed owner's envelope.
    let mut claiming = conn(&addr);
    assert!(unauthorized(claiming.authenticate(alice.pk, dh(&mallory.sk))));
    assert!(unauthorized(claiming.send(bob.pk, env(&alice, b"a"))));

    // Her own envelopes are stored, up to the mailbox's limit.
    m.send(bob.pk, env(&mallory, b"1")).unwrap();
    m.send(bob.pk, env(&mallory, b"2")).unwrap();
    let stored = relay.stored(&bob.pk);
    assert_eq!(stored.len(), 2);
    let (s1, s2) = (stored[0].0, stored[1].0);
    assert!(matches!(
        m.send(bob.pk, env(&mallory, b"3")),
        Err(ClientError::Refused(ErrorCode::Full))
    ));
    // A refused SEND is answered UNAUTHORIZED, not FULL, and not with the
    // OK their own sender gets for the same bytes.
    assert!(unauthorized(m.send(bob.pk, env(&alice, b"forged"))));
    assert!(unauthorized(anonymous.send(bob.pk, env(&mallory, b"m"))));
    assert!(unauthorized(anonymous.send(bob.pk, env(&mallory, b"1"))));
    assert!(unauthorized(authed(&addr, &alice).send(bob.pk, env(&mallory, b"1"))));
    m.send(bob.pk, env(&mallory, b"1")).expect("its own sender: a duplicate, answered OK");
    assert_eq!(
        relay.stored(&bob.pk),
        vec![(s1, env(&mallory, b"1")), (s2, env(&mallory, b"2"))]
    );
    relay.stop();
}

/// The probe of tracker R-9 through SEND answers: a stranger stores junk in
/// the owner's mailbox, and sends the same bytes again before and after the
/// owner's round (which deletes junk from strangers). Every answer is the
/// same frame body, the one byte OK, so the stranger cannot tell from it
/// whether the owner has synced. With a database, so the duplicate's commit
/// runs too.
#[test]
fn resending_junk_does_not_show_whether_the_owner_has_synced() {
    let dir = tempfile::tempdir().unwrap();
    let config = RelayConfig {
        db: Some(dir.path().join("relay.db")),
        ..RelayConfig::default()
    };
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(config, &keys);
    let (bob, mallory) = (identity(2), identity(3));
    let send = Request::Send {
        recipient: bob.pk,
        envelope: env(&mallory, b"junk"),
    };
    let mut m = authed(&addr, &mallory);
    let first = m.raw_answer(&send).unwrap();
    let before_round = m.raw_answer(&send).unwrap();
    let stored = relay.stored(&bob.pk);
    assert_eq!(stored.len(), 1, "stored once");

    // Bob's round: fetch, and delete what came from a stranger.
    let mut b = authed(&addr, &bob);
    let items = b.fetch(bob.pk, 10).unwrap();
    assert_eq!(items, stored);
    b.delete(bob.pk, items.iter().map(|(s, _)| *s).collect()).unwrap();
    assert!(relay.stored(&bob.pk).is_empty());

    let after_round = m.raw_answer(&send).unwrap();
    assert_eq!(before_round, first, "not synced");
    assert_eq!(after_round, first, "synced");
    assert_eq!(first, vec![0]);
    let again = relay.stored(&bob.pk);
    assert_eq!(again.len(), 1);
    assert!(again[0].0 > stored[0].0, "stored again under a new number the answer does not show");
    relay.stop();
}

/// One AUTH is checked per connection. After a valid one, a second is
/// refused and the first still holds; after a wrong one, even a valid one is
/// refused.
#[test]
fn auth_is_checked_once_per_connection() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let (alice, bob) = (identity(1), identity(2));
    let bob_shared = shared(&bob.sk, addr.auth_pk());

    let mut b = conn(&addr);
    b.authenticate(bob.pk, dh(&bob.sk)).unwrap();
    let again = b.tag_for(&bob.pk, &bob_shared);
    assert!(unauthorized(b.send_auth(bob.pk, again)), "the same valid tag again");
    assert!(unauthorized(b.authenticate(alice.pk, dh(&alice.sk))), "another owner");
    assert!(b.fetch(bob.pk, 1).unwrap().is_empty(), "still acts for bob");
    assert!(unauthorized(b.fetch(alice.pk, 1)));

    let mut c = conn(&addr);
    assert!(unauthorized(c.authenticate(bob.pk, dh(&alice.sk))));
    assert!(unauthorized(c.authenticate(bob.pk, dh(&bob.sk))), "valid, but after a wrong one");
    assert!(unauthorized(c.fetch(bob.pk, 1)));
    relay.stop();
}

/// A tag is bound to its connection's challenge and TLS exporter: replayed on
/// another connection it is refused, while on its own it is accepted.
#[test]
fn a_tag_replayed_on_another_connection_fails() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let (bob, carol) = (identity(2), identity(4));
    authed(&addr, &carol).send(bob.pk, env(&carol, b"x")).unwrap();
    let shared = shared(&bob.sk, addr.auth_pk());

    let mut first = conn(&addr);
    let tag = first.tag_for(&bob.pk, &shared);
    let mut second = conn(&addr);
    assert_ne!(second.tag_for(&bob.pk, &shared), tag, "another challenge and exporter");
    assert!(unauthorized(second.send_auth(bob.pk, tag)));
    assert!(unauthorized(second.fetch(bob.pk, 10)));

    first.send_auth(bob.pk, tag).unwrap();
    assert_eq!(first.fetch(bob.pk, 10).unwrap().len(), 1);
    relay.stop();
}

/// With a database file, a V2 relay keeps what it accepted across a restart,
/// with its keys read back from their file: the connection string's pin and
/// auth key stay valid.
#[test]
fn persistence_works_under_v2() {
    let dir = tempfile::tempdir().unwrap();
    let config = RelayConfig {
        db: Some(dir.path().join("relay.db")),
        ..RelayConfig::default()
    };
    let keys = RelayKeys::generate().unwrap();
    let key_file = dir.path().join("relay.keys");
    keys.write_new(&key_file).unwrap();
    let (bob, carol) = (identity(2), identity(4));
    let (relay, addr) = start_v2(config.clone(), &keys);
    let mut sender = authed(&addr, &carol);
    sender.send(bob.pk, env(&carol, b"one")).unwrap();
    sender.send(bob.pk, env(&carol, b"two")).unwrap();
    let stored = relay.stored(&bob.pk);
    let (s1, s2) = (stored[0].0, stored[1].0);
    let mut b = conn(&addr);
    b.authenticate(bob.pk, dh(&bob.sk)).unwrap();
    b.put_bundle(bob.pk, vec![5; 204]).unwrap();
    b.delete(bob.pk, vec![s1]).unwrap();
    relay.stop();

    let keys = RelayKeys::read(&key_file).unwrap();
    let (again, addr2) = start_v2(config, &keys);
    assert_eq!(addr2.tls_pin(), addr.tls_pin());
    assert_eq!(addr2.auth_pk(), addr.auth_pk());
    let mut b = conn(&addr2);
    b.authenticate(bob.pk, dh(&bob.sk)).unwrap();
    assert_eq!(b.fetch(bob.pk, 10).unwrap(), vec![(s2, env(&carol, b"two"))]);
    assert_eq!(b.get_bundle(bob.pk).unwrap(), Some(vec![5; 204]));
    again.stop();
}

/// Over TLS, with a database: what one authenticated sender has stored is
/// capped across recipients, another sender is not held to it, a restart
/// counts the stored envelopes for their senders again, and a recipient's
/// DELETE makes room at the second daily mark, not before (tracker R-93), nor
/// does a restart after it. What was deleted can be sent again meanwhile.
#[test]
fn a_senders_cap_holds_across_recipients_and_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, carol) = (identity(1), identity(2), identity(3));
    let one = env(&alice, b"1").len() + crate::server::ENVELOPE_COST + crate::server::MAILBOX_COST;
    let config = RelayConfig {
        db: Some(dir.path().join("relay.db")),
        // Above the least a relay takes, and a whole number of envelopes.
        max_sender_bytes: one * crate::server::MIN_SENDER_BYTES.div_ceil(one),
        ..RelayConfig::default()
    };
    let fits = config.max_sender_bytes / one;
    let full = |r: Result<(), ClientError>| matches!(r, Err(ClientError::Refused(ErrorCode::Full)));
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(config.clone(), &keys);
    let mut a = authed(&addr, &alice);
    // The first recipient is Carol; the others are keys nobody holds.
    let to = |i: usize| {
        if i == 0 {
            return carol.pk;
        }
        let mut k = [0x40u8; 32];
        k[..8].copy_from_slice(&(i as u64).to_le_bytes());
        k
    };
    // One byte of body each, so that every envelope counts the same.
    let body = |i: usize| [b'a' + (i % 26) as u8];
    for i in 0..fits {
        a.send(to(i), env(&alice, &body(i))).unwrap();
    }
    assert!(full(a.send(to(fits), env(&alice, b"!"))), "a recipient of its own does not help");
    a.send(to(0), env(&alice, &body(0))).unwrap();
    let mut b = authed(&addr, &bob);
    b.send(to(fits), env(&bob, b"!")).unwrap();
    relay.stop();

    let (relay, addr) = start_v2(config.clone(), &keys);
    let mut a = authed(&addr, &alice);
    assert!(full(a.send(to(fits), env(&alice, b"!"))), "counted again from the database");
    // Carol deletes what Alice sent her, and Alice has room for one more.
    let mut c = authed(&addr, &carol);
    let (seq, _) = relay.stored(&carol.pk)[0];
    c.delete(carol.pk, vec![seq]).unwrap();
    assert!(full(a.send(to(fits), env(&alice, b"!"))), "not at the DELETE");
    relay.stop();

    let (relay, addr) = start_v2(config, &keys);
    let mut a = authed(&addr, &alice);
    assert!(relay.stored(&carol.pk).is_empty());
    assert!(full(a.send(to(fits), env(&alice, b"!"))), "not at a restart");
    a.send(carol.pk, env(&alice, &body(0))).unwrap();
    assert!(full(a.send(to(fits), env(&alice, b"!"))), "in the room it had");
    let mut c = authed(&addr, &carol);
    let (seq, _) = relay.stored(&carol.pk)[0];
    c.delete(carol.pk, vec![seq]).unwrap();
    relay.pass_daily_mark();
    assert!(full(a.send(to(fits), env(&alice, b"!"))), "not at the first mark after it was sent");
    relay.pass_daily_mark();
    a.send(to(fits), env(&alice, b"!")).unwrap();
    assert!(full(a.send(to(fits + 1), env(&alice, b"?"))));
    relay.stop();
}

/// A restart keeps the relay's daily marks where they were, and drops the
/// room kept before the last one; a database from before there was any gets
/// what it lacks.
#[test]
fn the_daily_marks_and_older_databases_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.db");
    let (alice, carol) = (identity(1), identity(3));
    let one = env(&alice, b"1").len() + crate::server::ENVELOPE_COST + crate::server::MAILBOX_COST;
    let config = RelayConfig {
        db: Some(path.clone()),
        max_sender_bytes: one * crate::server::MIN_SENDER_BYTES.div_ceil(one),
        ..RelayConfig::default()
    };
    let fits = config.max_sender_bytes / one;
    let full = |r: Result<(), ClientError>| matches!(r, Err(ClientError::Refused(ErrorCode::Full)));
    let db = || rusqlite::Connection::open(&path).unwrap();
    let phase = || -> i64 {
        db().query_row("SELECT value FROM meta WHERE key = 'room_phase_ms'", [], |r| r.get(0)).unwrap()
    };
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(config.clone(), &keys);
    let mut a = authed(&addr, &alice);
    for i in 0..fits {
        a.send(if i == 0 { carol.pk } else { alice.pk }, env(&alice, &[i as u8])).unwrap();
    }
    relay.stop();
    let first = phase();

    // As an earlier build left it: neither the table, the column nor the phase.
    db().execute_batch("DROP TABLE kept_room; ALTER TABLE envelopes DROP COLUMN sent_period; DELETE FROM meta WHERE key = 'room_phase_ms';").unwrap();
    let (relay, addr) = start_v2(config.clone(), &keys);
    let mut a = authed(&addr, &alice);
    assert!(full(a.send(alice.pk, env(&alice, b"!"))), "what is stored counts");
    let (seq, _) = relay.stored(&carol.pk)[0];
    authed(&addr, &carol).delete(carol.pk, vec![seq]).unwrap();
    assert!(full(a.send(alice.pk, env(&alice, b"!"))), "kept");
    relay.stop();
    let second = phase();
    assert!((0..86_400_000).contains(&second) && second != first, "drawn anew: {first}, {second}");

    let (relay, addr) = start_v2(config.clone(), &keys);
    assert_eq!(phase(), second, "kept by a restart");
    assert!(full(authed(&addr, &alice).send(alice.pk, env(&alice, b"!"))));
    relay.stop();

    // The marks it was kept until passed while the relay was down.
    db().execute("UPDATE kept_room SET until_period = until_period - 2", []).unwrap();
    let (relay, addr) = start_v2(config, &keys);
    authed(&addr, &alice).send(alice.pk, env(&alice, b"!")).unwrap();
    let left: i64 = db().query_row("SELECT COUNT(*) FROM kept_room", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);
    relay.stop();
}

/// V1 is unchanged: it answers AUTH with BAD_REQUEST, as an operation it
/// does not know. The versions do not talk to each other.
#[test]
fn v1_refuses_auth_and_the_versions_do_not_mix() {
    let v1 = serve(TcpListener::bind("127.0.0.1:0").unwrap(), RelayConfig::default()).unwrap();
    let mut raw = TcpStream::connect(v1.addr()).unwrap();
    let auth = Request::Auth {
        owner: [1; 32],
        tag: [2; 32],
    };
    write_frame(&mut raw, &auth.encode()).unwrap();
    assert_eq!(read_frame(&mut raw).unwrap().unwrap(), vec![2]);

    let keys = RelayKeys::generate().unwrap();
    let to_v1 = keys.address("127.0.0.1", v1.addr().port()).unwrap();
    assert!(Connection::connect_v2(&to_v1, Duration::from_secs(5)).is_err());
    let (v2, addr) = start_v2(RelayConfig::default(), &keys);
    assert!(Connection::connect(&addr.socket_addr(), Duration::from_secs(5))
        .and_then(|mut c| c.send([2; 32], vec![1]))
        .is_err());
    assert!(v2.stored(&[2; 32]).is_empty());
    v1.stop();
    v2.stop();
}

/// The tag is bound to the connection's TLS exporter, not only to its
/// challenge: a tag made with this connection's challenge but another
/// connection's exporter is refused. This is what stops a relay that pins
/// its own TLS key, but names the real relay's auth key, from passing on
/// the real relay's challenge and reusing the victim's tag there.
#[test]
fn a_tag_with_another_connections_exporter_is_refused() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let bob = identity(2);
    let shared = shared(&bob.sk, addr.auth_pk());
    let mut victim = conn(&addr);
    let other = conn(&addr);
    let (challenge, own_exporter) = victim.binding();
    let (_, other_exporter) = other.binding();
    assert_ne!(own_exporter, other_exporter);
    let wrong = crate::auth::auth_tag(&shared, &challenge, &other_exporter, &bob.pk).unwrap();
    assert!(unauthorized(victim.send_auth(bob.pk, wrong)));
    let mut fresh = conn(&addr);
    let (challenge, exporter) = fresh.binding();
    let right = crate::auth::auth_tag(&shared, &challenge, &exporter, &bob.pk).unwrap();
    fresh.send_auth(bob.pk, right).unwrap();
    relay.stop();
}

/// An owner key with the top bit set is refused even with a tag that is
/// valid for it: X25519 ignores that bit, so the holder of a key would
/// otherwise also open the mailbox of its altered twin.
#[test]
fn an_owner_key_with_the_top_bit_set_is_refused() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(RelayConfig::default(), &keys);
    let bob = identity(2);
    let shared = shared(&bob.sk, addr.auth_pk());
    let mut twin = bob.pk;
    twin[31] |= 0x80;
    let mut c = conn(&addr);
    let (challenge, exporter) = c.binding();
    let tag = crate::auth::auth_tag(&shared, &challenge, &exporter, &twin).unwrap();
    assert!(unauthorized(c.send_auth(twin, tag)));
    relay.stop();
}

/// A client that opens a TCP connection and never finishes the TLS
/// handshake is closed after `handshake_timeout`, not after each idle read.
#[test]
fn an_unfinished_handshake_is_closed_at_the_deadline() {
    use std::io::Read;
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(
        RelayConfig {
            handshake_timeout: Duration::from_millis(200),
            ..RelayConfig::default()
        },
        &keys,
    );
    let mut raw = TcpStream::connect(("127.0.0.1", addr.port())).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 16];
    let n = raw.read(&mut buf).unwrap_or(0);
    assert_eq!(n, 0, "closed without an answer");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    relay.stop();
}

/// A client that keeps sending its TLS hello a byte at a time is closed at
/// the same deadline: rustls goes on reading within one call for as long as
/// bytes come, so the deadline must hold inside that call.
#[test]
fn a_trickled_handshake_is_closed_at_the_deadline() {
    use std::io::Write;
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(
        RelayConfig {
            handshake_timeout: Duration::from_millis(300),
            ..RelayConfig::default()
        },
        &keys,
    );
    let mut raw = TcpStream::connect(("127.0.0.1", addr.port())).unwrap();
    // A handshake record of 16,384 bytes holding a ClientHello of 16,380.
    raw.write_all(&[0x16, 3, 1, 0x40, 0, 1, 0, 0x3f, 0xfc]).unwrap();
    let started = std::time::Instant::now();
    while relay.open_connections() > 0 || started.elapsed() < Duration::from_millis(100) {
        assert!(started.elapsed() < Duration::from_secs(3), "still open: {:?}", started.elapsed());
        let _ = raw.write_all(&[3]);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(started.elapsed() >= Duration::from_millis(250), "{:?}", started.elapsed());
    relay.stop();
}

/// A connection that makes no valid AUTH is closed `auth_timeout` after its
/// handshake, whether it asks for bundles all along (each answered), sends
/// nothing, or had its AUTH refused. One that made AUTH stays open past it.
#[test]
fn a_connection_without_auth_is_closed_at_its_deadline() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(
        RelayConfig {
            auth_timeout: Duration::from_millis(600),
            ..RelayConfig::default()
        },
        &keys,
    );
    let (alice, mallory) = (identity(1), identity(3));
    let mut owner = authed(&addr, &alice);
    let started = std::time::Instant::now();
    let _idle = conn(&addr);
    let mut refused = conn(&addr);
    assert!(unauthorized(refused.authenticate(alice.pk, dh(&mallory.sk))));
    let mut asking = conn(&addr);
    let mut answered = 0;
    while asking.get_bundle(alice.pk).is_ok() {
        answered += 1;
        assert!(started.elapsed() < Duration::from_secs(5), "still answered: {:?}", started.elapsed());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(answered > 1, "GET_BUNDLE needs no AUTH");
    assert!(started.elapsed() >= Duration::from_millis(500), "{:?}", started.elapsed());
    while relay.open_connections() > 1 {
        assert!(started.elapsed() < Duration::from_secs(5), "one without AUTH is still open");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(owner.fetch(alice.pk, 1).unwrap().is_empty(), "the authenticated one is served");
    assert!(refused.get_bundle(alice.pk).is_err());
    relay.stop();
}

/// After a valid AUTH each request has `request_timeout`: a connection that
/// makes requests stays open for longer than that, and one that stops making
/// them is closed.
#[test]
fn an_authenticated_connection_is_closed_when_a_request_takes_too_long() {
    let keys = RelayKeys::generate().unwrap();
    let (relay, addr) = start_v2(
        RelayConfig {
            request_timeout: Duration::from_millis(400),
            ..RelayConfig::default()
        },
        &keys,
    );
    let alice = identity(1);
    let mut c = authed(&addr, &alice);
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_millis(1000) {
        assert!(c.fetch(alice.pk, 1).unwrap().is_empty());
        std::thread::sleep(Duration::from_millis(50));
    }
    let stopped = std::time::Instant::now();
    while relay.open_connections() > 0 {
        assert!(stopped.elapsed() < Duration::from_secs(5), "still open");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(c.fetch(alice.pk, 1).is_err());
    relay.stop();
}

/// One IP address may hold at most `max_connections_per_address`
/// connections; the next is closed at once, and a freed slot is usable again.
#[test]
fn connections_from_one_address_are_capped() {
    use std::io::Read;
    let relay = serve(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        RelayConfig {
            max_connections_per_address: 2,
            ..RelayConfig::default()
        },
    )
    .unwrap();
    let a = TcpStream::connect(relay.addr()).unwrap();
    let _b = TcpStream::connect(relay.addr()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let mut third = TcpStream::connect(relay.addr()).unwrap();
    third.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(third.read(&mut buf).unwrap_or(0), 0, "the third is closed");
    drop(a);
    std::thread::sleep(Duration::from_millis(200));
    let mut c = Connection::connect(&relay.addr().to_string(), Duration::from_secs(5)).unwrap();
    assert!(c.fetch([1; 32], 1).unwrap().is_empty(), "a freed slot serves again");
    relay.stop();
}

/// A database an earlier build left, which this relay then refuses (a V1
/// file, or another schema version), is not changed.
#[test]
fn a_refused_older_database_is_left_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    for schema in [1, 2] {
        let path = dir.path().join(format!("{schema}.db"));
        let config = RelayConfig {
            db: Some(path.clone()),
            ..RelayConfig::default()
        };
        let v1 = serve(TcpListener::bind("127.0.0.1:0").unwrap(), config.clone()).unwrap();
        let mut c = Connection::connect(&v1.addr().to_string(), Duration::from_secs(5)).unwrap();
        c.send([1; 32], vec![1]).unwrap();
        v1.stop();
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("DROP TABLE kept_room; ALTER TABLE envelopes DROP COLUMN sent_period;").unwrap();
        db.execute("UPDATE meta SET value = ?1 WHERE key = 'schema'", [schema]).unwrap();
        let layout = || -> String {
            db.query_row("SELECT group_concat(sql) FROM sqlite_master", [], |r| r.get(0)).unwrap()
        };
        let before = layout();
        let keys = RelayKeys::generate().unwrap();
        assert!(serve_v2(TcpListener::bind("127.0.0.1:0").unwrap(), config, &keys).is_err());
        assert_eq!(layout(), before, "schema {schema}");
    }
}

/// A database a V2 relay has served is refused by a V1 relay, which would
/// open its mailboxes to anyone.
#[test]
fn a_v1_relay_refuses_a_v2_database() {
    let dir = tempfile::tempdir().unwrap();
    let config = RelayConfig {
        db: Some(dir.path().join("relay.db")),
        ..RelayConfig::default()
    };
    let keys = RelayKeys::generate().unwrap();
    let (relay, _addr) = start_v2(config.clone(), &keys);
    relay.stop();
    let err = serve(TcpListener::bind("127.0.0.1:0").unwrap(), config).err().expect("refused");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

/// A database a V1 relay has stored anything in is refused by a V2 relay:
/// nothing authenticated who wrote its envelopes and bundles, and a V2 relay
/// would serve them to authenticated owners as its own (tracker R-56). The
/// refusal leaves the file's rows as they were: no V2 mark, and no envelope
/// dropped as expired.
#[test]
fn a_v2_relay_refuses_a_database_a_v1_relay_stored_in() {
    const BOB: Key = [2; 32];
    // What the V1 relay is made to store before it stops.
    type Fill = fn(&mut Connection, &RelayHandle);
    let cases: [(&str, Fill); 3] = [
        ("an envelope", |c, _| c.send(BOB, b"planted".to_vec()).unwrap()),
        ("a bundle", |c, _| c.put_bundle(BOB, vec![5; 204]).unwrap()),
        ("an envelope deleted since", |c, v1| {
            c.send(BOB, b"planted".to_vec()).unwrap();
            let seq = v1.stored(&BOB)[0].0;
            c.delete(BOB, vec![seq]).unwrap();
        }),
    ];
    let keys = RelayKeys::generate().unwrap();
    let v1 = |config: &RelayConfig| serve(TcpListener::bind("127.0.0.1:0").unwrap(), config.clone());
    for (what, fill) in cases {
        let dir = tempfile::tempdir().unwrap();
        let config = RelayConfig {
            db: Some(dir.path().join("relay.db")),
            ..RelayConfig::default()
        };
        let relay = v1(&config).unwrap();
        let mut c = Connection::connect(&relay.addr().to_string(), Duration::from_secs(5)).unwrap();
        fill(&mut c, &relay);
        let (stored, bundle) = (relay.stored(&BOB), c.get_bundle(BOB).unwrap());
        relay.stop();

        // With a TTL every stored envelope is past: a start that loaded the
        // file (and deleted expired rows) before refusing would show below.
        std::thread::sleep(Duration::from_millis(20));
        let short_ttl = RelayConfig {
            ttl: Duration::from_millis(1),
            ..config.clone()
        };
        let err = serve_v2(TcpListener::bind("127.0.0.1:0").unwrap(), short_ttl, &keys)
            .err()
            .unwrap_or_else(|| panic!("{what}: a V2 relay took the database"));
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{what}: {err}");
        assert!(err.to_string().contains("without keys"), "{what}: {err}");

        // Not marked V2 by the refused start: the V1 relay still opens it,
        // and it holds what it held.
        let relay = v1(&config).unwrap_or_else(|e| panic!("{what}: {e}"));
        let mut c = Connection::connect(&relay.addr().to_string(), Duration::from_secs(5)).unwrap();
        assert_eq!(relay.stored(&BOB), stored, "{what}");
        assert_eq!(c.get_bundle(BOB).unwrap(), bundle, "{what}");
        relay.stop();
    }
}

/// A V2 relay still takes a database that holds nothing, here one a V1 relay
/// opened and served without storing anything, and from then on it is that
/// V2 relay's own: it opens again with what the V2 relay stored.
#[test]
fn a_v2_relay_takes_a_database_that_holds_nothing_and_keeps_it() {
    let dir = tempfile::tempdir().unwrap();
    let config = RelayConfig {
        db: Some(dir.path().join("relay.db")),
        ..RelayConfig::default()
    };
    let v1 = serve(TcpListener::bind("127.0.0.1:0").unwrap(), config.clone()).unwrap();
    let mut c = Connection::connect(&v1.addr().to_string(), Duration::from_secs(5)).unwrap();
    assert!(c.fetch([2; 32], 10).unwrap().is_empty());
    assert_eq!(c.get_bundle([2; 32]).unwrap(), None);
    v1.stop();

    let keys = RelayKeys::generate().unwrap();
    let (bob, carol) = (identity(2), identity(4));
    let (relay, addr) = start_v2(config.clone(), &keys);
    authed(&addr, &carol).send(bob.pk, env(&carol, b"one")).unwrap();
    let stored = relay.stored(&bob.pk);
    assert_eq!(stored.len(), 1);
    relay.stop();

    let (again, _addr) = start_v2(config, &keys);
    assert_eq!(again.stored(&bob.pk), stored);
    again.stop();
}

/// The limit per address by itself, strictly: with the total limit large,
/// the connection beyond the address's limit is closed by the relay. A read
/// that times out fails this test; `connections_from_one_address_are_capped`
/// takes a read error for a close (`unwrap_or(0)`).
#[test]
fn the_connection_beyond_the_address_limit_is_closed_by_the_relay() {
    use std::io::Read;
    let relay = serve(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        RelayConfig {
            max_connections: 1024,
            max_connections_per_address: 2,
            ..RelayConfig::default()
        },
    )
    .unwrap();
    let _a = TcpStream::connect(relay.addr()).unwrap();
    let _b = TcpStream::connect(relay.addr()).unwrap();
    let mut third = TcpStream::connect(relay.addr()).unwrap();
    third.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 4];
    match third.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("the relay answered {n} bytes"),
        Err(e) => panic!("not closed by the relay: {e}"),
    }
    relay.stop();
}
