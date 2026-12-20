//! The kind of a round's network failure (`SyncReport::relay_failure`,
//! `RelayFailure`), each obtained from a real cause: a closed port, a proxy
//! that breaks the connection, a server with another TLS key, a relay that
//! refuses the AUTH, a relay that answers against the protocol, an address
//! that is not tried. The report's lines are those of before; only the kind
//! is new, and the round ends where it did.

use super::net_harness::*;
use super::*;
use crate::network::{NetworkMessenger, SyncReport};
use crate::RelayFailure;
use relay::address::RelayAddress;
use relay::auth::RelayKeys;
use relay::protocol::{read_frame, write_frame, Request, Response, MAX_FETCH};
use std::net::TcpListener;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

/// A messenger on `d`'s store for the relay string `relay`.
fn messenger(d: &Device, relay: &str) -> Arc<NetworkMessenger> {
    NetworkMessenger::new(d.core.clone(), relay.to_string(), 0, 2000)
}

/// One round on `net`, its report checked as `Device::sync` checks it.
fn round(net: &NetworkMessenger) -> SyncReport {
    let r = net.sync();
    assert_failure_kind_matches(&r);
    r
}

/// The one error a failed round lists, and its kind.
fn failure(r: &SyncReport) -> (&str, RelayFailure) {
    assert_eq!(r.errors.len(), 1, "{:?}", r.errors);
    (r.errors[0].as_str(), r.relay_failure.expect("a kind"))
}

/// A port on loopback where nothing listens.
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// A stand-in for a V1 relay that answers every request with the frame body
/// `answer` gives for it.
fn answering(answer: impl Fn(&Request) -> Vec<u8> + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let answer = Arc::clone(&answer);
            std::thread::spawn(move || {
                while let Ok(Some(body)) = read_frame(&mut s) {
                    let Ok(req) = Request::decode(&body) else { return };
                    if write_frame(&mut s, &answer(&req)).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// What this repository's relay answers to a request on an empty mailbox.
fn honest(req: &Request) -> Vec<u8> {
    match req {
        Request::GetBundle { .. } => Response::NotFound,
        Request::Fetch { .. } | Request::FetchAfter { .. } => Response::Items(Vec::new()),
        _ => Response::Ok,
    }
    .encode()
}

fn junk(from: u64, n: u64) -> Vec<(u64, Vec<u8>)> {
    (from..from + n).map(|s| (s, b"junk".to_vec())).collect()
}

// ── (a) Unreachable ──────────────────────────────────────────────────────────

#[test]
fn no_relay_at_the_address_is_unreachable() {
    let d = Device::new("127.0.0.1:1", 1);
    let net = messenger(&d, &format!("127.0.0.1:{}", closed_port()));
    let r = round(&net);
    let (line, kind) = failure(&r);
    assert!(line.starts_with("network: relay unreachable"), "{line}");
    assert_eq!(kind, RelayFailure::Unreachable);
    // The conversation round carries its first `sync`'s kind.
    let r = net.sync_conversations();
    assert_failure_kind_matches(&r);
    assert_eq!(r.relay_failure, Some(RelayFailure::Unreachable), "{:?}", r.errors);
}

/// A connection the path breaks in the middle of a round, before or after
/// the relay saw the request, is unreachable too.
#[test]
fn a_connection_broken_during_a_round_is_unreachable() {
    let relay = start_relay();
    let proxy = Proxy::start(&relay.addr().to_string());
    let d = Device::new(&proxy.addr, 1);
    for cut in [Cut::Request, Cut::Response] {
        proxy.arm(6, cut); // FETCH_AFTER, after the bundle went out
        let r = d.sync();
        assert!(proxy.fired());
        let (line, kind) = failure(&r);
        assert!(line.starts_with("network: relay unreachable"), "{line}");
        assert_eq!(kind, RelayFailure::Unreachable);
    }
    let r = d.sync();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.relay_failure, None);
    relay.stop();
}

/// A V2 handshake that breaks off, or that gets an answer that is not TLS
/// at all (the plain HTTP page of a Wi-Fi sign-in), proves nothing about any
/// key: it is unreachable, not `KeyNotProven`.
#[test]
fn a_v2_handshake_that_breaks_off_or_gets_no_tls_is_unreachable() {
    let closing = TcpListener::bind("127.0.0.1:0").unwrap();
    let closing_port = closing.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in closing.incoming().flatten() {
            drop(s);
        }
    });
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for mut s in http.incoming().flatten() {
            let mut hello = [0u8; 512];
            let _ = s.read(&mut hello);
            let _ = s.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://login.example/\r\n\r\n");
        }
    });
    let d = Device::new("127.0.0.1:1", 1);
    let keys = RelayKeys::generate().unwrap();
    for (port, want) in [
        (closing_port, "network: relay unreachable"),
        (http_port, "network: relay TLS handshake failed"),
    ] {
        let addr = keys.address("127.0.0.1", port).unwrap();
        let r = round(&messenger(&d, &addr.to_string()));
        let (line, kind) = failure(&r);
        assert!(line.starts_with(want), "{line}");
        assert_eq!(kind, RelayFailure::Unreachable, "{line}");
    }
}

// ── (b) The server did not prove the pinned key ─────────────────────────────

/// A server that holds another TLS key than the pinned one: another relay's
/// connection string at this relay's address, or one pin bit changed.
/// Nothing is sent to it, and the message stays pending.
#[test]
fn a_server_with_another_key_is_key_not_proven_and_gets_nothing() {
    let (relay, addr) = start_relay_v2();
    let (alice, bob) = connected(&addr.to_string());
    alice.send(&bob, "a1", "waits");
    let other = RelayKeys::generate().unwrap().address(addr.host(), addr.port()).unwrap();
    let mut pin = *addr.tls_pin();
    pin[31] ^= 1;
    let flipped = RelayAddress::new(addr.host(), addr.port(), pin, *addr.auth_pk()).unwrap();
    for wrong in [other, flipped] {
        let net = messenger(&alice, &wrong.to_string());
        let r = round(&net);
        let (line, kind) = failure(&r);
        assert!(line.starts_with("network: relay TLS handshake failed"), "{line}");
        assert_eq!(kind, RelayFailure::KeyNotProven);
        assert_eq!((r.published, r.fetched), (0, 0));
        match net.publish_prekeys() {
            Err(CoreError::Network { kind, .. }) => assert_eq!(kind, RelayFailure::KeyNotProven),
            other => panic!("{other:?}"),
        }
    }
    assert!(relay.stored(&key(&bob)).is_empty(), "nothing was sent");
    assert_eq!(alice.undelivered(&bob), 1, "the text stays pending");
    settle(&[&alice, &bob]);
    assert_eq!(bob.texts(&alice), vec!["waits"]);
    relay.stop();
}

// ── (c) An answer against the protocol ──────────────────────────────────────

/// Answers that break the protocol, each from a stand-in that otherwise
/// answers as this repository's relay does: more envelopes than asked for,
/// numbers out of order, a malformed frame, a refusal of a request this
/// relay never refuses.
#[test]
fn an_answer_against_the_protocol_is_a_bad_answer() {
    type Answer = fn(&Request) -> Vec<u8>;
    let cases: [(&str, Answer); 5] = [
        ("network: relay returned more envelopes than asked for", |req| match req {
            Request::FetchAfter { .. } => Response::Items(junk(1, MAX_FETCH as u64 + 1)).encode(),
            req => honest(req),
        }),
        ("network: relay returned envelopes out of order", |req| match req {
            Request::FetchAfter { .. } => Response::Items(vec![(5, b"junk".to_vec()), (5, b"junk".to_vec())]).encode(),
            req => honest(req),
        }),
        ("network: relay protocol: malformed frame", |req| match req {
            Request::PutBundle { .. } => vec![9],
            req => honest(req),
        }),
        ("network: relay protocol: malformed frame", |req| match req {
            // OK, then bytes the answer to FETCH_AFTER cannot hold.
            Request::FetchAfter { .. } => vec![0, 0, 1],
            req => honest(req),
        }),
        ("network: relay refused the request: BadRequest", |req| match req {
            Request::PutBundle { .. } => Response::Error(relay::protocol::ErrorCode::BadRequest).encode(),
            req => honest(req),
        }),
    ];
    let d = Device::new("127.0.0.1:1", 1);
    for (want, answer) in cases {
        let r = round(&messenger(&d, &answering(answer)));
        let (line, kind) = failure(&r);
        assert_eq!(line, want);
        assert_eq!(kind, RelayFailure::BadAnswer, "{want}");
    }
}

/// A refusal of FETCH_AFTER on its way back from a real relay (the proxy
/// answers in its place, as anyone on the path of a V1 relay can).
#[test]
fn a_refused_fetch_is_a_bad_answer() {
    let relay = start_relay();
    let proxy = Proxy::start(&relay.addr().to_string());
    let d = Device::new(&proxy.addr, 1);
    proxy.arm(6, Cut::Refuse);
    let r = d.sync();
    assert!(proxy.fired());
    let (line, kind) = failure(&r);
    assert_eq!(line, "network: relay refused the request: Full");
    assert_eq!(kind, RelayFailure::BadAnswer);
    relay.stop();
}

/// A full mailbox refuses a SEND: not a failure of the round, which goes
/// on, and no kind (as before, its own report line).
#[test]
fn a_refused_send_names_no_failure() {
    let relay = start_relay();
    let proxy = Proxy::start(&relay.addr().to_string());
    let (alice, bob) = connected(&proxy.addr);
    alice.send(&bob, "a1", "refused once");
    proxy.arm(3, Cut::Refuse); // SEND
    let r = alice.sync();
    assert!(proxy.fired());
    assert_eq!(r.errors, vec!["relay refused 1 recipient: Full".to_string()]);
    assert_eq!(r.relay_failure, None);
    relay.stop();
}

// ── (d) The relay did not accept this device's AUTH ──────────────────────────

/// The right TLS key with another relay's auth key: the relay refuses the
/// AUTH. An auth key of low order: no AUTH can be made. Both are
/// `AuthFailed`; nothing is read or sent.
#[test]
fn a_refused_or_impossible_auth_is_auth_failed() {
    let (relay, addr) = start_relay_v2();
    let (alice, bob) = connected(&addr.to_string());
    alice.send(&bob, "a1", "pending");
    let other = RelayKeys::generate().unwrap().auth_public();
    for (auth, want) in [
        (other, "network: relay authentication failed: relay refused the request: Unauthorized"),
        ([0; 32], "network: cannot authenticate to the relay: its auth key is of low order"),
    ] {
        let wrong = RelayAddress::new(addr.host(), addr.port(), *addr.tls_pin(), auth).unwrap();
        let r = round(&messenger(&alice, &wrong.to_string()));
        let (line, kind) = failure(&r);
        assert_eq!(line, want);
        assert_eq!(kind, RelayFailure::AuthFailed, "{want}");
    }
    assert!(relay.stored(&key(&bob)).is_empty(), "nothing was sent");
    assert_eq!(alice.undelivered(&bob), 1);
    relay.stop();
}

// ── (e) An address that is not tried ────────────────────────────────────────

#[test]
fn an_address_the_core_does_not_try_is_bad_address() {
    let malformed_v2 = format!("arcium-relay-v2:127.0.0.1:7700:{}:{}", "AB".repeat(32), "ab".repeat(32));
    let d = Device::new("127.0.0.1:1", 1);
    for address in [malformed_v2.as_str(), "x.onion :7700", "127.0.0.1"] {
        let r = round(&messenger(&d, address));
        let (line, kind) = failure(&r);
        assert!(line.starts_with("network: "), "{line}");
        assert_eq!(kind, RelayFailure::BadAddress, "{address}");
    }
}
