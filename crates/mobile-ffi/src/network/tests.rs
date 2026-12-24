use super::*;

fn wait(k: u8, first: u64, last: u64) -> FarWait {
    FarWait {
        chain: [k; 32],
        first,
        last,
        stored_last: Some(last),
    }
}

/// What the caller does once `waits` is stored.
fn stored(waits: &mut FarWaits) {
    for w in waits.iter_mut() {
        w.stored_last = Some(w.last);
    }
}

#[test]
fn a_far_wait_record_reads_back_what_was_written() {
    for n in 0..=FAR_CHAINS_PER_SESSION {
        let waits: FarWaits = (0..n)
            .map(|i| {
                let i = u8::try_from(i).unwrap();
                wait(i + 1, 1_000 * u64::from(i), u64::MAX - u64::from(i))
            })
            .collect();
        let bytes = pack_far_waits(&waits);
        assert_eq!(bytes.len(), 2 + FAR_WAIT_ENTRY_LEN * n);
        assert_eq!(&bytes[..2], &[1, u8::try_from(n).unwrap()]);
        assert_eq!(unpack_far_waits(&bytes), Some(waits), "{n} chains");
    }
    // Big-endian, chain first.
    let bytes = pack_far_waits(&[wait(7, 0x0102, 0x0304)]);
    assert_eq!(&bytes[2..34], &[7; 32]);
    assert_eq!(&bytes[34..42], &0x0102u64.to_be_bytes());
    assert_eq!(&bytes[42..50], &0x0304u64.to_be_bytes());
}

#[test]
fn a_damaged_far_wait_record_is_refused_by_the_parser() {
    let good = pack_far_waits(&[wait(1, 5, 6), wait(2, 7, 8)]);
    assert!(unpack_far_waits(&good).is_some());
    let mut other_version = good.clone();
    other_version[0] = 2;
    let mut more_than_held = pack_far_waits(&vec![wait(1, 1, 1); FAR_CHAINS_PER_SESSION + 1]);
    // Distinct chains, so only the count is wrong.
    for (i, e) in more_than_held[2..]
        .as_chunks_mut::<FAR_WAIT_ENTRY_LEN>()
        .0
        .iter_mut()
        .enumerate()
    {
        e[0] = u8::try_from(i).unwrap();
    }
    let mut count_too_high = good.clone();
    count_too_high[1] = 3;
    let repeated = pack_far_waits(&[wait(1, 5, 6), wait(1, 7, 8)]);
    for bad in [
        Vec::new(),
        vec![1],
        other_version,
        more_than_held,
        count_too_high,
        good[..good.len() - 1].to_vec(),
        [&good[..], &[0]].concat(),
        repeated,
    ] {
        assert_eq!(unpack_far_waits(&bad), None, "{bad:?}");
    }
}

#[test]
fn a_new_chain_starts_waiting_and_asks_to_be_stored() {
    let mut waits = FarWaits::new();
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000), (1_000, true));
    assert_eq!(waits.len(), 1);
    assert_eq!((waits[0].chain, waits[0].first, waits[0].last), ([1; 32], 1_000, 1_000));
}

/// A write that failed is asked for again at the chain's next sighting,
/// not a minute later.
#[test]
fn a_chain_whose_write_failed_asks_again() {
    let mut waits = FarWaits::new();
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000), (1_000, true));
    // Not stored.
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_500), (1_000, true));
    stored(&mut waits);
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 2_000), (1_000, false));
    // A clock set back starts the wait again, and asks again until stored.
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 500), (500, true));
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 600), (500, true));
}

#[test]
fn a_chain_seen_again_keeps_its_first_sighting_and_stores_its_last_once_a_minute() {
    let mut waits = vec![wait(1, 1_000, 1_000)];
    let step = FAR_WAIT_LAST_STEP_MS;
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000 + step - 1), (1_000, false));
    assert_eq!(waits[0].last, 1_000 + step - 1, "exact in memory");
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000 + step), (1_000, true));
    stored(&mut waits);
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000 + 2 * step - 1), (1_000, false));
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000 + 2 * step), (1_000, true));
    // An earlier reading after the first sighting moves nothing back.
    stored(&mut waits);
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 2_000), (1_000, false));
    assert_eq!(waits, vec![wait(1, 1_000, 1_000 + 2 * step)]);
}

#[test]
fn a_clock_set_back_before_the_first_sighting_starts_the_wait_again() {
    let mut waits = vec![wait(1, 50_000, 90_000), wait(2, 10_000, 20_000)];
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 40_000), (40_000, true));
    assert_eq!((waits[0].first, waits[0].last), (40_000, 40_000));
    assert_eq!(waits[1], wait(2, 10_000, 20_000), "other chains untouched");
}

#[test]
fn a_new_chain_drops_the_one_seen_least_recently() {
    let mut waits: FarWaits = (1..=4u8).map(|k| wait(k, 0, 100 * u64::from(k))).collect();
    waits[0].last = 900; // chain 1 seen most recently, chain 2 least
    assert_eq!(note_far_sighting(&mut waits, [9; 32], 1_000), (1_000, true));
    let chains: Vec<u8> = waits.iter().map(|w| w.chain[0]).collect();
    assert_eq!(chains, vec![1, 3, 4, 9]);
}

/// The order of dropping follows the exact last sighting, not the one
/// stored a minute ago.
#[test]
fn dropping_follows_the_last_sighting_in_memory() {
    let mut waits: FarWaits = (1..=4u8).map(|k| wait(k, 0, 10 + u64::from(k))).collect();
    // Chain 1 is seen again within the minute: not stored, but later
    // than the others.
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 100), (0, false));
    note_far_sighting(&mut waits, [9; 32], 200);
    let chains: Vec<u8> = waits.iter().map(|w| w.chain[0]).collect();
    assert_eq!(chains, vec![1, 3, 4, 9]);
}

/// A development (V1) relay is tried only as a well-formed `host:port`
/// (`check_v1`): every malformed one is refused before any connection, so its
/// name reaches neither Tor nor this device's resolver (Arcium 2 R275-2). An
/// onion name in any case or with final dots stays an onion relay.
#[test]
fn a_development_relay_address_is_tried_only_when_well_formed() {
    let onion = format!("{}.onion", "a".repeat(56));
    for (addr, is_onion) in [
        ("127.0.0.1:7700".to_string(), false),
        ("10.0.2.2:1".to_string(), false),
        ("localhost:65535".to_string(), false),
        ("relay.example.com:443".to_string(), false),
        ("onion.example.com:7700".to_string(), false),
        ("a-b.c0:9".to_string(), false),
        ("Relay-1.Example.COM:9".to_string(), false),
        ("[::1]:7700".to_string(), false),
        ("[2001:db8::1]:443".to_string(), false),
        (format!("{onion}:7700"), true),
        ("X.ONION:7700".to_string(), true),
        ("x.onion.:7700".to_string(), true),
        ("x.onion..:7700".to_string(), true),
        ("sub.x.onion:7700".to_string(), true),
    ] {
        let relay = Relay::parse(addr.clone());
        assert!(matches!(relay, Relay::V1(_)), "{addr} refused");
        assert_eq!(relay.is_onion(), is_onion, "{addr}");
    }
    for addr in [
        "x.onion :7700",
        " x.onion:7700",
        "x.onion:7700 ",
        "x.onion\t:7700",
        "x.onion:1:7700",
        "[x.onion]:7700",
        "[::1:7700",
        "::1:7700",
        "x.on\u{131}on:7700",
        "x/onion:7700",
        "x_onion:7700",
        "x.onion-:7700",
        "x.-onion:7700",
        "x..onion:7700",
        ".x.onion:7700",
        "x.onion.-:7700",
        "relay.example.com",
        "relay:",
        ":7700",
        ".:7700",
        "relay:0",
        "relay:65536",
        "relay:123456",
        "relay:+77",
        "relay:7700\n",
        "",
    ] {
        let relay = Relay::parse(addr.to_string());
        assert!(matches!(relay, Relay::Invalid(_)), "{addr:?} accepted");
        assert!(!relay.is_onion(), "{addr:?}");
    }
}

/// Each relay client failure maps to its kind (`failure_of`), and a failed
/// AUTH is `AuthFailed` only when the relay refused it or none could be
/// made (`auth_failure_of`): a connection that broke during it stays
/// `Unreachable`, a key not proven stays `KeyNotProven`.
#[test]
fn each_client_failure_has_its_kind() {
    use relay::protocol::ProtocolError;
    use rustls::{CertificateError, PeerIncompatible};
    let io = || ClientError::Network(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"));
    let wrong_key = || ClientError::Tls(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
    let certificate = || {
        ClientError::Tls(rustls::Error::PeerIncompatible(
            PeerIncompatible::IncorrectCertificateTypeExtension,
        ))
    };
    let no_tls = || ClientError::Tls(rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType));
    let cases: [(ClientError, RelayFailure, RelayFailure); 9] = [
        (io(), RelayFailure::Unreachable, RelayFailure::Unreachable),
        (wrong_key(), RelayFailure::KeyNotProven, RelayFailure::KeyNotProven),
        (certificate(), RelayFailure::KeyNotProven, RelayFailure::KeyNotProven),
        (no_tls(), RelayFailure::Unreachable, RelayFailure::Unreachable),
        (ClientError::Protocol(ProtocolError::Malformed), RelayFailure::BadAnswer, RelayFailure::BadAnswer),
        (ClientError::Protocol(ProtocolError::TooLarge(1)), RelayFailure::BadAnswer, RelayFailure::BadAnswer),
        (ClientError::Unexpected, RelayFailure::BadAnswer, RelayFailure::BadAnswer),
        (ClientError::Refused(ErrorCode::Unauthorized), RelayFailure::BadAnswer, RelayFailure::AuthFailed),
        (ClientError::Auth("x"), RelayFailure::AuthFailed, RelayFailure::AuthFailed),
    ];
    for (e, kind, as_auth) in cases {
        assert_eq!(failure_of(&e), kind, "{e:?}");
        assert_eq!(auth_failure_of(&e), as_auth, "{e:?}");
        match network(e) {
            CoreError::Network { kind: k, .. } => assert_eq!(k, kind),
            other => panic!("{other:?}"),
        }
    }
}

/// A report keeps the kind of its first network failure, and only of a
/// network failure; every error is still listed as it reads.
#[test]
fn a_report_keeps_the_kind_of_its_first_network_failure() {
    let mut r = SyncReport::default();
    r.failed(&CoreError::Storage { msg: "s".into() });
    assert_eq!(r.relay_failure, None);
    r.failed(&CoreError::Network {
        msg: "a".into(),
        kind: RelayFailure::AuthFailed,
    });
    r.failed(&CoreError::Network {
        msg: "b".into(),
        kind: RelayFailure::Unreachable,
    });
    assert_eq!(r.relay_failure, Some(RelayFailure::AuthFailed));
    assert_eq!(r.errors, vec!["storage error: s", "network: a", "network: b"]);
}

/// A messenger over a fresh store, for what reads its own state only.
fn messenger() -> Arc<NetworkMessenger> {
    let path = tempfile::tempdir().unwrap().keep().join("db");
    let core = ArciumCore::new(path.to_str().unwrap().to_string(), vec![0x31; 32]).unwrap();
    NetworkMessenger::new(core, "127.0.0.1:1".into(), 5_000, 1_000)
}

/// The far-skip wait by its number, and the default limits, which a new
/// messenger starts with, take it.
#[test]
fn a_far_skip_waits_ten_minutes() {
    assert_eq!(FAR_SKIP_WAIT, Duration::from_secs(600));
    assert_eq!(Limits::default().far_skip_wait, FAR_SKIP_WAIT);
    assert_eq!(messenger().limits().far_skip_wait, FAR_SKIP_WAIT);
}

/// The round's budget by its number, and the default limits, which a new
/// messenger starts with, take it.
#[test]
fn a_round_spends_at_most_two_minutes_on_relay_requests() {
    assert_eq!(ROUND_BUDGET, Duration::from_secs(120));
    assert_eq!(Limits::default().round_budget, ROUND_BUDGET);
    assert_eq!(messenger().limits().round_budget, ROUND_BUDGET);
}

/// The time a page gets past the budget by its number, and as a new
/// messenger takes it.
#[test]
fn a_page_is_worked_through_for_at_most_ten_seconds_past_the_budget() {
    assert_eq!(PAGE_GRACE, Duration::from_secs(10));
    assert_eq!(Limits::default().page_grace, PAGE_GRACE);
    assert_eq!(messenger().limits().page_grace, PAGE_GRACE);
}

/// The step of a stored last sighting by its number: 59,999 ms after the
/// stored one a sighting is not stored, 60,000 ms after it is.
#[test]
fn a_last_sighting_is_stored_once_a_minute_by_the_number() {
    assert_eq!(FAR_WAIT_LAST_STEP_MS, 60_000);
    let mut waits = vec![wait(1, 1_000, 1_000)];
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000 + 59_999), (1_000, false));
    assert_eq!(note_far_sighting(&mut waits, [1; 32], 1_000 + 60_000), (1_000, true));
}

/// Without a minute set by a test, `this_minute` reads the clock: whole
/// minutes since the Unix epoch. The minute may change while
/// the test runs, so either side of the reading is accepted.
#[test]
fn this_minute_is_the_clock_in_whole_minutes() {
    let m = messenger();
    let minutes = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 60;
    let before = minutes();
    let read = m.this_minute();
    let after = minutes();
    assert!((before..=after).contains(&read), "{before} <= {read} <= {after}");
}
