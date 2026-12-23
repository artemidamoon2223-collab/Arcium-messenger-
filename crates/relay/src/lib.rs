//! Untrusted store-and-forward relay for Arcium Messenger. Specification:
//! `docs/NET-MESSAGING.md`.
//!
//! Two protocol versions (`protocol`): V1, plain TCP without authentication,
//! for development builds and tests only; and V2, TLS 1.3 with the relay's
//! pinned key (`tls`) and mailbox authentication (`auth`), reached with a
//! connection string (`address`). Release builds of the app accept only V2.

pub mod address;
pub mod auth;
pub mod client;
mod disk;
pub mod protocol;
pub mod server;
mod tls;
#[cfg(test)]
mod v2_tests;

#[cfg(test)]
mod tests {
    use super::client::Connection;
    use super::protocol::*;
    use super::server::{serve, RelayConfig, ENVELOPE_COST, MAILBOX_COST, MIN_TOTAL_BYTES};
    use std::net::TcpListener;
    use std::time::Duration;

    fn start(config: RelayConfig) -> super::server::RelayHandle {
        serve(TcpListener::bind("127.0.0.1:0").unwrap(), config).unwrap()
    }

    fn conn(h: &super::server::RelayHandle) -> Connection {
        Connection::connect(&h.addr().to_string(), Duration::from_secs(5)).unwrap()
    }

    /// The sequence number `relay` stored `envelope` under for `to` (the SEND
    /// answer does not carry it).
    fn seq_of(relay: &super::server::RelayHandle, to: Key, envelope: &[u8]) -> u64 {
        let stored = relay.stored(&to);
        let mut found = stored.iter().filter(|(_, e)| e == envelope);
        let (seq, _) = found.next().expect("stored");
        assert!(found.next().is_none(), "stored once");
        *seq
    }

    /// Sends `envelope` to `to` and returns the number it is stored under.
    fn send_seq(c: &mut Connection, relay: &super::server::RelayHandle, to: Key, envelope: Vec<u8>) -> u64 {
        c.send(to, envelope.clone()).unwrap();
        seq_of(relay, to, &envelope)
    }

    /// K3 of docs/PQ-HANDSHAKE-V2-DESIGN.md in numbers, not through
    /// `MAX_BUNDLE`: the relay stores a bundle of 2048 bytes and answers one
    /// of 2049 with TOO_LARGE, keeping the one it held. A greater constant
    /// fails here; the tests that name the constant would still pass.
    #[test]
    fn a_bundle_of_2048_bytes_is_stored_and_one_of_2049_is_refused() {
        let relay = start(RelayConfig::default());
        let mut c = conn(&relay);
        c.put_bundle([1; 32], vec![7; 2048]).unwrap();
        assert_eq!(c.get_bundle([1; 32]).unwrap(), Some(vec![7; 2048]));
        assert!(matches!(
            c.put_bundle([1; 32], vec![8; 2049]),
            Err(super::client::ClientError::Refused(ErrorCode::TooLarge))
        ));
        assert_eq!(c.get_bundle([1; 32]).unwrap(), Some(vec![7; 2048]));
        relay.stop();
    }

    /// Tracker R-59 limits only what a V2 relay holds before AUTH. A V1
    /// relay has no AUTH: over TCP it stores the largest envelope and bundle
    /// and answers the longest DELETE from a fresh connection, as before; a
    /// frame of more numbers than one DELETE may name is refused.
    #[test]
    fn a_v1_relay_takes_long_frames_from_a_fresh_connection() {
        let relay = start(RelayConfig::default());
        let bob = [2u8; 32];
        let largest = vec![7u8; MAX_ENVELOPE];
        conn(&relay).send(bob, largest.clone()).unwrap();
        conn(&relay).put_bundle(bob, vec![1; MAX_BUNDLE]).unwrap();
        let seq = seq_of(&relay, bob, &largest);
        let mut many: Vec<u64> = (0..u64::from(u16::MAX) - 1).collect();
        many.push(seq);
        assert!(matches!(
            conn(&relay).delete(bob, many.clone()),
            Err(super::client::ClientError::Refused(ErrorCode::TooLarge))
        ));
        assert_eq!(relay.stored(&bob).len(), 1, "nothing deleted");
        conn(&relay).delete(bob, many.split_off(many.len() - MAX_DELETE)).unwrap();
        assert!(relay.stored(&bob).is_empty(), "the longest DELETE was handled");
        assert_eq!(conn(&relay).get_bundle(bob).unwrap(), Some(vec![1; MAX_BUNDLE]));
        relay.stop();
    }

    #[test]
    fn mailboxes_store_until_deleted_and_dedup_identical_envelopes() {
        let relay = start(RelayConfig::default());
        let mut c = conn(&relay);
        let bob = [2u8; 32];
        let s1 = send_seq(&mut c, &relay, bob, b"one".to_vec());
        let s2 = send_seq(&mut c, &relay, bob, b"two".to_vec());
        c.send(bob, b"one".to_vec()).unwrap();
        assert_eq!(seq_of(&relay, bob, b"one"), s1, "a duplicate is stored once, under its number");
        assert!(s2 > s1);
        let items = c.fetch(bob, 10).unwrap();
        assert_eq!(items, vec![(s1, b"one".to_vec()), (s2, b"two".to_vec())]);
        c.delete(bob, vec![s1, 999]).unwrap();
        assert_eq!(c.fetch(bob, 10).unwrap(), vec![(s2, b"two".to_vec())]);
        assert!(c.fetch([3; 32], 10).unwrap().is_empty());
        relay.stop();
    }

    #[test]
    fn bundles_limits_and_full_mailboxes() {
        let relay = start(RelayConfig {
            max_mailbox: 2,
            ..RelayConfig::default()
        });
        let mut c = conn(&relay);
        assert_eq!(c.get_bundle([1; 32]).unwrap(), None);
        c.put_bundle([1; 32], vec![5; 204]).unwrap();
        assert_eq!(c.get_bundle([1; 32]).unwrap(), Some(vec![5; 204]));
        assert!(c.put_bundle([1; 32], vec![0; MAX_BUNDLE + 1]).is_err());
        // A version-2 bundle (docs/PQ-HANDSHAKE-V2-DESIGN.md, 1773 bytes) and
        // one of exactly the limit are stored and returned unchanged.
        c.put_bundle([1; 32], vec![6; 1773]).unwrap();
        assert_eq!(c.get_bundle([1; 32]).unwrap(), Some(vec![6; 1773]));
        c.put_bundle([1; 32], vec![7; MAX_BUNDLE]).unwrap();
        assert_eq!(c.get_bundle([1; 32]).unwrap(), Some(vec![7; MAX_BUNDLE]));
        assert!(c.send([2; 32], vec![0; MAX_ENVELOPE + 1]).is_err());
        c.send([2; 32], vec![1]).unwrap();
        c.send([2; 32], vec![2]).unwrap();
        assert!(matches!(
            c.send([2; 32], vec![3]),
            Err(super::client::ClientError::Refused(ErrorCode::Full))
        ));
        relay.stop();
    }

    #[test]
    fn expired_envelopes_are_not_returned() {
        let relay = start(RelayConfig {
            ttl: Duration::from_millis(50),
            ..RelayConfig::default()
        });
        let mut c = conn(&relay);
        c.send([2; 32], vec![1]).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert!(c.fetch([2; 32], 10).unwrap().is_empty());
        relay.stop();
    }

    /// Envelopes for a key nobody reads no longer hold the relay-wide cap
    /// past the TTL (tracker R-54): once they are expired, the first SEND
    /// the cap would refuse drops them and is stored, and a restart from the
    /// database (with a longer TTL) does not bring them back.
    #[test]
    fn expired_envelopes_nobody_reads_free_the_relay_wide_cap() {
        let dir = tempfile::tempdir().unwrap();
        let config = RelayConfig {
            ttl: Duration::from_millis(100),
            max_total_bytes: MAX_ENVELOPE + 2 * ENVELOPE_COST + MAILBOX_COST,
            db: Some(dir.path().join("relay.db")),
            ..RelayConfig::default()
        };
        let relay = start(config.clone());
        let mut c = conn(&relay);
        let (unread, bob) = ([7u8; 32], [2u8; 32]);
        c.send(unread, vec![1; MAX_ENVELOPE / 2]).unwrap();
        c.send(unread, vec![2; MAX_ENVELOPE / 2]).unwrap();
        // The cap is reached. (A SEND refused now would sweep nothing yet
        // and use the sweep's interval:
        // `server::tests::a_sweep_that_finds_nothing_expired_still_uses_the_interval`.)
        std::thread::sleep(Duration::from_millis(150));
        c.send(bob, vec![3]).unwrap();
        assert!(relay.stored(&unread).is_empty());
        relay.stop();

        let relay = start(RelayConfig {
            ttl: Duration::from_secs(3600),
            ..config
        });
        assert!(relay.stored(&unread).is_empty(), "their rows were deleted");
        assert_eq!(relay.stored(&bob).len(), 1);
        relay.stop();
    }

    #[test]
    fn a_malformed_request_is_refused_and_the_relay_keeps_serving() {
        let relay = start(RelayConfig::default());
        let mut raw = std::net::TcpStream::connect(relay.addr()).unwrap();
        write_frame(&mut raw, &[9, 9, 9]).unwrap();
        let body = read_frame(&mut raw).unwrap().unwrap();
        assert_eq!(body, vec![2]);
        let mut c = conn(&relay);
        assert!(c.fetch([0; 32], 1).unwrap().is_empty());
        relay.stop();
    }

    #[test]
    fn a_stopped_relay_is_unreachable_and_a_restart_starts_empty() {
        let relay = start(RelayConfig::default());
        let addr = relay.addr();
        conn(&relay).send([2; 32], vec![1]).unwrap();
        relay.stop();
        assert!(
            Connection::connect(&addr.to_string(), Duration::from_millis(500))
                .and_then(|mut c| c.fetch([2; 32], 1))
                .is_err()
        );
        let again = serve(TcpListener::bind(addr).unwrap(), RelayConfig::default()).unwrap();
        assert!(conn(&again).fetch([2; 32], 10).unwrap().is_empty());
        again.stop();
    }

    /// With a database file, what the relay accepted survives a restart:
    /// envelopes not deleted, deletions, bundles and the sequence counter.
    /// Duplicate detection works on the loaded envelopes too.
    #[test]
    fn a_relay_with_a_database_keeps_mailboxes_and_bundles_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let config = RelayConfig {
            db: Some(dir.path().join("relay.db")),
            ..RelayConfig::default()
        };
        let bob = [2u8; 32];
        let relay = start(config.clone());
        let mut c = conn(&relay);
        let s1 = send_seq(&mut c, &relay, bob, b"one".to_vec());
        let s2 = send_seq(&mut c, &relay, bob, b"two".to_vec());
        c.put_bundle([1; 32], vec![5; 204]).unwrap();
        c.put_bundle([1; 32], vec![6; 204]).unwrap();
        c.delete(bob, vec![s1]).unwrap();
        relay.stop();

        let again = start(config.clone());
        let mut c = conn(&again);
        assert_eq!(c.fetch(bob, 10).unwrap(), vec![(s2, b"two".to_vec())]);
        assert_eq!(c.get_bundle([1; 32]).unwrap(), Some(vec![6; 204]));
        c.send(bob, b"two".to_vec()).unwrap();
        assert_eq!(again.stored(&bob), vec![(s2, b"two".to_vec())], "duplicate of a loaded envelope");
        let s3 = send_seq(&mut c, &again, bob, b"three".to_vec());
        assert!(s3 > s2, "the counter continues after a restart");
        again.stop();

        let third = start(config);
        assert_eq!(
            conn(&third).fetch(bob, 10).unwrap(),
            vec![(s2, b"two".to_vec()), (s3, b"three".to_vec())]
        );
        third.stop();
    }

    /// An envelope that expires while the relay runs is deleted from the
    /// file too: a restart with a longer TTL does not bring it back.
    #[test]
    fn an_envelope_that_expires_while_running_leaves_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let db = Some(dir.path().join("relay.db"));
        let relay = start(RelayConfig {
            ttl: Duration::from_millis(100),
            db: db.clone(),
            ..RelayConfig::default()
        });
        let mut c = conn(&relay);
        c.send([2; 32], vec![1]).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        assert!(c.fetch([2; 32], 10).unwrap().is_empty(), "expired in memory");
        relay.stop();
        let again = start(RelayConfig {
            db,
            ..RelayConfig::default()
        });
        assert!(again.stored(&[2; 32]).is_empty(), "and deleted from the file");
        again.stop();
    }

    /// A total-size cap smaller than one envelope and its costs is refused at
    /// start.
    #[test]
    fn a_total_size_cap_below_one_envelope_is_refused() {
        let err = serve(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            RelayConfig {
                max_total_bytes: MIN_TOTAL_BYTES - 1,
                ..RelayConfig::default()
            },
        )
        .err()
        .expect("refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// An envelope older than the TTL is not loaded after a restart.
    #[test]
    fn a_restarted_relay_does_not_load_expired_envelopes() {
        let dir = tempfile::tempdir().unwrap();
        let config = RelayConfig {
            ttl: Duration::from_millis(100),
            db: Some(dir.path().join("relay.db")),
            ..RelayConfig::default()
        };
        let relay = start(config.clone());
        conn(&relay).send([2; 32], vec![1]).unwrap();
        relay.stop();
        std::thread::sleep(Duration::from_millis(150));
        let again = start(config);
        assert!(again.stored(&[2; 32]).is_empty());
        assert!(conn(&again).fetch([2; 32], 10).unwrap().is_empty());
        again.stop();
    }

    /// Paging with FETCH_AFTER reaches every envelope of a full mailbox
    /// while all of them stay stored, and each page starts after the cursor
    /// whatever was deleted or appended in between.
    #[test]
    fn fetch_after_pages_through_a_mailbox_without_removing_anything() {
        let relay = start(RelayConfig::default());
        let mut c = conn(&relay);
        let bob = [2u8; 32];
        let n = DEFAULT_MAX_MAILBOX;
        for i in 0..n {
            c.send(bob, (i as u32).to_be_bytes().to_vec()).unwrap();
        }
        let seqs: Vec<u64> = relay.stored(&bob).into_iter().map(|(s, _)| s).collect();
        assert_eq!(seqs.len(), n);
        // The old FETCH only ever sees the first page.
        assert_eq!(c.fetch(bob, u16::MAX).unwrap().len(), MAX_FETCH as usize);
        let mut after = 0;
        let mut seen = Vec::new();
        loop {
            let page = c.fetch_after(bob, after, u16::MAX).unwrap();
            if page.is_empty() {
                break;
            }
            assert!(page.len() <= MAX_FETCH as usize);
            assert!(page.iter().all(|(s, _)| *s > after));
            assert!(page.windows(2).all(|w| w[0].0 < w[1].0));
            after = page.last().unwrap().0;
            seen.extend(page.into_iter().map(|(s, _)| s));
        }
        assert_eq!(seen, seqs);
        assert_eq!(relay.stored(&bob).len(), n, "reading removed nothing");
        assert!(c.fetch_after(bob, u64::MAX, 10).unwrap().is_empty());
        relay.stop();
    }

    #[test]
    fn fetch_after_skips_deleted_entries_and_sees_appended_ones() {
        let relay = start(RelayConfig::default());
        let mut c = conn(&relay);
        let bob = [2u8; 32];
        let s: Vec<u64> = (0..5u8).map(|i| send_seq(&mut c, &relay, bob, vec![i])).collect();
        let first = c.fetch_after(bob, 0, 2).unwrap();
        assert_eq!(first.iter().map(|x| x.0).collect::<Vec<_>>(), &s[..2]);
        // Between pages: the next entry is deleted, one is appended.
        c.delete(bob, vec![s[2]]).unwrap();
        let late = send_seq(&mut c, &relay, bob, vec![9]);
        let rest = c.fetch_after(bob, first[1].0, 10).unwrap();
        assert_eq!(
            rest.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![s[3], s[4], late]
        );
        // A duplicate SEND keeps the stored entry, at its position.
        c.send(bob, vec![0]).unwrap();
        assert_eq!(seq_of(&relay, bob, &[0]), s[0]);
        assert!(c.fetch_after(bob, late, 10).unwrap().is_empty());
        relay.stop();
    }

    #[test]
    fn fetch_after_does_not_return_expired_entries() {
        let relay = start(RelayConfig {
            ttl: Duration::from_millis(100),
            ..RelayConfig::default()
        });
        let mut c = conn(&relay);
        let a = send_seq(&mut c, &relay, [2; 32], vec![1]);
        assert_eq!(c.fetch_after([2; 32], 0, 10).unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(150));
        let b = send_seq(&mut c, &relay, [2; 32], vec![2]);
        assert_eq!(c.fetch_after([2; 32], 0, 10).unwrap(), vec![(b, vec![2])]);
        assert!(b > a);
        relay.stop();
    }

    /// A page holds at most what fits in one frame: a mailbox of the largest
    /// envelopes is read in pages of at least `MIN_PAGE`, and both FETCH and
    /// FETCH_AFTER keep answering instead of failing on an oversized response.
    #[test]
    fn a_page_of_large_envelopes_fits_in_one_frame() {
        let relay = start(RelayConfig::default());
        let mut c = conn(&relay);
        let n = 3 * MIN_PAGE + 2;
        for i in 0..n {
            let mut e = vec![0u8; MAX_ENVELOPE];
            e[..8].copy_from_slice(&(i as u64).to_be_bytes());
            c.send([2; 32], e).unwrap();
        }
        let seqs: Vec<u64> = relay.stored(&[2; 32]).into_iter().map(|(s, _)| s).collect();
        assert_eq!(seqs.len(), n);
        assert_eq!(c.fetch([2; 32], MAX_FETCH).unwrap().len(), MIN_PAGE);
        let (mut after, mut seen, mut pages) = (0, Vec::new(), 0);
        loop {
            let page = c.fetch_after([2; 32], after, MAX_FETCH).unwrap();
            if page.is_empty() {
                break;
            }
            assert!(page.len() >= MIN_PAGE.min(n - seen.len()));
            after = page.last().unwrap().0;
            seen.extend(page.into_iter().map(|(s, _)| s));
            pages += 1;
        }
        assert_eq!(seen, seqs);
        assert_eq!(pages, n.div_ceil(MIN_PAGE));
        relay.stop();
    }

    /// A mailbox holds 1 to `DEFAULT_MAX_MAILBOX` envelopes, the most a
    /// reader's scan covers in one round. Any other capacity is refused as
    /// invalid input before anything starts; nothing is clamped.
    #[test]
    fn a_mailbox_capacity_outside_the_supported_range_is_refused() {
        for ok in [DEFAULT_MAX_MAILBOX, 100, 1] {
            let relay = start(RelayConfig {
                max_mailbox: ok,
                ..RelayConfig::default()
            });
            assert!(conn(&relay).fetch([2; 32], 1).unwrap().is_empty(), "{ok}");
            relay.stop();
        }
        for bad in [0, DEFAULT_MAX_MAILBOX + 1, 100_000, usize::MAX] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let config = RelayConfig {
                max_mailbox: bad,
                ..RelayConfig::default()
            };
            let Err(e) = serve(listener, config) else {
                panic!("max_mailbox {bad} was accepted");
            };
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{bad}");
            assert!(e.to_string().contains(&bad.to_string()), "{e}");
            // Nothing was started: the listener is gone with the refusal.
            assert!(
                std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err(),
                "{bad}: something is listening"
            );
        }
    }

    /// The largest supported mailbox fills as before: 4096 envelopes are
    /// stored, the next one is refused with FULL, and a repeat of a stored one
    /// is still answered OK and stored once.
    #[test]
    fn a_mailbox_of_the_largest_supported_capacity_refuses_the_next_envelope() {
        let relay = start(RelayConfig::default());
        let mut c = conn(&relay);
        let first = send_seq(&mut c, &relay, [2; 32], 0u32.to_be_bytes().to_vec());
        for i in 1..DEFAULT_MAX_MAILBOX as u32 {
            c.send([2; 32], i.to_be_bytes().to_vec()).unwrap();
        }
        assert!(matches!(
            c.send([2; 32], vec![0xff; 5]),
            Err(super::client::ClientError::Refused(ErrorCode::Full))
        ));
        assert_eq!(relay.stored(&[2; 32]).len(), DEFAULT_MAX_MAILBOX);
        c.send([2; 32], 0u32.to_be_bytes().to_vec()).unwrap();
        assert_eq!(seq_of(&relay, [2; 32], &0u32.to_be_bytes()), first);
        assert_eq!(relay.stored(&[2; 32]).len(), DEFAULT_MAX_MAILBOX);
        relay.stop();
    }

    /// A relay that predates FETCH_AFTER answers it as it answers any
    /// operation it does not know: BAD_REQUEST, and the client reports that.
    #[test]
    fn a_relay_without_fetch_after_refuses_it_explicitly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let old = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let body = read_frame(&mut s).unwrap().unwrap();
            assert_eq!(body[0], 6);
            // What the relay before FETCH_AFTER does with op 6.
            write_frame(&mut s, &Response::Error(ErrorCode::BadRequest).encode()).unwrap();
        });
        let mut c = Connection::connect(&addr.to_string(), Duration::from_secs(5)).unwrap();
        assert!(matches!(
            c.fetch_after([2; 32], 0, 10),
            Err(super::client::ClientError::Refused(ErrorCode::BadRequest))
        ));
        old.join().unwrap();
    }

    /// Waits up to 2 s for the relay to track exactly `n` open connections.
    fn wait_for_connections(relay: &super::server::RelayHandle, n: usize) -> usize {
        let started = std::time::Instant::now();
        while relay.open_connections() != n && started.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        relay.open_connections()
    }

    /// Every connection kept a clone of its socket, and with it a file
    /// descriptor, until the relay stopped: 600 short connections left 600
    /// descriptors open, and a relay at its descriptor limit stopped
    /// answering concurrent clients. A closed connection now releases it.
    #[test]
    fn a_closed_connection_releases_its_descriptor() {
        let relay = start(RelayConfig::default());
        for i in 0..300u32 {
            let mut c = conn(&relay);
            c.send([2; 32], i.to_be_bytes().to_vec()).unwrap();
        }
        assert_eq!(wait_for_connections(&relay, 0), 0, "every closed connection released");

        // Open connections are still tracked, so `stop` can close them.
        let mut held: Vec<_> = (0..3).map(|_| conn(&relay)).collect();
        for c in &mut held {
            c.get_bundle([1; 32]).unwrap();
        }
        assert_eq!(wait_for_connections(&relay, 3), 3);
        drop(held.pop());
        assert_eq!(wait_for_connections(&relay, 2), 2);
        relay.stop();
        for mut c in held {
            assert!(c.get_bundle([1; 32]).is_err(), "stop closed the open connections");
        }
    }

    /// Over TCP, with a database: a SEND of new bytes and a SEND of the same
    /// bytes again are answered with the same frame, byte for byte: length 1,
    /// status OK, nothing else. So is a SEND of bytes the recipient deleted
    /// in between, which is stored again under a new number.
    #[test]
    fn a_new_and_a_duplicate_send_get_the_same_frame_over_tcp() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let relay = start(RelayConfig {
            db: Some(dir.path().join("relay.db")),
            ..RelayConfig::default()
        });
        let mut raw = std::net::TcpStream::connect(relay.addr()).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut answer = |envelope: &[u8]| -> Vec<u8> {
            let req = Request::Send {
                recipient: [2; 32],
                envelope: envelope.to_vec(),
            };
            write_frame(&mut raw, &req.encode()).unwrap();
            let mut len = [0u8; 4];
            raw.read_exact(&mut len).unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            raw.read_exact(&mut body).unwrap();
            [len.to_vec(), body].concat()
        };
        let new = answer(b"junk");
        let duplicate = answer(b"junk");
        let first = seq_of(&relay, [2; 32], b"junk");
        conn(&relay).delete([2; 32], vec![first]).unwrap();
        let again = answer(b"junk");
        assert_eq!(duplicate, new);
        assert_eq!(again, new);
        assert_eq!(new, [0, 0, 0, 1, 0]);
        assert!(seq_of(&relay, [2; 32], b"junk") > first, "stored again, under a new number");
        // Nothing more followed any answer.
        raw.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        assert!(raw.read(&mut [0u8; 1]).is_err(), "no trailing byte");
        relay.stop();
    }

    /// A number from the environment variable `name`, or `default`.
    fn env_number(name: &str, default: usize) -> usize {
        std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
    }

    /// `size` bytes that differ from those of every other `i` only in their
    /// last eight: the worst case for a search that compares stored bytes.
    fn alike(i: usize, size: usize) -> Vec<u8> {
        let mut e = vec![0x5a; size];
        e[size - 8..].copy_from_slice(&(i as u64).to_be_bytes());
        e
    }

    /// Prints percentiles of `times`.
    fn print_times(name: &str, mut times: Vec<Duration>) {
        times.sort();
        let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize].as_micros();
        let mean = times.iter().map(|t| t.as_micros()).sum::<u128>() / times.len() as u128;
        println!(
            "  {name}: n={} min={}us p10={}us p50={}us p90={}us p99={}us max={}us mean={mean}us",
            times.len(),
            times[0].as_micros(),
            at(0.10),
            at(0.50),
            at(0.90),
            at(0.99),
            times[times.len() - 1].as_micros(),
        );
    }

    /// A relay with a database in `dir`, or without one.
    fn timing_relay(dir: &std::path::Path, with_db: bool) -> super::server::RelayHandle {
        start(RelayConfig {
            db: with_db.then(|| dir.join("relay.db")),
            ..RelayConfig::default()
        })
    }

    /// Measurement, not a check: the answer times of SENDs of new bytes and
    /// of bytes already stored, in pairs, on a relay with a database and
    /// on one without, over TCP on loopback. Envelopes differ only in their
    /// last bytes. After a warm-up that is not counted, prints percentiles
    /// for both. Run with
    /// `cargo test -p relay --release -- --ignored --nocapture send_answer_times`
    /// (`RELAY_TIMING_PAIRS` sets the number of pairs, 1000 by default, and
    /// `RELAY_TIMING_SIZE` the envelope size, 1024 bytes by default).
    #[test]
    #[ignore = "a timing measurement that prints its numbers; it asserts nothing about time"]
    fn send_answer_times_new_versus_duplicate() {
        use std::time::Instant;
        let pairs = env_number("RELAY_TIMING_PAIRS", 1000);
        let size = env_number("RELAY_TIMING_SIZE", 1024).max(8);
        let warm_up = 100;
        assert!(warm_up + pairs <= DEFAULT_MAX_MAILBOX);
        for with_db in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let relay = timing_relay(dir.path(), with_db);
            let mut c = conn(&relay);
            let (mut new, mut duplicate) = (Vec::new(), Vec::new());
            // Which of the pair goes first, from a fixed pseudo-random
            // sequence (xorshift), so that a cost recurring every few
            // requests (a WAL checkpoint) does not fall on one kind by the
            // rhythm of strict alternation.
            let mut order = 0x9e37_79b9_7f4a_7c15u64;
            for i in 0..warm_up + pairs {
                order ^= order << 13;
                order ^= order >> 7;
                order ^= order << 17;
                // The same bytes as an envelope stored before, spread over
                // the mailbox (for i = 0, the one just stored: new goes first).
                let j = if i == 0 { 0 } else { (order >> 1) as usize % i };
                let mut timed = |e: Vec<u8>| {
                    let started = Instant::now();
                    c.send([2; 32], e).unwrap();
                    started.elapsed()
                };
                let (took_new, took_duplicate) = if order & 1 == 0 || i == 0 {
                    let n = timed(alike(i, size));
                    (n, timed(alike(j, size)))
                } else {
                    let d = timed(alike(j, size));
                    (timed(alike(i, size)), d)
                };
                if i >= warm_up {
                    new.push(took_new);
                    duplicate.push(took_duplicate);
                }
            }
            assert_eq!(relay.stored(&[2; 32]).len(), warm_up + pairs);
            relay.stop();
            println!(
                "SEND answer times, {pairs} pairs after {warm_up}, {size}-byte envelopes alike but for their last bytes, {}, loopback TCP:",
                if with_db { "database" } else { "memory only" }
            );
            print_times("new", new);
            print_times("duplicate", duplicate);
        }
    }

    /// Measurement, not a check: whether the answer time to a SEND shows that
    /// its bytes are still stored, as in the probe of tracker R-9 (a stranger
    /// resends junk; the owner's round deletes everything from strangers). A
    /// mailbox holds `RELAY_SCAN_STORED` (1000 by default) envelopes of
    /// `RELAY_SCAN_SIZE` bytes (64 KiB), alike but for their last bytes, the
    /// target stored last. `RELAY_SCAN_ROUNDS` times (21), after three
    /// uncounted ones, the target is sent again while all are stored, and
    /// again after the owner deleted them all (it is then stored anew): as
    /// the first write after that DELETE, and, the next round, after one
    /// unrelated write in between (with a database, the first commit after a
    /// large DELETE costs more whatever it is). Prints all three, with a
    /// database and without. Run with
    /// `cargo test -p relay --release -- --ignored --nocapture send_answer_times_still_stored`
    #[test]
    #[ignore = "a timing measurement that prints its numbers; it asserts nothing about time"]
    fn send_answer_times_still_stored_versus_deleted() {
        use std::time::Instant;
        let count = env_number("RELAY_SCAN_STORED", 1000).max(1);
        let size = env_number("RELAY_SCAN_SIZE", MAX_ENVELOPE).max(8);
        let rounds = env_number("RELAY_SCAN_ROUNDS", 21);
        let warm_up = 3;
        assert!(count <= DEFAULT_MAX_MAILBOX);
        let to = [2u8; 32];
        for with_db in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let relay = timing_relay(dir.path(), with_db);
            let mut c = conn(&relay);
            let fill = |c: &mut Connection| {
                for i in 0..count {
                    c.send(to, alike(i, size)).unwrap();
                }
            };
            let target = alike(count - 1, size);
            let (mut still_stored, mut first_write, mut deleted) = (Vec::new(), Vec::new(), Vec::new());
            for round in 0..2 * (warm_up + rounds) {
                // Even rounds: the target is the first write after the DELETE.
                let right_after = round % 2 == 0;
                fill(&mut c);
                let started = Instant::now();
                c.send(to, target.clone()).unwrap();
                let took_stored = started.elapsed();
                let stored = relay.stored(&to);
                assert_eq!(stored.len(), count);
                assert_eq!(stored.last().map(|(_, e)| e), Some(&target), "the target is newest");
                let all: Vec<u64> = stored.into_iter().map(|(s, _)| s).collect();
                c.delete(to, all).unwrap();
                if !right_after {
                    c.send([3; 32], alike(round, 16)).unwrap();
                }
                let started = Instant::now();
                c.send(to, target.clone()).unwrap();
                let took_deleted = started.elapsed();
                let left: Vec<u64> = relay.stored(&to).into_iter().map(|(s, _)| s).collect();
                assert_eq!(left.len(), 1, "stored anew");
                c.delete(to, left).unwrap();
                if round >= 2 * warm_up {
                    still_stored.push(took_stored);
                    if right_after {
                        first_write.push(took_deleted);
                    } else {
                        deleted.push(took_deleted);
                    }
                }
            }
            relay.stop();
            println!(
                "SEND of the newest of {count} stored {size}-byte envelopes alike but for their last bytes, {} rounds, {}, loopback TCP:",
                2 * rounds,
                if with_db { "database" } else { "memory only" }
            );
            print_times("stored", still_stored);
            print_times("deleted", deleted);
            print_times("deleted, first write after the DELETE", first_write);
        }
    }

    #[test]
    fn the_canary_is_detected() {
        let relay = start(RelayConfig {
            canary: Some(b"SECRET".to_vec()),
            ..RelayConfig::default()
        });
        let mut c = conn(&relay);
        c.send([2; 32], b"xxSECRETxx".to_vec()).unwrap();
        c.send([2; 32], b"ciphertext".to_vec()).unwrap();
        assert_eq!(relay.canary_hits(), 1);
        relay.stop();
    }

    /// A total-size cap of exactly one envelope and its costs is the smallest
    /// accepted, and
    /// an envelope of the largest size is stored under it.
    #[test]
    fn a_total_size_cap_of_one_envelope_is_accepted() {
        let relay = start(RelayConfig {
            max_total_bytes: MIN_TOTAL_BYTES,
            ..RelayConfig::default()
        });
        conn(&relay).send([2; 32], vec![1; MAX_ENVELOPE]).unwrap();
        relay.stop();
    }

    /// Either connection limit at zero is refused at start, each on its own.
    #[test]
    fn a_connection_limit_of_zero_is_refused() {
        for (all, per_address) in [(0, 1), (1, 0), (0, 0)] {
            let Err(e) = serve(
                TcpListener::bind("127.0.0.1:0").unwrap(),
                RelayConfig {
                    max_connections: all,
                    max_connections_per_address: per_address,
                    ..RelayConfig::default()
                },
            ) else {
                panic!("max_connections {all}, per address {per_address} was accepted");
            };
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{all} {per_address}");
        }
    }

    /// Under a limit of one connection, a second one is closed unanswered
    /// while the first is open, and served once the first has closed: a
    /// closed connection gives its place back.
    #[test]
    fn a_closed_connection_gives_its_place_back() {
        let relay = start(RelayConfig {
            max_connections: 1,
            max_connections_per_address: 1,
            ..RelayConfig::default()
        });
        let mut first = conn(&relay);
        first.get_bundle([1; 32]).unwrap();
        assert!(conn(&relay).get_bundle([1; 32]).is_err(), "over the limit");
        drop(first);
        let started = std::time::Instant::now();
        loop {
            if conn(&relay).get_bundle([1; 32]).is_ok() {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(3), "the place never came back");
            std::thread::sleep(Duration::from_millis(20));
        }
        relay.stop();
    }

    /// After a restart the envelopes loaded from the database count against
    /// `max_total_bytes` as before: what would pass the cap with them is
    /// refused with FULL.
    #[test]
    fn a_restarted_relay_counts_the_bytes_it_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let config = RelayConfig {
            db: Some(dir.path().join("relay.db")),
            max_total_bytes: MIN_TOTAL_BYTES,
            ..RelayConfig::default()
        };
        let relay = start(config.clone());
        conn(&relay).send([2; 32], vec![1; 40_000]).unwrap();
        relay.stop();
        let again = start(config);
        assert!(matches!(
            conn(&again).send([3; 32], vec![2; 40_000]),
            Err(super::client::ClientError::Refused(ErrorCode::Full))
        ));
        assert_eq!(again.stored(&[2; 32]).len(), 1);
        assert!(again.stored(&[3; 32]).is_empty());
        again.stop();
    }

    /// The costs of the envelopes loaded from the database, and of their
    /// mailboxes, count too: as many one-byte envelopes as reach the cap by
    /// their costs, and the next one is refused.
    #[test]
    fn a_restarted_relay_counts_the_costs_of_what_it_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let count = 50;
        let config = RelayConfig {
            db: Some(dir.path().join("relay.db")),
            max_total_bytes: count * (1 + ENVELOPE_COST + MAILBOX_COST),
            ..RelayConfig::default()
        };
        let relay = start(config.clone());
        let mut c = conn(&relay);
        for to in 0..count as u8 {
            c.send([to; 32], vec![1]).unwrap();
        }
        relay.stop();
        let again = start(config);
        assert!(matches!(
            conn(&again).send([200; 32], vec![1]),
            Err(super::client::ClientError::Refused(ErrorCode::Full))
        ));
        conn(&again).delete([0; 32], again.stored(&[0; 32]).iter().map(|(s, _)| *s).collect()).unwrap();
        conn(&again).send([200; 32], vec![1]).unwrap();
        again.stop();
    }

    /// A client that sends a frame a byte at a time is closed once the
    /// request has taken `request_timeout`, though each byte comes well
    /// within the time one read may wait. Requests that arrive whole go on
    /// for longer than that: each has the time anew.
    #[test]
    fn a_trickled_request_is_closed_at_its_deadline() {
        use std::io::{Read, Write};
        let relay = start(RelayConfig {
            request_timeout: Duration::from_millis(400),
            ..RelayConfig::default()
        });
        let mut honest = conn(&relay);
        let mut slow = std::net::TcpStream::connect(relay.addr()).unwrap();
        slow.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        slow.write_all(&1000u32.to_be_bytes()).unwrap();
        let started = std::time::Instant::now();
        let mut closed_after = None;
        while started.elapsed() < Duration::from_millis(1500) {
            honest.get_bundle([1; 32]).unwrap();
            if closed_after.is_none() {
                let _ = slow.write_all(&[2]);
                // Nothing to read while it is open: a timeout.
                match slow.read(&mut [0; 8]) {
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                    _ => closed_after = Some(started.elapsed()),
                }
            } else {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let closed_after = closed_after.expect("the trickled request was never cut off");
        assert!(closed_after >= Duration::from_millis(350), "{closed_after:?}: the whole time was given");
        relay.stop();
    }
}
