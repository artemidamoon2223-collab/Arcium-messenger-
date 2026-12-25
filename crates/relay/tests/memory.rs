//! What stored envelopes take in the relay's memory, against what the relay
//! counts for them under `RelayConfig::max_total_bytes` (`ENVELOPE_COST`,
//! `MAILBOX_COST`, and on V2 `SENDER_COST`): the count must be the larger, or
//! a flood of small envelopes takes more memory than the cap names. The same
//! for stored bundles and `RelayConfig::max_bundle_bytes` (`BUNDLE_COST`). A
//! test binary of its own, because it counts every allocation of the process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::TcpListener;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;

use relay::auth::RelayKeys;
use relay::client::Connection;
use relay::server::{serve, serve_v2, RelayConfig, BUNDLE_COST, ENVELOPE_COST, KEPT_COST, MAILBOX_COST, SENDER_COST};
use x25519_dalek::{PublicKey, StaticSecret};

/// The system allocator, counting the bytes in use and, for each block, the
/// 16 bytes an allocator may need beside it.
struct Counting;

static IN_USE: AtomicIsize = AtomicIsize::new(0);
const PER_BLOCK: usize = 16;

// SAFETY: every call goes to `System` unchanged; only a counter is added.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        IN_USE.fetch_add((layout.size() + PER_BLOCK) as isize, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        IN_USE.fetch_sub((layout.size() + PER_BLOCK) as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The size of the smallest envelope a V2 relay stores.
const SMALLEST: usize = 37;

fn key(i: usize) -> [u8; 32] {
    let mut k = [0; 32];
    k[..8].copy_from_slice(&(i as u64).to_le_bytes());
    k
}

fn envelope(i: usize) -> Vec<u8> {
    let mut e = vec![0; SMALLEST];
    e[..8].copy_from_slice(&(i as u64).to_le_bytes());
    e
}

/// The memory a relay holds after `mailboxes` mailboxes were sent `sent`
/// envelopes each, all but `kept` of them, spread evenly, were deleted
/// again, and then all but the first `left` mailboxes were emptied; and what
/// the relay counts for it.
fn taken_and_counted(mailboxes: usize, sent: usize, kept: usize, left: usize) -> (usize, usize) {
    let relay = serve(TcpListener::bind("127.0.0.1:0").unwrap(), RelayConfig::default()).unwrap();
    let connect = || Connection::connect(&relay.addr().to_string(), Duration::from_secs(10)).unwrap();
    // A first request, so that what the relay allocates once is there.
    connect().get_bundle([0xff; 32]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let before = IN_USE.load(Ordering::Relaxed);
    let mut c = connect();
    for m in 0..mailboxes {
        for i in 0..sent {
            c.send(key(m), envelope(i)).unwrap();
        }
        if kept < sent {
            let mut seqs: Vec<u64> = relay.stored(&key(m)).iter().map(|(seq, _)| *seq).collect();
            let (mut i, every) = (0, sent.div_ceil(kept));
            seqs.retain(|_| (i % every != 0, i += 1).0);
            assert_eq!(sent - seqs.len(), kept);
            c.delete(key(m), seqs).unwrap();
        }
    }
    for m in left..mailboxes {
        let seqs = relay.stored(&key(m)).iter().map(|(seq, _)| *seq).collect();
        c.delete(key(m), seqs).unwrap();
    }
    drop(c);
    std::thread::sleep(Duration::from_millis(100));
    let taken = (IN_USE.load(Ordering::Relaxed) - before).max(0) as usize;
    relay.stop();
    (taken, left * (MAILBOX_COST + kept * (SMALLEST + ENVELOPE_COST)))
}

/// As [`taken_and_counted`], for `live` envelopes, in one mailbox or
/// (`each`) in one of their own each, of which the oldest is deleted and a
/// new one sent `churn` times, and then the older half deleted: removals
/// leave places in a hash map that cannot be used again, and it doubles for
/// them once although it holds no more than before.
fn taken_and_counted_after_churn(each: bool, live: usize, churn: usize) -> (usize, usize) {
    let relay = serve(TcpListener::bind("127.0.0.1:0").unwrap(), RelayConfig::default()).unwrap();
    let connect = || Connection::connect(&relay.addr().to_string(), Duration::from_secs(10)).unwrap();
    connect().get_bundle([0xff; 32]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let before = IN_USE.load(Ordering::Relaxed);
    let mut c = connect();
    let to = |i: usize| key(if each { i } else { 0 });
    let delete = |c: &mut Connection, i: usize| {
        let oldest = relay.stored(&to(i))[0].0;
        c.delete(to(i), vec![oldest]).unwrap();
    };
    for i in 0..live {
        c.send(to(i), envelope(i)).unwrap();
    }
    for i in 0..churn {
        delete(&mut c, i);
        c.send(to(live + i), envelope(live + i)).unwrap();
    }
    let kept = live.div_ceil(2);
    for i in churn..churn + live - kept {
        delete(&mut c, i);
    }
    drop(c);
    std::thread::sleep(Duration::from_millis(100));
    let taken = (IN_USE.load(Ordering::Relaxed) - before).max(0) as usize;
    relay.stop();
    let mailboxes = if each { kept } else { 1 };
    (taken, mailboxes * MAILBOX_COST + kept * (SMALLEST + ENVELOPE_COST))
}

/// The memory a relay holds for `kept` bundles of `len` bytes, after
/// `owners` owners each put one under a cap that holds `kept` of them (so
/// all but the last `kept` were dropped again); and what the relay counts.
fn bundles_taken_and_counted(owners: usize, kept: usize, len: usize) -> (usize, usize) {
    let config = RelayConfig {
        max_bundle_bytes: kept * (len + BUNDLE_COST),
        ..RelayConfig::default()
    };
    let relay = serve(TcpListener::bind("127.0.0.1:0").unwrap(), config).unwrap();
    let connect = || Connection::connect(&relay.addr().to_string(), Duration::from_secs(10)).unwrap();
    connect().get_bundle([0xff; 32]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let before = IN_USE.load(Ordering::Relaxed);
    let mut c = connect();
    for i in 0..owners {
        c.put_bundle(key(i), vec![7; len]).unwrap();
    }
    assert_eq!(c.get_bundle(key(owners - kept)).unwrap(), Some(vec![7; len]));
    if owners > kept {
        assert_eq!(c.get_bundle(key(owners - kept - 1)).unwrap(), None);
    }
    drop(c);
    std::thread::sleep(Duration::from_millis(100));
    let taken = (IN_USE.load(Ordering::Relaxed) - before).max(0) as usize;
    relay.stop();
    (taken, kept * (len + BUNDLE_COST))
}

/// The memory a V2 relay holds after `senders` senders, each on a
/// connection of its own, sent the smallest envelope to their own key, and
/// each deleted it again once `kept` more had sent theirs (so `kept` are
/// stored throughout, of ever new senders); and what the relay counts, the
/// room it keeps for the deleted ones included.
fn senders_taken_and_counted(senders: usize, kept: usize) -> (usize, usize) {
    let keys = RelayKeys::generate().unwrap();
    let config = RelayConfig {
        max_connections_per_address: 1024,
        max_connections: 2048,
        ..RelayConfig::default()
    };
    let relay = serve_v2(TcpListener::bind("127.0.0.1:0").unwrap(), config, &keys).unwrap();
    let addr = keys.address("127.0.0.1", relay.addr().port()).unwrap();
    let authed = |i: usize| {
        // The number in bytes an X25519 secret uses whole: its first byte
        // loses three bits, so eight numbers there would be one key.
        let mut secret = [0x40; 32];
        secret[8..16].copy_from_slice(&(i as u64).to_le_bytes());
        let sk = StaticSecret::from(secret);
        let pk = PublicKey::from(&sk).to_bytes();
        let mut c = Connection::connect_v2(&addr, Duration::from_secs(10)).unwrap();
        c.authenticate(pk, |auth_pk, out| *out = sk.diffie_hellman(&PublicKey::from(*auth_pk)).to_bytes())
            .unwrap();
        (c, pk)
    };
    // A first sender, so that what the relay and TLS allocate once is there.
    let (mut c, pk) = authed(senders);
    c.send(pk, [&[0; 5][..], &pk].concat()).unwrap();
    let seqs = relay.stored(&pk).iter().map(|(seq, _)| *seq).collect();
    c.delete(pk, seqs).unwrap();
    drop(c);
    std::thread::sleep(Duration::from_millis(200));
    let before = IN_USE.load(Ordering::Relaxed);
    let mut holding = std::collections::VecDeque::new();
    for i in 0..senders {
        let (mut c, pk) = authed(i);
        let envelope = [&[0; 5][..], &pk].concat();
        assert_eq!(envelope.len(), SMALLEST);
        c.send(pk, envelope).unwrap();
        let seqs: Vec<u64> = relay.stored(&pk).iter().map(|(seq, _)| *seq).collect();
        assert_eq!(seqs.len(), 1, "a mailbox of its own");
        holding.push_back((c, pk, seqs));
        if holding.len() > kept {
            let (mut c, pk, seqs) = holding.pop_front().unwrap();
            c.delete(pk, seqs).unwrap();
        }
    }
    drop(holding);
    // Every connection's thread, and what TLS held for it, is gone.
    std::thread::sleep(Duration::from_millis(500));
    let taken = (IN_USE.load(Ordering::Relaxed) - before).max(0) as usize;
    relay.stop();
    let stored = kept * (MAILBOX_COST + SMALLEST + ENVELOPE_COST + SENDER_COST);
    (taken, stored + (senders - kept) * (KEPT_COST + SENDER_COST))
}

/// The memory a V2 relay holds for the room it keeps after one sender sent
/// `sent` small envelopes to its own key and deleted each; and what the
/// relay counts.
fn kept_room_taken_and_counted(sent: usize) -> (usize, usize) {
    let keys = RelayKeys::generate().unwrap();
    let relay = serve_v2(TcpListener::bind("127.0.0.1:0").unwrap(), RelayConfig::default(), &keys).unwrap();
    let addr = keys.address("127.0.0.1", relay.addr().port()).unwrap();
    let sk = StaticSecret::from([0x40; 32]);
    let pk = PublicKey::from(&sk).to_bytes();
    let mut c = Connection::connect_v2(&addr, Duration::from_secs(10)).unwrap();
    c.authenticate(pk, |auth_pk, out| *out = sk.diffie_hellman(&PublicKey::from(*auth_pk)).to_bytes())
        .unwrap();
    let send_and_delete = |c: &mut Connection, i: usize| {
        c.send(pk, [&[0; 5][..], &pk, &(i as u64).to_le_bytes()].concat()).unwrap();
        let seqs = relay.stored(&pk).iter().map(|(seq, _)| *seq).collect();
        c.delete(pk, seqs).unwrap();
    };
    send_and_delete(&mut c, sent);
    let before = IN_USE.load(Ordering::Relaxed);
    for i in 0..sent {
        send_and_delete(&mut c, i);
    }
    let taken = (IN_USE.load(Ordering::Relaxed) - before).max(0) as usize;
    relay.stop();
    (taken, sent * KEPT_COST)
}

/// One test, so that nothing else runs in the process while it counts. The
/// numbers are the worst for a hash map, which doubles when it is 7/8 full:
/// one more than fits before it does.
#[test]
fn stored_envelopes_take_no_more_memory_than_the_cap_counts() {
    for (what, mailboxes, sent, kept, left) in [
        ("one envelope each", 7169, 1, 1, 7169),
        ("four each", 1793, 4, 4, 1793),
        ("eight each", 897, 8, 8, 897),
        ("one full mailbox", 1, 4096, 4096, 1),
        ("one mailbox, its index just doubled", 1, 3585, 3585, 1),
        ("449, then one each", 50, 449, 1, 50),
        ("filled, then every fourth kept", 4, 3585, 897, 4),
        // The map of mailboxes after a peak: half of them still there, so
        // that it has given nothing back yet; and nearly all gone.
        ("7169 mailboxes, then half", 7169, 1, 1, 3585),
        ("7169 mailboxes, then 20", 7169, 1, 1, 20),
    ] {
        let (taken, counted) = taken_and_counted(mailboxes, sent, kept, left);
        println!("{what}: {taken} bytes taken, {counted} counted");
        assert!(taken <= counted, "{what}: {taken} bytes taken, {counted} counted");
        // And not far more than is taken, or the cap would refuse too early.
        assert!(counted <= 8 * taken, "{what}: {taken} bytes taken, {counted} counted");
    }
    // The number of live envelopes is the worst here too: just over half of
    // what a map of 512 places may fill.
    for (what, each) in [("one mailbox, churned", false), ("a mailbox each, churned", true)] {
        let (taken, counted) = taken_and_counted_after_churn(each, 230, 12_000);
        println!("{what}: {taken} bytes taken, {counted} counted");
        assert!(taken <= counted, "{what}: {taken} bytes taken, {counted} counted");
    }
    // Bundles: the worst fill of the map as above, empty and of a usual
    // size; and after many more owners than the cap holds came and went.
    for (what, owners, kept, len) in [
        ("7169 empty bundles", 7169, 7169, 0),
        ("7169 bundles of 204 bytes", 7169, 7169, 204),
        ("897 bundles", 897, 897, 1),
        ("12230 owners, 230 kept", 12_230, 230, 0),
        ("7169 owners, 3585 kept", 7169, 3585, 0),
    ] {
        let (taken, counted) = bundles_taken_and_counted(owners, kept, len);
        println!("{what}: {taken} bytes taken, {counted} counted");
        assert!(taken <= counted, "{what}: {taken} bytes taken, {counted} counted");
        assert!(counted <= 8 * taken, "{what}: {taken} bytes taken, {counted} counted");
    }
    // V2: each envelope from a sender of its own, in a mailbox of its own.
    for (what, senders, kept) in [("897 senders", 897, 897), ("230 senders, churned", 6230, 230)] {
        let (taken, counted) = senders_taken_and_counted(senders, kept);
        println!("{what}: {taken} bytes taken, {counted} counted");
        assert!(taken <= counted, "{what}: {taken} bytes taken, {counted} counted");
    }
    // The room kept for deleted envelopes, by itself.
    let (taken, counted) = kept_room_taken_and_counted(4000);
    println!("room kept for 4000: {taken} bytes taken, {counted} counted");
    assert!(taken <= counted, "room kept: {taken} bytes taken, {counted} counted");
    assert!(counted <= 8 * taken, "room kept: {taken} bytes taken, {counted} counted");
}
