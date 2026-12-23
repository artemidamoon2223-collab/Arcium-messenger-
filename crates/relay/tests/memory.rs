//! What stored envelopes take in the relay's memory, against what the relay
//! counts for them under `RelayConfig::max_total_bytes` (`ENVELOPE_COST`,
//! `MAILBOX_COST`): the count must be the larger, or a flood of small
//! envelopes takes more memory than the cap names. A test binary of its own,
//! because it counts every allocation of the process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::TcpListener;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;

use relay::client::Connection;
use relay::server::{serve, RelayConfig, ENVELOPE_COST, MAILBOX_COST};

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
}
