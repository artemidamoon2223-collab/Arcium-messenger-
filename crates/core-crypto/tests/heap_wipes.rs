//! Two wipes of heap buffers in the version-3 ratchet, pinned from outside
//! the crate (`docs/SECURITY-FINDINGS.md`, "Update 2026-12-15", H-7, G-2
//! item 1):
//!
//! - the joined plaintext `prefix ‖ payload` that
//!   `DoubleRatchet::encrypt` seals (`ratchet/rekey.rs`,
//!   `encrypt_with_prefix`);
//! - the copy of a record's version-2 part that `from_checkpoint_v3` hands to
//!   the version-2 decoder (`ratchet/checkpoint/v3.rs`).
//!
//! And one outside the ratchet: the ML-KEM seed that the `Drop` of
//! `HybridSecretKey` wipes with `Vec::zeroize` (`hybrid.rs`).
//!
//! How. This test binary installs its own global allocator. While a thread
//! has armed it, every block that thread frees is searched, before it goes
//! back to the system allocator, for a byte string the test chose (the
//! "needle"). A buffer that was wiped before it was freed holds zeros; one
//! that was not still holds the needle, and the test fails. The block is
//! read while it is still allocated, so nothing reads freed memory; and the
//! allocator fills every block with zeros when it hands it out, so no byte
//! it reads was left unwritten (the spare capacity of a `Vec`, for one). This is
//! test code only: the library is built as it ships (its unit tests swap in
//! a counting `Zeroizing`, this binary does not), and no library code
//! changes.
//!
//! What it does not show:
//! - copies outside the heap: registers and stack frames (the pseudorandom
//!   key of `kdf_rk_pq`, which is a local array, and the fields a failed
//!   decrypt moves back out of its snapshot in `restore`, G-2 items 1 and 2,
//!   cannot be observed this way, and no test here claims them);
//! - a block that is never freed while the thread is armed;
//! - copies the allocator does not see, such as pages the system later
//!   swaps. (This allocator keeps the default `realloc`, which allocates,
//!   copies and frees through it, so the old block of a grown buffer is
//!   searched; `System` alone might grow a block in place);
//! - that the bytes of the needle are the only secret in the buffer: each
//!   ratchet test searches for one known string and the hybrid test for each
//!   half of the seed in turn, so a wipe that missed only part of a string
//!   would pass unseen; the code wipes each buffer as a whole (`Zeroizing`
//!   in the ratchet, `Vec::zeroize` in the `Drop` of `HybridSecretKey`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use core_crypto::ratchet::DoubleRatchet;
use core_crypto::rng::os_rng;
use x25519_dalek::{PublicKey, StaticSecret};

/// The longest needle a test may set.
const NEEDLE_MAX: usize = 64;

thread_local! {
    // `const` initialisers of `Copy` types: no destructor is registered and
    // nothing allocates when the allocator reads them.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static NEEDLE: Cell<[u8; NEEDLE_MAX]> = const { Cell::new([0; NEEDLE_MAX]) };
    static NEEDLE_LEN: Cell<usize> = const { Cell::new(0) };
    static HITS: Cell<usize> = const { Cell::new(0) };
}

struct SearchingAllocator;

// SAFETY: every call is forwarded to `System` with the same arguments. The
// additions: `alloc` writes zeros over the whole block it returns, which is
// its own to write; `dealloc` reads `layout.size()` bytes of a block that is
// still allocated, before it is freed, and every one of those bytes was
// written (by `alloc` at least).
unsafe impl GlobalAlloc for SearchingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged; a zeroed block is a valid result of
        // `alloc`, and `layout.size()` bytes from a non-null result are ours.
        unsafe {
            let ptr = System.alloc(layout);
            if !ptr.is_null() {
                ptr.write_bytes(0, layout.size());
            }
            ptr
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // `try_with`: a thread being torn down may have dropped its locals.
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            let len = NEEDLE_LEN.with(Cell::get);
            let needle = NEEDLE.with(Cell::get);
            // SAFETY: `ptr` is a live block of `layout.size()` bytes that this
            // allocator handed out and zeroed (`alloc`); it is read before it
            // is freed.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if len > 0 && block.windows(len).any(|w| w == &needle[..len]) {
                HITS.with(|h| h.set(h.get() + 1));
            }
        }
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: SearchingAllocator = SearchingAllocator;

/// Runs `f` with the allocator armed for `needle` on this thread and returns
/// how many blocks freed meanwhile still held it, with `f`'s result. The
/// result is returned, not dropped inside, so blocks it owns are not counted.
fn freed_blocks_holding<T>(needle: &[u8], f: impl FnOnce() -> T) -> (usize, T) {
    assert!(!needle.is_empty() && needle.len() <= NEEDLE_MAX);
    let mut buf = [0u8; NEEDLE_MAX];
    buf[..needle.len()].copy_from_slice(needle);
    NEEDLE.with(|n| n.set(buf));
    NEEDLE_LEN.with(|n| n.set(needle.len()));
    HITS.with(|h| h.set(0));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (HITS.with(Cell::get), out)
}

/// The session's associated data, `IK_A ‖ IK_B` (the rekey calls need 64 bytes).
const AD: [u8; 64] = [0x5A; 64];

/// A 64-byte string that occurs nowhere else in this process by chance.
fn marker() -> [u8; 64] {
    let mut m = [0u8; 64];
    for (i, b) in m.iter_mut().enumerate() {
        *b = 0xC3 ^ (i as u8).wrapping_mul(37);
    }
    m
}

/// A version-3 pair in which both sides have received.
fn established() -> (DoubleRatchet, DoubleRatchet) {
    let root = [7u8; 32];
    let bob_spk = StaticSecret::random_from_rng(&mut os_rng());
    let mut alice = DoubleRatchet::init_alice_v3(&root, PublicKey::from(&bob_spk), 1_800_000_000);
    let mut bob = DoubleRatchet::init_bob_v3(&root, bob_spk);
    let (h, c) = alice.encrypt(b"hi", &AD).unwrap();
    bob.decrypt(&h, &c, &AD).unwrap();
    let (h, c) = bob.encrypt(b"yo", &AD).unwrap();
    alice.decrypt(&h, &c, &AD).unwrap();
    (alice, bob)
}

/// The detector itself: a buffer freed without a wipe is found, a wiped one
/// is not. Without this, the tests below would pass on an allocator that
/// never searched.
#[test]
fn the_search_finds_an_unwiped_buffer_and_not_a_wiped_one() {
    let m = marker();
    let (hits, ()) = freed_blocks_holding(&m, || drop(m.to_vec()));
    assert_eq!(hits, 1, "a plain Vec holding the marker was freed");
    let (hits, ()) = freed_blocks_holding(&m, || drop(zeroize::Zeroizing::new(m.to_vec())));
    assert_eq!(hits, 0, "a Zeroizing<Vec> is wiped before it is freed");
}

/// `encrypt` joins the control prefix and the payload in a buffer of its
/// own; that buffer is wiped before it is freed. The payload is the caller's
/// and stays alive; the ciphertext blocks freed hold no plaintext.
#[test]
fn encrypt_wipes_the_joined_plaintext() {
    let (mut alice, mut bob) = established();
    let mut payload = b"before ".to_vec();
    payload.extend_from_slice(&marker());
    payload.extend_from_slice(b" after");

    let (hits, out) = freed_blocks_holding(&marker(), || alice.encrypt(&payload, &AD));
    let (h, c) = out.unwrap();
    assert_eq!(hits, 0, "a freed block still held the plaintext");

    // The message is the one sent.
    assert_eq!(&bob.decrypt(&h, &c, &AD).unwrap()[..], &payload[..]);
}

/// `from_checkpoint_v3` copies the record's version-2 part into a buffer for
/// the version-2 decoder; that buffer is wiped before it is freed. The needle
/// is the 64 bytes after the version byte (the presence flags, the secret of
/// `dhs` and 31 bytes of `dhr`, `ratchet/checkpoint.rs` layout): they are
/// copied into that buffer, and the decoded state keeps these keys in fixed
/// arrays, not on the heap.
#[test]
fn from_checkpoint_v3_wipes_its_copy_of_the_version_2_part() {
    let (alice, _bob) = established();
    let record = alice.to_checkpoint_v3().unwrap();
    let needle: [u8; 64] = record[1..65].try_into().unwrap();
    assert_ne!(needle, [0u8; 64], "the needle is not zeros, which a wipe leaves");

    let (hits, decoded) = freed_blocks_holding(&needle, || DoubleRatchet::from_checkpoint_v3(&record));
    let decoded = decoded.unwrap();
    assert_eq!(hits, 0, "a freed block still held the version-2 part");

    // The record decodes to the same state.
    assert_eq!(&decoded.to_checkpoint_v3().unwrap()[..], &record[..]);
}

/// Dropping a `HybridSecretKey` wipes its ML-KEM seed before the buffer is
/// freed (`hybrid.rs`, `impl Drop for HybridSecretKey`). Found by mutation
/// testing: the unit test `hybrid::tests::drop_zeroizes_hybrid_secret_key`
/// only drops a key, so an empty `Drop` passed every test. Each half of the
/// seed (`d`, then `z`) is searched for on a key of its own, so a wipe of
/// only one half fails too.
#[test]
fn dropping_a_hybrid_secret_key_wipes_its_ml_kem_seed() {
    for half in [0..32, 32..64] {
        let (_pk, sk) = core_crypto::hybrid::hybrid_keygen();
        // The seed has a heap block of its own; were it stored inline, this
        // search would have nothing to find and would pass.
        let _: &Vec<u8> = &sk.ml_kem;
        let needle: [u8; 32] = sk.ml_kem[half.clone()].try_into().expect("32 bytes");
        assert_ne!(needle, [0u8; 32], "the needle is not zeros, which a wipe leaves");

        let (hits, ()) = freed_blocks_holding(&needle, || drop(sk));
        assert_eq!(hits, 0, "a freed block still held bytes {half:?} of the seed");
    }
}
