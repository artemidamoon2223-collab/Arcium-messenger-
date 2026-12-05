//! The operating system's random number generator for the dalek key APIs.
//!
//! x25519-dalek 3 and ed25519-dalek 3 take a rand_core 0.10 `CryptoRng` by
//! `&mut`. rand_core 0.6's `OsRng`, still used here for nonces and other
//! random bytes, does not implement that trait, so key generation goes
//! through this function instead.

use getrandom::{rand_core::UnwrapErr, SysRng};

/// The OS random number generator for `StaticSecret::random_from_rng` and
/// `SigningKey::generate`. Like rand_core 0.6's `OsRng::fill_bytes`, it panics
/// if the operating system cannot supply random bytes.
pub fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}
