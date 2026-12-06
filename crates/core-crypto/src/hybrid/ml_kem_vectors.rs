//! ML-KEM-768 known answers from Wycheproof, a source independent of the
//! `ml-kem` crate (where they come from, their licence, the files' SHA-256
//! and which cases were taken: `tests/data/README.md`). They go through the
//! `ml_kem` types and calls `hybrid.rs` makes: `DecapsulationKey768::from_seed`
//! on a `Seed`, `encapsulation_key().to_bytes()`, `EncapsulationKey768::new`
//! on a `Key<EncapsulationKey768>`, the `Encapsulate` trait and `decapsulate`
//! on a `Ciphertext<MlKem768>`. The wrong-length cases, which `hybrid.rs`
//! checks itself, go through `hybrid_encaps` and `hybrid_decaps`.

use super::*;
use getrandom::rand_core::{TryCryptoRng, TryRng};
use std::collections::HashMap;
use std::convert::Infallible;

const KEYGEN: &str = include_str!("../../tests/data/mlkem_768_keygen.tsv");
const ENCAPS: &str = include_str!("../../tests/data/mlkem_768_encaps.tsv");
const DECAPS: &str = include_str!("../../tests/data/mlkem_768_decaps.tsv");

/// The rows of a vector file, each a map from the column names of its
/// `# tcId ...` header line to the field.
fn cases(file: &str) -> Vec<HashMap<&str, &str>> {
    let columns: Vec<&str> = file
        .lines()
        .find_map(|l| l.strip_prefix("# ").filter(|h| h.starts_with("tcId\t")))
        .expect("column header")
        .split('\t')
        .collect();
    file.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let fields: Vec<&str> = l.split('\t').collect();
            assert_eq!(fields.len(), columns.len(), "{l}");
            columns.iter().copied().zip(fields).collect()
        })
        .collect()
}

fn with_result<'a>(file: &'a str, result: &str) -> Vec<HashMap<&'a str, &'a str>> {
    cases(file).into_iter().filter(|c| c["result"] == result).collect()
}

/// A hex field; "-" (an empty or absent field) is empty.
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert_eq!(s.len() % 2, 0, "hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn seed(case: &HashMap<&str, &str>) -> Seed {
    unhex(case["seed"]).as_slice().try_into().expect("64-byte seed")
}

fn honest_x25519() -> PublicKey {
    PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()))
}

/// Hands encapsulation a vector's `m` as its randomness. FIPS 203
/// ML-KEM.Encaps (Algorithm 20) draws exactly these 32 bytes; a request for
/// anything else panics, so a change in what is drawn fails the test.
struct VectorRandomness(Option<[u8; 32]>);

impl TryRng for VectorRandomness {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("encapsulation draws m as bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("encapsulation draws m as bytes")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.copy_from_slice(&self.0.take().expect("encapsulation draws m once"));
        Ok(())
    }
}

// Not random at all, and test-only: it lets `encapsulate_with_rng`, the call
// `Encapsulate::encapsulate` makes with the system RNG in `hybrid_encaps`,
// run on a vector's `m`.
impl TryCryptoRng for VectorRandomness {}

#[test]
fn keygen_from_seed_matches_wycheproof() {
    let cases = with_result(KEYGEN, "valid");
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let dk = DecapsulationKey768::from_seed(seed(case));
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            unhex(case["ek"]),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn encapsulation_matches_wycheproof() {
    let cases = with_result(ENCAPS, "valid");
    assert_eq!(cases.len(), 7);
    for case in &cases {
        let ek_key: Key<EncapsulationKey768> =
            unhex(case["ek"]).as_slice().try_into().expect("ek length");
        let ek = EncapsulationKey768::new(&ek_key).expect("valid ek");
        let m: [u8; 32] = unhex(case["m"]).try_into().expect("32-byte m");
        let mut randomness = VectorRandomness(Some(m));
        let (c, k) = ek.encapsulate_with_rng(&mut randomness);
        assert!(randomness.0.is_none(), "tcId {}: m was not drawn", case["tcId"]);
        assert_eq!(c.as_slice(), unhex(case["c"]), "tcId {}", case["tcId"]);
        assert_eq!(k.as_slice(), unhex(case["K"]), "tcId {}", case["tcId"]);
    }
}

/// An encapsulation key of the wrong length, or with a coefficient not
/// reduced modulo q, is refused by `ml_kem` and by `hybrid_encaps`.
#[test]
fn invalid_encapsulation_keys_are_refused() {
    let cases = with_result(ENCAPS, "invalid");
    assert_eq!(cases.len(), 4);
    let x25519 = honest_x25519().to_bytes();
    for case in &cases {
        let ek = unhex(case["ek"]);
        let parsed = Key::<EncapsulationKey768>::try_from(ek.as_slice())
            .ok()
            .and_then(|key| EncapsulationKey768::new(&key).ok());
        assert!(parsed.is_none(), "tcId {}", case["tcId"]);
        let pk = HybridPublicKey { x25519, ml_kem: ek };
        assert!(
            matches!(hybrid_encaps(&pk), Err(HybridError::Malformed)),
            "tcId {}",
            case["tcId"]
        );
    }
}

/// Valid ciphertexts and, through implicit rejection, modified, random and
/// bit-flipped ones decapsulate to the vector's `K`; `hybrid_decaps` puts
/// that `K`, and the vector's encapsulation key, into the combiner.
#[test]
fn decapsulation_matches_wycheproof_including_implicit_rejection() {
    let cases = with_result(DECAPS, "valid");
    assert_eq!(cases.len(), 8);
    for case in &cases {
        let (ek, c, k) = (unhex(case["ek"]), unhex(case["c"]), unhex(case["K"]));
        let dk = DecapsulationKey768::from_seed(seed(case));
        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), ek, "tcId {}", case["tcId"]);
        let ml_ct: Ciphertext<MlKem768> = c.as_slice().try_into().expect("ct length");
        assert_eq!(dk.decapsulate(&ml_ct).as_slice(), k, "tcId {}", case["tcId"]);

        let sk = HybridSecretKey {
            x25519: StaticSecret::random_from_rng(&mut os_rng()),
            ml_kem: unhex(case["seed"]),
        };
        let eph = honest_x25519();
        let mut ct = eph.as_bytes().to_vec();
        ct.extend_from_slice(&c);
        let expected = combine_secrets(
            sk.x25519.diffie_hellman(&eph).as_bytes(),
            &k,
            eph.as_bytes(),
            &c,
            PublicKey::from(&sk.x25519).as_bytes(),
            &ek,
        );
        assert_eq!(hybrid_decaps(&sk, &ct).unwrap(), expected, "tcId {}", case["tcId"]);
    }
}

/// A seed or an ML-KEM ciphertext of the wrong length is refused by
/// `hybrid_decaps`, not decapsulated.
#[test]
fn wrong_length_seeds_and_ciphertexts_are_refused() {
    let cases = with_result(DECAPS, "invalid");
    assert_eq!(cases.len(), 4);
    for case in &cases {
        let (seed, c) = (unhex(case["seed"]), unhex(case["c"]));
        // Each case has exactly one wrong length.
        assert!((seed.len() != 64) ^ (c.len() != 1088), "tcId {}", case["tcId"]);
        let sk = HybridSecretKey {
            x25519: StaticSecret::random_from_rng(&mut os_rng()),
            ml_kem: seed,
        };
        let mut ct = honest_x25519().as_bytes().to_vec();
        ct.extend_from_slice(&c);
        assert!(
            matches!(hybrid_decaps(&sk, &ct), Err(HybridError::Malformed)),
            "tcId {}",
            case["tcId"]
        );
    }
}
