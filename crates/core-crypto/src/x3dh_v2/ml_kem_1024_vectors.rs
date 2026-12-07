//! ML-KEM-1024 known answers from two sources independent of the `ml-kem`
//! crate: Project Wycheproof and NIST ACVP (where they come from, their
//! licences, the files' SHA-256 and which cases were taken:
//! `tests/data/README.md`). Where `x3dh_v2` has its own call, the case goes
//! through it: `PqPrekeySecret::from_seed`, `public_key`, `decapsulate` and
//! `PqPublicKey::from_bytes`. The modulus-check boundary cases at the end are
//! made in the test from a valid key, not taken from an external source. Encapsulation with a vector's `m`, and the
//! expanded decapsulation keys of ACVP, go through the `ml_kem` calls
//! directly: `x3dh_v2` encapsulates only with system randomness and keeps
//! only seeds.

use super::*;
use getrandom::rand_core::{TryCryptoRng, TryRng};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use std::collections::HashMap;
use std::convert::Infallible;

const WP_KEYGEN: &str = include_str!("../../tests/data/mlkem_1024_keygen.tsv");
const WP_ENCAPS: &str = include_str!("../../tests/data/mlkem_1024_encaps.tsv");
pub(super) const WP_DECAPS: &str = include_str!("../../tests/data/mlkem_1024_decaps.tsv");
const ACVP_KEYGEN: &str = include_str!("../../tests/data/acvp_mlkem_1024_keygen.tsv");
const ACVP_ENCAP: &str = include_str!("../../tests/data/acvp_mlkem_1024_encap.tsv");
const ACVP_DECAP: &str = include_str!("../../tests/data/acvp_mlkem_1024_decap.tsv");
const ACVP_KEYCHECK: &str = include_str!("../../tests/data/acvp_mlkem_1024_keycheck.tsv");

/// The rows of a vector file, each a map from the column names of its
/// `# tcId ...` header line to the field.
pub(super) fn cases(file: &str) -> Vec<HashMap<&str, &str>> {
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

fn with<'a>(file: &'a str, column: &str, value: &str) -> Vec<HashMap<&'a str, &'a str>> {
    cases(file).into_iter().filter(|c| c[column] == value).collect()
}

/// A hex field, either case; "-" (an empty or absent field) is empty.
pub(super) fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert_eq!(s.len() % 2, 0, "hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn secret_from(seed: &[u8]) -> PqPrekeySecret {
    PqPrekeySecret::from_seed(Zeroizing::new(seed.try_into().expect("64-byte seed")))
}

#[allow(deprecated)]
fn expanded_dk(seed: &[u8]) -> Vec<u8> {
    let seed: Seed = seed.try_into().expect("64-byte seed");
    DecapsulationKey1024::from_seed(seed).to_expanded_bytes().to_vec()
}

#[allow(deprecated)]
fn from_expanded(dk: &[u8]) -> Option<DecapsulationKey1024> {
    let dk = dk.try_into().ok()?;
    DecapsulationKey1024::from_expanded_bytes(dk).ok()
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
// `Encapsulate::encapsulate` makes with the system RNG, run on a vector's `m`.
impl TryCryptoRng for VectorRandomness {}

/// Encapsulates to a key checked by `PqPublicKey::from_bytes` with `m`.
fn encapsulate_with_m(ek: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let pk = PqPublicKey::from_bytes(ek).expect("valid ek");
    let mut randomness = VectorRandomness(Some(m.try_into().expect("32-byte m")));
    let (c, k) = pk.ek.encapsulate_with_rng(&mut randomness);
    assert!(randomness.0.is_none(), "m was not drawn");
    (c.to_vec(), k.to_vec())
}

// ─── Wycheproof ─────────────────────────────────────────────────────────────

#[test]
fn wycheproof_keygen_from_seed() {
    let cases = with(WP_KEYGEN, "result", "valid");
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let seed = unhex(case["seed"]);
        let pk = secret_from(&seed).public_key();
        assert_eq!(pk.as_bytes().as_slice(), unhex(case["ek"]), "tcId {}", case["tcId"]);
        assert_eq!(expanded_dk(&seed), unhex(case["dk"]), "tcId {}", case["tcId"]);
    }
}

#[test]
fn wycheproof_encapsulation() {
    let cases = with(WP_ENCAPS, "result", "valid");
    assert_eq!(cases.len(), 7);
    for case in &cases {
        let (c, k) = encapsulate_with_m(&unhex(case["ek"]), &unhex(case["m"]));
        assert_eq!(c, unhex(case["c"]), "tcId {}", case["tcId"]);
        assert_eq!(k, unhex(case["K"]), "tcId {}", case["tcId"]);
    }
}

/// An encapsulation key with a coefficient not reduced modulo q, or of the
/// wrong length, is refused by `PqPublicKey::from_bytes` (and by `ml_kem`
/// itself), so no session can be derived from it.
#[test]
fn wycheproof_invalid_encapsulation_keys_are_refused() {
    let cases = with(WP_ENCAPS, "result", "invalid");
    assert_eq!(cases.len(), 4);
    for case in &cases {
        let ek = unhex(case["ek"]);
        assert!(
            matches!(PqPublicKey::from_bytes(&ek), Err(X3dhV2Error::InvalidPqKey)),
            "tcId {}",
            case["tcId"]
        );
        let parsed = Key::<EncapsulationKey1024>::try_from(ek.as_slice())
            .ok()
            .and_then(|key| EncapsulationKey1024::new(&key).ok());
        assert!(parsed.is_none(), "tcId {}", case["tcId"]);
    }
}

/// Valid ciphertexts and, through implicit rejection, random, bit-flipped
/// and modified ones decapsulate to the vector's `K`.
#[test]
fn wycheproof_decapsulation_including_implicit_rejection() {
    let cases = with(WP_DECAPS, "result", "valid");
    assert_eq!(cases.len(), 7);
    for case in &cases {
        let sk = secret_from(&unhex(case["seed"]));
        assert_eq!(sk.public_key().as_bytes().as_slice(), unhex(case["ek"]), "tcId {}", case["tcId"]);
        let k = decapsulate(&sk.decapsulation_key(), &unhex(case["c"])).expect("right length");
        assert_eq!(k.as_slice(), unhex(case["K"]), "tcId {}", case["tcId"]);
    }
}

/// A ciphertext of the wrong length is refused, not decapsulated.
#[test]
fn wycheproof_wrong_length_ciphertexts_are_refused() {
    let cases = with(WP_DECAPS, "result", "invalid");
    assert_eq!(cases.len(), 4);
    for case in &cases {
        let c = unhex(case["c"]);
        assert_ne!(c.len(), PQ_CIPHERTEXT_LEN, "tcId {}", case["tcId"]);
        let sk = secret_from(&unhex(case["seed"]));
        assert!(
            matches!(
                decapsulate(&sk.decapsulation_key(), &c),
                Err(X3dhV2Error::WrongCiphertextLength)
            ),
            "tcId {}",
            case["tcId"]
        );
    }
}

// ─── NIST ACVP ──────────────────────────────────────────────────────────────

/// ML-KEM.KeyGen_internal(d, z): the encapsulation key and the expanded
/// decapsulation key.
#[test]
fn acvp_keygen() {
    let cases = cases(ACVP_KEYGEN);
    assert_eq!(cases.len(), 5);
    for case in &cases {
        let mut seed = unhex(case["d"]);
        seed.extend_from_slice(&unhex(case["z"]));
        let pk = secret_from(&seed).public_key();
        assert_eq!(pk.as_bytes().as_slice(), unhex(case["ek"]), "tcId {}", case["tcId"]);
        assert_eq!(expanded_dk(&seed), unhex(case["dk"]), "tcId {}", case["tcId"]);
    }
}

/// Encapsulation AFT: ML-KEM.Encaps_internal(ek, m).
#[test]
fn acvp_encapsulation() {
    let cases = with(ACVP_ENCAP, "function", "encapsulation");
    assert_eq!(cases.len(), 5);
    for case in &cases {
        let (c, k) = encapsulate_with_m(&unhex(case["ek"]), &unhex(case["m"]));
        assert_eq!(c, unhex(case["c"]), "tcId {}", case["tcId"]);
        assert_eq!(k, unhex(case["k"]), "tcId {}", case["tcId"]);
    }
}

/// Decapsulation VAL from the expanded key ACVP gives: valid ciphertexts
/// give `k`, modified ones the implicit-rejection key, which is also `k`.
#[test]
fn acvp_decapsulation_including_modified_ciphertexts() {
    let cases = with(ACVP_DECAP, "function", "decapsulation");
    assert_eq!(cases.len(), 10);
    assert_eq!(cases.iter().filter(|c| c["testPassed"] == "false").count(), 5);
    for case in &cases {
        let dk = from_expanded(&unhex(case["dk"])).expect("valid dk");
        let c: Ciphertext<MlKem1024> = unhex(case["c"]).as_slice().try_into().expect("ct length");
        assert_eq!(dk.decapsulate(&c).as_slice(), unhex(case["k"]), "tcId {}", case["tcId"]);
    }
}

/// Encapsulation key check (FIPS 203 section 7.2): `PqPublicKey::from_bytes`
/// accepts exactly the keys ACVP marks as passing.
#[test]
fn acvp_encapsulation_key_check() {
    let cases = with(ACVP_KEYCHECK, "function", "encapsulationKeyCheck");
    assert_eq!(cases.len(), 10);
    for case in &cases {
        let expected = case["testPassed"] == "true";
        let ek = unhex(case["ek"]);
        assert_eq!(PqPublicKey::from_bytes(&ek).is_ok(), expected, "tcId {}", case["tcId"]);
        let key: Key<EncapsulationKey1024> = ek.as_slice().try_into().expect("ek length");
        assert_eq!(EncapsulationKey1024::new(&key).is_ok(), expected, "tcId {}", case["tcId"]);
    }
}

/// Decapsulation key check (FIPS 203 section 7.3, the hash check) as
/// `ml_kem` does it when it parses an expanded key. `x3dh_v2` never parses
/// one; this checks the crate only.
#[test]
fn acvp_decapsulation_key_check() {
    let cases = with(ACVP_KEYCHECK, "function", "decapsulationKeyCheck");
    assert_eq!(cases.len(), 10);
    for case in &cases {
        let expected = case["testPassed"] == "true";
        assert_eq!(from_expanded(&unhex(case["dk"])).is_some(), expected, "tcId {}", case["tcId"]);
    }
}

// ─── Modulus-check boundaries, made here ────────────────────────────────────

/// Sets coefficient `j` (0..256) of polynomial `p` (0..4) of an encoded
/// encapsulation key to `value` (12 bits), leaving every other bit as it was
/// (FIPS 203 ByteEncode12: two coefficients in three bytes, little-endian).
fn set_coefficient(ek: &mut [u8], p: usize, j: usize, value: u16) {
    assert!(value < 4096);
    let at = p * 384 + (j / 2) * 3;
    if j.is_multiple_of(2) {
        ek[at] = (value & 0xFF) as u8;
        ek[at + 1] = (ek[at + 1] & 0xF0) | (value >> 8) as u8;
    } else {
        ek[at + 1] = (ek[at + 1] & 0x0F) | ((value & 0x0F) << 4) as u8;
        ek[at + 2] = (value >> 4) as u8;
    }
}

/// Cases made in the test, not from an external source: one coefficient of
/// a valid key (Wycheproof encapsulation tcId 18) set to q = 3329 or to
/// 4095, at the first and the last coefficient of each of the four
/// polynomials, must be refused; set to q - 1 = 3328 there, accepted. The
/// upstream cases kept here do not pin these boundaries (README, section
/// "Modulus-check boundaries").
#[test]
fn modulus_check_boundaries_on_every_polynomial() {
    let base = unhex(with(WP_ENCAPS, "tcId", "18")[0]["ek"]);
    assert!(PqPublicKey::from_bytes(&base).is_ok());
    for p in 0..4 {
        for j in [0, 255] {
            for (value, accepted) in [(3328u16, true), (3329, false), (4095, false)] {
                let mut ek = base.clone();
                set_coefficient(&mut ek, p, j, value);
                assert_ne!(ek, base, "polynomial {p} coefficient {j}");
                assert_eq!(
                    PqPublicKey::from_bytes(&ek).is_ok(),
                    accepted,
                    "polynomial {p} coefficient {j} = {value}"
                );
                let key: Key<EncapsulationKey1024> = ek.as_slice().try_into().expect("length");
                assert_eq!(EncapsulationKey1024::new(&key).is_ok(), accepted);
            }
        }
    }
}
