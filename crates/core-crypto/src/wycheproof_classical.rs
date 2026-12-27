//! Wycheproof cases for X25519 and Ed25519, run through the calls this crate
//! makes (where the files come from, their licence and SHA-256:
//! `tests/data/README.md`). The XChaCha20-Poly1305 cases are in
//! `ratchet/wycheproof_classical.rs`, next to the wrapper they test.

use std::collections::HashMap;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::rng::os_rng;
use crate::x3dh::{x3dh_respond, X3dhError};
use crate::x3dh_v2::{
    x3dh_respond_for, HandshakeVersion, PinnedIdentity, PqPrekeySecret, ResponderPrekeysV2,
    X3dhV2Error, PQ_CIPHERTEXT_LEN,
};

const X25519: &str = include_str!("../tests/data/x25519.tsv");
const ED25519: &str = include_str!("../tests/data/ed25519.tsv");

/// The rows of a vector file, each a map from the column names of its
/// `# tcId ...` header line to the field.
pub(crate) fn cases(file: &str) -> Vec<HashMap<&str, &str>> {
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

/// A hex field; "-" (an empty or absent field) is empty.
pub(crate) fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert_eq!(s.len() % 2, 0, "hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn key32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("32 bytes")
}

/// Every case, "valid" and "acceptable" alike: the shared secret is the listed
/// one, and a first contact refuses the peer key exactly when that secret is
/// all zeros (R-24), both in the version the app answers with (`x3dh_v2`,
/// version 3) and in version 1 (`x3dh`), which the app no longer calls.
/// Wycheproof lets a library accept or refuse the "acceptable" cases; this is
/// the first contact's rule. It is not every X25519 use of the app: see
/// `tests/data/README.md`.
#[test]
fn x25519_all_cases() {
    let honest = || StaticSecret::random_from_rng(&mut os_rng());
    let identity = honest();
    let identity_pk = PublicKey::from(&identity);
    let ephemeral_pk = PublicKey::from(&honest());
    let signing_pk = SigningKey::generate(&mut os_rng()).verifying_key();
    let our_card = PinnedIdentity { identity_pk, signing_pk };
    let pq_prekey_sk = PqPrekeySecret::generate();
    let one_time_prekey_sk = honest();
    // Any ciphertext of the right length decapsulates (implicit rejection).
    let kem_ciphertext = [0u8; PQ_CIPHERTEXT_LEN];
    let (mut accepted, mut refused) = (0, 0);
    for case in cases(X25519) {
        let id = case["tcId"];
        assert!(matches!(case["result"], "valid" | "acceptable"), "tcId {id}: result");
        let secret = StaticSecret::from(key32(case["private"]));
        let peer = PublicKey::from(key32(case["public"]));
        let shared = key32(case["shared"]);
        assert_eq!(secret.diffie_hellman(&peer).to_bytes(), shared, "tcId {id}: shared secret");

        // dh1 of the responder is (signed prekey secret, peer identity key).
        let result = x3dh_respond(&identity, identity_pk, &secret, None, peer, ephemeral_pk);
        // The same term in version 3: (signed prekey secret, peer identity key).
        let prekeys = ResponderPrekeysV2 {
            signed_prekey_sk: &secret,
            pq_prekey_sk: &pq_prekey_sk,
            one_time_prekey_id: 1,
            one_time_prekey_sk: &one_time_prekey_sk,
        };
        let their_card = PinnedIdentity { identity_pk: peer, signing_pk };
        let answered = x3dh_respond_for(
            HandshakeVersion::V3,
            &identity,
            &our_card,
            &prekeys,
            &their_card,
            ephemeral_pk,
            &kem_ciphertext,
        );
        if shared == [0u8; 32] {
            assert!(case["result"] == "acceptable", "tcId {id}: a valid case with a zero secret");
            assert!(matches!(result, Err(X3dhError::LowOrderKey)), "tcId {id}: zero secret not refused");
            assert!(matches!(answered, Err(X3dhV2Error::LowOrderKey)), "tcId {id}: version 3 accepted a zero secret");
            refused += 1;
        } else {
            assert!(result.is_ok(), "tcId {id}: refused a non-zero secret");
            assert!(answered.is_ok(), "tcId {id}: version 3 refused a non-zero secret");
            accepted += 1;
        }
    }
    assert_eq!((accepted, refused), (487, 31), "cases");
}

/// `VerifyingKey::from_bytes` then `verify_strict`, as the bundle checks do.
fn verifies(case: &HashMap<&str, &str>) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&key32(case["pk"])) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&unhex(case["sig"])) else {
        return false;
    };
    key.verify_strict(&unhex(case["msg"]), &signature).is_ok()
}

/// "valid" cases verify and "invalid" cases do not. For the "acceptable" ones
/// the outcome under `verify_strict` is pinned per flag.
#[test]
fn ed25519_all_cases() {
    let (mut valid, mut invalid) = (0, 0);
    let mut acceptable: Vec<(&str, bool)> = Vec::new();
    for case in cases(ED25519) {
        let id = case["tcId"];
        match case["result"] {
            "valid" => {
                assert!(verifies(&case), "tcId {id}: valid signature refused");
                valid += 1;
            }
            "invalid" => {
                assert!(!verifies(&case), "tcId {id}: invalid signature accepted");
                invalid += 1;
            }
            "acceptable" => acceptable.push((case["flags"], verifies(&case))),
            other => panic!("tcId {id}: result {other}"),
        }
    }
    let outcome = |flag: &str, accepted: bool| acceptable.iter().filter(|a| **a == (flag, accepted)).count();
    // A small-order public key is refused by `verify_strict`.
    assert_eq!((outcome("SmallOrderPublicKey", false), outcome("SmallOrderPublicKey", true)), (8, 0));
    // A mixed-order key is not of small order, so `verify_strict` does not
    // refuse it for its order; these signatures satisfy the cofactorless
    // equation and verify.
    assert_eq!((outcome("MixedOrderPublicKey", false), outcome("MixedOrderPublicKey", true)), (0, 21));
    assert_eq!((valid, invalid, acceptable.len()), (117, 64, 29), "cases");
}
