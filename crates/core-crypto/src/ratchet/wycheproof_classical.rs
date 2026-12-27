//! Wycheproof XChaCha20-Poly1305 cases through `aead_decrypt` (see
//! `crate::wycheproof_classical` and `tests/data/README.md`).

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};

use super::{aead_decrypt, NONCE_SIZE};
use crate::wycheproof_classical::{cases, unhex};

const XCHACHA: &str = include_str!("../../tests/data/xchacha20_poly1305.tsv");

/// "valid" cases decrypt to the listed plaintext through the ratchet's own
/// wrapper (input: nonce, ciphertext, tag), and the library's encryption gives
/// the listed ciphertext and tag (`aead_encrypt` draws its own nonce, so it
/// cannot be given one). "invalid" cases are refused; those with a nonce that
/// is not 24 bytes cannot reach the wrapper, whose input has no nonce length.
#[test]
fn xchacha20_poly1305_all_cases() {
    let (mut valid, mut bad_tag, mut bad_nonce) = (0, 0, 0);
    for case in cases(XCHACHA) {
        let id = case["tcId"];
        let key: [u8; 32] = unhex(case["key"]).try_into().expect("32-byte key");
        let nonce = unhex(case["iv"]);
        if nonce.len() != NONCE_SIZE {
            assert_eq!(case["result"], "invalid", "tcId {id}");
            bad_nonce += 1;
            continue;
        }
        let (aad, msg) = (unhex(case["aad"]), unhex(case["msg"]));
        let sealed = [unhex(case["ct"]), unhex(case["tag"])].concat();
        let input = [nonce.clone(), sealed.clone()].concat();
        let opened = aead_decrypt(&key, &input, &aad);
        match case["result"] {
            "valid" => {
                assert_eq!(*opened.expect("valid case refused"), msg, "tcId {id}: plaintext");
                let encrypted = XChaCha20Poly1305::new((&key).into())
                    .encrypt(nonce.as_slice().into(), Payload { msg: &msg, aad: &aad })
                    .expect("encrypt");
                assert_eq!(encrypted, sealed, "tcId {id}: ciphertext and tag");
                valid += 1;
            }
            "invalid" => {
                assert!(opened.is_err(), "tcId {id}: invalid case accepted");
                bad_tag += 1;
            }
            other => panic!("tcId {id}: result {other}"),
        }
    }
    assert_eq!((valid, bad_tag, bad_nonce), (246, 60, 9), "cases");
}
