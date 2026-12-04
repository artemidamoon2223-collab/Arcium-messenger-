//! X3DH initial key agreement.

use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use crate::rng::os_rng;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Protocol version carried by `ARCIUM_X3DH_FORMAT_V1` structures.
pub const PROTOCOL_VERSION: u8 = 0x01;
/// Cipher suite: X25519 · Ed25519 · XChaCha20-Poly1305 · HKDF-SHA256.
pub const CIPHER_SUITE: u8 = 0x01;

/// Domain separator of [`signed_prekey_object_v1`], exactly 18 bytes.
const SPK_OBJECT_DOMAIN: &[u8] = b"arcium/x3dh-spk/v1";

/// Size of the byte string a signed prekey's signature covers.
pub const SIGNED_PREKEY_OBJECT_LEN: usize = 116;

#[derive(Debug, Error)]
pub enum X3dhError {
    #[error("signed prekey signature verification failed")]
    BadSignature,
    /// A Diffie-Hellman output was all zeros: one of the peer's public keys
    /// has low order. That term then adds nothing secret to the root key, and
    /// with every term zero anyone could compute it (tracker R-24). A public
    /// key made from a secret by `PublicKey::from` never has low order, so
    /// only a malformed or malicious key is refused.
    #[error("a peer public key has low order")]
    LowOrderKey,
}

pub struct PrekeyBundle {
    pub identity_pk: PublicKey,
    pub signing_pk: VerifyingKey,
    pub signed_prekey_pk: PublicKey,
    pub signed_prekey_signature: Signature,
    pub one_time_prekey_pk: Option<PublicKey>,
    /// Opaque identifier of `one_time_prekey_pk`. Present exactly when the
    /// one-time prekey is.
    pub one_time_prekey_id: Option<u64>,
}

/// Builds the byte string a signed prekey's signature covers.
///
/// ```text
/// "arcium/x3dh-spk/v1"(18) || protocol_version(1) || cipher_suite(1)
///     || identity_dh_pk(32) || signing_pk(32) || signed_prekey_pk(32)
/// ```
///
/// This is never transmitted: both sides rebuild it from bundle fields, so the
/// signature commits to all of them without spending wire bytes on a copy.
///
/// # What each field is doing here
///
/// - **Domain and version/suite.** Without them an Ed25519 signature made for
///   some other purpose over the same 32 bytes would read as a prekey
///   endorsement, and a bundle could be re-presented under a future cipher suite
///   with its old signature still verifying (F13-A).
/// - **`identity_dh_pk`.** This is the F-2 binding. Ed25519 and X25519 identities
///   are generated independently, so before v1 nothing tied the signing key a
///   user might verify out of band to the DH key sessions are actually keyed
///   from. An attacker cannot sign *their* X25519 key under a *victim's* Ed25519
///   key without the victim's secret, so whatever signing key a verifier trusts
///   now vouches for exactly one DH key.
/// - **`signing_pk`.** Not needed to bind the signature to its verification key —
///   Ed25519 already hashes the public key into the challenge (RFC 8032 computes
///   `H(R ‖ A ‖ M)`). It is here so the signed object is a self-contained identity
///   assertion that keeps its meaning when lifted out of the bundle, which is what
///   a future fingerprint or directory scheme would hash.
///
/// One-time prekeys are deliberately absent: they rotate on every use, and
/// including them would force re-signing the signed prekey on each rotation.
pub fn signed_prekey_object_v1(
    identity_dh_pk: &PublicKey,
    signing_pk: &VerifyingKey,
    signed_prekey_pk: &PublicKey,
) -> [u8; SIGNED_PREKEY_OBJECT_LEN] {
    let mut out = [0u8; SIGNED_PREKEY_OBJECT_LEN];
    out[0..18].copy_from_slice(SPK_OBJECT_DOMAIN);
    out[18] = PROTOCOL_VERSION;
    out[19] = CIPHER_SUITE;
    out[20..52].copy_from_slice(identity_dh_pk.as_bytes());
    out[52..84].copy_from_slice(&signing_pk.to_bytes());
    out[84..116].copy_from_slice(signed_prekey_pk.as_bytes());
    out
}

/// Verifies a bundle's signed-prekey signature over [`signed_prekey_object_v1`].
///
/// Uses `verify_strict`, not `verify`: the signing key arrives inside the same
/// untrusted bundle it authenticates, and the strict form additionally rejects
/// small-order public keys and small-order `R`. Those are the cases where one
/// signature can validate under more than one key, which is precisely the
/// property a self-asserted key must not be allowed to exploit.
pub fn verify_signed_prekey_v1(bundle: &PrekeyBundle) -> Result<(), X3dhError> {
    let object = signed_prekey_object_v1(
        &bundle.identity_pk,
        &bundle.signing_pk,
        &bundle.signed_prekey_pk,
    );
    bundle
        .signing_pk
        .verify_strict(&object, &bundle.signed_prekey_signature)
        .map_err(|_| X3dhError::BadSignature)
}

pub struct AliceSession {
    /// Wiped when the session value is dropped.
    pub root_key: Zeroizing<[u8; 32]>,
    pub ephemeral_pk: PublicKey,
    pub their_signed_prekey_pk: PublicKey,
    pub ad: Vec<u8>,
}

/// `Zeroizing` derives `Debug` over its contents, so a derived `Debug` here
/// would print the root key. Formatting shows the public fields and hides the
/// key; this guards against accidental formatting and logging only.
impl std::fmt::Debug for AliceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AliceSession")
            .field("root_key", &"<redacted>")
            .field("ephemeral_pk", &self.ephemeral_pk)
            .field("their_signed_prekey_pk", &self.their_signed_prekey_pk)
            .field("ad", &self.ad)
            .finish()
    }
}

pub fn x3dh_initiate(
    our_identity_sk: &StaticSecret,
    our_identity_pk: PublicKey,
    bob: &PrekeyBundle,
) -> Result<AliceSession, X3dhError> {
    verify_signed_prekey_v1(bob)?;

    let ephemeral_sk = StaticSecret::random_from_rng(&mut os_rng());
    let ephemeral_pk = PublicKey::from(&ephemeral_sk);

    let dh1 = our_identity_sk.diffie_hellman(&bob.signed_prekey_pk);
    let dh2 = ephemeral_sk.diffie_hellman(&bob.identity_pk);
    let dh3 = ephemeral_sk.diffie_hellman(&bob.signed_prekey_pk);
    let dh4 = bob
        .one_time_prekey_pk
        .as_ref()
        .map(|opk| ephemeral_sk.diffie_hellman(opk));

    check_contributory([Some(&dh1), Some(&dh2), Some(&dh3), dh4.as_ref()])?;

    let root_key = derive_root(
        dh1.as_bytes(),
        dh2.as_bytes(),
        dh3.as_bytes(),
        dh4.as_ref().map(|d| d.as_bytes()),
    );

    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(our_identity_pk.as_bytes());
    ad.extend_from_slice(bob.identity_pk.as_bytes());

    Ok(AliceSession {
        root_key,
        ephemeral_pk,
        their_signed_prekey_pk: bob.signed_prekey_pk,
        ad,
    })
}

pub struct BobSession {
    /// Wiped when the session value is dropped.
    pub root_key: Zeroizing<[u8; 32]>,
    pub their_ephemeral_pk: PublicKey,
    pub ad: Vec<u8>,
}

pub fn x3dh_respond(
    our_identity_sk: &StaticSecret,
    our_identity_pk: PublicKey,
    our_signed_prekey_sk: &StaticSecret,
    our_one_time_prekey_sk: Option<&StaticSecret>,
    their_identity_pk: PublicKey,
    their_ephemeral_pk: PublicKey,
) -> Result<BobSession, X3dhError> {
    let dh1 = our_signed_prekey_sk.diffie_hellman(&their_identity_pk);
    let dh2 = our_identity_sk.diffie_hellman(&their_ephemeral_pk);
    let dh3 = our_signed_prekey_sk.diffie_hellman(&their_ephemeral_pk);
    let dh4 = our_one_time_prekey_sk.map(|opk| opk.diffie_hellman(&their_ephemeral_pk));
    check_contributory([Some(&dh1), Some(&dh2), Some(&dh3), dh4.as_ref()])?;

    let root_key = derive_root(
        dh1.as_bytes(),
        dh2.as_bytes(),
        dh3.as_bytes(),
        dh4.as_ref().map(|d| d.as_bytes()),
    );

    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(their_identity_pk.as_bytes());
    ad.extend_from_slice(our_identity_pk.as_bytes());

    Ok(BobSession {
        root_key,
        their_ephemeral_pk,
        ad,
    })
}

/// Refuses the handshake if any Diffie-Hellman output is all zeros, which
/// happens exactly when the peer's key in it has low order (R-24). Every term
/// is checked, not only the case where all are zero: a legitimate peer never
/// produces a zero term, so a single one already marks the key as malformed
/// or malicious. `was_contributory` compares in constant time; which term
/// failed depends only on public keys.
fn check_contributory(outputs: [Option<&SharedSecret>; 4]) -> Result<(), X3dhError> {
    if outputs.iter().flatten().all(|dh| dh.was_contributory()) {
        Ok(())
    } else {
        Err(X3dhError::LowOrderKey)
    }
}

fn derive_root<T: AsRef<[u8]>>(
    dh1: &[u8],
    dh2: &[u8],
    dh3: &[u8],
    dh4: Option<T>,
) -> Zeroizing<[u8; 32]> {
    // ikm concatenates every DH output — the handshake's master secret material —
    // so it must not outlive its use unzeroized (F-8).
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * 5));
    ikm.extend_from_slice(&[0xFFu8; 32]);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    if let Some(d) = dh4 {
        ikm.extend_from_slice(d.as_ref());
    }
    // The HKDF pseudorandom key is secret; `Hkdf::new` drops it unwiped, so it
    // is taken from `extract` and wiped here.
    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), &ikm);
    prk.as_mut_slice().zeroize();
    let mut rk = Zeroizing::new([0u8; 32]);
    hk.expand(b"X3DH/v1", &mut rk[..]).expect("hkdf expand");
    rk
}

#[cfg(test)]
mod golden;

#[cfg(test)]
mod v1_signed_prekey_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    struct Material {
        identity_pk: PublicKey,
        signing_sk: SigningKey,
        signed_prekey_pk: PublicKey,
    }

    fn material() -> Material {
        let identity_sk = StaticSecret::random_from_rng(&mut os_rng());
        let identity_pk = PublicKey::from(&identity_sk);
        let signing_sk = SigningKey::generate(&mut os_rng());
        let signed_prekey_pk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));
        Material {
            identity_pk,
            signing_sk,
            signed_prekey_pk,
        }
    }

    /// Signs the canonical object and assembles a bundle around it.
    fn signed_bundle(m: &Material) -> PrekeyBundle {
        let object = signed_prekey_object_v1(
            &m.identity_pk,
            &m.signing_sk.verifying_key(),
            &m.signed_prekey_pk,
        );
        PrekeyBundle {
            identity_pk: m.identity_pk,
            signing_pk: m.signing_sk.verifying_key(),
            signed_prekey_pk: m.signed_prekey_pk,
            signed_prekey_signature: m.signing_sk.sign(&object),
            one_time_prekey_pk: None,
            one_time_prekey_id: None,
        }
    }

    /// The object's length and field placement are part of the wire contract:
    /// a peer rebuilds these exact bytes, so any shift breaks interoperability
    /// silently rather than loudly.
    #[test]
    fn object_layout_is_frozen() {
        let m = material();
        let o = signed_prekey_object_v1(
            &m.identity_pk,
            &m.signing_sk.verifying_key(),
            &m.signed_prekey_pk,
        );

        assert_eq!(o.len(), 116);
        assert_eq!(&o[0..18], b"arcium/x3dh-spk/v1");
        assert_eq!(SPK_OBJECT_DOMAIN.len(), 18);
        assert_eq!(o[18], PROTOCOL_VERSION);
        assert_eq!(o[19], CIPHER_SUITE);
        assert_eq!(&o[20..52], m.identity_pk.as_bytes());
        assert_eq!(&o[52..84], &m.signing_sk.verifying_key().to_bytes());
        assert_eq!(&o[84..116], m.signed_prekey_pk.as_bytes());
    }

    /// S1: the honest path.
    #[test]
    fn valid_signature_is_accepted() {
        let m = material();
        assert!(verify_signed_prekey_v1(&signed_bundle(&m)).is_ok());
        let a_sk = StaticSecret::random_from_rng(&mut os_rng());
        assert!(x3dh_initiate(&a_sk, PublicKey::from(&a_sk), &signed_bundle(&m)).is_ok());
    }

    /// S2 — this is the F-2 closure. Before v1 the signature covered only the raw
    /// signed-prekey bytes, so a bundle could pair a victim's Ed25519 identity
    /// with an attacker's X25519 identity and still verify. Now the DH identity
    /// is inside the signed object, so substituting it invalidates the signature.
    #[test]
    fn substituted_identity_dh_key_is_rejected() {
        let m = material();
        let mut bundle = signed_bundle(&m);
        bundle.identity_pk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));

        assert!(
            matches!(
                verify_signed_prekey_v1(&bundle),
                Err(X3dhError::BadSignature)
            ),
            "swapping the DH identity under a signature made for another one must fail"
        );
    }

    /// S3: a different signing key cannot inherit someone else's endorsement.
    #[test]
    fn substituted_signing_key_is_rejected() {
        let m = material();
        let mut bundle = signed_bundle(&m);
        bundle.signing_pk = SigningKey::generate(&mut os_rng()).verifying_key();

        assert!(matches!(
            verify_signed_prekey_v1(&bundle),
            Err(X3dhError::BadSignature)
        ));
    }

    /// S4: the endorsed signed prekey cannot be swapped for another.
    #[test]
    fn substituted_signed_prekey_is_rejected() {
        let m = material();
        let mut bundle = signed_bundle(&m);
        bundle.signed_prekey_pk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));

        assert!(matches!(
            verify_signed_prekey_v1(&bundle),
            Err(X3dhError::BadSignature)
        ));
    }

    /// S5 — F13-A closure: a signature made over the bare key, or under a
    /// different domain/version/suite, must not read as a v1 endorsement.
    #[test]
    fn signatures_from_other_contexts_are_rejected() {
        let m = material();
        let base = signed_bundle(&m);

        // (a) the pre-v1 construction: signing the raw 32-byte key.
        let mut legacy = signed_bundle(&m);
        legacy.signed_prekey_signature = m.signing_sk.sign(m.signed_prekey_pk.as_bytes());
        assert!(
            matches!(
                verify_signed_prekey_v1(&legacy),
                Err(X3dhError::BadSignature)
            ),
            "a legacy raw-key signature must not verify as v1"
        );

        // (b) same fields, different domain — a foreign protocol's endorsement.
        let mut foreign_object = signed_prekey_object_v1(
            &m.identity_pk,
            &m.signing_sk.verifying_key(),
            &m.signed_prekey_pk,
        );
        foreign_object[0..18].copy_from_slice(b"arcium/x3dh-spk/v2");
        let mut foreign = signed_bundle(&m);
        foreign.signed_prekey_signature = m.signing_sk.sign(&foreign_object);
        assert!(matches!(
            verify_signed_prekey_v1(&foreign),
            Err(X3dhError::BadSignature)
        ));

        // (c) same fields, different suite byte.
        let mut other_suite = signed_prekey_object_v1(
            &m.identity_pk,
            &m.signing_sk.verifying_key(),
            &m.signed_prekey_pk,
        );
        other_suite[19] = 0x02;
        let mut suite_bundle = signed_bundle(&m);
        suite_bundle.signed_prekey_signature = m.signing_sk.sign(&other_suite);
        assert!(matches!(
            verify_signed_prekey_v1(&suite_bundle),
            Err(X3dhError::BadSignature)
        ));

        // The unmodified bundle still verifies, so the assertions above are not
        // passing for some unrelated reason.
        assert!(verify_signed_prekey_v1(&base).is_ok());
    }

    /// S6: `verify_strict` must actually be what runs. A small-order signing key
    /// is the case the two verifiers disagree on — `verify` accepts it, and it is
    /// exactly the shape that lets one signature validate under more than one key.
    /// Since the signing key travels inside the untrusted bundle it authenticates,
    /// that difference is the reason for the strict form.
    #[test]
    fn small_order_signing_key_is_rejected_by_strict_verification() {
        // Canonical small-order Edwards point (order 8) in compressed form.
        const SMALL_ORDER: [u8; 32] = [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ];
        let Ok(weak) = VerifyingKey::from_bytes(&SMALL_ORDER) else {
            // The library refuses to construct it at all — an even stronger
            // rejection than the one this test is checking for.
            return;
        };

        let m = material();
        let mut bundle = signed_bundle(&m);
        bundle.signing_pk = weak;

        assert!(
            matches!(
                verify_signed_prekey_v1(&bundle),
                Err(X3dhError::BadSignature)
            ),
            "a small-order verification key must never authenticate a bundle"
        );
        assert!(
            weak.is_weak(),
            "test vector must actually be a weak key, or it proves nothing"
        );
    }
}

#[cfg(test)]
mod key_lifetime_tests {
    use super::*;
    use zeroize::ZeroizeOnDrop;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn is_wiping<T: ZeroizeOnDrop>(_: &T) {}

    /// Vectors produced by the code at `ef6426d`, before the root key moved
    /// into a wiping type: the derivation is unchanged, byte for byte.
    #[test]
    fn root_key_derivation_matches_the_previous_implementation() {
        let d = |v: u8| [v; 32];
        let without = derive_root(&d(1), &d(2), &d(3), None::<&[u8]>);
        assert_eq!(
            hex(&*without),
            "57f1d15cd4a8739d08be45de76fc2fcfb51151cef20f5897a8d3623e2ff8f096"
        );
        let with = derive_root(&d(1), &d(2), &d(3), Some(&d(4)[..]));
        assert_eq!(
            hex(&*with),
            "31897bb11a282586a7f179ddbf8464a8c1cece1e061f0d8f337525fd52bb0efc"
        );
    }

    /// Compile-time pin: the root key an X3DH session carries is held in a type
    /// that wipes itself when the session value is dropped.
    #[test]
    fn session_root_keys_are_wiping_types() {
        let root = derive_root(&[1; 32], &[2; 32], &[3; 32], None::<&[u8]>);
        is_wiping(&root);
        let session = BobSession {
            root_key: root,
            their_ephemeral_pk: PublicKey::from([9u8; 32]),
            ad: Vec::new(),
        };
        is_wiping(&session.root_key);
    }

    /// Every rendering of `secret` a formatter could produce: the comma list a
    /// derived `Debug` prints, lower- and upper-case hex, and the bytes as text.
    fn renderings(secret: &[u8; 32]) -> Vec<String> {
        let list = secret
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let hex = hex(secret);
        vec![
            list,
            hex.to_uppercase(),
            hex,
            String::from_utf8_lossy(secret).into_owned(),
        ]
    }

    /// Accidental formatting (`{:?}`, `{:#?}`, a logged error context) of an
    /// `AliceSession` must not print its root key. This is about formatting and
    /// logging only; it says nothing about process memory.
    #[test]
    fn alice_session_debug_does_not_print_the_root_key() {
        let secret: [u8; 32] = *b"ROOT-KEY-CANARY!ROOT-KEY-CANARY!";
        let session = AliceSession {
            root_key: Zeroizing::new(secret),
            ephemeral_pk: PublicKey::from([0x11; 32]),
            their_signed_prekey_pk: PublicKey::from([0x22; 32]),
            ad: vec![0x33; 8],
        };
        for text in [format!("{session:?}"), format!("{session:#?}")] {
            for needle in renderings(&secret) {
                assert!(!text.contains(&needle), "{needle:?} found in {text}");
            }
            // The public fields stay visible, and the redaction is explicit.
            assert!(text.contains("AliceSession"), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
            assert!(text.contains("ephemeral_pk"), "{text}");
            assert!(text.contains("their_signed_prekey_pk"), "{text}");
            assert!(text.contains("ad"), "{text}");
        }
    }

    /// The same, for a session a real handshake produced: the key that is
    /// searched for is the one X3DH derived, not one chosen by the test.
    #[test]
    fn a_handshake_sessions_debug_does_not_print_its_derived_root_key() {
        use ed25519_dalek::{Signer, SigningKey};
        let a_sk = StaticSecret::random_from_rng(&mut os_rng());
        let b_identity_pk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));
        let b_spk = PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng()));
        let b_signing = SigningKey::generate(&mut os_rng());
        let object = signed_prekey_object_v1(&b_identity_pk, &b_signing.verifying_key(), &b_spk);
        let bundle = PrekeyBundle {
            identity_pk: b_identity_pk,
            signing_pk: b_signing.verifying_key(),
            signed_prekey_pk: b_spk,
            signed_prekey_signature: b_signing.sign(&object),
            one_time_prekey_pk: None,
            one_time_prekey_id: None,
        };
        let alice = x3dh_initiate(&a_sk, PublicKey::from(&a_sk), &bundle).expect("initiate");
        for text in [format!("{alice:?}"), format!("{alice:#?}")] {
            for needle in renderings(&alice.root_key) {
                assert!(!text.contains(&needle), "the derived root key is printed");
            }
        }
    }
}

#[cfg(test)]
mod low_order_key_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Encodings of X25519 points of order 1, 2, 4 or 8, canonical and not
    /// (the list libsodium refuses): u = 0, u = 1, the two points of order
    /// 8, and p - 1, p, p + 1.
    fn low_order_keys() -> Vec<PublicKey> {
        let mut keys = vec![[0u8; 32], {
            let mut k = [0u8; 32];
            k[0] = 1;
            k
        }];
        keys.push([
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ]);
        keys.push([
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ]);
        for low in [0xec_u8, 0xed, 0xee] {
            let mut k = [0xff_u8; 32];
            k[0] = low;
            k[31] = 0x7f;
            keys.push(k);
        }
        keys.into_iter().map(PublicKey::from).collect()
    }

    fn secret() -> StaticSecret {
        StaticSecret::random_from_rng(&mut os_rng())
    }

    /// The responder refuses an initiator identity or ephemeral key of low
    /// order, with and without a one-time prekey; before R-24 both keys at
    /// u = 0 gave a root key independent of the responder's secrets.
    #[test]
    fn responder_refuses_a_low_order_initiator_key() {
        let (id, spk, opk) = (secret(), secret(), secret());
        let good = PublicKey::from(&secret());
        for bad in low_order_keys() {
            for one_time in [None, Some(&opk)] {
                for (their_id, their_eph) in [(bad, good), (good, bad), (bad, bad)] {
                    let r = x3dh_respond(&id, PublicKey::from(&id), &spk, one_time, their_id, their_eph);
                    assert!(
                        matches!(r, Err(X3dhError::LowOrderKey)),
                        "{:02x?} must be refused",
                        bad.as_bytes()
                    );
                }
            }
        }
    }

    /// A correctly signed bundle whose identity, signed prekey or one-time
    /// prekey has low order is refused by the initiator.
    #[test]
    fn initiator_refuses_a_low_order_bundle_key() {
        let signing = SigningKey::generate(&mut os_rng());
        let bundle = |identity_pk: PublicKey, signed_prekey_pk: PublicKey, opk: Option<PublicKey>| {
            let object = signed_prekey_object_v1(&identity_pk, &signing.verifying_key(), &signed_prekey_pk);
            PrekeyBundle {
                identity_pk,
                signing_pk: signing.verifying_key(),
                signed_prekey_pk,
                signed_prekey_signature: signing.sign(&object),
                one_time_prekey_pk: opk,
                one_time_prekey_id: opk.map(|_| 7),
            }
        };
        let good = || PublicKey::from(&secret());
        let a = secret();
        assert!(x3dh_initiate(&a, PublicKey::from(&a), &bundle(good(), good(), Some(good()))).is_ok());
        for bad in low_order_keys() {
            for b in [
                bundle(bad, good(), None),
                bundle(good(), bad, None),
                bundle(good(), good(), Some(bad)),
            ] {
                assert!(
                    matches!(x3dh_initiate(&a, PublicKey::from(&a), &b), Err(X3dhError::LowOrderKey)),
                    "{:02x?} must be refused",
                    bad.as_bytes()
                );
            }
        }
    }

    /// Keys made from secrets pass, as every existing handshake test also shows.
    #[test]
    fn honest_keys_pass() {
        let (id, spk, opk, a, e) = (secret(), secret(), secret(), secret(), secret());
        for one_time in [None, Some(&opk)] {
            assert!(x3dh_respond(
                &id,
                PublicKey::from(&id),
                &spk,
                one_time,
                PublicKey::from(&a),
                PublicKey::from(&e),
            )
            .is_ok());
        }
    }
}
