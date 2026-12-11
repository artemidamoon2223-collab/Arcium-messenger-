//! Version 3 of the first contact (`docs/PQ-REKEY-V3-DESIGN.md`, 4.1): the
//! two bytes and the four labels, and that no object of one version is a
//! valid input of the other. The version-2 tests in `tests.rs` are unchanged.

use super::*;
use crate::ratchet::DoubleRatchet;
use ed25519_dalek::{Signer, SigningKey};

const V2: HandshakeVersion = HandshakeVersion::V2;
const V3: HandshakeVersion = HandshakeVersion::V3;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn secret() -> StaticSecret {
    StaticSecret::random_from_rng(&mut os_rng())
}

// ─── Fixed inputs ───────────────────────────────────────────────────────────

/// The fixed patterns of `tests.rs`'s `Fixture`, so the version-2 golden
/// values there and the version-3 golden values here share their inputs. The
/// golden values were computed by an independent Python script (standard
/// library `hashlib`/`hmac`, written from the design text, not from this
/// code), recorded in the pull request that added this file; the same script
/// reproduces the version-2 values of `tests.rs`.
struct Fixture {
    dh: [[u8; 32]; 4],
    ss: [u8; 32],
    ik_a: [u8; 32],
    signing_pk_a: [u8; 32],
    ik_b: [u8; 32],
    signing_pk_b: [u8; 32],
    spk_b: [u8; 32],
    pqpk_b: [u8; PQ_PUBLIC_KEY_LEN],
    opk_id: u64,
    opk_b: [u8; 32],
    ek_a: [u8; 32],
    ct: [u8; PQ_CIPHERTEXT_LEN],
}

impl Fixture {
    fn new() -> Self {
        Fixture {
            dh: [[0x11; 32], [0x12; 32], [0x13; 32], [0x14; 32]],
            ss: [0x55; 32],
            ik_a: [0xA1; 32],
            signing_pk_a: [0xA2; 32],
            ik_b: [0xB1; 32],
            signing_pk_b: [0xB2; 32],
            spk_b: [0xB3; 32],
            pqpk_b: [0xB4; PQ_PUBLIC_KEY_LEN],
            opk_id: 0x0102_0304_0506_0708,
            opk_b: [0xB5; 32],
            ek_a: [0xA3; 32],
            ct: [0xC7; PQ_CIPHERTEXT_LEN],
        }
    }

    fn transcript(&self, p: &Params) -> [u8; TRANSCRIPT_V2_LEN] {
        Transcript {
            ik_a: &self.ik_a,
            signing_pk_a: &self.signing_pk_a,
            ik_b: &self.ik_b,
            signing_pk_b: &self.signing_pk_b,
            spk_b: &self.spk_b,
            pqpk_b: &self.pqpk_b,
            opk_id: self.opk_id,
            opk_b: &self.opk_b,
            ek_a: &self.ek_a,
            ct: &self.ct,
        }
        .encode_with(p)
    }

    fn root(&self, p: &Params) -> [u8; 32] {
        let [d1, d2, d3, d4] = &self.dh;
        *derive_root(p, [d1, d2, d3, d4], &self.ss, &self.transcript(p))
    }
}

// ─── The bytes and the labels ───────────────────────────────────────────────

#[test]
fn version_bytes_and_labels_are_as_designed() {
    assert_eq!((V3.protocol_version(), V3.cipher_suite()), (0x03, 0x03));
    assert_eq!((PROTOCOL_VERSION_V3, CIPHER_SUITE_V3), (0x03, 0x03));
    let p = V3.params();
    assert_eq!(p.spk_object_domain, b"arcium/x3dh-spk/v3");
    assert_eq!(p.prekey_id_domain, b"arcium/x3dh-prekey-id/v3");
    assert_eq!(p.transcript_domain, b"arcium/x3dh-transcript/v3");
    assert_eq!(p.root_info_domain, b"arcium/x3dh-root/v3");

    // Version 2 is the version the application's `_v2` calls use.
    assert_eq!((V2.protocol_version(), V2.cipher_suite()), (PROTOCOL_VERSION_V2, CIPHER_SUITE_V2));
    let p = V2.params();
    assert_eq!(p.spk_object_domain, b"arcium/x3dh-spk/v2");
    assert_eq!(p.prekey_id_domain, b"arcium/x3dh-prekey-id/v2");
    assert_eq!(p.transcript_domain, b"arcium/x3dh-transcript/v2");
    assert_eq!(p.root_info_domain, b"arcium/x3dh-root/v2");
}

/// Golden values of version 3 from the independent Python computation, on
/// the inputs of [`Fixture`].
#[test]
fn golden_v3_transcript_hash_and_root() {
    let f = Fixture::new();
    assert_eq!(
        hex(&Sha256::digest(f.transcript(V3.params()))),
        "d199c3302f61a4709ef8bc4d67201afddc8cef2cbfbfe7689710e89822f1c512"
    );
    assert_eq!(
        hex(&f.root(V3.params())),
        "060d661131f02a44d8959477440cfcb27c663aad8a5c3fbc2046911b3ada56f2"
    );
}

/// Golden version-3 `prekey_id` on `SPK = 0xB3×32`, `PQPK = 0xB4×1568`.
#[test]
fn golden_v3_prekey_id() {
    let pq = PqPublicKey::from_bytes(&[0xB4; PQ_PUBLIC_KEY_LEN]).expect("valid ek");
    assert_eq!(
        hex(&prekey_id_for(V3, &PublicKey::from([0xB3; 32]), &pq)),
        "2824a6f8c20bfd07"
    );
}

/// The `_v2` entry points the application calls are the version-2 values
/// of the `_for` functions, and the version-2 golden values of `tests.rs`
/// come out of the version-aware path too.
#[test]
fn v2_entry_points_are_version_2() {
    let f = Fixture::new();
    assert_eq!(
        hex(&Sha256::digest(f.transcript(V2.params()))),
        "aa3a6955ac8c70b4d087a56b9d67740546b2b4c7813f74150186b21190db19af"
    );
    assert_eq!(
        hex(&f.root(V2.params())),
        "6fbe0a2d1cc888fe53adec0ec5b0bff61d5baba60827050f8b711ca48898a839"
    );

    let o = Outputs::of(V2.params());
    assert_eq!(o.object, signed_prekey_object_v2(&o.ik, &o.signing, &o.spk, &o.pq));
    assert_eq!(o.prekey_id, prekey_id_v2(&o.spk, &o.pq));
}

/// Same layout in both versions: the version-3 signed object and transcript
/// differ from version 2's only in the label and the two bytes before the
/// first key.
#[test]
fn v3_layouts_are_version_2_layouts() {
    let (v2, v3) = (Outputs::of(V2.params()), Outputs::of(V3.params()));
    assert_eq!(&v3.object[0..18], b"arcium/x3dh-spk/v3");
    assert_eq!(&v3.object[18..21], &[0x03, 0x03, 0x01]);
    assert_eq!(&v3.object[20..], &v2.object[20..]);
    assert_ne!(&v3.object[..20], &v2.object[..20]);

    let f = Fixture::new();
    let (t2, t3) = (f.transcript(V2.params()), f.transcript(V3.params()));
    assert_eq!(&t3[0..25], b"arcium/x3dh-transcript/v3");
    assert_eq!(&t3[25..28], &[0x03, 0x03, 0x01]);
    assert_eq!(&t3[27..], &t2[27..]);
}

// ─── One test per label and per byte ────────────────────────────────────────

/// Every value a version's bytes and labels enter, on fixed inputs.
struct Outputs {
    ik: PublicKey,
    signing: VerifyingKey,
    spk: PublicKey,
    pq: PqPublicKey,
    object: [u8; SIGNED_PREKEY_OBJECT_V2_LEN],
    prekey_id: [u8; PREKEY_ID_V2_LEN],
    transcript: [u8; TRANSCRIPT_V2_LEN],
    root: [u8; 32],
}

impl Outputs {
    fn of(p: &Params) -> Self {
        let ik = PublicKey::from([0xB1; 32]);
        let signing = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
        let spk = PublicKey::from([0xB3; 32]);
        let pq = PqPublicKey::from_bytes(&[0xB4; PQ_PUBLIC_KEY_LEN]).expect("valid ek");
        let f = Fixture::new();
        Outputs {
            object: signed_prekey_object_with(p, &ik, &signing, &spk, &pq),
            prekey_id: prekey_id_with(p, &spk, &pq),
            transcript: f.transcript(p),
            root: f.root(p),
            ik,
            signing,
            spk,
            pq,
        }
    }
}

/// Version 3 with one of its labels or bytes replaced by version 2's: the
/// outputs named `changed` differ from version 3's, the others are equal.
/// So each label and byte enters exactly where the design puts it.
fn assert_part(change: impl FnOnce(&mut Params), changed: [bool; 4]) {
    let v3 = V3.params();
    let mut mixed = Params { ..*v3 };
    change(&mut mixed);
    let (a, b) = (Outputs::of(v3), Outputs::of(&mixed));
    let differs = [
        a.object != b.object,
        a.prekey_id != b.prekey_id,
        a.transcript != b.transcript,
        a.root != b.root,
    ];
    assert_eq!(differs, changed, "[object, prekey_id, transcript, root]");
}

#[test]
fn label_spk_object() {
    assert_part(|p| p.spk_object_domain = SPK_OBJECT_DOMAIN_V2, [true, false, false, false]);
}

#[test]
fn label_prekey_id() {
    assert_part(|p| p.prekey_id_domain = PREKEY_ID_DOMAIN_V2, [false, true, false, false]);
}

#[test]
fn label_transcript() {
    assert_part(|p| p.transcript_domain = TRANSCRIPT_DOMAIN_V2, [false, false, true, true]);
}

#[test]
fn label_root_info() {
    assert_part(|p| p.root_info_domain = ROOT_INFO_DOMAIN_V2, [false, false, false, true]);
}

#[test]
fn byte_protocol_version() {
    assert_part(|p| p.protocol_version = PROTOCOL_VERSION_V2, [true, false, true, true]);
}

#[test]
fn byte_cipher_suite() {
    assert_part(|p| p.cipher_suite = CIPHER_SUITE_V2, [true, false, true, true]);
}

// ─── No object of one version makes a session of the other ──────────────────

struct Bob {
    identity_sk: StaticSecret,
    card: PinnedIdentity,
    signing_sk: SigningKey,
    spk_sk: StaticSecret,
    pq_sk: PqPrekeySecret,
    opk_id: u64,
    opk_sk: StaticSecret,
}

impl Bob {
    fn new() -> Self {
        let identity_sk = secret();
        let signing_sk = SigningKey::generate(&mut os_rng());
        Bob {
            card: PinnedIdentity {
                identity_pk: PublicKey::from(&identity_sk),
                signing_pk: signing_sk.verifying_key(),
            },
            identity_sk,
            signing_sk,
            spk_sk: secret(),
            pq_sk: PqPrekeySecret::generate(),
            opk_id: 0x0102_0304_0506_0708,
            opk_sk: secret(),
        }
    }

    /// A bundle signed over the signed object of `version`.
    fn bundle(&self, version: HandshakeVersion) -> PrekeyBundleV2 {
        let object = signed_prekey_object_for(
            version,
            &self.card.identity_pk,
            &self.card.signing_pk,
            &PublicKey::from(&self.spk_sk),
            &self.pq_sk.public_key(),
        );
        PrekeyBundleV2 {
            identity_pk: self.card.identity_pk,
            signing_pk: self.card.signing_pk,
            signed_prekey_pk: PublicKey::from(&self.spk_sk),
            signed_prekey_signature: self.signing_sk.sign(&object),
            one_time_prekey_id: self.opk_id,
            one_time_prekey_pk: PublicKey::from(&self.opk_sk),
            pq_prekey_pk: self.pq_sk.public_key(),
        }
    }

    fn respond(
        &self,
        version: HandshakeVersion,
        alice: &PinnedIdentity,
        session: &AliceSessionV2,
    ) -> BobSessionV2 {
        x3dh_respond_for(
            version,
            &self.identity_sk,
            &self.card,
            &ResponderPrekeysV2 {
                signed_prekey_sk: &self.spk_sk,
                pq_prekey_sk: &self.pq_sk,
                one_time_prekey_id: self.opk_id,
                one_time_prekey_sk: &self.opk_sk,
            },
            alice,
            session.ephemeral_pk,
            &session.kem_ciphertext,
        )
        .expect("respond")
    }
}

struct Alice {
    identity_sk: StaticSecret,
    card: PinnedIdentity,
}

impl Alice {
    fn new() -> Self {
        let identity_sk = secret();
        Alice {
            card: PinnedIdentity {
                identity_pk: PublicKey::from(&identity_sk),
                signing_pk: SigningKey::generate(&mut os_rng()).verifying_key(),
            },
            identity_sk,
        }
    }

    fn initiate(
        &self,
        version: HandshakeVersion,
        bob: &Bob,
        bundle: &PrekeyBundleV2,
    ) -> Result<AliceSessionV2, X3dhV2Error> {
        x3dh_initiate_for(version, &self.identity_sk, &self.card, &bob.card, bundle)
    }
}

/// Both sides of version 3 derive one root key and the AD `IK_A ‖ IK_B`.
#[test]
fn v3_round_trip_gives_equal_roots_and_the_documented_ad() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let a = alice.initiate(V3, &bob, &bob.bundle(V3)).expect("initiate");
    let b = bob.respond(V3, &alice.card, &a);
    assert_eq!(*a.root_key, *b.root_key);
    let mut ad = alice.card.identity_pk.as_bytes().to_vec();
    ad.extend_from_slice(bob.card.identity_pk.as_bytes());
    assert_eq!((a.ad.clone(), b.ad), (ad.clone(), ad));
}

/// A bundle signed as version 2 does not verify as version 3, and the
/// reverse; the initiator refuses it before any key is derived.
#[test]
fn a_bundle_of_one_version_makes_no_session_of_the_other() {
    let (alice, bob) = (Alice::new(), Bob::new());
    for (signed, used) in [(V2, V3), (V3, V2)] {
        let bundle = bob.bundle(signed);
        assert!(verify_signed_prekey_for(signed, &bundle).is_ok());
        assert!(matches!(verify_signed_prekey_for(used, &bundle), Err(X3dhV2Error::BadSignature)));
        assert!(matches!(alice.initiate(used, &bob, &bundle), Err(X3dhV2Error::BadSignature)));
    }
    // The application's version-2 entry point refuses a version-3 bundle.
    let bundle = bob.bundle(V3);
    assert!(matches!(verify_signed_prekey_v2(&bundle), Err(X3dhV2Error::BadSignature)));
    assert!(matches!(
        x3dh_initiate_v2(&alice.identity_sk, &alice.card, &bob.card, &bundle),
        Err(X3dhV2Error::BadSignature)
    ));
}

/// A handshake made under one version and answered under the other gives
/// the responder another root key than the initiator's; answered under the
/// same version, the same.
#[test]
fn a_handshake_of_one_version_makes_no_session_of_the_other() {
    let (alice, bob) = (Alice::new(), Bob::new());
    for (made, answered) in [(V2, V3), (V3, V2)] {
        let a = alice.initiate(made, &bob, &bob.bundle(made)).expect("initiate");
        assert_eq!(*bob.respond(made, &alice.card, &a).root_key, *a.root_key);
        assert_ne!(*bob.respond(answered, &alice.card, &a).root_key, *a.root_key);
    }
}

/// The first message of a version-2 session does not decrypt in a session
/// the responder made as version 3, and the reverse; in a session of the
/// same version it does.
#[test]
fn a_first_message_of_one_version_does_not_open_the_other() {
    let (alice, bob) = (Alice::new(), Bob::new());
    for (made, answered) in [(V2, V3), (V3, V2)] {
        let a = alice.initiate(made, &bob, &bob.bundle(made)).expect("initiate");
        let mut sender = DoubleRatchet::init_alice(&a.root_key, a.their_signed_prekey_pk);
        let (header, ct) = sender.encrypt(b"first", &a.ad).expect("encrypt");

        let same = bob.respond(made, &alice.card, &a);
        let mut ok = DoubleRatchet::init_bob(&same.root_key, bob.spk_sk.clone());
        assert_eq!(&ok.decrypt(&header, &ct, &same.ad).expect("same version")[..], b"first");

        let other = bob.respond(answered, &alice.card, &a);
        let mut wrong = DoubleRatchet::init_bob(&other.root_key, bob.spk_sk.clone());
        assert!(wrong.decrypt(&header, &ct, &other.ad).is_err());
    }
}

/// A handshake names its pair by `prekey_id`; the two versions name the same
/// pair differently, so a version-2 id finds no version-3 pair.
#[test]
fn the_two_versions_name_a_pair_by_different_ids() {
    let bob = Bob::new();
    let (spk, pq) = (PublicKey::from(&bob.spk_sk), bob.pq_sk.public_key());
    assert_ne!(prekey_id_for(V2, &spk, &pq), prekey_id_for(V3, &spk, &pq));
    assert_eq!(prekey_id_for(V2, &spk, &pq), prekey_id_v2(&spk, &pq));
}
