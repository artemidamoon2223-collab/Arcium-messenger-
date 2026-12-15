//! The first contact: the transcript, the signed object, both sides of the
//! exchange and what each refuses. These tests were written for version 2
//! and run version 3 since version 2's entry points were removed (owner's
//! decision Р75 а): the layouts are the same, the label and the two bytes
//! are version 3's. Version 3's golden values and known answers, and what
//! separates it from version 2, are in `tests_v3.rs`.

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::ops::Range;

const V3: HandshakeVersion = HandshakeVersion::V3;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn secret() -> StaticSecret {
    StaticSecret::random_from_rng(&mut os_rng())
}

// ─── Fixed inputs of the derivation ─────────────────────────────────────────

/// Fixed patterns for every input of the derivation (the golden values on
/// them are in `tests_v3.rs`).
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

    fn transcript(&self) -> [u8; TRANSCRIPT_V2_LEN] {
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
        .encode_with(V3.params())
    }

    fn root_of(&self, transcript: &[u8; TRANSCRIPT_V2_LEN]) -> [u8; 32] {
        let [d1, d2, d3, d4] = &self.dh;
        *derive_root(V3.params(), [d1, d2, d3, d4], &self.ss, transcript)
    }

    fn root(&self) -> [u8; 32] {
        self.root_of(&self.transcript())
    }
}

#[test]
fn domains_and_lengths_are_as_designed() {
    assert_eq!(SPK_OBJECT_DOMAIN_V3.len(), 18);
    assert_eq!(PREKEY_ID_DOMAIN_V3.len(), 24);
    assert_eq!(TRANSCRIPT_DOMAIN_V3.len(), 25);
    assert_eq!(ROOT_INFO_DOMAIN_V3.len(), 19);
    assert_eq!(SIGNED_PREKEY_OBJECT_V2_LEN, 18 + 2 + 33 + 33 + 33 + 1 + 1568);
    assert_eq!(TRANSCRIPT_V2_LEN, 25 + 2 + 66 + 66 + 33 + 1569 + 8 + 33 + 33 + 1568);
    assert_eq!(TRANSCRIPT_V2_LEN, 3403);
}

/// The root depends on `SS`: a different KEM secret, all else equal, gives
/// another root.
#[test]
fn root_depends_on_the_kem_secret() {
    let base = Fixture::new();
    let mut other = Fixture::new();
    other.ss = [0x56; 32];
    assert_ne!(base.root(), other.root());
}

/// The root depends on every DH term, `DH4` included.
#[test]
fn root_depends_on_every_dh_term() {
    let base = Fixture::new().root();
    for i in 0..4 {
        let mut other = Fixture::new();
        other.dh[i] = [0x99; 32];
        assert_ne!(base, other.root(), "DH{}", i + 1);
    }
}

// ─── One test per transcript field ──────────────────────────────────────────

/// Offsets of design section 5, written out here independently of `encode`.
const DOMAIN: Range<usize> = 0..25;
const VERSION: usize = 25;
const SUITE: usize = 26;
const IK_A_TYPE: usize = 27;
const IK_A: Range<usize> = 28..60;
const SIGNING_A_TYPE: usize = 60;
const SIGNING_A: Range<usize> = 61..93;
const IK_B_TYPE: usize = 93;
const IK_B: Range<usize> = 94..126;
const SIGNING_B_TYPE: usize = 126;
const SIGNING_B: Range<usize> = 127..159;
const SPK_B_TYPE: usize = 159;
const SPK_B: Range<usize> = 160..192;
const PQPK_B_TYPE: usize = 192;
const PQPK_B: Range<usize> = 193..1761;
const OPK_ID: Range<usize> = 1761..1769;
const OPK_B_TYPE: usize = 1769;
const OPK_B: Range<usize> = 1770..1802;
const EK_A_TYPE: usize = 1802;
const EK_A: Range<usize> = 1803..1835;
const CT: Range<usize> = 1835..3403;

/// A field taken from the exchange: changing it changes exactly its bytes of
/// `T`, at the designed offsets, and changes the root.
fn assert_value_field(range: Range<usize>, change: impl FnOnce(&mut Fixture)) {
    let base = Fixture::new();
    let mut other = Fixture::new();
    change(&mut other);
    let (t0, t1) = (base.transcript(), other.transcript());
    for i in 0..TRANSCRIPT_V2_LEN {
        assert_eq!(t0[i] != t1[i], range.contains(&i), "byte {i}");
    }
    assert_ne!(base.root(), other.root());
}

/// A constant of `T` (domain, version, suite, a key type byte): it sits at
/// its designed offset with its designed value, and `T` with another value
/// there (for a type byte: another key type) gives another root.
fn assert_constant_field(at: usize, expected: &[u8], replacement: u8) {
    let f = Fixture::new();
    let t = f.transcript();
    assert_eq!(&t[at..at + expected.len()], expected);
    assert_ne!(t[at], replacement);
    let mut changed = t;
    changed[at] = replacement;
    assert_ne!(f.root_of(&t), f.root_of(&changed));
}

#[test]
fn field_domain() {
    assert_constant_field(DOMAIN.start, b"arcium/x3dh-transcript/v3", b'A');
    assert_eq!(DOMAIN.len(), 25);
}

#[test]
fn field_version() {
    assert_constant_field(VERSION, &[0x03], 0x01);
}

#[test]
fn field_suite() {
    assert_constant_field(SUITE, &[0x03], 0x01);
}

#[test]
fn field_ik_a() {
    assert_value_field(IK_A, |f| f.ik_a = [0x0A; 32]);
}

#[test]
fn field_ik_a_type() {
    assert_constant_field(IK_A_TYPE, &[KEY_TYPE_X25519], KEY_TYPE_ED25519);
}

#[test]
fn field_signing_pk_a() {
    assert_value_field(SIGNING_A, |f| f.signing_pk_a = [0x0B; 32]);
}

#[test]
fn field_signing_pk_a_type() {
    assert_constant_field(SIGNING_A_TYPE, &[KEY_TYPE_ED25519], KEY_TYPE_X25519);
}

#[test]
fn field_ik_b() {
    assert_value_field(IK_B, |f| f.ik_b = [0x0C; 32]);
}

#[test]
fn field_ik_b_type() {
    assert_constant_field(IK_B_TYPE, &[KEY_TYPE_X25519], KEY_TYPE_ED25519);
}

#[test]
fn field_signing_pk_b() {
    assert_value_field(SIGNING_B, |f| f.signing_pk_b = [0x0D; 32]);
}

#[test]
fn field_signing_pk_b_type() {
    assert_constant_field(SIGNING_B_TYPE, &[KEY_TYPE_ED25519], KEY_TYPE_X25519);
}

#[test]
fn field_spk_b() {
    assert_value_field(SPK_B, |f| f.spk_b = [0x0E; 32]);
}

#[test]
fn field_spk_b_type() {
    assert_constant_field(SPK_B_TYPE, &[KEY_TYPE_X25519], KEY_TYPE_ML_KEM_1024);
}

#[test]
fn field_pqpk_b() {
    assert_value_field(PQPK_B, |f| f.pqpk_b = [0x0F; PQ_PUBLIC_KEY_LEN]);
}

#[test]
fn field_pqpk_b_type() {
    assert_constant_field(PQPK_B_TYPE, &[KEY_TYPE_ML_KEM_1024], KEY_TYPE_X25519);
}

/// `opk_id` enters big-endian, as every integer of the format.
#[test]
fn field_opk_id() {
    assert_eq!(&Fixture::new().transcript()[OPK_ID], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_value_field(OPK_ID, |f| f.opk_id = 0xF1F2_F3F4_F5F6_F7F8);
}

#[test]
fn field_opk_b() {
    assert_value_field(OPK_B, |f| f.opk_b = [0x1A; 32]);
}

#[test]
fn field_opk_b_type() {
    assert_constant_field(OPK_B_TYPE, &[KEY_TYPE_X25519], KEY_TYPE_ED25519);
}

#[test]
fn field_ek_a() {
    assert_value_field(EK_A, |f| f.ek_a = [0x1B; 32]);
}

#[test]
fn field_ek_a_type() {
    assert_constant_field(EK_A_TYPE, &[KEY_TYPE_X25519], KEY_TYPE_ED25519);
}

#[test]
fn field_ct() {
    assert_value_field(CT, |f| f.ct = [0x1C; PQ_CIPHERTEXT_LEN]);
    assert_eq!(CT.end, TRANSCRIPT_V2_LEN);
}

// ─── Signed prekey object ───────────────────────────────────────────────────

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

    fn object(&self) -> [u8; SIGNED_PREKEY_OBJECT_V2_LEN] {
        signed_prekey_object_for(
            V3,
            &self.card.identity_pk,
            &self.card.signing_pk,
            &PublicKey::from(&self.spk_sk),
            &self.pq_sk.public_key(),
        )
    }

    fn bundle(&self) -> PrekeyBundleV2 {
        PrekeyBundleV2 {
            identity_pk: self.card.identity_pk,
            signing_pk: self.card.signing_pk,
            signed_prekey_pk: PublicKey::from(&self.spk_sk),
            signed_prekey_signature: self.signing_sk.sign(&self.object()),
            one_time_prekey_id: self.opk_id,
            one_time_prekey_pk: PublicKey::from(&self.opk_sk),
            pq_prekey_pk: self.pq_sk.public_key(),
        }
    }

    fn prekeys(&self) -> ResponderPrekeysV2<'_> {
        ResponderPrekeysV2 {
            signed_prekey_sk: &self.spk_sk,
            pq_prekey_sk: &self.pq_sk,
            one_time_prekey_id: self.opk_id,
            one_time_prekey_sk: &self.opk_sk,
        }
    }

    fn respond(
        &self,
        alice: &PinnedIdentity,
        session: &AliceSessionV2,
        ct: &[u8],
    ) -> Result<BobSessionV2, X3dhV2Error> {
        x3dh_respond_for(
            V3,
            &self.identity_sk,
            &self.card,
            &self.prekeys(),
            alice,
            session.ephemeral_pk,
            ct,
        )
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

    /// Initiates with the bundle's own identity keys as the pinned card, as
    /// when the bundle matches the card; tests of the card check use
    /// [`Alice::initiate_pinned`].
    fn initiate(&self, bundle: &PrekeyBundleV2) -> Result<AliceSessionV2, X3dhV2Error> {
        let card = PinnedIdentity {
            identity_pk: bundle.identity_pk,
            signing_pk: bundle.signing_pk,
        };
        self.initiate_pinned(&card, bundle)
    }

    fn initiate_pinned(
        &self,
        their_card: &PinnedIdentity,
        bundle: &PrekeyBundleV2,
    ) -> Result<AliceSessionV2, X3dhV2Error> {
        x3dh_initiate_for(V3, &self.identity_sk, &self.card, their_card, bundle)
    }
}

/// Field placement of the signed object, at the offsets of design section 4.
#[test]
fn signed_object_layout_is_as_designed() {
    let bob = Bob::new();
    let o = bob.object();
    assert_eq!(o.len(), 1688);
    assert_eq!(&o[0..18], b"arcium/x3dh-spk/v3");
    assert_eq!(&o[18..21], &[0x03, 0x03, 0x01]);
    assert_eq!(&o[21..53], bob.card.identity_pk.as_bytes());
    assert_eq!(o[53], 0x02);
    assert_eq!(&o[54..86], bob.card.signing_pk.as_bytes());
    assert_eq!(o[86], 0x01);
    assert_eq!(&o[87..119], PublicKey::from(&bob.spk_sk).as_bytes());
    assert_eq!(o[119], 0x03);
    assert_eq!(&o[120..1688], bob.pq_sk.public_key().as_bytes());
}

#[test]
fn a_correctly_signed_bundle_verifies() {
    assert!(verify_signed_prekey_for(V3, &Bob::new().bundle()).is_ok());
}

/// A signature over the version-1 object (it covers only the signed
/// prekey) or over the bare signed prekey does not verify.
#[test]
fn signatures_that_do_not_cover_the_pq_prekey_fail() {
    let bob = Bob::new();
    let spk = PublicKey::from(&bob.spk_sk);

    let mut v1 = bob.bundle();
    v1.signed_prekey_signature = bob.signing_sk.sign(&crate::x3dh::signed_prekey_object_v1(
        &bob.card.identity_pk,
        &bob.card.signing_pk,
        &spk,
    ));
    assert!(matches!(verify_signed_prekey_for(V3, &v1), Err(X3dhV2Error::BadSignature)));
    assert!(matches!(Alice::new().initiate(&v1), Err(X3dhV2Error::BadSignature)));

    let mut raw = bob.bundle();
    raw.signed_prekey_signature = bob.signing_sk.sign(spk.as_bytes());
    assert!(matches!(verify_signed_prekey_for(V3, &raw), Err(X3dhV2Error::BadSignature)));
}

/// Each signed part of the bundle is bound: replacing the identity key, the
/// signing key, the signed prekey or the PQ prekey breaks the signature, so
/// a signed prekey of one bundle cannot be combined with a PQ prekey of
/// another.
#[test]
fn substituting_any_signed_part_fails() {
    let bob = Bob::new();
    let other = Bob::new();
    let swaps: [fn(&mut PrekeyBundleV2, &Bob); 4] = [
        |b, o| b.identity_pk = o.card.identity_pk,
        |b, o| b.signing_pk = o.card.signing_pk,
        |b, o| b.signed_prekey_pk = PublicKey::from(&o.spk_sk),
        |b, o| b.pq_prekey_pk = o.pq_sk.public_key(),
    ];
    for swap in swaps {
        let mut bundle = bob.bundle();
        swap(&mut bundle, &other);
        assert!(matches!(verify_signed_prekey_for(V3, &bundle), Err(X3dhV2Error::BadSignature)));
        assert!(matches!(Alice::new().initiate(&bundle), Err(X3dhV2Error::BadSignature)));
    }
}

#[test]
fn prekey_id_names_the_pair_on_both_sides() {
    let bob = Bob::new();
    let bundle = bob.bundle();
    let from_bundle = prekey_id_for(V3, &bundle.signed_prekey_pk, &bundle.pq_prekey_pk);
    let from_secrets = prekey_id_for(V3, &PublicKey::from(&bob.spk_sk), &bob.pq_sk.public_key());
    assert_eq!(from_bundle, from_secrets);
    let other = Bob::new();
    assert_ne!(from_bundle, prekey_id_for(V3, &bundle.signed_prekey_pk, &other.pq_sk.public_key()));
}

// ─── Round trip ─────────────────────────────────────────────────────────────

/// Both sides derive one root key and the documented AD, `IK_A ‖ IK_B`.
#[test]
fn round_trip_gives_equal_roots_and_the_documented_ad() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let a = alice.initiate(&bob.bundle()).expect("initiate");
    let b = bob.respond(&alice.card, &a, &a.kem_ciphertext).expect("respond");
    assert_eq!(*a.root_key, *b.root_key);
    let mut ad = alice.card.identity_pk.as_bytes().to_vec();
    ad.extend_from_slice(bob.card.identity_pk.as_bytes());
    assert_eq!(a.ad, ad);
    assert_eq!(b.ad, ad);
    assert_eq!(a.ad.len(), 64);
    assert_eq!(a.their_signed_prekey_pk, PublicKey::from(&bob.spk_sk));
    assert_eq!(b.their_ephemeral_pk, a.ephemeral_pk);
}

#[test]
fn two_handshakes_give_different_roots() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let a1 = alice.initiate(&bob.bundle()).unwrap();
    let a2 = alice.initiate(&bob.bundle()).unwrap();
    assert_ne!(*a1.root_key, *a2.root_key);
}

/// A modified ciphertext of the right length is not refused (implicit
/// rejection) but gives the responder another root key.
#[test]
fn a_tampered_ciphertext_gives_a_different_root() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let a = alice.initiate(&bob.bundle()).unwrap();
    for at in [0, 777, PQ_CIPHERTEXT_LEN - 1] {
        let mut ct = a.kem_ciphertext;
        ct[at] ^= 0x01;
        let b = bob.respond(&alice.card, &a, &ct).expect("implicit rejection");
        assert_ne!(*a.root_key, *b.root_key, "byte {at}");
    }
}

#[test]
fn a_ciphertext_of_the_wrong_length_is_refused() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let a = alice.initiate(&bob.bundle()).unwrap();
    let mut long = a.kem_ciphertext.to_vec();
    long.push(0);
    for ct in [&a.kem_ciphertext[..PQ_CIPHERTEXT_LEN - 1], &long[..], &[][..]] {
        assert!(matches!(
            bob.respond(&alice.card, &a, ct),
            Err(X3dhV2Error::WrongCiphertextLength)
        ));
    }
}

/// The pinned cards are bound: a responder that holds another signing key
/// for the initiator, or a one-time prekey id that differs, derives another
/// root.
#[test]
fn a_different_pinned_card_or_opk_id_gives_a_different_root() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let a = alice.initiate(&bob.bundle()).unwrap();

    let wrong_card = PinnedIdentity {
        identity_pk: alice.card.identity_pk,
        signing_pk: SigningKey::generate(&mut os_rng()).verifying_key(),
    };
    let b = bob.respond(&wrong_card, &a, &a.kem_ciphertext).unwrap();
    assert_ne!(*a.root_key, *b.root_key);

    let mut prekeys = bob.prekeys();
    prekeys.one_time_prekey_id ^= 1;
    let b = x3dh_respond_for(
        V3,
        &bob.identity_sk,
        &bob.card,
        &prekeys,
        &alice.card,
        a.ephemeral_pk,
        &a.kem_ciphertext,
    )
    .unwrap();
    assert_ne!(*a.root_key, *b.root_key);
}

/// The responder's own card is bound too: a bundle whose signing key is not
/// the one the responder uses for itself gives another root (here signed by
/// that other key, so the initiator accepts it).
#[test]
fn the_responder_card_is_bound() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let other_signing = SigningKey::generate(&mut os_rng());
    let mut bundle = bob.bundle();
    bundle.signing_pk = other_signing.verifying_key();
    bundle.signed_prekey_signature = other_signing.sign(&signed_prekey_object_for(
        V3,
        &bundle.identity_pk,
        &bundle.signing_pk,
        &bundle.signed_prekey_pk,
        &bundle.pq_prekey_pk,
    ));
    let a = alice.initiate(&bundle).unwrap();
    let b = bob.respond(&alice.card, &a, &a.kem_ciphertext).unwrap();
    assert_ne!(*a.root_key, *b.root_key);
}

// ─── Low-order X25519 keys ──────────────────────────────────────────────────

/// Encodings of X25519 points of order 1, 2, 4 or 8, as in version 1's
/// tests: u = 0, u = 1, the two points of order 8, and p - 1, p, p + 1.
fn low_order_keys() -> Vec<PublicKey> {
    let mut keys = vec![[0u8; 32], {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    }];
    keys.push([
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ]);
    keys.push([
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ]);
    for low in [0xec_u8, 0xed, 0xee] {
        let mut k = [0xff_u8; 32];
        k[0] = low;
        k[31] = 0x7f;
        keys.push(k);
    }
    keys.into_iter().map(PublicKey::from).collect()
}

/// A correctly signed bundle whose identity key, signed prekey or one-time
/// prekey has low order is refused by the initiator.
#[test]
fn initiator_refuses_a_low_order_bundle_key() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let resign = |mut b: PrekeyBundleV2| {
        b.signed_prekey_signature = bob.signing_sk.sign(&signed_prekey_object_for(
        V3,
            &b.identity_pk,
            &b.signing_pk,
            &b.signed_prekey_pk,
            &b.pq_prekey_pk,
        ));
        b
    };
    for bad in low_order_keys() {
        let swaps: [fn(&mut PrekeyBundleV2, PublicKey); 3] = [
            |b, k| b.identity_pk = k,
            |b, k| b.signed_prekey_pk = k,
            |b, k| b.one_time_prekey_pk = k,
        ];
        for swap in swaps {
            let mut bundle = bob.bundle();
            swap(&mut bundle, bad);
            let bundle = resign(bundle);
            assert!(verify_signed_prekey_for(V3, &bundle).is_ok());
            assert!(
                matches!(alice.initiate(&bundle), Err(X3dhV2Error::LowOrderKey)),
                "{:02x?} must be refused",
                bad.as_bytes()
            );
        }
    }
}

/// The responder refuses an initiator identity or ephemeral key of low
/// order.
#[test]
fn responder_refuses_a_low_order_initiator_key() {
    let (alice, bob) = (Alice::new(), Bob::new());
    let a = alice.initiate(&bob.bundle()).unwrap();
    for bad in low_order_keys() {
        let bad_card = PinnedIdentity {
            identity_pk: bad,
            signing_pk: alice.card.signing_pk,
        };
        for (card, eph) in [(bad_card, a.ephemeral_pk), (alice.card, bad), (bad_card, bad)] {
            let r = x3dh_respond_for(
                V3,
                &bob.identity_sk,
                &bob.card,
                &bob.prekeys(),
                &card,
                eph,
                &a.kem_ciphertext,
            );
            assert!(
                matches!(r, Err(X3dhV2Error::LowOrderKey)),
                "{:02x?} must be refused",
                bad.as_bytes()
            );
        }
    }
}

// ─── No secret in formatted output ──────────────────────────────────────────

/// Every rendering of `secret` a formatter could produce.
fn renderings(secret: &[u8]) -> Vec<String> {
    let list = secret.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
    let hex = hex(secret);
    vec![list, hex.to_uppercase(), hex, String::from_utf8_lossy(secret).into_owned()]
}

#[test]
fn debug_output_shows_no_secret() {
    let seed = *b"PQ-SEED-CANARY!!PQ-SEED-CANARY!!PQ-SEED-CANARY!!PQ-SEED-CANARY!!";
    let sk = PqPrekeySecret::from_seed(Zeroizing::new(seed));
    for text in [format!("{sk:?}"), format!("{sk:#?}")] {
        for needle in renderings(&seed).iter().chain(renderings(&seed[..32]).iter()) {
            assert!(!text.contains(needle.as_str()), "{text}");
        }
        assert!(text.contains("<redacted>"), "{text}");
    }

    let (alice, bob) = (Alice::new(), Bob::new());
    let a = alice.initiate(&bob.bundle()).unwrap();
    let b = bob.respond(&alice.card, &a, &a.kem_ciphertext).unwrap();
    for text in [format!("{a:?}"), format!("{a:#?}"), format!("{b:?}"), format!("{b:#?}")] {
        for needle in renderings(&a.root_key[..]) {
            assert!(!text.contains(&needle), "the root key is printed: {text}");
        }
        assert!(text.contains("<redacted>"), "{text}");
    }
}

// ─── The pinned card of the responder ───────────────────────────────────────

/// A bundle whose identity key or signing key differs from the responder's
/// pinned card is refused before the signature is checked and before any key
/// is derived, including when it carries a valid signature under its own
/// (substituted) signing key.
#[test]
fn a_bundle_that_differs_from_the_pinned_card_is_refused() {
    let (alice, bob, other) = (Alice::new(), Bob::new(), Bob::new());
    assert!(alice.initiate_pinned(&bob.card, &bob.bundle()).is_ok());

    // Another identity key (the signature no longer matches either; the card
    // check comes first).
    let mut b = bob.bundle();
    b.identity_pk = other.card.identity_pk;
    assert!(matches!(
        alice.initiate_pinned(&bob.card, &b),
        Err(X3dhV2Error::IdentityMismatch)
    ));

    // Another signing key with a signature that is valid under it: only the
    // card check stands between this bundle and a session.
    let mut b = bob.bundle();
    b.signing_pk = other.card.signing_pk;
    b.signed_prekey_signature = other.signing_sk.sign(&signed_prekey_object_for(
        V3,
        &b.identity_pk,
        &b.signing_pk,
        &b.signed_prekey_pk,
        &b.pq_prekey_pk,
    ));
    assert!(verify_signed_prekey_for(V3, &b).is_ok());
    assert!(matches!(
        alice.initiate_pinned(&bob.card, &b),
        Err(X3dhV2Error::IdentityMismatch)
    ));

    // A whole bundle of another contact.
    assert!(matches!(
        alice.initiate_pinned(&bob.card, &other.bundle()),
        Err(X3dhV2Error::IdentityMismatch)
    ));
}

// ─── Strict signature verification ──────────────────────────────────────────

/// The identity point as signing key with `R` = identity and `S` = 0 passes
/// non-strict `verify` for any message (`[0]B = R + [k]A`); `verify_strict`
/// refuses it. The pinned card holds the same key, so only the signature
/// check can refuse the bundle.
#[test]
fn the_identity_point_signature_is_refused() {
    use ed25519_dalek::Verifier;
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let signing_pk = VerifyingKey::from_bytes(&identity).expect("identity point decodes");
    let mut sig = [0u8; 64];
    sig[0] = 1;
    let signature = Signature::from_bytes(&sig);

    let bob = Bob::new();
    let mut bundle = bob.bundle();
    bundle.signing_pk = signing_pk;
    bundle.signed_prekey_signature = signature;
    let object = signed_prekey_object_for(
        V3,
        &bundle.identity_pk,
        &bundle.signing_pk,
        &bundle.signed_prekey_pk,
        &bundle.pq_prekey_pk,
    );
    assert!(
        signing_pk.verify(&object, &signature).is_ok(),
        "non-strict verification must accept this, or the test proves nothing"
    );

    assert!(matches!(verify_signed_prekey_for(V3, &bundle), Err(X3dhV2Error::BadSignature)));
    let card = PinnedIdentity {
        identity_pk: bundle.identity_pk,
        signing_pk,
    };
    assert!(matches!(
        Alice::new().initiate_pinned(&card, &bundle),
        Err(X3dhV2Error::BadSignature)
    ));
}

/// `Writer::finish` refuses a layout that leaves part of its buffer
/// unwritten, so a field missing from a fixed layout is a panic rather than
/// zero bytes in what is signed or hashed. Found by mutation testing: every
/// layout in use fills its buffer, so a `finish` that checked nothing passed
/// every test.
#[test]
#[should_panic(expected = "layout does not fill its buffer")]
fn a_layout_that_does_not_fill_its_buffer_is_refused() {
    let mut buf = [0u8; 4];
    let mut w = Writer::new(&mut buf);
    w.put(&[1, 2, 3]);
    w.finish();
}
