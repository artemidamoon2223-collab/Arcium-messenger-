//! Tests of the version-3 rekey (`rekey`, `checkpoint::v3`), the part of
//! `docs/PQ-REKEY-V3-DESIGN.md` section 15 that is `core-crypto`'s.

use super::probe::{
    live_keys, site_of, start_block_log, start_log, start_site_log, take_block_log, take_log,
    take_site_log,
};
use super::rekey::{
    kdf_rk_pq, transcript_hash, InitiatorRekey, PendingSecret, Rekey, RekeySide, ResponderRekey,
};
use super::*;
use crate::x3dh_v2::{
    PqPrekeySecret, KEY_TYPE_ML_KEM_1024, PQ_CIPHERTEXT_LEN, PQ_PUBLIC_KEY_LEN, PQ_SEED_LEN,
};
use sha2::Digest;

/// The session's associated data: `IK_A ‖ IK_B`.
const AD: [u8; 64] = {
    let mut ad = [0xA1u8; 64];
    let mut i = 32;
    while i < 64 {
        ad[i] = 0xB1;
        i += 1;
    }
    ad
};
/// The session's start.
const T0: u64 = 1_800_000_000;
const WEEK: u64 = REKEY_AFTER_SECS;
const DAY: u64 = REOFFER_AFTER_SECS;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A version-3 pair that has exchanged nothing.
fn pair() -> (DoubleRatchet, DoubleRatchet) {
    let root = [7u8; 32];
    let bob_spk = StaticSecret::random_from_rng(&mut os_rng());
    let alice = DoubleRatchet::init_alice_v3(&root, PublicKey::from(&bob_spk), T0);
    let bob = DoubleRatchet::init_bob_v3(&root, bob_spk);
    (alice, bob)
}

/// One message from `from`, read by `to`.
fn send(from: &mut DoubleRatchet, to: &mut DoubleRatchet, payload: &[u8]) {
    let (h, c) = from.encrypt(payload, &AD).unwrap();
    assert_eq!(&to.decrypt(&h, &c, &AD).unwrap()[..], payload);
}

/// A pair in which both sides have received: Alice (the initiator) has sent
/// one message and received one.
fn established() -> (DoubleRatchet, DoubleRatchet) {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"hi");
    send(&mut b, &mut a, b"yo");
    (a, b)
}

fn rekey_of(r: &DoubleRatchet) -> &Rekey {
    r.rekey.as_ref().expect("a version-3 ratchet")
}

fn ini(r: &DoubleRatchet) -> &InitiatorRekey {
    match &rekey_of(r).side {
        RekeySide::Initiator(i) => i,
        RekeySide::Responder(_) => panic!("not the initiator"),
    }
}

fn ini_mut(r: &mut DoubleRatchet) -> &mut InitiatorRekey {
    match &mut r.rekey.as_mut().unwrap().side {
        RekeySide::Initiator(i) => i,
        RekeySide::Responder(_) => panic!("not the initiator"),
    }
}

fn res(r: &DoubleRatchet) -> &ResponderRekey {
    match &rekey_of(r).side {
        RekeySide::Responder(x) => x,
        RekeySide::Initiator(_) => panic!("not the responder"),
    }
}

fn res_mut(r: &mut DoubleRatchet) -> &mut ResponderRekey {
    match &mut r.rekey.as_mut().unwrap().side {
        RekeySide::Responder(x) => x,
        RekeySide::Initiator(_) => panic!("not the responder"),
    }
}

/// The whole state as its record: equal bytes, equal state.
fn state(r: &DoubleRatchet) -> Vec<u8> {
    r.to_checkpoint_v3().expect("a state the record accepts").to_vec()
}

/// A message of `from`'s sending chain whose AEAD plaintext is exactly
/// `plaintext`, with no prefix added: what a faulty or hostile peer could
/// send.
fn raw(from: &mut DoubleRatchet, plaintext: &[u8], ad: &[u8]) -> (Header, Vec<u8>) {
    from.seal(plaintext, ad).unwrap()
}

/// The AEAD plaintext of a message `to` could read with an ordinary step,
/// prefix included, without changing `to`.
fn open_raw(to: &DoubleRatchet, h: &Header, c: &[u8]) -> Vec<u8> {
    let mut copy = to.staged_copy();
    copy.decrypt_inner(h, c, &AD, MAX_SKIP, false).expect("an ordinary message").to_vec()
}

fn seed_ek(r: &DoubleRatchet) -> [u8; PQ_PUBLIC_KEY_LEN] {
    let seed = ini(r).seed.as_ref().expect("an outstanding offer");
    *PqPrekeySecret::from_seed(zeroize::Zeroizing::new(**seed)).public_key().as_bytes()
}

fn offer_block(offer_id: u32, key_type: u8, ek: &[u8]) -> Vec<u8> {
    let mut b = vec![CTL_PQ_OFFER];
    b.extend_from_slice(&offer_id.to_be_bytes());
    b.push(key_type);
    b.extend_from_slice(ek);
    b
}

fn answer_block(offer_id: u32, ct: &[u8]) -> Vec<u8> {
    let mut b = vec![CTL_PQ_ANSWER];
    b.extend_from_slice(&offer_id.to_be_bytes());
    b.extend_from_slice(ct);
    b
}

/// A valid encapsulation key that belongs to no seed held here: every
/// 12-bit coefficient (0x4B4 or 0xB4B) is below q = 3329.
const SOME_EK: [u8; PQ_PUBLIC_KEY_LEN] = [0xB4; PQ_PUBLIC_KEY_LEN];

/// Alice offers at `now` and Bob reads it.
fn offer(a: &mut DoubleRatchet, b: &mut DoubleRatchet, now: u64) {
    let (h, c) = a.encrypt_offer(b"o", &AD, now).expect("an offer is due");
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"o");
}

/// Bob answers and Alice reads it.
fn answer(a: &mut DoubleRatchet, b: &mut DoubleRatchet) {
    let (h, c) = b.encrypt_answer(b"a", &AD).expect("an answer is owed");
    assert_eq!(&a.decrypt(&h, &c, &AD).unwrap()[..], b"a");
}

/// An offer, its answer and the turns after which both sides have switched.
fn full_rekey(a: &mut DoubleRatchet, b: &mut DoubleRatchet, now: u64) {
    offer(a, b, now);
    answer(a, b);
    send(a, b, b"1");
    send(b, a, b"2");
    send(a, b, b"3");
}

// ─── Known answers ──────────────────────────────────────────────────────────

/// `th` and the mixing root step against the independent Python
/// implementation (`tests/kat/pq_rekey_v3_kat.py`), byte for byte.
#[test]
fn known_answers_match_the_independent_implementation() {
    let (mut ths, mut mixes) = (0, 0);
    for line in include_str!("../../tests/kat/pq_rekey_v3_kat.tsv").lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "th" => {
                assert_eq!(f.len(), 6);
                let ad: [u8; 64] = unhex(f[1]).try_into().unwrap();
                let ek: [u8; PQ_PUBLIC_KEY_LEN] = unhex(f[3]).try_into().unwrap();
                let ct: [u8; PQ_CIPHERTEXT_LEN] = unhex(f[4]).try_into().unwrap();
                let th = transcript_hash(&ad, f[2].parse().unwrap(), &ek, &ct);
                assert_eq!(th.to_vec(), unhex(f[5]), "th case {ths}");
                ths += 1;
            }
            "mix" => {
                assert_eq!(f.len(), 8);
                let k = |s: &str| -> [u8; 32] { unhex(s).try_into().unwrap() };
                let (rk, ck) = kdf_rk_pq(&k(f[1]), &k(f[2]), &k(f[3]), f[4].parse().unwrap(), &k(f[5]));
                assert_eq!((*rk, *ck), (k(f[6]), k(f[7])), "mix case {mixes}");
                mixes += 1;
            }
            other => panic!("unknown line kind {other}"),
        }
    }
    assert_eq!((ths, mixes), (3, 3));
}

// ─── `th`, one test per field ───────────────────────────────────────────────

const TH_VERSION: usize = 29;
const TH_SUITE: usize = 30;
const TH_IK_A_TYPE: usize = 31;
const TH_IK_A: usize = 32;
const TH_IK_B_TYPE: usize = 64;
const TH_IK_B: usize = 65;
const TH_OFFER_ID: usize = 97;
const TH_KEY_TYPE: usize = 101;
const TH_EK: usize = 102;
const TH_CT: usize = 1670;
const TH_LEN: usize = 3238;

/// The hashed string of design section 5, written out here at its offsets,
/// independently of `transcript_hash`.
fn th_input(ad: &[u8; 64], offer_id: u32, ek: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut t = b"arcium/pq-rekey-transcript/v3".to_vec();
    t.extend_from_slice(&[0x03, 0x03, 0x01]);
    t.extend_from_slice(&ad[..32]);
    t.push(0x01);
    t.extend_from_slice(&ad[32..]);
    t.extend_from_slice(&offer_id.to_be_bytes());
    t.push(0x03);
    t.extend_from_slice(ek);
    t.extend_from_slice(ct);
    assert_eq!(t.len(), TH_LEN);
    t
}

const TH_CT_BYTES: [u8; PQ_CIPHERTEXT_LEN] = [0xC7; PQ_CIPHERTEXT_LEN];

fn th_base() -> [u8; 32] {
    transcript_hash(&AD, 9, &SOME_EK, &TH_CT_BYTES)
}

/// The root key a mixing step gives with `th`, all else fixed.
fn root_with(th: &[u8; 32]) -> [u8; 32] {
    *kdf_rk_pq(&[1; 32], &[2; 32], &[3; 32], 1, th).0
}

/// `th` is the hash of the designed string, and a change of the byte at
/// `at` gives another `th` and so another root key.
fn assert_th_field(at: usize, expected: &[u8]) {
    let mut t = th_input(&AD, 9, &SOME_EK, &TH_CT_BYTES);
    assert_eq!(&t[at..at + expected.len()], expected, "the field's place");
    assert_eq!(sha2::Sha256::digest(&t)[..], th_base(), "th is the hash of the designed string");
    t[at] ^= 1;
    let changed: [u8; 32] = sha2::Sha256::digest(&t).into();
    assert_ne!(changed, th_base());
    assert_ne!(root_with(&changed), root_with(&th_base()));
}

#[test]
fn th_field_label() {
    assert_th_field(0, b"arcium/pq-rekey-transcript/v3");
}

#[test]
fn th_field_version() {
    assert_th_field(TH_VERSION, &[0x03]);
}

#[test]
fn th_field_suite() {
    assert_th_field(TH_SUITE, &[0x03]);
}

#[test]
fn th_field_initiator_identity_key() {
    assert_th_field(TH_IK_A_TYPE, &[0x01]);
    assert_th_field(TH_IK_A, &[0xA1; 32]);
    let mut ad = AD;
    ad[0] ^= 1;
    assert_ne!(transcript_hash(&ad, 9, &SOME_EK, &TH_CT_BYTES), th_base());
}

#[test]
fn th_field_responder_identity_key() {
    assert_th_field(TH_IK_B_TYPE, &[0x01]);
    assert_th_field(TH_IK_B, &[0xB1; 32]);
    let mut ad = AD;
    ad[63] ^= 1;
    assert_ne!(transcript_hash(&ad, 9, &SOME_EK, &TH_CT_BYTES), th_base());
    // The initiator's key comes first: the two swapped give another `th`.
    let mut swapped = [0u8; 64];
    swapped[..32].copy_from_slice(&AD[32..]);
    swapped[32..].copy_from_slice(&AD[..32]);
    assert_ne!(transcript_hash(&swapped, 9, &SOME_EK, &TH_CT_BYTES), th_base());
}

#[test]
fn th_field_offer_id() {
    assert_th_field(TH_OFFER_ID, &[0, 0, 0, 9]);
    assert_ne!(transcript_hash(&AD, 10, &SOME_EK, &TH_CT_BYTES), th_base());
}

#[test]
fn th_field_key_type() {
    assert_th_field(TH_KEY_TYPE, &[0x03]);
}

#[test]
fn th_field_encapsulation_key() {
    assert_th_field(TH_EK, &SOME_EK);
    assert_th_field(TH_EK + PQ_PUBLIC_KEY_LEN - 1, &[0xB4]);
    let mut ek = SOME_EK;
    ek[700] ^= 1;
    assert_ne!(transcript_hash(&AD, 9, &ek, &TH_CT_BYTES), th_base());
}

#[test]
fn th_field_ciphertext() {
    assert_th_field(TH_CT, &TH_CT_BYTES);
    assert_th_field(TH_LEN - 1, &[0xC7]);
    let mut ct = TH_CT_BYTES;
    ct[700] ^= 1;
    assert_ne!(transcript_hash(&AD, 9, &SOME_EK, &ct), th_base());
}

/// The mixing step's `info` holds `pq_epoch` and `th`, and its input `SS`:
/// each changes the root key and the chain key. The label and the layout
/// are pinned by the known answers.
#[test]
fn the_mixing_step_depends_on_ss_epoch_and_th() {
    let base = kdf_rk_pq(&[1; 32], &[2; 32], &[3; 32], 1, &[4; 32]);
    let other = [
        kdf_rk_pq(&[9; 32], &[2; 32], &[3; 32], 1, &[4; 32]),
        kdf_rk_pq(&[1; 32], &[9; 32], &[3; 32], 1, &[4; 32]),
        kdf_rk_pq(&[1; 32], &[2; 32], &[9; 32], 1, &[4; 32]),
        kdf_rk_pq(&[1; 32], &[2; 32], &[3; 32], 2, &[4; 32]),
        kdf_rk_pq(&[1; 32], &[2; 32], &[3; 32], 1, &[9; 32]),
    ];
    for (i, o) in other.iter().enumerate() {
        assert_ne!(*o.0, *base.0, "root key, input {i}");
        assert_ne!(*o.1, *base.1, "chain key, input {i}");
    }
    // It is not the ordinary step on the same root key and DH output.
    assert_ne!(*kdf_rk(&[1; 32], &[2; 32]).0, *base.0);
}

// ─── The control prefix ─────────────────────────────────────────────────────

/// The three control types are none of the payload type bytes of either
/// payload layout (1 to 4 and 5 to 9: 9 is the carrier's, REKEY), and the
/// bodies have the designed lengths.
#[test]
fn control_types_and_lengths_are_as_designed() {
    assert_eq!((CTL_NONE, CTL_PQ_OFFER, CTL_PQ_ANSWER), (0x00, 0x11, 0x12));
    for ctl in [CTL_NONE, CTL_PQ_OFFER, CTL_PQ_ANSWER] {
        assert!(!(1..=9).contains(&ctl));
    }
    assert_eq!((PQ_OFFER_BODY_LEN, PQ_ANSWER_BODY_LEN), (1573, 1572));
    assert_eq!((REKEY_AFTER_MESSAGES, REKEY_AFTER_SECS, REOFFER_AFTER_SECS), (50, 604_800, 86_400));
    assert_eq!(REKEY_OVERDUE_OFFERS, 3);
}

/// A ratchet says which side of its session it is: the one made by
/// `init_alice_v3` the initiator, the one made by `init_bob_v3` the
/// responder, before and after messages.
#[test]
fn a_ratchet_names_its_role() {
    let (a, b) = pair();
    assert_eq!(a.rekey_role(), Some(RekeyRole::Initiator));
    assert_eq!(b.rekey_role(), Some(RekeyRole::Responder));
    let (a, b) = established();
    assert_eq!(a.rekey_role(), Some(RekeyRole::Initiator));
    assert_eq!(b.rekey_role(), Some(RekeyRole::Responder));
    // The role is the record's too.
    let restored = |r: &DoubleRatchet| DoubleRatchet::from_checkpoint_v3(&r.to_checkpoint_v3().unwrap()).unwrap();
    assert_eq!(restored(&a).rekey_role(), Some(RekeyRole::Initiator));
    assert_eq!(restored(&b).rekey_role(), Some(RekeyRole::Responder));
}

#[test]
fn encrypt_writes_the_none_prefix_inside_the_aead() {
    let (mut a, mut b) = established();
    let (h, c) = a.encrypt(b"text", &AD).unwrap();
    assert_eq!(c.len(), NONCE_SIZE + 1 + 4 + 16);
    assert_eq!(open_raw(&b, &h, &c), [&[CTL_NONE][..], b"text"].concat());
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"text");
}

#[test]
fn an_offer_is_laid_out_as_designed() {
    let (mut a, b) = established();
    let (h, c) = a.encrypt_offer(b"pay", &AD, T0 + WEEK).unwrap();
    let pt = open_raw(&b, &h, &c);
    assert_eq!(pt.len(), 1 + 1573 + 3);
    assert_eq!(pt[0], 0x11);
    assert_eq!(&pt[1..5], &[0, 0, 0, 1]);
    assert_eq!(pt[5], 0x03);
    assert_eq!(&pt[6..1574], &seed_ek(&a));
    assert_eq!(&pt[1574..], b"pay");
}

#[test]
fn an_answer_is_laid_out_as_designed() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    let (h, c) = b.encrypt_answer(b"pay", &AD).unwrap();
    let pt = open_raw(&a, &h, &c);
    assert_eq!(pt.len(), 1 + 1572 + 3);
    assert_eq!(pt[0], 0x12);
    assert_eq!(&pt[1..5], &[0, 0, 0, 1]);
    assert_eq!(&pt[1573..], b"pay");
    // The ciphertext decapsulates, with the offer's seed, to Bob's secret.
    let seed = ini(&a).seed.as_ref().unwrap();
    let ct: [u8; PQ_CIPHERTEXT_LEN] = pt[5..1573].try_into().unwrap();
    let ss = PqPrekeySecret::from_seed(zeroize::Zeroizing::new(**seed)).decapsulate_with_public_key(&ct).0;
    assert_eq!(*ss, *rekey_of(&b).pending.as_ref().unwrap().ss);
}

// ─── Offer, answer, switch ──────────────────────────────────────────────────

/// The whole rekey, step by step: both sides end with the same secret mixed
/// into the same root step, `pq_epoch` 1, and the next messages decrypt.
#[test]
fn offer_answer_and_switch_give_both_sides_one_root_key() {
    let (mut a, mut b) = established();
    let t1 = T0 + WEEK;
    assert!(a.offer_due(t1));

    let (h, c) = a.encrypt_offer(b"o", &AD, t1).unwrap();
    assert!(a.offer_outstanding() && !a.pending_secret_held() && !a.offer_due(t1));
    assert_eq!((ini(&a).last_offer_id, ini(&a).last_offer_time), (1, t1));
    let ek = seed_ek(&a);
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"o");
    assert!(b.answer_owed() && !b.pending_secret_held());
    let (owed_id, owed_ek) = res(&b).owed.as_ref().unwrap();
    assert_eq!((*owed_id, owed_ek.as_bytes()), (1, &ek));

    let (h, c) = b.encrypt_answer(b"a", &AD).unwrap();
    assert!(b.pending_secret_held() && !b.answer_owed());
    assert_eq!(res(&b).last_answered, 1);
    let ct: [u8; PQ_CIPHERTEXT_LEN] = open_raw(&a, &h, &c)[5..1573].try_into().unwrap();
    assert_eq!(&a.decrypt(&h, &c, &AD).unwrap()[..], b"a");
    assert!(a.pending_secret_held() && !a.offer_outstanding() && !a.offer_due(t1 + WEEK));

    // The same secret and the same transcript on both sides, each from its
    // own values.
    let (pa, pb) = (rekey_of(&a).pending.clone().unwrap(), rekey_of(&b).pending.clone().unwrap());
    assert_eq!((pa.offer_id, *pa.ss, pa.th), (1, *pb.ss, pb.th));
    assert_eq!(pa.th, transcript_hash(&AD, 1, &ek, &ct));
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(0), Some(0)));

    // Alice's chain of this moment began before she held the secret: Bob's
    // first attempt fails, the second succeeds, the secret stays (rule C).
    send(&mut a, &mut b, b"1");
    assert!(b.pending_secret_held() && a.pending_secret_held());
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(0), Some(0)));

    // Alice's next DH ratchet step begins with the secret held: she mixes.
    send(&mut b, &mut a, b"2");
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(0)));
    assert!(!a.pending_secret_held() && b.pending_secret_held());
    assert_eq!(ini(&a).since_switch, 1);
    let alice_root = *a.rk;

    // Bob reads her mixed chain with the mixing step.
    let (h, c) = a.encrypt(b"3", &AD).unwrap();
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"3");
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
    assert!(!b.pending_secret_held());
    // Bob's root key is one ordinary step past Alice's, as after every
    // message: his receiving step gave the root key her mixing step gave.
    let dh_out = b.dhs.diffie_hellman(&PublicKey::from(h.dh));
    assert_eq!(*b.rk, *kdf_rk(&alice_root, dh_out.as_bytes()).0);

    send(&mut b, &mut a, b"4");
    send(&mut a, &mut b, b"5");
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
}

#[test]
fn a_second_rekey_gives_epoch_two() {
    let (mut a, mut b) = established();
    full_rekey(&mut a, &mut b, T0 + WEEK);
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
    assert!(!a.offer_due(T0 + WEEK + WEEK - 1));
    full_rekey(&mut a, &mut b, T0 + 2 * WEEK);
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(2), Some(2)));
    assert_eq!((ini(&a).last_offer_id, res(&b).last_answered), (2, 2));
    send(&mut b, &mut a, b"after");
    send(&mut a, &mut b, b"after");
}

/// Which chain each side makes by the mixing step, recomputed here from the
/// keys of the moment: the initiator's new sending chain, the responder's
/// new receiving chain, and every other chain by the ordinary step.
#[test]
fn the_initiator_mixes_its_sending_chain_and_the_responder_its_receiving_chain() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    answer(&mut a, &mut b);
    send(&mut a, &mut b, b"1");
    let pending = rekey_of(&a).pending.clone().unwrap();

    // Alice's switch.
    let (root, old_dhs) = (*a.rk, a.dhs.clone());
    let (h, c) = b.encrypt(b"2", &AD).unwrap();
    a.decrypt(&h, &c, &AD).unwrap();
    let bob_pk = PublicKey::from(h.dh);
    let (root, ckr) = kdf_rk(&root, old_dhs.diffie_hellman(&bob_pk).as_bytes());
    let (root, cks) = kdf_rk_pq(&root, a.dhs.diffie_hellman(&bob_pk).as_bytes(), &pending.ss, 1, &pending.th);
    assert_eq!(*a.rk, *root);
    assert_eq!(**a.cks.as_ref().unwrap(), *cks);
    assert_eq!(**a.ckr.as_ref().unwrap(), *kdf_ck(&ckr).0, "her receiving chain is ordinary");

    // Bob's switch.
    let (root, old_dhs) = (*b.rk, b.dhs.clone());
    let (h, c) = a.encrypt(b"3", &AD).unwrap();
    b.decrypt(&h, &c, &AD).unwrap();
    let alice_pk = PublicKey::from(h.dh);
    let (root, ckr) = kdf_rk_pq(&root, old_dhs.diffie_hellman(&alice_pk).as_bytes(), &pending.ss, 1, &pending.th);
    let (root, cks) = kdf_rk(&root, b.dhs.diffie_hellman(&alice_pk).as_bytes());
    assert_eq!(*b.rk, *root);
    assert_eq!(**b.ckr.as_ref().unwrap(), *kdf_ck(&ckr).0);
    assert_eq!(**b.cks.as_ref().unwrap(), *cks, "his sending chain is ordinary");
}

/// A theft before an offer: with the whole stolen state and every X25519
/// secret of the conversation (what a quantum adversary computes from the
/// public keys), the ordinary steps give the keys of every message up to
/// the switch and of none after it. The same computation with `SS` opens
/// the message, so `SS` is all that was missing.
#[test]
fn a_theft_before_the_offer_does_not_open_messages_after_the_switch() {
    let (mut a, mut b) = established();
    // The theft: Alice's whole state (Bob's holds nothing more that helps:
    // no seed and no pending secret exist yet).
    let stolen_root = *a.rk;
    let a1 = a.dhs.clone();

    offer(&mut a, &mut b, T0 + WEEK);
    let (h_ans, c_ans) = b.encrypt_answer(b"a", &AD).unwrap();
    a.decrypt(&h_ans, &c_ans, &AD).unwrap();
    let a2 = a.dhs.clone();
    let pending = rekey_of(&a).pending.clone().unwrap();
    let (h1, c1) = a.encrypt(b"before the switch", &AD).unwrap();
    b.decrypt(&h1, &c1, &AD).unwrap();
    let (h2, c2) = b.encrypt(b"2", &AD).unwrap();
    a.decrypt(&h2, &c2, &AD).unwrap();
    let a3 = a.dhs.clone();
    let (h3, c3) = a.encrypt(b"after the switch", &AD).unwrap();

    // The adversary follows Alice's root steps with ordinary steps.
    let (b2, b3) = (PublicKey::from(h_ans.dh), PublicKey::from(h2.dh));
    let (root, _) = kdf_rk(&stolen_root, a1.diffie_hellman(&b2).as_bytes());
    let (root, cks) = kdf_rk(&root, a2.diffie_hellman(&b2).as_bytes());
    let mk = kdf_ck(&cks).1;
    assert_eq!(
        &aead_decrypt(&mk, &c1, &concat_ad(&AD, &h1.to_bytes())).expect("readable before the switch")[1..],
        b"before the switch"
    );
    let (root, _) = kdf_rk(&root, a2.diffie_hellman(&b3).as_bytes());
    let dh_out = a3.diffie_hellman(&b3);
    let full_ad = concat_ad(&AD, &h3.to_bytes());
    let mk = kdf_ck(&kdf_rk(&root, dh_out.as_bytes()).1).1;
    assert!(aead_decrypt(&mk, &c3, &full_ad).is_err(), "not readable after the switch");
    // With the KEM secret the same computation reads it.
    let mk = kdf_ck(&kdf_rk_pq(&root, dh_out.as_bytes(), &pending.ss, 1, &pending.th).1).1;
    assert_eq!(&aead_decrypt(&mk, &c3, &full_ad).unwrap()[1..], b"after the switch");
    // And Bob reads it.
    assert_eq!(&b.decrypt(&h3, &c3, &AD).unwrap()[..], b"after the switch");
}

/// Each side builds `th` from its own values. A responder that answered to
/// another key than the one the initiator offered holds another secret and
/// another `th`: the initiator switches with its own, and the responder can
/// follow with neither step.
#[test]
fn an_answer_to_another_key_gives_no_switch_the_responder_can_follow() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    let own_ek = seed_ek(&a);
    let other = PqPrekeySecret::generate().public_key();
    *res_mut(&mut b).owed.as_mut().unwrap().1 = other.clone();

    let (h, c) = b.encrypt_answer(b"a", &AD).unwrap();
    let ct: [u8; PQ_CIPHERTEXT_LEN] = open_raw(&a, &h, &c)[5..1573].try_into().unwrap();
    a.decrypt(&h, &c, &AD).unwrap();
    let (pa, pb) = (rekey_of(&a).pending.clone().unwrap(), rekey_of(&b).pending.clone().unwrap());
    assert_eq!(pa.th, transcript_hash(&AD, 1, &own_ek, &ct), "the initiator's own key");
    assert_eq!(pb.th, transcript_hash(&AD, 1, other.as_bytes(), &ct), "the key the responder stored");
    assert_ne!(*pa.ss, *pb.ss);

    send(&mut a, &mut b, b"1");
    send(&mut b, &mut a, b"2");
    assert_eq!(a.pq_epoch(), Some(1));
    let before = state(&b);
    let (h, c) = a.encrypt(b"3", &AD).unwrap();
    assert!(b.decrypt(&h, &c, &AD).is_err());
    assert_eq!(state(&b), before);
}

// ─── Section 9: loss, reordering, replay, forgery ───────────────────────────

/// A carrier that arrives after later messages is applied from its stored
/// skipped key, an offer and an answer alike.
#[test]
fn a_late_carrier_is_applied_from_a_stored_key() {
    let (mut a, mut b) = established();
    let (ho, co) = a.encrypt_offer(b"o", &AD, T0 + WEEK).unwrap();
    send(&mut a, &mut b, b"later");
    assert!(!b.answer_owed());
    assert_eq!(&b.decrypt(&ho, &co, &AD).unwrap()[..], b"o");
    assert!(b.answer_owed());

    let (ha, ca) = b.encrypt_answer(b"a", &AD).unwrap();
    send(&mut b, &mut a, b"later");
    assert!(!a.pending_secret_held());
    assert_eq!(&a.decrypt(&ha, &ca, &AD).unwrap()[..], b"a");
    assert!(a.pending_secret_held());

    send(&mut a, &mut b, b"1");
    send(&mut b, &mut a, b"2");
    send(&mut a, &mut b, b"3");
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
}

/// A lost offer is made again after 24 hours with the next id, which
/// replaces the outstanding seed; the rekey completes with the new one.
#[test]
fn a_lost_offer_is_made_again_and_replaces_the_seed() {
    let (mut a, mut b) = established();
    let t1 = T0 + WEEK;
    let _lost = a.encrypt_offer(b"o", &AD, t1).unwrap();
    let first_seed = **ini(&a).seed.as_ref().unwrap();
    assert!(!a.offer_due(t1 + DAY - 1));
    assert!(a.offer_due(t1 + DAY));
    offer(&mut a, &mut b, t1 + DAY);
    assert_eq!((ini(&a).last_offer_id, ini(&a).last_offer_time), (2, t1 + DAY));
    assert_ne!(**ini(&a).seed.as_ref().unwrap(), first_seed);
    assert_eq!(res(&b).owed.as_ref().unwrap().0, 2);
    answer(&mut a, &mut b);
    send(&mut a, &mut b, b"1");
    send(&mut b, &mut a, b"2");
    send(&mut a, &mut b, b"3");
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
}

/// A carrier that arrives twice: its key was used, the second fails and
/// changes nothing.
#[test]
fn a_repeated_carrier_changes_nothing() {
    let (mut a, mut b) = established();
    let (h, c) = a.encrypt_offer(b"o", &AD, T0 + WEEK).unwrap();
    b.decrypt(&h, &c, &AD).unwrap();
    let before = state(&b);
    assert!(b.decrypt(&h, &c, &AD).is_err());
    assert_eq!(state(&b), before);

    let (h, c) = b.encrypt_answer(b"a", &AD).unwrap();
    a.decrypt(&h, &c, &AD).unwrap();
    let before = state(&a);
    assert!(a.decrypt(&h, &c, &AD).is_err());
    assert_eq!(state(&a), before);
}

/// Rule B: an older offer that arrives after a newer one is owed, or after
/// a newer one was answered, is ignored.
#[test]
fn an_older_offer_is_ignored() {
    let (mut a, mut b) = established();
    let t1 = T0 + WEEK;
    let (h1, c1) = a.encrypt_offer(b"o1", &AD, t1).unwrap();
    let (h2, c2) = a.encrypt_offer(b"o2", &AD, t1 + DAY).unwrap();
    let (h3, c3) = a.encrypt_offer(b"o3", &AD, t1 + 2 * DAY).unwrap();
    assert_eq!(&b.decrypt(&h2, &c2, &AD).unwrap()[..], b"o2");
    let owed = res(&b).owed.as_ref().unwrap().1.as_bytes().to_vec();
    // Older than the owed one: ignored, its payload still returned.
    assert_eq!(&b.decrypt(&h1, &c1, &AD).unwrap()[..], b"o1");
    assert_eq!(res(&b).owed.as_ref().unwrap().0, 2);
    assert_eq!(res(&b).owed.as_ref().unwrap().1.as_bytes().to_vec(), owed);
    // The same id again (a hostile peer's repeat with another key): ignored.
    let (h, c) = raw(&mut a, &[&offer_block(2, 0x03, &SOME_EK)[..], b"x"].concat(), &AD);
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"x");
    assert_eq!(res(&b).owed.as_ref().unwrap().1.as_bytes().to_vec(), owed);

    // Answered: an offer with that id or a lower one is no longer stored.
    let _answer = b.encrypt_answer(b"a", &AD).unwrap();
    assert_eq!(res(&b).last_answered, 2);
    for id in [1, 2] {
        let (h, c) = raw(&mut a, &[&offer_block(id, 0x03, &SOME_EK)[..], b"x"].concat(), &AD);
        assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"x");
        assert!(!b.answer_owed(), "offer {id}");
    }
    // A newer one is.
    assert_eq!(&b.decrypt(&h3, &c3, &AD).unwrap()[..], b"o3");
    assert_eq!(res(&b).owed.as_ref().unwrap().0, 3);
    assert!(b.pending_secret_held(), "the secret of the answered offer stays");
}

/// An answer to an offer that was replaced is ignored; the answer to the
/// outstanding one is accepted, and both sides then hold its secret.
#[test]
fn an_answer_to_a_replaced_offer_is_ignored() {
    let (mut a, mut b) = established();
    let t1 = T0 + WEEK;
    offer(&mut a, &mut b, t1);
    let (h1, c1) = b.encrypt_answer(b"a1", &AD).unwrap();
    offer(&mut a, &mut b, t1 + DAY);
    let seed = **ini(&a).seed.as_ref().unwrap();

    assert_eq!(&a.decrypt(&h1, &c1, &AD).unwrap()[..], b"a1");
    assert!(!a.pending_secret_held() && a.offer_outstanding());
    assert_eq!(**ini(&a).seed.as_ref().unwrap(), seed);
    assert_eq!(ini(&a).offers_unanswered, 2);

    answer(&mut a, &mut b);
    let (pa, pb) = (rekey_of(&a).pending.clone().unwrap(), rekey_of(&b).pending.clone().unwrap());
    assert_eq!((pa.offer_id, *pa.ss, pa.th), (2, *pb.ss, pb.th));
    send(&mut a, &mut b, b"1");
    send(&mut b, &mut a, b"2");
    send(&mut a, &mut b, b"3");
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
}

/// An answer with the outstanding id that arrives while a secret is already
/// held (a repeat by a faulty peer) is ignored: the first secret stays.
#[test]
fn an_answer_while_a_secret_is_held_is_ignored() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    answer(&mut a, &mut b);
    let held = *rekey_of(&a).pending.as_ref().unwrap().ss;
    let (h, c) = raw(&mut b, &[&answer_block(1, &[0x5A; PQ_CIPHERTEXT_LEN])[..], b"x"].concat(), &AD);
    assert_eq!(&a.decrypt(&h, &c, &AD).unwrap()[..], b"x");
    assert_eq!(*rekey_of(&a).pending.as_ref().unwrap().ss, held);
}

/// Rule B: a newer offer that arrives while an older one is still owed
/// replaces it, with its id and with its key, and the answer then goes to
/// the newer key (`apply_offer`).
#[test]
fn a_newer_offer_replaces_the_owed_one_with_its_id_and_key() {
    let (mut a, mut b) = established();
    let t1 = T0 + WEEK;
    offer(&mut a, &mut b, t1);
    let first = seed_ek(&a);
    let (id, ek) = res(&b).owed.as_ref().unwrap();
    assert_eq!((*id, ek.as_bytes()), (1, &first));

    offer(&mut a, &mut b, t1 + DAY);
    let second = seed_ek(&a);
    assert_ne!(first, second);
    let (id, ek) = res(&b).owed.as_ref().unwrap();
    assert_eq!((*id, ek.as_bytes()), (2, &second), "the owed offer is the newer one, id and key");

    answer(&mut a, &mut b);
    let (pa, pb) = (rekey_of(&a).pending.clone().unwrap(), rekey_of(&b).pending.clone().unwrap());
    assert_eq!((pa.offer_id, *pa.ss, pa.th), (2, *pb.ss, pb.th), "answered to the newer key");
}

/// An answer while a secret is held is ignored by the check of the held
/// secret itself, not only because no seed is left. A seed beside a pending
/// secret is a state no call makes (no offer is due while a secret is held,
/// and accepting an answer drops the seed) and the record refuses
/// (`rule_a_seed_and_a_pending_secret_are_never_both_present`); it is set
/// here by hand, with the outstanding id and a genuine answer to it, so
/// that the check of the held secret is the only one that stops the answer.
/// `an_answer_while_a_secret_is_held_is_ignored` passes on the missing seed
/// alone.
#[test]
fn an_answer_while_a_secret_is_held_is_ignored_even_beside_a_seed() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    answer(&mut a, &mut b);
    let held = rekey_of(&a).pending.clone().unwrap();
    let seed = [0x5Cu8; PQ_SEED_LEN];
    ini_mut(&mut a).seed = Some(Zeroizing::new(seed));
    let unanswered = ini(&a).offers_unanswered;
    let (ct, _) = PqPrekeySecret::from_seed(zeroize::Zeroizing::new(seed)).public_key().encapsulate();

    let (h, c) = raw(&mut b, &[&answer_block(ini(&a).last_offer_id, &ct)[..], b"x"].concat(), &AD);
    assert_eq!(&a.decrypt(&h, &c, &AD).unwrap()[..], b"x");
    let now = rekey_of(&a).pending.as_ref().unwrap();
    assert_eq!((now.offer_id, *now.ss, now.th), (held.offer_id, *held.ss, held.th), "the held secret stays");
    assert_eq!(ini(&a).seed.as_ref().map(|s| **s), Some(seed), "the seed is not used");
    assert_eq!(ini(&a).offers_unanswered, unanswered);
}

/// The responder's order of attempts (rule C, `decrypt_reaching_v3`): the
/// mixing step first, the ordinary step second. A message opens under at
/// most one of them, so the result is the same in either order; the order
/// shows in the 64-byte blocks the root steps drop, the mixing step's input
/// block `dh_out ‖ SS` and the ordinary step's output block.
#[test]
fn the_responder_tries_the_mixing_step_before_the_ordinary_one() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    answer(&mut a, &mut b);
    // The two blocks `r` would drop for a new chain with header `h`.
    let blocks = |r: &DoubleRatchet, h: &Header| {
        let dh_out = r.dhs.diffie_hellman(&PublicKey::from(h.dh));
        let ss = rekey_of(r).pending.as_ref().expect("a pending secret").ss.clone();
        let (rk, ck) = kdf_rk(&r.rk, dh_out.as_bytes());
        let (mut mixing_in, mut ordinary_out) = ([0u8; 64], [0u8; 64]);
        mixing_in[..32].copy_from_slice(dh_out.as_bytes());
        mixing_in[32..].copy_from_slice(&ss[..]);
        ordinary_out[..32].copy_from_slice(&rk[..]);
        ordinary_out[32..].copy_from_slice(&ck[..]);
        (mixing_in, ordinary_out)
    };

    // Alice's chain that began before she held the secret: the mixing
    // attempt fails first, then the ordinary one succeeds.
    let (h, c) = a.encrypt(b"1", &AD).unwrap();
    let (mixing_in, ordinary_out) = blocks(&b, &h);
    start_block_log();
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"1");
    let log = take_block_log();
    let at = |block: [u8; 64]| log.iter().position(|x| *x == block);
    match (at(mixing_in), at(ordinary_out)) {
        (Some(m), Some(o)) => assert!(m < o, "the mixing step first"),
        other => panic!("expected both steps on this message; (mixing, ordinary) positions: {other:?}"),
    }
    assert_eq!(b.pq_epoch(), Some(0));

    // Alice's mixed chain: the mixing attempt succeeds and the ordinary
    // step is not tried.
    send(&mut b, &mut a, b"2");
    let (h, c) = a.encrypt(b"3", &AD).unwrap();
    let (mixing_in, ordinary_out) = blocks(&b, &h);
    start_block_log();
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"3");
    let log = take_block_log();
    assert!(log.contains(&mixing_in), "the mixing step runs");
    assert!(!log.contains(&ordinary_out), "the ordinary step is not tried");
    assert_eq!(b.pq_epoch(), Some(1));
}

fn forged_new_chain() -> Header {
    Header { dh: *PublicKey::from(&StaticSecret::random_from_rng(&mut os_rng())).as_bytes(), pn: 0, n: 0 }
}

/// A failed decrypt, forged or not, leaves every rekey field as it was: on
/// a responder that holds a secret (both attempts run and are put back),
/// on an initiator that holds one (its mixing step is put back), and with a
/// seed or an owed offer held.
#[test]
fn a_failed_decrypt_leaves_the_rekey_state_as_it_was() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    let check = |r: &mut DoubleRatchet, genuine: &(Header, Vec<u8>), what: &str| {
        let before = state(r);
        let live = live_keys();
        // A new ratchet key: a DH ratchet step runs before the AEAD fails.
        assert!(r.decrypt(&forged_new_chain(), &[0u8; NONCE_SIZE + 16], &AD).is_err(), "{what}");
        assert!(r.decrypt_far(&forged_new_chain(), &[0u8; NONCE_SIZE + 16], &AD).is_err(), "{what}");
        // A genuine header with a changed body, and with a changed position.
        let (h, c) = genuine;
        let mut body = c.clone();
        *body.last_mut().unwrap() ^= 1;
        assert!(r.decrypt(h, &body, &AD).is_err(), "{what}");
        assert!(r.decrypt(&Header { n: h.n + 1, ..*h }, c, &AD).is_err(), "{what}");
        assert_eq!(state(r), before, "{what}");
        assert_eq!(live_keys(), live, "{what}: a key container was left behind");
    };
    // A seed on Alice, an owed offer on Bob.
    let to_b = a.encrypt(b"g", &AD).unwrap();
    let to_a = b.encrypt(b"g", &AD).unwrap();
    check(&mut a, &to_a, "initiator with a seed");
    check(&mut b, &to_b, "responder that owes an answer");
    b.decrypt(&to_b.0, &to_b.1, &AD).unwrap();
    a.decrypt(&to_a.0, &to_a.1, &AD).unwrap();

    answer(&mut a, &mut b);
    let to_b = a.encrypt(b"g", &AD).unwrap();
    let to_a = b.encrypt(b"g", &AD).unwrap();
    assert!(a.pending_secret_held() && b.pending_secret_held());
    check(&mut a, &to_a, "initiator with a pending secret");
    check(&mut b, &to_b, "responder with a pending secret");
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(0), Some(0)));
}

/// A message far ahead in the initiator's mixed chain is read by
/// `decrypt_far` while the secret is pending, with the mixing step.
#[test]
fn a_far_message_of_the_mixed_chain_is_read_with_the_mixing_step() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    answer(&mut a, &mut b);
    send(&mut a, &mut b, b"1");
    send(&mut b, &mut a, b"2");
    let mut last = a.encrypt(b"0", &AD).unwrap();
    for _ in 0..MAX_SKIP + 1 {
        last = a.encrypt(b"far", &AD).unwrap();
    }
    let before = state(&b);
    assert!(matches!(b.decrypt(&last.0, &last.1, &AD), Err(RatchetError::SkipLimit)));
    assert_eq!(state(&b), before);
    assert_eq!(&b.decrypt_far(&last.0, &last.1, &AD).unwrap()[..], b"far");
    assert_eq!(b.pq_epoch(), Some(1));
    send(&mut b, &mut a, b"3");
}

// ─── Malformed and not-applicable control blocks ────────────────────────────

/// What a receiver does with a plaintext `pt` of the peer's making: the
/// message is accepted (its key is used, so a repeat fails), nothing of its
/// block is applied, and the payload it returns is the result.
fn receive_raw(from: &mut DoubleRatchet, to: &mut DoubleRatchet, pt: &[u8]) -> Vec<u8> {
    let (pending, outstanding, owed) =
        (to.pending_secret_held(), to.offer_outstanding(), to.answer_owed());
    let (h, c) = raw(from, pt, &AD);
    let payload = to.decrypt(&h, &c, &AD).expect("authenticated, so accepted").to_vec();
    assert!(to.decrypt(&h, &c, &AD).is_err(), "its key is used and the state advances");
    assert_eq!(
        (to.pending_secret_held(), to.offer_outstanding(), to.answer_owed()),
        (pending, outstanding, owed),
        "nothing of the block is applied"
    );
    payload
}

#[test]
fn malformed_an_empty_plaintext_gives_an_empty_payload() {
    let (mut a, mut b) = established();
    assert!(receive_raw(&mut a, &mut b, &[]).is_empty());
    assert!(receive_raw(&mut b, &mut a, &[]).is_empty());
}

/// Every first byte but the three control types, the payload type bytes 1
/// to 8 among them: a payload type byte is never taken for a control type.
#[test]
fn malformed_an_unknown_control_type_gives_an_empty_payload() {
    let (mut a, mut b) = established();
    for ctl in (0u8..=255).filter(|c| ![CTL_NONE, CTL_PQ_OFFER, CTL_PQ_ANSWER].contains(c)) {
        let pt = [&[ctl][..], &[0x77; 1600]].concat();
        assert!(receive_raw(&mut a, &mut b, &pt).is_empty(), "type {ctl:#04x}");
    }
    send(&mut a, &mut b, b"still in step");
}

#[test]
fn malformed_a_short_offer_gives_an_empty_payload() {
    let (mut a, mut b) = established();
    let block = offer_block(1, 0x03, &SOME_EK);
    assert!(receive_raw(&mut a, &mut b, &block[..block.len() - 1]).is_empty());
    assert!(receive_raw(&mut a, &mut b, &block[..1]).is_empty());
    // Exactly the body, no payload: well-formed, applied, empty payload.
    let (h, c) = raw(&mut a, &block, &AD);
    assert!(b.decrypt(&h, &c, &AD).unwrap().is_empty());
    assert!(b.answer_owed());
}

#[test]
fn malformed_a_short_answer_gives_an_empty_payload() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    let block = answer_block(1, &[0x5A; PQ_CIPHERTEXT_LEN]);
    assert!(receive_raw(&mut b, &mut a, &block[..block.len() - 1]).is_empty());
    assert!(receive_raw(&mut b, &mut a, &block[..1]).is_empty());
    assert!(a.offer_outstanding() && !a.pending_secret_held());
}

#[test]
fn not_applicable_an_offer_received_by_the_initiator_is_ignored() {
    let (mut a, mut b) = established();
    let count = ini(&a).since_switch;
    let pt = [&offer_block(1, 0x03, &SOME_EK)[..], b"pay"].concat();
    assert_eq!(receive_raw(&mut b, &mut a, &pt), b"pay");
    // It counts as a message of the peer, as any accepted message does.
    assert_eq!(ini(&a).since_switch, count + 1);
    assert_eq!((a.pq_epoch(), ini(&a).last_offer_id), (Some(0), 0));
}

#[test]
fn not_applicable_an_answer_received_by_the_responder_is_ignored() {
    let (mut a, mut b) = established();
    let pt = [&answer_block(1, &[0x5A; PQ_CIPHERTEXT_LEN])[..], b"pay"].concat();
    assert_eq!(receive_raw(&mut a, &mut b, &pt), b"pay");
    assert_eq!((b.pq_epoch(), res(&b).last_answered), (Some(0), 0));
}

#[test]
fn not_applicable_an_offer_with_another_key_type_is_ignored() {
    let (mut a, mut b) = established();
    for key_type in [0x00, 0x01, 0x02, 0x04, 0xFF] {
        let pt = [&offer_block(1, key_type, &SOME_EK)[..], b"pay"].concat();
        assert_eq!(receive_raw(&mut a, &mut b, &pt), b"pay", "key type {key_type:#04x}");
    }
    // The same block with the designed type is stored.
    let (h, c) = raw(&mut a, &[&offer_block(1, KEY_TYPE_ML_KEM_1024, &SOME_EK)[..], b"pay"].concat(), &AD);
    assert_eq!(&b.decrypt(&h, &c, &AD).unwrap()[..], b"pay");
    assert!(b.answer_owed());
}

/// A key that fails the check of FIPS 203, section 7.2 (a coefficient not
/// below q) is not stored.
#[test]
fn not_applicable_an_offer_with_an_unchecked_key_is_ignored() {
    let (mut a, mut b) = established();
    let pt = [&offer_block(1, 0x03, &[0xFF; PQ_PUBLIC_KEY_LEN])[..], b"pay"].concat();
    assert_eq!(receive_raw(&mut a, &mut b, &pt), b"pay");
    let mut one_bad = SOME_EK;
    (one_bad[0], one_bad[1]) = (0xFF, 0xFF);
    let pt = [&offer_block(1, 0x03, &one_bad)[..], b"pay"].concat();
    assert_eq!(receive_raw(&mut a, &mut b, &pt), b"pay");
}

#[test]
fn not_applicable_an_offer_with_id_zero_is_ignored() {
    let (mut a, mut b) = established();
    let pt = [&offer_block(0, 0x03, &SOME_EK)[..], b"pay"].concat();
    assert_eq!(receive_raw(&mut a, &mut b, &pt), b"pay");
}

#[test]
fn not_applicable_an_answer_with_another_id_is_ignored() {
    let (mut a, mut b) = established();
    // No offer was made at all.
    let pt = [&answer_block(0, &[0x5A; PQ_CIPHERTEXT_LEN])[..], b"pay"].concat();
    assert_eq!(receive_raw(&mut b, &mut a, &pt), b"pay");
    offer(&mut a, &mut b, T0 + WEEK);
    for id in [0, 2, u32::MAX] {
        let pt = [&answer_block(id, &[0x5A; PQ_CIPHERTEXT_LEN])[..], b"pay"].concat();
        assert_eq!(receive_raw(&mut b, &mut a, &pt), b"pay", "id {id}");
    }
}

// ─── Associated data of the calls that compute `th` ─────────────────────────

/// `encrypt_answer`, and a decrypt that applies an answer, refuse
/// associated data of another length than 64 bytes and change nothing; a
/// call that does not compute `th` takes any associated data, as before.
#[test]
fn only_the_calls_that_compute_th_need_the_session_associated_data() {
    let short = b"xx";
    let (mut a, mut b) = pair();
    let step = |from: &mut DoubleRatchet, to: &mut DoubleRatchet| {
        let (h, c) = from.encrypt(b"m", short).unwrap();
        assert_eq!(&to.decrypt(&h, &c, short).unwrap()[..], b"m");
    };
    step(&mut a, &mut b);
    step(&mut b, &mut a);
    // An offer computes no `th`.
    let (h, c) = a.encrypt_offer(b"o", short, T0 + WEEK).unwrap();
    assert_eq!(&b.decrypt(&h, &c, short).unwrap()[..], b"o");
    assert!(b.answer_owed());

    let before = state(&b);
    for ad in [&short[..], &[0u8; 63], &[0u8; 65], &[]] {
        assert!(matches!(b.encrypt_answer(b"a", ad), Err(RatchetError::RekeyAd)));
    }
    assert_eq!(state(&b), before);

    // An answer that would be applied, in a message authenticated under the
    // short associated data: refused, the state put back.
    let (h, c) = raw(&mut b, &[&answer_block(1, &[0x5A; PQ_CIPHERTEXT_LEN])[..], b"x"].concat(), short);
    let before = state(&a);
    assert!(matches!(a.decrypt(&h, &c, short), Err(RatchetError::RekeyAd)));
    assert_eq!(state(&a), before);
    // One that is not applied (another id) is accepted as before.
    let (h, c) = raw(&mut b, &[&answer_block(7, &[0x5A; PQ_CIPHERTEXT_LEN])[..], b"x"].concat(), short);
    assert_eq!(&a.decrypt(&h, &c, short).unwrap()[..], b"x");
}

// ─── The schedule ───────────────────────────────────────────────────────────

/// Not due at 49 messages since the session began, due at 50, whatever the
/// clock says.
#[test]
fn an_offer_is_due_at_50_messages_and_not_at_49() {
    let (mut a, mut b) = established();
    assert_eq!(ini(&a).since_switch, 2);
    while ini(&a).since_switch < 49 {
        send(&mut a, &mut b, b"m");
        send(&mut b, &mut a, b"m");
        if ini(&a).since_switch == 48 {
            send(&mut a, &mut b, b"m");
        }
    }
    assert_eq!(ini(&a).since_switch, 49);
    assert!(!a.offer_due(T0));
    assert!(matches!(a.encrypt_offer(b"o", &AD, T0), Err(RatchetError::NoOfferDue)));
    send(&mut b, &mut a, b"m");
    assert_eq!(ini(&a).since_switch, 50);
    assert!(a.offer_due(T0));

    // After the switch the count starts again.
    full_rekey(&mut a, &mut b, T0);
    assert!(ini(&a).since_switch < 5);
    assert!(!a.offer_due(T0));
}

/// The 7-day rule counts the distance between two readings of the clock in
/// either direction, and needs one message since the last switch.
#[test]
fn an_offer_is_due_after_7_days_in_either_direction_of_the_clock() {
    let (a, _b) = established();
    assert!(!a.offer_due(T0));
    assert!(!a.offer_due(T0 + WEEK - 1));
    assert!(a.offer_due(T0 + WEEK));
    assert!(a.offer_due(u64::MAX));
    assert!(!a.offer_due(T0 - WEEK + 1));
    assert!(a.offer_due(T0 - WEEK));
    assert!(a.offer_due(0));

    // It counts from the last offer once there was one.
    let (mut a, mut b) = established();
    full_rekey(&mut a, &mut b, T0 + WEEK);
    assert!(!a.offer_due(T0 + 2 * WEEK - 1));
    assert!(a.offer_due(T0 + 2 * WEEK));
    assert!(a.offer_due(T0));
}

/// Without a message since the last switch the 7-day rule does not apply.
#[test]
fn no_offer_is_due_by_time_alone_before_a_message() {
    let (mut a, mut b) = established();
    ini_mut(&mut a).since_switch = 0;
    assert!(!a.offer_due(T0 + WEEK));
    send(&mut a, &mut b, b"m");
    assert!(a.offer_due(T0 + WEEK));
}

/// An outstanding offer is made again after 24 hours in either direction,
/// and neither earlier nor by the message count.
#[test]
fn an_outstanding_offer_is_made_again_after_24_hours() {
    let (mut a, mut b) = established();
    let t1 = T0 + WEEK;
    offer(&mut a, &mut b, t1);
    ini_mut(&mut a).since_switch = 1000;
    assert!(!a.offer_due(t1));
    assert!(!a.offer_due(t1 + DAY - 1));
    assert!(a.offer_due(t1 + DAY));
    assert!(!a.offer_due(t1 - DAY + 1));
    assert!(a.offer_due(t1 - DAY));
    assert!(matches!(a.encrypt_offer(b"o", &AD, t1 + DAY - 1), Err(RatchetError::NoOfferDue)));
}

/// Rule 1: no offer before the session has received. Rule A: none while a
/// secret is held. Only the initiator of a version-3 session offers.
#[test]
fn when_no_offer_is_due() {
    let (mut a, mut b) = pair();
    for _ in 0..60 {
        let _ = a.encrypt(b"m", &AD).unwrap();
    }
    assert_eq!(ini(&a).since_switch, 60);
    assert!(!a.offer_due(T0 + WEEK), "nothing received yet");
    assert!(matches!(a.encrypt_offer(b"o", &AD, T0 + WEEK), Err(RatchetError::NoOfferDue)));

    let (mut a2, mut b2) = established();
    offer(&mut a2, &mut b2, T0 + WEEK);
    answer(&mut a2, &mut b2);
    ini_mut(&mut a2).since_switch = 1000;
    let before = state(&a2);
    assert!(!a2.offer_due(T0 + 3 * WEEK), "rule A: a secret is held");
    assert!(matches!(a2.encrypt_offer(b"o", &AD, T0 + 3 * WEEK), Err(RatchetError::NoOfferDue)));
    assert_eq!(state(&a2), before);

    // The responder never offers, and answers only when it owes one.
    send(&mut a, &mut b, b"m");
    assert!(!b.offer_due(T0 + WEEK));
    assert!(matches!(b.encrypt_offer(b"o", &AD, T0 + WEEK), Err(RatchetError::NoOfferDue)));
    assert!(matches!(b.encrypt_answer(b"a", &AD), Err(RatchetError::NoAnswerOwed)));
    assert!(matches!(a.encrypt_answer(b"a", &AD), Err(RatchetError::NoAnswerOwed)));
}

/// Counters do not wrap: at the last `offer_id` or the last `pq_epoch` no
/// further offer is made, and no mixing step.
#[test]
fn no_offer_at_the_last_offer_id_or_epoch() {
    let (mut a, _b) = established();
    ini_mut(&mut a).last_offer_id = u32::MAX;
    assert!(!a.offer_due(T0 + WEEK));
    ini_mut(&mut a).last_offer_id = u32::MAX - 1;
    assert!(a.offer_due(T0 + WEEK));

    let (mut a, mut b) = established();
    a.rekey.as_mut().unwrap().pq_epoch = u32::MAX;
    assert!(!a.offer_due(T0 + WEEK));
    // A responder at the last epoch stores no offer.
    b.rekey.as_mut().unwrap().pq_epoch = u32::MAX;
    let pt = [&offer_block(1, 0x03, &SOME_EK)[..], b"pay"].concat();
    assert_eq!(receive_raw(&mut a, &mut b, &pt), b"pay");
}

// ─── A rekey that does not happen (design 8.5) ──────────────────────────────

/// Not after two unanswered offers, not while the peer is silent, set after
/// three with the peer heard, cleared by an accepted answer.
#[test]
fn the_rekey_is_overdue_after_three_unanswered_offers_once_the_peer_is_heard() {
    let (mut a, mut b) = established();
    let t = T0 + WEEK;
    let _o1 = a.encrypt_offer(b"o", &AD, t).unwrap();
    let _o2 = a.encrypt_offer(b"o", &AD, t + DAY).unwrap();
    assert_eq!(ini(&a).offers_unanswered, 2);
    // The peer is heard, but only two offers stayed unanswered.
    let (h, c) = b.encrypt(b"here", &AD).unwrap();
    a.decrypt(&h, &c, &AD).unwrap();
    assert!(ini(&a).peer_heard && !a.rekey_overdue());

    let (h3, c3) = a.encrypt_offer(b"o", &AD, t + 2 * DAY).unwrap();
    assert_eq!(ini(&a).offers_unanswered, 3);
    assert!(!ini(&a).peer_heard && !a.rekey_overdue(), "three offers, the peer silent since the last");

    let (h, c) = b.encrypt(b"here", &AD).unwrap();
    a.decrypt(&h, &c, &AD).unwrap();
    assert!(a.rekey_overdue(), "three offers and the peer heard");
    assert!(!b.rekey_overdue(), "only the initiator can know");

    // The third offer arrives at last; its answer ends it.
    b.decrypt(&h3, &c3, &AD).unwrap();
    answer(&mut a, &mut b);
    assert!(!a.rekey_overdue());
    assert_eq!(ini(&a).offers_unanswered, 0);
}

/// The rekey is stalled a day after an offer fell due by the clock and was
/// not made, in either direction of the clock and not a second before, only
/// once the peer was heard since the last one: two days after an outstanding
/// offer, eight days after the session's start or a completed rekey. Making
/// the offer and accepting its answer end it. One offer never makes the
/// rekey overdue by the count.
#[test]
fn the_rekey_is_stalled_a_day_after_an_offer_was_due_and_not_made() {
    let (mut a, mut b) = established();
    // No offer yet. The peer was heard: the session is established.
    assert!(ini(&a).peer_heard && ini(&a).seed.is_none());
    assert!(a.rekey_stalled(T0 + WEEK + DAY) && a.rekey_stalled(T0 - WEEK - DAY));
    assert!(!a.rekey_stalled(T0 + WEEK + DAY - 1) && !a.rekey_stalled(T0 - WEEK - DAY + 1));
    assert!(!b.rekey_stalled(T0 + WEEK + DAY), "only the initiator can know");

    let t = T0 + WEEK + DAY;
    let _o1 = a.encrypt_offer(b"o", &AD, t).unwrap();
    assert!(!a.rekey_stalled(t + 2 * DAY), "the peer is silent since the offer");
    let (h, c) = b.encrypt(b"here", &AD).unwrap();
    a.decrypt(&h, &c, &AD).unwrap();
    assert!(a.rekey_stalled(t + 2 * DAY) && a.rekey_stalled(t - 2 * DAY));
    assert!(!a.rekey_stalled(t + 2 * DAY - 1) && !a.rekey_stalled(t - 2 * DAY + 1));
    assert!(!a.rekey_overdue());

    let (h2, c2) = a.encrypt_offer(b"o", &AD, t + 2 * DAY).unwrap();
    assert!(!a.rekey_stalled(t + 2 * DAY) && !a.rekey_stalled(t + 4 * DAY), "made again, the peer silent since");
    b.decrypt(&h2, &c2, &AD).unwrap();
    answer(&mut a, &mut b);
    assert!(!a.rekey_stalled(t + 4 * DAY), "answered");
    assert!(!a.rekey_stalled(t + 30 * DAY), "no offer is due while the secret is held");
}

/// `offered_past_overdue`: not at the third unanswered offer, from the fourth
/// on whether or not the peer was heard, and not after an accepted answer.
#[test]
fn offers_past_the_third_are_told_from_the_third() {
    let (mut a, mut b) = established();
    let t = T0 + WEEK;
    for n in 0..3 {
        let _ = a.encrypt_offer(b"o", &AD, t + n * DAY).unwrap();
        assert!(!a.offered_past_overdue());
    }
    let (h, c) = a.encrypt_offer(b"o", &AD, t + 3 * DAY).unwrap();
    assert!(a.offered_past_overdue() && !a.rekey_overdue());
    b.decrypt(&h, &c, &AD).unwrap();
    answer(&mut a, &mut b);
    assert!(!a.offered_past_overdue() && !b.offered_past_overdue());
}

/// A message that is not accepted does not count as the peer being heard.
#[test]
fn a_failed_message_does_not_count_as_the_peer_heard() {
    let (mut a, _b) = established();
    let t = T0 + WEEK;
    for i in 0..3 {
        let _ = a.encrypt_offer(b"o", &AD, t + i * DAY).unwrap();
    }
    assert!(a.decrypt(&forged_new_chain(), &[0u8; NONCE_SIZE + 16], &AD).is_err());
    assert!(!ini(&a).peer_heard && !a.rekey_overdue());
}

// ─── Where the secrets end ──────────────────────────────────────────────────

/// The seed is gone after decapsulation, and a new offer drops, and so
/// wipes, the seed it replaces.
#[test]
fn the_seed_is_gone_after_decapsulation_and_after_a_new_offer() {
    let (mut a, mut b) = established();
    let t = T0 + WEEK;
    let _lost = a.encrypt_offer(b"o", &AD, t).unwrap();
    let first: [u8; PQ_SEED_LEN] = **ini(&a).seed.as_ref().unwrap();

    start_block_log();
    offer(&mut a, &mut b, t + DAY);
    assert!(take_block_log().contains(&first), "the replaced seed was dropped");
    let second: [u8; PQ_SEED_LEN] = **ini(&a).seed.as_ref().unwrap();
    assert_ne!(second, first);

    start_block_log();
    answer(&mut a, &mut b);
    assert!(take_block_log().contains(&second), "the used seed was dropped");
    assert!(ini(&a).seed.is_none());
}

/// `SS` is gone after the switch on both sides, and a newer answer drops
/// the secret it replaces.
#[test]
fn ss_is_gone_after_the_switch_and_after_a_newer_answer() {
    let (mut a, mut b) = established();
    let t = T0 + WEEK;
    offer(&mut a, &mut b, t);
    let _lost_answer = b.encrypt_answer(b"a", &AD).unwrap();
    let first = *rekey_of(&b).pending.as_ref().unwrap().ss;

    // Alice never saw that answer; she offers again and Bob answers again.
    offer(&mut a, &mut b, t + DAY);
    start_log();
    answer(&mut a, &mut b);
    assert!(take_log().contains(&first), "the replaced secret was dropped");
    let ss = *rekey_of(&b).pending.as_ref().unwrap().ss;
    assert_ne!(ss, first);
    assert_eq!(*rekey_of(&a).pending.as_ref().unwrap().ss, ss);

    send(&mut a, &mut b, b"1");
    start_log();
    send(&mut b, &mut a, b"2");
    assert!(take_log().contains(&ss), "the initiator's copy was dropped at its switch");
    assert!(rekey_of(&a).pending.is_none());
    start_log();
    send(&mut a, &mut b, b"3");
    assert!(take_log().contains(&ss), "the responder's copy was dropped at its switch");
    assert!(rekey_of(&b).pending.is_none());
}

/// Where the state itself holds the pending `SS`.
fn ss_site(r: &DoubleRatchet) -> usize {
    site_of(&rekey_of(r).pending.as_ref().unwrap().ss)
}

/// At the switch, `SS` is wiped where the state holds it, on both sides: the
/// container in the state's own `pending` field is dropped in place. A
/// secret only moved out of the state would be dropped elsewhere and its
/// bytes would stay in the state.
#[test]
fn ss_is_wiped_in_the_state_at_the_switch() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    answer(&mut a, &mut b);
    let ss = *rekey_of(&a).pending.as_ref().unwrap().ss;
    let (site_a, site_b) = (ss_site(&a), ss_site(&b));

    send(&mut a, &mut b, b"1");
    assert_eq!(ss_site(&b), site_b, "the responder still holds it, at the same place");
    start_site_log();
    send(&mut b, &mut a, b"2");
    assert!(take_site_log().contains(&(site_a, ss)), "the initiator's state copy was dropped in place");
    assert!(rekey_of(&a).pending.is_none());

    start_site_log();
    send(&mut a, &mut b, b"3");
    assert!(take_site_log().contains(&(site_b, ss)), "the responder's state copy was dropped in place");
    assert!(rekey_of(&b).pending.is_none());
    assert_eq!((a.pq_epoch(), b.pq_epoch()), (Some(1), Some(1)));
}

/// Dropping a version-3 ratchet wipes the seed and the pending secret it
/// holds inline, observed as `tests::secret_fields_wipe_on_drop` observes the
/// other fields: the ratchet is dropped in place inside a `MaybeUninit`
/// local, whose storage outlives the drop, and only inline arrays are read
/// back. (No state the rules allow holds a seed and a pending secret at
/// once; the fields are set by hand here.)
#[test]
fn rekey_secrets_wipe_on_drop() {
    use std::mem::{ManuallyDrop, MaybeUninit};
    use std::ptr::{addr_of, drop_in_place, read};

    let (mut ratchet, _) = established();
    ratchet.rekey.as_mut().unwrap().pending =
        Some(PendingSecret { offer_id: 1, ss: Zeroizing::new([0xC1; 32]), th: [0xC2; 32] });
    ini_mut(&mut ratchet).seed = Some(Zeroizing::new([0xC3; PQ_SEED_LEN]));

    let mut slot = MaybeUninit::new(ratchet);
    let p = slot.as_mut_ptr();
    // SAFETY: `slot` holds an initialised `DoubleRatchet`, dropped exactly
    // once here and never used as a whole afterwards.
    unsafe { drop_in_place(p) };
    // SAFETY: `slot` is a live local, so its storage is allocated. The
    // initiator's rekey state holds no pointer: every field is an integer, a
    // flag or an inline array that dropping only overwrites with zeroes, so
    // the value read is valid. `ManuallyDrop` keeps it from dropping twice.
    let rekey = ManuallyDrop::new(unsafe { read(addr_of!((*p).rekey)) });
    let rekey = rekey.as_ref().expect("the state is still tagged as held");
    let pending = rekey.pending.as_ref().expect("still tagged as held");
    assert_eq!(*pending.ss, [0u8; 32], "SS wiped");
    let RekeySide::Initiator(i) = &rekey.side else { panic!("the initiator") };
    assert_eq!(**i.seed.as_ref().expect("still tagged as held"), [0u8; PQ_SEED_LEN], "seed wiped");
}

/// The 64-byte input block of the mixing root step (`dh_out ‖ SS`) and the
/// 64-byte block it expands into are both dropped, and so wiped, before
/// `kdf_rk_pq` returns; only the two halves of the output leave, each in a
/// container of its own.
#[test]
fn the_mixing_root_step_drops_its_input_and_output_blocks() {
    let (rk, dh_out, ss, th) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);

    start_block_log();
    let live0 = live_keys();
    let (new_rk, new_ck) = kdf_rk_pq(&rk, &dh_out, &ss, 1, &th);
    let log = take_block_log();

    assert_eq!(live_keys() - live0, 2, "only the two halves stay alive");
    assert_eq!(log.len(), 2, "one input block and one output block, each dropped once");
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(&dh_out);
    input[32..].copy_from_slice(&ss);
    assert!(log.contains(&input), "the input block dh_out ‖ SS was dropped");
    let mut output = [0u8; 64];
    output[..32].copy_from_slice(&new_rk[..]);
    output[32..].copy_from_slice(&new_ck[..]);
    assert!(log.contains(&output), "the output block was dropped");
}

/// 32-byte key containers a version-3 ratchet holds as state.
fn held(r: &DoubleRatchet) -> isize {
    1 + r.cks.is_some() as isize
        + r.ckr.is_some() as isize
        + r.skipped.len() as isize
        + r.rekey.as_ref().is_some_and(|k| k.pending.is_some()) as isize
}

/// After each operation of a whole rekey, the only live 32-byte key
/// containers are the ones the two states hold.
#[test]
fn no_temporary_key_outlives_a_rekey_operation() {
    let (mut a, mut b) = established();
    let base = live_keys() - held(&a) - held(&b);
    let settled = |a: &DoubleRatchet, b: &DoubleRatchet, what: &str| {
        assert_eq!(live_keys() - held(a) - held(b), base, "{what}");
    };
    let t = T0 + WEEK;
    let (h, c) = a.encrypt_offer(b"o", &AD, t).unwrap();
    settled(&a, &b, "encrypt_offer");
    b.decrypt(&h, &c, &AD).unwrap();
    settled(&a, &b, "decrypt of an offer");
    let (h, c) = b.encrypt_answer(b"a", &AD).unwrap();
    settled(&a, &b, "encrypt_answer");
    a.decrypt(&h, &c, &AD).unwrap();
    settled(&a, &b, "decrypt of an answer");
    send(&mut a, &mut b, b"1");
    settled(&a, &b, "the responder's fallback to the ordinary step");
    send(&mut b, &mut a, b"2");
    settled(&a, &b, "the initiator's switch");
    send(&mut a, &mut b, b"3");
    settled(&a, &b, "the responder's switch");
    let copy = b.staged_copy();
    let restored = DoubleRatchet::from_checkpoint_v3(&state(&a)).unwrap();
    drop((copy, restored));
    settled(&a, &b, "copies");
}

/// Dropping a version-3 ratchet drops its pending secret and its seed.
#[test]
fn dropping_a_ratchet_drops_its_rekey_secrets() {
    let (mut a, mut b) = established();
    offer(&mut a, &mut b, T0 + WEEK);
    let seed: [u8; PQ_SEED_LEN] = **ini(&a).seed.as_ref().unwrap();
    let _ = b.encrypt_answer(b"a", &AD).unwrap();
    let ss = *rekey_of(&b).pending.as_ref().unwrap().ss;
    start_block_log();
    start_log();
    drop((a, b));
    assert!(take_block_log().contains(&seed));
    assert!(take_log().contains(&ss));
}

// ─── The record ─────────────────────────────────────────────────────────────

/// States of a rekey, for the record tests: the name, Alice, Bob.
fn phases() -> Vec<(&'static str, DoubleRatchet, DoubleRatchet)> {
    let mut out = Vec::new();
    let (a, b) = pair();
    out.push(("fresh", a.staged_copy(), b.staged_copy()));
    let (mut a, mut b) = established();
    out.push(("established", a.staged_copy(), b.staged_copy()));
    offer(&mut a, &mut b, T0 + WEEK);
    out.push(("offered", a.staged_copy(), b.staged_copy()));
    let (h, c) = b.encrypt_answer(b"a", &AD).unwrap();
    // Bob holds a secret; a later offer makes him owe an answer as well.
    let mut b_both = b.staged_copy();
    let mut a_again = a.staged_copy();
    let (h2, c2) = a_again.encrypt_offer(b"o", &AD, T0 + WEEK + DAY).unwrap();
    b_both.decrypt(&h2, &c2, &AD).unwrap();
    assert!(b_both.pending_secret_held() && b_both.answer_owed());
    out.push(("pending and owed", a_again, b_both));
    a.decrypt(&h, &c, &AD).unwrap();
    out.push(("answered", a.staged_copy(), b.staged_copy()));
    send(&mut a, &mut b, b"1");
    send(&mut b, &mut a, b"2");
    out.push(("the initiator switched", a.staged_copy(), b.staged_copy()));
    send(&mut a, &mut b, b"3");
    out.push(("both switched", a, b));
    out
}

/// Every phase of a rekey round-trips through its record byte for byte,
/// and the restored pair goes on from there.
#[test]
fn every_phase_round_trips_through_its_record() {
    for (name, a, b) in phases() {
        let (ra, rb) = (state(&a), state(&b));
        assert_eq!((ra[0], rb[0]), (3, 3), "{name}");
        let mut a2 = DoubleRatchet::from_checkpoint_v3(&ra).unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut b2 = DoubleRatchet::from_checkpoint_v3(&rb).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!((state(&a2), state(&b2)), (ra, rb), "{name}");
        if name == "answered" {
            send(&mut a2, &mut b2, b"1");
            send(&mut b2, &mut a2, b"2");
            send(&mut a2, &mut b2, b"3");
            assert_eq!((a2.pq_epoch(), b2.pq_epoch()), (Some(1), Some(1)), "a restored pair switches");
        }
    }
}

/// Where the version-2 part of a record ends.
fn tail_at(record: &[u8]) -> usize {
    let count = u32::from_be_bytes(record[178..182].try_into().unwrap()) as usize;
    let entries_end = 182 + 68 * count;
    entries_end + 1 + 36 * record[entries_end] as usize
}

/// The layout of design section 7 as this code writes it, field by field.
#[test]
fn the_record_is_laid_out_as_documented() {
    for (name, a, b) in phases() {
        let rec = state(&a);
        let t = &rec[tail_at(&rec)..];
        let (k, i) = (rekey_of(&a), ini(&a));
        let flags = k.pending.is_some() as u8 | (i.seed.is_some() as u8) << 1;
        assert_eq!((t[0], t[1], &t[2..6]), (0, flags, &k.pq_epoch.to_be_bytes()[..]), "{name}");
        let mut at = 6;
        if let Some(p) = &k.pending {
            assert_eq!(&t[at..at + 4], &p.offer_id.to_be_bytes());
            assert_eq!((&t[at + 4..at + 36], &t[at + 36..at + 68]), (&p.ss[..], &p.th[..]));
            at += 68;
        }
        assert_eq!(&t[at..at + 4], &i.since_switch.to_be_bytes());
        assert_eq!(&t[at + 4..at + 12], &i.last_offer_time.to_be_bytes());
        assert_eq!(&t[at + 12..at + 16], &i.last_offer_id.to_be_bytes());
        assert_eq!(&t[at + 16..at + 20], &i.offers_unanswered.to_be_bytes());
        assert_eq!(t[at + 20], i.peer_heard as u8);
        at += 21;
        if let Some(seed) = &i.seed {
            assert_eq!(&t[at..at + 64], &seed[..]);
            at += 64;
        }
        assert_eq!(at, t.len(), "{name}: initiator");

        let rec = state(&b);
        let t = &rec[tail_at(&rec)..];
        let (k, r) = (rekey_of(&b), res(&b));
        let flags = k.pending.is_some() as u8 | (r.owed.is_some() as u8) << 2;
        assert_eq!((t[0], t[1], &t[2..6]), (1, flags, &k.pq_epoch.to_be_bytes()[..]), "{name}");
        let mut at = 6;
        if let Some(p) = &k.pending {
            assert_eq!(&t[at..at + 4], &p.offer_id.to_be_bytes());
            assert_eq!((&t[at + 4..at + 36], &t[at + 36..at + 68]), (&p.ss[..], &p.th[..]));
            at += 68;
        }
        assert_eq!(&t[at..at + 4], &r.last_answered.to_be_bytes());
        at += 4;
        if let Some((id, ek)) = &r.owed {
            assert_eq!((&t[at..at + 4], &t[at + 4..at + 1572]), (&id.to_be_bytes()[..], &ek.as_bytes()[..]));
            at += 1572;
        }
        assert_eq!(at, t.len(), "{name}: responder");
    }
}

/// The size bound: the version-2 bound and the longest rekey part, a
/// responder with a pending secret that owes an answer.
#[test]
fn the_size_bound_is_the_longest_record() {
    assert_eq!(RATCHET_CHECKPOINT_V3_MAX_LEN, 137_335 + 6 + 68 + 4 + 1572);
    let (_, _, b) = phases().into_iter().find(|(n, _, _)| *n == "pending and owed").unwrap();
    let rec = state(&b);
    assert_eq!(rec.len() - tail_at(&rec), 6 + 68 + 4 + 1572);
    let over = vec![3u8; RATCHET_CHECKPOINT_V3_MAX_LEN + 1];
    assert_eq!(
        DoubleRatchet::from_checkpoint_v3(&over).err(),
        Some(CheckpointError::OversizedV3 { actual: RATCHET_CHECKPOINT_V3_MAX_LEN + 1 })
    );
}

/// A record of exactly the size bound decodes: the longest rekey part (a
/// responder with a pending secret that owes an answer) after the largest
/// first part (every skipped key and every earlier chain). Found by
/// mutation testing: only a record one byte over the bound was tried, so a
/// decoder that refused the bound itself passed every test.
#[test]
fn a_record_of_exactly_the_size_bound_decodes() {
    let (_, _, mut b) = phases().into_iter().find(|(n, _, _)| *n == "pending and owed").unwrap();
    let dh = [0x77u8; 32];
    let mut n = 0u32;
    while b.skipped.len() < MAX_SKIPPED_KEYS {
        b.skipped.insert((dh, n), Zeroizing::new([1; 32]));
        n += 1;
    }
    let mut i = 0u8;
    while b.prev_chains.len() < MAX_PREV_CHAINS {
        b.prev_chains.push(([0xA0 ^ i; 32], 1));
        i += 1;
    }
    let rec = state(&b);
    assert_eq!(rec.len(), RATCHET_CHECKPOINT_V3_MAX_LEN);
    let back = DoubleRatchet::from_checkpoint_v3(&rec).expect("a record of the bound decodes");
    assert_eq!(state(&back), rec);
}

/// A version-2 record is not read. What a version-2 build stored for the
/// same state is the first part of the record under the version byte 2:
/// it is refused as it is, relabelled as version 3 (it has no rekey part),
/// and so is the whole record relabelled as version 2. A ratchet without a
/// rekey state has no record.
#[test]
fn a_version_2_record_is_not_read() {
    for (name, a, b) in phases() {
        for r in [&a, &b] {
            let v3 = state(r);
            let mut v2 = v3[..tail_at(&v3)].to_vec();
            v2[0] = 2;
            assert_eq!(
                DoubleRatchet::from_checkpoint_v3(&v2).err(),
                Some(CheckpointError::UnsupportedVersion(2)),
                "{name}"
            );
            let mut relabelled = v2.clone();
            relabelled[0] = 3;
            assert!(DoubleRatchet::from_checkpoint_v3(&relabelled).is_err(), "{name}");
            let mut relabelled = v3.clone();
            relabelled[0] = 2;
            assert_eq!(
                DoubleRatchet::from_checkpoint_v3(&relabelled).err(),
                Some(CheckpointError::UnsupportedVersion(2)),
                "{name}"
            );

            let mut bare = r.staged_copy();
            bare.rekey = None;
            assert_eq!(bare.to_checkpoint_v3().err(), Some(CheckpointError::UnsupportedVersion(2)), "{name}");
        }
    }
}

/// Every shorter record, and one with a byte added, is refused.
#[test]
fn a_record_of_another_length_is_refused() {
    for (name, a, b) in phases() {
        for r in [&a, &b] {
            let rec = state(r);
            for len in 0..rec.len() {
                assert!(DoubleRatchet::from_checkpoint_v3(&rec[..len]).is_err(), "{name}: {len} bytes");
            }
            let longer = [&rec[..], &[0]].concat();
            assert!(DoubleRatchet::from_checkpoint_v3(&longer).is_err(), "{name}: one byte more");
        }
    }
}

fn phase(name: &str) -> (DoubleRatchet, DoubleRatchet) {
    let (_, a, b) = phases().into_iter().find(|(n, _, _)| *n == name).expect("a phase");
    (a, b)
}

/// The record of `r` with the bytes at `offset` of its rekey part replaced.
fn patched(r: &DoubleRatchet, offset: usize, bytes: &[u8]) -> Vec<u8> {
    let mut rec = state(r);
    let at = tail_at(&rec) + offset;
    rec[at..at + bytes.len()].copy_from_slice(bytes);
    rec
}

fn refused(record: &[u8]) -> CheckpointError {
    DoubleRatchet::from_checkpoint_v3(record).err().expect("the record is refused")
}

fn is_rekey_rule(e: CheckpointError) -> bool {
    matches!(e, CheckpointError::RekeyState(_))
}

/// A state changed in memory is refused by the encoder for the same rule.
fn encode_refuses(r: &DoubleRatchet) -> bool {
    matches!(r.to_checkpoint_v3(), Err(CheckpointError::RekeyState(_)))
}

// Offsets inside the rekey part.
const FLAGS: usize = 1;
const EPOCH: usize = 2;
/// An initiator's fields, without a pending secret before them.
const I_LAST_ID: usize = 6 + 12;
const I_UNANSWERED: usize = 6 + 16;
const I_HEARD: usize = 6 + 20;
/// A responder's last answered id, without and with a pending secret.
const R_LAST: usize = 6;
const PENDING_ID: usize = 6;

#[test]
fn rule_a_role_holds_only_its_own_fields() {
    let (a, b) = phase("offered");
    // An initiator with the owed bit, a responder with the seed bit.
    assert_eq!(refused(&patched(&a, FLAGS, &[0b110])), CheckpointError::UnknownFlags(0b110));
    assert_eq!(refused(&patched(&b, FLAGS, &[0b110])), CheckpointError::UnknownFlags(0b110));
    assert_eq!(refused(&patched(&a, FLAGS, &[0b1010])), CheckpointError::UnknownFlags(0b1010));
    assert!(is_rekey_rule(refused(&patched(&a, 0, &[2]))), "an unknown role");
    assert!(is_rekey_rule(refused(&patched(&a, I_HEARD, &[2]))), "peer heard is 0 or 1");
}

#[test]
fn rule_a_seed_and_a_pending_secret_are_never_both_present() {
    let (a, _) = phase("offered");
    let rec = state(&a);
    let at = tail_at(&rec);
    let mut both = rec[..at + 6].to_vec();
    both[at + FLAGS] |= 0b001;
    both.extend_from_slice(&1u32.to_be_bytes());
    both.extend_from_slice(&[0x55; 64]);
    both.extend_from_slice(&rec[at + 6..]);
    assert!(is_rekey_rule(refused(&both)));

    let (mut a, b) = phase("offered");
    a.rekey.as_mut().unwrap().pending = rekey_of(&phase("answered").1).pending.clone();
    assert!(encode_refuses(&a));
    drop(b);
}

#[test]
fn rule_unanswered_offers_match_the_seed() {
    let (a, _) = phase("offered");
    assert!(is_rekey_rule(refused(&patched(&a, I_UNANSWERED, &0u32.to_be_bytes()))), "a seed, no offer counted");
    assert!(is_rekey_rule(refused(&patched(&a, I_UNANSWERED, &2u32.to_be_bytes()))), "more than were made");
    let (a, _) = phase("established");
    assert!(is_rekey_rule(refused(&patched(&a, I_UNANSWERED, &1u32.to_be_bytes()))), "no seed, an offer counted");
    let (mut a, _) = phase("offered");
    ini_mut(&mut a).seed = None;
    assert!(encode_refuses(&a));
    let (mut a, _) = phase("offered");
    ini_mut(&mut a).last_offer_id = 0;
    assert!(encode_refuses(&a), "a seed without an offer id");
}

#[test]
fn rule_an_owed_offer_is_above_the_last_answered_one() {
    let (_, b) = phase("offered");
    assert!(is_rekey_rule(refused(&patched(&b, R_LAST, &1u32.to_be_bytes()))));
    assert!(is_rekey_rule(refused(&patched(&b, R_LAST, &9u32.to_be_bytes()))));
    let (_, mut b) = phase("offered");
    res_mut(&mut b).last_answered = 1;
    assert!(encode_refuses(&b));
}

#[test]
fn rule_a_pending_secret_is_of_the_last_offer() {
    let (a, b) = phase("answered");
    assert!(is_rekey_rule(refused(&patched(&a, PENDING_ID, &2u32.to_be_bytes()))), "initiator");
    assert!(is_rekey_rule(refused(&patched(&b, PENDING_ID, &2u32.to_be_bytes()))), "responder");
    // Id 0 on both fields: a pending secret of no offer.
    let mut rec = patched(&b, PENDING_ID, &0u32.to_be_bytes());
    let at = tail_at(&rec) + 6 + 68;
    rec[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
    assert!(is_rekey_rule(refused(&rec)));
    let (mut a, mut b) = phase("answered");
    ini_mut(&mut a).last_offer_id = 2;
    res_mut(&mut b).last_answered = 2;
    assert!(encode_refuses(&a) && encode_refuses(&b));
}

#[test]
fn rule_an_owed_key_passes_the_fips_203_check() {
    let (_, b) = phase("offered");
    assert!(is_rekey_rule(refused(&patched(&b, R_LAST + 4 + 4, &[0xFF; 2]))));
}

#[test]
fn rule_a_state_that_has_not_received_holds_no_rekey() {
    let (a, b) = phase("fresh");
    assert!(is_rekey_rule(refused(&patched(&a, EPOCH, &1u32.to_be_bytes()))));
    assert!(is_rekey_rule(refused(&patched(&b, EPOCH, &1u32.to_be_bytes()))));
    assert!(is_rekey_rule(refused(&patched(&a, I_LAST_ID, &1u32.to_be_bytes()))));
    assert!(is_rekey_rule(refused(&patched(&a, I_HEARD, &[1]))));
    assert!(is_rekey_rule(refused(&patched(&b, R_LAST, &1u32.to_be_bytes()))));
    for name in ["offered", "answered", "pending and owed"] {
        // The rekey part of a later phase on the version-2 part of a state
        // that has not received.
        let (la, lb) = phase(name);
        for (early, late) in [(&a, &la), (&b, &lb)] {
            let (e, l) = (state(early), state(late));
            let rec = [&e[..tail_at(&e)], &l[tail_at(&l)..]].concat();
            assert!(is_rekey_rule(refused(&rec)), "{name}");
        }
    }
    let (mut a, mut b) = phase("fresh");
    a.rekey.as_mut().unwrap().pq_epoch = 1;
    b.rekey.as_mut().unwrap().pending = rekey_of(&phase("answered").1).pending.clone();
    assert!(encode_refuses(&a) && encode_refuses(&b));
}

#[test]
fn rule_the_role_fits_the_version_2_part() {
    let (a, b) = phase("fresh");
    let (ra, rb) = (state(&a), state(&b));
    // An initiator's rekey part on a state before its first message, and a
    // responder's on a state that sent without having received.
    let rec = [&rb[..tail_at(&rb)], &ra[tail_at(&ra)..]].concat();
    assert!(is_rekey_rule(refused(&rec)));
    let rec = [&ra[..tail_at(&ra)], &rb[tail_at(&rb)..]].concat();
    assert!(is_rekey_rule(refused(&rec)));
    let (mut a, mut b) = phase("fresh");
    std::mem::swap(&mut a.rekey, &mut b.rekey);
    assert!(encode_refuses(&a) && encode_refuses(&b));
}

/// The rules of the version-2 part still apply to a version-3 record.
#[test]
fn the_version_2_rules_apply_to_the_version_2_part() {
    let (a, _) = phase("established");
    let mut rec = state(&a);
    rec[174..178].copy_from_slice(&1999u32.to_be_bytes());
    assert_eq!(refused(&rec), CheckpointError::UnexpectedCapacity(1999));
    let mut rec = state(&a);
    rec[1] = 0b101;
    assert!(matches!(refused(&rec), CheckpointError::InconsistentState(_)));
}

// ─── The sketch's network on the real ratchet ───────────────────────────────

/// SplitMix64: a small deterministic generator for the network below.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    /// True with probability `per_thousand / 1000`.
    fn chance(&mut self, per_thousand: u64) -> bool {
        self.next() % 1000 < per_thousand
    }
}

struct Item {
    header: Header,
    body: Vec<u8>,
    payload: Vec<u8>,
    delivered: bool,
}

#[derive(Default)]
struct Stats {
    sent: u32,
    delivered: u32,
    repeated: u32,
    lost: u32,
    forged: u32,
    offers: u32,
    answers: u32,
    fallbacks: u32,
}

/// One tick of the sketch is one hour here, so that the 24-hour and 7-day
/// rules are exercised beside the 50-message rule.
const TICK: u64 = 3600;

/// `docs/pq-rekey-v3-models/sim_v3.py` on the real ratchet: a network that
/// delays, reorders, repeats, loses and forges, with the sketch's
/// assertions. A genuine message that was never delivered decrypts; a
/// repeated or forged one fails and changes nothing; no message decrypts
/// twice; both sides end with the same `pq_epoch`. Beyond the sketch, every
/// state reached round-trips through its record.
fn run_network(seed: u64, steps: u64, hostile: bool) -> (u32, Stats) {
    let mut rng = Rng(seed);
    let (mut a, mut b) = pair();
    let mut bag: [Vec<Item>; 2] = [Vec::new(), Vec::new()]; // waiting for Alice, for Bob
    let mut stats = Stats::default();

    fn send(from: &mut DoubleRatchet, to_bag: &mut Vec<Item>, now: u64, stats: &mut Stats) {
        if from.cks.is_none() {
            return;
        }
        let payload = stats.sent.to_be_bytes().to_vec();
        let (header, body) = if from.offer_due(now) {
            stats.offers += 1;
            from.encrypt_offer(&payload, &AD, now).unwrap()
        } else if from.answer_owed() {
            stats.answers += 1;
            from.encrypt_answer(&payload, &AD).unwrap()
        } else {
            from.encrypt(&payload, &AD).unwrap()
        };
        stats.sent += 1;
        to_bag.push(Item { header, body, payload, delivered: false });
    }

    fn deliver(to: &mut DoubleRatchet, item: &mut Item, seed: u64, stats: &mut Stats) {
        let before = state(to);
        let held_secret = to.pending_secret_held() && matches!(rekey_of(to).side, RekeySide::Responder(_));
        let epoch = to.pq_epoch();
        match to.decrypt(&item.header, &item.body, &AD) {
            Err(_) => {
                assert!(item.delivered, "seed {seed}: a genuine message that was never delivered did not decrypt");
                assert_eq!(state(to), before, "seed {seed}: a failed decrypt changed state");
                stats.repeated += 1;
            }
            Ok(payload) => {
                assert!(!item.delivered, "seed {seed}: a message decrypted twice");
                assert_eq!(&payload[..], &item.payload[..], "seed {seed}");
                item.delivered = true;
                stats.delivered += 1;
                let after = state(to);
                let restored = DoubleRatchet::from_checkpoint_v3(&after)
                    .unwrap_or_else(|e| panic!("seed {seed}: a reached state has no record: {e}"));
                assert_eq!(state(&restored), after, "seed {seed}");
                // Rule C at work: a new chain read while the secret stays.
                if held_secret && to.pq_epoch() == epoch && after[34..66] != before[34..66] {
                    stats.fallbacks += 1;
                }
            }
        }
    }

    for tick in 0..steps {
        let now = T0 + tick * TICK;
        let r = rng.next() % 100;
        if r < 18 {
            send(&mut a, &mut bag[1], now, &mut stats);
        } else if r < 34 {
            send(&mut b, &mut bag[0], now, &mut stats);
        } else if r < 90 {
            let who = rng.below(2);
            if !bag[who].is_empty() {
                let i = rng.below(bag[who].len());
                let to = if who == 0 { &mut a } else { &mut b };
                deliver(to, &mut bag[who][i], seed, &mut stats);
                // Else it stays and comes again.
                if bag[who][i].delivered && rng.chance(700) {
                    bag[who].remove(i);
                }
            }
        } else if hostile && r < 93 {
            let who = rng.below(2);
            let pending: Vec<usize> = (0..bag[who].len()).filter(|&i| !bag[who][i].delivered).collect();
            if !pending.is_empty() && rng.chance(500) {
                bag[who].remove(pending[rng.below(pending.len())]); // lost for good
                stats.lost += 1;
            }
        } else if hostile {
            let who = rng.below(2);
            if !bag[who].is_empty() {
                let item = &bag[who][rng.below(bag[who].len())];
                let (mut header, mut body) = (item.header, item.body.clone());
                match rng.below(5) {
                    0 => body[0] ^= 1,
                    1 => header.n += 1 + rng.below(3) as u32,
                    2 => header.pn += 1,
                    3 => header.dh = forged_new_chain().dh,
                    _ => header.dh[0] ^= 1,
                }
                let to = if who == 0 { &mut a } else { &mut b };
                let before = state(to);
                assert!(to.decrypt(&header, &body, &AD).is_err(), "seed {seed}: a forgery was accepted");
                assert_eq!(state(to), before, "seed {seed}: a forgery changed state");
                stats.forged += 1;
            }
        }
    }

    // Flush: deliver what is left, then clean round trips, the initiator last.
    let end = T0 + steps * TICK;
    for _ in 0..8 {
        for (who, waiting) in bag.iter_mut().enumerate() {
            let to = if who == 0 { &mut a } else { &mut b };
            for item in waiting.iter_mut().filter(|i| !i.delivered) {
                deliver(to, item, seed, &mut stats);
            }
            waiting.clear();
        }
        send(&mut a, &mut bag[1], end, &mut stats);
        send(&mut b, &mut bag[0], end, &mut stats);
    }
    for _ in 0..4 {
        for who in [1, 0] {
            let to = if who == 0 { &mut a } else { &mut b };
            for item in bag[who].iter_mut().filter(|i| !i.delivered) {
                deliver(to, item, seed, &mut stats);
            }
            bag[who].clear();
            if who == 1 {
                send(&mut b, &mut bag[0], end, &mut stats);
            } else {
                send(&mut a, &mut bag[1], end, &mut stats);
            }
        }
    }
    for item in bag[1].iter_mut() {
        deliver(&mut b, item, seed, &mut stats);
    }
    assert_eq!(a.pq_epoch(), b.pq_epoch(), "seed {seed}: epochs differ");
    assert!(!a.pending_secret_held() || b.pending_secret_held(), "seed {seed}");
    (a.pq_epoch().unwrap(), stats)
}

#[test]
fn the_sketchs_network_on_the_real_ratchet() {
    let mut total = Stats::default();
    let (mut switches, mut none) = (0, 0);
    for seed in 1..=40 {
        let (epoch, s) = run_network(seed, 900, true);
        switches += epoch;
        none += (epoch == 0) as u32;
        total.sent += s.sent;
        total.delivered += s.delivered;
        total.repeated += s.repeated;
        total.lost += s.lost;
        total.forged += s.forged;
        total.offers += s.offers;
        total.answers += s.answers;
        total.fallbacks += s.fallbacks;
    }
    println!(
        "hostile network, 40 runs: sent {} delivered {} repeated {} lost {} forged {} offers {} answers {} \
         fallbacks {} switches {switches}",
        total.sent, total.delivered, total.repeated, total.lost, total.forged, total.offers, total.answers,
        total.fallbacks
    );
    // The run exercised what it is for.
    assert_eq!(none, 0, "every run switched at least once");
    assert!(switches >= 80, "{switches} switches");
    assert!(total.lost > 0 && total.forged > 0 && total.repeated > 0 && total.fallbacks > 0);
    assert!(total.offers > total.answers && total.answers >= switches);

    for seed in 1000..1010 {
        let (epoch, _) = run_network(seed, 900, false);
        assert!(epoch >= 2, "calm network, seed {seed}: {epoch} switches");
    }
}

/// Overdue at three unanswered offers and also past them: after a fourth
/// offer without an answer, with the peer heard after it, the mark is set.
/// Only the state after the fourth offer is checked; three offers are
/// `the_rekey_is_overdue_after_three_unanswered_offers_once_the_peer_is_heard`.
#[test]
fn the_rekey_stays_overdue_after_a_fourth_unanswered_offer() {
    let (mut a, mut b) = established();
    let t = T0 + WEEK;
    for i in 0..4 {
        let _ = a.encrypt_offer(b"o", &AD, t + i * DAY).unwrap();
    }
    assert_eq!(ini(&a).offers_unanswered, 4);
    let (h, c) = b.encrypt(b"here", &AD).unwrap();
    a.decrypt(&h, &c, &AD).unwrap();
    assert!(ini(&a).peer_heard);
    assert!(a.rekey_overdue(), "four offers and the peer heard");
}
