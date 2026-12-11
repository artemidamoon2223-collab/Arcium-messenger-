//! Tracker R-6: the prekey pair (signed prekey and PQ prekey) is rotated.
//! The prekey record (`PERSISTED_PREKEY_RECORD_V4`; version 1's V2 and V3
//! are refused), the rotation rule (`plan_rotation`), the maintenance and
//! publication note the network layer runs at the start of a round, and
//! which pair answers a handshake (`check_answerable`). The network tests
//! are in `spk_rotation.rs`.

use super::*;
use zeroize::ZeroizeOnDrop;

const P: u64 = SIGNED_PREKEY_PERIOD_SECS;
/// A time well after 1970, so that steps of a period back stay positive.
const T0: u64 = 1_800_000_000;

fn record_of(core: &ArciumCore) -> PrekeyRecord {
    unpack_prekeys(&read_record(core)).unwrap()
}

fn id_of(pair: &PrekeyPair) -> [u8; PREKEY_ID_V2_LEN] {
    pair.id()
}

fn current_spk(core: &ArciumCore) -> [u8; PREKEY_ID_V2_LEN] {
    id_of(&record_of(core).current)
}

fn prev_spk(core: &ArciumCore) -> Option<[u8; PREKEY_ID_V2_LEN]> {
    record_of(core).prev.as_ref().map(id_of)
}

/// A copy of `pair`'s secrets (a pair is not `Clone`: the copy is a test's
/// choice).
fn copy_pair(pair: &PrekeyPair) -> PrekeyPair {
    PrekeyPair::from_parts(pair.signed_prekey_sk().clone(), pair.pq_seed().clone())
}

/// A pair derives its PQ public key and its id from its seed once, however
/// often a round reads them (each expansion of the seed leaves a copy that
/// is not wiped).
#[test]
fn a_pair_derives_its_public_key_and_id_once() {
    let record = unpack_prekeys(&pack_prekeys(&PrekeyRecord::new(&Identity::generate()))).unwrap();
    let before = crate::prekeys::derivations::count();
    let id = record.current.id();
    assert_eq!(record.current.id(), id);
    let pk = record.current.pq_public_key();
    assert_eq!(prekey_id_for(WIRE_VERSION, &record.current.signed_prekey_pk(), &pk), id);
    assert_eq!(record.current.id(), id);
    let _ = record.current.pq_public_key();
    assert_eq!(crate::prekeys::derivations::count() - before, 1, "the seed was expanded once");
}

/// A pair made of the given bytes.
fn pair_of(spk: [u8; 32], seed: u8) -> PrekeyPair {
    PrekeyPair::from_parts(StaticSecret::from(spk), Zeroizing::new([seed; PQ_SEED_LEN]))
}

/// What the network layer does across two rounds a period apart: the relay
/// accepts the current pair at `at`, and the round at `at + P` rotates it.
fn rotate_by_time(core: &ArciumCore, at: u64) {
    core.note_prekeys_published(&current_spk(core), at).unwrap();
    core.maintain_prekeys(at + P).unwrap();
}

fn initiator(byte: u8) -> Arc<ArciumCore> {
    let core = fresh_core(byte);
    core.save_identity(Identity::generate()).unwrap();
    core
}

fn handshake_naming(prekey_id: [u8; PREKEY_ID_V2_LEN], opk_id: u64) -> InitiatorHandshakeV2 {
    InitiatorHandshakeV2 {
        version: WIRE_VERSION,
        identity_pk: PublicKey::from([9u8; 32]),
        ephemeral_pk: PublicKey::from(&StaticSecret::random_from_rng(&mut core_crypto::rng::os_rng())),
        prekey_id,
        opk_id,
        kem_ciphertext: [0; PQ_CIPHERTEXT_LEN],
    }
}

fn assert_no_previous_in_raw(core: &ArciumCore, after: &str) {
    let raw = read_record(core);
    assert_eq!(raw.len(), PREKEY_RECORD_V4_LEN, "{after}");
    assert_eq!(raw[97] & FLAG_PREV, 0, "{after}: no previous pair is flagged");
    assert!(
        raw[154..186].iter().chain(&raw[250..314]).all(|b| *b == 0),
        "{after}: the previous pair's bytes are gone from the record"
    );
}

// ── The record ───────────────────────────────────────────────────────────

#[test]
fn prekey_record_v4_layout_is_frozen() {
    assert_eq!(PREKEY_RECORD_V4_LEN, 314, "V3 (186 bytes) and two 64-byte seeds");
    assert_eq!(RECORD_VERSION_V4, 0x03);
    assert_eq!(PREKEYS_KEY, "prekeys/v2", "the record did not move");
    assert_eq!((FLAG_OTP, FLAG_PREV, FLAG_BORN), (0b001, 0b010, 0b100));
    assert_eq!((PUBLISHED_NOT_YET, PUBLISHED_LONG_AGO), (0, 1));
    assert_eq!(SIGNED_PREKEY_PERIOD_SECS, 604_800, "7 days (Owner, D-062)");

    let identity = Identity::generate();
    let mut record = PrekeyRecord::new(&identity);
    record.opk = Some((0x0102_0304_0506_0708, StaticSecret::from([0x11; 32])));
    record.born_opk = Some(0x0102_0304_0506_0708);
    record.published_at = 0x1112_1314_1516_1718;
    record.prev = Some(pair_of([0x22; 32], 0x44));
    let bytes = pack_prekeys(&record);
    assert_eq!(bytes.len(), 314);
    assert_eq!(bytes[0], 0x03);
    assert_eq!(&bytes[1..33], record.current.signed_prekey_sk().as_bytes());
    assert_eq!(bytes[33..97], record.signature.to_bytes());
    assert_eq!(bytes[97], FLAG_OTP | FLAG_PREV | FLAG_BORN);
    assert_eq!(bytes[98..106], 0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(bytes[106..138], [0x11; 32]);
    assert_eq!(bytes[138..146], 0x1112_1314_1516_1718u64.to_be_bytes());
    assert_eq!(bytes[146..154], 0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(bytes[154..186], [0x22; 32]);
    assert_eq!(bytes[186..250], record.current.pq_seed()[..]);
    assert_eq!(bytes[250..314], [0x44; 64]);

    let back = unpack_prekeys(&bytes).unwrap();
    assert_eq!(pack_prekeys(&back), bytes, "it reads back to the same record");
    // The signature covers the pair as SIGNED_PREKEY_OBJECT_V2.
    let object = signed_prekey_object_for(
        WIRE_VERSION,
        &PublicKey::from(&identity.dh_key),
        &identity.signing_key.verifying_key(),
        &back.signed_prekey_pk(),
        &back.current.pq_public_key(),
    );
    identity.signing_key.verifying_key().verify_strict(&object, &back.signature).unwrap();
}

/// A record a version-1 build wrote (V2, 138 bytes, or V3, 186 bytes) is
/// never read: the switch deletes it (`switch.rs`), and one found anyway is
/// refused as corrupt, so its signature over a version-1 object is never
/// published.
#[test]
fn a_version_1_prekey_record_is_refused() {
    let full = pack_prekeys(&PrekeyRecord::new(&Identity::generate())).to_vec();
    for (version, len) in [(0x01u8, 138usize), (0x02, 186)] {
        let mut b = full[..len].to_vec();
        b[0] = version;
        assert!(
            matches!(unpack_prekeys(&b), Err(CoreError::Storage { msg }) if msg.contains("unsupported")),
            "version {version:#04x}"
        );
    }
}

#[test]
fn a_malformed_prekey_record_is_refused() {
    let identity = Identity::generate();
    let mut full = PrekeyRecord::new(&identity);
    full.prev = Some(pair_of([0x22; 32], 0x44));
    full.published_at = T0;
    let full = pack_prekeys(&full).to_vec();
    let mut bare = PrekeyRecord::new(&identity);
    bare.opk = None;
    bare.born_opk = None;
    let bare = pack_prekeys(&bare).to_vec();
    assert!(unpack_prekeys(&full).is_ok() && unpack_prekeys(&bare).is_ok(), "controls");

    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for bit in 3..8 {
        let mut b = full.clone();
        b[97] |= 1 << bit;
        cases.push((format!("flag bit {bit}"), b));
    }
    for (at, what) in [
        (100, "one-time prekey"),
        (150, "birth id"),
        (170, "previous signed prekey"),
        (260, "previous PQ prekey"),
        (313, "previous PQ prekey, last byte"),
    ] {
        let mut b = bare.clone();
        b[at] = 1;
        cases.push((format!("{what} absent but not zero"), b));
    }
    let mut b = full.clone();
    b[97] &= !FLAG_OTP;
    b[98..138].fill(0);
    cases.push(("previous without a one-time prekey".into(), b));
    let mut b = full.clone();
    b[97] &= !FLAG_BORN;
    b[146..154].fill(0);
    cases.push(("previous without a birth id".into(), b));
    let mut b = full.clone();
    b[153] ^= 1;
    cases.push(("previous with another birth id".into(), b));
    for version in [0x00, 0x01, 0x02, 0x04, 0xff] {
        let mut b = full.clone();
        b[0] = version;
        cases.push((format!("version {version:#04x}"), b));
    }
    for len in [0, 1, 137, 138, 185, 186, 313, 315] {
        let mut b = full.clone();
        b.resize(len, 0);
        cases.push((format!("{len} bytes"), b));
    }
    for (what, bytes) in cases {
        assert!(
            matches!(unpack_prekeys(&bytes), Err(CoreError::Storage { .. })),
            "{what} must be refused"
        );
    }
}

/// The secrets of a record wipe themselves when dropped. x25519-dalek 3
/// always gives `StaticSecret` a `Drop`, which zeroizes the key only with its
/// `zeroize` feature, and implements the `ZeroizeOnDrop` marker only then; so
/// the marker on every secret is what pins the wipe (the drop-glue check
/// alone would hold without it), and the packed record is a wiping buffer.
/// The PQ prekey seeds are `Zeroizing` arrays. That the drop really wipes is
/// read from the dependencies' source, not observed.
#[test]
fn the_record_secrets_are_wiping_types() {
    fn is_wiping<T: ZeroizeOnDrop>(_: &T) {}
    let mut record = PrekeyRecord::new(&Identity::generate());
    record.prev = Some(pair_of([0x22; 32], 0x44));
    is_wiping(record.current.signed_prekey_sk());
    is_wiping(record.current.pq_seed());
    is_wiping(record.prev.as_ref().unwrap().signed_prekey_sk());
    is_wiping(record.prev.as_ref().unwrap().pq_seed());
    is_wiping(&record.opk.as_ref().unwrap().1);
    assert!(std::mem::needs_drop::<StaticSecret>(), "a Drop runs for every secret");
    is_wiping(&pack_prekeys(&record));
}

// ── The rotation rule ────────────────────────────────────────────────────

#[test]
fn plan_rotation_table() {
    let identity = Identity::generate();
    let at = |published_at: u64, born: Option<u64>, opk: Option<u64>| {
        let mut r = PrekeyRecord::new(&identity);
        r.published_at = published_at;
        r.born_opk = born;
        r.opk = opk.map(|id| (id, StaticSecret::random_from_rng(&mut core_crypto::rng::os_rng())));
        r
    };
    let keep = Some(Rotation { keep_previous: true });
    let drop = Some(Rotation { keep_previous: false });

    // (E): the one-time prekey changed, whatever the clock says.
    for now in [0, T0, u64::MAX] {
        assert_eq!(plan_rotation(&at(0, Some(1), Some(2)), now), drop, "E, now {now}");
        assert_eq!(plan_rotation(&at(T0, Some(1), None), now), drop, "E, consumed, now {now}");
        assert_eq!(plan_rotation(&at(T0, None, Some(1)), now), drop, "E, new, now {now}");
    }
    // Not yet published: never due by time.
    for now in [0, 1, T0, T0 + 10 * P, u64::MAX] {
        assert_eq!(plan_rotation(&at(0, Some(1), Some(1)), now), None, "unpublished, now {now}");
    }
    // A period in either direction, and not a second less.
    let published = at(T0, Some(1), Some(1));
    assert_eq!(plan_rotation(&published, T0), None);
    assert_eq!(plan_rotation(&published, T0 + P - 1), None);
    assert_eq!(plan_rotation(&published, T0 + P), keep);
    assert_eq!(plan_rotation(&published, T0 - (P - 1)), None);
    assert_eq!(plan_rotation(&published, T0 - P), keep);
    // Without a one-time prekey nothing could be answered under it.
    assert_eq!(plan_rotation(&at(T0, None, None), T0 + P), drop);
    assert_eq!(plan_rotation(&at(T0, None, None), T0), None);
    // Published at a clock reading of 0 (recorded as 1).
    assert_eq!(plan_rotation(&at(1, Some(1), Some(1)), 0), None);
    assert_eq!(plan_rotation(&at(1, Some(1), Some(1)), P + 1), keep);
    // No overflow at the ends.
    assert_eq!(plan_rotation(&at(u64::MAX, Some(1), Some(1)), 0), keep);
    assert_eq!(plan_rotation(&at(1, Some(1), Some(1)), u64::MAX), keep);
    assert_eq!(plan_rotation(&at(u64::MAX, Some(1), Some(1)), u64::MAX), None);
}

#[test]
fn a_time_rotation_keeps_the_previous_and_the_one_time_prekey() {
    let (bob, old_bundle) = peer_with_prekeys(2);
    let before = record_of(&bob);
    let alice = initiator(3);
    pin_both(&alice, &bob);
    let old_hs = alice.establish_session_initiator(1, old_bundle.clone()).unwrap();

    rotate_by_time(&bob, T0);
    let after = record_of(&bob);
    assert_ne!(id_of(&after.current), id_of(&before.current));
    assert_eq!(after.prev.as_ref().map(id_of), Some(id_of(&before.current)));
    assert_eq!(after.opk_id(), before.opk_id(), "the one-time prekey is kept");
    assert_eq!(after.born_opk, after.opk_id());
    assert_eq!(after.published_at, PUBLISHED_NOT_YET);

    let new_bundle = bob.export_prekey_bundle().unwrap();
    assert_ne!(new_bundle, old_bundle);
    assert_eq!(new_bundle[164..204], old_bundle[164..204], "same one-time prekey");
    let carol = initiator(4);
    pin_both(&carol, &bob);
    carol
        .establish_session_initiator(1, new_bundle)
        .expect("the new pair's signature verifies");
    bob.establish_session_responder(1, old_hs)
        .expect("a handshake from the old bundle is answered under the previous key");
}

#[test]
fn maintenance_is_idempotent_and_an_unpublished_key_does_not_age() {
    let (bob, _) = peer_with_prekeys(5);
    let start = read_record(&bob);
    for now in [T0, T0, T0 + P, T0 + 100 * P, 0] {
        bob.maintain_prekeys(now).unwrap();
        assert_eq!(read_record(&bob), start, "nothing is due at {now}");
    }
    bob.note_prekeys_published(&current_spk(&bob), T0).unwrap();
    let published = read_record(&bob);
    bob.maintain_prekeys(T0 + P - 1).unwrap();
    assert_eq!(read_record(&bob), published);
    bob.maintain_prekeys(T0 + P).unwrap();
    let rotated = read_record(&bob);
    assert_ne!(rotated, published);
    bob.maintain_prekeys(T0 + P).unwrap();
    bob.maintain_prekeys(T0 + 50 * P).unwrap();
    assert_eq!(read_record(&bob), rotated, "the new key is not published yet");
}

/// The clock rule as coded: a rotation when the clock reads a period or
/// more from the publication, in either direction. A key three days old
/// rotates once the clock reads four days ahead, and only once it reads a
/// period and three days back; a smaller step back delays the next
/// rotation. Every early rotation, forward or back, drops the older
/// previous key early, and a jump of a period ahead set right at once
/// rotates once more (the new key is aged from the jumped clock).
#[test]
fn a_clock_step_rotates_only_a_period_from_the_publication_in_either_direction() {
    const DAY: u64 = 24 * 60 * 60;
    let (bob, _) = peer_with_prekeys(6);
    rotate_by_time(&bob, T0 - P); // now: current K1, previous K0
    let (k0, k1) = (prev_spk(&bob).unwrap(), current_spk(&bob));
    bob.note_prekeys_published(&k1, T0).unwrap(); // K1 published at T0
    let published = read_record(&bob);
    let now = T0 + 3 * DAY; // K1 is three days old

    for (clock, what) in [
        (now - P, "a period back"),
        (T0 - (P - 1), "a period and three days back, less a second"),
        (now + 4 * DAY - 1, "four days ahead, less a second"),
    ] {
        bob.maintain_prekeys(clock).unwrap();
        assert_eq!(read_record(&bob), published, "{what}: not rotated");
    }

    bob.maintain_prekeys(now + 4 * DAY).unwrap();
    assert_ne!(current_spk(&bob), k1, "four days ahead rotates");
    assert_eq!(prev_spk(&bob), Some(k1), "and keeps K1 as the previous key");
    assert_ne!(prev_spk(&bob), Some(k0), "K0 is dropped early, forward too");
    let k2 = current_spk(&bob);
    bob.note_prekeys_published(&k2, now + 4 * DAY).unwrap();
    let rotated = read_record(&bob);
    bob.maintain_prekeys(now).unwrap();
    assert_eq!(read_record(&bob), rotated, "four days back again only delays");

    // A jump of a full period ahead, set right at once, rotates twice.
    let (carol, _) = peer_with_prekeys(30);
    let first = current_spk(&carol);
    carol.note_prekeys_published(&first, T0).unwrap();
    carol.maintain_prekeys(T0 + P).unwrap();
    let second = current_spk(&carol);
    assert_ne!(second, first, "a period ahead rotates");
    carol.note_prekeys_published(&second, T0 + P).unwrap();
    carol.maintain_prekeys(T0).unwrap();
    assert_ne!(current_spk(&carol), second, "setting the clock right rotates once more");
    assert_eq!(prev_spk(&carol), Some(second), "and drops the first key early");

    // A key published just now rotates a full period back.
    let (dave, _) = peer_with_prekeys(31);
    let first = current_spk(&dave);
    dave.note_prekeys_published(&first, T0).unwrap();
    dave.maintain_prekeys(T0 - P).unwrap();
    assert_ne!(current_spk(&dave), first);
    assert_eq!(prev_spk(&dave), Some(first));
}

#[test]
fn note_published_only_for_the_current_key_and_only_once() {
    let (bob, _) = peer_with_prekeys(7);
    let unpublished = read_record(&bob);
    bob.note_prekeys_published(&[0xAB; PREKEY_ID_V2_LEN], T0).unwrap();
    assert_eq!(read_record(&bob), unpublished, "another key's publication is not recorded");
    bob.note_prekeys_published(&current_spk(&bob), T0).unwrap();
    assert_eq!(record_of(&bob).published_at, T0);
    bob.note_prekeys_published(&current_spk(&bob), T0 + 5).unwrap();
    assert_eq!(record_of(&bob).published_at, T0, "only the first acceptance counts");

    let (carol, _) = peer_with_prekeys(8);
    carol.note_prekeys_published(&current_spk(&carol), 0).unwrap();
    assert_eq!(
        record_of(&carol).published_at,
        PUBLISHED_LONG_AGO,
        "a clock before 1970 still records the publication"
    );
}

// ── One-time-prekey changes ──────────────────────────────────────────────

/// After each writer that changes the one-time prekey, the next maintenance
/// rotates the signed prekey and keeps no previous key ((E)): every bundle
/// that named the old signed prekey named a one-time prekey this device no
/// longer holds.
#[test]
fn a_one_time_prekey_change_rotates_at_the_next_maintenance_without_a_previous() {
    let check = |core: &ArciumCore, before: [u8; PREKEY_ID_V2_LEN], what: &str| {
        let mid = record_of(core);
        assert_eq!(id_of(&mid.current), before, "{what}: not rotated by the writer");
        assert_ne!(mid.opk_id(), mid.born_opk, "{what}: the one-time prekey changed");
        core.note_prekeys_published(&before, T0).unwrap();
        core.maintain_prekeys(T0).unwrap();
        let after = record_of(core);
        assert_ne!(id_of(&after.current), before, "{what}: rotated (E)");
        assert!(after.prev.is_none(), "{what}: no previous key kept");
        assert_eq!(after.born_opk, after.opk_id(), "{what}");
        assert_eq!(after.published_at, PUBLISHED_NOT_YET, "{what}");
    };

    // A first contact promoted.
    let (bob, bundle) = peer_with_prekeys(9);
    let alice = initiator(10);
    pin_both(&alice, &bob);
    let hs = alice.establish_session_initiator(1, bundle).unwrap();
    bob.establish_session_responder(1, hs).unwrap();
    let before = current_spk(&bob);
    bob.decrypt_message(1, alice.encrypt_message(1, b"hi".to_vec()).unwrap()).unwrap();
    check(&bob, before, "promotion");

    // This device's own session confirmed (`replace_prekey_on_confirm`).
    let (alice, _) = peer_with_prekeys(11);
    let (bob, bob_bundle) = peer_with_prekeys(12);
    pin_both(&alice, &bob);
    let hs = alice.establish_session_initiator(1, bob_bundle).unwrap();
    bob.establish_session_responder(1, hs).unwrap();
    bob.decrypt_message(1, alice.encrypt_message(1, b"hi".to_vec()).unwrap()).unwrap();
    let before = current_spk(&alice);
    alice.decrypt_message(1, bob.encrypt_message(1, b"answer".to_vec()).unwrap()).unwrap();
    check(&alice, before, "confirmation");

    // The one-time replacement of option B on a store without its mark.
    let (bob, _) = peer_with_prekeys(13);
    let before = current_spk(&bob);
    bob.replace_prekey_once().unwrap();
    check(&bob, before, "option B replacement");
}

/// Every writer that replaces the one-time prekey removes the previous
/// signed prekey from the record it writes, also when the handshake was
/// answered under it.
#[test]
fn every_one_time_prekey_writer_drops_the_previous() {
    // A promotion under the current key, and under the previous one.
    for under_previous in [false, true] {
        let (bob, old_bundle) = peer_with_prekeys(14);
        let alice = initiator(15);
        pin_both(&alice, &bob);
        let bundle = if under_previous {
            old_bundle
        } else {
            rotate_by_time(&bob, T0);
            bob.export_prekey_bundle().unwrap()
        };
        let hs = alice.establish_session_initiator(1, bundle).unwrap();
        if under_previous {
            rotate_by_time(&bob, T0);
        }
        assert!(record_of(&bob).prev.is_some(), "control");
        bob.establish_session_responder(1, hs).unwrap();
        bob.decrypt_message(1, alice.encrypt_message(1, b"hi".to_vec()).unwrap()).unwrap();
        assert_no_previous_in_raw(&bob, &format!("promotion, under previous: {under_previous}"));
    }

    // A confirmation of this device's own session.
    let (bob, _) = peer_with_prekeys(16);
    let (carol, carol_bundle) = peer_with_prekeys(17);
    pin_both(&bob, &carol);
    let hs = bob.establish_session_initiator(1, carol_bundle).unwrap();
    carol.establish_session_responder(1, hs).unwrap();
    carol.decrypt_message(1, bob.encrypt_message(1, b"hi".to_vec()).unwrap()).unwrap();
    rotate_by_time(&bob, T0);
    assert!(record_of(&bob).prev.is_some(), "control");
    bob.decrypt_message(1, carol.encrypt_message(1, b"answer".to_vec()).unwrap()).unwrap();
    assert_no_previous_in_raw(&bob, "confirmation");

    // The one-time replacement of option B.
    let (bob, _) = peer_with_prekeys(18);
    rotate_by_time(&bob, T0);
    assert!(record_of(&bob).prev.is_some(), "control");
    bob.replace_prekey_once().unwrap();
    assert_no_previous_in_raw(&bob, "option B replacement");
}

// ── Which key answers ────────────────────────────────────────────────────

#[test]
fn check_answerable_selects_current_or_previous() {
    let identity = Identity::generate();
    let mut record = PrekeyRecord::new(&identity);
    let held = record.opk_id().unwrap();
    let old = id_of(&record.current);
    rotate_signed_prekey(&mut record, &identity, Rotation { keep_previous: true });
    let current = id_of(&record.current);
    let other = [0xEE; PREKEY_ID_V2_LEN];

    let ask = |r: &PrekeyRecord, pair, opk| check_answerable(r, &handshake_naming(pair, opk));
    assert!(matches!(ask(&record, current, held), Ok(Spk::Current)));
    assert!(matches!(ask(&record, old, held), Ok(Spk::Previous)));
    assert!(matches!(ask(&record, other, held), Err(CoreError::StaleSignedPrekey)));
    // A pair id made of the signed prekey alone (version 1's `spk_id`
    // role) names no pair.
    let spk_only = core_crypto::spk_id::spk_id(record.signed_prekey_pk().as_bytes());
    assert!(matches!(ask(&record, spk_only, held), Err(CoreError::StaleSignedPrekey)));
    // X-6 under the previous pair, as under the current one.
    assert!(matches!(
        ask(&record, old, held ^ 1),
        Err(CoreError::OneTimePrekeyUnavailable { opk_id }) if opk_id == held ^ 1
    ));
    // Only with the one-time prekey it was published with (not a state any
    // writer leaves; the check does not rely on that).
    let mut changed = PrekeyRecord::new(&identity);
    changed.prev = Some(copy_pair(record.prev.as_ref().unwrap()));
    let new_opk = changed.opk_id().unwrap();
    changed.born_opk = Some(new_opk ^ 1);
    assert!(matches!(ask(&changed, old, new_opk), Err(CoreError::StaleSignedPrekey)));
    let mut none = PrekeyRecord::new(&identity);
    none.prev = Some(copy_pair(record.prev.as_ref().unwrap()));
    none.opk = None;
    none.born_opk = None;
    assert!(matches!(ask(&none, old, held), Err(CoreError::StaleSignedPrekey)));
    let current_of_none = id_of(&none.current);
    assert!(matches!(
        ask(&none, current_of_none, held),
        Err(CoreError::OneTimePrekeyUnavailable { .. })
    ));
    // An id collision resolves to the current pair.
    let mut same = PrekeyRecord::new(&identity);
    same.prev = Some(copy_pair(&same.current));
    let both = id_of(&same.current);
    assert!(matches!(ask(&same, both, same.opk_id().unwrap()), Ok(Spk::Current)));
    assert!(same.pair(Spk::Previous).is_ok());
    assert!(matches!(
        PrekeyRecord::new(&identity).pair(Spk::Previous),
        Err(CoreError::StaleSignedPrekey)
    ));
}

/// A handshake built from the bundle before a rotation is recorded, and its
/// first message creates the session: the one-time prekey is consumed and
/// the previous key leaves the record in the same write. The session is
/// the initiator's (it answers).
#[test]
fn a_handshake_under_the_previous_is_recorded_and_promoted() {
    let (bob, old_bundle) = peer_with_prekeys(19);
    let alice = initiator(20);
    pin_both(&alice, &bob);
    let hs = alice.establish_session_initiator(1, old_bundle).unwrap();
    rotate_by_time(&bob, T0);
    let rotated = record_of(&bob);
    bob.establish_session_responder(1, hs).unwrap();
    assert_eq!(read_record(&bob), pack_prekeys(&rotated).to_vec(), "recording consumes nothing");

    let first = alice.encrypt_message(1, b"under the previous key".to_vec()).unwrap();
    assert_eq!(bob.decrypt_message(1, first).unwrap(), b"under the previous key");
    let after = record_of(&bob);
    assert_ne!(after.opk_id(), rotated.opk_id(), "the one-time prekey is consumed");
    assert!(after.prev.is_none(), "and the previous key with it");
    assert_eq!(id_of(&after.current), id_of(&rotated.current));
    assert_eq!(after.born_opk, rotated.born_opk, "due for (E) at the next round");
    let reply = bob.encrypt_message(1, b"reply".to_vec()).unwrap();
    assert_eq!(alice.decrypt_message(1, reply).unwrap(), b"reply");
}

/// Two rotations after the bundle it was built from, a handshake is
/// refused when it is recorded and when its first message arrives, the
/// record is untouched by the refusals, and the old signed prekey is
/// nowhere in the record. The database file holds the record only
/// encrypted, so the check of the raw file shows only that the secret is
/// not stored in the clear; whether SQLite's `secure_delete` overwrites
/// the old cell on an update is not shown here.
#[test]
fn a_signed_prekey_past_its_grace_is_refused_and_absent_from_the_store() {
    let dir = tempfile::tempdir().unwrap().keep();
    let path = dir.join("db").to_str().unwrap().to_string();
    let bob = ArciumCore::new(path.clone(), key32(21)).unwrap();
    bob.save_identity(Identity::generate()).unwrap();
    bob.establish_prekeys().unwrap();
    let old_bundle = bob.export_prekey_bundle().unwrap();
    let old_secret = record_of(&bob).current.signed_prekey_sk().to_bytes();
    let old_seed = **record_of(&bob).current.pq_seed();
    let alice = initiator(22);
    let carol = initiator(23);
    pin_both(&alice, &bob);
    pin_both(&carol, &bob);
    let alice_hs = alice.establish_session_initiator(1, old_bundle.clone()).unwrap();
    let carol_hs = carol.establish_session_initiator(2, old_bundle).unwrap();

    // Carol's handshake is recorded while still answerable.
    rotate_by_time(&bob, T0);
    bob.establish_session_responder(2, carol_hs).unwrap();
    rotate_by_time(&bob, T0 + P);
    assert!(record_of(&bob).prev.is_some(), "the next key is the previous one now");

    let before = read_record(&bob);
    assert!(matches!(
        bob.establish_session_responder(1, alice_hs),
        Err(CoreError::StaleSignedPrekey)
    ));
    let carol_first = carol.encrypt_message(2, b"too late".to_vec()).unwrap();
    assert!(matches!(
        bob.receive_message(2, carol_first),
        Err(CoreError::StaleSignedPrekey)
    ));
    assert_eq!(read_record(&bob), before, "a refusal writes nothing");

    let record = read_record(&bob);
    assert!(!record.windows(32).any(|w| w == old_secret), "not in the record");
    assert!(!record.windows(64).any(|w| w == old_seed), "nor its PQ prekey seed");
    drop(bob);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(32).any(|w| w == old_secret), "not in the clear on disk");
    assert!(!raw.windows(64).any(|w| w == old_seed), "nor its PQ prekey seed");
}

/// A first message under the previous key authenticates beside an own
/// unconfirmed session (a simultaneous start) and beside an established
/// session (a restart, option B); two rotations later it does not.
#[test]
fn beside_an_own_session_and_beside_an_established_session_a_first_message_under_the_previous_authenticates(
) {
    // Beside an own unconfirmed session.
    let (alice, alice_bundle) = peer_with_prekeys(24);
    let (bob, bob_bundle) = peer_with_prekeys(25);
    pin_both(&alice, &bob);
    alice.establish_session_initiator(1, bob_bundle.clone()).unwrap();
    let bob_hs = bob.establish_session_initiator(1, alice_bundle).unwrap();
    rotate_by_time(&alice, T0);
    alice.record_handshake_beside(1, &bob_hs).unwrap();
    let bob_first = bob.encrypt_message(1, b"under bob's session".to_vec()).unwrap();
    let bob_pk: [u8; 32] = bob_bundle[4..36].try_into().unwrap();
    assert!(alice.beside_authenticates(1, &bob_pk, &bob_first).unwrap());
    rotate_by_time(&alice, T0 + P);
    assert!(
        !alice.beside_authenticates(1, &bob_pk, &bob_first).unwrap(),
        "past its grace"
    );

    // Beside an established session.
    let (alice, _) = peer_with_prekeys(26);
    let (bob, bob_bundle) = peer_with_prekeys(27);
    pin_both(&alice, &bob);
    let hs = alice.establish_session_initiator(1, bob_bundle.clone()).unwrap();
    bob.establish_session_responder(1, hs).unwrap();
    bob.decrypt_message(1, alice.encrypt_message(1, b"hi".to_vec()).unwrap()).unwrap();
    alice.decrypt_message(1, bob.encrypt_message(1, b"answer".to_vec()).unwrap()).unwrap();
    alice.maintain_prekeys(T0).unwrap(); // (E): the confirmation replaced her one-time prekey.
    // Bob's keys on a second database, as after a reinstall.
    let restarted = fresh_core(28);
    restarted.save_identity(bob.load_identity().unwrap().unwrap()).unwrap();
    pin(&restarted, &alice);
    let restart = restarted
        .establish_session_initiator(1, alice.export_prekey_bundle().unwrap())
        .unwrap();
    rotate_by_time(&alice, T0);
    alice.record_handshake_beside(1, &restart).unwrap();
    let first = restarted.encrypt_message(1, b"restart".to_vec()).unwrap();
    let bob_pk: [u8; 32] = bob_bundle[4..36].try_into().unwrap();
    assert!(alice.beside_authenticates(1, &bob_pk, &first).unwrap());
}

/// Two instances on one database (an in-process stand-in for two
/// processes): the record is created once and a due rotation happens once.
/// The second instance runs its maintenance while the first holds its
/// transaction, just before it writes: it reads the old record and finds
/// work due, and its transaction, which begins only after the first one
/// committed, must find the first one's record and write nothing. (If it planned from the read outside its transaction,
/// it would write a second record over the first.)
#[test]
fn two_instances_create_prekeys_once_and_rotate_once() {
    let path = tempfile::tempdir().unwrap().keep().join("db").to_str().unwrap().to_string();
    let a = ArciumCore::new(path.clone(), key32(29)).unwrap();
    a.save_identity(Identity::generate()).unwrap();
    let b = ArciumCore::new(path, key32(29)).unwrap();

    let race = |now: u64| {
        let other = b.clone();
        let started = Arc::new(std::sync::Mutex::new(None));
        let slot = started.clone();
        crate::prekey_hooks::set_before_maintenance_write(move || {
            let (read, has_read) = std::sync::mpsc::channel();
            let handle = std::thread::spawn(move || {
                crate::prekey_hooks::set_after_plain_read(move || read.send(()).unwrap());
                other.maintain_prekeys(now).unwrap()
            });
            // The other instance has read the record as it was before this
            // transaction writes and found work due; its own transaction
            // begins once this one has committed.
            has_read
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the other instance read the record first");
            *slot.lock().unwrap() = Some(handle);
        });
        let a_wrote = a.maintain_prekeys(now).unwrap();
        let handle = started.lock().unwrap().take().expect("the hook ran");
        let b_wrote = handle.join().unwrap();
        (a_wrote, b_wrote)
    };

    assert_eq!(race(T0), (true, false), "created once");
    let created = read_record(&a);
    let first = current_spk(&a);
    a.note_prekeys_published(&first, T0).unwrap();
    b.note_prekeys_published(&first, T0 + 1).unwrap();
    assert_eq!(record_of(&a).published_at, T0, "recorded once");

    assert_eq!(race(T0 + P), (true, false), "rotated once");
    let after = record_of(&a);
    assert_ne!(read_record(&a), created);
    assert_ne!(id_of(&after.current), first);
    assert_eq!(after.prev.as_ref().map(id_of), Some(first));
    assert!(!b.maintain_prekeys(T0 + P).unwrap(), "nothing due any more");
}
