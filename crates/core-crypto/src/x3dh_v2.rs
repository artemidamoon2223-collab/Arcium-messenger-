//! X3DH version 2: the version-1 key agreement with ML-KEM-1024 added the way
//! PQXDH adds a KEM, and every public value bound through a transcript hash.
//!
//! This implements sections 4 and 5 of `docs/PQ-HANDSHAKE-V2-DESIGN.md`
//! (step 2 of its section 10). The bundle and handshake wire formats, the
//! prekey record, the pinned-card lookup and the switch from version 1 are
//! in `crates/mobile-ffi`. Version 1 (`crate::x3dh`) is unchanged.
//!
//! What it adds to version 1:
//!
//! - an ML-KEM-1024 "PQ prekey" beside the signed prekey, covered by the same
//!   signature ([`signed_prekey_object_v2`]);
//! - the KEM shared secret `SS` appended to the four X25519 outputs in the
//!   HKDF input, so the root key stays secret if either part does (an
//!   assumption about HKDF, not something this code shows: design section 5);
//! - a fixed-length transcript `T` of every public value, including both
//!   pinned identity cards, hashed into the HKDF `info`;
//! - a mandatory one-time prekey: `DH4` is always present.
//!
//! The session AD stays `IK_A ‖ IK_B` (64 bytes), as in version 1.
//!
//! Version 3 (`docs/PQ-REKEY-V3-DESIGN.md`, section 4.1) keeps every layout
//! and length of version 2 and changes only the version and suite bytes and
//! the four labels. The functions ending in `_for` take the version as
//! [`HandshakeVersion`]; the `_v2` functions are those with
//! [`HandshakeVersion::V2`] and are what the application calls. Nothing
//! outside `core-crypto` calls version 3 yet (step 3 of that design's
//! section 15).

use crate::rng::os_rng;
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey1024, Encapsulate, EncapsulationKey1024, Key,
    MlKem1024, Seed,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// `protocol_version` of version 2.
pub const PROTOCOL_VERSION_V2: u8 = 0x02;
/// `cipher_suite` of version 2: X25519 · Ed25519 · ML-KEM-1024 ·
/// XChaCha20-Poly1305 · HKDF-SHA256. Version 2 has no other suite.
pub const CIPHER_SUITE_V2: u8 = 0x02;
/// `protocol_version` of version 3 (`docs/PQ-REKEY-V3-DESIGN.md`, 4.1).
pub const PROTOCOL_VERSION_V3: u8 = 0x03;
/// `cipher_suite` of version 3: X25519 · Ed25519 · ML-KEM-1024 (first contact
/// and rekey) · XChaCha20-Poly1305 · HKDF-SHA256.
pub const CIPHER_SUITE_V3: u8 = 0x03;

/// Key type byte of an X25519 public key (design section 8, rule 4).
pub const KEY_TYPE_X25519: u8 = 0x01;
/// Key type byte of an Ed25519 public key.
pub const KEY_TYPE_ED25519: u8 = 0x02;
/// Key type byte of an ML-KEM-1024 encapsulation key.
pub const KEY_TYPE_ML_KEM_1024: u8 = 0x03;

/// Length of an ML-KEM-1024 encapsulation key (FIPS 203: 384·k + 32, k = 4).
pub const PQ_PUBLIC_KEY_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext.
pub const PQ_CIPHERTEXT_LEN: usize = 1568;
/// Length of the ML-KEM seed `d ‖ z` a PQ prekey secret is kept as.
pub const PQ_SEED_LEN: usize = 64;

/// Length of [`signed_prekey_object_v2`]; the same in version 3.
pub const SIGNED_PREKEY_OBJECT_V2_LEN: usize = 1688;
/// Length of [`prekey_id_v2`]; the same in version 3.
pub const PREKEY_ID_V2_LEN: usize = 8;
/// Length of the transcript `T` (design section 5); the same in version 3.
pub const TRANSCRIPT_V2_LEN: usize = 3403;

/// Domain of [`signed_prekey_object_v2`], 18 bytes.
const SPK_OBJECT_DOMAIN_V2: &[u8; 18] = b"arcium/x3dh-spk/v2";
/// Domain of [`prekey_id_v2`], 24 bytes.
const PREKEY_ID_DOMAIN_V2: &[u8; 24] = b"arcium/x3dh-prekey-id/v2";
/// Domain of the transcript `T`, 25 bytes.
const TRANSCRIPT_DOMAIN_V2: &[u8; 25] = b"arcium/x3dh-transcript/v2";
/// First part of the HKDF `info` of the root key, 19 bytes.
const ROOT_INFO_DOMAIN_V2: &[u8; 19] = b"arcium/x3dh-root/v2";

/// The four labels of version 3, the same lengths as version 2's (the array
/// types hold them to that).
const SPK_OBJECT_DOMAIN_V3: &[u8; 18] = b"arcium/x3dh-spk/v3";
const PREKEY_ID_DOMAIN_V3: &[u8; 24] = b"arcium/x3dh-prekey-id/v3";
const TRANSCRIPT_DOMAIN_V3: &[u8; 25] = b"arcium/x3dh-transcript/v3";
const ROOT_INFO_DOMAIN_V3: &[u8; 19] = b"arcium/x3dh-root/v3";

/// A version of the first contact. Version 2 and version 3 share every
/// layout; a version names the two bytes and the four labels that go into
/// the signed object, the prekey id, the transcript and the root key's
/// `info` (Rule V of `docs/PQ-VERSION-FLOOR-DESIGN.md`). The two versions
/// give different signed objects, prekey ids, transcripts and root-key
/// `info` for the same keys, so a bundle signed under one does not verify
/// under the other and a handshake answered under the other gives another
/// root key (tests in `x3dh_v2/tests_v3.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeVersion {
    V2,
    V3,
}

impl HandshakeVersion {
    /// The version's `protocol_version` byte.
    pub const fn protocol_version(self) -> u8 {
        self.params().protocol_version
    }

    /// The version's `cipher_suite` byte.
    pub const fn cipher_suite(self) -> u8 {
        self.params().cipher_suite
    }

    const fn params(self) -> &'static Params {
        match self {
            HandshakeVersion::V2 => &PARAMS_V2,
            HandshakeVersion::V3 => &PARAMS_V3,
        }
    }
}

/// The bytes and labels of one version. Private: a mix of two versions can be
/// built only by this module's tests.
struct Params {
    protocol_version: u8,
    cipher_suite: u8,
    spk_object_domain: &'static [u8; 18],
    prekey_id_domain: &'static [u8; 24],
    transcript_domain: &'static [u8; 25],
    root_info_domain: &'static [u8; 19],
}

const PARAMS_V2: Params = Params {
    protocol_version: PROTOCOL_VERSION_V2,
    cipher_suite: CIPHER_SUITE_V2,
    spk_object_domain: SPK_OBJECT_DOMAIN_V2,
    prekey_id_domain: PREKEY_ID_DOMAIN_V2,
    transcript_domain: TRANSCRIPT_DOMAIN_V2,
    root_info_domain: ROOT_INFO_DOMAIN_V2,
};

const PARAMS_V3: Params = Params {
    protocol_version: PROTOCOL_VERSION_V3,
    cipher_suite: CIPHER_SUITE_V3,
    spk_object_domain: SPK_OBJECT_DOMAIN_V3,
    prekey_id_domain: PREKEY_ID_DOMAIN_V3,
    transcript_domain: TRANSCRIPT_DOMAIN_V3,
    root_info_domain: ROOT_INFO_DOMAIN_V3,
};

#[derive(Debug, Error)]
pub enum X3dhV2Error {
    #[error("signed prekey signature verification failed")]
    BadSignature,
    /// A Diffie-Hellman output was all zeros: one of the peer's X25519 public
    /// keys has low order (tracker R-24), as in version 1.
    #[error("a peer public key has low order")]
    LowOrderKey,
    /// A received ML-KEM-1024 encapsulation key has the wrong length or fails
    /// the encapsulation key check of FIPS 203, section 7.2.
    #[error("invalid ML-KEM-1024 encapsulation key")]
    InvalidPqKey,
    /// A received ML-KEM-1024 ciphertext is not exactly 1568 bytes. A
    /// ciphertext of the right length is never refused: decapsulation rejects
    /// implicitly, giving another shared secret.
    #[error("ML-KEM-1024 ciphertext has the wrong length")]
    WrongCiphertextLength,
    /// The bundle's identity key or signing key is not the one on the
    /// responder's pinned card (design section 5). Checked before the
    /// signature and before any key is derived.
    #[error("bundle identity does not match the pinned card")]
    IdentityMismatch,
}

/// The two identity keys of a pinned contact card: the X25519 identity key
/// and the Ed25519 signing key a user verified out of band. Both cards of an
/// exchange enter the transcript, taken from the cards, not from the bundle.
/// [`x3dh_initiate_v2`] refuses a bundle whose keys differ from the
/// responder's card. Looking the card up in the store, and refusing a peer
/// that is not pinned, is the caller's job (design section 5; not part of
/// this step).
#[derive(Clone, Copy, Debug)]
pub struct PinnedIdentity {
    pub identity_pk: PublicKey,
    pub signing_pk: VerifyingKey,
}

/// The secret of a PQ prekey, kept as the 64-byte ML-KEM seed `d ‖ z`
/// (FIPS 203 ML-KEM.KeyGen_internal), which is wiped on drop. The expanded
/// decapsulation key is made from it for each use and wiped by `ml_kem`.
pub struct PqPrekeySecret {
    seed: Zeroizing<[u8; PQ_SEED_LEN]>,
}

impl PqPrekeySecret {
    /// A fresh seed from the operating system's random number generator.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; PQ_SEED_LEN]);
        OsRng.fill_bytes(&mut seed[..]);
        Self { seed }
    }

    /// The secret kept as `seed` (`d ‖ z`), e.g. read back from storage.
    pub fn from_seed(seed: Zeroizing<[u8; PQ_SEED_LEN]>) -> Self {
        Self { seed }
    }

    /// Expands the seed. `ml_kem` takes the seed by value; that copy is not
    /// wiped here (as in `hybrid.rs`), the key it builds wipes its `d`, `z`
    /// and decryption key on drop. A handshake expands it once.
    fn decapsulation_key(&self) -> DecapsulationKey1024 {
        let mut seed = Zeroizing::new(Seed::default());
        seed.copy_from_slice(&self.seed[..]);
        DecapsulationKey1024::from_seed(*seed)
    }

    /// The encapsulation key, derived from the seed.
    pub fn public_key(&self) -> PqPublicKey {
        public_key_of(&self.decapsulation_key())
    }

    /// ML-KEM-1024.Decaps with this secret, and the encapsulation key of the
    /// same seed, for the rekey inside the ratchet (`crate::ratchet`). The
    /// seed is expanded once for both. Any ciphertext of this length gives a
    /// shared secret (implicit rejection).
    pub(crate) fn decapsulate_with_public_key(
        &self,
        kem_ciphertext: &[u8; PQ_CIPHERTEXT_LEN],
    ) -> (Zeroizing<[u8; 32]>, PqPublicKey) {
        let dk = self.decapsulation_key();
        let ss = decapsulate(&dk, kem_ciphertext).expect("the length is fixed by the type");
        (ss, public_key_of(&dk))
    }
}

/// The encapsulation key of an expanded decapsulation key.
fn public_key_of(dk: &DecapsulationKey1024) -> PqPublicKey {
    let ek = dk.encapsulation_key().clone();
    let mut bytes = [0u8; PQ_PUBLIC_KEY_LEN];
    bytes.copy_from_slice(&ml_kem::KeyExport::to_bytes(&ek));
    PqPublicKey { bytes, ek }
}

/// ML-KEM-1024.Decaps. Refuses a ciphertext of the wrong length; any
/// ciphertext of the right length gives a shared secret (implicit rejection:
/// a modified one gives an unrelated secret).
fn decapsulate(
    dk: &DecapsulationKey1024,
    kem_ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, X3dhV2Error> {
    let ct: Ciphertext<MlKem1024> = kem_ciphertext
        .try_into()
        .map_err(|_| X3dhV2Error::WrongCiphertextLength)?;
    let mut ss = dk.decapsulate(&ct);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ss);
    ss.zeroize();
    Ok(out)
}

/// Formatting never shows the seed; this guards against accidental
/// formatting and logging only.
impl std::fmt::Debug for PqPrekeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqPrekeySecret")
            .field("seed", &"<redacted>")
            .finish()
    }
}

/// An ML-KEM-1024 encapsulation key that passed the check of FIPS 203,
/// section 7.2 (length, and every coefficient reduced modulo q), done by
/// `ml_kem`'s `EncapsulationKey::new`. A received key becomes this type only
/// through [`PqPublicKey::from_bytes`], so no key is encapsulated to unchecked.
#[derive(Clone)]
pub struct PqPublicKey {
    bytes: [u8; PQ_PUBLIC_KEY_LEN],
    ek: EncapsulationKey1024,
}

impl PqPublicKey {
    /// Checks a received encapsulation key. A key of the wrong length or one
    /// that fails the modulus check is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, X3dhV2Error> {
        let key: Key<EncapsulationKey1024> =
            bytes.try_into().map_err(|_| X3dhV2Error::InvalidPqKey)?;
        let ek = EncapsulationKey1024::new(&key).map_err(|_| X3dhV2Error::InvalidPqKey)?;
        let mut checked = [0u8; PQ_PUBLIC_KEY_LEN];
        checked.copy_from_slice(bytes);
        Ok(Self { bytes: checked, ek })
    }

    pub fn as_bytes(&self) -> &[u8; PQ_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// ML-KEM-1024.Encaps with randomness from the operating system. Also
    /// used by the rekey inside the ratchet (`crate::ratchet`).
    pub(crate) fn encapsulate(&self) -> ([u8; PQ_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>) {
        let (ct, mut ss) = self.ek.encapsulate();
        let mut ciphertext = [0u8; PQ_CIPHERTEXT_LEN];
        ciphertext.copy_from_slice(&ct);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        ss.zeroize();
        (ciphertext, out)
    }
}

impl std::fmt::Debug for PqPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqPublicKey")
            .field("prefix", &&self.bytes[..8])
            .finish_non_exhaustive()
    }
}

/// Appends fields to a fixed-length buffer and checks that they fill it
/// exactly, so a layout that drifts from its declared length fails loudly.
struct Writer<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, at: 0 }
    }

    fn put(&mut self, bytes: &[u8]) {
        self.buf[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
    }

    fn finish(self) {
        assert_eq!(self.at, self.buf.len(), "layout does not fill its buffer");
    }
}

/// Builds the byte string the prekey signature covers (design section 4):
///
/// ```text
/// "arcium/x3dh-spk/v2"(18) ‖ 0x02 ‖ 0x02
///     ‖ 0x01 ‖ identity_dh_pk(32) ‖ 0x02 ‖ signing_pk(32)
///     ‖ 0x01 ‖ signed_prekey_pk(32) ‖ 0x03 ‖ pq_prekey_pk(1568)
/// ```
///
/// One signature covers the signed prekey and the PQ prekey together, so a
/// signed prekey of one bundle cannot be combined with a PQ prekey of another
/// (a departure from PQXDH, design section 9). Never transmitted: both sides
/// rebuild it.
pub fn signed_prekey_object_v2(
    identity_dh_pk: &PublicKey,
    signing_pk: &VerifyingKey,
    signed_prekey_pk: &PublicKey,
    pq_prekey_pk: &PqPublicKey,
) -> [u8; SIGNED_PREKEY_OBJECT_V2_LEN] {
    signed_prekey_object_for(
        HandshakeVersion::V2,
        identity_dh_pk,
        signing_pk,
        signed_prekey_pk,
        pq_prekey_pk,
    )
}

/// [`signed_prekey_object_v2`] of the given version: the same layout with
/// that version's label and two bytes (version 3: `"arcium/x3dh-spk/v3"` ‖
/// `0x03` ‖ `0x03` ‖ …).
pub fn signed_prekey_object_for(
    version: HandshakeVersion,
    identity_dh_pk: &PublicKey,
    signing_pk: &VerifyingKey,
    signed_prekey_pk: &PublicKey,
    pq_prekey_pk: &PqPublicKey,
) -> [u8; SIGNED_PREKEY_OBJECT_V2_LEN] {
    signed_prekey_object_with(
        version.params(),
        identity_dh_pk,
        signing_pk,
        signed_prekey_pk,
        pq_prekey_pk,
    )
}

fn signed_prekey_object_with(
    p: &Params,
    identity_dh_pk: &PublicKey,
    signing_pk: &VerifyingKey,
    signed_prekey_pk: &PublicKey,
    pq_prekey_pk: &PqPublicKey,
) -> [u8; SIGNED_PREKEY_OBJECT_V2_LEN] {
    let mut out = [0u8; SIGNED_PREKEY_OBJECT_V2_LEN];
    let mut w = Writer::new(&mut out);
    w.put(p.spk_object_domain);
    w.put(&[p.protocol_version, p.cipher_suite]);
    w.put(&[KEY_TYPE_X25519]);
    w.put(identity_dh_pk.as_bytes());
    w.put(&[KEY_TYPE_ED25519]);
    w.put(signing_pk.as_bytes());
    w.put(&[KEY_TYPE_X25519]);
    w.put(signed_prekey_pk.as_bytes());
    w.put(&[KEY_TYPE_ML_KEM_1024]);
    w.put(pq_prekey_pk.as_bytes());
    w.finish();
    out
}

/// Identifier of a (signed prekey, PQ prekey) pair: the first 8 bytes of
/// `SHA-256("arcium/x3dh-prekey-id/v2"(24) ‖ 0x01 ‖ signed_prekey_pk ‖ 0x03 ‖
/// pq_prekey_pk)`, kept as bytes. Like `crate::spk_id`, it selects and does
/// not authenticate.
pub fn prekey_id_v2(
    signed_prekey_pk: &PublicKey,
    pq_prekey_pk: &PqPublicKey,
) -> [u8; PREKEY_ID_V2_LEN] {
    prekey_id_for(HandshakeVersion::V2, signed_prekey_pk, pq_prekey_pk)
}

/// [`prekey_id_v2`] of the given version: the same hash with that version's
/// label (version 3: `"arcium/x3dh-prekey-id/v3"`). The id has no version
/// byte of its own; the label alone separates the versions.
pub fn prekey_id_for(
    version: HandshakeVersion,
    signed_prekey_pk: &PublicKey,
    pq_prekey_pk: &PqPublicKey,
) -> [u8; PREKEY_ID_V2_LEN] {
    prekey_id_with(version.params(), signed_prekey_pk, pq_prekey_pk)
}

fn prekey_id_with(
    p: &Params,
    signed_prekey_pk: &PublicKey,
    pq_prekey_pk: &PqPublicKey,
) -> [u8; PREKEY_ID_V2_LEN] {
    let mut h = Sha256::new();
    h.update(p.prekey_id_domain);
    h.update([KEY_TYPE_X25519]);
    h.update(signed_prekey_pk.as_bytes());
    h.update([KEY_TYPE_ML_KEM_1024]);
    h.update(pq_prekey_pk.as_bytes());
    let digest = h.finalize();
    digest[..PREKEY_ID_V2_LEN]
        .try_into()
        .expect("sha256 is 32 bytes")
}

/// A version-2 prekey bundle, as the initiator has it after parsing; a
/// version-3 bundle has the same parts. The version is not a field: it is the
/// argument of the `_for` call the bundle is used with. Every part is
/// mandatory. `identity_pk` and `signing_pk` must equal the
/// responder's pinned card: [`x3dh_initiate_v2`] refuses the bundle
/// otherwise, before the signature and before any key is derived (design
/// section 5). [`verify_signed_prekey_v2`] alone checks only the signature,
/// under the bundle's own signing key.
pub struct PrekeyBundleV2 {
    pub identity_pk: PublicKey,
    pub signing_pk: VerifyingKey,
    pub signed_prekey_pk: PublicKey,
    pub signed_prekey_signature: Signature,
    pub one_time_prekey_id: u64,
    pub one_time_prekey_pk: PublicKey,
    pub pq_prekey_pk: PqPublicKey,
}

/// Verifies a bundle's signature over [`signed_prekey_object_v2`] with
/// `verify_strict`, as version 1 does.
pub fn verify_signed_prekey_v2(bundle: &PrekeyBundleV2) -> Result<(), X3dhV2Error> {
    verify_signed_prekey_for(HandshakeVersion::V2, bundle)
}

/// [`verify_signed_prekey_v2`] over the signed object of the given version. A
/// bundle signed under one version does not verify under the other.
pub fn verify_signed_prekey_for(
    version: HandshakeVersion,
    bundle: &PrekeyBundleV2,
) -> Result<(), X3dhV2Error> {
    let object = signed_prekey_object_for(
        version,
        &bundle.identity_pk,
        &bundle.signing_pk,
        &bundle.signed_prekey_pk,
        &bundle.pq_prekey_pk,
    );
    bundle
        .signing_pk
        .verify_strict(&object, &bundle.signed_prekey_signature)
        .map_err(|_| X3dhV2Error::BadSignature)
}

/// The public values of one exchange, as bytes, in the order they enter `T`.
struct Transcript<'a> {
    ik_a: &'a [u8; 32],
    signing_pk_a: &'a [u8; 32],
    ik_b: &'a [u8; 32],
    signing_pk_b: &'a [u8; 32],
    spk_b: &'a [u8; 32],
    pqpk_b: &'a [u8; PQ_PUBLIC_KEY_LEN],
    opk_id: u64,
    opk_b: &'a [u8; 32],
    ek_a: &'a [u8; 32],
    ct: &'a [u8; PQ_CIPHERTEXT_LEN],
}

impl Transcript<'_> {
    /// `T` of design section 5, fixed length 3403 bytes:
    ///
    /// ```text
    /// "arcium/x3dh-transcript/v2"(25) ‖ 0x02 ‖ 0x02
    ///     ‖ 0x01 ‖ IK_A(32) ‖ 0x02 ‖ signing_pk_A(32)
    ///     ‖ 0x01 ‖ IK_B(32) ‖ 0x02 ‖ signing_pk_B(32)
    ///     ‖ 0x01 ‖ SPK_B(32) ‖ 0x03 ‖ PQPK_B(1568)
    ///     ‖ opk_id(8, big-endian) ‖ 0x01 ‖ OPK_B(32)
    ///     ‖ 0x01 ‖ EK_A(32) ‖ ct(1568)
    /// ```
    ///
    /// Version 3: the same with `"arcium/x3dh-transcript/v3"(25) ‖ 0x03 ‖ 0x03`.
    #[cfg(test)]
    fn encode(&self) -> [u8; TRANSCRIPT_V2_LEN] {
        self.encode_with(&PARAMS_V2)
    }

    fn encode_with(&self, p: &Params) -> [u8; TRANSCRIPT_V2_LEN] {
        let mut out = [0u8; TRANSCRIPT_V2_LEN];
        let mut w = Writer::new(&mut out);
        w.put(p.transcript_domain);
        w.put(&[p.protocol_version, p.cipher_suite]);
        w.put(&[KEY_TYPE_X25519]);
        w.put(self.ik_a);
        w.put(&[KEY_TYPE_ED25519]);
        w.put(self.signing_pk_a);
        w.put(&[KEY_TYPE_X25519]);
        w.put(self.ik_b);
        w.put(&[KEY_TYPE_ED25519]);
        w.put(self.signing_pk_b);
        w.put(&[KEY_TYPE_X25519]);
        w.put(self.spk_b);
        w.put(&[KEY_TYPE_ML_KEM_1024]);
        w.put(self.pqpk_b);
        w.put(&self.opk_id.to_be_bytes());
        w.put(&[KEY_TYPE_X25519]);
        w.put(self.opk_b);
        w.put(&[KEY_TYPE_X25519]);
        w.put(self.ek_a);
        w.put(self.ct);
        w.finish();
        out
    }
}

pub struct AliceSessionV2 {
    /// Wiped when the session value is dropped.
    pub root_key: Zeroizing<[u8; 32]>,
    pub ephemeral_pk: PublicKey,
    pub their_signed_prekey_pk: PublicKey,
    /// The ML-KEM-1024 ciphertext the responder needs; it goes in the
    /// handshake.
    pub kem_ciphertext: [u8; PQ_CIPHERTEXT_LEN],
    pub ad: Vec<u8>,
}

/// Shows the public fields and hides the root key, as version 1 does.
impl std::fmt::Debug for AliceSessionV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AliceSessionV2")
            .field("root_key", &"<redacted>")
            .field("ephemeral_pk", &self.ephemeral_pk)
            .field("their_signed_prekey_pk", &self.their_signed_prekey_pk)
            .field("kem_ciphertext", &&self.kem_ciphertext[..8])
            .field("ad", &self.ad)
            .finish_non_exhaustive()
    }
}

/// Starts a version-2 session: refuses a bundle whose identity key or
/// signing key differs from the responder's pinned card `their_card`,
/// verifies the bundle's signature, refuses low-order X25519 keys,
/// encapsulates to the PQ prekey and derives the root key. `our_card` is the
/// initiator's own pinned card (`IK_A`, its signing key). Returns the
/// ciphertext to send with the ephemeral key.
pub fn x3dh_initiate_v2(
    our_identity_sk: &StaticSecret,
    our_card: &PinnedIdentity,
    their_card: &PinnedIdentity,
    bob: &PrekeyBundleV2,
) -> Result<AliceSessionV2, X3dhV2Error> {
    x3dh_initiate_for(HandshakeVersion::V2, our_identity_sk, our_card, their_card, bob)
}

/// [`x3dh_initiate_v2`] of the given version: the bundle's signature is
/// checked over that version's signed object, and the transcript and root key
/// use that version's bytes and labels.
pub fn x3dh_initiate_for(
    version: HandshakeVersion,
    our_identity_sk: &StaticSecret,
    our_card: &PinnedIdentity,
    their_card: &PinnedIdentity,
    bob: &PrekeyBundleV2,
) -> Result<AliceSessionV2, X3dhV2Error> {
    let p = version.params();
    // Public values only: a variable-time comparison reveals nothing secret.
    if bob.identity_pk.as_bytes() != their_card.identity_pk.as_bytes()
        || bob.signing_pk.as_bytes() != their_card.signing_pk.as_bytes()
    {
        return Err(X3dhV2Error::IdentityMismatch);
    }
    verify_signed_prekey_for(version, bob)?;

    let ephemeral_sk = StaticSecret::random_from_rng(&mut os_rng());
    let ephemeral_pk = PublicKey::from(&ephemeral_sk);

    let dh1 = our_identity_sk.diffie_hellman(&bob.signed_prekey_pk);
    let dh2 = ephemeral_sk.diffie_hellman(&their_card.identity_pk);
    let dh3 = ephemeral_sk.diffie_hellman(&bob.signed_prekey_pk);
    let dh4 = ephemeral_sk.diffie_hellman(&bob.one_time_prekey_pk);
    check_contributory([&dh1, &dh2, &dh3, &dh4])?;

    let (kem_ciphertext, ss) = bob.pq_prekey_pk.encapsulate();

    let transcript = Transcript {
        ik_a: our_card.identity_pk.as_bytes(),
        signing_pk_a: our_card.signing_pk.as_bytes(),
        ik_b: their_card.identity_pk.as_bytes(),
        signing_pk_b: their_card.signing_pk.as_bytes(),
        spk_b: bob.signed_prekey_pk.as_bytes(),
        pqpk_b: bob.pq_prekey_pk.as_bytes(),
        opk_id: bob.one_time_prekey_id,
        opk_b: bob.one_time_prekey_pk.as_bytes(),
        ek_a: ephemeral_pk.as_bytes(),
        ct: &kem_ciphertext,
    }
    .encode_with(p);
    let root_key = derive_root(
        p,
        [dh1.as_bytes(), dh2.as_bytes(), dh3.as_bytes(), dh4.as_bytes()],
        &ss,
        &transcript,
    );

    Ok(AliceSessionV2 {
        root_key,
        ephemeral_pk,
        their_signed_prekey_pk: bob.signed_prekey_pk,
        kem_ciphertext,
        ad: session_ad(&our_card.identity_pk, &their_card.identity_pk),
    })
}

/// The responder's secrets for one handshake: the signed prekey and PQ
/// prekey of the pair the handshake's `prekey_id` named, and the one-time
/// prekey its `opk_id` named.
pub struct ResponderPrekeysV2<'a> {
    pub signed_prekey_sk: &'a StaticSecret,
    pub pq_prekey_sk: &'a PqPrekeySecret,
    pub one_time_prekey_id: u64,
    pub one_time_prekey_sk: &'a StaticSecret,
}

pub struct BobSessionV2 {
    /// Wiped when the session value is dropped.
    pub root_key: Zeroizing<[u8; 32]>,
    pub their_ephemeral_pk: PublicKey,
    pub ad: Vec<u8>,
}

impl std::fmt::Debug for BobSessionV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BobSessionV2")
            .field("root_key", &"<redacted>")
            .field("their_ephemeral_pk", &self.their_ephemeral_pk)
            .field("ad", &self.ad)
            .finish()
    }
}

/// Answers a version-2 handshake. `their_card` is the initiator's pinned
/// card, looked up by the caller from the handshake's identity key. A
/// ciphertext of the wrong length is refused; one of the right length that
/// was modified gives a different root key, and the first message then fails
/// to authenticate.
pub fn x3dh_respond_v2(
    our_identity_sk: &StaticSecret,
    our_card: &PinnedIdentity,
    our_prekeys: &ResponderPrekeysV2<'_>,
    their_card: &PinnedIdentity,
    their_ephemeral_pk: PublicKey,
    kem_ciphertext: &[u8],
) -> Result<BobSessionV2, X3dhV2Error> {
    x3dh_respond_for(
        HandshakeVersion::V2,
        our_identity_sk,
        our_card,
        our_prekeys,
        their_card,
        their_ephemeral_pk,
        kem_ciphertext,
    )
}

/// [`x3dh_respond_v2`] of the given version. Nothing in a handshake's two
/// keys names a version: an answer under another version than the
/// initiator's gives another root key, and the first message then fails to
/// authenticate.
pub fn x3dh_respond_for(
    version: HandshakeVersion,
    our_identity_sk: &StaticSecret,
    our_card: &PinnedIdentity,
    our_prekeys: &ResponderPrekeysV2<'_>,
    their_card: &PinnedIdentity,
    their_ephemeral_pk: PublicKey,
    kem_ciphertext: &[u8],
) -> Result<BobSessionV2, X3dhV2Error> {
    let p = version.params();
    let ct: &[u8; PQ_CIPHERTEXT_LEN] = kem_ciphertext
        .try_into()
        .map_err(|_| X3dhV2Error::WrongCiphertextLength)?;

    let dh1 = our_prekeys.signed_prekey_sk.diffie_hellman(&their_card.identity_pk);
    let dh2 = our_identity_sk.diffie_hellman(&their_ephemeral_pk);
    let dh3 = our_prekeys.signed_prekey_sk.diffie_hellman(&their_ephemeral_pk);
    let dh4 = our_prekeys.one_time_prekey_sk.diffie_hellman(&their_ephemeral_pk);
    check_contributory([&dh1, &dh2, &dh3, &dh4])?;

    let dk = our_prekeys.pq_prekey_sk.decapsulation_key();
    let ss = decapsulate(&dk, ct)?;

    let spk_b = PublicKey::from(our_prekeys.signed_prekey_sk);
    let pqpk_b = public_key_of(&dk);
    let opk_b = PublicKey::from(our_prekeys.one_time_prekey_sk);
    let transcript = Transcript {
        ik_a: their_card.identity_pk.as_bytes(),
        signing_pk_a: their_card.signing_pk.as_bytes(),
        ik_b: our_card.identity_pk.as_bytes(),
        signing_pk_b: our_card.signing_pk.as_bytes(),
        spk_b: spk_b.as_bytes(),
        pqpk_b: pqpk_b.as_bytes(),
        opk_id: our_prekeys.one_time_prekey_id,
        opk_b: opk_b.as_bytes(),
        ek_a: their_ephemeral_pk.as_bytes(),
        ct,
    }
    .encode_with(p);
    let root_key = derive_root(
        p,
        [dh1.as_bytes(), dh2.as_bytes(), dh3.as_bytes(), dh4.as_bytes()],
        &ss,
        &transcript,
    );

    Ok(BobSessionV2 {
        root_key,
        their_ephemeral_pk,
        ad: session_ad(&their_card.identity_pk, &our_card.identity_pk),
    })
}

/// `IK_A ‖ IK_B`, unchanged from version 1.
fn session_ad(initiator_ik: &PublicKey, responder_ik: &PublicKey) -> Vec<u8> {
    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(initiator_ik.as_bytes());
    ad.extend_from_slice(responder_ik.as_bytes());
    ad
}

/// Refuses the handshake if any of the four Diffie-Hellman outputs is all
/// zeros, as version 1's `check_contributory` does (R-24); in version 2 all
/// four are always present.
fn check_contributory(outputs: [&SharedSecret; 4]) -> Result<(), X3dhV2Error> {
    if outputs.iter().all(|dh| dh.was_contributory()) {
        Ok(())
    } else {
        Err(X3dhV2Error::LowOrderKey)
    }
}

/// The version-2 root key (design section 5):
///
/// ```text
/// HKDF-SHA256(salt = 0x00×32,
///             ikm  = 0xFF×32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ DH4 ‖ SS,          192 bytes
///             info = "arcium/x3dh-root/v2"(19) ‖ 0x02 ‖ 0x02 ‖ SHA-256(T))
/// ```
///
/// Version 3: `info = "arcium/x3dh-root/v3"(19) ‖ 0x03 ‖ 0x03 ‖ SHA-256(T)`.
#[cfg(test)]
fn derive_root_v2(
    dh: [&[u8; 32]; 4],
    ss: &[u8; 32],
    transcript: &[u8; TRANSCRIPT_V2_LEN],
) -> Zeroizing<[u8; 32]> {
    derive_root(&PARAMS_V2, dh, ss, transcript)
}

fn derive_root(
    p: &Params,
    dh: [&[u8; 32]; 4],
    ss: &[u8; 32],
    transcript: &[u8; TRANSCRIPT_V2_LEN],
) -> Zeroizing<[u8; 32]> {
    // The IKM holds every secret of the handshake, so it must not outlive its
    // use unwiped (F-8), as in version 1.
    let mut ikm = Zeroizing::new([0u8; 192]);
    let mut w = Writer::new(&mut ikm[..]);
    w.put(&[0xFFu8; 32]);
    for term in dh {
        w.put(term);
    }
    w.put(ss);
    w.finish();

    let mut info = [0u8; 19 + 2 + 32];
    let mut w = Writer::new(&mut info);
    w.put(p.root_info_domain);
    w.put(&[p.protocol_version, p.cipher_suite]);
    w.put(&Sha256::digest(transcript));
    w.finish();

    // The HKDF pseudorandom key is secret; `Hkdf::new` drops it unwiped, so it
    // is taken from `extract` and wiped here, as in version 1.
    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), &ikm[..]);
    prk.as_mut_slice().zeroize();
    let mut rk = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut rk[..]).expect("hkdf expand");
    rk
}

#[cfg(test)]
mod ml_kem_1024_vectors;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tests_v3;
