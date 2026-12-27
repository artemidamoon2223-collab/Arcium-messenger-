# Test vectors

The X25519, Ed25519 and XChaCha20-Poly1305 set is in the last section.

Two ML-KEM sets, both from outside the `ml-kem` crate under test, so they check it
against independent sources:

- ML-KEM-768, from Wycheproof, read by
  `crates/core-crypto/src/hybrid/ml_kem_vectors.rs` (section "ML-KEM-768
  test vectors" and its subsections);
- ML-KEM-1024, from Wycheproof and NIST ACVP, read by
  `crates/core-crypto/src/x3dh_v2/ml_kem_1024_vectors.rs` (section
  "ML-KEM-1024" below).

# ML-KEM-768 test vectors

Read by `crates/core-crypto/src/hybrid/ml_kem_vectors.rs`, which runs them
through the `ml_kem` calls `hybrid.rs` makes.

## Source

- Project Wycheproof (C2SP), <https://github.com/C2SP/wycheproof>, directory
  `testvectors_v1/`.
- Downloaded on 2026-12-06 from
  `https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/<file>`.
  That is the `main` branch; its commit could not be read from the
  environment the files were taken in, so the SHA-256 below is what pins
  them.
- Licence: Apache License 2.0, "Copyright 2016-2026 The Wycheproof Authors"
  (Wycheproof `README.md`). The licence text is `WYCHEPROOF-LICENSE` here, a
  copy of the upstream `LICENSE` (SHA-256
  `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd`).

| upstream file | SHA-256 of the upstream file | here |
|---|---|---|
| `mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` | `mlkem_768_keygen.tsv` |
| `mlkem_768_encaps_test.json` | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` | `mlkem_768_encaps.tsv` |
| `mlkem_768_test.json` | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` | `mlkem_768_decaps.tsv` |

## Cases taken (by `tcId`)

Key generation from a seed (`mlkem_768_keygen_seed_test.json`), 3 cases:
1, 2, 3 (valid; "official round 3 seeds" 0 to 2).

Encapsulation (`mlkem_768_encaps_test.json`), 11 cases:

- valid, 7: 14, 15, 16 (round 3 seeds 0 to 2), 234 (zero secret and error),
  237 (rho leads to frequent rejection on matrix expansion), 247 (rho leads
  to a matrix containing zeroes), 257 (rho leads to a matrix with unusually
  large entries);
- invalid encapsulation key, 4: 2 (coefficient overflows the modulus, source
  CCTV/modulus), 114 (public key not reduced), 214 (too short, 451 bytes),
  225 (too long, 1185 bytes).

Decapsulation (`mlkem_768_test.json`), 12 cases:

- valid, 8: 2, 3 (round 3 seeds 0 and 1); then ciphertexts that implicit
  rejection must catch, which Wycheproof marks valid because decapsulation
  succeeds and returns the rejection key: 1 (source CCTV/strcmp), 142 (random
  ciphertext), 152, 153 (bit-flipped ciphertext), 194, 201 (ciphertext
  modified at byte 0 and at byte 1087, source
  github.com/007bsd/mlkem-implicit-rejection);
- invalid, 4: 102 (seed too short, 29 bytes), 122 (seed too long, 108 bytes),
  112 (ciphertext too short, 290 bytes), 135 (ciphertext too long, 1092
  bytes).

## Changes from upstream

Only the cases above are kept, converted from JSON to one tab-separated line
per case: `tcId`, `result`, `flags` (joined with commas), the hex fields
(copied verbatim), then `comment`. An empty or absent field is written `-`.
Each file's last `#` line names its columns. The key-generation cases leave
out `dk`, the expanded decapsulation key: `hybrid.rs` keeps the seed and
never uses the expanded form.

To compare a field with upstream, for example `K` of case 152:

```sh
jq -r '.testGroups[].tests[] | select(.tcId == 152) | .K' mlkem_768_test.json
awk -F'\t' '$1 == 152 { print $7 }' mlkem_768_decaps.tsv
```

# ML-KEM-1024

Read by `crates/core-crypto/src/x3dh_v2/ml_kem_1024_vectors.rs`, which runs
them through `x3dh_v2.rs` where it has its own call (`PqPrekeySecret::from_seed`,
`public_key`, `decapsulate`, `PqPublicKey::from_bytes`) and through the
`ml_kem` calls otherwise (encapsulation with a given `m`, expanded
decapsulation keys). By the owner's rule these vectors come only from NIST
ACVP and Wycheproof, never from C2SP/CCTV; the Wycheproof groups whose
`source` is CCTV (`CCTV/modulus`, tcId 2 to 17 of the encapsulation file;
`CCTV/strcmp`, tcId 1 of the decapsulation file) are left out for that
reason.

All files were downloaded on 2026-12-07 with `curl` from
`raw.githubusercontent.com` and converted by a script kept outside the
repository; each converted file's first line repeats its source and
SHA-256.

## Wycheproof

- <https://github.com/C2SP/wycheproof>, `testvectors_v1/`, commit
  `c0cfeee0654850a5f407628a00381e6e685227cd` (the tip of `main` when they
  were taken; the files downloaded from `main` and from that commit are
  identical).
- Licence: Apache License 2.0, as above (`WYCHEPROOF-LICENSE`; the upstream
  `LICENSE` at that commit has the same SHA-256).

| upstream file | SHA-256 of the upstream file | here |
|---|---|---|
| `mlkem_1024_keygen_seed_test.json` | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` | `mlkem_1024_keygen.tsv` |
| `mlkem_1024_encaps_test.json` | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` | `mlkem_1024_encaps.tsv` |
| `mlkem_1024_test.json` | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` | `mlkem_1024_decaps.tsv` |

Cases taken (by `tcId`):

- Key generation from a seed, 3: 1, 2, 3 (valid; "official round 3 seeds"
  0 to 2). Both `ek` and the expanded `dk` are compared.
- Encapsulation, 11:
  - valid, 7: 18, 19, 20 (round 3 seeds 0 to 2), 238 (zero secret and
    error), 241 (rho leads to frequent rejection on matrix expansion), 251
    (rho leads to a matrix containing zeroes), 261 (rho leads to a matrix
    with unusually large entries);
  - invalid encapsulation key, 4: 118, 119 (public key not reduced: a
    coefficient is not below q, so the modulus check of FIPS 203 section 7.2
    fails), 218 (too short, 451 bytes), 230 (too long, 1569 bytes).
- Decapsulation from a seed, 11:
  - valid, 7: 2, 3 (round 3 seeds 0 and 1); then ciphertexts that implicit
    rejection must catch, marked valid because decapsulation succeeds and
    returns the rejection key: 142 (random ciphertext), 152, 153 (bit-flipped
    ciphertext), 194, 202 (ciphertext modified at byte 0 and at byte 1567,
    source github.com/007bsd/mlkem-implicit-rejection);
  - invalid, 4, ciphertexts of the wrong length: 112 (314 bytes), 117 (156
    bytes), 134 (1572 bytes), 141 (1575 bytes). The cases with a seed of the
    wrong length are not taken: `PqPrekeySecret::from_seed` takes a
    `[u8; 64]`, so such a seed cannot reach it.

## NIST ACVP

- <https://github.com/usnistgov/ACVP-Server>, `gen-val/json-files/`, release
  tag `v1.1.0.44`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (also
  the tip of `master` when they were taken). Each case is read from the
  directory's `internalProjection.json`, which holds inputs and expected
  outputs together.
- Licence: the notice in the ACVP-Server `README.md` at that commit
  (section "License"; SHA-256 of that `README.md`
  `46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39`) is
  copied verbatim in `NIST-ACVP-LICENSE` here. It covers NIST-developed
  software, which it provides "AS IS"; it states that software developed by
  NIST employees is not subject to copyright protection within the United
  States, and asks that modified works say how they were changed and that
  NIST be acknowledged as the source.
- Acknowledgement: these test vectors come from the National Institute of
  Standards and Technology (NIST), ACVP-Server.
- Modified form: on 2026-12-07 a selection of the ML-KEM-1024 cases below was
  converted from JSON to the TSV files here (fields copied verbatim, unused
  fields written `-`, see "Format"); nothing else was changed.

| upstream file | SHA-256 of the upstream file | here |
|---|---|---|
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` | `acvp_mlkem_1024_keygen.tsv` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` | `acvp_mlkem_1024_encap.tsv`, `acvp_mlkem_1024_decap.tsv`, `acvp_mlkem_1024_keycheck.tsv` |

Cases taken (by `tcId`; only ML-KEM-1024 groups):

- keyGen, group 3 (AFT), 5: 51 to 55. The seed is `d ‖ z`; `ek` and the
  expanded `dk` are compared.
- encapDecap, group 3 (encapsulation AFT), 5: 51 to 55; `c` and `k` from
  `ek` and `m`. `m` is handed to the public `encapsulate_with_rng`, so no
  `ml-kem` feature (`hazmat` included) is enabled for the tests.
- encapDecap, group 6 (decapsulation VAL), all 10: 96 to 105 (5 valid, 5
  "modified ciphertext", whose `k` is the implicit-rejection key). ACVP
  gives the expanded decapsulation key, not a seed, so these go through
  `ml_kem`'s deprecated `ExpandedKeyEncoding::from_expanded_bytes`, not
  through `x3dh_v2`, which keeps only seeds.
- encapDecap, group 12 (encapsulation key check), all 10: 156 to 165 (5
  valid, 5 "noisy linear system values too large"); `ek` only.
- encapDecap, group 11 (decapsulation key check), all 10: 146 to 155 (5
  valid, 5 "modified H"), checked through `from_expanded_bytes`; `dk` only.
  This checks the crate; `x3dh_v2` never parses an expanded key.

## Modulus-check boundaries (made in the test)

Leaving out Wycheproof's `CCTV/modulus` group loses its single-coefficient
cases. The upstream invalid keys that are kept do not pin the modulus check
at its boundaries: Wycheproof 118 and 119 have hundreds of coefficients
above q spread over all four polynomials, so a check of one polynomial or
one coefficient would still refuse them; ACVP 156, 157, 159, 162 and 165
each have one bad coefficient, always the first of the first polynomial,
always 3330. None has a coefficient of exactly q = 3329 or of 4095, none has
a single bad coefficient in polynomials 1 to 3 or at the last position, and
none shows that q - 1 = 3328 is accepted there.

`modulus_check_boundaries_on_every_polynomial` in `ml_kem_1024_vectors.rs`
covers that with cases it makes itself, from no external source: it takes
the valid encapsulation key of Wycheproof encapsulation tcId 18 and sets one
coefficient, at the first and the last coefficient of each of the four
polynomials, to 3329 and to 4095 (both must be refused) and to 3328 (must be
accepted), through `PqPublicKey::from_bytes` and `ml_kem` directly.

## Format

As for ML-KEM-768: one tab-separated line per case, the hex fields copied
verbatim (ACVP's are upper case), `-` for an empty or absent field, and the
last `#` line naming the columns. ACVP files carry `testType`, `function`
and `testPassed` (`true`, `false`) from their group and case; fields a
check does not read are written `-` (`dk` for the encapsulation key check,
`ek` for the decapsulation key check and decapsulation).

To compare a field with upstream, for example `k` of ACVP case 97:

```sh
jq -r '.testGroups[].tests[] | select(.tcId == 97) | .k' internalProjection.json
awk -F'\t' '$1 == 97 { print $7 }' acvp_mlkem_1024_decap.tsv
```

# X25519, Ed25519 and XChaCha20-Poly1305

All cases of three Wycheproof files, converted by a script kept outside the
repository; each converted file's first line repeats its source and SHA-256.

- <https://github.com/C2SP/wycheproof>, `testvectors_v1/`, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d` (the tip of `main` when they
  were taken, 2026-12-27).
- Licence: Apache License 2.0, as above (`WYCHEPROOF-LICENSE`; the upstream
  `LICENSE` at that commit has the same SHA-256).

| upstream file | SHA-256 of the upstream file | here | cases |
|---|---|---|---|
| `x25519_test.json` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` | `x25519.tsv` | 518 |
| `ed25519_test.json` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` | `ed25519.tsv` | 210 |
| `xchacha20_poly1305_test.json` | `a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9` | `xchacha20_poly1305.tsv` | 315 |

Format as for ML-KEM-768; for Ed25519 the `pk` column is the group's
`publicKey.pk`.

## What the tests run and how the app differs from "acceptable"

- X25519 (`src/wycheproof_classical.rs`): every case goes through
  `x25519-dalek` for the shared secret, and as the peer's identity key
  through the responder of a first contact, both `x3dh_respond_for` (version
  3, the app's path) and `x3dh_respond` (version 1, not called by the app).
  31 cases, all "acceptable", have an all-zero secret (low-order public keys)
  and are refused with `LowOrderKey`; the other 487, among them 216 flagged
  `Twist` and 13 flagged `NonCanonicalPublic`, are accepted.
- That is the first contact's rule only. The Double Ratchet's DH steps have
  no zero check (finding 1.2 K-12), and the relay refuses an owner key with
  the top bit set. The other zero-output checks (`hybrid`, `refusal_mac`,
  `mobile-ffi`, the relay's own comparison) are not run by these cases.
- Ed25519 (same file): `VerifyingKey::from_bytes`, then `verify_strict`,
  called directly, not through a prekey bundle (whose message is built by the
  app). Of the "acceptable" cases, the 8 flagged `SmallOrderPublicKey` are
  all refused and the 21 flagged `MixedOrderPublicKey` are all accepted,
  because `verify_strict` refuses keys of small order, not of mixed order.
  One more case with that flag is "invalid" and is refused.
- XChaCha20-Poly1305 (`src/ratchet/wycheproof_classical.rs`): decryption
  through the ratchet's `aead_decrypt`; encryption through the library,
  since `aead_encrypt` draws its own nonce. The 9 cases with a nonce of the
  wrong size cannot reach the wrapper and are skipped. `core-storage`, which
  uses the same cipher, is not run by these cases.
