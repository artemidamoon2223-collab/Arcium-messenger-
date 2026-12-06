# ML-KEM-768 test vectors

Read by `crates/core-crypto/src/hybrid/ml_kem_vectors.rs`, which runs them
through the `ml_kem` calls `hybrid.rs` makes. They come from outside the
`ml-kem` crate under test, so they check it against an independent source.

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
