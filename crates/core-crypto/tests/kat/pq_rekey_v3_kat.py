#!/usr/bin/env python3
"""Known answers for the version-3 rekey: the transcript hash `th` and the
mixing root step of docs/PQ-REKEY-V3-DESIGN.md, section 5.

A second implementation, independent of the Rust code: written from the design
text with the Python standard library only (hashlib, hmac). It runs no KEM:
the encapsulation key, the ciphertext and the shared secret are fixed byte
patterns, inputs like any other.

    python3 -I -B pq_rekey_v3_kat.py > pq_rekey_v3_kat.tsv

The committed pq_rekey_v3_kat.tsv is this script's output. The Rust test
`ratchet::rekey_tests::known_answers_match_the_independent_implementation`
reads every line, computes the same values with the production functions and
compares them byte for byte. Fields are tab-separated hex, except the two
counters, which are decimal:

    th   ad(64)  offer_id  ek(1568)  ct(1568)                 th(32)
    mix  rk(32)  dh_out(32)  ss(32)  pq_epoch_new  th(32)     new_rk(32)  new_ck(32)
"""
import hashlib
import hmac


def pattern(n, mul, add):
    """n bytes: (mul * i + add) mod 256."""
    return bytes((mul * i + add) & 0xFF for i in range(n))


def transcript_hash(ad, offer_id, ek, ct):
    assert len(ad) == 64 and len(ek) == 1568 and len(ct) == 1568
    ik_a, ik_b = ad[:32], ad[32:]
    data = (
        b"arcium/pq-rekey-transcript/v3"      # label, 29 bytes
        + b"\x03\x03"                          # version, suite
        + b"\x01" + ik_a                       # initiator's identity key
        + b"\x01" + ik_b                       # responder's identity key
        + offer_id.to_bytes(4, "big")
        + b"\x03" + ek
        + ct
    )
    assert len(data) == 3238
    return hashlib.sha256(data).digest()


def hkdf_sha256(salt, ikm, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def mixing_root_step(rk, dh_out, ss, pq_epoch_new, th):
    assert len(rk) == len(dh_out) == len(ss) == len(th) == 32
    info = b"DoubleRatchet/RootKDF-PQ/v3" + pq_epoch_new.to_bytes(4, "big") + th
    assert len(info) == 27 + 4 + 32
    okm = hkdf_sha256(rk, dh_out + ss, info, 64)
    return okm[:32], okm[32:]


# RFC 5869, test case 1, so that the HKDF above is itself checked.
assert hkdf_sha256(
    bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22,
    bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42,
).hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")

TH_CASES = [
    # ad, offer_id, ek, ct
    (pattern(32, 0, 0xA1) + pattern(32, 0, 0xB1), 1, pattern(1568, 0, 0xE5), pattern(1568, 0, 0xC7)),
    (pattern(64, 3, 0x10), 2, pattern(1568, 7, 0x03), pattern(1568, 11, 0x05)),
    (pattern(64, 5, 0x80), 0xFFFFFFFE, pattern(1568, 13, 0xFF), pattern(1568, 17, 0x00)),
]
ths = []
for ad, offer_id, ek, ct in TH_CASES:
    th = transcript_hash(ad, offer_id, ek, ct)
    ths.append(th)
    print("\t".join(["th", ad.hex(), str(offer_id), ek.hex(), ct.hex(), th.hex()]))

MIX_CASES = [
    # rk, dh_out, ss, pq_epoch_new, th
    (pattern(32, 0, 0x11), pattern(32, 0, 0x22), pattern(32, 0, 0x55), 1, ths[0]),
    (pattern(32, 1, 0x00), pattern(32, 2, 0x40), pattern(32, 3, 0x80), 2, ths[1]),
    (pattern(32, 9, 0x07), pattern(32, 5, 0xF0), pattern(32, 7, 0x0F), 0xFFFFFFFF, ths[2]),
]
for rk, dh_out, ss, pq_epoch_new, th in MIX_CASES:
    new_rk, new_ck = mixing_root_step(rk, dh_out, ss, pq_epoch_new, th)
    print("\t".join(["mix", rk.hex(), dh_out.hex(), ss.hex(), str(pq_epoch_new), th.hex(),
                     new_rk.hex(), new_ck.hex()]))
