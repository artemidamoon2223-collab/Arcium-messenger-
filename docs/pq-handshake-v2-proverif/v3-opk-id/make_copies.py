#!/usr/bin/env python3
"""Makes the copies in this folder from the 27 models one folder up.

Two changes, nothing else (see README.md):

1. The public constant `v2` is renamed `v3` wherever it stands.
2. The one-time prekey's id enters the model: the responder makes one
   (`oid`) and publishes it with its bundle, outside the signature; the
   initiator takes the id from the bundle it is given (`oidB`), puts it in
   its transcript and sends it with the handshake; the responder accepts
   only a handshake that names its own id and puts it in its transcript.

Every replacement must match exactly the expected number of times in each
file, or the script stops. No line is added or removed, so the line numbers
of a copy are those of its original.

Run from anywhere: python3 make_copies.py
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE.parent

# (old text, new text, expected count per file)
EVERY = [
    # Initiator: the bundle it is given, and the handshake it sends.
    ("in(c, (spkB: G, pq: kempk, sg: bitstring, opkB: G));",
     "in(c, (spkB: G, pq: kempk, sg: bitstring, oidB: bitstring, opkB: G));", 1),
    ("out(c, (myIK, EK, ct, aead(kopen(root), ad, open)));",
     "out(c, (myIK, EK, ct, oidB, aead(kopen(root), ad, open)));", 1),
    # Responder: its id, the bundle it publishes, the handshake it accepts.
    ("new spk: exponent; new pqs: kemsk; new opk: exponent;",
     "new spk: exponent; new pqs: kemsk; new opk: exponent; new oid: bitstring;", 1),
    ("sgk), OPK));", "sgk), oid, OPK));", 1),
    ("in(c, (=peerIK, EK: G, ct: bitstring, om: bitstring));",
     "in(c, (=peerIK, EK: G, ct: bitstring, =oid, om: bitstring));", 1),
]
# The two transcripts: with the PQ prekey and the ciphertext, or, in the
# three "nobind" controls, without them.
TRANSCRIPT_FULL = [
    ("spkB, pq, opkB, EK, ct) in", "spkB, pq, oidB, opkB, EK, ct) in", 1),
    ("SPK, pq, OPK, EK, ct) in", "SPK, pq, oid, OPK, EK, ct) in", 1),
]
TRANSCRIPT_NOBIND = [
    ("spkB, opkB, EK) in", "spkB, oidB, opkB, EK) in", 1),
    ("SPK, OPK, EK) in", "SPK, oid, OPK, EK) in", 1),
]
NOBIND = {"n_ctrl.pv", "la_ctrl_nobind.pv", "lq2_ctrl_nobind.pv"}


def main() -> int:
    sources = sorted(SOURCE.glob("*.pv"))
    if len(sources) != 27:
        print(f"expected 27 models in {SOURCE}, found {len(sources)}")
        return 1
    for src in sources:
        text = src.read_text()
        if re.search(r"\boidB?\b", text):
            print(f"{src.name}: already names oid")
            return 1
        transcript = TRANSCRIPT_NOBIND if src.name in NOBIND else TRANSCRIPT_FULL
        for old, new, count in EVERY + transcript:
            if text.count(old) != count:
                print(f"{src.name}: {old!r} found {text.count(old)} times, expected {count}")
                return 1
            text = text.replace(old, new)
        text, renamed = re.subn(r"\bv2\b", "v3", text)
        if renamed < 5:
            print(f"{src.name}: v2 renamed {renamed} times, expected at least 5")
            return 1
        (HERE / src.name).write_text(text)
        print(f"{src.name}: v2 -> v3 in {renamed} places")
    return 0


if __name__ == "__main__":
    sys.exit(main())
