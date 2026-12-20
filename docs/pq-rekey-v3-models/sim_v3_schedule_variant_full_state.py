#!/usr/bin/env python3
"""Executable sketch of the version-3 draft (second edition): a toy Double Ratchet with
the PQ rekey rules, run over a network that delays, reorders, repeats, loses and forges.
Toy primitives (hash-based KDF, DH over a prime field, an ElGamal-style KEM): this checks
the STATE MACHINE (no desynchronisation, both sides mix the same secret at the same step),
not cryptography."""
import hashlib, hmac, os, random, copy, sys, json
MUT = os.environ.get("MUT", "")
P = 2**255 - 19; G = 9
H = lambda *xs: hashlib.sha256(b"|".join(x if isinstance(x, bytes) else str(x).encode() for x in xs)).digest()
def dh_pub(sk): return pow(G, sk, P)
def dh(sk, pk): return pow(pk, sk, P).to_bytes(32, "big")
def new_sk(rng): return rng.getrandbits(250) | 1
def kdf_root(rk, dh_out, ss=None, th=None, epoch=None):
    o = H("root-pq", rk, dh_out, ss, th, epoch) if ss is not None else H("root", rk, dh_out)
    return H("rk", o), H("ck", o)
def kdf_ck(ck): return H("ck2", ck), H("mk", ck)
def seal(mk, ad, pt):
    data = json.dumps(pt).encode()
    stream = b"".join(H("s", mk, i) for i in range(len(data) // 32 + 1))
    ct = bytes(a ^ b for a, b in zip(data, stream))
    return ct + hmac.new(mk, ad + ct, hashlib.sha256).digest()
def open_(mk, ad, box):
    ct, tag = box[:-32], box[-32:]
    if not hmac.compare_digest(tag, hmac.new(mk, ad + ct, hashlib.sha256).digest()): return None
    stream = b"".join(H("s", mk, i) for i in range(len(ct) // 32 + 1))
    return json.loads(bytes(a ^ b for a, b in zip(ct, stream)))
def hdr(dhp, pn, n): return H("hdr", dhp, pn, n)

OFFER_AFTER, REOFFER_AFTER = 6, int(os.environ.get("RE", "40"))   # messages since the last switch; ticks without an answer
WEEK = int(os.environ.get("WEEK", "0"))   # 0: no time rule; else ticks since the last offer (or the start) after which one message is enough

class Party:
    def __init__(s, role, rk, rng, dhs=None, dhr=None):
        s.role, s.rng = role, rng
        s.rk, s.cks, s.ckr = rk, None, None
        s.dhs = dhs if dhs is not None else new_sk(rng); s.dhr = dhr
        s.ns = s.nr = s.pn = 0; s.skipped = {}
        s.epoch = 0; s.since = 0
        s.offer_id = 0; s.seed = None; s.offered_at = None      # initiator
        s.pending = None                                         # (id, ss, th), both roles
        s.last_answered = 0; s.owed = None                       # responder
        if role == "I":
            s.rk, s.cks = kdf_root(rk, dh(s.dhs, dhr))
    def state(s):
        return json.dumps([s.rk.hex(), s.cks and s.cks.hex(), s.ckr and s.ckr.hex(), s.dhs, s.dhr, s.ns, s.nr, s.pn,
                           sorted((k[0], k[1], v.hex()) for k, v in s.skipped.items()), s.epoch,
                           s.offer_id, s.seed, repr(s.pending), s.last_answered, repr(s.owed), s.since, s.offered_at], sort_keys=True)
    # ---- sending
    def control_due(s, now):
        if s.cks is None or s.ckr is None: return None
        if s.role == "I":
            by_count = s.since >= OFFER_AFTER
            by_time = WEEK and s.since >= 1 and abs(now - (s.offered_at or 0)) >= WEEK
            if (s.pending is None or MUT == "reoffer") and ((s.seed is None and (by_count or by_time)) or (s.seed is not None and abs(now - s.offered_at) >= REOFFER_AFTER)):
                return "offer"
        elif s.owed is not None: return "answer"
        return None
    def encrypt(s, app, now, ctl=None):
        block = None
        if ctl == "offer":
            s.offer_id += 1; sk = new_sk(s.rng); s.seed = (s.offer_id, sk); s.offered_at = now
            block = ["offer", s.offer_id, dh_pub(sk)]
        elif ctl == "answer":
            oid, ek = s.owed; r = new_sk(s.rng); ct = dh_pub(r); ss = H("kem", dh(r, ek))
            s.pending = (oid, ss.hex(), H("th", oid, ek, ct).hex()); s.owed = None; s.last_answered = oid
            block = ["answer", oid, ct]
        s.cks, mk = kdf_ck(s.cks)
        h = (dh_pub(s.dhs), s.pn, s.ns); s.ns += 1; s.since += 1
        return (h, seal(mk, hdr(*h), [block, app]))
    # ---- receiving: commit on success
    def decrypt(s, msg):
        snap = copy.deepcopy(s.__dict__); rng = s.rng
        tries = ([True] if MUT == "nofallback" else [True, False]) if (s.role == "R" and s.pending is not None) else [False]
        for mix in tries:
            pt = s._decrypt(msg, mix)
            if pt is not None:
                s.since += 1; s._control(pt[0]); return pt[1]
            s.__dict__ = copy.deepcopy(snap); s.rng = rng
        return None
    def _skip(s, until):
        if s.ckr is None: return
        while s.nr < until:
            s.ckr, mk = kdf_ck(s.ckr); s.skipped[(s.dhr, s.nr)] = mk; s.nr += 1
    def _decrypt(s, msg, mix):
        (dhp, pn, n), box = msg
        ad = hdr(dhp, pn, n)
        if (dhp, n) in s.skipped:
            return open_(s.skipped.pop((dhp, n)), ad, box)
        if not isinstance(dhp, int) or not (0 <= pn < 10**6 and 0 <= n < 10**6): return None
        if dhp != s.dhr:
            if n > 500 or pn > s.nr + 500: return None
            s._skip(pn)
            s.pn, s.ns, s.nr, s.dhr = s.ns, 0, 0, dhp
            if mix:                                   # responder: the peer's new chain carries the switch
                oid, ss, th = s.pending
                s.rk, s.ckr = kdf_root(s.rk, dh(s.dhs, dhp), ss, th, s.epoch + 1); s.epoch += 1; s.pending = None; s.since = 0
            else:
                s.rk, s.ckr = kdf_root(s.rk, dh(s.dhs, dhp))
            s.dhs = new_sk(s.rng)
            if s.role == "I" and s.pending is not None:   # initiator: its new sending chain carries the switch
                oid, ss, th = s.pending
                s.rk, s.cks = kdf_root(s.rk, dh(s.dhs, dhp), ss, th, s.epoch + 1); s.epoch += 1; s.pending = None; s.since = 0
            else:
                s.rk, s.cks = kdf_root(s.rk, dh(s.dhs, dhp))
        elif mix: return None
        if n < s.nr or n > s.nr + 500: return None
        s._skip(n)
        s.ckr, mk = kdf_ck(s.ckr); s.nr += 1
        return open_(mk, ad, box)
    def _control(s, block):
        if not block: return
        kind, oid, val = block
        if kind == "offer" and s.role == "R":
            if MUT == "stale" or (oid > s.last_answered and (s.owed is None or oid > s.owed[0])): s.owed = (oid, val)
        elif kind == "answer" and s.role == "I":
            if s.seed is not None and s.seed[0] == oid and (s.pending is None or MUT == "reoffer"):
                ss = H("kem", dh(s.seed[1], val))
                s.pending = (oid, ss.hex(), H("th", oid, dh_pub(s.seed[1]), val).hex()); s.seed = None

def run(seed, steps=600, hostile=True):
    rng = random.Random(seed)
    rk0 = H("rk0", seed); b0 = new_sk(rng)
    A = Party("I", rk0, rng, dhr=dh_pub(b0)); B = Party("R", rk0, rng, dhs=b0)
    bag = {"A": [], "B": []}           # messages waiting for A / for B: [msg, delivered?]
    stats = dict(sent=0, delivered=0, dup=0, lost=0, forged=0, offers=0, answers=0)
    def send(frm, to, now, app):
        if frm.cks is None: return
        ctl = frm.control_due(now)
        if ctl: stats["offers" if ctl == "offer" else "answers"] += 1
        bag["A" if to is A else "B"].append([frm.encrypt(app, now, ctl), False]); stats["sent"] += 1
    def deliver(to, name, item):
        before = to.state()
        got = to.decrypt(item[0])
        if got is None:
            assert item[1], f"seed {seed}: a genuine message that was never delivered did not decrypt"
            assert to.state() == before, f"seed {seed}: a failed decrypt changed state"
            stats["dup"] += 1
        else:
            assert not item[1], f"seed {seed}: a message decrypted twice"
            item[1] = True; stats["delivered"] += 1
    for now in range(steps):
        r = rng.random()
        if r < 0.18: send(A, B, now, "a%d" % now)
        elif r < 0.34: send(B, A, now, "b%d" % now)
        elif r < 0.90:
            name = rng.choice("AB"); to = A if name == "A" else B
            if bag[name]:
                i = rng.randrange(len(bag[name])); item = bag[name][i]
                deliver(to, name, item)
                if item[1] and rng.random() < 0.7: bag[name].pop(i)      # else it stays and comes again
        elif hostile and r < 0.93:
            name = rng.choice("AB")
            pend = [i for i, it in enumerate(bag[name]) if not it[1]]
            if pend and rng.random() < 0.5: bag[name].pop(rng.choice(pend)); stats["lost"] += 1   # lost for good
        elif hostile:
            name = rng.choice("AB"); to = A if name == "A" else B
            if bag[name]:
                (dhp, pn, n), box = rng.choice(bag[name])[0]
                k = rng.randrange(5)
                if k == 0: box = bytes([box[0] ^ 1]) + box[1:]
                elif k == 1: n += 1 + rng.randrange(3)
                elif k == 2: pn += 1
                elif k == 3: dhp = dh_pub(new_sk(rng))
                else: dhp ^= 1
                before = to.state()
                assert to.decrypt(((dhp, pn, n), box)) is None, f"seed {seed}: a forgery was accepted"
                assert to.state() == before, f"seed {seed}: a forgery changed state"
                stats["forged"] += 1
    # flush: deliver what is left, then a few clean round trips
    for _ in range(8):
        for name, to in (("A", A), ("B", B)):
            for item in list(bag[name]):
                if not item[1]: deliver(to, name, item)
            bag[name].clear()
        send(A, B, steps, "fa"); send(B, A, steps, "fb")
    for name, to in (("A", A), ("B", B)):
        for item in bag[name]: deliver(to, name, item)
        bag[name].clear()
    # the last switch may have happened on the very last delivery: let each side speak once more
    for _ in range(3):
        send(A, B, steps, "za"); item = bag["B"].pop(); deliver(B, "B", item)
        send(B, A, steps, "zb"); item = bag["A"].pop(); deliver(A, "A", item)
    send(A, B, steps, "last"); item = bag["B"].pop(); deliver(B, "B", item)   # the initiator speaks last
    assert A.epoch == B.epoch, f"seed {seed}: epochs differ {A.epoch} {B.epoch}"
    stats["epoch"] = A.epoch
    return stats

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    tot = {}
    zero = 0
    for seed in range(1, n + 1):
        st = run(seed)
        zero += st["epoch"] == 0
        for k, v in st.items(): tot[k] = tot.get(k, 0) + v
    print(f"runs {n}: {tot}; runs with no switch at all: {zero}")
    calm = [run(10_000 + i, hostile=False)["epoch"] for i in range(50)]
    print(f"calm network, 50 runs: switches per run min {min(calm)} max {max(calm)}")
