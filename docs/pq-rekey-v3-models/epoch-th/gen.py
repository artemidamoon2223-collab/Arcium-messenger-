# Copy of ../gen.py (2026-12-20): the epoch is an input of the mixing step and th has every field
# of the design's section 5. Otherwise as ../gen.py, which says:
# Generates ProVerif inputs for the version-3 rekey draft, second edition (no confirm tag,
# no epoch counter on the wire: the responder tries the mixing step, then the plain one).
import sys
HEAD = r'''
free c: channel.
free p: channel [private].
type exponent. type G. type kemsk. type kempk. type key.
const g: G [data].
fun exp(G, exponent): G.
equation forall x: exponent, y: exponent; exp(exp(g, x), y) = exp(exp(g, y), x).
fun kpk(kemsk): kempk.
fun kenc(kempk, bitstring): bitstring.
reduc forall s: kemsk, m: bitstring; kdec(kenc(kpk(s), m), s) = m.
fun kroot(key, G, bitstring, bitstring, bitstring): key.   (* mixing root step: rk, dh_out, ss, pq_epoch_new, transcript *)
fun krootp(key, G): key.                        (* ordinary root step *)
fun th(bitstring, bitstring, bitstring, bitstring, bitstring, bitstring, bitstring, bitstring, bitstring, kempk, bitstring): bitstring.   (* label, version, suite, 0x01, IK_A, 0x01, IK_B, offer_id, 0x03, ek, ct *)
fun kctl(key): key.  fun kmsgI(key): key.  fun kmsgR(key): key.
fun hdr(G): bitstring [data].
fun aead(key, bitstring, bitstring): bitstring.
reduc forall k: key, ad: bitstring, m: bitstring; adec(aead(k, ad, m), k, ad) = m.
const offer: bitstring. const answer: bitstring. const id1: bitstring. const id2: bitstring.
const one: bitstring. const two: bitstring. const ep1: bitstring. const ep2: bitstring. const lbl: bitstring. const ver3: bitstring. const suite3: bitstring. const ktx: bitstring. const ktkem: bitstring.
free rk0: key [private]. free ikA, ikB: bitstring.
free sI1, sR1, sI2, sR2: bitstring [private].
event IOffered(bitstring, kempk).
event RAnswered(bitstring, kempk, bitstring).
event ISwitch(bitstring, bitstring, key).
event RSwitch(bitstring, bitstring, key).
event RPlain(key).
'''
def model(name, queries, passive=False, mix=True, leak_start="", leak_s1=False, leak_ss1=False, leak_rk1=False, rep_r=False, quantum=True):
    ch = "p" if passive else "c"
    def send(x):  # passive: the adversary gets a copy of everything
        return f"out(c, {x}); out(p, {x});" if passive else f"out(c, {x});"
    def root(rk, dh, ss, ep, t): return f"kroot({rk}, {dh}, {ss}, {ep}, {t})" if mix else f"krootp({rk}, {dh})"
    I = f'''
let I =
  new s1: kemsk; event IOffered(id1, kpk(s1));
  {"out(c, s1);" if leak_s1 else ""}
  {send("aead(kctl(rk0), offer, (id1, kpk(s1)))")}
  in({ch}, (gb1: G, m: bitstring));
  let (=id1, ct1: bitstring) = adec(m, kctl(rk0), (answer, hdr(gb1))) in
  let ss1 = kdec(ct1, s1) in
  new a1: exponent;
  let rk1 = {root("rk0", "exp(gb1, a1)", "ss1", "ep1", "th(lbl, ver3, suite3, ktx, ikA, ktx, ikB, id1, ktkem, kpk(s1), ct1)")} in
  event ISwitch(one, ss1, rk1);
  {"out(c, rk1);" if leak_rk1 else ""}
  {send("(exp(g, a1), aead(kmsgI(rk1), hdr(exp(g, a1)), sI1))")}
  new s2: kemsk; event IOffered(id2, kpk(s2));
  {send("aead(kctl(rk1), offer, (id2, kpk(s2)))")}
  in({ch}, (gb2: G, m2: bitstring));
  let (=id2, ct2: bitstring) = adec(m2, kctl(rk1), (answer, hdr(gb2))) in
  let ss2 = kdec(ct2, s2) in
  new a2: exponent;
  let rk2 = {root("rk1", "exp(gb2, a2)", "ss2", "ep2", "th(lbl, ver3, suite3, ktx, ikA, ktx, ikB, id2, ktkem, kpk(s2), ct2)")} in
  event ISwitch(two, ss2, rk2);
  {send("(exp(g, a2), aead(kmsgI(rk2), hdr(exp(g, a2)), sI2))")}
  {"phase 1; out(c, (a1, a2))" if quantum else "0"}.
'''
    R = f'''
let R =
  in({ch}, m: bitstring);
  let (=id1, ek1: kempk) = adec(m, kctl(rk0), offer) in
  new ss1: bitstring; new b1: exponent;
  let ct1 = kenc(ek1, ss1) in
  event RAnswered(id1, ek1, ss1);
  {"out(c, ss1);" if leak_ss1 else ""}
  {send("(exp(g, b1), aead(kctl(rk0), (answer, hdr(exp(g, b1))), (id1, ct1)))")}
  in({ch}, (ga1: G, x: bitstring));
  let rk1 = {root("rk0", "exp(ga1, b1)", "ss1", "ep1", "th(lbl, ver3, suite3, ktx, ikA, ktx, ikB, id1, ktkem, ek1, ct1)")} in
  let (pt: bitstring) = adec(x, kmsgI(rk1), hdr(ga1)) in (
    event RSwitch(one, ss1, rk1);
    {send("aead(kmsgR(rk1), hdr(ga1), sR1)")}
    in({ch}, m2: bitstring);
    let (=id2, ek2: kempk) = adec(m2, kctl(rk1), offer) in
    new ss2: bitstring; new b2: exponent;
    let ct2 = kenc(ek2, ss2) in
    event RAnswered(id2, ek2, ss2);
    {send("(exp(g, b2), aead(kctl(rk1), (answer, hdr(exp(g, b2))), (id2, ct2)))")}
    in({ch}, (ga2: G, x2: bitstring));
    let rk2 = {root("rk1", "exp(ga2, b2)", "ss2", "ep2", "th(lbl, ver3, suite3, ktx, ikA, ktx, ikB, id2, ktkem, ek2, ct2)")} in
    let (pt2: bitstring) = adec(x2, kmsgI(rk2), hdr(ga2)) in
    event RSwitch(two, ss2, rk2);
    {send("aead(kmsgR(rk2), hdr(ga2), sR2)")}
    {"phase 1; out(c, (b1, b2))" if quantum else "0"}
  ) else (
    (* the mixing attempt failed: the ordinary step, as for a chain that carries no switch *)
    let rkp = krootp(rk0, exp(ga1, b1)) in
    let (pt3: bitstring) = adec(x, kmsgI(rkp), hdr(ga1)) in
    event RPlain(rkp)
  ).
'''
    main = f'''
process
  {leak_start}
  ( I | {"!" if rep_r else ""}R )
'''
    open(name + ".pv", "w").write("(* " + name + " *)\n" + HEAD + queries + I + R + main)

SEC = "query attacker(sI1); attacker(sR1); attacker(sI2); attacker(sR2).\n"
AUTH = '''query e: bitstring, ss: bitstring, k: key; event(RSwitch(e, ss, k)) ==> event(ISwitch(e, ss, k)).
query ss: bitstring, k: key, ek: kempk; event(ISwitch(one, ss, k)) ==> event(RAnswered(id1, ek, ss)).
query ss: bitstring, k: key, ek: kempk; event(ISwitch(two, ss, k)) ==> event(RAnswered(id2, ek, ss)).
query k: key; event(RPlain(k)).
query ss: bitstring, k: key; event(RSwitch(two, ss, k)).
'''
model("a1_active_secrecy_quantum", SEC)
model("a2_active_agreement", AUTH, quantum=False)
model("a3_active_agreement_many_responders", AUTH, quantum=False, rep_r=True)
model("a4_active_secrecy_many_responders", SEC, rep_r=True)
model("t1_stolen_before_offer", SEC, passive=True, leak_start="out(c, rk0);")
model("t1c_control_no_kem", SEC, passive=True, leak_start="out(c, rk0);", mix=False)
model("t2_stolen_with_initiator_seed", SEC, passive=True, leak_start="out(c, rk0);", leak_s1=True)
model("t3_stolen_with_pending_secret", SEC, passive=True, leak_start="out(c, rk0);", leak_ss1=True)
model("t4_stolen_after_first_switch", SEC, passive=True, leak_rk1=True)
model("t5_stolen_active", SEC, leak_start="out(c, rk0);")
