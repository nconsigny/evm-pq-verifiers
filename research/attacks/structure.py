"""Structural facts about the four permutation inputs of HINTED-SPONGE.md section 3, and the
birthday shape of the one- and two-fingerprint checks.

Run:  /projects/pq-evm-verifiers/.venv/bin/python /projects/pq-evm-verifiers/research/attacks/structure.py
"""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "ref"))
import keccak

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keccak_inv import D, xor, to_lanes, to_bytes


def pad_shake(x):
    p = bytearray(x) + b"\x1f" + bytes(-(len(x) + 1) % 136)
    p[-1] |= 0x80
    return bytes(p)


def state(block200):
    return to_bytes(keccak.f1600(to_lanes(block200)))


D1, D2 = D(b""), D(b"\x00")

# ---- 1. sizes of X = mu || w1Encode(w1') and the number of SHAKE blocks
print("X = mu || w1Encode(w1'):")
for name, k, w1bits, lam4 in (("ML-DSA-44", 4, 6, 32), ("ML-DSA-65", 6, 4, 48), ("ML-DSA-87", 8, 4, 64)):
    n = 64 + k * 256 * w1bits // 8
    blocks = (n + 1 + 135) // 136
    print(f"  {name}: |X| = {n}, pad_shake -> {blocks} blocks"
          f"{'  (|X| is a multiple of 136: a FULL extra block)' if n % 136 == 0 else ''}"
          f", |c~| = {lam4}, |R*| = {200 - lam4}")

# ---- 2. which of the four permutation inputs can be made to coincide
# P1 = pad_shake(tr||M') (as a 200-byte state), P2 = pad_shake(c~), P3 = S* ^ D1, P4 = S* ^ D2,
# with S* = c~ || R*, R* free, c~ free, tr free (the adversary may choose the key).
print("\ncoincidences among the four permutation inputs:")
random.seed(3)
for name, lam4 in (("ML-DSA-44", 32), ("ML-DSA-65", 48), ("ML-DSA-87", 64)):
    bad = []
    for _ in range(2000):
        ct = bytes(random.getrandbits(8) for _ in range(lam4))
        Rs = bytes(random.getrandbits(8) for _ in range(200 - lam4))
        P2 = pad_shake(ct) + bytes(64)
        Ss = ct + Rs
        P3, P4 = xor(Ss, D1), xor(Ss, D2)
        # P2 vs P3: byte 0.  P2[0] = c~[0]; P3[0] = c~[0]^0x01  -> always differ
        if P2[0] == P3[0]:
            bad.append("P2=P3")
        # P2 vs P4: byte 1.  P2[1] = c~[1]; P4[1] = c~[1]^0x01  -> always differ (needs lam4>=2)
        if P2[1] == P4[1]:
            bad.append("P2=P4")
        if P3 == P4:
            bad.append("P3=P4")
    print(f"  {name}: P2!=P3, P2!=P4, P3!=P4 forced on 2000 random tries: {'OK' if not bad else bad}")
print("  P1 != P2 always: |tr||M'| >= 64+2 = 66 > 64 >= |c~|, so pad_shake differs.")
# P1 = P3 IS reachable: it forces S* = pad_shake(tr||M') ^ D1, hence c~ = (tr[0]^1)||tr[1:lam4].
tr = bytes(random.getrandbits(8) for _ in range(64))
Mp = b"\x00\x00" + bytes(random.getrandbits(8) for _ in range(32))
P1 = pad_shake(tr + Mp) + bytes(64)
Ss = xor(P1, D1)
print(f"  P1 = P3 IS reachable: set S* = pad_shake(tr||M') ^ D1, forcing c~ = S*[:lam4]"
      f" = {Ss[:4].hex()}... ; then check3 degenerates to mu*[0:32] == g1 (still 256 bits), and")
print(f"    check4 is on P1 ^ Delta, a fresh point (256 more bits): 512 bits total, NO gain.")
assert xor(Ss, D1) == P1

# ---- 3. birthday shape, w-bit fingerprints, with the c~ prefix constraint of section 3.
#   list A: J "signatures" -> (g1,g2) ;  list B: N hints R* -> (h1,h2), all with the SAME c~.
#   one fingerprint: a match needs J*N ~ 2^w   (2^(w/2) each) -> q^2/2^w
#   two fingerprints: J*N ~ 2^(2w)             (2^w each)     -> q^2/2^(2w)
def fp(st, Dt, w):
    return to_bytes(keccak.f1600(to_lanes(xor(st, Dt))))[:w]


for w, nf in ((2, 1), (3, 1), (2, 2)):
    random.seed(100 + w + 10 * nf)
    ct = bytes(random.getrandbits(8) for _ in range(32))
    A, B, qa, qb = {}, {}, 0, 0
    hit = None
    while hit is None:
        # one more "signature": a fresh X with the same c~ (vary w1Encode), giving (g1,g2)
        X = ct + bytes(random.getrandbits(8) for _ in range(200))      # stand-in for mu||w1Encode
        S = state(pad_shake(X)[:136] + bytes(64)) if len(pad_shake(X)) == 136 else None
        p = pad_shake(X)
        a = [0] * 25
        for off in range(0, len(p), 136):
            for i in range(17):
                a[i] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
            a = keccak.f1600(a)
        S = to_bytes(a)
        qa += len(p) // 136 + nf
        key = fp(S, D1, w) + (fp(S, D2, w) if nf == 2 else b"")
        A.setdefault(key, S)
        if key in B:
            hit = (key, S, B[key])
            break
        # one more hint
        Rs = bytes(random.getrandbits(8) for _ in range(200 - 32))
        Ss = ct + Rs
        qb += nf
        key2 = fp(Ss, D1, w) + (fp(Ss, D2, w) if nf == 2 else b"")
        B.setdefault(key2, Ss)
        if key2 in A:
            hit = (key2, A[key2], Ss)
            break
    key, S, Ss = hit
    assert S != Ss
    assert fp(Ss, D1, w) == fp(S, D1, w)
    if nf == 2:
        assert fp(Ss, D2, w) == fp(S, D2, w)
    bits = 8 * w * nf
    print(f"\n{nf} fingerprint(s) of {8*w} bits ({bits} bits matched): collision after "
          f"|A|={len(A)}, |B|={len(B)} (expect ~2^{bits/2:.0f} each); S* != S(m), both checks pass.")
print("\nok")
