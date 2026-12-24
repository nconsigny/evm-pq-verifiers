"""Inverse of Keccak-f[1600], and the two structural facts used in REVIEW-HINTED-SPONGE.md.

Run:  /projects/pq-evm-verifiers/.venv/bin/python /projects/pq-evm-verifiers/research/attacks/keccak_inv.py
"""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "ref"))
import keccak
from keccak import M, R, RC, rot


def rot_inv(v, r):
    return rot(v, (64 - r) % 64)


def chi_inv_row(row):
    """Invert chi on one row of 5 lanes, bit by bit (chi is invertible for odd widths)."""
    out = [0] * 5
    for bit in range(64):
        b = [(row[x] >> bit) & 1 for x in range(5)]
        a = [0] * 5
        # a[x] = b[x] ^ (~a[x+1] & a[x+2]); solve by the standard 5-bit recurrence.
        for x in (0, 1, 2, 3, 4):
            pass
        # brute force over 32 possibilities is cheapest and certainly correct
        for cand in range(32):
            aa = [(cand >> x) & 1 for x in range(5)]
            if all(aa[x] ^ ((1 - aa[(x + 1) % 5]) & aa[(x + 2) % 5]) == b[x] for x in range(5)):
                a = aa
                break
        else:
            raise AssertionError("chi not invertible?")
        for x in range(5):
            out[x] |= a[x] << bit
    return out


def theta_inv(a):
    """Invert theta: solve for the column parities c[x] from the post-theta state."""
    # post-theta p[x+5y] = a[x+5y] ^ d[x], d[x] = c[x-1] ^ rot(c[x+1],1).
    # column parity of p: cp[x] = c[x] ^ (5 * d[x]) = c[x] ^ d[x]  (5 odd => xor of 5 copies = d[x])
    cp = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
    # cp[x] = c[x] ^ c[x-1] ^ rot(c[x+1],1).  Solve this 320-bit GF(2) linear system once.
    global _THETA_SOLVER
    try:
        solver = _THETA_SOLVER
    except NameError:
        solver = _THETA_SOLVER = _build_theta_solver()
    c = solver(cp)
    d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
    return [a[x + 5 * y] ^ d[x] for y in range(5) for x in range(5)]


def _build_theta_solver():
    """Gaussian elimination over GF(2) for cp = L(c), c in (GF(2)^64)^5."""
    n = 320
    rows = []
    for j in range(n):
        c = [0] * 5
        c[j // 64] = 1 << (j % 64)
        cp = [c[x] ^ c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
        v = 0
        for x in range(5):
            v |= cp[x] << (64 * x)
        rows.append((v, 1 << j))
    # reduce to row echelon on the 320-bit image
    basis = {}
    for v, e in rows:
        while v:
            p = v.bit_length() - 1
            if p not in basis:
                basis[p] = (v, e)
                break
            v2, e2 = basis[p]
            v ^= v2
            e ^= e2
        else:
            raise AssertionError("theta singular")

    def solve(cp):
        v = 0
        for x in range(5):
            v |= cp[x] << (64 * x)
        e = 0
        while v:
            p = v.bit_length() - 1
            if p not in basis:
                raise AssertionError("cp not in image")
            v2, e2 = basis[p]
            v ^= v2
            e ^= e2
        return [(e >> (64 * x)) & M for x in range(5)]

    return solve


def f1600_inv(a):
    """Inverse of keccak.f1600."""
    a = list(a)
    for rc in reversed(RC):
        a[0] ^= rc
        # invert chi (acts on rows y)
        b = [0] * 25
        for y in range(5):
            row = chi_inv_row([a[x + 5 * y] for x in range(5)])
            for x in range(5):
                b[x + 5 * y] = row[x]
        # invert rho+pi:  b_out[y + 5*((2x+3y)%5)] = rot(p[x+5y], R[x,y])  where p = theta(a)
        p = [0] * 25
        for x in range(5):
            for y in range(5):
                p[x + 5 * y] = rot_inv(b[y + 5 * ((2 * x + 3 * y) % 5)], R[(x, y)])
        a = theta_inv(p)
    return a


# ---------------------------------------------------------------- structural facts

def D(tail):
    """The last Keccak-256 block as a 200-byte state (rate 136, capacity 0)."""
    blk = bytearray(tail) + b"\x01" + bytes(135 - len(tail))
    blk[135] |= 0x80
    return bytes(blk) + bytes(64)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def to_lanes(s):
    return [int.from_bytes(s[8 * i:8 * i + 8], "little") for i in range(25)]


def to_bytes(a):
    return b"".join(v.to_bytes(8, "little") for v in a)


if __name__ == "__main__":
    random.seed(11)

    # 0. the inverse is really the inverse
    for _ in range(20):
        s = [random.getrandbits(64) for _ in range(25)]
        assert f1600_inv(keccak.f1600(s)) == s
        assert keccak.f1600(f1600_inv(s)) == s
    print("f1600_inv: ok (20 random states, both directions)")

    D1, D2 = D(b""), D(b"\x00")
    Delta = xor(D1, D2)
    assert Delta == b"\x01\x01" + bytes(198), Delta[:4].hex()
    print("Delta = D('') xor D(0x00) =", Delta[:4].hex(), "... (bytes 0,1 only)")

    # 1. ATTACK (c), exact: S* = S xor Delta swaps the two fingerprint inputs.
    #    Then the two 256-bit fingerprint checks collapse into the SINGLE condition g1 == g2.
    for _ in range(200):
        S = bytes(random.getrandbits(8) for _ in range(200))
        Sstar = xor(S, Delta)
        assert xor(Sstar, D1) == xor(S, D2)
        assert xor(Sstar, D2) == xor(S, D1)
    print("delta=Delta: S* xor D1 == S xor D2 and S* xor D2 == S xor D1  (200/200, exact)")

    # 2. the same, with the real permutation, on a truncated fingerprint (16 bits instead of 256)
    #    to make the search feasible: find a one-block message m with g1|16 == g2|16, then
    #    S* = S(m) xor Delta passes BOTH truncated checks although S* != S(m).
    def state_of(block136):
        return to_bytes(keccak.f1600(to_lanes(block136 + bytes(64))))

    def fp(state, Dt, w=2):
        return to_bytes(keccak.f1600(to_lanes(xor(state, Dt))))[:w]

    tries = 0
    while True:
        tries += 1
        m = bytes(random.getrandbits(8) for _ in range(136))
        S = state_of(m)
        if fp(S, D1) == fp(S, D2):
            break
    Sstar = xor(S, Delta)
    assert Sstar != S
    assert fp(Sstar, D1) == fp(S, D1) and fp(Sstar, D2) == fp(S, D2)
    print(f"16-bit fingerprints: forged S* != S(m) accepted after {tries} messages (expect ~2^16)")

    # 3. ONE fingerprint, no constraint on S*: broken in 3 queries with f^-1, at FULL 256 bits.
    m = bytes(random.getrandbits(8) for _ in range(136))      # query 1: S(m)
    S = state_of(m)
    g1 = to_bytes(keccak.f1600(to_lanes(xor(S, D1))))[:32]     # query 2: the true fingerprint
    y = g1 + bytes(random.getrandbits(8) for _ in range(168))  # any output with that prefix
    Sstar = xor(to_bytes(f1600_inv(to_lanes(y))), D1)          # query 3: one inverse query
    assert Sstar != S
    assert to_bytes(keccak.f1600(to_lanes(xor(Sstar, D1))))[:32] == g1
    print("one fingerprint, unconstrained S*: BROKEN with 3 queries at the full 256 bits")
    print("ok")
