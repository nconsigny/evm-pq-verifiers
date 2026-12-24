"""The expanded public key of the ML-DSA verifiers of src/mldsa/*/geas/MLDSA*X.eas, and their verification written plainly.

A standard public key is rho and t1. Its expansion holds what a verification computes from the key alone, which
is the same for every signature: the matrix A = ExpandA(rho), whose polynomials are in the NTT domain, the
polynomials NTT(t1 2^d), and tr = H(pk), 64 bytes. `expand` lays them out as src/mldsa/geas/lib/MLDSAXCore.eas reads them:

    for each batch of four rows (rows 4 b to 4 b + 3), for each m from 0 to 127, the words that the program's
    %Terms macro of that batch reads, each of 8 cells of 32 bits, then tr.

A cell holds a coefficient, a number below Q (the verifier reads its low 23 bits). The lane j of a word (its bits
64 j to 64 j + 63) holds two cells: the coefficient 2 m of a polynomial in its low 32 bits, and the coefficient
2 m + 1 of the same polynomial in its high 32 bits. Which polynomial is in which lane of which word is `layout`.

    .venv/bin/python ref/mldsa_xpk.py        checks `verify_x` against ref/mldsa.py on fresh keys
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa
from mldsa import Q, D, PARAMS

M23 = (1 << 23) - 1


def layout(name):
    """The words of a pair of coefficients, batch by batch: each word is its four lanes, from the lane 3 down to
    the lane 0, and a lane is None (zero cells) or (row, column), the column L being NTT(t1 2^d) of the row."""
    k, l = PARAMS[name][:2]
    first = lambda i: [(i, 0), (i, 1), (i, 2), (i, 3)]
    if name == "MLDSA44":           # the four rows, then t1 of the rows 3 to 0
        return [[first(i) for i in range(4)] + [[(3, 4), (2, 4), (1, 4), (0, 4)]]]
    if name == "MLDSA65":           # the column 4 and t1 of two rows in a word
        pair = lambda hi, lo: [(hi, 4), (hi, 5), (lo, 4), (lo, 5)]
        return [[first(i) for i in range(4)] + [pair(3, 1), pair(2, 0)], [first(4), first(5), pair(4, 5)]]
    return [[w for i in range(4 * b, 4 * b + 4) for w in (first(i), [(i, 4), (i, 5), (i, 6), (i, 7)])] for b in range(2)]


def pack(name, columns, tr):
    """The expanded key whose row i has the polynomials columns[i][0..L] (the last is that of t1), and whose tr is `tr`."""
    out = b""
    for batch in layout(name):
        for m in range(128):
            for word in batch:
                v = 0
                for lane, cell in zip((3, 2, 1, 0), word):
                    if cell is not None:
                        i, j = cell
                        v |= (columns[i][j][2 * m] | columns[i][j][2 * m + 1] << 32) << (64 * lane)
                out += v.to_bytes(32, "big")
    return out + tr


def unpack(name, xpk):
    """What a verifier reads in `xpk`: the polynomials of each row, the low 23 bits of each cell, and tr."""
    k, l = PARAMS[name][:2]
    columns, at = [[[0] * 256 for _ in range(l + 1)] for _ in range(k)], 0
    for batch in layout(name):
        for m in range(128):
            for word in batch:
                v = int.from_bytes(xpk[at:at + 32], "big")
                at += 32
                for lane, cell in zip((3, 2, 1, 0), word):
                    if cell is not None:
                        i, j = cell
                        columns[i][j][2 * m] = (v >> (64 * lane)) & M23
                        columns[i][j][2 * m + 1] = (v >> (64 * lane + 32)) & M23
    return columns, xpk[at:at + 64]


def size(name):
    return 32 * 128 * sum(len(batch) for batch in layout(name)) + 64


def expand(name, pk):
    """The expanded key of the standard public key `pk`."""
    k, l = PARAMS[name][:2]
    assert len(pk) == mldsa.sizes(name)[0]
    rho = pk[:32]
    t1 = [mldsa.bits_le(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)]
    columns = [[mldsa.rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] + [mldsa.ntt([x << D for x in t1[r]])] for r in range(k)]
    return pack(name, columns, hashlib.shake_256(pk).digest(64))


def verify_x(name, xpk, sig, msg, prefix=b"\x00\x00"):
    """What src/mldsa/*/geas/MLDSA*X.eas answers for the input xpk || sig || msg, for any bytes: Algorithm 8 of FIPS 204 with
    the matrix, NTT(t1 2^d) and tr read in xpk, each coefficient being the low 23 bits of its cell, modulo Q."""
    k, l, tau, g1bits, g2, omega, ctb = PARAMS[name]
    beta, g1 = tau * mldsa.ETA[name], 1 << g1bits
    sigb = mldsa.sizes(name)[1]
    if len(xpk) != size(name) or len(sig) < sigb:
        return False
    sig, msg = sig[:sigb], sig[sigb:] + msg
    columns, tr = unpack(name, xpk)
    ct, zb = sig[:ctb], 32 * (g1bits + 1)
    z = [[(g1 - v) % Q for v in mldsa.bits_le(sig[ctb + zb * j:ctb + zb * (j + 1)], g1bits + 1, 256)] for j in range(l)]
    h = mldsa.hint_unpack(sig[ctb + zb * l:], k, omega)
    if h is None:
        return False
    mu = hashlib.shake_256(tr + prefix + msg).digest(64)
    c = mldsa.sample_in_ball(ct, tau)
    zh, ch = [mldsa.ntt(p) for p in z], mldsa.ntt(c)
    w = [mldsa.intt([(sum(columns[r][s][n] * zh[s][n] for s in range(l)) - ch[n] * columns[r][l][n]) % Q for n in range(256)]) for r in range(k)]
    w1 = [[mldsa.use_hint(h[r][n], w[r][n], g2) for n in range(256)] for r in range(k)]
    width = 6 if g2 == (Q - 1) // 88 else 4
    enc = b"".join(sum(v << (width * n) for n, v in enumerate(p)).to_bytes(32 * width, "little") for p in w1)
    zmax = max(min(x, Q - x) for p in z for x in p)
    return zmax < g1 - beta and hashlib.shake_256(mu + enc).digest(ctb) == ct


if __name__ == "__main__":
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    for name, scheme in (("MLDSA44", ML_DSA_44), ("MLDSA65", ML_DSA_65), ("MLDSA87", ML_DSA_87)):
        pk, sk = scheme.keygen()
        xpk = expand(name, pk)
        assert len(xpk) == size(name) and pack(name, *unpack(name, xpk)) == xpk
        for i in range(2):
            msg = os.urandom(i * 40)
            sig = scheme.sign(sk, msg)
            assert verify_x(name, xpk, sig, msg) and mldsa.verify(name, pk, msg, sig)
            bad = bytearray(sig); bad[40] ^= 1
            assert not verify_x(name, xpk, bytes(bad), msg)
        print(name, len(xpk))
