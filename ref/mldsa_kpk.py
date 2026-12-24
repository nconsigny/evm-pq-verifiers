"""The expanded public key of src/mldsa/44/geas/MLDSA44K.eas, MLDSA65K.eas and MLDSA87K.eas: that of ZKNoxHQ/ETHDILITHIUM's
verifiers (`flat_public_key` of its pythonref/prepare_pk_for_deployment.py; 21,216, 38,112 and 67,680 bytes).

For a public key pk = (rho, t1) of k rows and l columns: k l + k polynomials of 1,056 bytes, the word 32 and 32
words of 8 coefficients of 32 bits (the coefficient 8 m + j is the bits from 32 j of the word m): A[i][j] =
ExpandA(rho)[i][j] at 1056 (l i + j), then NTT(t1[i] 2^13) at 1056 (k l + i); then the word 64 and tr = H(pk).
The verifiers of this repository do not read the words 32 and 64."""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa
from mldsa import D, PARAMS, Q


def base(name):
    """The standard set of a program's name: MLDSA44 for MLDSA44K."""
    return name[:7]


def size(name):
    k, l = PARAMS[base(name)][:2]
    return 1056 * (k * l + k) + 96


def poly(coefficients):
    return (32).to_bytes(32, "big") + b"".join(sum(coefficients[8 * m + j] << (32 * j) for j in range(8)).to_bytes(32, "big") for m in range(32))


def pack(name, A, t, tr):
    """The key whose matrix is A (k rows of l polynomials), whose NTT(t1 2^13) is t, and whose tr is tr."""
    k, l = PARAMS[base(name)][:2]
    return b"".join(poly(A[i][j]) for i in range(k) for j in range(l)) + b"".join(poly(t[i]) for i in range(k)) + (64).to_bytes(32, "big") + tr


def unpack(name, xpk):
    """(A, t, tr) of an expanded key: the cells as they are, 32 bits each, whatever they hold."""
    k, l = PARAMS[base(name)][:2]
    def cells(at):
        return [(int.from_bytes(xpk[at + 32 + 32 * (n // 8):at + 64 + 32 * (n // 8)], "big") >> (32 * (n % 8))) & 0xffffffff for n in range(256)]
    return [[cells(1056 * (l * i + j)) for j in range(l)] for i in range(k)], [cells(1056 * (k * l + i)) for i in range(k)], xpk[-64:]


def expand(name, pk):
    """The expanded key of the standard public key `pk`."""
    std = base(name)
    k, l = PARAMS[std][:2]
    assert len(pk) == mldsa.sizes(std)[0]
    rho = pk[:32]
    t1 = [mldsa.bits_le(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)]
    A = [[mldsa.rej_ntt_poly(rho + bytes([j, i])) for j in range(l)] for i in range(k)]
    return pack(name, A, [mldsa.ntt([x << D for x in p]) for p in t1], hashlib.shake_256(pk).digest(64))


def verify_k(name, xpk, sig, msg, prefix=b"\x00\x00"):
    """What src/mldsa/*/geas/MLDSA*K.eas answers for the input xpk || sig || msg, when the kernels are there and every cell of
    the key is below Q: Algorithm 8 of FIPS 204 with the matrix, NTT(t1 2^13) and tr read in xpk. (For cells that
    are not below Q the answer is what the kernels' arithmetic gives, which this does not say.)"""
    std = base(name)
    k, l, tau, g1bits, g2, omega, ctb = PARAMS[std]
    beta, g1 = tau * mldsa.ETA[std], 1 << g1bits
    sigb = mldsa.sizes(std)[1]
    if len(xpk) != size(name) or len(sig) < sigb:
        return False
    sig, msg = sig[:sigb], sig[sigb:] + msg
    A, t, tr = unpack(name, xpk)
    assert all(x < Q for row in A for p in row for x in p) and all(x < Q for p in t for x in p), "a cell that is not below Q"
    ct, zb = sig[:ctb], 32 * (g1bits + 1)
    z = [[(g1 - v) % Q for v in mldsa.bits_le(sig[ctb + zb * j:ctb + zb * (j + 1)], g1bits + 1, 256)] for j in range(l)]
    h = mldsa.hint_unpack(sig[ctb + zb * l:], k, omega)
    if h is None:
        return False
    mu = hashlib.shake_256(tr + prefix + msg).digest(64)
    c = mldsa.sample_in_ball(ct, tau)
    zh, ch = [mldsa.ntt(p) for p in z], mldsa.ntt(c)
    w = [mldsa.intt([(sum(A[r][s][n] * zh[s][n] for s in range(l)) - ch[n] * t[r][n]) % Q for n in range(256)]) for r in range(k)]
    w1 = [[mldsa.use_hint(h[r][n], w[r][n], g2) for n in range(256)] for r in range(k)]
    width = 6 if g2 == (Q - 1) // 88 else 4
    enc = b"".join(sum(v << (width * n) for n, v in enumerate(p)).to_bytes(32 * width, "little") for p in w1)
    zmax = max(min(x, Q - x) for p in z for x in p)
    return zmax < g1 - beta and hashlib.shake_256(mu + enc).digest(ctb) == ct
