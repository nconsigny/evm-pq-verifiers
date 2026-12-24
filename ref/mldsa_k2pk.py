"""The expanded public key of the kernels src/mldsa/geas/MLDSAForward2.eas and src/mldsa/44/geas/MLDSA44Matrix2.eas, MLDSA65Matrix2.eas and
MLDSA87Matrix2.eas (21,216, 38,112 and 67,680 bytes, as ref/mldsa_kpk.py's), and what those kernels compute:
ML-DSA's verification with every polynomial given modulo the 64 factors X^4 - g of X^256 + 1, where the
transform of FIPS 204 is stopped two layers before its end.

The element n of a polynomial p, for n from 0 to 63, is p modulo X^4 - g(n): four coefficients, the coefficients
4 n to 4 n + 3 of `six(p)`, which is Algorithm 41 of FIPS 204 without its layers of lengths 2 and 1. g(n) is the
root zetas[32 + n / 2] of that algorithm if n is even, and its opposite if n is odd. The product of two
polynomials is, element by element, the product of two polynomials of degree 3 modulo X^4 - g(n) (`times`).

The key. For a public key pk = (rho, t1) of k rows and l columns, the bytes are placed as ref/mldsa_kpk.py's:
k l + k polynomials of 1,056 bytes, the word 32 and 32 words of 8 fields of 32 bits, A[i][j] at 1056 (l i + j)
and then the polynomial of t1[i] at 1056 (k l + i); then the word 64 and tr = H(pk). Two things differ.

  - A polynomial is given by its 64 elements, two in a word: in the word m, the coefficient j of the element
    2 m is the field 2 j (the bits from 64 j) and the coefficient j of the element 2 m + 1 is the field 2 j + 1
    (the bits from 64 j + 32). So the even fields of a word, each in the low half of a lane of 64 bits, are an
    element as the kernel multiplies it, and so are the even fields of the 32 bytes that start 4 bytes earlier.
  - The polynomial at 1056 (k l + i) is the opposite of t1[i] 2^13: the kernel adds l + 1 products.

A field is any 32 bits. The kernel of the rows computes with the number that the field is, exactly (its source
says why no sum can overflow), so a field acts as its residue modulo Q: `row` and `verify_k2` say what the
answer is for every key, whether its fields are below Q or not. The words 32 and 64 are not read.

tr is read in the key, not computed from it: what binds a key to an account must cover every byte of it, since
a signature can hold under a key that differs in t1 (its last polynomials), and holds under the same key with
a multiple of Q added to a field.
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa
import mldsa_kpk
from mldsa import D, PARAMS, Q, ZETAS


def base(name):
    """The standard set of a program's name: MLDSA44 for MLDSA44K2."""
    return name[:7]


def size(name):
    return mldsa_kpk.size(name)


def g(n):
    """The element n is modulo X^4 - g(n)."""
    return ZETAS[32 + n // 2] if n % 2 == 0 else Q - ZETAS[32 + n // 2]


def six(w):
    """The 64 elements of the polynomial w: Algorithm 41 of FIPS 204 stopped after its layer of length 4."""
    w, m, n = list(w), 0, 128
    while n >= 4:
        for start in range(0, 256, 2 * n):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + n):
                t = z * w[j + n] % Q
                w[j + n] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        n //= 2
    return w


def unsix(w):
    """The polynomial whose 64 elements are w: Algorithm 42 of FIPS 204 from its layer of length 4."""
    w, m, n = list(w), 64, 4
    while n < 256:
        for start in range(0, 256, 2 * n):
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + n):
                t = w[j]
                w[j] = (t + w[j + n]) % Q
                w[j + n] = z * (t - w[j + n]) % Q
        n *= 2
    f = pow(64, -1, Q)
    return [f * x % Q for x in w]


def times(a, b):
    """The product of two polynomials given by their elements: modulo X^4 - g(n) for the element n."""
    out = []
    for n in range(64):
        x, y, c = a[4 * n:4 * n + 4], b[4 * n:4 * n + 4], [0] * 7
        for i in range(4):
            for j in range(4):
                c[i + j] += x[i] * y[j]
        out += [(c[i] + g(n) * (c[i + 4] if i < 3 else 0)) % Q for i in range(4)]
    return out


def poly(cells):
    """The 1,056 bytes of a polynomial whose elements are `cells`, the coefficient j of the element n at 4 n + j."""
    return (32).to_bytes(32, "big") + b"".join(
        sum(cells[8 * m + j] << (64 * j) | cells[8 * m + 4 + j] << (64 * j + 32) for j in range(4)).to_bytes(32, "big") for m in range(32))


def pack(name, A, t, tr):
    """The key whose matrix is A (k rows of l polynomials, by their elements), whose last k polynomials are t (the
    opposites of t1[i] 2^13, by their elements), and whose tr is tr."""
    k, l = PARAMS[base(name)][:2]
    return b"".join(poly(A[i][j]) for i in range(k) for j in range(l)) + b"".join(poly(t[i]) for i in range(k)) + (64).to_bytes(32, "big") + tr


def unpack(name, xpk):
    """(A, t, tr) of an expanded key: the fields as they are, 32 bits each, whatever they hold."""
    k, l = PARAMS[base(name)][:2]
    def cells(at):
        words = [int.from_bytes(xpk[at + 32 + 32 * m:at + 64 + 32 * m], "big") for m in range(32)]
        return [(words[n // 2] >> (64 * j + 32 * (n % 2))) & 0xffffffff for n in range(64) for j in range(4)]
    return [[cells(1056 * (l * i + j)) for j in range(l)] for i in range(k)], [cells(1056 * (k * l + i)) for i in range(k)], xpk[-64:]


def expand(name, pk):
    """The expanded key of the standard public key `pk`."""
    std = base(name)
    k, l = PARAMS[std][:2]
    assert len(pk) == mldsa.sizes(std)[0]
    rho = pk[:32]
    t1 = [mldsa.bits_le(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)]
    A = [[six(mldsa.intt(mldsa.rej_ntt_poly(rho + bytes([j, i])))) for j in range(l)] for i in range(k)]
    return pack(name, A, [[(Q - x) % Q for x in six([c << D for c in p])] for p in t1], hashlib.shake_256(pk).digest(64))


def from_k(name, xpk):
    """The key of this layout for the same matrix, t1 and tr as the key `xpk` of ref/mldsa_kpk.py's layout, whose
    cells are below Q."""
    A, t, tr = mldsa_kpk.unpack(name, xpk)
    return pack(name, [[six(mldsa.intt(p)) for p in row] for row in A], [[(Q - x) % Q for x in six(mldsa.intt(p))] for p in t], tr)


def lanes(p):
    """A polynomial as the kernels take and return it: 64 words, the number at 4 m + j in the lane j of the word m."""
    return b"".join(sum(p[4 * m + j] << (64 * j) for j in range(4)).to_bytes(32, "big") for m in range(64))


def unlanes(data):
    return [(int.from_bytes(data[32 * m:32 * m + 32], "big") >> (64 * j)) & 0xffffffffffffffff for m in range(64) for j in range(4)]


def row_input(transforms, cells, hints):
    """The calldata of the kernel of the rows: the l + 1 transforms (lists of 256 numbers, as MLDSAForward2 returns
    them), the l + 1 polynomials of the row of the key (their fields), the hints of the row (256 bits)."""
    key = b"".join(poly(p) for p in cells)
    return b"".join(lanes(p) for p in transforms) + sum(bit << j for j, bit in enumerate(hints)).to_bytes(32, "big") + key[32:]


def elements(transforms, cells):
    """The elements of a row: the sum of the products of the l + 1 transforms by the l + 1 polynomials of the row
    of the key, every number modulo Q."""
    total = [0] * 256
    for z, a in zip(transforms, cells):
        total = [(x + y) % Q for x, y in zip(total, times([v % Q for v in z], [v % Q for v in a]))]
    return total


def row(name, transforms, cells, hints):
    """What the kernel of the rows returns: w1Encode of UseHint of the hints and of the polynomial whose elements
    are `elements(transforms, cells)`."""
    g2 = PARAMS[base(name)][4]
    w = unsix(elements(transforms, cells))
    w1 = [mldsa.use_hint(hints[n], w[n], g2) for n in range(256)]
    width = 6 if g2 == (Q - 1) // 88 else 4
    return sum(v << (width * n) for n, v in enumerate(w1)).to_bytes(32 * width, "little")


def verify_k2(name, xpk, sig, msg, prefix=b"\x00\x00"):
    """What a verifier that gives this key to the kernels must answer for xpk || sig || msg (src/mldsa/*/geas/MLDSA*K2.eas):
    Algorithm 8 of FIPS 204 with the matrix, the opposite of t1 2^13 and tr read in xpk, every field modulo Q.
    For a key that `expand` made, that is ML-DSA.Verify on the standard key."""
    std = base(name)
    k, l, tau, g1bits, g2, omega, ctb = PARAMS[std]
    beta, g1 = tau * mldsa.ETA[std], 1 << g1bits
    sigb = mldsa.sizes(std)[1]
    if len(xpk) != size(name) or len(sig) < sigb:
        return False
    sig, msg = sig[:sigb], sig[sigb:] + msg
    A, t, tr = unpack(name, xpk)
    ct, zb = sig[:ctb], 32 * (g1bits + 1)
    z = [[(g1 - v) % Q for v in mldsa.bits_le(sig[ctb + zb * j:ctb + zb * (j + 1)], g1bits + 1, 256)] for j in range(l)]
    h = mldsa.hint_unpack(sig[ctb + zb * l:], k, omega)
    if h is None:
        return False
    mu = hashlib.shake_256(tr + prefix + msg).digest(64)
    c = mldsa.sample_in_ball(ct, tau)
    transforms = [six(p) for p in z] + [six(c)]
    enc = b"".join(row(name, transforms, A[r] + [t[r]], h[r]) for r in range(k))
    zmax = max(min(x, Q - x) for p in z for x in p)
    return zmax < g1 - beta and hashlib.shake_256(mu + enc).digest(ctb) == ct
