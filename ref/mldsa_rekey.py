"""An expanded key of the ported kernels made a key of this repository's kernels: ref/mldsa_kpk.py's layout to
ref/mldsa_k2pk.py's, for the same matrix, the same t1 and the same tr. The two keys have the same bytes in
number and in place; a verifier on one does not hold for the other.

It is how the vectors of the verifiers on the first key (vectors/MLDSA*K.json, H, KC, HC) are run on the
verifiers on the second (MLDSA*K2, H2, KC2, HC2): tools/pq.py and test/Verifiers.t.sol make the key of a vector
of the first family the key of the second before it is given, and the answer must be the same.

A polynomial of the first key is its 256 coefficients in the NTT domain, 8 a word; of the second, its 64
elements, the polynomial modulo each X^4 - g_n, two a word. The element b is made of the coefficients 4 b to
4 b + 3 alone: the two first layers of the inverse transform (Algorithm 42 of FIPS 204, its lengths 1 and 2),
and a quarter (`elements`: it is `six(intt(..))` of ref/mldsa_k2pk.py, which the tests compare it with). The
last polynomial of a row is NTT(t1 2^13) in the first key and the opposite of t1 2^13 in the second. The words
that the verifiers do not read are kept as they are, and so is tr: `key` is ref/mldsa_k2pk.py's `from_k`, which
writes 32 and 64 in those words, but for them. Cells that are not below Q are taken modulo Q.

A chunk of a key that is in the code of contracts is polynomials, whole: `chunk` makes the chunk of the second
key of a chunk of the first, and `code` does it for the code of a contract that is as long as a chunk and one
byte, which is what a verifier takes for a chunk; any other code is not one, and is left as it is."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa
import mldsa_ckey
import mldsa_kpk
from mldsa import PARAMS, Q, ZETAS

QUARTER = pow(4, -1, Q)


def elements(cells):
    """The 64 elements of the polynomial whose 256 coefficients in the NTT domain are `cells`, as a list of 256:
    the coefficient j of the element b at 4 b + j."""
    out = []
    for b in range(64):
        a0, a1, a2, a3 = cells[4 * b:4 * b + 4]
        u0, u1 = a0 + a1, -ZETAS[255 - 2 * b] * (a0 - a1)
        u2, u3 = a2 + a3, -ZETAS[254 - 2 * b] * (a2 - a3)
        z = -ZETAS[127 - b]
        out += [QUARTER * x % Q for x in (u0 + u2, u1 + u3, z * (u0 - u2), z * (u1 - u3))]
    return out


def polynomial(data, opposite):
    """The 1,056 bytes of a polynomial of the second key, of those of the first: its first word as it is, then
    its elements, or their opposites."""
    assert len(data) == 1056
    cells = [(int.from_bytes(data[32 + 32 * (n // 8):64 + 32 * (n // 8)], "big") >> (32 * (n % 8))) & 0xffffffff for n in range(256)]
    made = [(Q - x) % Q for x in elements(cells)] if opposite else elements(cells)
    return data[:32] + b"".join(
        sum(made[8 * m + j] << (64 * j) | made[8 * m + 4 + j] << (64 * j + 32) for j in range(4)).to_bytes(32, "big") for m in range(32))


def polynomials(data, first, kl):
    """Bytes that are polynomials of a key, whole, from the polynomial `first` of the key on (those from the
    polynomial kl on are of t1), and then whatever ends the key: the same of the second key."""
    count = len(data) // 1056
    return b"".join(polynomial(data[1056 * i:1056 * (i + 1)], first + i >= kl) for i in range(count)) + data[1056 * count:]


def key(name, xpk):
    """The key of ref/mldsa_k2pk.py's layout, of a key of ref/mldsa_kpk.py's."""
    k, l = PARAMS[mldsa_kpk.base(name)][:2]
    assert len(xpk) == mldsa_kpk.size(name)
    return polynomials(xpk[:-96], 0, k * l) + xpk[-96:]


def chunk(name, index, data):
    """The chunk `index` of the second key, of the chunk `index` of the first."""
    k, l = PARAMS[mldsa_kpk.base(name)][:2]
    sizes = mldsa_ckey.sizes(name)
    assert len(data) == sizes[index]
    whole = len(data) if index < len(sizes) - 1 else len(data) - 96
    return polynomials(data[:whole], sum(sizes[:index]) // 1056, k * l) + data[whole:]


def code(name, index, runtime):
    """The code of a contract, as a verifier of the second family is given it at the place `index` of its
    addresses in the place of a code of the first: its first byte and the chunk of the second key, if it is as
    long as that chunk and one byte; itself, if not (it is not a chunk for a verifier)."""
    sizes = mldsa_ckey.sizes(name)
    if index < len(sizes) and len(runtime) == 1 + sizes[index]:
        return runtime[:1] + chunk(name, index, runtime[1:])
    return runtime


if __name__ == "__main__":
    import random
    import mldsa_k2pk
    rng = random.Random(4)
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        k, l = PARAMS[name][:2]
        for _ in range(20):
            cells = [rng.randrange(Q) for _ in range(256)]
            assert elements(cells) == mldsa_k2pk.six(mldsa.intt(cells))
        A = [[[rng.randrange(Q) for _ in range(256)] for _ in range(l)] for _ in range(k)]
        t = [[rng.randrange(Q) for _ in range(256)] for _ in range(k)]
        xpk = mldsa_kpk.pack(name, A, t, rng.randbytes(64))
        made = key(name, xpk)
        assert made == mldsa_k2pk.from_k(name, xpk) and len(made) == len(xpk)
        assert b"".join(chunk(name, i, c) for i, c in enumerate(mldsa_ckey.chunks(name, xpk))) == made
        other = bytearray(xpk)
        for i in range(k * l + k):
            other[1056 * i:1056 * i + 32] = rng.randbytes(32)
        other[-96:-64] = rng.randbytes(32)
        again = key(name, bytes(other))
        assert mldsa_k2pk.unpack(name, again) == mldsa_k2pk.unpack(name, made) and all(again[1056 * i:1056 * i + 32] == other[1056 * i:1056 * i + 32] for i in range(k * l + k))
        assert again[-96:] == bytes(other[-96:])
        codes = mldsa_ckey.codes(name, xpk)
        assert [code(name, i, c) for i, c in enumerate(codes)] == mldsa_ckey.codes(name, made)
        assert code(name, 0, codes[0][:-1]) == codes[0][:-1] and code(name, 0, b"") == b""
        print(name, "ok")
