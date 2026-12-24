#!/usr/bin/env python3
"""The packed public key of src/mldsa/44/geas/MLDSA44KP.eas, MLDSA65KP.eas and MLDSA87KP.eas, which take their key in the
calldata, as short as the kernels allow: 13,120, 24,064 and 43,840 bytes (src/mldsa/geas/lib/MLDSAKeyPacked.eas reads it).

For a public key pk = (rho, t1) of k rows and l columns, three parts, one after the other:

    A     the k l polynomials of ExpandA(rho), which are in the NTT domain, 736 bytes each, A[i][j] at
          736 (l i + j): the 256 coefficients, 23 bits each. The polynomial is 32 numbers of 23 bytes, the most
          significant byte first, and the number g is the sum of a[8 g + i] 2^(23 i) for i from 0 to 7
    t1    the k polynomials of t1, 320 bytes each, t1[i] at 736 k l + 320 i: the 256 coefficients, 10 bits each.
          The polynomial is 64 numbers of 5 bytes, the most significant byte first, and the number m is the sum
          of t1[4 m + j] 2^(10 j) for j from 0 to 3
    tr    H(pk), 64 bytes, at 736 k l + 320 k

So the 320 bytes of a polynomial of t1 are those that FIPS 204's public key has for it (SimpleBitPack, 10 bits),
each group of 5 bytes reversed; and the 736 bytes of a polynomial of A are what the same packing gives at 23 bits
a coefficient, each group of 23 bytes reversed. A number is read as one word of the EVM, and the coefficients of
a number are those of one word of what the kernels take.

There is no slack: every string of 736 k l + 320 k + 64 bytes is a packed key. A field of t1 is any 10 bits, as
in FIPS 204. A field of A is any 23 bits, and Q is below 2^23: a field that is not below Q stands for itself
modulo Q, which is what the kernel of the rows computes with it (src/mldsa/geas/lib/MLDSAKeyPacked.eas says why), so
8,191 values of a field have two encodings. The verifiers do not tell the two apart, and do not test that A
is ExpandA of some rho, nor that tr is the hash of a key: whoever calls them binds the bytes of the key to an
account. Since tr is read and not computed, it does not change with t1 as it does in FIPS 204, and a signature
that holds for a packed key can hold for another one whose t1 differs in a low bit (the lowest bit of one
coefficient: about one time in five for ML-DSA-44, two in five for ML-DSA-65 and 87).

Here: the packing and its reverse, from a standard key and from the expanded key of the K verifiers
(ref/mldsa_kpk.py) and back, and `verify_p`, what the verifiers must answer for any input.

    .venv/bin/python ref/mldsa_pkey.py MLDSA44 pk FILE     the packed key of the standard key in FILE (hexadecimal)
    .venv/bin/python ref/mldsa_pkey.py MLDSA44 xpk FILE    the packed key of the expanded key in FILE
    .venv/bin/python ref/mldsa_pkey.py MLDSA44 --xpk FILE  the expanded key of the packed key in FILE
    .venv/bin/python ref/mldsa_pkey.py MLDSA44 --pk FILE RHO  the standard key of the packed key in FILE, given its rho
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa
import mldsa_kpk
from mldsa import D, PARAMS, Q

A_BITS, A_POLY, A_GROUP = 23, 736, 23       # a coefficient of A, a polynomial, a number of 8 coefficients
T_BITS, T_POLY, T_GROUP = 10, 320, 5        # the same for t1: a number has 4 coefficients


def base(name):
    """The standard set of a program's name: MLDSA44 for MLDSA44KP."""
    return name[:7]


def size(name):
    k, l = PARAMS[base(name)][:2]
    return A_POLY * k * l + T_POLY * k + 64


def groups(coefficients, bits, each, width):
    """256 coefficients of `bits` bits, `each` to a number of `width` bytes, the most significant byte first."""
    assert len(coefficients) == 256 and all(0 <= x < 1 << bits for x in coefficients)
    return b"".join(sum(coefficients[each * g + i] << (bits * i) for i in range(each)).to_bytes(width, "big") for g in range(256 // each))


def fields(data, bits, each, width):
    """The reverse of `groups`."""
    assert len(data) == width * (256 // each)
    return [(int.from_bytes(data[width * (n // each):width * (n // each + 1)], "big") >> (bits * (n % each))) & ((1 << bits) - 1) for n in range(256)]


def pack(name, A, t1, tr):
    """The packed key whose matrix is A (k rows of l polynomials, coefficients below 2^23), whose t1 is t1 (k
    polynomials, coefficients below 2^10) and whose tr is tr."""
    k, l = PARAMS[base(name)][:2]
    assert len(A) == k and all(len(row) == l for row in A) and len(t1) == k and len(tr) == 64
    return b"".join(groups(p, A_BITS, 8, A_GROUP) for row in A for p in row) + b"".join(groups(p, T_BITS, 4, T_GROUP) for p in t1) + tr


def unpack(name, pkey):
    """(A, t1, tr) of a packed key: the fields as they are, those of A below 2^23 and not all below Q."""
    k, l = PARAMS[base(name)][:2]
    assert len(pkey) == size(name)
    at = A_POLY * k * l
    A = [[fields(pkey[A_POLY * (l * i + j):A_POLY * (l * i + j + 1)], A_BITS, 8, A_GROUP) for j in range(l)] for i in range(k)]
    t1 = [fields(pkey[at + T_POLY * i:at + T_POLY * (i + 1)], T_BITS, 4, T_GROUP) for i in range(k)]
    return A, t1, pkey[-64:]


def from_pk(name, pk):
    """The packed key of the standard public key `pk`."""
    std = base(name)
    k, l = PARAMS[std][:2]
    assert len(pk) == mldsa.sizes(std)[0]
    rho = pk[:32]
    A = [[mldsa.rej_ntt_poly(rho + bytes([j, i])) for j in range(l)] for i in range(k)]
    t1 = [mldsa.bits_le(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)]
    return pack(name, A, t1, hashlib.shake_256(pk).digest(64))


def to_pk(name, pkey, rho):
    """The standard public key (rho, t1) of a packed key, or None if the packed key is not that of this key: the
    packed key does not have rho, and there is no finding it from A."""
    A, t1, tr = unpack(name, pkey)
    pk = rho + b"".join(sum(x << (10 * n) for n, x in enumerate(p)).to_bytes(320, "little") for p in t1)
    return pk if len(rho) == 32 and from_pk(name, pk) == pkey else None


def to_xpk(name, pkey):
    """The expanded key that has the cells that the verifier makes of a packed key: the fields of A as they are,
    NTT(t1 2^13), tr. Its cells of A are below Q if and only if the fields are."""
    A, t1, tr = unpack(name, pkey)
    return mldsa_kpk.pack(name, A, [mldsa.ntt([x << D for x in p]) for p in t1], tr)


def from_xpk(name, xpk):
    """The packed key of an expanded key, or None if it has none: a cell of A that is not below 2^23, or cells of
    NTT(t1 2^13) that are not the transform of a polynomial t1 2^13, t1 below 2^10."""
    assert len(xpk) == mldsa_kpk.size(name)
    A, t, tr = mldsa_kpk.unpack(name, xpk)
    if any(x >> A_BITS for row in A for p in row for x in p) or any(x >= Q for p in t for x in p):
        return None
    shifted = [mldsa.intt(p) for p in t]
    if any(x % (1 << D) or x >> (D + T_BITS) for p in shifted for x in p):
        return None
    return pack(name, A, [[x >> D for x in p] for p in shifted], tr)


def reduced(name, pkey):
    """The packed key with every field of A modulo Q: the key that a packed key stands for."""
    A, t1, tr = unpack(name, pkey)
    return pack(name, [[[x % Q for x in p] for p in row] for row in A], t1, tr)


def verify_p(name, data, prefix=b"\x00\x00"):
    """What src/mldsa/*/geas/MLDSA*KP.eas answers for the input `data`, whatever its bytes are, when the kernels are there: 0
    if it is shorter than a packed key and a signature; if not, for pkey || sig || M, Algorithm 8 of FIPS 204 with
    the matrix of pkey's fields modulo Q, the t1 and the tr read in pkey."""
    std = base(name)
    sigb = mldsa.sizes(std)[1]
    if len(data) < size(name) + sigb:
        return False
    pkey, rest = data[:size(name)], data[size(name):]
    return mldsa_kpk.verify_k(name, to_xpk(name, reduced(name, pkey)), rest[:sigb], rest[sigb:], prefix)


def main(argv):
    def read(path, size, what):
        data = bytes.fromhex(open(path).read().strip().removeprefix("0x"))
        if len(data) != size:
            sys.exit("not %s of %s: %d bytes, not %d" % (what, argv[0], len(data), size))
        return data

    if len(argv) < 3 or base(argv[0]) not in PARAMS:
        sys.exit(__doc__)
    if len(argv) == 3 and argv[1] == "pk":
        print(from_pk(argv[0], read(argv[2], mldsa.sizes(base(argv[0]))[0], "a standard key")).hex())
    elif len(argv) == 3 and argv[1] == "xpk":
        pkey = from_xpk(argv[0], read(argv[2], mldsa_kpk.size(argv[0]), "an expanded key"))
        if pkey is None:
            sys.exit("an expanded key that has no packed form")
        print(pkey.hex())
    elif len(argv) == 3 and argv[1] == "--xpk":
        print(to_xpk(argv[0], read(argv[2], size(argv[0]), "a packed key")).hex())
    elif len(argv) == 4 and argv[1] == "--pk":
        pk = to_pk(argv[0], read(argv[2], size(argv[0]), "a packed key"), bytes.fromhex(argv[3].removeprefix("0x")))
        if pk is None:
            sys.exit("not the packed key of a key that has this rho")
        print(pk.hex())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
