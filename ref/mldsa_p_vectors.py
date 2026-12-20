#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers on a packed key: vectors/MLDSA44KP.json, MLDSA65KP.json and
MLDSA87KP.json. Run with .venv/bin/python, after ref/mldsa_k_vectors.py; it is deterministic.

A vector is pkey || sig || msg with its answer, which is ref/mldsa_pkey.py's `verify_p` (a packed key is 13 to
44 thousand bytes; a vector that has the key of another one names it by its index, "key"). The file has:

- the vectors of the verifiers on an expanded key (vectors/MLDSA*K.json), their key packed, with the same answer
  (it is asserted): all of them but two, whose key has no packed form (a cell of NTT(t1 2^13) plus one: no t1
  has that transform; a change of t1 itself stands for them below). The one whose key has other words that are
  not read has the packed key of the vector it changes: a packed key has no such words. Their inputs of other
  lengths are made again with the packed key;
- a field of A that is not below Q, which stands for itself less Q. A field below 8191, plus Q, and every such
  field of the key, plus Q: the key is the same, and the signature holds. A field at Q, or at 2^23 - 1, in the
  place of another value: another key. And two keys more, found by trying seeds, one whose matrix has a
  coefficient 0 and one whose matrix has a coefficient 8190: a signature of each, and the same with that field at
  Q, and at 2^23 - 1: they hold;
- one bit flipped in A (the first, two in the middle, the last), in tr, and in t1: its first, the top one of a
  coefficient, and the lowest of a coefficient, for which the signature still holds or does not (tr is read in
  the key, and does not change with t1: w moves by c 2^13, which the hints absorb about one time in five for
  ML-DSA-44 and two in five for the two other sets); a field of t1 at 1023;
- the input cut inside the packed key, and an expanded key in the place of the packed one;
- a key whose t0 is zero (`key_without_t0`: its matrix is solved for), whose signatures have no hint and so end
  with zero bytes: a signature of the empty message, which holds, and the same input less its last byte, which is
  one byte short of a key and a signature and is refused. It is the one input that a verifier which read the
  bytes past its input as the zeros they are, and did not test the length, would take for a signature.
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mldsa
import mldsa_kpk
import mldsa_pkey
import mldsa_vectors as standard
from dilithium_py.ml_dsa.default_parameters import DEFAULT_PARAMETERS
from dilithium_py.ml_dsa.ml_dsa import ML_DSA
from mldsa import Q

LIFT = (1 << 23) - Q        # 8191: the values of a field that have a second encoding


class Given(ML_DSA):
    """dilithium-py's ML-DSA with a matrix that is given for a rho (`given`) in the place of ExpandA(rho): it
    makes the key, signs and verifies with it."""

    def __init__(self, name):
        super().__init__(DEFAULT_PARAMETERS["ML_DSA_" + name[5:]])
        self.given = {}

    def _expand_matrix_from_seed(self, rho):
        return self.M([[self.R(list(p), is_ntt=True) for p in row] for row in self.given[rho]])


def key_without_t0(name, label=b""):
    """A key whose t0 is zero: (scheme, pk, sk, A). s1, s2 and rho are those of the seed, t1 and the columns of
    the matrix after the first are drawn, and the first column is solved for, coefficient by coefficient in the
    NTT domain, so that A s1 + s2 is t1 2^13. The key is one of `scheme`, which signs for it as ML-DSA does, and
    c t0 being zero its signatures have no hint: their last OMEGA + K bytes are zero."""
    k, l = mldsa.PARAMS[name][:2]
    scheme = Given(name)
    xi = hashlib.sha256(b"mldsa_p_vectors: a key without t0 " + name.encode() + label).digest()
    seed = hashlib.shake_256(xi + bytes([k, l])).digest(128)
    rho, rho_prime = seed[:32], seed[32:96]
    s1, s2 = scheme._expand_vector_from_seed(rho_prime)
    s1h = [mldsa.ntt([x % Q for x in p.coeffs]) for p in s1._data[0]]
    assert all(s1h[0]), "the first polynomial of s1 has no inverse"
    A, t1 = [], []
    for i in range(k):
        stream = hashlib.shake_256(b"t1" + xi + bytes([i])).digest(512)
        t1.append([int.from_bytes(stream[2 * n:2 * n + 2], "big") % 1024 for n in range(256)])
        rest = [mldsa.rej_ntt_poly(b"a column" + xi + bytes([j, i])) for j in range(1, l)]
        target = mldsa.ntt([((x << mldsa.D) - e) % Q for x, e in zip(t1[i], s2._data[0][i].coeffs)])
        first = [(target[n] - sum(rest[j - 1][n] * s1h[j][n] for j in range(1, l))) * pow(s1h[0][n], -1, Q) % Q for n in range(256)]
        A.append([first] + rest)
    scheme.given[rho] = A
    pk, sk = scheme._keygen_internal(xi)
    assert pk == rho + b"".join(sum(x << (10 * n) for n, x in enumerate(p)).to_bytes(320, "little") for p in t1), "t is not t1 2^13"
    return scheme, pk, sk, A


def flip(data, bit):
    """`data` with the bit `bit` flipped: the bit 0 is the first, the top bit of the first byte."""
    return data[:bit // 8] + bytes([data[bit // 8] ^ (0x80 >> bit % 8)]) + data[bit // 8 + 1:]


def with_field(name, pkey, polynomial, n, value):
    """The packed key with the coefficient n of the polynomial `polynomial` of A (in the order of the key) set."""
    k, l = mldsa.PARAMS[name][:2]
    A, t1, tr = mldsa_pkey.unpack(name, pkey)
    A[polynomial // l][polynomial % l][n] = value
    return mldsa_pkey.pack(name, A, t1, tr)


def with_t1(name, pkey, row, n, value):
    A, t1, tr = mldsa_pkey.unpack(name, pkey)
    t1[row][n] = value
    return mldsa_pkey.pack(name, A, t1, tr)


def key_with(name, value):
    """A key pair whose matrix has a coefficient `value`, the first of the seeds tried that has one, and where
    that coefficient is: (pk, sk, polynomial, n)."""
    k, l = mldsa.PARAMS[name][:2]
    for counter in range(1 << 20):
        xi = hashlib.sha256(("mldsa_p_vectors %s %d %d" % (name, value, counter)).encode()).digest()
        rho = hashlib.shake_256(xi + bytes([k, l])).digest(32)
        for i in range(k):
            for j in range(l):
                p = mldsa.rej_ntt_poly(rho + bytes([j, i]))
                if value in p:
                    pk, sk = standard.SCHEMES[name]._keygen_internal(xi)
                    assert pk[:32] == rho
                    return pk, sk, l * i + j, p.index(value)


def vectors(name):
    k, l = mldsa.PARAMS[name][:2]
    program = name + "KP"
    size, sigb = mldsa_pkey.size(name), mldsa.sizes(name)[1]
    out, keys = [], {}

    def add(label, pkey, sig, msg):
        valid = mldsa_pkey.verify_p(program, pkey + sig + msg)
        key = {"key": keys[pkey]} if pkey in keys else {"pk": pkey.hex()}
        keys.setdefault(pkey, len(out))
        out.append({"name": label, **key, "sig": sig.hex(), "msg": msg.hex(), "valid": valid})
        return valid

    def cut(label, data):
        assert not mldsa_pkey.verify_p(program, data), label
        out.append({"name": label, "input": data.hex(), "valid": False})

    # the vectors of the K verifiers, their key packed
    listed = json.load(open(os.path.join(ROOT, "vectors", name + "K.json")))
    taken = left = 0
    for v in listed:
        if "input" in v:
            continue
        xpk = bytes.fromhex(v["pk"] if "pk" in v else listed[v["key"]]["pk"])
        pkey = mldsa_pkey.from_xpk(name, xpk)
        if pkey is None:
            assert v["name"].startswith("xpk: ") and "NTT(t1 2^13)" in v["name"], v["name"]
            left += 1
            continue
        assert mldsa_kpk.unpack(name, mldsa_pkey.to_xpk(name, pkey)) == mldsa_kpk.unpack(name, xpk), v["name"]
        assert add(v["name"], pkey, bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])) == v["valid"], v["name"]
        taken += 1
    assert left == 2 and taken + left + 5 == len(listed)

    first = next(v for v in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))) if v["name"] == "a message of 32 bytes")
    pk, sig, msg = (bytes.fromhex(first[x]) for x in ("pk", "sig", "msg"))
    pkey = mldsa_pkey.from_pk(name, pk)
    assert pkey in keys
    assert mldsa_pkey.to_pk(name, pkey, pk[:32]) == pk and mldsa_pkey.from_xpk(name, mldsa_kpk.expand(name, pk)) == pkey
    A, t1, tr = mldsa_pkey.unpack(name, pkey)
    flat = [(polynomial, n, A[polynomial // l][polynomial % l][n]) for polynomial in range(k * l) for n in range(256)]

    # a field of A that is not below Q
    small = [(polynomial, n, x) for polynomial, n, x in flat if x < LIFT]
    polynomial, n, x = small[0]
    assert add("pkey: a field of A plus Q, the coefficient %d of A[%d][%d]: the same key" % (n, polynomial // l, polynomial % l),
               with_field(name, pkey, polynomial, n, x + Q), sig, msg)
    lifted = mldsa_pkey.pack(name, [[[x + Q if x < LIFT else x for x in p] for p in row] for row in A], t1, tr)
    assert mldsa_pkey.reduced(name, lifted) == pkey
    assert add("pkey: every field of A that is below 8191, plus Q (%d fields): the same key" % len(small), lifted, sig, msg)
    polynomial, n, x = next(c for c in flat if c[2] not in (0, LIFT - 1))
    assert not add("pkey: a field of A at Q, in the place of another value", with_field(name, pkey, polynomial, n, Q), sig, msg)
    assert not add("pkey: a field of A at 2^23 - 1, in the place of another value", with_field(name, pkey, polynomial, n, (1 << 23) - 1), sig, msg)
    polynomial, n, x = flat[-1]
    assert not add("pkey: the last field of A at 2^23 - 1", with_field(name, pkey, polynomial, n, (1 << 23) - 1), sig, msg)
    for value, encoded, said in ((0, Q, "Q"), (LIFT - 1, (1 << 23) - 1, "2^23 - 1")):
        pk2, sk2, polynomial, n = key_with(name, value)
        msg2 = hashlib.sha256(("mldsa_p_vectors message %s %d" % (name, value)).encode()).digest()
        sig2 = standard.SCHEMES[name]._sign_internal(sk2, b"\0\0" + msg2, bytes(32))
        assert mldsa.verify(name, pk2, msg2, sig2)
        pkey2 = mldsa_pkey.from_pk(name, pk2)
        where = "the coefficient %d of A[%d][%d]" % (n, polynomial // l, polynomial % l)
        assert add("a key whose matrix has a coefficient %d (%s)" % (value, where), pkey2, sig2, msg2)
        other = with_field(name, pkey2, polynomial, n, encoded)
        assert other != pkey2 and mldsa_pkey.reduced(name, other) == pkey2
        assert add("pkey: that coefficient %d as the field %s: the same key" % (value, said), other, sig2, msg2)

    # one bit of the packed key. In A it is another key; in t1 too, but tr is read in the key and does not change
    # with t1, so that a signature can hold for a key whose t1 differs by little: w moves by c 2^13 at most
    a_bits, t_bits = 8 * 736 * k * l, 8 * 320 * k
    for label, bit in (("the first bit of A", 0), ("a bit of A[0][%d]" % (l - 1), 8 * 736 * (l - 1) + 2941), ("a bit of A[%d][0]" % (k - 1), 8 * 736 * l * (k - 1) + 5001),
                       ("the last bit of A", a_bits - 1), ("the first bit of t1", a_bits), ("the first bit of tr", a_bits + t_bits), ("the last bit of tr", 8 * size - 1)):
        assert not add("pkey: " + label, flip(pkey, bit), sig, msg)
    assert mldsa_pkey.unpack(name, flip(pkey, a_bits))[1][0][3] == t1[0][3] ^ 512 and mldsa_pkey.unpack(name, flip(pkey, a_bits + t_bits - 1))[1][k - 1][252] == t1[k - 1][252] ^ 1
    assert not add("pkey: the top bit of the last coefficient of t1", with_t1(name, pkey, k - 1, 255, t1[k - 1][255] ^ 512), sig, msg)
    add("pkey: the last bit of t1, the lowest of the coefficient 252 of t1[%d]" % (k - 1), flip(pkey, a_bits + t_bits - 1), sig, msg)
    low = [(row, n) for row in (0, k - 1) for n in range(256)]
    holds = next(c for c in low if mldsa_pkey.verify_p(program, with_t1(name, pkey, c[0], c[1], t1[c[0]][c[1]] ^ 1) + sig + msg))
    fails = next(c for c in low if not mldsa_pkey.verify_p(program, with_t1(name, pkey, c[0], c[1], t1[c[0]][c[1]] ^ 1) + sig + msg))
    assert add("pkey: the lowest bit of the coefficient %d of t1[%d]: another key, for which the signature holds" % (holds[1], holds[0]),
               with_t1(name, pkey, holds[0], holds[1], t1[holds[0]][holds[1]] ^ 1), sig, msg)
    assert not add("pkey: the lowest bit of the coefficient %d of t1[%d]: another key, for which it does not" % (fails[1], fails[0]),
                   with_t1(name, pkey, fails[0], fails[1], t1[fails[0]][fails[1]] ^ 1), sig, msg)
    row, n = next((row, n) for row in range(k) for n in range(256) if t1[row][n] < 512)
    assert not add("pkey: a field of t1 at 1023, in the place of a value below 512", with_t1(name, pkey, row, n, 1023), sig, msg)

    # other lengths, and another key in the place of the packed one
    data = pkey + sig
    for label, length in (("the empty input", 0), ("one byte", 1), ("the input cut in A", 736 * (k * l - 1) + 123), ("the input cut where t1 begins", 736 * k * l),
                          ("the input cut in t1", 736 * k * l + 320 * k - 5), ("the input cut in tr", size - 1), ("a key and no signature", size),
                          ("a key and a signature of the empty message, one byte short", size + sigb - 1)):
        cut(label, data[:length])
    cut("zeros, as long as a key and a signature", bytes(size + sigb))
    cut("an expanded key in the place of the packed one", mldsa_kpk.expand(name, pk) + sig + msg)
    cut("a standard key in the place of the packed one, and zeros to the length", pk + sig + msg + bytes(size))

    # a key whose signatures have no hint: a signature of the empty message, and the input one byte short
    omega = mldsa.PARAMS[name][5]
    scheme, pk0, sk0, A0 = key_without_t0(name)
    sig0 = scheme._sign_internal(sk0, b"\0\0", bytes(32))
    assert scheme._verify_internal(pk0, b"\0\0", sig0) and sig0[-omega - k:] == bytes(omega + k)
    pkey0 = mldsa_pkey.pack(name, A0, [mldsa.bits_le(pk0[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)], hashlib.shake_256(pk0).digest(64))
    assert add("a key whose t0 is zero: a signature of the empty message, which has no hint", pkey0, sig0, b"")
    cut("that key and that signature less its last byte, which is zero: one byte short", (pkey0 + sig0)[:-1])
    return out


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        data = vectors(name)
        with open(os.path.join(ROOT, "vectors", name + "KP.json"), "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(v) for v in data) + "\n]\n")
        print(name + "KP", len(data), "vectors,", sum(v["valid"] for v in data), "valid")
