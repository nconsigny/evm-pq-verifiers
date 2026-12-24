#!/usr/bin/env python3
"""The ML-DSA verifiers on a packed key (src/mldsa/44/geas/MLDSA44KP.eas, MLDSA65KP.eas, MLDSA87KP.eas) against the references.

    .venv/bin/python units/test_mldsa_p.py [cases for each set, default 300] [seed, default 1]

They are the verifiers on an expanded key (MLDSA*K: units/test_mldsa_k.py) but for the reading of the key
(src/mldsa/geas/lib/MLDSAKeyPacked.eas), which is what is tested here:

1. The packing, in Python (ref/mldsa_pkey.py): a packed key is as long as it says; its t1 is the bytes of the
   standard key's, each group of 5 reversed, and its A the same packing at 23 bits, each group of 23 reversed; from
   a standard key, and from that key expanded, it is the same; back to the expanded key and, given rho, to the
   standard one; every string of that length is the packing of what it unpacks to; an expanded key with a cell
   of NTT(t1 2^13) changed, or a cell of A that is not below 2^23, has no packed form.
2. The matrix alone (units/MLDSA*KPMatrix, which calls nothing): on keys of random bytes, of zeros, of ones, and
   with one field alone that is not zero, the cells must be the fields, as ref/mldsa_pkey.py unpacks them.
3. t1 alone (units/MLDSA*KPT1): on the same keys, the cells must be NTT(t1 2^13) of ref/mldsa.py; and the call
   fails without the kernel, and with a program in its place that returns nothing, or reverts.
4. The kernels alone on cells of A that are not below Q, which the K verifiers promise nothing for and these
   rely on: a row by the kernel of the rows must be w1Encode(UseHint(h, A z - c t1 2^13)) of ref/mldsa.py, A being
   the cells modulo Q, for cells anywhere below 2^23, for cells all at or above Q, all within 2 of 2^23, and for
   the cases that make a lane the largest and a difference of lanes the smallest or the largest (every cell
   2^23 - 1, or those of the odd coefficients, or of the even ones, the others 0; every coefficient of the
   transforms of z Q - 1; the products c t 0 or the largest). And the constants of the kernels that the bound of
   src/mldsa/geas/lib/MLDSAKeyPacked.eas names are those of their codes.
5. Every vector of the K verifiers whose key has a packed form (vectors/MLDSA*K.json: all but two), its key
   packed, and every vector of the verifiers on a standard key (vectors/MLDSA*.json) whose key is whole, its key
   packed: the answer must be the vector's.
6. Inputs changed at random. Each must be answered as ref/mldsa_pkey.py's `verify_p` says, and as the K verifier
   of the set answers on the expanded key that has the same cells (`to_xpk`), the rest of the input being the same:
   - a case of units/mldsa_fuzz.py (a valid key, signature and message, then bits of the key or of the signature,
     the hints, bytes of z, the message or the length changed), its key packed: the answer must also be that of
     dilithium-py and ref/mldsa.py;
   - a valid input whose packed key is changed: fields of A plus Q (the same key: the signature holds); fields of
     A set to other values, to Q, to 2^23 - 1; bits flipped anywhere; low bits of t1 flipped (the signature can
     still hold: tr does not change with t1); fields of t1 set; a bit of tr; a key of random bytes; a matrix of
     random bytes, or all at 2^23 - 1, before the t1 and the tr of the key;
   - a key whose matrix is chosen, every coefficient below 8191 (dilithium-py with that matrix in the place of
     ExpandA(rho) makes the key and signs), packed with each field as it is or plus Q, or all plus Q: the answer
     must also be that of dilithium-py with that matrix, 1 unless the signature was changed;
   - a key whose t0 is zero (ref/mldsa_p_vectors.py's `key_without_t0`), whose signatures have no hint and end
     with zero bytes: whole, and cut in those bytes, where only the test of the length makes the answer 0;
   - an input cut short, inside the key or after it.
7. Without its kernels, or with one of the two, a verifier has no answer: the call fails. And with less gas than
   it takes, on a signature that holds: the call fails, or answers 1; it never answers 0.
"""

import concurrent.futures
import hashlib
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import kernels
import mldsa
import mldsa_fuzz
import mldsa_kpk
import mldsa_p_vectors
import mldsa_pkey
import mldsa_vectors as v
import pq
import test_mldsa_k as tk
from dilithium_py.ml_dsa.default_parameters import DEFAULT_PARAMETERS
from dilithium_py.ml_dsa.ml_dsa import ML_DSA
from mldsa import Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
TOP = (1 << 23) - 1         # the largest field of A
LIFT = (1 << 23) - Q        # 8191: a field below it has a second encoding, itself plus Q


def small_matrix(k, l, rho):
    """A matrix whose coefficients are all below 8191, some of them 0 and 8190: what `Chosen` has for rho."""
    A = []
    for i in range(k):
        row = []
        for j in range(l):
            stream = hashlib.shake_128(b"a matrix below 8191" + rho + bytes([j, i])).digest(514)
            p = [int.from_bytes(stream[2 * n:2 * n + 2], "big") % LIFT for n in range(256)]
            p[stream[512]], p[255 - stream[513]] = 0, LIFT - 1
            row.append(p)
        A.append(row)
    return A


class Chosen(ML_DSA):
    """dilithium-py's ML-DSA with `small_matrix` in the place of ExpandA: it makes keys, signs and verifies with it."""

    def _expand_matrix_from_seed(self, rho):
        return self.M([[self.R(list(p), is_ntt=True) for p in row] for row in small_matrix(self.k, self.l, rho)])


CHOSEN = {name: Chosen(DEFAULT_PARAMETERS["ML_DSA_" + name[5:]]) for name in NAMES}


def chosen_verify(name, pk, mp, sig):
    """The answer of dilithium-py with the chosen matrix, as ref/mldsa_vectors.py's `both` asks it."""
    try:
        return len(sig) == mldsa.sizes(name)[1] and CHOSEN[name]._verify_internal(pk, mp, sig)
    except (ValueError, IndexError):
        return False


def cells(p):
    """A polynomial as the kernel of the rows reads it: 32 words of 8 cells."""
    return mldsa_kpk.poly(p)[32:]


def keys_of(name, rng):
    """Packed keys to unpack: of random bytes, of zeros, of ones, and with one field alone."""
    size = mldsa_pkey.size(name)
    k, l = mldsa.PARAMS[name][:2]
    yield "random bytes", rng.randbytes(size)
    yield "zeros", bytes(size)
    yield "ones", b"\xff" * size
    A = [[[0] * 256 for _ in range(l)] for _ in range(k)]
    t1 = [[0] * 256 for _ in range(k)]
    i, j, n = rng.randrange(k), rng.randrange(l), rng.choice([0, 7, 8, 255, rng.randrange(256)])
    A[i][j][n] = rng.choice([TOP, Q, 1, rng.randrange(1 << 23)])
    i, n = rng.randrange(k), rng.choice([0, 3, 4, 255, rng.randrange(256)])
    t1[i][n] = rng.choice([1023, 1, rng.randrange(1024)])
    yield "one field of A and one of t1", mldsa_pkey.pack(name, A, t1, rng.randbytes(64))


def packing(args):
    name, seed = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "packing")).encode()).digest())
    k, l = mldsa.PARAMS[name][:2]
    size = mldsa_pkey.size(name)
    assert size == 736 * k * l + 320 * k + 64 == {"MLDSA44": 13120, "MLDSA65": 24064, "MLDSA87": 43840}[name]
    count = 0
    for _ in range(2):
        pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
        pkey, xpk = mldsa_pkey.from_pk(name, pk), mldsa_kpk.expand(name, pk)
        assert len(pkey) == size and pkey[-64:] == hashlib.shake_256(pk).digest(64)
        at = 736 * k * l
        assert pkey[at:-64] == b"".join(pk[32 + 5 * g:37 + 5 * g][::-1] for g in range(64 * k)), "t1 is not the standard key's, each 5 bytes reversed"
        A = [[mldsa.rej_ntt_poly(pk[:32] + bytes([j, i])) for j in range(l)] for i in range(k)]
        plain = b"".join(sum(x << (23 * n) for n, x in enumerate(p)).to_bytes(736, "little") for row in A for p in row)
        assert pkey[:at] == b"".join(plain[23 * g:23 * g + 23][::-1] for g in range(32 * k * l)), "A is not packed at 23 bits, each 23 bytes reversed"
        assert mldsa_pkey.from_xpk(name, xpk) == pkey and mldsa_kpk.unpack(name, mldsa_pkey.to_xpk(name, pkey)) == mldsa_kpk.unpack(name, xpk)
        assert mldsa_pkey.to_pk(name, pkey, pk[:32]) == pk and mldsa_pkey.to_pk(name, pkey, rng.randbytes(32)) is None
        assert mldsa_pkey.reduced(name, pkey) == pkey
        # an expanded key that has no packed form
        cell = lambda polynomial, n: 1056 * polynomial + 32 + 32 * (n // 8) + 4 * (7 - n % 8)
        at = cell(k * l + rng.randrange(k), rng.randrange(256))
        other = xpk[:at] + ((int.from_bytes(xpk[at:at + 4], "big") + 1) % Q).to_bytes(4, "big") + xpk[at + 4:]
        assert mldsa_pkey.from_xpk(name, other) is None, "a packed form for a cell of NTT(t1 2^13) plus one"
        at = cell(rng.randrange(k * l), rng.randrange(256))
        assert mldsa_pkey.from_xpk(name, xpk[:at] + (1 << 23).to_bytes(4, "big") + xpk[at + 4:]) is None
        assert mldsa_pkey.from_xpk(name, xpk[:at] + TOP.to_bytes(4, "big") + xpk[at + 4:]) is not None
        count += 1
    for _ in range(4):
        for what, pkey in keys_of(name, rng):
            assert mldsa_pkey.pack(name, *mldsa_pkey.unpack(name, pkey)) == pkey, "not the packing of what it unpacks to"
            assert mldsa_pkey.from_xpk(name, mldsa_pkey.to_xpk(name, pkey)) == pkey
            count += 1
    return name, count


def unpacked(args):
    """The two units, of the matrix and of t1, on keys of all kinds."""
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "unpacked")).encode()).digest())
    k, l = mldsa.PARAMS[name][:2]
    matrix, t1_code = pq.code_of("units/%sKPMatrix" % name), pq.code_of("units/%sKPT1" % name)
    forward = {a: c for a, c in kernels.kernels(name + "KP").items() if c == pq.code_of("MLDSAForward")}
    assert len(forward) == 1
    done = 0
    while done < count:
        for what, pkey in keys_of(name, rng):
            A, t1, tr = mldsa_pkey.unpack(name, pkey)
            # the matrix: the input is the key, or its polynomials of A alone, with or without bytes after them
            data = rng.choice([pkey, pkey[:736 * k * l], pkey[:736 * k * l] + rng.randbytes(rng.randrange(1, 100))])
            out, gas = pq.run(matrix, data)
            out = bytes.fromhex(out[2:])
            assert len(out) == 1056 * l * k, "%s: the unit of the matrix returns %d bytes" % (name, len(out))
            for i in range(k):
                for j in range(l):
                    at = 1056 * (l * i + j)
                    assert out[at:at + 1024] == cells(A[i][j]), "%s: A[%d][%d] is not unpacked as ref/mldsa_pkey.py unpacks it, seed %r (%s)" % (name, i, j, seed, what)
            # t1: NTT(t1 2^13)
            out, gas = pq.run(t1_code, pkey, accounts=forward)
            want = b"".join(cells(mldsa.ntt([x << mldsa.D for x in p])) for p in t1)
            assert out == "0x" + want.hex(), "%s: t1 is not transformed as ref/mldsa.py transforms it, seed %r (%s)" % (name, seed, what)
            done += 1
    assert pq.run(t1_code, pkey)[0] is None, "an answer of the unit of t1 without the kernel"
    for other in ("5f5ff3", "5f5ffd", "6110005ff3"):       # in its place, a program that returns nothing, that reverts, that returns 4,096 zero bytes
        out, gas = pq.run(t1_code, pkey, accounts={a: other for a in forward})
        assert (out is None) == (other != "6110005ff3"), "the unit of t1 with another program in the place of the kernel"
    return name, done


def constants(name):
    """The constants of the kernel of the rows that the bound names, read in its code: its first six pushes."""
    l = mldsa.PARAMS[name][1]
    code = bytes.fromhex(pq.code_of(name + "Matrix"))
    pc, pushed = 0, []
    while len(pushed) < 6:
        assert 0x60 <= code[pc] <= 0x7f
        size = code[pc] - 0x5f
        pushed.append(int.from_bytes(code[pc + 1:pc + 1 + size], "big"))
        pc += 1 + size
    bias, k0, q, kept, offset, cell = pushed
    lanes = lambda x: [(x >> (64 * i)) & ((1 << 64) - 1) for i in range(4)]
    assert q == Q and lanes(cell) == [(1 << 32) - 1, (1 << 32) - 1, 0, 0] and lanes(kept) == [(1 << 64) - 1, 0, (1 << 64) - 1, 0]
    assert lanes(offset) == [Q << 23, 1 << 48, Q << 23, 0] and lanes(bias) == [Q << 26, 0, Q << 26, 0]
    # for cells of A up to 2^23 - 1 and the rest below Q: the lane of a coefficient, the lane between two, the difference
    assert (Q - 1) ** 2 < Q << 23 and (Q << 23) + l * TOP * (Q - 1) < (l + 1) * (Q << 23) <= Q << 26 < 1 << 64
    assert 2 * (Q - 1) ** 2 < 1 << 48 and (1 << 48) + 2 * l * TOP * (Q - 1) < 1 << 64
    return name


def beyond(args):
    """The kernels of a set on cells of A up to 2^23 - 1."""
    name, seed, count = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    rng = random.Random(hashlib.sha256(repr((name, seed, "beyond")).encode()).digest())
    forward, matrix = pq.code_of("MLDSAForward"), pq.code_of(name + "Matrix")
    width = 6 if g2 == (Q - 1) // 88 else 4
    g1 = 1 << g1bits
    minus = [-1] + [0] * 255        # the polynomial whose transform is Q - 1 everywhere
    for n in range(count + 4):
        if n < count:
            low = rng.choice([0, 0, Q, TOP - 2])
            A = [[rng.randrange(low, 1 << 23) for _ in range(256)] for _ in range(l)]
            t = [rng.randrange(Q) for _ in range(256)]
            z = [[rng.randrange(-g1 + 1, g1 + 1) for _ in range(256)] for _ in range(l)]
            c = [0] * 256
            for i in rng.sample(range(256), tau):
                c[i] = rng.choice([1, Q - 1])
            h = [int(rng.randrange(256) < rng.choice([0, 20, 256])) for _ in range(256)]
        else:
            # every coefficient of the transforms of z is Q - 1. 0: every cell of A 2^23 - 1 and no c t, the largest
            # lanes. 1: the same, every product c t the largest. 2: the cells of the odd coefficients 2^23 - 1 and
            # c t the largest at the even ones, the smallest difference of an even lane and an odd one. 3: the reverse
            case = n - count
            A = [[TOP if case < 2 or (i + case) % 2 == 1 else 0 for i in range(256)] for _ in range(l)]
            t = [0 if case == 0 else Q - 1 if case == 1 or (i + case) % 2 == 0 else 0 for i in range(256)]
            z = [minus[:] for _ in range(l)]
            c = [(Q - 1) * (case > 0)] + [0] * 255
            h = [case % 2] * 256
        split = b""
        for p in [[Q + x for x in p] for p in z] + [c]:
            out, gas = pq.run(forward, tk.packed(p))
            split += bytes.fromhex(out[2:])
        row = b"".join(mldsa_kpk.poly(p) for p in A + [t])
        row = sum(bit << j for j, bit in enumerate(h)).to_bytes(32, "big") + row[32:]
        out, gas = pq.run(matrix, split + row)
        zh, ch = [mldsa.ntt([x % Q for x in p]) for p in z], mldsa.ntt(c)
        assert n < count or all(x == Q - 1 for p in zh for x in p) and all(x == (Q - 1) * (case > 0) for x in ch)
        w = mldsa.intt([(sum(A[s][i] * zh[s][i] for s in range(l)) - ch[i] * t[i]) % Q for i in range(256)])
        w1 = [mldsa.use_hint(h[i], w[i], g2) for i in range(256)]
        want = sum(x << (width * i) for i, x in enumerate(w1)).to_bytes(32 * width, "little")
        assert out == "0x" + want.hex(), "%s: the kernels differ from ref/mldsa.py on cells of A up to 2^23 - 1, seed %r, case %d" % (name, seed, n)
    return name, count + 4


def answer(name, data, want, what, accounts):
    """The verifier on `data`, which must answer `want`; and the K verifier on the expanded key that has the same
    cells, which must answer the same (an input that does not have a whole key is not one of the K verifier)."""
    out, gas = pq.run(pq.code_of(name + "KP"), data, accounts=accounts)
    assert out == (pq.ONE if want else pq.REFUSED), "%s: %s, expected %s" % (what, out, want)
    size = mldsa_pkey.size(name)
    if len(data) >= size:
        other, gas = pq.run(pq.code_of(name + "K"), mldsa_pkey.to_xpk(name, data[:size]) + data[size:], accounts=accounts)
        assert other == out, "%s: the K verifier answers %s on the expanded key that has the same cells" % (what, other)
        return True
    return False


def standard(name):
    pkb = mldsa.sizes(name)[0]
    accounts = kernels.kernels(name + "KP")
    code, expanded, whole = pq.code_of(name + "KP"), 0, 0
    listed = json.load(open(os.path.join(ROOT, "vectors", name + "K.json")))
    for vec in listed:
        if "input" in vec:
            continue
        pkey = mldsa_pkey.from_xpk(name, bytes.fromhex(vec["pk"] if "pk" in vec else listed[vec["key"]]["pk"]))
        if pkey is not None:
            out, gas = pq.run(code, pkey + bytes.fromhex(vec["sig"]) + bytes.fromhex(vec["msg"]), accounts=accounts)
            assert out == (pq.ONE if vec["valid"] else pq.REFUSED), "%s, the K vector %s: %s" % (name, vec["name"], out)
            expanded += 1
    assert expanded == sum("input" not in vec for vec in listed) - 2
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "input" in vec or len(vec["pk"]) != 2 * pkb:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        out, gas = pq.run(code, mldsa_pkey.from_pk(name, pk) + sig + msg, accounts=accounts)
        assert out == (pq.ONE if vec["valid"] else pq.REFUSED), "%s, %s: %s" % (name, vec["name"], out)
        whole += 1
    return name, expanded, whole


def changed(name, rng, pkey):
    """A packed key changed, and what was changed."""
    k, l = mldsa.PARAMS[name][:2]
    A, t1, tr = mldsa_pkey.unpack(name, pkey)
    kind = rng.randrange(12)
    field = lambda: (rng.randrange(k), rng.randrange(l), rng.randrange(256))
    small = [(i, j, n) for i in range(k) for j in range(l) for n in range(256) if A[i][j][n] < LIFT]
    if kind < 2 and small:
        for i, j, n in rng.sample(small, rng.choice([1, len(small), rng.randrange(1, len(small) + 1)])):
            A[i][j][n] += Q
        return "fields of A plus Q", mldsa_pkey.pack(name, A, t1, tr)
    if kind < 4:
        for _ in range(rng.choice([1, 1, 3, 40])):
            i, j, n = field()
            A[i][j][n] = rng.choice([Q, TOP, 0, (A[i][j][n] + 1) % Q, rng.randrange(1 << 23), rng.randrange(Q, 1 << 23)])
        return "fields of A set", mldsa_pkey.pack(name, A, t1, tr)
    if kind < 6:
        b = bytearray(pkey)
        for _ in range(rng.choice([1, 1, 2, 6])):
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        return "bits of the packed key", bytes(b)
    if kind < 8:
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            t1[rng.randrange(k)][rng.randrange(256)] ^= rng.choice([1, 1, 1, 2])
        return "low bits of t1", mldsa_pkey.pack(name, A, t1, tr)
    if kind < 9:
        for _ in range(rng.choice([1, 3, 40])):
            t1[rng.randrange(k)][rng.randrange(256)] = rng.choice([0, 1023, rng.randrange(1024)])
        return "fields of t1 set", mldsa_pkey.pack(name, A, t1, tr)
    if kind < 10:
        b = bytearray(pkey)
        b[len(b) - 64 + rng.randrange(64)] ^= 1 << rng.randrange(8)
        return "tr", bytes(b)
    if kind < 11:
        return "a key of random bytes", rng.randbytes(len(pkey))
    size = 736 * k * l
    return "another matrix, the t1 and the tr of the key", rng.choice([rng.randbytes(size), b"\xff" * size, mldsa_pkey.reduced(name, rng.randbytes(size) + pkey[size:])[:size]]) + pkey[size:]


def fuzz(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "p")).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    chosen = [CHOSEN[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    k, l = mldsa.PARAMS[name][:2]
    pkb, sigb = mldsa.sizes(name)
    size, program = mldsa_pkey.size(name), name + "KP"
    accounts, packed, tally, compared = kernels.kernels(program), {}, {}, 0
    bare, pk0, sk0, A0 = mldsa_p_vectors.key_without_t0(name, repr(seed).encode())
    pkey0 = mldsa_pkey.pack(name, A0, [mldsa.bits_le(pk0[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)], hashlib.shake_256(pk0).digest(64))

    def key_of(pk):
        return packed.setdefault(pk, mldsa_pkey.from_pk(name, pk))

    for n in range(count):
        kind = rng.randrange(10)
        if kind < 3:
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) != pkb:          # no key to pack: an input that is cut short, in the key or after it
                what = "the length"
                whole = key_of(keys[0][0]) + v.SCHEMES[name]._sign_internal(keys[0][1], b"\0\0", bytes(32))
                data = whole[:rng.choice([0, 1, 736 * k * l - 1, 736 * k * l, size - 65, size - 1, size, size + sigb - 1, rng.randrange(size), rng.randrange(size, size + sigb)])]
                want = mldsa_pkey.verify_p(program, data)
                assert not want
            else:
                data = key_of(pk) + sig + msg
                want = v.both(name, pk, msg, sig)
                assert want == mldsa_pkey.verify_p(program, data), "verify_p differs from the references"
        elif kind < 8:
            pk, sk = keys[rng.randrange(len(keys))]
            msg = rng.randbytes(rng.choice([0, 32, 32, 32, 69, 70, 100]))
            sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
            what, other = changed(name, rng, key_of(pk))
            data = other + sig + msg
            want = mldsa_pkey.verify_p(program, data)
            assert want or what != "fields of A plus Q", "verify_p refuses a key whose fields are the same modulo Q"
        elif kind == 9 and rng.randrange(2):
            # a key whose signatures have no hint, and end with zero bytes: whole, or cut in those bytes
            msg = rng.randbytes(rng.choice([0, 0, 0, 32]))
            sig = bare._sign_internal(sk0, b"\0\0" + msg, rng.randbytes(32))
            assert sig[-mldsa.PARAMS[name][5] - k:] == bytes(mldsa.PARAMS[name][5] + k)
            less = 0 if msg else rng.choice([0, 1, 1, 1, 2, rng.randrange(1, mldsa.PARAMS[name][5] + k)])
            what = "a key whose t0 is zero, a signature without hints" + (", the input cut in its zero bytes" if less else "")
            data = (pkey0 + sig + msg)[:size + sigb + len(msg) - less]
            want = mldsa_pkey.verify_p(program, data)
            assert want == (not less) and bare._verify_internal(pk0, b"\0\0" + msg, sig)
        else:
            pk, sk = chosen[rng.randrange(len(chosen))]
            msg = rng.randbytes(rng.choice([0, 32, 32, 100]))
            sig = CHOSEN[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
            A = small_matrix(k, l, pk[:32])
            how = rng.randrange(3)
            A = [[[x + Q * (how == 0 or how == 1 and rng.randrange(2)) for x in p] for p in row] for row in A]
            what = "a matrix below 8191, " + ("every field plus Q", "some fields plus Q", "no field plus Q")[how]
            if rng.randrange(4) == 0:
                what += ", a bit of the signature changed"
                sig = v.flip(sig, rng.randrange(sigb), rng.randrange(8))
            data = mldsa_pkey.pack(name, A, [mldsa.bits_le(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)], hashlib.shake_256(pk).digest(64)) + sig + msg
            want = mldsa_pkey.verify_p(program, data)
            assert want == chosen_verify(name, pk, b"\0\0" + msg, sig), "verify_p differs from dilithium-py with the same matrix"
            assert want or "changed" in what
        compared += answer(name, data, want, "%s, seed %r, case %d (%s)" % (program, seed, n, what), accounts)
        tally[(what, want)] = tally.get((what, want), 0) + 1
    return name, tally, compared


def lacking(name):
    """Without a kernel the call fails; with too little gas it fails or answers 1."""
    vec = next(x for x in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))) if x["name"] == "a message of 32 bytes")
    data = mldsa_pkey.from_pk(name, bytes.fromhex(vec["pk"])) + bytes.fromhex(vec["sig"]) + bytes.fromhex(vec["msg"])
    code, accounts = pq.code_of(name + "KP"), kernels.kernels(name + "KP")
    out, full = pq.run(code, data, accounts=accounts)
    assert out == pq.ONE
    assert pq.run(code, data)[0] is None, "an answer without the kernels"
    for address in accounts:
        assert pq.run(code, data, accounts={address: accounts[address]})[0] is None, "an answer with one kernel"
        other = {a: (c if a != address else "5f5ff3") for a, c in accounts.items()}       # in its place, a program that returns nothing
        assert pq.run(code, data, accounts=other)[0] is None, "an answer with another program in the place of a kernel"
        other = {a: (c if a != address else "5f5ffd") for a, c in accounts.items()}       # or that reverts
        assert pq.run(code, data, accounts=other)[0] is None, "an answer with a kernel that reverts"
    limits = sorted({full * i // 60 for i in range(1, 60)} | {full - d for d in (1, 2, 100, 1000, 3000, 10000, 20000, 40000)})
    for gas in limits:
        out, used = pq.run(code, data, gas=gas, accounts=accounts)
        assert out in (None, pq.ONE), "%s: with %d gas of %d, the answer %s" % (name, gas, full, out)
    assert pq.run(code, data, gas=full, accounts=accounts)[0] == pq.ONE
    return name, full, len(limits)


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    workers = 10
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, count in pool.map(packing, [(name, seed) for name in NAMES]):
            print("%s: the packing of ref/mldsa_pkey.py on %d keys: to and from a standard key, an expanded key, any bytes" % (name, count))
        done = {}
        for name, count in pool.map(unpacked, [(name, (seed, w), max(cases // 40, 8)) for name in NAMES for w in range(4)]):
            done[name] = done.get(name, 0) + count
        for name in NAMES:
            print("%sKP: the matrix alone and t1 alone on %d keys, all as ref/mldsa_pkey.py and ref/mldsa.py" % (name, done[name]))
        for name in pool.map(constants, NAMES):
            pass
        print("the kernels of the rows have the constants that the bound for cells below 2^23 names")
        done = {}
        for name, count in pool.map(beyond, [(name, (seed, w), max(cases // 40, 5)) for name in NAMES for w in range(4)]):
            done[name] = done.get(name, 0) + count
        for name in NAMES:
            print("%s: the kernels alone on %d rows whose cells of A go up to 2^23 - 1, all as ref/mldsa.py modulo Q" % (name, done[name]))
        for name, expanded, whole in pool.map(standard, NAMES):
            print("%sKP: %d vectors of the K verifier, their key packed, and %d of the standard key, all answered as they say" % (name, expanded, whole))
        for name, full, limits in pool.map(lacking, NAMES):
            print("%sKP: no answer without a kernel, and none but 1 at %d gas limits below the %d it takes" % (name, limits, full))
        total, both = {}, {}
        for name, tally, compared in pool.map(fuzz, [(name, (seed, w), cases // workers) for name in NAMES for w in range(workers)]):
            both[name] = both.get(name, 0) + compared
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
    for name in NAMES:
        said = ", ".join("%s: %d%s" % (what, n, " accepted" if want else "") for (nm, what, want), n in sorted(total.items()) if nm == name)
        print("%sKP: %d cases, all answered as verify_p says, %d of them (every one that has a whole key) as %sK on the expanded key of the same cells (%s)" % (
            name, sum(n for (nm, _, _), n in total.items() if nm == name), both[name], name, said))
