#!/usr/bin/env python3
"""The ML-DSA verifiers with kernels (src/mldsa/44/geas/MLDSA44K.eas, MLDSA65K.eas, MLDSA87K.eas) and their kernels against the
references.

    .venv/bin/python units/test_mldsa_k.py [cases for each set, default 300] [seed, default 1]

1. The kernels are the programs that ZKNoxHQ/ETHDILITHIUM (commit b530378) creates: the Keccak-256 hash of each
   code is the one that its verifiers check (FORWARD65_HASH, MATRIX44_HASH, MATRIX65_HASH, MATRIX87_HASH). And
   each verifier names its kernels by the addresses that tools/kernels.py computes from those codes.
2. The kernels alone, against Python: the transform of each polynomial by MLDSAForward and then a row by the
   kernel of the rows must give w1Encode(UseHint(h, A z - c t1 2^13)) of ref/mldsa.py, for random keys, responses,
   challenges and hints, and for the largest ones: every coefficient of the key Q - 1, every lane of z at one of
   its two bounds, every hint set.
3. Every vector of the verifiers on a standard key (vectors/MLDSA*.json) whose key is whole, with its key
   expanded, and the vectors of the internal interface (vectors/MLDSA*Internal.json: NIST's ACVP cases of that
   interface and of the external one with any context), on units/MLDSA*KInternal.
4. Inputs changed at random. A case of units/mldsa_fuzz.py (a valid key, signature and message, then bits of the
   key or of the signature, the hints, bytes of z, the message or the length changed), its key expanded: the
   program must answer as dilithium-py and ref/mldsa.py do. And changes of the expanded key itself: coefficients
   changed below Q, tr changed, the words that are not read changed: the program must answer as
   ref/mldsa_kpk.py's `verify_k`. And bits flipped anywhere in the key, or a key of random bytes, whose cells
   need not be below Q: the program must answer the word 0 or the word 1 (and as `verify_k` if they are).
5. Two parts of each verifier alone (units/MLDSA*KParts): the hints, on encodings that hold (rows of up to 80
   positions), on the same with one fault (two positions exchanged, one repeated, a row that ends before it starts
   or above OMEGA, a byte after the last position), and on random bytes, against ref/mldsa.py's `hint_unpack`;
   and SampleInBall on random c~, against `sample_in_ball`. And SampleInBall with blocks of 24 bytes of output in
   the place of 136 (units/MLDSA*KRefill), so that it asks SHAKE256 for more, against the same algorithm on the
   first 24 bytes of each block.
6. The reading of z alone (units/MLDSA*KZDecode), against BitUnpack: every polynomial of the signature, for
   random fields, fields in range, fields at the two ends of the range, and those with one field just out of
   it or anywhere: the words are Q + GAMMA1 - f in each lane, and the flag is zero if and only if every field is
   in range. The bytes before and after z are random.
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
import mldsa_vectors as v
import pq
from mldsa import Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
ZKNOX = {   # the hashes of ZKNoxHQ/ETHDILITHIUM b530378: src/ZKNOX_forward65.sol, ZKNOX_matrix44.sol, ZKNOX_matrix65.sol, ZKNOX_matrix87.sol
    "MLDSAForward": "17316b0fc4870fff68c0d114f5ba531c84c8054a6051f3366e1db1849520f356",
    "MLDSA44Matrix": "406656b8df353c1c2ac2ef4039512be582140dd17b7c49c8abd1604293bf58f0",
    "MLDSA65Matrix": "774a2300a298e63f01858c1841c9537f2e4c1cbaab4d7ec256c48d6d487b6b9c",
    "MLDSA87Matrix": "f6f5b8b8120c5c376b67f7fb0b95ba2aee0d7566125b39350d39f5a5e8998264",
}


def answer(code, data, want, what, accounts):
    out, gas = pq.run(code, data, accounts=accounts)
    assert out == (pq.ONE if want else pq.REFUSED), "%s: %s, expected %s" % (what, out, want)


def packed(p):
    """A polynomial as MLDSAForward takes it: 64 words, the coefficient 4 m + j in the lane j of the word m."""
    return b"".join(sum(p[4 * m + j] << (64 * j) for j in range(4)).to_bytes(32, "big") for m in range(64))


def alone(args):
    """The kernels of a set on `count` random cases and on the largest ones."""
    name, seed, count = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    rng = random.Random(hashlib.sha256(repr((name, seed, "kernels")).encode()).digest())
    forward, matrix = pq.code_of("MLDSAForward"), pq.code_of(name + "Matrix")
    width = 6 if g2 == (Q - 1) // 88 else 4
    g1 = 1 << g1bits
    for n in range(count + 3):
        if n < count:
            A = [[rng.randrange(Q) for _ in range(256)] for _ in range(l)]
            t = [rng.randrange(Q) for _ in range(256)]
            z = [[rng.randrange(-g1 + 1, g1 + 1) for _ in range(256)] for _ in range(l)]
            c = [0] * 256
            for i in rng.sample(range(256), tau):
                c[i] = rng.choice([1, Q - 1])
            h = [int(rng.randrange(256) < rng.choice([0, 20, 256])) for _ in range(256)]
        else:               # the largest: every cell Q - 1, every lane of z at a bound, c full of one sign, every hint
            A, t = [[Q - 1] * 256 for _ in range(l)], [Q - 1] * 256
            z = [[(g1, -g1 + 1, g1 if i % 2 else -g1 + 1)[n - count]] * 256 for i in range(l)]
            c = [(1, Q - 1, 1)[n - count]] * tau + [0] * (256 - tau)
            h = [1] * 256
        split = b""
        for p in [[Q + x for x in p] for p in z] + [c]:
            out, gas = pq.run(forward, packed(p))
            assert out is not None and len(out) == 2 + 2 * 4096, "MLDSAForward does not return 4,096 bytes"
            split += bytes.fromhex(out[2:])
        row = b"".join(mldsa_kpk.poly(p) for p in A + [t])
        row = sum(bit << j for j, bit in enumerate(h)).to_bytes(32, "big") + row[32:]
        out, gas = pq.run(matrix, split + row)
        zh, ch = [mldsa.ntt([x % Q for x in p]) for p in z], mldsa.ntt(c)
        w = mldsa.intt([(sum(A[s][i] * zh[s][i] for s in range(l)) - ch[i] * t[i]) % Q for i in range(256)])
        w1 = [mldsa.use_hint(h[i], w[i], g2) for i in range(256)]
        want = sum(x << (width * i) for i, x in enumerate(w1)).to_bytes(32 * width, "little")
        assert out == "0x" + want.hex(), "%s: the kernels differ from ref/mldsa.py, seed %r, case %d" % (name, seed, n)
    return name, count + 3


def standard(name):
    pkb = mldsa.sizes(name)[0]
    accounts = kernels.kernels(name + "K")
    code, count = pq.code_of(name + "K"), 0
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "input" in vec or len(vec["pk"]) != 2 * pkb:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        answer(code, mldsa_kpk.expand(name, pk) + sig + msg, vec["valid"], name + ", " + vec["name"], accounts)
        count += 1
    code, inner = pq.code_of("units/%sKInternal" % name), 0
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + "Internal.json"))):
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        if len(pk) == pkb:
            answer(code, mldsa_kpk.expand(name, pk) + sig + msg, vec["valid"], name + " internal, " + vec["name"], accounts)
            inner += 1
    return name, count, inner


def changed(name, rng, xpk):
    """An expanded key changed, what was changed, and whether its cells are still below Q for sure."""
    k, l = mldsa.PARAMS[name][:2]
    kind = rng.randrange(8)
    b = bytearray(xpk)
    cell = lambda: 1056 * rng.randrange(k * l + k) + 32 + 4 * rng.randrange(256)
    if kind < 3:
        for _ in range(rng.choice([1, 1, 3, 40])):
            at = cell()
            b[at:at + 4] = ((int.from_bytes(b[at:at + 4], "big") + rng.choice([1, Q - 1, rng.randrange(1, Q)])) % Q).to_bytes(4, "big")
        return "coefficients of the expanded key", bytes(b), True
    if kind < 4:
        b[len(b) - 64 + rng.randrange(64)] ^= 1 << rng.randrange(8)
        return "tr", bytes(b), True
    if kind < 5:
        for polynomial in rng.sample(range(k * l + k + 1), rng.choice([1, 3, k * l + k + 1])):
            at = 1056 * polynomial
            b[at:at + 32] = rng.randbytes(32)
        return "words that are not read", bytes(b), True
    if kind < 7:
        for _ in range(rng.choice([1, 1, 2, 6])):
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        return "bits of the expanded key", bytes(b), False
    return "a key of random bytes", rng.randbytes(len(xpk)), False


def below(name, xpk):
    A, t, tr = mldsa_kpk.unpack(name, xpk)
    return all(x < Q for row in A for p in row for x in p) and all(x < Q for p in t for x in p)


def fuzz(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "k")).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    pkb, sigb = mldsa.sizes(name)
    code, accounts, expanded, tally = pq.code_of(name + "K"), kernels.kernels(name + "K"), {}, {}
    for n in range(count):
        if rng.randrange(3):
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) != pkb:          # no key to expand: an input that is cut short
                what, want = "the length", False
                data = rng.randbytes(rng.choice([0, 1, mldsa_kpk.size(name) - 1, mldsa_kpk.size(name), mldsa_kpk.size(name) + sigb - 1]))
            else:
                if pk not in expanded:
                    expanded[pk] = mldsa_kpk.expand(name, pk)
                xpk, want = expanded[pk], v.both(name, pk, msg, sig)
                data = xpk + sig + msg
                assert want == mldsa_kpk.verify_k(name, xpk, sig, msg), "verify_k differs from the references"
        else:
            pk, sk = keys[rng.randrange(len(keys))]
            msg = rng.randbytes(rng.choice([0, 32, 32, 100]))
            sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
            if pk not in expanded:
                expanded[pk] = mldsa_kpk.expand(name, pk)
            what, xpk, sure = changed(name, rng, expanded[pk])
            data = xpk + sig + msg
            if sure or below(name, xpk):
                want = mldsa_kpk.verify_k(name, xpk, sig, msg)
            else:
                out, gas = pq.run(code, data, accounts=accounts)
                assert out in (pq.ONE, pq.REFUSED), "%s, seed %r, case %d (%s): %s" % (name, seed, n, what, out)
                what, want = what + ", cells not below Q", out == pq.ONE
        answer(code, data, want, "%s, seed %r, case %d (%s)" % (name, seed, n, what), accounts)
        tally[(what, want)] = tally.get((what, want), 0) + 1
    return name, tally


def ball(ct, tau, block):
    """Algorithm 29 on the first `block` bytes of each 136 of SHAKE256(ct): `block` = 136 is SampleInBall."""
    out = hashlib.shake_256(ct).digest(136 * 40)
    stream = b"".join(out[136 * n:136 * n + block] for n in range(40))
    signs, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
    for i in range(256 - tau, 256):
        while stream[at] > i:
            at += 1
        j = stream[at]
        at += 1
        c[i], c[j] = c[j], Q - 1 if signs & 1 else 1
        signs >>= 1
    return c


def hints_case(rng, k, omega):
    """An encoding of hints, and what was done to it."""
    kind = rng.randrange(9)
    if kind == 8:
        return "random bytes", rng.randbytes(omega + k)
    total = rng.choice([0, 1, omega, rng.randrange(omega + 1), rng.randrange(omega + 1)])
    cuts = sorted(rng.randrange(total + 1) for _ in range(k - 1)) if rng.randrange(4) else [0] * (k - 2) + [rng.randrange(total + 1)]
    ends = cuts + [total]
    y, start = bytearray(omega + k), 0
    for i, end in enumerate(ends):
        y[start:end] = bytes(sorted(rng.sample(range(256), end - start)))
        y[omega + i] = end
        start = end
    if kind < 3:
        return "hints that hold", bytes(y)
    if kind == 3 and total >= 2:
        a, b = rng.sample(range(total), 2)
        y[a], y[b] = y[b], y[a]
        return "two positions exchanged", bytes(y)
    if kind == 4 and total >= 2:
        a = rng.randrange(1, total)
        y[a] = y[a - 1]
        return "a position repeated", bytes(y)
    if kind == 5:
        y[omega + rng.randrange(k)] = rng.choice([0, omega + 1, 255, rng.randrange(256)])
        return "the end of a row changed", bytes(y)
    if kind == 6 and total < omega:
        y[rng.randrange(total, omega)] = rng.randrange(1, 256)
        return "a byte after the last position", bytes(y)
    y[rng.randrange(omega + k)] ^= 1 << rng.randrange(8)
    return "a bit changed", bytes(y)


def parts(args):
    name, seed, count = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    rng = random.Random(hashlib.sha256(repr((name, seed, "parts")).encode()).digest())
    codes = {136: pq.code_of("units/%sKParts" % name), 24: pq.code_of("units/%sKRefill" % name)}
    xpk, zb = mldsa_kpk.size(name), 32 * (g1bits + 1) * l
    tally = {}
    for n in range(count):
        block = 24 if n % 4 == 3 else 136
        what, y = hints_case(rng, k, omega)
        ct = rng.randbytes(ctb)
        out, gas = pq.run(codes[block], bytes(xpk) + ct + rng.randbytes(zb) + y)
        h = mldsa.hint_unpack(y, k, omega)
        if h is None:
            want = "0x"
        else:
            c = ball(ct, tau, block)
            assert block != 136 or c == mldsa.sample_in_ball(ct, tau)
            want = "0x" + packed(c).hex() + b"".join(sum(bit << j for j, bit in enumerate(row)).to_bytes(32, "big") for row in h).hex()
        assert out == want, "%s: the hints or SampleInBall differ from ref/mldsa.py, seed %r, case %d (%s, blocks of %d)" % (name, seed, n, what, block)
        key = (what, h is not None)
        tally[key] = tally.get(key, 0) + 1
    return name, tally


def zdecode(args):
    name, seed, count = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    beta, g1, zb = tau * mldsa.ETA[name], 1 << g1bits, g1bits + 1
    rng = random.Random(hashlib.sha256(repr((name, seed, "z")).encode()).digest())
    code, xpk = pq.code_of("units/%sKZDecode" % name), mldsa_kpk.size(name)
    low, high = beta + 1, 2 * g1 - beta - 1
    refused = 0
    for n in range(count):
        mode = n % 6
        fields = [[rng.randrange(low, high + 1) if mode else rng.randrange(1 << zb) for _ in range(256)] for _ in range(l)]
        if mode in (3, 4):
            fields = [[rng.choice([low, high]) for _ in range(256)] for _ in range(l)]
        if mode in (2, 4):
            fields[rng.randrange(l)][rng.choice([0, 3, 4, 11, 12, 251, 252, 255, rng.randrange(256)])] = rng.choice([low - 1, high + 1, 0, (1 << zb) - 1])
        if mode == 5:
            fields[rng.randrange(l)][rng.randrange(256)] = rng.randrange(1 << zb)
        raw = b"".join(sum(f << (zb * i) for i, f in enumerate(p)).to_bytes(32 * zb, "little") for p in fields)
        out, gas = pq.run(code, rng.randbytes(xpk + ctb) + raw + rng.randbytes(omega + k + 40))
        out = bytes.fromhex(out[2:])
        for j, p in enumerate(fields):
            assert out[4096 * j + 2048:4096 * j + 4096] == packed([Q + g1 - f for f in p]), "%s: z is not read as BitUnpack reads it, seed %r, case %d" % (name, seed, n)
        good = all(low <= f <= high for p in fields for f in p)
        assert (int.from_bytes(out[-32:], "big") == 0) == good, "%s: the range of z, seed %r, case %d" % (name, seed, n)
        refused += not good
    return name, count, refused


def lacking(name):
    """Without a kernel the call fails; with too little gas it fails or answers 1."""
    vec = next(x for x in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))) if x["name"] == "a message of 32 bytes")
    data = mldsa_kpk.expand(name, bytes.fromhex(vec["pk"])) + bytes.fromhex(vec["sig"]) + bytes.fromhex(vec["msg"])
    code, accounts = pq.code_of(name + "K"), kernels.kernels(name + "K")
    out, full = pq.run(code, data, accounts=accounts)
    assert out == pq.ONE
    assert pq.run(code, data)[0] is None, "an answer without the kernels"
    for address in accounts:
        assert pq.run(code, data, accounts={address: accounts[address]})[0] is None, "an answer with one kernel"
        other = {a: (c if a != address else "5f5ff3") for a, c in accounts.items()}       # in its place, a program that returns nothing
        assert pq.run(code, data, accounts=other)[0] is None, "an answer with another program in the place of a kernel"
        other = {a: (c if a != address else "5f5ffd") for a, c in accounts.items()}       # or that reverts
        assert pq.run(code, data, accounts=other)[0] is None, "an answer with a kernel that reverts"
    limits = sorted({full * i // 40 for i in range(1, 40)} | {full - d for d in (1, 2, 100, 1000, 3000, 10000, 20000)})
    for gas in limits:
        out, used = pq.run(code, data, gas=gas, accounts=accounts)
        assert out in (None, pq.ONE), "%s: with %d gas of %d, the answer %s" % (name, gas, full, out)
    assert pq.run(code, data, gas=full, accounts=accounts)[0] == pq.ONE
    return name, full, len(limits)


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    for kernel, digest in ZKNOX.items():
        assert kernels.keccak256(kernels.code(kernel)).hex() == digest, kernel + " is not ZKNox's kernel"
    for verifier, names in kernels.KERNELS.items():
        for constant, kernel in names.items():
            assert kernels.named(verifier, constant) == "0x" + kernels.address(kernel).hex(), verifier + " names another " + constant
    print("the four kernels have the hashes of ZKNox's, and the verifiers name them by their addresses")
    workers = 10
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, count in pool.map(alone, [(name, seed, max(cases // 10, 5)) for name in NAMES]):
            print("%s: the kernels alone on %d cases, all as ref/mldsa.py" % (name, count))
        for name, count, inner in pool.map(standard, NAMES):
            print("%sK: %d vectors of the standard key and %d of the internal interface, all answered as they say" % (name, count, inner))
        total = {}
        for name, tally in pool.map(parts, [(name, (seed, w), max(cases, 100)) for name in NAMES for w in range(4)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
        for name in NAMES:
            said = ", ".join("%s: %d%s" % (what, n, " taken" if good else " refused") for (nm, what, good), n in sorted(total.items()) if nm == name)
            print("%sK: the hints and SampleInBall alone, %d cases, a quarter with blocks of 24 bytes, all as ref/mldsa.py (%s)" % (name, sum(n for (nm, _, _), n in total.items() if nm == name), said))
        done = {}
        for name, count, refused in pool.map(zdecode, [(name, (seed, w), max(cases // 2, 60)) for name in NAMES for w in range(4)]):
            done[name] = tuple(a + b for a, b in zip(done.get(name, (0, 0)), (count, refused)))
        for name in NAMES:
            print("%sK: z alone on %d signatures' worth of polynomials, read as BitUnpack reads them, %d with a field out of range and found so" % ((name,) + done[name]))
        for name, full, limits in pool.map(lacking, NAMES):
            print("%sK: no answer without a kernel, and none but 1 at %d gas limits below the %d it takes" % (name, limits, full))
        total = {}
        for name, tally in pool.map(fuzz, [(name, (seed, w), cases // workers) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
    for name in NAMES:
        said = ", ".join("%s: %d%s" % (what, n, " accepted" if want else "") for (nm, what, want), n in sorted(total.items()) if nm == name)
        print("%sK: %d cases, all answered as the references do (%s)" % (name, sum(n for (nm, _, _), n in total.items() if nm == name), said))
