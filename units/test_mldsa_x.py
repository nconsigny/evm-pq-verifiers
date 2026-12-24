#!/usr/bin/env python3
"""The ML-DSA verifiers on an expanded key against the references.

    .venv/bin/python units/test_mldsa_x.py [cases for each set, default 300] [seed, default 1] [X or K, default X]

1. Every vector of the verifiers on a standard key (vectors/MLDSA*.json) whose key is whole, with its key
   expanded: the program must answer as the vector says.
2. The vectors of the internal interface (vectors/MLDSA*Internal.json: NIST's ACVP cases of that interface and of
   the external one with any context), on units/MLDSA*XInternal.
3. Inputs changed at random. A case of units/mldsa_fuzz.py (a valid key, signature and message, then bits of the
   key or of the signature, the hints, bytes of z, the message or the length changed), its key expanded: the
   program must answer as dilithium-py and ref/mldsa.py do. And changes of the expanded key itself: bits flipped
   anywhere, Q added to coefficients that leave room for it, the bits 23 to 31 of cells set, tr changed, a key of
   random bytes: the program must answer as ref/mldsa_xpk.py's `verify_x`, whether the key is an expansion or not.
"""

import concurrent.futures
import hashlib
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import mldsa
import mldsa_fuzz
import mldsa_vectors as v
import mldsa_xpk
import pq
from mldsa import Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")


def answer(code, data, want, what):
    out, gas = pq.run(code, data)
    assert out == (pq.ONE if want else pq.REFUSED), "%s: %s, expected %s" % (what, out, want)


def standard(args):
    name, suffix = args
    pkb = mldsa.sizes(name)[0]
    code, count = pq.code_of(name + suffix), 0
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "input" in vec or len(vec["pk"]) != 2 * pkb:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        answer(code, mldsa_xpk.expand(name, pk) + sig + msg, vec["valid"], name + ", " + vec["name"])
        count += 1
    code, inner = pq.code_of("units/%sXInternal" % name) if suffix == "X" else pq.code_of("units/%sKInternal" % name), 0
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + "Internal.json"))):
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        if len(pk) == pkb:
            answer(code, mldsa_xpk.expand(name, pk) + sig + msg, vec["valid"], name + " internal, " + vec["name"])
            inner += 1
    return name, count, inner


def changed(name, rng, xpk):
    """An expanded key changed, and what was changed."""
    kind = rng.randrange(8)
    cells = (len(xpk) - 64) // 4
    b = bytearray(xpk)
    if kind < 2:
        for _ in range(rng.choice([1, 1, 2, 6])):
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        return "bits of the expanded key", bytes(b)
    if kind < 4:
        small = [i for i in range(cells) if int.from_bytes(xpk[4 * i:4 * i + 4], "big") < (1 << 23) - Q]
        for i in rng.sample(small, min(len(small), rng.choice([1, 3, len(small)]))):
            b[4 * i:4 * i + 4] = (int.from_bytes(xpk[4 * i:4 * i + 4], "big") + Q).to_bytes(4, "big")
        return "Q added to coefficients", bytes(b)
    if kind < 6:
        for i in rng.sample(range(cells), rng.choice([1, 5, 200])):
            b[4 * i:4 * i + 2] = (int.from_bytes(xpk[4 * i:4 * i + 2], "big") | rng.choice([0xff80, 0x8000, 0x0080, rng.randrange(1 << 9) << 7])).to_bytes(2, "big")
        return "high bits of cells", bytes(b)
    if kind < 7:
        b[len(b) - 64 + rng.randrange(64)] ^= 1 << rng.randrange(8)
        return "tr", bytes(b)
    return "a key of random bytes", rng.randbytes(len(xpk))


def fuzz(args):
    name, suffix, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "x")).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    pkb, sigb = mldsa.sizes(name)
    code, expanded, tally = pq.code_of(name + suffix), {}, {}
    for n in range(count):
        if rng.randrange(3):
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) != pkb:          # no key to expand: an input that is cut short
                what, xpk, want = "the length", b"", False
                data = rng.randbytes(rng.choice([0, 1, mldsa_xpk.size(name) - 1, mldsa_xpk.size(name), mldsa_xpk.size(name) + sigb - 1]))
            else:
                if pk not in expanded:
                    expanded[pk] = mldsa_xpk.expand(name, pk)
                xpk, want = expanded[pk], v.both(name, pk, msg, sig)
                data = xpk + sig + msg
                assert want == mldsa_xpk.verify_x(name, xpk, sig, msg), "verify_x differs from the references"
        else:
            pk, sk = keys[rng.randrange(len(keys))]
            msg = rng.randbytes(rng.choice([0, 32, 32, 100]))
            sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
            if pk not in expanded:
                expanded[pk] = mldsa_xpk.expand(name, pk)
            what, xpk = changed(name, rng, expanded[pk])
            want = mldsa_xpk.verify_x(name, xpk, sig, msg)
            data = xpk + sig + msg
        answer(code, data, want, "%s, seed %r, case %d (%s)" % (name, seed, n, what))
        tally[(what, want)] = tally.get((what, want), 0) + 1
    return name, tally


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    suffix = sys.argv[3] if len(sys.argv) > 3 else "X"
    workers = 10
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, count, inner in pool.map(standard, [(name, suffix) for name in NAMES]):
            print("%s%s: %d vectors of the standard key and %d of the internal interface, all answered as they say" % (name, suffix, count, inner))
        total = {}
        for name, tally in pool.map(fuzz, [(name, suffix, (seed, w), cases // workers) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
    for name in NAMES:
        said = ", ".join("%s: %d%s" % (what, n, " accepted" if want else "") for (nm, what, want), n in sorted(total.items()) if nm == name)
        print("%s%s: %d cases, all answered as the references do (%s)" % (name, suffix, sum(n for (nm, _, _), n in total.items() if nm == name), said))
