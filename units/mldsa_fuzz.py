#!/usr/bin/env python3
"""The ML-DSA verifiers against the two reference implementations, on inputs changed at random.

    .venv/bin/python units/mldsa_fuzz.py [cases for each set, default 300] [seed, default 1]

Each case starts from a valid key, signature and message, made by dilithium-py, and changes it: some bits of the
key or of the signature, some bytes of the hints (kept sorted or not, counts moved), bytes of z, the message, the
length of the input; one case in eight is left valid. The program must return the word 1 or the word 0, as
dilithium-py and ref/mldsa.py answer, which must agree."""

import concurrent.futures
import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import mldsa
import mldsa_vectors as v
import pq


def case(name, rng, keys):
    pkb, sigb = mldsa.sizes(name)
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    pk, sk = keys[rng.randrange(len(keys))]
    msg = rng.randbytes(rng.choice([0, 1, 32, 32, 32, 69, 70, 200, rng.randrange(400)]))
    sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
    kind = rng.randrange(16)
    if kind < 2:
        what = "valid"
    elif kind < 4:
        what = "bits of the key"
        for _ in range(rng.choice([1, 1, 2, 5])):
            pk = v.flip(pk, rng.randrange(pkb), rng.randrange(8))
    elif kind < 7:
        what = "bits of the signature"
        for _ in range(rng.choice([1, 1, 2, 5])):
            sig = v.flip(sig, rng.randrange(sigb), rng.randrange(8))
    elif kind < 11:
        what = "hints"
        hs = v.hints_of(name, sig)
        counts = [sum(map(len, hs[:j + 1])) for j in range(k)]
        tail = b""
        for _ in range(rng.choice([1, 1, 2])):
            i, edit = rng.randrange(k), rng.randrange(8)
            if edit == 0 and len(hs[i]) > 1:
                a, b = rng.sample(range(len(hs[i])), 2)
                hs[i][a], hs[i][b] = hs[i][b], hs[i][a]
            elif edit == 1 and hs[i]:
                hs[i][rng.randrange(len(hs[i]))] = rng.randrange(256)
            elif edit == 2 and sum(map(len, hs)) < omega:
                hs[i].insert(rng.randrange(len(hs[i]) + 1), rng.randrange(256))
                counts = [sum(map(len, hs[:j + 1])) for j in range(k)]
            elif edit == 3 and hs[i]:
                hs[i].pop(rng.randrange(len(hs[i])))
                counts = [sum(map(len, hs[:j + 1])) for j in range(k)]
            elif edit == 4:
                counts[i] = max(0, min(255, counts[i] + rng.choice([-2, -1, 1, 2, 200])))
            elif edit == 5 and sum(map(len, hs)) < omega:
                tail = bytes([rng.randrange(1, 256)])
            elif edit == 6:
                hs[i].sort()
            else:
                counts[i] = rng.randrange(256)
        flat = bytes(p for ps in hs for p in ps) + tail
        sig = sig[:sigb - omega - k] + (flat + bytes(omega))[:omega] + bytes(counts)
    elif kind < 13:
        what = "bytes of z"
        zb = 32 * (g1bits + 1)
        for _ in range(rng.choice([1, 2, 4])):
            at = ctb + rng.randrange(zb * l)
            sig = sig[:at] + bytes([rng.choice([0, 0xff, rng.randrange(256)])]) + sig[at + 1:]
    elif kind < 14:
        what = "the message"
        msg = rng.choice([msg + b"\0", msg[:-1], v.flip(msg, 0) if msg else b"\1", msg[::-1] + b"x"])
    else:
        what = "the length"
        data = pk + sig + msg
        data = data[:rng.choice([0, 1, pkb - 1, pkb, pkb + sigb - 1, pkb + sigb - rng.randrange(1, 64), rng.randrange(len(data) + 1)])]
        pk, sig, msg = data[:pkb], data[pkb:pkb + sigb], data[pkb + sigb:]
    return what, pk, sig, msg


def run(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed)).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    code = pq.code_of(name)
    tally = {}
    for n in range(count):
        what, pk, sig, msg = case(name, rng, keys)
        want = v.both(name, pk, msg, sig)
        out, gas = pq.run(code, pk + sig + msg)
        assert out == (pq.ONE if want else pq.REFUSED), "%s, seed %r, case %d (%s): %s, expected %s" % (name, seed, n, what, out, want)
        key = (what, want)
        tally[key] = tally.get(key, 0) + 1
    return name, tally


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    workers = 10
    jobs = [(name, (seed, w), cases // workers) for name in v.SCHEMES for w in range(workers)]
    total = {}
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, tally in pool.map(run, jobs):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
    for name in v.SCHEMES:
        said = ", ".join("%s: %d%s" % (what, n, " accepted" if want else "") for (nm, what, want), n in sorted(total.items()) if nm == name)
        print("%s: %d cases, all answered as the references do (%s)" % (name, sum(n for (nm, _, _), n in total.items() if nm == name), said))
