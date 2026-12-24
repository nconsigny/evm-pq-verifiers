#!/usr/bin/env python3
"""src/mldsa/44/yul/MLDSA44J2.hex, 65 and 87 against src/mldsa/44/geas/MLDSA44J2.hex, 65 and 87, on inputs changed at random: the same answer on each.

    .venv/bin/python units/fuzz_yul_mldsa.py [cases for each set, 400] [seed, 1] [sets, 44,65,87]
    .venv/bin/python units/fuzz_yul_mldsa.py bits [sets]      every bit of the junctions, and bits of c~, changed alone
    .venv/bin/python units/fuzz_yul_mldsa.py forced [cases] [seed] [sets]    blocks of 24 bytes for SampleInBall

Each run is with the Yul kernels at the addresses for the Yul program, the geas ones for the other. The cases are those of
units/test_mldsa_j.py: a valid key, signature and message changed (bits of the key or the signature, hints, bytes of z, the
message, the length) with the junctions of what it has become, so that the answer is that of the test it changes and not
that of the junctions; junctions changed; fields of the key plus multiples of Q; lengths of the message around those of the
blocks. `forced` compiles the Yul with SQ_BYTES = 24, so that ballSlow runs, and compares with units/MLDSA*J2Forced.hex on
signatures of the scheme changed that way."""
import concurrent.futures, hashlib, os, random, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import kernels, mldsa, mldsa_fuzz, mldsa_junctions as mj, mldsa_k2pk, mldsa_kpk, mldsa_vectors as v, pq, yul
import test_mldsa_2 as t2, test_mldsa_j as tj
from mldsa import Q


def both(name, data, what, codes=None):
    ours, theirs = codes or (yul.code_of(name + "J2"), pq.code_of(name + "J2"))
    accounts = kernels.kernels(name + "J2")
    a = pq.run(ours, data, accounts=yul.with_yul_kernels(accounts))[0]
    b = pq.run(theirs, data, accounts=accounts)[0]
    assert a == b and a in (pq.ONE, pq.REFUSED), "%s, %s: Yul %s, geas %s" % (name, what, a, b)
    return a == pq.ONE


def edge_of_z(name, rng, sig):
    """A coefficient of z at the edge of its range, or past it."""
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    bits, beta = g1bits + 1, {"MLDSA44": 78, "MLDSA65": 196, "MLDSA87": 120}[name]
    z = int.from_bytes(sig[ctb:ctb + 32 * bits * l], "little")
    n = rng.choice([rng.randrange(256 * l), 256 * rng.randrange(l) + rng.randrange(248, 256)])
    f = rng.choice([beta, beta + 1, beta - 1, (1 << bits) - beta, (1 << bits) - beta - 1, (1 << bits) - beta + 1, 0, (1 << bits) - 1])
    z = z & ~(((1 << bits) - 1) << (bits * n)) | f << (bits * n)
    return sig[:ctb] + z.to_bytes(32 * bits * l, "little") + sig[ctb + 32 * bits * l:]


def fuzz(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed)).encode()).digest())
    pkb, sigb = mldsa.sizes(name)
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    expanded = {pk: mldsa_k2pk.expand(name, pk) for pk, sk in keys}
    ported = {pk: mldsa_kpk.expand(name, pk) for pk, sk in keys}
    tally, seen = {}, []

    def run(what, data, want=None):
        said = both(name, data, "seed %r, %s" % (seed, what))
        assert want is None or said == want, "%s, seed %r, %s: %s" % (name, seed, what, said)
        tally[(what, said)] = tally.get((what, said), 0) + 1

    def whole(xpk, sig, msg, given=None):
        return xpk + sig + (given if given is not None else mj.junctions(name, xpk, sig, msg) or bytes(mj.BYTES)) + msg

    for case in range(count):
        kind = rng.randrange(14)
        if kind < 5:
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) == pkb and len(sig) == sigb and pk in expanded:
                run(what, whole(expanded[pk], sig, msg), v.both(name, pk, msg, sig))
                continue
            kind = 9        # a key changed is done on the expanded key, and the lengths below
        pk, sk = keys[rng.randrange(2)]
        msg = rng.randbytes(rng.choice([0, 1, 32, 32, 68, 69, 70, 71, 204, 205, 206, 207, 341, 342, rng.randrange(700)]))
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        xpk = expanded[pk]
        given = mj.junctions(name, xpk, sig, msg)
        data = whole(xpk, sig, msg, given)
        if kind < 7:
            what, other = tj.junctions_changed(rng, given, seen)
            seen.append(given)
            run(what, whole(xpk, sig, msg, other), other == given)
        elif kind < 8:
            what, changed = t2.changed(name, rng, xpk, ported[pk])
            run("key: " + what, whole(changed, sig, msg))
        elif kind < 9:
            sig = edge_of_z(name, rng, sig)
            run("z at the edge of its range", whole(xpk, sig, msg))
        elif kind < 11:
            least = len(data) - len(msg)
            at = rng.choice([0, 1, 31, 32, len(xpk) - 1, len(xpk), len(xpk) + sigb - 1, len(xpk) + sigb, least - 1, rng.randrange(least), rng.randrange(least)])
            run("cut before the message", data[:at], False)
            if msg:
                run("the message cut", data[:rng.randrange(least, len(data))], False)
        elif kind < 12:
            other = bytearray(data)
            for _ in range(rng.choice([1, 1, 2, 8])):
                other[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            run("bits of the input, the junctions as they were", bytes(other))
            run("random bytes", rng.randbytes(rng.choice([len(data), rng.randrange(len(data) + 1000)])), False)
        else:
            run("valid, %s" % ("one block" if len(msg) < 70 else "several blocks"), data, True)
    return name, tally


def valid(name, rng):
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    msg = rng.randbytes(32)
    sig, xpk = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32)), mldsa_k2pk.expand(name, pk)
    return xpk + sig + mj.junctions(name, xpk, sig, msg) + msg, len(xpk), len(sig)


def bits(args):
    """Every bit of the junctions, those of c~, those of the lengths of the hints, one at a time."""
    name, worker, workers = args
    data, xb, sb = valid(name, random.Random("bits " + name))
    ours, accounts = yul.code_of(name + "J2"), yul.with_yul_kernels(kernels.kernels(name + "J2"))
    assert pq.run(ours, data, accounts=accounts)[0] == pq.ONE
    places = [(xb + sb + at, b) for at in range(mj.BYTES) for b in range(8)] + [(xb + at, b) for at in range(mldsa.PARAMS[name][6]) for b in range(8)]
    n = 0
    for at, b in places[worker::workers]:
        other = bytearray(data)
        other[at] ^= 1 << b
        assert pq.run(ours, bytes(other), accounts=accounts)[0] == pq.REFUSED, "%s: the bit %d of the byte %d is not found" % (name, b, at)
        n += 1
    return name, n


def forced(args):
    name, seed, count, code = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "forced")).encode()).digest())
    scheme, xb, sb = v.SCHEMES[name], mldsa_k2pk.size(name), mldsa.sizes(name)[1]
    codes = (code, pq.code_of("units/%sJ2Forced" % name))
    pk, sk = scheme._keygen_internal(rng.randbytes(32))
    xpk, standard = mldsa_k2pk.expand(name, pk), scheme.R.sample_in_ball
    accepted = refused = 0
    for n in range(count):
        msg = rng.randbytes(rng.choice([0, 32, 69, 70, 300]))
        scheme.R.sample_in_ball = lambda ct, t: scheme.R([x - Q if x > 1 else x for x in mj.ball(ct, t, 24)])
        try:
            sig = scheme._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        finally:
            scheme.R.sample_in_ball = standard
        data = xpk + sig + mj.junctions(name, xpk, sig, msg, block=24) + msg
        assert both(name, data, "blocks of 24 bytes, seed %r, case %d" % (seed, n), codes), name + ": a signature of the changed scheme is refused"
        accepted += 1
        for _ in range(3):
            other = bytearray(data)
            other[rng.choice([xb + rng.randrange(sb), xb + sb + rng.randrange(mj.BYTES), rng.randrange(xb, len(data))])] ^= 1 << rng.randrange(8)
            refused += not both(name, bytes(other), "blocks of 24 bytes, seed %r, case %d, changed" % (seed, n), codes)
    return name, accepted, refused


def forced_code(name):
    text, settings = yul.source(name + "J2")
    text, n = re.subn(r"(function SQ_BYTES\(\) -> v \{ v := )136", r"\g<1>24", text)
    assert n == 1
    return yul.compile_(text, settings)


if __name__ == "__main__":
    argv = sys.argv[1:]
    mode = argv.pop(0) if argv and argv[0] in ("bits", "forced") else ""
    sets = lambda at: ["MLDSA" + s for s in (argv[at] if len(argv) > at else "44,65,87").split(",")]
    with concurrent.futures.ProcessPoolExecutor(max_workers=8) as pool:
        if mode == "bits":
            done = {}
            for name, n in pool.map(bits, [(name, w, 8) for name in sets(0) for w in range(8)]):
                done[name] = done.get(name, 0) + n
            for name, n in done.items():
                print("%sJ2: %d bits of the junctions and of c~, each changed alone: all found" % (name, n))
        elif mode == "forced":
            count, seed = int(argv[0]) if argv else 8, int(argv[1]) if len(argv) > 1 else 1
            done = {}
            for name, a, r in pool.map(forced, [(name, (seed, w), max(1, count // 4), forced_code(name)) for name in sets(2) for w in range(4)]):
                done[name] = tuple(x + y for x, y in zip(done.get(name, (0, 0)), (a, r)))
            for name, (a, r) in done.items():
                print("%sJ2 with blocks of 24 bytes (ballSlow): %d signatures accepted, %d changed inputs refused, as units/%sJ2Forced does" % (name, a, r, name))
        else:
            count, seed = int(argv[0]) if argv else 400, int(argv[1]) if len(argv) > 1 else 1
            total = {}
            for name, tally in pool.map(fuzz, [(name, (seed, w), (count + 7) // 8) for name in sets(2) for w in range(8)]):
                for key, n in tally.items():
                    total.setdefault(name, {})[key] = total.setdefault(name, {}).get(key, 0) + n
            for name, mine in total.items():
                print("%sJ2: %d inputs, the same answer as the geas on each (%d accepted)" % (name, sum(mine.values()), sum(n for (w, s), n in mine.items() if s)))
                print("    " + "; ".join("%s: %d%s" % (w, n, " accepted" if s else "") for (w, s), n in sorted(mine.items())))
