"""src/p521/geas/P521H.eas, the hinted verifier of ECDSA P-521, and its parts, against ref/p521h.py and ref/p521.py.

    python3 units/test_p521h.py [inputs of the fuzz] [seed]

  a  every vector of vectors/P521.json that has a key, a signature and a digest, with the hints that ref/p521h.py's
     `hints` makes for it (every slope given, and a few tails): the program answers what ref/p521.py's `verify`
     says of the signature;
  b  a fuzz against ref/p521h.py's `run`: random keys, digests and signatures, a random tail, another short pair
     (v1, v2) when it fits, signatures made for the rare cases of the sum (two points of the same x), and then the
     input changed (a bit of the hints, of a slope, of the signature; the input cut or made longer; slopes
     exchanged, taken away, added, replaced by the same number plus p; the tail, the flags, y): on every input,
     valid or not, the program's answer must be `run`'s;
  c  the routines of src/p521/geas/lib/P521HField.eas alone (units/P521HField.eas), on points and on elements whose limbs are
     at the bounds that the routines are written for, with slopes that are the largest numbers of 66 bytes for
     their value modulo p and slopes of 66 bytes 0xff; slopes that are wrong by what makes the number tested 1, -1,
     a power of two or one limb, each of which must be refused; the points of the same x, found by the exact test
     behind the test of the limbs 0, with elements written in two ways; the loads of the tables; and the routines
     Double and AddMixed of src/p521/geas/lib/P521Field.eas on a y that is an opposite taken limb by limb;
  d  the recoding alone (units/P521HRecode.eas) against ref/p521h.py's `wnaf`, on random and extreme scalars;
  e  the table of the multiples of 2^261 G, computed again, and the constants of the program;
  f  the two equalities of integers alone (units/P521HEqual.eas): they hold for the numbers that `hints` makes, and
     do not when one number is changed by any power of two, s being a power of two so that the difference is one
     bit of one limb, or of the last carry;
  g  the limits of gas: with less gas than a run takes, the call fails and gives no answer;
  h  programs written without one of the tests that soundness needs (tools/p521h_gen.py, MUTANT), each of which
     must fail one of the tests above: the test is then one that fails if the program is wrong there.
"""

import collections
import hashlib
import json
import multiprocessing
import os
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import layout
import p521 as c
import p521h as h

P, N, G = c.P, c.N, c.G
M, M4, B = 2**105 - 1, 2**101 - 1, 2**105
CARRIED = [M, M + 2**51, M, M, M4]          # the bounds of the limbs of a carried element, inclusive
LOOSE = [2 * M, 2 * M, 2 * M, 2 * M, 2 * M4]    # and of a y that may be 2 p - y, limb by limb
NAMES = "RX RY RZ RU1 RS1 RZF RX2 RY2 RZ2 RZZ2 RZZZ2 T0 T1 T2 T3 T4 T5 T6 RD RR OPA OPB RES".split()
BASE = 0xc40
IMAGE = len(NAMES) * 160 + 320 * 32         # the memory that units/P521HField.eas is given: the elements, the tables
SLOPES = 96 + IMAGE                         # where its slopes are in its input
ADOUBLE, APLUS, AADD, ADOUBLEADD, LOADG0, LOADG1, LOADQ, DOUBLE, ADDMIXED, MULTIPLY, ISZERO = range(11)
CODES = {}                                  # the codes that the tests run: those of the repository, or a mutant's


def code(name):
    return CODES.get(name) or pq.code_of(name)


# ---------------------------------------------------------------------------------------------------------------
# a: the vectors of P521

def with_hints(v, tail):
    """The input for a vector of vectors/P521.json, and what `verify` says of it."""
    pk, sig, digest = bytes.fromhex(v["pk"]), bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])
    if len(pk) != 132 or len(sig) != 132 or len(digest) != 64:
        return None
    q = (int.from_bytes(pk[:66], "big"), int.from_bytes(pk[66:], "big"))
    r, s, e = int.from_bytes(sig[:66], "big"), int.from_bytes(sig[66:], "big"), int.from_bytes(digest, "big")
    hints = h.hints(q, r, s, e, tail=tail) if q[0] < P and q[1] < P else bytes(h.FIXED)
    return pk + sig + digest + hints, c.verify(q, r, s, e)


def vector_case(job):
    index, tail = job
    v = json.load(open(os.path.join(ROOT, "vectors", "P521.json")))[index]
    made = with_hints(v, tail)
    if made is None:
        return None
    data, want = made
    out, gas = pq.run(code("P521H"), data)
    return v["name"], tail, want, out == (pq.ONE if want else pq.REFUSED), h.run(data) == want, gas


def test_vectors(pool):
    listed = json.load(open(os.path.join(ROOT, "vectors", "P521.json")))
    jobs = [(i, tail) for i, v in enumerate(listed) if "pk" in v for tail in [0] + ([1, 77, 262, 65535] if i % 4 == 0 else [(37 * i) % 300])]
    results = [r for r in pool.map(vector_case, jobs, chunksize=8) if r]
    bad = [(name, tail) for name, tail, want, ok, ref, gas in results if not ok or not ref]
    assert not bad, bad[:5]
    valid = [gas for name, tail, want, ok, ref, gas in results if want and tail == 0]
    return "%d inputs for the %d vectors of P521 that have a key, a signature and a digest: every answer is `verify`'s (%d valid with every slope given, gas %d to %d)" % (
        len(results), len(set(name for name, *rest in results)), len(valid), min(valid), max(valid))


# ---------------------------------------------------------------------------------------------------------------
# b: the fuzz

SMALL = 1 << 12
MULTIPLES = []


def multiples():
    if not MULTIPLES:
        MULTIPLES.extend([c.O, G])
        while len(MULTIPLES) < SMALL:
            MULTIPLES.append(c.add(MULTIPLES[-1], G))
    return MULTIPLES


def small_signature(rng):
    """A signature with small g, v1, v2 as hints, for which the sum meets points of the same x (as
    ref/p521h_vectors.py makes them): (q, r, s, digest, the arguments of `hints`), or None."""
    k = rng.choice([rng.randrange(1, 40), rng.randrange(1, 1 << 9), rng.randrange(1, SMALL)])
    v1 = rng.choice([1, -1, 2, 3, -3, 5, 7, -7, 15, 17, 31, 33, -33, rng.randrange(1, 1 << 10), -rng.randrange(1, 1 << 10)])
    v2 = rng.choice([1, 1, 2, 3, 5, 7, 15, 16, 17, 31, 33, rng.randrange(1, 1 << 10)])
    d = rng.choice([1, 2, 3, 5, 7, -1, -2, -3, 4, 6, 9, 15, 17, 31, 33, -31, 127, 129, -127])
    g = k * v2 - v1 * d
    if g < 0:
        return None
    r = multiples()[k][0] % N
    e = g * r * pow(v1, -1, N) % N
    s = v2 * r * pow(v1, -1, N) % N
    if e >> 512 or not r or not s:
        return None
    q = multiples()[d] if d > 0 else c.neg(multiples()[-d])
    return q, r, s, e.to_bytes(64, "big"), dict(pair=(v1, v2), g_plus=g - (v2 * e * pow(s, -1, N) % N))


def changed(data, rng):
    """The input `data`, which has hints, changed in one of the ways of the fuzz: (what was done, the bytes)."""
    slopes = (len(data) - h.HEAD - h.FIXED) // 66
    at = lambda i: h.HEAD + h.FIXED + 66 * i
    number = lambda where, size: int.from_bytes(data[where:where + size], "big")
    put = lambda where, size, v: data[:where] + (v % (1 << (8 * size))).to_bytes(size, "big") + data[where + size:]
    flip = lambda where: data[:where] + bytes([data[where] ^ (1 << rng.randrange(8))]) + data[where + 1:]
    kind = rng.randrange(20)
    if kind == 0:
        return "a bit of the hints", flip(rng.randrange(h.HEAD, h.HEAD + h.FIXED))
    if kind == 1 and slopes:
        return "a bit of a slope", flip(rng.randrange(at(0), len(data)))
    if kind == 2:
        return "a bit of the signature", flip(rng.randrange(h.HEAD))
    if kind == 3:
        return "cut", data[:rng.choice([rng.randrange(len(data)), len(data) - 1, len(data) - 66, h.HEAD + h.FIXED, h.HEAD + h.FIXED - 1, h.HEAD])]
    if kind == 4:
        return "longer", data + rng.choice([b"\0", rng.randbytes(rng.randrange(1, 200)), data[-66:], bytes(66)])
    if kind == 5 and slopes > 1:
        i, j = rng.randrange(slopes), rng.randrange(slopes)
        i, j = min(i, j), max(i, j)
        if rng.random() < 0.5:
            j = min(i + 1, slopes - 1)
        return "two slopes exchanged", data[:at(i)] + data[at(j):at(j + 1)] + data[at(i + 1):at(j)] + data[at(i):at(i + 1)] + data[at(j + 1):] if i < j else data
    if kind == 6 and slopes:
        i = rng.randrange(slopes)
        v = number(at(i), 66)
        return "a slope plus p", put(at(i), 66, v + P * rng.randrange(1, max(2, ((1 << 528) - 1 - v) // P + 1))) if v + P < 1 << 528 else data
    if kind == 7 and slopes:
        return "every slope the largest of its value", data[:at(0)] + b"".join(
            (number(at(i), 66) + P * (((1 << 528) - 1 - number(at(i), 66)) // P)).to_bytes(66, "big") for i in range(slopes))
    if kind == 8:
        return "another tail", put(h.HEAD + 1, 2, rng.choice([0, 1, 2, number(h.HEAD + 1, 2) + 1, number(h.HEAD + 1, 2) - 1, rng.randrange(300), 65535]))
    if kind == 9:
        return "other flags", put(h.HEAD, 1, rng.choice([data[h.HEAD] ^ (1 << rng.randrange(8)), rng.randrange(256), data[h.HEAD] | 16]))
    if kind == 10:
        y = number(h.HEAD + 3, 66)
        return "another y", put(h.HEAD + 3, 66, rng.choice([y + P if y + P < 1 << 528 else y, y + P * (((1 << 528) - 1 - y) // P), P - y, (1 << 528) - 1, 0, y + 1]))
    if kind == 11 and slopes:
        i = rng.randrange(slopes)
        return "a slope of 0 or of 0xff", put(at(i), 66, rng.choice([0, (1 << 528) - 1, P, P - 1, 1]))
    if kind == 12 and slopes:
        i = rng.randrange(slopes)
        return "a slope taken away or twice", rng.choice([data[:at(i)] + data[at(i + 1):], data[:at(i)] + data[at(i):at(i + 1)] + data[at(i):]])
    if kind == 13:
        where, size = rng.choice([(h.HEAD + 69, 66), (h.HEAD + 135, 33), (h.HEAD + 168, 33), (h.HEAD + 201, 33), (h.HEAD + 234, 66)])
        v = number(where, size)
        return "a scalar or a quotient changed", put(where, size, rng.choice([v + 1, v - 1, v ^ (1 << rng.randrange(8 * size)), 0, v + N, 2 * v, (1 << (8 * size)) - 1]))
    if kind == 14:
        return "r, s or the key changed", put(rng.choice([0, 66, 132, 198]), 66, rng.choice([0, N, P, N - 1, rng.getrandbits(528), rng.getrandbits(521)]))
    if kind == 15:
        return "no hints, or random ones", data[:h.HEAD] + rng.choice([b"", bytes(h.FIXED), rng.randbytes(h.FIXED), rng.randbytes(h.FIXED + 66 * rng.randrange(40))])
    if kind == 16:                                      # a number that is zero, with the flag that says it is below zero
        where, size, bit = rng.choice([(h.HEAD + 135, 33, h.F_V1), (h.HEAD + 201, 33, h.F_K1), (h.HEAD + 234, 66, h.F_K2)])
        zeroed = put(where, size, 0)
        return "v1, k1 or k2 zero, and its flag", zeroed[:h.HEAD] + bytes([zeroed[h.HEAD] | bit]) + zeroed[h.HEAD + 1:]
    return "as made", data


RARE = []


def rare():
    """The inputs of vectors/P521H.json that were searched for the rare cases of the sum (a point added to itself,
    2 A + T for T of the x of A, ..), each with the tails that the file has for it."""
    if not RARE:
        RARE.extend(bytes.fromhex(v["input"]) for v in json.load(open(os.path.join(ROOT, "vectors", "P521H.json"))) if v["valid"] and "R = " in v["name"])
    return RARE


def fuzz_case(seed):
    rng = random.Random(seed)
    made = small_signature(rng) if seed % 5 == 4 else None
    if seed % 5 == 3:
        data, kind = rng.choice(rare()), "of the vectors made for the rare cases"
    else:
        if made:
            q, r, s, digest, how = made
            kind = "made for the cases"
        else:
            d = rng.randrange(1, N)
            q = c.mul(d, G)
            digest = hashlib.sha512(b"p521h fuzz %d" % seed).digest()
            r, s = c.sign(d, int.from_bytes(digest, "big"), rng.randrange(1, N))
            how, kind = {"pick": rng.choice([-1, 0, 0, 1])}, "random"
        how["tail"] = rng.choice([0, 0, 0, 65535, rng.randrange(301), rng.randrange(301), rng.randrange(8)])
        e = int.from_bytes(digest, "big")
        try:
            data = h.base(q, r, s, digest) + h.hints(q, r, s, e, **how)
        except OverflowError:                       # the other pair does not fit 33 bytes
            how.pop("pick", None)
            data = h.base(q, r, s, digest) + h.hints(q, r, s, e, **how)
    out = []
    for n in range(4):
        what, given = ("as made", data) if n == 0 else changed(data, rng)
        count = h.Count()
        want = h.run(given, count)
        got, gas = pq.run(code("P521H"), given)
        out.append((seed, kind, what, want, got == (pq.ONE if want else pq.REFUSED), sorted(k for k in count.n if "same" in k or k in ("opposite", "first"))))
    return out


def test_fuzz(pool, cases, seed):
    inputs, seen, cases_seen, bad, valid = 0, collections.Counter(), collections.Counter(), [], 0
    for results in pool.imap_unordered(fuzz_case, range(seed * 10**6, seed * 10**6 + (cases + 3) // 4), chunksize=4):
        for s, kind, what, want, ok, events in results:
            inputs += 1
            valid += want
            seen[(what, want)] += 1
            cases_seen.update(events if want else ())
            if not ok:
                bad.append((s, what))
    assert not bad, bad[:10]
    assert inputs >= 2000 or cases < 2000
    lines = ["%d inputs, %d of them answered 1 by `run`: the program's answer is `run`'s on every one" % (inputs, valid)]
    for what in sorted(set(w for w, v in seen)):
        lines.append("    %-40s %5d valid, %5d not" % (what, seen[(what, True)], seen[(what, False)]))
    lines.append("    cases of the sum met by the valid ones: " + ", ".join("%s %d" % kv for kv in sorted(cases_seen.items())))
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------------------------
# c: the routines alone

def limbs(v):
    """The limbs of v < 2^521, each below 2^105 and the last below 2^101."""
    return [(v >> (105 * i)) & M for i in range(4)] + [v >> 420]


def value(l):
    return sum(x << (105 * i) for i, x in enumerate(l))


def routine(which, regs, slopes=(), inf=0, u=0, tables=b""):
    """units/P521HField.eas on a routine: the elements that are given, the slopes (integers of 66 bytes). Returns
    "refused", or the elements, the word that IsZero answers, INF and the place where the slopes stopped; and the gas."""
    image = bytearray(IMAGE)
    for name, l in regs.items():
        at = NAMES.index(name) * 160
        for i, x in enumerate(l):
            image[at + 32 * i:at + 32 * i + 32] = x.to_bytes(32, "big")
    image[len(NAMES) * 160:len(NAMES) * 160 + len(tables)] = tables
    data = which.to_bytes(32, "big") + inf.to_bytes(32, "big") + u.to_bytes(32, "big") + bytes(image) + b"".join(s.to_bytes(66, "big") for s in slopes)
    out, gas = pq.run(code("units/P521HField"), data)
    assert out is not None, "the unit fails"
    out = bytes.fromhex(out[2:])
    if len(out) == 1:
        return "refused", gas
    got = {name: [int.from_bytes(out[BASE + 160 * k + 32 * i:BASE + 160 * k + 32 * i + 32], "big") for i in range(5)] for k, name in enumerate(NAMES)}
    got["zero"], got["inf"], got["read"] = int.from_bytes(out[:32], "big"), int.from_bytes(out[32:64], "big"), (int.from_bytes(out[64:96], "big") - SLOPES) // 66
    return got, gas


def carried(l):
    return all(0 <= x <= b for x, b in zip(l, CARRIED))


def result(got):
    """The point that a routine left, which must be carried."""
    assert got != "refused", "a slope that passes is refused"
    assert carried(got["RX"]) and carried(got["RY"]), "limbs that are not carried"
    return value(got["RX"]) % P, value(got["RY"]) % P


def largest(l):
    """The largest integer of 66 bytes that is l modulo p."""
    l %= P
    return l + P * (((1 << 528) - 1 - l) // P)


def shapes(bound, rng):
    """Elements at the bounds of their limbs: all of them, each alone, each one less; and random ones."""
    yield list(bound)
    for i in range(5):
        l = [rng.randrange(b + 1) for b in bound]
        l[i] = bound[i]
        yield l
        l = list(bound)
        l[i] -= rng.randrange(1, 1 << 20)
        yield l
    yield [rng.randrange(b + 1) for b in bound]
    yield [0, 0, 0, 0, 0]
    yield [1, 0, 0, 0, 0]


def div(a, b):
    return a * pow(b, -1, P) % P


def double_of(x, y, l):
    x3 = (l * l - 2 * x) % P
    return x3, (l * (x - x3) - y) % P


def sum_of(x, y, xt, l):
    x3 = (l * l - x - xt) % P
    return x3, (l * (x - x3) - y) % P


def errors(rng):
    """What a wrong slope makes the number tested, in place of zero: 1, -1, a bit, a limb, all the limbs but one."""
    out = [1, P - 1, 2, P - 2, 1 << 520, (1 << 521) - 2]
    for k in range(5):
        out += [B**k % P, (P - B**k) % P, (M * B**k) % P, ((1 << 104) * B**k) % P, (B**k * rng.randrange(1, M)) % P, (P - B**k * rng.randrange(1, M)) % P]
        out.append((P - 1 - M * B**k) % P)                  # every limb as p has it, but one that is zero
    out += [1 << rng.randrange(521) for _ in range(12)]
    return [e for e in out if e % P]


def test_double(cases, rng):
    """ADouble: points; elements at their bounds with the slope that passes, which is not that of a point; wrong
    slopes."""
    gases, refused, count = set(), 0, 0
    for t in range(cases):                                  # points of the curve
        a = c.mul(rng.randrange(1, N), G)
        stream = h.Stream()
        want = h.double(a, stream, h.Count())
        l = int.from_bytes(stream.data, "big")
        for slope in (l, l + P if t % 2 else largest(l)):
            got, gas = routine(ADOUBLE, {"RX": limbs(a[0]), "RY": limbs(a[1])}, [slope])
            assert result(got) == want and got["read"] == 1 and got["inf"] == 0, ("double", t)
            gases.add(gas)
        count += 2
    for xs in shapes(CARRIED, rng):                         # at the bounds
        for ys in shapes(LOOSE, rng):
            x, y = value(xs) % P, value(ys) % P
            if not y:
                got, gas = routine(ADOUBLE, {"RX": xs, "RY": ys}, [rng.getrandbits(528)])
                assert got == "refused" or (3 * x * x - 3) % P == 0
                continue
            l = div(3 * x * x - 3, 2 * y)
            for slope in (largest(l), l):
                got, gas = routine(ADOUBLE, {"RX": xs, "RY": ys}, [slope])
                assert result(got) == double_of(x, y, l) and got["read"] == 1, ("double at the bounds", xs, ys)
                count += 1
    xs, ys = [rng.randrange(b + 1) for b in CARRIED], [rng.randrange(b + 1) for b in LOOSE]
    x, y = value(xs) % P, value(ys) % P
    for xs2 in shapes(CARRIED, rng):                        # a slope of 66 bytes 0xff, which is 127: the y that it is the slope of
        x2 = value(xs2) % P
        y2 = div(3 * x2 * x2 - 3, 254)
        if y2:
            got, gas = routine(ADOUBLE, {"RX": xs2, "RY": limbs(y2)}, [(1 << 528) - 1])
            assert result(got) == double_of(x2, y2, 127), "a slope of 0xff"
            count += 1
    l = div(3 * x * x - 3, 2 * y)
    for e in errors(rng):                                   # 3 x^2 - 3 - 2 l y is e, not zero
        wrong = (l - div(e, 2 * y)) % P
        for slope in (wrong, largest(wrong)):
            got, gas = routine(ADOUBLE, {"RX": xs, "RY": ys}, [slope])
            assert got == "refused", ("a wrong slope of a doubling passes", hex(e))
            refused += 1
    return "ADouble: %d doublings, on points and at the bounds of the limbs; %d wrong slopes refused; gas of the unit %s" % (count, refused, sorted(gases))


def chord_of(x, y, xt, yt):
    return div(yt - y, xt - x)


def test_add(cases, rng):
    """AAdd and APlus: points, elements at their bounds, wrong slopes."""
    gases, refused, count = set(), 0, 0
    for t in range(cases):
        a, b = c.mul(rng.randrange(1, N), G), c.mul(rng.randrange(1, N), G)
        stream = h.Stream()
        want = h.plus(a, b, stream, h.Count())
        l = int.from_bytes(stream.data, "big")
        regs = {"RX": limbs(a[0]), "RY": limbs(a[1]), "RX2": limbs(b[0]), "RY2": limbs(b[1])}
        for which in (APLUS, AADD):
            got, gas = routine(which, regs, [largest(l) if t % 2 else l])
            assert result(got) == want and got["read"] == 1 and got["inf"] == 0, ("add", t)
            gases.add(gas)
            count += 1
        got, gas = routine(APLUS, regs, [l], inf=1)         # from the point at infinity: the other point, and no slope read
        assert result(got) == b and got["read"] == 0 and got["inf"] == 0
    shape_x, shape_y = list(shapes(CARRIED, rng)), list(shapes(LOOSE, rng))
    for n in range(len(shape_x) * 6):
        xs, xts = shape_x[n % len(shape_x)], shape_x[(n * 7 + 3) % len(shape_x)]
        ys, yts = shape_y[(n * 5 + 1) % len(shape_y)], shape_y[(n * 11 + 2) % len(shape_y)]
        x, y, xt, yt = (value(v) % P for v in (xs, ys, xts, yts))
        if (xt - x) % P == 0:
            continue
        l = chord_of(x, y, xt, yt)
        got, gas = routine(AADD, {"RX": xs, "RY": ys, "RX2": xts, "RY2": yts}, [largest(l)])
        assert result(got) == sum_of(x, y, xt, l) and got["read"] == 1, ("add at the bounds", n)
        count += 1
        yt2 = (y + 127 * (xt - x)) % P                      # the other point for which the slope is 127: 66 bytes 0xff
        got, gas = routine(AADD, {"RX": xs, "RY": ys, "RX2": xts, "RY2": limbs(yt2)}, [(1 << 528) - 1])
        assert result(got) == sum_of(x, y, xt, 127), "a slope of 0xff"
        count += 1
    xs, ys, xts, yts = ([rng.randrange(b + 1) for b in bound] for bound in (CARRIED, LOOSE, CARRIED, LOOSE))
    x, y, xt, yt = (value(v) % P for v in (xs, ys, xts, yts))
    l = chord_of(x, y, xt, yt)
    for e in errors(rng):                                   # l (xT - x) - (yT - y) is e
        wrong = (l + div(e, xt - x)) % P
        for which in (AADD, APLUS):
            got, gas = routine(which, {"RX": xs, "RY": ys, "RX2": xts, "RY2": yts}, [largest(wrong)])
            assert got == "refused", ("a wrong slope of an addition passes", hex(e))
            refused += 1
    return "AAdd, APlus: %d additions, on points and at the bounds of the limbs; %d wrong slopes refused; gas of the unit %s" % (count, refused, sorted(gases))


def da_slopes(x, y, xt, yt):
    """The two slopes of 2 A + T for elements that need not be points, and the result."""
    l1 = chord_of(x, y, xt, yt)
    x1 = (l1 * l1 - x - xt) % P
    d2 = (x - x1) % P
    if not d2:
        return None
    l2 = (div(2 * y, d2) - l1) % P
    x3 = (l2 * l2 - x - x1) % P
    return l1, l2, d2, (x3, (l2 * (x - x3) - y) % P)


def test_double_add(cases, rng):
    gases, refused, count = set(), 0, 0
    for t in range(cases):
        a, b = c.mul(rng.randrange(1, N), G), c.mul(rng.randrange(1, N), G)
        stream, seen = h.Stream(), h.Count()
        want = h.double_add(a, b, stream, seen)
        assert seen.n == {"double and add": 1}
        l1, l2 = (int.from_bytes(stream.data[i:i + 66], "big") for i in (0, 66))
        got, gas = routine(ADOUBLEADD, {"RX": limbs(a[0]), "RY": limbs(a[1]), "RX2": limbs(b[0]), "RY2": limbs(b[1])}, [largest(l1), l2] if t % 2 else [l1, largest(l2)])
        assert result(got) == want and got["read"] == 2 and got["inf"] == 0, ("double and add", t)
        gases.add(gas)
        count += 1
    shape_x, shape_y = list(shapes(CARRIED, rng)), list(shapes(LOOSE, rng))
    for n in range(len(shape_x) * 6):
        xs, xts = shape_x[n % len(shape_x)], shape_x[(n * 7 + 3) % len(shape_x)]
        ys, yts = shape_y[(n * 5 + 1) % len(shape_y)], shape_y[(n * 11 + 2) % len(shape_y)]
        x, y, xt, yt = (value(v) % P for v in (xs, ys, xts, yts))
        made = (xt - x) % P and da_slopes(x, y, xt, yt)
        if not made:
            continue
        l1, l2, d2, want = made
        got, gas = routine(ADOUBLEADD, {"RX": xs, "RY": ys, "RX2": xts, "RY2": yts}, [largest(l1), largest(l2)])
        assert result(got) == want and got["read"] == 2, ("double and add at the bounds", n)
        assert value(got["T0"]) % P == d2 and carried(got["T0"])
        count += 1
        # both slopes 66 bytes 0xff, which is 127: xT, yT and y for which they are the slopes
        l = 127
        x1 = (l * l - x - xt) % P
        if (x - x1) % P:
            y2 = div((l + l) * (x - x1), 2)
            yt2 = (y2 + l * (xt - x)) % P
            got, gas = routine(ADOUBLEADD, {"RX": xs, "RY": limbs(y2), "RX2": xts, "RY2": limbs(yt2)}, [(1 << 528) - 1, (1 << 528) - 1])
            assert result(got) == da_slopes(x, y2, xt, yt2)[3], "slopes of 0xff"
            count += 1
    xs, ys, xts, yts = ([rng.randrange(b + 1) for b in bound] for bound in (CARRIED, LOOSE, CARRIED, LOOSE))
    x, y, xt, yt = (value(v) % P for v in (xs, ys, xts, yts))
    l1, l2, d2, want = da_slopes(x, y, xt, yt)
    regs = {"RX": xs, "RY": ys, "RX2": xts, "RY2": yts}
    for e in errors(rng):
        wrong = (l1 + div(e, xt - x)) % P                   # l1 (xT - x) - (yT - y) is e: whatever the second slope is
        for second in (l2, rng.getrandbits(528)):
            got, gas = routine(ADOUBLEADD, regs, [largest(wrong), second])
            assert got == "refused", ("a wrong first slope passes", hex(e))
            refused += 1
        wrong = (l2 + div(e, d2)) % P                       # (l1 + l2) d2 - 2 y is e
        got, gas = routine(ADOUBLEADD, regs, [l1, largest(wrong)])
        assert got == "refused", ("a wrong second slope passes", hex(e))
        refused += 1
    got, gas = routine(ADOUBLEADD, regs, [l2, l1])          # the slopes in the other order
    assert got == "refused"
    return "ADoubleAdd: %d on points and at the bounds of the limbs; %d wrong slopes refused; gas of the unit %s" % (count, refused, sorted(gases))


def on_curve_x(rng, limb0=None, limb1=None):
    """A point of the curve whose x has the limb 0, or the limb 1, that is asked."""
    while True:
        l = limbs(rng.randrange(P))
        if limb0 is not None:
            l[0] = limb0
        if limb1 is not None:
            l[1] = limb1
        x = value(l)
        y = pow(x**3 - 3 * x + c.B, (P + 1) // 4, P)
        if x < P and (y * y - (x**3 - 3 * x + c.B)) % P == 0:
            return x, y


def other_way(l):
    """The same element, written in another way, carried: p added (its value is below 2^156), or 2^105 moved from
    the limb 2 to the limb 1 (its limb 1 is below 2^51 and its limb 2 is not zero)."""
    if value(l) < 1 << 156 and value(l) % B == 0:
        return [M, M + l[1], M, M, M4]
    assert l[1] < 1 << 51 and l[2] > 0
    return [l[0], l[1] + B, l[2] - 1, l[3], l[4]]


def test_same_x(rng):
    """The points of the same x: found before a slope is read, by the exact test, whatever way the x are written."""
    count = 0
    slopes_of = lambda f, *args: (lambda s: (f(*args, s, h.Count()), [int.from_bytes(s.data[i:i + 66], "big") for i in range(0, len(s.data), 66)]))(h.Stream())
    points = [c.mul(rng.randrange(1, N), G) for _ in range(3)] + [on_curve_x(rng, limb1=rng.randrange(1 << 51)) for _ in range(3)]
    k = next(k for k in range(1, 1000) if (lambda x: pow(x**3 - 3 * x + c.B, (P - 1) // 2, P) == 1)(k * B))
    points.append((k * B, pow((k * B)**3 - 3 * k * B + c.B, (P + 1) // 4, P)))        # x is k 2^105: p can be added to its limbs
    for a in points:
        ways = [limbs(a[0])]
        if a[0] % B == 0 or (limbs(a[0])[1] < 1 << 51 and limbs(a[0])[2] > 0):
            ways.append(other_way(limbs(a[0])))
        for xa in ways:
            for xb in ways:
                for ya, yb in ((limbs(a[1]), limbs(a[1])), (limbs(a[1]), [m - v for m, v in zip(LOOSE, limbs(P - a[1]))])):
                    A = {"RX": xa, "RY": ya}
                    # APlus: the same point is doubled, with the slope of a doubling
                    want, slopes = slopes_of(h.plus, a, a)
                    got, gas = routine(APLUS, {**A, "RX2": xb, "RY2": yb}, slopes)
                    assert result(got) == want == c.add(a, a) and got["read"] == 1 and got["inf"] == 0
                    got, gas = routine(APLUS, {**A, "RX2": xb, "RY2": yb}, [slopes[0] ^ (1 << rng.randrange(521))])
                    assert got == "refused", "any slope passes for a point added to itself"
                    got, gas = routine(APLUS, {**A, "RX2": xb, "RY2": yb}, [rng.getrandbits(521)])
                    assert got == "refused", "any slope passes for a point added to itself"
                    # APlus: opposite points make the point at infinity, and no slope is read
                    opposite = [m - v for m, v in zip(LOOSE, yb)] if yb != limbs(a[1]) else limbs(P - a[1])
                    got, gas = routine(APLUS, {**A, "RX2": xb, "RY2": opposite}, [rng.getrandbits(521)])
                    assert got != "refused" and got["inf"] == 1 and got["read"] == 0
                    # ADoubleAdd: A doubled, then T added, with the slopes of that (T = A: 3 A; T = -A: A)
                    want, slopes = slopes_of(h.double_add, a, a)
                    got, gas = routine(ADOUBLEADD, {**A, "RX2": xb, "RY2": yb}, slopes)
                    assert result(got) == want == c.mul(3, a) and got["read"] == 2 and got["inf"] == 0
                    got, gas = routine(ADOUBLEADD, {**A, "RX2": xb, "RY2": yb}, [rng.getrandbits(521), slopes[1]])
                    assert got == "refused", "a first slope that is not tested"
                    want, slopes = slopes_of(h.double_add, a, c.neg(a))
                    got, gas = routine(ADOUBLEADD, {**A, "RX2": xb, "RY2": opposite}, slopes)
                    assert result(got) == want == a and got["read"] == 2
                    count += 7
    for t in range(6):                                      # 2 A + T with T = -2 A: A + T and A have the same x, the slope l1 was read
        a = c.mul(rng.randrange(1, N), G)
        b = c.neg(c.add(a, a))
        stream, seen = h.Stream(), h.Count()
        want = h.double_add(a, b, stream, seen)
        assert want is c.O and "a + t and a of the same x" in seen.n and len(stream.data) == 132
        slopes = [int.from_bytes(stream.data[i:i + 66], "big") for i in (0, 66)]
        regs = {"RX": limbs(a[0]), "RY": limbs(a[1]), "RX2": limbs(b[0]), "RY2": limbs(b[1])}
        got, gas = routine(ADOUBLEADD, regs, slopes)
        assert got != "refused" and got["inf"] == 1 and got["read"] == 2
        got, gas = routine(ADOUBLEADD, regs, [slopes[0], slopes[1] ^ 2])
        assert got == "refused"
        got, gas = routine(ADOUBLEADD, regs, [slopes[0] ^ 2, slopes[1]])
        assert got == "refused"
        count += 3
    for t in range(12):                                     # limbs 0 that are near, of x that differ: the exact test says so
        a = c.mul(rng.randrange(1, N), G)
        b = on_curve_x(rng, limb0=(limbs(a[0])[0] + (t % 3) - 1) % B)
        if a[0] == b[0]:
            continue
        for f, which, read in ((h.plus, APLUS, 1), (h.double_add, ADOUBLEADD, 2)):
            want, slopes = slopes_of(f, a, b)
            got, gas = routine(which, {"RX": limbs(a[0]), "RY": limbs(a[1]), "RX2": limbs(b[0]), "RY2": limbs(b[1])}, slopes)
            assert result(got) == want and got["read"] == read
            count += 1
    for t in range(12):                                     # d2 whose limb 0 is 0 or M and that is not zero: elements that are no points
        xs, ys = [rng.randrange(b + 1) for b in CARRIED], [rng.randrange(b + 1) for b in LOOSE]
        x, y = value(xs) % P, value(ys) % P
        l1 = rng.randrange(P)
        d2 = value([(0, M)[t % 2]] + limbs(rng.randrange(P))[1:]) % P
        xt = (d2 + l1 * l1 - 2 * x) % P
        yt = (y + l1 * (xt - x)) % P
        made = da_slopes(x, y, xt, yt)
        assert made[0] == l1 and made[2] == d2
        got, gas = routine(ADOUBLEADD, {"RX": xs, "RY": ys, "RX2": limbs(xt), "RY2": limbs(yt)}, [l1, made[1]])
        assert result(got) == made[3] and got["read"] == 2 and got["T0"][0] in (0, M), "d2 of a limb 0 that is 0 or M"
        count += 1
    return "the points of the same x, and the limbs 0 that are near: %d cases" % count


def test_loads(rng):
    tables = [[c.mul(2 * i + 1, base) for i in range(64)] for base in (G, c.mul(1 << h.SPLIT, G))]
    for which, table in ((LOADG0, tables[0]), (LOADG1, tables[1])):
        for u in range(1, 256, 2):
            d = u if u < 128 else u - 256
            want = table[abs(d) >> 1] if d > 0 else c.neg(table[abs(d) >> 1])
            got, gas = routine(which, {"RX2": [rng.getrandbits(100)] * 5, "RY2": [rng.getrandbits(100)] * 5}, u=u)
            assert (value(got["RX2"]), value(got["RY2"])) == want and carried(got["RX2"]) and carried(got["RY2"]), (which, u)
    image = rng.randbytes(320 * 32)
    for u in range(1, 64, 2):
        got, gas = routine(LOADQ, {}, u=u, tables=image)
        entry = image[320 * (u >> 1):320 * (u >> 1) + 320]
        assert b"".join(x.to_bytes(32, "big") for x in got["RX2"] + got["RY2"]) == entry, u
    return "LoadG0, LoadG1: the 128 digits of each table; LoadQ: the 32 entries"


def test_library(cases, rng):
    """Double and AddMixed of src/p521/geas/lib/P521Field.eas on a point (x, y, 1) whose y is 2 p - y limb by limb, as the
    tables of this program have the opposite of a point; and on limbs at those bounds."""
    one = [1, 0, 0, 0, 0]
    affine = lambda got: (lambda zi: (value(got["RX"]) * zi * zi % P, value(got["RY"]) * zi**3 % P))(pow(value(got["RZ"]), -1, P))
    for t in range(cases):
        a, b = c.mul(rng.randrange(1, N), G), c.mul(rng.randrange(1, N), G)
        loose = lambda q: [m - v for m, v in zip(LOOSE, limbs(q[1]))]           # the y of -q
        got, gas = routine(DOUBLE, {"RX": limbs(a[0]), "RY": loose(a), "RZ": one})
        assert affine(got) == c.add(c.neg(a), c.neg(a)) and all(carried(got[n]) for n in ("RX", "RY", "RZ"))
        got, gas = routine(ADDMIXED, {"RX": limbs(a[0]), "RY": loose(a), "RZ": one, "RX2": limbs(b[0]), "RY2": loose(b)})
        assert affine(got) == c.neg(c.add(a, b)) and got["inf"] == 0
        got, gas = routine(ADDMIXED, {"RX": limbs(a[0]), "RY": loose(a), "RZ": one, "RX2": limbs(a[0]), "RY2": loose(a)})
        assert affine(got) == c.add(c.neg(a), c.neg(a))
        got, gas = routine(ADDMIXED, {"RX": limbs(a[0]), "RY": loose(a), "RZ": one, "RX2": limbs(a[0]), "RY2": limbs(a[1])})
        assert got["inf"] == 1
        got, gas = routine(ADDMIXED, {"RX2": limbs(b[0]), "RY2": loose(b)}, inf=1)
        assert got["inf"] == 0 and (value(got["RX"]), value(got["RY"]) % P, value(got["RZ"])) == (b[0], P - b[1], 1)
    for ys in shapes(LOOSE, rng):                           # the formulas, on elements that are no points
        xs, zs = [rng.randrange(b + 1) for b in CARRIED], [rng.randrange(b + 1) for b in CARRIED]
        x, y, z = value(xs), value(ys), value(zs)
        got, gas = routine(DOUBLE, {"RX": xs, "RY": ys, "RZ": zs})
        t3 = 3 * (x - z * z) * (x + z * z)
        x3 = t3 * t3 - 8 * x * y * y
        assert all(carried(got[n]) for n in ("RX", "RY", "RZ"))
        assert (value(got["RX"]) - x3) % P == 0 and (value(got["RY"]) - (t3 * (4 * x * y * y - x3) - 8 * y**4)) % P == 0 and (value(got["RZ"]) - 2 * y * z) % P == 0
        x2s, y2s = [rng.randrange(b + 1) for b in CARRIED], list(reversed(ys[:4])) + [min(ys[4], LOOSE[4])]
        x2, y2 = value(x2s), value(y2s)
        got, gas = routine(ADDMIXED, {"RX": xs, "RY": ys, "RZ": zs, "RX2": x2s, "RY2": y2s})
        u2, s2 = x2 * z * z, y2 * z**3
        hh, r = u2 - x, s2 - y
        if hh % P:
            x3 = r * r - hh**3 - 2 * x * hh * hh
            assert got["inf"] == 0 and all(carried(got[n]) for n in ("RX", "RY", "RZ"))
            assert (value(got["RX"]) - x3) % P == 0 and (value(got["RY"]) - (r * (x * hh * hh - x3) - y * hh**3)) % P == 0 and (value(got["RZ"]) - z * hh) % P == 0
    return "Double, AddMixed of the library on a y that is 2 p - y limb by limb: %d points, and the bounds of the limbs" % cases


# ---------------------------------------------------------------------------------------------------------------
# d: the recoding

def digits_of(g, v1, v2):
    data = bytes(397) + g.to_bytes(66, "big") + v1.to_bytes(33, "big") + v2.to_bytes(33, "big") + bytes(99)
    out, gas = pq.run(code("units/P521HRecode"), data)
    out = bytes.fromhex(out[2:])
    assert len(out) == 4 * 272
    got = []
    for slot, w in enumerate((8, 8, 5, 5)):
        d = []
        for i in range(272):
            u = out[4 * i + slot]
            assert u == 0 or (u & 1 and u < 1 << w), "a byte that is not a digit"
            d.append(0 if u == 0 else u if u < 1 << (w - 1) else u - (1 << w))
        while d and d[-1] == 0:
            d.pop()
        got.append(d)
    return got, gas


def test_recode(cases, rng):
    def check(g, v1, v2):
        got, gas = digits_of(g, v1, v2)
        want = [h.wnaf(g & ((1 << h.SPLIT) - 1), h.WG), h.wnaf(g >> h.SPLIT, h.WG), h.wnaf(v1, h.WP), h.wnaf(v2, h.WP)]
        assert got == want, (hex(g), hex(v1), hex(v2))
        for k, d, in zip((g & ((1 << h.SPLIT) - 1), g >> h.SPLIT, v1, v2), got):
            assert sum(x << i for i, x in enumerate(d)) == k
        return gas
    top, count = (1 << 528) - 1, 0
    for g in (0, 1, top, 1 << 527, 1 << 261, (1 << 261) - 1, (1 << 262) - 1, 1 << 256, (1 << 256) - 1, (1 << 517) + 255, 127 << 261, 128 << 261, top - (1 << 261),
              sum(1 << i for i in range(0, 528, 2)), sum(1 << i for i in range(1, 528, 2)), 255 << 253, (1 << 528) - (1 << 261)):
        for v in (0, 1, (1 << 264) - 1, 1 << 263, 1 << 256, (1 << 256) - 1, 15, 16, 17, 31, 32, 0xffff << 248, (1 << 12) + 1, 1 << 11, 1 << 12, 1 << 13, 0xff << 256, 31 << 259):
            check(g, v, max(v, 1))
            count += 1
    typical = [check(rng.getrandbits(521), rng.getrandbits(261), rng.getrandbits(261)) for _ in range(40)]
    for t in range(cases):
        g = rng.getrandbits(rng.choice([528, 521, 300, 262, 261, 260, 12, 64]))
        v1, v2 = rng.getrandbits(rng.choice([264, 261, 256, 255, 13, 5])), rng.getrandbits(rng.choice([264, 261, 257, 200, 9]))
        if rng.random() < 0.3:
            g &= ~((1 << rng.randrange(1, 300)) - 1)
            v1 &= ~((1 << rng.randrange(1, 264)) - 1)
        if rng.random() < 0.3:
            g |= (1 << rng.randrange(1, 528)) - 1
            v2 |= (1 << rng.randrange(1, 264)) - 1
        check(g, v1, v2)
    return "the recoding: %d scalars at the extremes and %d random ones are the digits of `wnaf`; gas for scalars of 261 bits, %d to %d (mean %d)" % (
        count, cases + 40, min(typical), max(typical), sum(typical) // len(typical))


# ---------------------------------------------------------------------------------------------------------------
# e: the constants

def test_constants():
    field = open(os.path.join(ROOT, layout.geas_lib("P521HField") + ".eas")).read()
    program = open(os.path.join(ROOT, layout.geas("P521H") + ".eas")).read()
    table = re.search(r"#define %P521HTable \{\n((?:#bytes .*\n)+)\}", field).group(1).splitlines()
    assert len(table) == 64 and table[0].startswith("#bytes G2Table: 0x")
    base = c.mul(1 << h.SPLIT, G)
    assert base == c.slow_mul(1 << h.SPLIT, G)
    for i, line in enumerate(table):
        data = bytes.fromhex(line.split("0x")[1])
        assert len(data) == 140
        l = [int.from_bytes(data[14 * k:14 * k + 14], "big") for k in range(10)]
        assert all(x <= M for x in l) and l[4] <= M4 and l[9] <= M4
        assert (value(l[:5]), value(l[5:])) == c.mul(2 * i + 1, base), i
    assert program.index("%P521Table") < program.index("%P521HTable")
    consts = dict(re.findall(r"^#define (\w+) = (0x[0-9a-f]+)\s", program, re.M))
    number = lambda name: int(consts[name], 16)
    assert [number("B%d" % i) for i in range(5)] == limbs(c.B) and [number("N%d" % i) for i in range(5)] == limbs(N)
    assert (number("N_HI") << 512) + (number("N_MID") << 256) + number("N_LO") == N
    assert (number("PN_HI") << 256) + number("PN_LO") == P - N
    return "constants: the table of 2^261 G, n, p - n, b"


# ---------------------------------------------------------------------------------------------------------------
# f: the two equalities

def equal(r, s, e, flags, g, v1, v2, k1, k2):
    """units/P521HEqual.eas on these numbers (v1, k1, k2 not below zero: their signs are the flags)."""
    data = bytes(132) + r.to_bytes(66, "big") + s.to_bytes(66, "big") + e.to_bytes(64, "big") + bytes([flags]) + bytes(68) + \
        g.to_bytes(66, "big") + v1.to_bytes(33, "big") + v2.to_bytes(33, "big") + k1.to_bytes(33, "big") + k2.to_bytes(66, "big")
    out, gas = pq.run(code("units/P521HEqual"), data)
    assert out in (pq.ONE, pq.ZERO)
    return out == pq.ONE


def numbers(r, s, e, pick=0, g_plus=0):
    """What `hints` gives for these r, s, e, which need be no signature: (flags, g, |v1|, v2, |k1|, |k2|)."""
    w = pow(s, -1, N)
    v1, v2 = h.short(r * w % N, pick)
    g = v2 * (e * w % N) % N + g_plus
    k1, k2 = (v1 * s - v2 * r) // N, (g * s - v2 * e) // N
    assert v1 * s - v2 * r == k1 * N and g * s - v2 * e == k2 * N
    return (h.F_V1 if v1 < 0 else 0) | (h.F_K1 if k1 < 0 else 0) | (h.F_K2 if k2 < 0 else 0), g, abs(v1), v2, abs(k1), abs(k2)


def test_equal(cases, rng):
    count, refused, flags_seen = 0, 0, set()
    for t in range(cases):
        r, s, e = rng.randrange(1, N), rng.randrange(1, N), rng.getrandbits(512)
        if t % 4 == 1:                                      # a small s: g s is below v2 e, and k2 below zero
            s = rng.choice([1, 2, 3, rng.randrange(1, 1 << 64), rng.randrange(1, 1 << 200)])
        if t % 8 == 3:
            r, s = rng.choice([1, N - 1, 2**520, rng.randrange(1, 1 << 64)]), rng.choice([1, N - 1, 2**520])
        try:
            flags, g, v1, v2, k1, k2 = numbers(r, s, e, rng.choice([-1, 0, 0, 1]), rng.choice([0, 0, N, 60 * N]))
            if max(v1, v2, k1) >> 264 or max(g, k2) >> 528:
                continue
        except (AssertionError, ValueError):
            continue
        flags_seen.add(flags)
        assert equal(r, s, e, flags, g, v1, v2, k1, k2), "numbers that `hints` makes are refused"
        assert equal(r, s, e, flags | 0xf0, g, v1, v2, k1, k2)          # the unit reads no other bit of the flags
        count += 1
        for bit in (h.F_V1, h.F_K1, h.F_K2):                # a sign changed: refused unless the number is zero
            if (v1, k1, k2)[(h.F_V1, h.F_K1, h.F_K2).index(bit)]:
                assert not equal(r, s, e, flags ^ bit, g, v1, v2, k1, k2)
                refused += 1
        which = rng.randrange(8)                            # one number changed by a power of two, or v2 = 0
        values = [r, s, e, g, v1, v2, k1, k2]
        sizes = [521, 521, 512, 528, 264, 264, 264, 528]
        j = rng.randrange(sizes[which])
        values[which] ^= 1 << j
        assert not equal(values[0], values[1], values[2], flags, *values[3:]), ("a number changed", which, j)
        assert not equal(r, s, e, flags, g, v1, 0, k1, k2), "v2 = 0"
        refused += 2
    assert all(any(f & bit for f in flags_seen) for bit in (h.F_V1, h.F_K1, h.F_K2)) and 0 in flags_seen, flags_seen
    for flags in range(16):                                 # every number zero: the equalities hold, and v2 is zero
        assert not equal(rng.randrange(1, N), rng.randrange(1, N), rng.getrandbits(512), flags, 0, 0, 0, 0, 0), "v2 = 0 with equalities that hold"
    # s a power of two: v1 or g changed by a power of two changes one bit of the integer that must be zero, any bit
    bits = set()
    for t in range(1100):
        a, b = rng.randrange(521), rng.randrange(264 if t % 2 else 528)
        if t < 60:
            a, b = (520, [215 + k for k in range(49)][t % 49]) if t % 2 else (520, [425 + k for k in range(103)][t % 103])
        r, s, e = rng.randrange(1, N), 1 << a, rng.getrandbits(512)
        flags, g, v1, v2, k1, k2 = numbers(r, s, e)
        if max(v1, v2, k1) >> 264:
            continue
        assert equal(r, s, e, flags, g, v1, v2, k1, k2)
        if t % 2:                                           # v1 s - v2 r - k1 n becomes 2^(a + b), or its opposite
            changed = v1 ^ (1 << b)
            assert not equal(r, s, e, flags, g, changed, v2, k1, k2), ("the first equality, the bit", a + b)
            bits.add(("first", (a + b) // 105))
        else:                                               # g s - v2 e - k2 n becomes 2^(a + b), or its opposite
            assert not equal(r, s, e, flags, g ^ (1 << b), v1, v2, k1, k2), ("the second equality, the bit", a + b)
            bits.add(("second", (a + b) // 105))
        refused += 1
    assert {("first", k) for k in range(8)} <= bits and {("second", k) for k in range(10)} <= bits, sorted(bits)
    return "the two equalities: %d sets of numbers hold; %d changed ones do not, among them one bit of every limb and of the last carry of each" % (count, refused)


# ---------------------------------------------------------------------------------------------------------------
# g: the limits of gas

VERIFIER = "0x00000000000000000000000000000000005e71f1"


def limits_case(job):
    """An input with the gas that its run takes, and with less: (answers with all of it, limits below it, those of
    them at which the call does not fail)."""
    seed, tail, change = job
    rng = random.Random(seed)
    d = rng.randrange(1, N)
    digest = hashlib.sha512(b"p521h limits %d" % seed).digest()
    r, s = c.sign(d, int.from_bytes(digest, "big"), rng.randrange(1, N))
    data = h.base(c.mul(d, G), r, s, digest) + h.hints(c.mul(d, G), r, s, int.from_bytes(digest, "big"), tail=tail)
    if change:
        at = rng.randrange(h.HEAD + h.FIXED, len(data))
        data = data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
    want = pq.ONE if h.run(data) else pq.REFUSED
    held = {VERIFIER: pq.code_of("P521H")}
    out, full, _ = pq.run_at(VERIFIER, data, held, gas=10**9)
    assert out == want and (out, full) == pq.run(pq.code_of("P521H"), data), "the two ways of running differ"
    assert pq.run_at(VERIFIER, data, held, gas=full)[0] == want, "the gas that a run takes is not enough for it"
    limits = sorted({full - 1, full - 2, full - 3, full - 100, full - 2300, full * 63 // 64, full * 3 // 4, full // 2, full // 3, full // 10, 30000, 5000, 700, 21, 1}
                    | {full - rng.randrange(1, full) for _ in range(12)})
    answered = [gas for gas in limits if 0 < gas < full and pq.run_at(VERIFIER, data, held, gas=gas)[0] is not None]
    return want == pq.ONE, full, len([g for g in limits if 0 < g < full]), answered


def test_limits(pool):
    jobs = [(1, 0, False), (2, 0, False), (3, 1, False), (4, 60, False), (5, 261, False), (6, 65535, False), (7, 0, True), (8, 100, True), (9, 65535, True)]
    results = pool.map(limits_case, jobs)
    assert not any(answered for valid, full, tried, answered in results), [r for r in results if r[3]]
    assert sum(valid for valid, *rest in results) >= 6
    return "the limits of gas: %d inputs (%d valid), each with the gas that it takes (%d to %d) and with %d limits below it: every call with less fails" % (
        len(results), sum(valid for valid, *rest in results), min(r[1] for r in results), max(r[1] for r in results), sum(r[2] for r in results))


# ---------------------------------------------------------------------------------------------------------------
# h: the programs written without one of their tests

def mutant_codes(name):
    """The codes of the program and of two of its units, written by tools/p521h_gen.py without the test `name`."""
    import p521h_gen as gen
    gen.MUTANT = name
    try:
        texts = {"src/p521/geas/lib/P521HField.eas": gen.lib_text(), "src/p521/geas/P521H.eas": gen.program_file(), "units/P521HField.eas": gen.unit_field_text(),
                 "units/P521HEqual.eas": gen.unit_equal_text()}
    finally:
        gen.MUTANT = None
    texts["src/p521/geas/lib/P521Field.eas"] = open(os.path.join(ROOT, layout.geas_lib("P521Field") + ".eas")).read()
    codes = {}
    with tempfile.TemporaryDirectory() as tmp:
        for path, text in texts.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, path)), exist_ok=True)
            open(os.path.join(tmp, path), "w").write(text)
        for path, key in (("src/p521/geas/P521H.eas", "P521H"), ("units/P521HField.eas", "units/P521HField"), ("units/P521HEqual.eas", "units/P521HEqual")):
            run = subprocess.run([pq.GEAS, "-a", "-no-stackcheck", path], capture_output=True, text=True, cwd=tmp)
            assert run.returncode == 0, run.stderr[:500]
            codes[key] = run.stdout.strip()
    return codes


def vector_answer(job):
    code_, data, valid = job
    return pq.run(code_, bytes.fromhex(data))[0] == (pq.ONE if valid else pq.REFUSED)


def listed_vectors(pool, code_, keep=lambda name: True):
    """How many of the vectors of vectors/P521H.json whose name `keep` takes are answered wrongly by a code."""
    listed = [v for v in json.load(open(os.path.join(ROOT, "vectors", "P521H.json"))) if keep(v["name"])]
    return sum(not ok for ok in pool.map(vector_answer, [(code_, v["input"], v["valid"]) for v in listed], chunksize=8)), len(listed)


def cases_of(v):
    """The cases of the sum that a vector of vectors/P521H.json goes through, if it is valid."""
    count = h.Count()
    assert h.run(bytes.fromhex(v["input"]), count)
    return v["input"], set(count.n)


def test_mutants(pool, seed):
    """Each program written without one test must still answer 1 to the valid vectors that do not go through the
    case of that test (it is the program, less one test), and must fail the test that is made for what it lacks."""
    valid = pool.map(cases_of, [v for v in json.load(open(os.path.join(ROOT, "vectors", "P521H.json"))) if v["valid"]], chunksize=4)
    unit = lambda test, *args: (lambda: test(*args, random.Random(seed)))

    def vectors(keep):
        def test():
            wrong, count = listed_vectors(pool, CODES["P521H"], keep)
            assert count and not wrong, "%d of %d vectors answered wrongly" % (wrong, count)
        return test
    same, second, opposite = "a and t of the same x", "a + t and a of the same x", "opposite"
    plan = [("no_test_double", "a wrong slope of a doubling", unit(test_double, 1), ()), ("no_test_chord", "a wrong slope of an addition", unit(test_add, 1), ()),
            ("no_test_second", "a wrong second slope of a doubling and addition", unit(test_double_add, 1), ())]
    plan += [("zero_skip_%d" % k, "a slope wrong by the limb %d of what must be zero" % k, unit(test_double, 1), ()) for k in range(5)]
    plan += [("plus_same_x", "a point added to itself with any slope", unit(test_same_x), ("same", opposite)),
             ("da_same_x", "2 A + T for T of the x of A", unit(test_same_x), (same,)),
             ("da_second_x", "2 A + T for A + T of the x of A", unit(test_same_x), (second,)),
             ("wasted_slope", "the slope read before A + T is found of the x of A", unit(test_same_x), (second,)),
             ("wasted_slope", "the valid vectors whose sum meets A + T of the x of A", vectors(lambda name: name.startswith("P521: ") or name.startswith("R = ")), (second,))]
    plan += [("first_skip_%d" % j, "v1 s - v2 r - k1 n wrong by a bit of its limb %d" % j, unit(test_equal, 6), ()) for j in range(7)]
    plan += [("second_skip_%d" % j, "g s - v2 e - k2 n wrong by a bit of its limb %d" % j, unit(test_equal, 6), ()) for j in range(9)]
    plan += [("v2_zero", "v2 = 0 with equalities that hold", unit(test_equal, 6), ()),
             ("v2_zero", "the vectors with g = v1 = v2 = 0", vectors(lambda name: "g = v1 = v2 = 0" in name), ()),
             ("flags", "the vectors with flags above 15", vectors(lambda name: name.startswith("flags")), ()),
             ("final_ptr", "the vectors with a byte or a slope more", vectors(lambda name: "more" in name), ()),
             ("final_inf", "the vectors of signatures that are not valid, with their slopes", vectors(lambda name: name.startswith("P521, tail 0")), ())]
    killed, kept = [], 0
    for name, what, test, cases in plan:
        CODES.update(mutant_codes(name))
        try:
            sound = [data for data, seen in valid if not seen & set(cases)]
            assert all(pool.map(vector_answer, [(CODES["P521H"], data, True) for data in sound], chunksize=8)), "%s is not the program less one test: it refuses valid vectors" % name
            kept += len(sound)
            try:
                test()
                survived = True
            except AssertionError:
                survived = False
        finally:
            CODES.clear()
        assert not survived, "the program without the test %s passes: %s" % (name, what)
        killed.append(name)
    return "%d programs written without one test (%s): each answers 1 to the valid vectors that do not meet its case (%d runs) and fails the test made for what it lacks" % (
        len(killed), ", ".join(sorted(set(killed))), kept)


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 2400
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    rng = random.Random(seed)
    multiples()
    with multiprocessing.Pool(min(16, os.cpu_count())) as pool:
        print("a  " + test_vectors(pool))
        print("b  " + test_fuzz(pool, cases, seed))
        print("c  " + test_double(12, rng))
        print("c  " + test_add(12, rng))
        print("c  " + test_double_add(12, rng))
        print("c  " + test_same_x(rng))
        print("c  " + test_loads(rng))
        print("c  " + test_library(8, rng))
        print("d  " + test_recode(300, rng))
        print("e  " + test_constants())
        print("f  " + test_equal(60, rng))
        print("g  " + test_limits(pool))
        print("h  " + test_mutants(pool, seed))
    print("units/test_p521h.py: every test passes")
