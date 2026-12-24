"""The routines of src/p521/geas/lib/P521Field.eas against Python integers (ref/p521.py), run alone by units/P521Field.eas:
the multiplication, the doubling, the two additions with their special cases, the test of zero, on random
elements and on elements whose limbs are at the bounds that the routines are written for; and the constants of
the two sources (the table of G, the limbs of b, p - n, n).

    python3 units/test_p521_field.py [cases]
"""
import collections, os, random, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq, p521 as c
import layout

P, N = c.P, c.N
M, M4 = 2**105 - 1, 2**101 - 1
CARRIED = [M, M + 2**51, M, M, M4]          # the bounds of the limbs a multiplication leaves, inclusive
NAMES = "RX RY RZ RU1 RS1 RZF RX2 RY2 RZ2 RZZ2 RZZZ2 T0 T1 T2 T3 T4 T5 T6 RD RR OPA OPB RES".split()
BASE = 0xc40
DOUBLE, MIXED, FULL, MULTIPLY, ISZERO = range(5)
code = pq.code_of("units/P521Field")
rng = random.Random(521)


def limbs(v):
    """The limbs of v < 2^521, each below 2^105 and the last below 2^101."""
    return [(v >> (105 * i)) & M for i in range(4)] + [v >> 420]


def value(l):
    return sum(x << (105 * i) for i, x in enumerate(l))


def loose(v):
    """Limbs of a number that is v modulo p, as a multiplication may leave them: p is added to them at random,
    or limb 0 keeps what it would carry to limb 1."""
    l = limbs(v % P)
    if rng.random() < 0.3 and all(x + y <= b for x, y, b in zip(l, limbs(P), CARRIED)):
        l = [x + y for x, y in zip(l, limbs(P))]
    if rng.random() < 0.3 and l[2] > 0 and l[1] < 2**51:
        l[1] += 2**105; l[2] -= 1               # limb 1 may be up to 2^105 + 2^51 - 1
    return l


def top():
    """An element whose limbs are all at their bounds."""
    return list(CARRIED)


def run(which, regs, inf=0):
    image = bytearray(len(NAMES) * 160)
    for name, l in regs.items():
        at = NAMES.index(name) * 160
        for i, x in enumerate(l):
            image[at + 32 * i:at + 32 * i + 32] = x.to_bytes(32, "big")
    out, gas = pq.run(code, which.to_bytes(32, "big") + inf.to_bytes(32, "big") + bytes(image))
    out = bytes.fromhex(out[2:])
    got = {name: [int.from_bytes(out[BASE + 160 * k + 32 * i:BASE + 160 * k + 32 * i + 32], "big") for i in range(5)] for k, name in enumerate(NAMES)}
    return int.from_bytes(out[:32], "big"), int.from_bytes(out[32:64], "big"), got, gas


def carried(l):
    return all(x <= b for x, b in zip(l, CARRIED))


def jacobian(q):
    """The point q with a random z."""
    z = rng.randrange(1, P)
    return q[0] * z * z % P, q[1] * z * z * z % P, z


def affine(X, Y, Z):
    zi = pow(Z, -1, P)
    return X * zi * zi % P, Y * zi * zi * zi % P


def point(got):
    for n in ("RX", "RY", "RZ"):
        assert carried(got[n]), "limbs that are not carried"
    assert value(got["RZ"]) % P, "z is zero"
    return affine(*(value(got[n]) for n in ("RX", "RY", "RZ")))


def random_point():
    return c.mul(rng.randrange(1, N), c.G)


def test_multiply(cases):
    gases = set()
    for t in range(cases):
        a, b = (top(), top()) if t == 0 else (loose(rng.randrange(P)), loose(rng.randrange(P)))
        if t == 1:
            a, b = limbs(0), top()
        if t == 2:
            a, b = limbs(P - 1), limbs(P - 1)
        _, _, got, gas = run(MULTIPLY, {"OPA": a, "OPB": b})
        assert carried(got["RES"]) and value(got["RES"]) % P == value(a) * value(b) % P, t
        gases.add(gas)
    return sorted(gases)


def test_double(cases):
    for t in range(cases):
        q = random_point()
        X, Y, Z = jacobian(q)
        _, inf, got, gas = run(DOUBLE, {"RX": loose(X), "RY": loose(Y), "RZ": loose(Z)})
        assert inf == 0 and point(got) == c.add(q, q), t
    # the formulas on elements at their bounds, which are no point: they are polynomials in X, Y, Z
    for X, Y, Z in ((top(), top(), top()), (limbs(0), top(), top()), (top(), limbs(P - 1), limbs(1)), (limbs(P - 1), limbs(P - 1), limbs(P - 1))):
        _, _, got, _ = run(DOUBLE, {"RX": X, "RY": Y, "RZ": Z})
        x, y, z = value(X), value(Y), value(Z)
        t3 = 3 * (x - z * z) * (x + z * z)
        x3 = t3 * t3 - 8 * x * y * y
        assert all(carried(got[n]) for n in ("RX", "RY", "RZ"))
        assert (value(got["RX"]) - x3) % P == 0 and (value(got["RY"]) - (t3 * (4 * x * y * y - x3) - 8 * y**4)) % P == 0 and (value(got["RZ"]) - 2 * y * z) % P == 0
    return gas


def operand(q, full):
    if not full:
        return {"RX2": limbs(q[0]), "RY2": limbs(q[1])}
    X, Y, Z = jacobian(q)
    return {"RX2": loose(X), "RY2": loose(Y), "RZ2": loose(Z), "RZZ2": loose(Z * Z), "RZZZ2": loose(Z * Z * Z)}


def test_add(cases, full):
    which, gases = (FULL if full else MIXED), set()
    for t in range(cases):
        a = random_point()
        kind = t % 8
        b = a if kind == 5 else c.neg(a) if kind == 6 else random_point()
        X, Y, Z = jacobian(a)
        regs = {"RX": loose(X), "RY": loose(Y), "RZ": loose(Z), **operand(b, full)}
        if kind == 7:               # from the point at infinity: the elements of the point are anything
            regs.update({"RX": top(), "RY": top(), "RZ": limbs(0)})
            _, inf, got, gas = run(which, regs, 1)
            assert inf == 0 and point(got) == b, t
            continue
        _, inf, got, gas = run(which, regs)
        want = c.add(a, b)
        assert (inf == 1 and want is c.O) or (inf == 0 and point(got) == want), (t, kind)
        if kind < 5:
            gases.add(gas)
    # the formulas on elements at their bounds, which are no points
    regs = {n: top() for n in ("RX", "RY", "RZ", "RX2", "RY2", "RZ2", "RZZ2", "RZZZ2")}
    _, inf, got, _ = run(which, regs)
    x1 = y1 = z1 = x2 = y2 = value(top())
    z2, zz2, zzz2 = (x1, x1, x1) if full else (1, 1, 1)
    u1, s1, zf = x1 * zz2, y1 * zzz2, z1 * z2
    u2, s2 = x2 * z1 * z1, y2 * z1**3
    h, r = u2 - u1, s2 - s1
    x3 = r * r - h**3 - 2 * u1 * h * h
    assert inf == 0 and h % P and all(carried(got[n]) for n in ("RX", "RY", "RZ"))
    assert (value(got["RX"]) - x3) % P == 0 and (value(got["RY"]) - (r * (u1 * h * h - x3) - s1 * h**3)) % P == 0 and (value(got["RZ"]) - zf * h) % P == 0
    return sorted(gases)


def test_is_zero(cases):
    k16 = [16 * x for x in limbs(P)]                      # 16 p, limb by limb: what a difference adds
    zeros = [limbs(0), limbs(P), [2 * x for x in limbs(P)], k16, [M + 1, M, M, M, M4 - 1 + 0], [0, 0, 0, 0, 2**101], [2**105, M, M, M, M4]]
    zeros.append([0, 0, 0, 0, 2**101 * 12345])           # 12345 * 2^521 = 12345 mod p: not zero
    for t, d in enumerate(zeros):
        zero, _, _, gas = run(ISZERO, {"RD": d})
        assert zero == (value(d) % P == 0), ("fixed", t, value(d) % P)
    for t in range(cases):
        a, b = rng.randrange(P), rng.randrange(P)
        if t % 3 == 0:
            b = a
        if t % 3 == 1:
            b = (a + rng.choice((1, -1, 2**105, 2**420, 2**520))) % P
        la, lb = loose(a), loose(b)
        d = [x + k - y for x, k, y in zip(la, k16, lb)]   # a - b as the routines form it
        zero, _, _, gas = run(ISZERO, {"RD": d})
        assert zero == (a == b), t
        # and with limbs that are larger, a multiple of p added: up to 2^186
        m = rng.randrange(2**80)
        e = [x + m * y for x, y in zip(d, limbs(P))]
        zero, _, _, gas = run(ISZERO, {"RD": e})
        assert zero == (a == b), t
    return gas


def forms(low, high, multiples, moves):
    """Limbs D, each between `low` and `high` of its place, of a number that is zero modulo p in half of the cases: a
    multiple of p limb by limb, then amounts moved from a limb to the next one down (one unit of a limb is 2^105 of the
    one below, and 2^101 units of the last are one of the first, 2^521 being 1), so that the carries of the test meet
    limbs of every shape; and, for the other half, a small number added to one limb or taken from it, at its low bits
    or at the bits where a limb ends and a carry starts. Whether the number is zero modulo p is for the caller to
    compute."""
    while True:
        k = rng.choice(multiples)
        d = [k * x for x in limbs(P)]
        for _ in range(rng.randrange(moves + 1)):
            i, a = rng.randrange(5), rng.choice((1, -1, 2, -2, 3, rng.randrange(1, 1 << rng.randrange(1, 60))))
            if i < 4:
                d[i + 1] -= a
                d[i] += a << 105
            else:
                d[4] -= a << 101
                d[0] += a
        if rng.random() < 0.5:
            near = (0, 0, 0, 0, 0, 1, 1, 2, 3, 99, 100, 101, 102, 103, 104, 105, 106, rng.randrange(105))   # low bits, and where a limb or a carry ends
            d[rng.randrange(5)] += rng.choice((1, -1, 2, -2, 3, -3, 5, 7)) << rng.choice(near)
        if all(l <= x <= h for l, x, h in zip(low, d, high)):
            return d


def test_zero_tests(cases):
    """The three tests of zero: IsZero, the test of H in AddCore and that of R in AddSameX, which are copies of it on
    the stack. The unit tests above give the two inline ones only differences that are exactly 2 p limb by limb or
    random, and programs with one instruction of those tests changed passed them (audit of 2026-12-24). Here each gets
    the `forms` above. For the inline ones the point has z = 1, so that H = x2 + 2 p - X and R = y2 + 2 p - Y limb by
    limb, and X, Y are chosen, within what a caller may give, to make H and R the forms wanted; the points are not on
    the curve, and what the routine leaves is compared with the formulas, which are polynomials."""
    import concurrent.futures
    two_p, top_ = [2 * x for x in limbs(P)], CARRIED
    low, high = [t - c for t, c in zip(two_p, top_)], [3 * x for x in limbs(P)]       # what x2 + 2 p - X can be
    jobs, pairs = [], []
    for t in range(6 * cases):
        # H is zero modulo p in two cases of three, so that the test of R is reached; R in one of two of those
        h = forms(low, high, (1, 2, 3), 4)
        while t % 3 == 0 and value(h) % P:
            h = forms(low, high, (1, 2, 3), 4)
        r = forms(low, high, (1, 2, 3), 4)
        pairs.append((h, r))
    # and every multiple of p limb by limb with a few units added to one limb or taken from it, or one bit where a
    # limb ends, as H and as R: the carry into a limb then meets the low bits of that limb, and each bit of the
    # constants of the test is the one that decides
    for k in (1, 2, 3):
        for i in range(5):
            for s in (0, 1, -1, 2, -2, 3, -3) + tuple(sign << e for e in (1, 99, 100, 101, 102, 103, 104) for sign in (1, -1)):
                d = [k * x + s * (j == i) for j, x in enumerate(limbs(P))]
                if all(l <= x <= h_ for l, x, h_ in zip(low, d, high)):
                    pairs += [(d, forms(low, high, (1, 2, 3), 4)), (two_p, d)]
    for h, r in pairs:
        point = {}
        for d, own, other in ((h, "RX", "RX2"), (r, "RY", "RY2")):
            own_l, other_l = [], []
            for i in range(5):
                least, most = max(0, two_p[i] - d[i]), min(top_[i], 3 * limbs(P)[i] - d[i])     # other = d - 2 p + own is 0 .. M
                x = rng.choice((least, most, rng.randrange(least, most + 1)))
                own_l.append(x)
                other_l.append(d[i] - two_p[i] + x)
            point[own], point[other] = own_l, other_l
        point["RZ"] = [1, 0, 0, 0, 0]
        jobs.append((MIXED, point, h, r))
    wide = [(1 << 200) - 1] * 5
    for t in range(3 * cases):
        d = forms([0] * 5, wide, (0, 1, 2, 3, 16, rng.randrange(1 << 80)), 6) if t % 3 else forms([0] * 5, [1 << 108] * 5, (0, 1, 2, 3), 6)
        jobs.append((ISZERO, {"RD": d}, d, None))
    for i in range(5):                      # one limb alone, and the limbs of p with one of them changed
        for v in (1, 2, 1 << 100, 1 << 104, M, M + 1, 1 << 106):
            jobs.append((ISZERO, {"RD": [v * (j == i) for j in range(5)]}, [v * (j == i) for j in range(5)], None))
        for v in (-1, 1, 2, -(1 << 100), 1 << 100, 1 << 104):
            d = [x + v * (j == i) for j, x in enumerate(limbs(P))]
            jobs.append((ISZERO, {"RD": d}, d, None))
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(lambda job: run(job[0], job[1]), jobs))
    count = collections.Counter()
    for (which, regs, h, r), (word, inf, got, _) in zip(jobs, answers):
        if which == ISZERO:
            assert word == (value(h) % P == 0), ("IsZero", h)
            count["IsZero, zero" if word else "IsZero, not zero"] += 1
            continue
        x, y, x2, y2 = (value(regs[n]) for n in ("RX", "RY", "RX2", "RY2"))
        assert (x2 - x - value(h)) % P == 0 and (y2 - y - value(r)) % P == 0
        hv, rv = (x2 - x) % P, (y2 - y) % P
        if hv:                              # the addition: Z' = H, since ZF = Z = 1
            x3 = rv * rv - hv**3 - 2 * x * hv * hv
            want = (x3, rv * (x * hv * hv - x3) - y * hv**3, hv)
            count["H not zero"] += 1
        elif rv:                            # opposite points
            assert inf == 1, ("H zero, R not", h, r)
            count["H zero, R not"] += 1
            continue
        else:                               # the same point: its double
            t3 = 3 * (x - 1) * (x + 1)
            x3 = t3 * t3 - 8 * x * y * y
            want = (x3, t3 * (4 * x * y * y - x3) - 8 * y**4, 2 * y)
            count["H zero, R zero"] += 1
        assert inf == 0 and all(carried(got[n]) for n in ("RX", "RY", "RZ")), (h, r)
        assert all((value(got[n]) - w) % P == 0 for n, w in zip(("RX", "RY", "RZ"), want)), (h, r)
    return ", ".join("%s %d" % kv for kv in sorted(count.items()))


def test_constants():
    field = open(os.path.join(ROOT, layout.geas_lib("P521Field") + ".eas")).read()
    program = open(os.path.join(ROOT, layout.geas("P521") + ".eas")).read()
    table = re.search(r"#define %P521Table \{\n((?:#bytes .*\n)+)\}", field).group(1).splitlines()
    assert len(table) == 64 and table[0].startswith("#bytes GTable: 0x")
    for i, line in enumerate(table):
        data = bytes.fromhex(line.split("0x")[1])
        assert len(data) == 140
        l = [int.from_bytes(data[14 * k:14 * k + 14], "big") for k in range(10)]
        assert all(x <= M for x in l) and l[4] <= M4 and l[9] <= M4
        assert (value(l[:5]), value(l[5:])) == c.mul(2 * i + 1, c.G), i
    consts = dict(re.findall(r"^#define (\w+) = (0x[0-9a-f]+)\s", program, re.M))
    assert [int(consts["B%d" % i], 16) for i in range(5)] == limbs(c.B)
    assert (int(consts["PN_HI"], 16) << 256) + int(consts["PN_LO"], 16) == P - N
    order = re.search(r"#bytes OrderMinus2: 0x([0-9a-f]+)\n#bytes OrderN: 0x([0-9a-f]+)\n", program)
    assert len(order.group(1)) == len(order.group(2)) == 132 and int(order.group(1), 16) == N - 2 and int(order.group(2), 16) == N


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    test_constants()
    print("constants: the table of G, b, p - n, n")
    print("Multiply: %d cases, gas of the unit program %s" % (cases, test_multiply(cases)))
    print("Double: %d cases, gas %s" % (cases, test_double(cases)))
    print("AddMixed: %d cases, gas %s" % (cases, test_add(cases, False)))
    print("AddFull: %d cases, gas %s" % (cases, test_add(cases, True)))
    print("IsZero: %d cases, gas %s" % (cases, test_is_zero(cases)))
    print("the three tests of zero, on zeros and near zeros in many limb forms: %s" % test_zero_tests(cases))
