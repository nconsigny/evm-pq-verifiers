"""The routines of src/lib/P521Field.eas against Python integers (ref/p521.py), run alone by units/P521Field.eas:
the multiplication, the doubling, the two additions with their special cases, the test of zero, on random
elements and on elements whose limbs are at the bounds that the routines are written for; and the constants of
the two sources (the table of G, the limbs of b, p - n, n).

    python3 units/test_p521_field.py [cases]
"""
import os, random, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq, p521 as c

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


def test_constants():
    field = open(os.path.join(ROOT, "src", "lib", "P521Field.eas")).read()
    program = open(os.path.join(ROOT, "src", "P521.eas")).read()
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
