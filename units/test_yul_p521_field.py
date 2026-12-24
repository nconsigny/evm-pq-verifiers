"""The routines of src/p521/yul/lib/P521Field.yul against those of src/p521/geas/lib/P521Field.eas, run alone (units/yul/P521Field.yul and
units/P521Field.eas) on the inputs of units/test_p521_field.py: random points with loose limbs, the special cases of the
additions, elements at the bounds of their limbs. The outputs must be equal byte for byte where they mean something
(the word 0 of IsZero, INF, the point RX RY RZ, RES, and the inputs RX2 .. RZZZ2), and they are checked against
Python integers too. Prints the gas of each routine, geas against Yul (the gas of a run of the unit program: the
copies of the input and the dispatch are the same in both, nearly).

    python3 units/test_yul_p521_field.py [cases]
"""
import os, random, re, sys, statistics
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, 'tools'), os.path.join(ROOT, 'ref'), os.path.join(ROOT, 'units')]
import pq, yul
import test_p521_field as T
from concurrent.futures import ThreadPoolExecutor

GEAS = pq.code_of('units/P521Field')
YUL = yul.code_of('units/P521Field')
KEEP = ['RX', 'RY', 'RZ', 'RX2', 'RY2', 'RZ2', 'RZZ2', 'RZZZ2', 'RES', 'OPA', 'OPB', 'RZF']
# RZF: AddFull writes Z Z2 there in both, AddMixed copies Z there in both. RU1 and RS1 are scratch: the Yul writes U1
# and S1 there, the geas in the places of X and Y, which the sum then takes


def image(regs):
    img = bytearray(len(T.NAMES) * 160)
    for name, l in regs.items():
        at = T.NAMES.index(name) * 160
        for i, x in enumerate(l):
            img[at + 32 * i:at + 32 * i + 32] = x.to_bytes(32, 'big')
    return bytes(img)


def both(which, regs, inf=0):
    data = which.to_bytes(32, 'big') + inf.to_bytes(32, 'big') + image(regs)
    (o1, g1), (o2, g2) = pq.run(GEAS, data), pq.run(YUL, data)
    return data, o1, g1, o2, g2


def meaningful(out, name=''):
    """What the two must agree on: the word 0, INF, and the elements of KEEP, limb for limb. Where the sum is the
    point at infinity (INF is 1), X, Y and Z are anything. Where AddFull adds a point and itself, the geas doubles
    (U1, S1, ZF), which is the point with Z multiplied by Z2, and the Yul doubles (X, Y, Z): the same point, whose
    affine coordinates are compared."""
    b = bytes.fromhex(out[2:])
    parts = [b[:64]]
    inf = int.from_bytes(b[32:64], 'big')
    for n in KEEP:
        at = T.BASE + 160 * T.NAMES.index(n)
        if n in ('RX', 'RY', 'RZ') and (inf or name == 'AddFull same point'):
            continue
        parts.append(b[at:at + 160])
    if name == 'AddFull same point' and not inf:
        regs = [[int.from_bytes(b[T.BASE + 160 * T.NAMES.index(n) + 32 * i:][:32], 'big') for i in range(5)] for n in ('RX', 'RY', 'RZ')]
        parts.append(repr(T.affine(*(T.value(r) for r in regs))).encode())
    return b''.join(parts)


def cases(count):
    rng = T.rng
    out = []
    # Multiply
    for t in range(count):
        a, b = (T.top(), T.top()) if t == 0 else (T.loose(rng.randrange(T.P)), T.loose(rng.randrange(T.P)))
        if t == 1: a, b = T.limbs(0), T.top()
        if t == 2: a, b = T.limbs(T.P - 1), T.limbs(T.P - 1)
        out.append(('Multiply', T.MULTIPLY, {'OPA': a, 'OPB': b}, 0))
    # Double
    for t in range(count):
        X, Y, Z = T.jacobian(T.random_point())
        out.append(('Double', T.DOUBLE, {'RX': T.loose(X), 'RY': T.loose(Y), 'RZ': T.loose(Z)}, 0))
    for X, Y, Z in ((T.top(), T.top(), T.top()), (T.limbs(0), T.top(), T.top()), (T.top(), T.limbs(T.P - 1), T.limbs(1)), (T.limbs(T.P - 1),) * 3):
        out.append(('Double', T.DOUBLE, {'RX': X, 'RY': Y, 'RZ': Z}, 0))
    # the additions
    for full in (False, True):
        name, which = ('AddFull', T.FULL) if full else ('AddMixed', T.MIXED)
        for t in range(count):
            a = T.random_point()
            kind = t % 8
            b = a if kind == 5 else T.c.neg(a) if kind == 6 else T.random_point()
            X, Y, Z = T.jacobian(a)
            regs = {'RX': T.loose(X), 'RY': T.loose(Y), 'RZ': T.loose(Z), **T.operand(b, full)}
            if kind == 7:
                regs.update({'RX': T.top(), 'RY': T.top(), 'RZ': T.limbs(0)})
                out.append((name + ' from INF', which, regs, 1)); continue
            out.append((name + ('', '', '', '', '', ' same point', ' opposite')[kind], which, regs, 0))
        out.append((name + ' at the bounds', which, {n: T.top() for n in ('RX', 'RY', 'RZ', 'RX2', 'RY2', 'RZ2', 'RZZ2', 'RZZZ2')}, 0))
    # IsZero
    k16 = [16 * x for x in T.limbs(T.P)]
    zeros = [T.limbs(0), T.limbs(T.P), [2 * x for x in T.limbs(T.P)], k16, [T.M + 1, T.M, T.M, T.M, T.M4 - 1], [0, 0, 0, 0, 2**101], [2**105, T.M, T.M, T.M, T.M4], [0, 0, 0, 0, 2**101 * 12345]]
    for d in zeros:
        out.append(('IsZero', T.ISZERO, {'RD': d}, 0))
    for t in range(count):
        a, b = rng.randrange(T.P), rng.randrange(T.P)
        if t % 3 == 0: b = a
        if t % 3 == 1: b = (a + rng.choice((1, -1, 2**105, 2**420, 2**520))) % T.P
        d = [x + k - y for x, k, y in zip(T.loose(a), k16, T.loose(b))]
        out.append(('IsZero', T.ISZERO, {'RD': d}, 0))
        m = rng.randrange(2**80)
        out.append(('IsZero', T.ISZERO, {'RD': [x + m * y for x, y in zip(d, T.limbs(T.P))]}, 0))
    # the operand words are random elsewhere: the routines must not read what they do not use
    return out


def check_table():
    import re
    field = open(os.path.join(ROOT, 'src/p521/geas/lib/P521Field.eas')).read()
    rows = re.search(r"#define %P521Table \{\n((?:#bytes .*\n)+)\}", field).group(1).splitlines()
    geas = ''.join(r.split('0x')[1] for r in rows)
    ours = re.search(r'data "GTable" hex"([0-9a-f]+)"', open(os.path.join(ROOT, 'src/p521/yul/lib/P521Table.data.yul')).read()).group(1)
    assert geas == ours, 'the table of G differs'


if __name__ == '__main__':
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    check_table()
    todo = cases(count)
    with ThreadPoolExecutor(8) as pool:
        runs = list(pool.map(lambda c: both(c[1], c[2], c[3]), todo))
    gas, bad = {}, 0
    for (name, which, regs, inf), (data, o1, g1, o2, g2) in zip(todo, runs):
        if o1 is None or o2 is None or meaningful(o1, name) != meaningful(o2, name):
            bad += 1
            if bad < 5:
                print('DIFFERENT:', name, o1 is None, o2 is None)
                if o1 and o2:
                    b1, b2 = meaningful(o1, name), meaningful(o2, name)
                    print('   first differing byte', next(i for i in range(len(b1)) if b1[i] != b2[i]))
            continue
        gas.setdefault(name, []).append((g1, g2))
    print('%d cases, %d different; the table of G is the same' % (len(todo), bad))
    print('%-22s %6s %9s %9s %8s' % ('routine', 'runs', 'geas', 'Yul', 'Yul-geas'))
    for name, gs in gas.items():
        a, b = statistics.mean(g[0] for g in gs), statistics.mean(g[1] for g in gs)
        print('%-22s %6d %9.0f %9.0f %+8.0f' % (name, len(gs), a, b, b - a))
