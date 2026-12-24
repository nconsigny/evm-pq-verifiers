"""The kill tests of research/ARITHMETIC-RESULTS.md: each unit of this directory is assembled, run on random and
on saturating inputs against a model written here, and measured.

    python3 research/arith/test_arith.py [cases]

The gas printed for a unit is that of its instructions (the units are straight-line: counted from the code, and
compared with what go-ethereum's `evm` charges, which adds the expansion of memory): its loads of the calldata
and its stores are part of it, as they are part of the kernels. Needs geas and evm (tools/pq.py)."""
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq

Q = 8380417
ALL = (1 << 256) - 1
M64 = (1 << 64) - 1
ONES = sum(1 << (64 * i) for i in range(4))
DME = 0xffffffff00000000ffffffff
DME4 = 0xffffffff * ONES
DLN02 = 0xffffffffffffffff0000000000000000ffffffffffffffff
DOFFE = 0x000000000000000000003ff000800000000100000000000000003ff000800000
BIAS4 = (Q << 23) * ONES

GAS = {0x01: 3, 0x02: 5, 0x03: 3, 0x06: 5, 0x08: 8, 0x09: 8, 0x16: 3, 0x17: 3, 0x18: 3, 0x19: 3, 0x1a: 3, 0x1b: 3, 0x1c: 3,
       0x35: 3, 0x37: 3, 0x50: 2, 0x51: 3, 0x52: 3, 0x5f: 2, 0xf3: 0}


def static_gas(code):
    """The gas of straight-line code, and how many `mul`, `mulmod` and `mod` it has."""
    total, pc, big = 0, 0, {2: 0, 9: 0, 6: 0}
    while pc < len(code):
        op = code[pc]
        if 0x60 <= op <= 0x7f:
            total, pc = total + 3, pc + op - 0x5e
        else:
            total, pc = total + (3 if 0x80 <= op <= 0x9f else GAS[op]), pc + 1
            if op in big:
                big[op] += 1
    return total, big


def assemble(name):
    run = subprocess.run([pq.GEAS, "-a", os.path.join("research", "arith", name + ".eas")], capture_output=True, text=True, cwd=ROOT)
    assert run.returncode == 0 and not run.stderr, run.stdout + run.stderr
    open(os.path.join(HERE, name + ".hex"), "w").write(run.stdout.strip() + "\n")
    return run.stdout.strip()


def word(v):
    return (v & ALL).to_bytes(32, "big")


def lanes(w, n=4, pitch=64):
    return [(w >> (pitch * i)) & ((1 << pitch) - 1) for i in range(n)]


def pack(v, pitch=64):
    return sum(x << (pitch * i) for i, x in enumerate(v))


def call(code, data, words):
    out, gas = pq.run(code, data)
    assert out is not None and len(out) == 2 + 64 * words, out
    return [int(out[2 + 64 * i:66 + 64 * i], 16) for i in range(words)], gas


def some(bound, kind):
    """A value below `bound`: random, or one of the ends when `kind` asks."""
    return [random.randrange(bound), bound - 1, 0, random.choice((0, 1, bound - 1))][kind % 4 if kind < 8 else 0]


# ---------------------------------------------------------------- KT0: the ported kernel's products

def kt0(code, kind):
    cols = 5
    keys = [[some(Q, kind) for _ in range(8)] for _ in range(cols)]
    z = [[some(Q, kind + j) for _ in range(4)] for j in range(cols)]
    data = bytes(32)
    for j in range(cols):
        data += word(pack(keys[j], 32)) + word(z[j][0] | z[j][2] << 64) + word(z[j][1] | z[j][3] << 64)
    (o, e), gas = call(code, data, 2)
    want_e = DOFFE - (keys[4][0] | keys[4][2] << 64) * (z[4][0] | z[4][2] << 64)
    want_o = DOFFE - (keys[4][1] | keys[4][3] << 64) * (z[4][1] | z[4][3] << 64)
    for j in range(4):
        want_e += (keys[j][0] | keys[j][2] << 64) * (z[j][0] | z[j][2] << 64)
        want_o += (keys[j][1] | keys[j][3] << 64) * (z[j][1] | z[j][3] << 64)
    assert e == want_e & ALL & DLN02 and o == want_o & ALL & DLN02
    # what they are: the lanes 0 and 2 hold offset - c t1 + sum of A z, for the coefficients 0 and 2 (e) and 1 and 3 (o)
    for acc, (x, y) in ((e, (0, 2)), (o, (1, 3))):
        for lane, c in ((0, x), (2, y)):
            value = lanes(DOFFE)[lane] - keys[4][c] * z[4][c] + sum(keys[j][c] * z[j][c] for j in range(4))
            assert lanes(acc)[lane] == value
    return gas


# ---------------------------------------------------------------- KT1a: a column of the key times a scalar

def kt1a(code, kind):
    cols = 5
    keys = [[some(Q, kind) for _ in range(8)] for _ in range(cols)]      # field 2 r: row r, index m; field 2 r + 1: row r, index m'
    z = [[some(Q, kind + j) for _ in range(2)] for j in range(cols)]
    data = bytes(32)
    for j in range(cols):
        data += word(pack(keys[j], 32)) + word(z[j][0] | z[j][1] << 64)
    (a2, a0), gas = call(code, data, 2)
    for acc, index in ((a0, 0), (a2, 1)):
        for row in range(4):
            value = (Q << 23) - keys[4][2 * row + index] * z[4][index] + sum(keys[j][2 * row + index] * z[j][index] for j in range(4))
            assert 0 < value < 1 << 64 and lanes(acc)[row] == value, (row, index)
    return gas


# ---------------------------------------------------------------- KT1b: the dot product of a row

def kt1b(code, kind):
    key = [some(Q, kind) for _ in range(8)]
    z = [some(16 * Q, kind + j) for j in range(4)]
    data = bytes(32) + word(pack(key, 32)) + word(pack(z[::-1]))
    (x,), gas = call(code, data, 1)
    assert x == sum(key[2 * j] * z[j] for j in range(4))
    return gas


# ---------------------------------------------------------------- KT2a: the product modulo X^4 - g, key at 64 bits a coefficient

def mulmod4(a, w, g):
    """The coefficients of a(X) w(X) modulo X^4 - g and q."""
    c = [0] * 4
    for i in range(4):
        for j in range(4):
            c[(i + j) % 4] += a[i] * w[j] * (g if i + j >= 4 else 1)
    return [x % Q for x in c]


def kt2a(code, kind):
    cols = 5
    g = some(Q, kind + 3)
    a = [[some(Q, kind) for _ in range(4)] for _ in range(cols)]
    w = [[some(16 * Q, kind + j) for _ in range(4)] for j in range(cols)]
    data = b""
    for j in range(cols):
        data += word(pack([x * 2**32 % Q for x in a[j]])) + word(pack(w[j]))
    data += word(g * 2**32 % Q)
    (c,), gas = call(code, data, 1)
    want = [0] * 4
    for j in range(cols):
        want = [(x + y) % Q for x, y in zip(want, mulmod4(a[j], w[j], g))]
    assert all(x < 2 * Q and x % Q == y for x, y in zip(lanes(c), want)), (lanes(c), want)
    return gas


# ---------------------------------------------------------------- KT2b: the same product from fields of 32 bits

def kt2b(code, kind):
    cols = 5
    g = some(Q, kind + 3)
    keys = [[some(Q, kind) for _ in range(8)] for _ in range(cols)]
    w = [[some(16 * Q, kind + j) for _ in range(4)] for j in range(cols)]
    data = bytes(32)
    for j in range(cols):
        data += word(pack(keys[j], 32)) + word(w[j][0] | w[j][2] << 64) + word(w[j][1] | w[j][3] << 64)
    (ee, x, oo), gas = call(code, data, 3)
    ee, x, oo = lanes(ee), lanes(x), lanes(oo)
    assert ee[3] == x[3] == oo[3] == 0
    # the product modulo X^4 - g, from the lanes of the three sums
    c = [ee[0] + g * (ee[2] + oo[1]), x[0] + g * x[2], ee[1] + oo[0] + g * oo[2], x[1]]
    want = [0] * 4
    for j in range(cols):
        want = [(u + v) % Q for u, v in zip(want, mulmod4(keys[j][:4], w[j], g))]
    assert [u % Q for u in c] == want
    return gas


# ---------------------------------------------------------------- KT2c: the same on a key that interleaves two elements in a word

def kt2c(code, kind):
    cols = 5
    g = pow(ZETA, int("{:08b}".format(32)[::-1], 2), Q)           # zetas[32]: the factors of the words 0 and 1
    bound = (1 << 32) if kind % 3 == 2 else Q                      # any field of 32 bits, or a coefficient
    keys = [[some(bound, kind + i) for i in range(8)] for _ in range(cols)]
    w = [[[some(16 * Q, kind + j + i) for i in range(4)] for _ in range(2)] for j in range(cols)]
    data = bytes(32)
    for j in range(cols):
        data += word(pack(keys[j], 32)) + word(pack(w[j][0])) + word(pack(w[j][1]))
    out, gas = call(code, data, 2)
    for half, factor in ((0, g), (1, Q - g)):
        want = [0] * 4
        for j in range(cols):
            want = [(x + y) % Q for x, y in zip(want, mulmod4(keys[j][half::2], w[j][half], factor))]
        assert lanes(out[half]) == [4 * x % Q for x in want], (kind, half)
    return gas


# ---------------------------------------------------------------- KT3: three multiplications by constants

Z3 = (1753, 3073009, 6757063)


def kt3a(code, kind):
    lo, hi = some(1 << 32, kind), some(1 << 32, kind + 1)
    (x,), gas = call(code, word(lo | hi << 128), 1)
    z = Z3[0] * Z3[1] * Z3[2]
    assert x == (hi * z % Q) | (lo * z % Q) << 128
    return gas


def kt3b(code, kind):
    v = [some(1 << 32, kind + i) for i in range(4)]
    (x,), gas = call(code, word(pack(v)), 1)
    factor = pow(-pow(2, -64, Q), 3, Q) * Z3[0] * Z3[1] * Z3[2]
    assert all(r <= Q and r % Q == u * factor % Q for r, u in zip(lanes(x), v))
    return gas


# ---------------------------------------------------------------- KT4: the same on five lanes of 51 bits

def kt4(code, kind, bound=1 << 26):
    v = [some(bound, kind + i) for i in range(5)]
    (x,), gas = call(code, word(pack(v, 51)), 1)
    factor = -pow(2, -51, Q) * Z3[1]
    kt4.wrong += sum(not (r <= Q and r % Q == u * factor % Q) for r, u in zip(lanes(x, 5, 51), v))
    return gas


kt4.wrong = 0


# ---------------------------------------------------------------- KT5: a window of z

def kt5(code, kind):
    beta, gamma1 = 78, 1 << 17
    fields = [some(1 << 18, kind + i) for i in range(12)]
    if kind % 5 == 1:
        fields = [random.choice((beta, beta + 1, 2 * gamma1 - beta - 1, 2 * gamma1 - beta, random.randrange(beta + 1, 2 * gamma1 - beta))) for _ in range(12)]
    if kind % 5 == 2:
        fields = [random.randrange(beta + 1, 2 * gamma1 - beta) for _ in range(12)]
    n = sum(f << (18 * i) for i, f in enumerate(fields))
    data = bytes(random.getrandbits(8) for _ in range(6)) + n.to_bytes(27, "little") + bytes(random.getrandbits(8) for _ in range(31))
    (w0, w1, w2, flags), gas = call(code, data, 4)
    for t, w in enumerate((w0, w1, w2)):
        assert lanes(w) == [Q + gamma1 - fields[4 * t + c] for c in range(4)]
    assert (flags != 0) == any(not beta < f < 2 * gamma1 - beta for f in fields)
    return gas


# ---------------------------------------------------------------- KT1c: from a lane a row to a word a row

def kt1c(code, kind):
    g = [[some(1 << 64, kind + i + j) for i in range(4)] for j in range(4)]
    t, gas = call(code, b"".join(word(pack(x)) for x in g), 4)
    assert [lanes(x) for x in t] == [[g[j][c] for j in range(4)] for c in range(4)]
    return gas


# ---------------------------------------------------------------- KT1d: the accumulators, the four A z of a lane by one `mul`

def kt1d(code, kind):
    t1 = [some(Q, kind) for _ in range(8)]                 # the quartet of t1 in the fields 0 to 3
    c = [some(Q, kind + 1) for _ in range(4)]
    a = [[some(Q, kind) for _ in range(4)] for _ in range(4)]          # a[m][j]: the row at the index m, column j
    z = [[some(20 * Q, kind + m) for _ in range(4)] for m in range(4)]  # z[m][j]
    row = lambda m, m2: pack([a[m][f // 2] if f % 2 == 0 else a[m2][f // 2] for f in range(8)], 32)
    data = bytes(32) + word(pack(t1, 32)) + word(c[0] | c[2] << 64) + word(c[1] | c[3] << 64)
    data += word(row(0, 2)) + word(row(1, 3))
    data += b"".join(word(pack(z[m][::-1])) for m in (0, 1, 2, 3))
    (o, e), gas = call(code, data, 2)
    for acc, (x, y) in ((e, (0, 2)), (o, (1, 3))):
        got = lanes(acc)
        assert got[1] == got[3] == 0
        for lane, m in ((0, x), (2, y)):
            assert got[lane] == lanes(DOFFE)[lane] - t1[m] * c[m] + sum(a[m][j] * z[m][j] for j in range(4))
    return gas


# ---------------------------------------------------------------- KT7: the layers of length 2 and 1, a lane a polynomial

def kt7(code, kind):
    za, zb, zc = Z3
    z = [[some(16 * Q, kind + i + j) for i in range(4)] for j in range(4)]      # z[r]: the word of the index 4 n + r
    b, gas = call(code, b"".join(word(pack(x)) for x in z), 4)
    for lane in range(4):
        z0, z1, z2, z3 = (z[r][lane] for r in range(4))
        a0, a2, a1, a3 = z0 + za * z2, z0 - za * z2, z1 + za * z3, z1 - za * z3
        want = [a0 + zb * a1, a0 - zb * a1, a2 + zc * a3, a2 - zc * a3]
        got = [lanes(x)[lane] for x in b]
        assert all(u < 20 * Q and (u - v) % Q == 0 for u, v in zip(got, want)), (got, want)
    return gas


# ---------------------------------------------------------------- KT8: c t1 in the time domain, eight terms

def kt8(code, kind):
    bias = 1024
    t1 = [some(1024, kind + i) for i in range(256)]
    f = [bias + x for x in t1] + [bias - x for x in t1] + [bias + x for x in t1]     # the indices -512 to 255
    terms = [(random.randrange(256), random.choice((1, -1))) for _ in range(8)]
    if kind % 4 == 1:
        terms = [(0, 1), (255, 1), (0, -1), (255, -1), (1, 1), (128, -1), (16, 1), (17, -1)]
    data = b"".join(x.to_bytes(2, "big") for x in f)
    # the copy of a term of sign s at the position p reads the indices m - p (m - p - 256 if s is -1), for m = 0 to 255
    for p, sign in terms:
        data += word(0x400 + 2 * (512 - p - (256 if sign < 0 else 0)))
    got, gas = call(code, data, 16)
    for w in range(16):
        for lane in range(16):
            m = 16 * w + lane
            want = 0
            for p, sign in terms:
                e = t1[m - p] if m >= p else -t1[m - p + 256]          # the coefficient m of X^p t1
                want += bias + sign * e
            assert (got[w] >> (16 * (15 - lane))) & 0xffff == want
    return gas


# ---------------------------------------------------------------- KT9: a key of 23 bits a coefficient

def kt9(code, kind):
    fields = [some(1 << 23, kind + i) for i in range(8)]
    junk = random.getrandbits(72) if kind % 2 else (1 << 72) - 1
    (out,), gas = call(code, word(pack(fields, 23) | junk << 184), 1)
    assert out == pack(fields, 32)
    return gas


UNITS = {"KT0": kt0, "KT1a": kt1a, "KT1b": kt1b, "KT1c": kt1c, "KT1d": kt1d, "KT2a": kt2a, "KT2b": kt2b, "KT2c": kt2c, "KT3a": kt3a, "KT3b": kt3b,
         "KT4": kt4, "KT5": kt5, "KT7": kt7, "KT8": kt8, "KT9": kt9}


# ---------------------------------------------------------------- the five-lane multiplication: where it stops being exact

def kt4_bound():
    """The multiplication of KT4 in Python, for multipliers up to q - 1 and lanes at their bound: the wrong lanes of
    60,000 words, for lanes below 2^25, 2^26, 2^27, 2^28."""
    ones = sum(1 << (51 * i) for i in range(5))
    low = ((1 << 25) - 1) * ones
    all5 = (1 << 255) - 1
    qinv = pow(Q, -1, 1 << 51)
    out = []
    for bits in (25, 26, 27, 28):
        bad = 0
        for _ in range(60000):
            w = random.choice((Q - 1, Q - 2, random.randrange(Q), (Q - 1) // 2, 1))
            v = [random.choice(((1 << bits) - 1, (1 << bits) - 2, random.randrange(1 << bits), 0)) for _ in range(5)]
            t = (pack(v, 51) * ((w * qinv) & ((1 << 51) - 1)) + (1 << 25) * ones) & ALL
            r = lanes((((t & (all5 ^ low)) * (Q << 204)) % all5) & low, 5, 51)
            bad += sum(not (b <= Q and b % Q == a * (-pow(2, -51, Q) * w) % Q) for a, b in zip(v, r))
        out.append(bad)
    return out


# ---------------------------------------------------------------- the multiplication of the ported kernels, in Python

def kernel_multiplication():
    """What section 1 of ARITHMETIC-RESULTS.md says of the kernels' multiplication of a word of four lanes by a
    constant: `mul` by a 64-bit constant, then the high half h of each lane to floor(h q / 2^32) in its low half
    (`and`, `mulmod` by q 2^192 modulo 2^256 - 1, `and`). Checks that the first twiddle of src/mldsa/geas/MLDSAForward.hex
    is ceil(2^64 w / q) for w = zeta^128; returns the wrong lanes of 80,000, for that kind of constant with the
    kernels' bias (2 in the high half) on lanes below 2^36, the same without the bias, and for Plantard's constant
    w q^-1 mod 2^64 (bias 1) on lanes below 2^40 and 2^42."""
    low = 0xffffffff * ONES
    code = open(os.path.join(ROOT, "src", "MLDSAForward.hex")).read()
    first = -((-pow(ZETA, 128, Q) << 64) // Q)
    assert first == 0x92e0bb0900ca2087 and "%016x" % first in code

    def reduce(t):
        return (((t & (ALL ^ low)) * (Q << 192)) % ALL) & low

    def wrong(constant, factor, bias, bits):
        bad = 0
        for _ in range(20000):
            w = random.choice((random.randrange(Q), Q - 1, 1, pow(ZETA, 128, Q)))
            v = [random.choice((0, (1 << bits) - 1, random.randrange(1 << bits))) for _ in range(4)]
            r = lanes(reduce((pack(v) * constant(w) + bias * ONES) & ALL))
            bad += sum(b % Q != a * factor(w) % Q for a, b in zip(v, r))
        return bad

    shoup = lambda w: -((-w << 64) // Q)
    plantard = lambda w: (w * pow(Q, -1, 1 << 64)) & M64
    minus = lambda w: -pow(2, -64, Q) * w
    return (wrong(shoup, lambda w: w, 2 << 32, 36), wrong(shoup, lambda w: w, 0, 36),
            wrong(plantard, minus, 1 << 32, 40), wrong(plantard, minus, 1 << 32, 42))


# ---------------------------------------------------------------- the ported forward kernel without its last two layers

ZETA = 1753


def zetas():
    return [pow(ZETA, int("{:08b}".format(k)[::-1], 2), Q) for k in range(256)]


def ntt_layers(a, least):
    """The forward transform of FIPS 204 (Algorithm 41), stopped after the layer of length `least`."""
    a, z, m, length = list(a), zetas(), 0, 128
    while length >= least:
        for start in range(0, 256, 2 * length):
            m += 1
            for j in range(start, start + length):
                t = z[m] * a[j + length] % Q
                a[j + length], a[j] = (a[j] - t) % Q, (a[j] + t) % Q
        length //= 2
    return a


def forward_words_code():
    """src/mldsa/geas/MLDSAForward.hex with each evaluation of a word at its four roots (three times `dup, dup, push, mul, mod,
    push, mstore`, then `push, mul, mod, push, mstore`: it takes the word and a copy of q under it) replaced by a
    store of the word at 32 n and a `pop`, and its `return` by one of the 64 words. Not a program of the
    repository: what the first six layers of the ported kernel cost alone, and a check that they act on each lane
    for itself."""
    code = bytes.fromhex(open(os.path.join(ROOT, "src", "MLDSAForward.hex")).read().strip())
    ins, pc = [], 0
    while pc < len(code):
        n = code[pc] - 0x5f if 0x60 <= code[pc] <= 0x7f else 0
        ins.append((code[pc], code[pc + 1:pc + 1 + n]))
        pc += 1 + n
    ops = [op for op, _ in ins]
    push = lambda op: 0x5f <= op <= 0x7f
    out, i, words = bytearray(), 0, 0
    while i < len(ins):
        shape = ops[i:i + 26]
        if (len(shape) == 26 and all(0x80 <= shape[k] <= 0x8f and shape[k + 1] == 0x81 and push(shape[k + 2]) and shape[k + 3:k + 5] == [0x02, 0x06]
                                     and push(shape[k + 5]) and shape[k + 6] == 0x52 for k in (0, 7, 14))
                and push(shape[21]) and shape[22:24] == [0x02, 0x06] and push(shape[24]) and shape[25] == 0x52):
            n, rest = divmod(int.from_bytes(ins[i + 24][1], "big"), 64)        # the last store is at 64 n
            assert rest == 0 and n < 64
            at = (32 * n).to_bytes(2, "big")
            out += b"\x61" + at + b"\x52\x50"                                # push2 32 n, mstore, pop
            i, words = i + 26, words + 1
        else:
            out += bytes([ops[i]]) + ins[i][1]
            i += 1
    assert words == 64 and out.endswith(bytes.fromhex("6110006008f3"))          # push2 4096, push1 8, return
    return (out[:-6] + bytes.fromhex("6108005ff3")).hex()                       # push2 2048, push0, return


def forward_words(cases):
    code = forward_words_code()
    static, big = static_gas(bytes.fromhex(code))
    charged = set()
    for kind in range(cases):
        coefficients = [some(2 * Q, kind + i) for i in range(256)]
        out, gas = call(code, b"".join(word(pack(coefficients[4 * n:4 * n + 4])) for n in range(64)), 64)
        got = [x for w in out for x in lanes(w)]
        assert all(x < 16 * Q for x in got) and [x % Q for x in got] == ntt_layers(coefficients, 4)
        charged.add(gas)
    assert len(charged) == 1
    return static, charged.pop(), big


def main(cases):
    random.seed(20261219)
    for name, check in UNITS.items():
        code = assemble(name)
        static, big = static_gas(bytes.fromhex(code))
        charged = {check(code, kind) for kind in range(cases)}
        assert len(charged) == 1, "the gas of a straight-line unit does not depend on its input"
        print("%-5s %5d gas of instructions (%d charged with memory), %2d mul, %2d mulmod, %2d mod, %d cases" % (
            name, static, charged.pop(), big[2], big[9], big[6], cases))
    assert kt4.wrong == 0, "KT4 is wrong on lanes below 2^26"
    bound = kt4_bound()
    assert bound[:2] == [0, 0] and bound[3] > 0
    print("the multiplication of KT4, in Python, 300,000 lanes at each bound: %d, %d, %d, %d wrong below 2^25, 2^26, 2^27, 2^28" % tuple(bound))
    exact = kernel_multiplication()
    assert exact[0] == 0 and exact[2] == 0 and exact[1] > 0 and exact[3] > 0
    print("the kernels' multiplication, in Python, 80,000 lanes each: %d wrong below 2^36 with their constant and bias, %d without the bias; "
          "%d wrong below 2^40 with Plantard's constant, %d below 2^42" % exact)
    static, charged, big = forward_words(max(20, cases // 2))
    print("the first six layers of src/mldsa/geas/MLDSAForward.hex alone (its evaluations at the roots replaced by stores): "
          "%d gas of instructions (%d charged), %d mul, %d mulmod, %d mod, %d cases" % (static, charged, big[2], big[9], big[6], max(20, cases // 2)))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 200)
