#!/usr/bin/env python3
"""Writes the routines of src/p521/geas/lib/P521Field.eas: the field of P-521 and the points of the curve, in geas.

    python3 tools/p521_gen.py            writes src/p521/geas/lib/P521Field.eas
    python3 tools/p521_gen.py --check    fails if the file is not what this script writes
    python3 tools/p521_gen.py --gas      prints the gas of each straight part, as this script counts it

The arithmetic is that of the file's header: five limbs of 105 bits, 2^525 = 16 modulo p, columns carried from 0 up.
What this script decides is where each value is between two products, and the order of the instructions:

- An element that the next products use is left on the stack, in variables, and not written to memory and read
  back: the arrangement of src/p521/yul/lib/P521Field.yul, whose routines keep the same elements on the stack.
- A product reads its operands from the stack (DUP) in the columns 0 to 3, and uses each up in column 4, where it is
  read for the last time: a SWAP brings the partner of the operand under the top, and the MUL takes both, so that no
  operand is left to POP. The limbs l0 and l1 (all four, for a product left in variables), which the last carry
  changes, are put below the operands as they are computed, in the places of operands that come up, so that the
  operands are together at the top when column 4 uses them.
- A difference a + 2^k p - b starts from 2^k p - b, which is not negative for the b that the routines subtract:
  the sum of the terms is then added to it without a SWAP. (This script does not follow the sizes of the words:
  that they are as the header of the file says was checked on the assembled code, by intervals, in the audit of
  2026-12-24, with the y of up to 2 M a limb that src/p521/geas/P521H.eas gives.)

Every value is the one the earlier routines computed (and the Yul computes): the same products, sums and
differences of the same limbs, added in another order, all of them below 2^256 (the bounds of the header).
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILE = os.path.join(ROOT, "src", "p521", "geas", "lib", "P521Field.eas")
M = (1 << 105) - 1
M4 = (1 << 101) - 1
NAMES = "RX RY RZ RU1 RS1 RZF RX2 RY2 RZ2 RZZ2 RZZZ2 T0 T1 T2 T3 T4 T5 T6 RD RR OPA OPB RES".split()
ADDR = {n: 0xc40 + 160 * i for i, n in enumerate(NAMES)}
CONST = {"M": M, "M4": M4, "INF": 0x20, **ADDR}
GAS = {"add": 3, "sub": 3, "mul": 5, "and": 3, "or": 3, "xor": 3, "eq": 3, "iszero": 3, "shl": 3, "shr": 3,
       "mload": 3, "mstore": 3, "pop": 2, "jump": 8, "jumpi": 10, "jumpdest": 1}
COL = 40


class Item:
    """A value on the stack. Copies made by DUP are the same Item: geas wants the same name for the same value."""
    __slots__ = ("name", "role")

    def __init__(self, name, role=None):
        self.name, self.role = name, role

    def __repr__(self):
        return self.name


def value(expr):
    return eval(expr.replace("<<", " << "), {}, dict(CONST))


class Asm:
    """Instructions and the stack each leaves, top first, as geas checks them; gas and bytes as they add up."""

    def __init__(self, stack=()):
        self.st = [s if isinstance(s, Item) else Item(s) for s in stack]
        self.lines, self.gas, self.size = [], 0, 0

    def say(self):
        return "[" + ", ".join(i.name for i in self.st) + "]"

    def emit(self, ins, gas, size=1):
        self.gas += gas
        self.size += size
        self.lines.append(("    " + ins).ljust(COL) + "; " + self.say())

    def note(self, text):
        self.lines.append("    ;; " + text)

    def raw(self, text):
        self.lines.append(text)

    def depth(self, item):
        for k, x in enumerate(self.st):
            if x is item:
                return k
        raise KeyError(item.name)

    def push(self, expr, name=None, role=None):
        v = value(expr)
        it = Item(expr if name is None else name, role)
        self.st.insert(0, it)
        self.emit("push " + expr, 2 if v == 0 else 3, 1 + (v.bit_length() + 7) // 8)
        return it

    def dup(self, item):
        k = self.depth(item) + 1
        assert k <= 16, "too deep: %s at %d in %s" % (item, k, self.say())
        self.st.insert(0, item)
        self.emit("dup%d" % k, 3)
        return item

    def swap(self, k):
        assert 1 <= k <= 16 and k < len(self.st), (k, self.say())
        self.st[0], self.st[k] = self.st[k], self.st[0]
        self.emit("swap%d" % k, 3)

    def op(self, ins, n, name, role=None):
        del self.st[:n]
        it = Item(name, role)
        self.st.insert(0, it)
        self.emit(ins, GAS[ins])
        return it

    def copy(self, item):
        """DUP of `item` as another Item of the same name: a copy that is used up on its own."""
        k = self.depth(item) + 1
        assert k <= 16, "too deep: %s at %d in %s" % (item, k, self.say())
        it = Item(item.name)
        self.st.insert(0, it)
        self.emit("dup%d" % k, 3)
        return it

    def pop(self):
        del self.st[0]
        self.emit("pop", 2)

    def load(self, base, i, name, role=None):
        self.push(at(base, i), "at")
        return self.op("mload", 1, name, role)

    def store(self, base, i):
        self.push(at(base, i), "at")
        del self.st[:2]
        self.emit("mstore", 3)

    def top_to(self, item):
        """SWAP `item` to the top (what was there takes its place)."""
        k = self.depth(item)
        if k:
            self.swap(k)


def at(base, i):
    return base if i == 0 else "%s + 32*%d" % (base, i)


# ---- products

def mul_column(k):
    """Column k (0 to 3) of a product: the terms of the high part, times 16, and those of the low part."""
    return [(i, k + 5 - i) for i in range(k + 1, 5)], [(i, k - i) for i in range(k + 1)]


# Column k (0 to 4) of a square, as the earlier routines computed it: ('m', i, j) is a[i] a[j], ('+', ..) a sum,
# ('<<', n, t) the term times 2^n.
SQUARE = [
    ("+", ("<<", 5, ("+", ("m", 1, 4), ("m", 2, 3))), ("m", 0, 0)),
    ("+", ("<<", 4, ("m", 3, 3)), ("<<", 1, ("+", ("m", 0, 1), ("<<", 4, ("m", 2, 4))))),
    ("+", ("<<", 1, ("+", ("<<", 4, ("m", 3, 4)), ("m", 0, 2))), ("m", 1, 1)),
    ("+", ("<<", 1, ("+", ("m", 1, 2), ("m", 0, 3))), ("<<", 4, ("m", 4, 4))),
    ("+", ("<<", 1, ("+", ("m", 1, 3), ("m", 0, 4))), ("m", 2, 2)),
]


def evaluate(a, tree, A, B, name="p"):
    """Computes `tree` on the top of the stack, reading the operands with DUP; the result is named `name`."""
    if tree[0] == "m":
        a.dup(B[tree[2]])
        a.dup(A[tree[1]])
        return a.op("mul", 2, name)
    if tree[0] == "<<":
        evaluate(a, tree[2], A, B)
        a.push(str(tree[1]))
        return a.op("shl", 2, name)
    evaluate(a, tree[1], A, B)
    for n, t in enumerate(tree[2:]):
        evaluate(a, t, A, B)
        r = a.op("add", 2, name if n == len(tree) - 3 else "p")
    return r


def product(a, A, B=None, *, store=None, keep=None, used=(), start=None, names="c"):
    """A B (or A^2 if B is None) of the elements whose limbs A and B are on the stack. `used`: the limbs of A and
    B that this product reads for the last time, which column 4 uses up (the others stay). The limbs of the
    result are written at `store` (a place of memory) or left on the stack (keep: their names), or both.
    start(a, k): pushes the number with which column k starts (2^k p - b), if there is one."""
    square = B is None
    if square:
        B = A
    used = set(x for x in used if x in A or x in B)
    held = 4 if keep else 2                     # the limbs that stay on the stack until the last carry
    deep = len(used) >= held
    limbs = []
    cy = None
    for k in range(4):
        base = cy
        if start:
            s = start(a, k)
            base = s if base is None else a.op("add", 2, "cy")
        last = "p" if base is not None else names + str(k)
        if square:
            evaluate(a, SQUARE[k], A, B, last)
        else:
            high, low = mul_column(k)
            if high:
                for n, (i, j) in enumerate(high):
                    a.dup(B[j])
                    a.dup(A[i])
                    a.op("mul", 2, "p")
                    if n:
                        a.op("add", 2, "p")
                a.push("4")
                a.op("shl", 2, "p")
            for n, (i, j) in enumerate(low):
                a.dup(B[j])
                a.dup(A[i])
                a.op("mul", 2, "p" if n < len(low) - 1 or not high else last)
                if n or high:
                    a.op("add", 2, "p" if n < len(low) - 1 else last)
        if base is not None:
            a.op("add", 2, names + str(k))
        c = a.st[0]
        if k < 2 or keep:
            limbs.append(hold(a, c, k, used, deep, held, keep[k] if keep and k >= 2 else "l%d" % k))
        else:
            a.dup(c)
            a.push("M")
            a.op("and", 2, "l%d" % k)
            a.store(store, k)
        a.push("105")
        cy = a.op("shr", 2, "cy")
    # column 4
    if start:
        start(a, 4)
        a.op("add", 2, "cy")
    if square:
        last_square(a, A, used)
    else:
        last_product(a, A, B, used)
    return carry(a, limbs, store, keep)


def hold(a, c, k, used, deep, held, name):
    """The limb k of the column c on the top, kept on the stack for the last carry. If enough operands are used up
    (deep), it takes the place of one of them, which comes up: the limbs end below the operands, l0 first, and
    column 4 finds the operands together at the top. If not, it goes under the carry: [c, l0, l1] and then
    [c, l3, l2, l0, l1]."""
    if deep:
        free = [x for x in a.st if x in used]
        target = free[len(free) - 1 - (held - 1 - k)]
        d = a.depth(target)
        a.swap(d)
        a.push("M")
        a.dup(c)
        l = a.op("and", 2, name, "limb")
        a.swap(d + 1)
        return l
    a.dup(c)
    a.push("M")
    l = a.op("and", 2, name, "limb")
    if k == 1:
        a.swap(2)
    a.swap(1)
    return l


def last_product(a, A, B, used):
    """Column 4 of A B on top of the carry: each pair a[i] b[4-i] once, the operands in `used` used up."""
    pairs = [(A[i], B[4 - i]) for i in range(5)]
    a.st[0].role = "sum"                        # the carry, to which the products are added
    while pairs:
        s = a.st[1]
        if s.role == "sum":
            a.op("add", 2, "c4", "sum")
            continue
        pair = next((p for p in pairs if s in p and s in used), None)
        if pair is None:
            break
        partner = pair[1] if pair[0] is s else pair[0]
        pairs.remove(pair)
        if partner in used:
            a.swap(a.depth(partner))
            a.op("mul", 2, "p" if pairs or a.st[2].role == "sum" else "c4", "sum")
        else:
            a.swap(1)
            a.dup(partner)
            a.op("mul", 2, "p")
            a.op("add", 2, "c4", "sum")
    for x, y in pairs:                          # the pairs whose operands both stay
        assert x not in used and y not in used, ("column 4 cannot use up", x, y, a.say())
        a.dup(y)
        a.dup(x)
        a.op("mul", 2, "p")
        a.op("add", 2, "c4", "sum")
    while len(a.st) > 1 and a.st[1].role == "sum":
        a.op("add", 2, "c4", "sum")
    assert not any(x.role == "sum" for x in a.st[1:]), a.say()


def last_square(a, A, used):
    """Column 4 of A^2 on top of the carry: 2 (a1 a3 + a0 a4) + a2^2, the operands in `used` used up."""
    if not any(x in used for x in A):
        evaluate(a, SQUARE[4], A, A)
        a.op("add", 2, "c4")
        return
    assert all(x in used for x in A)
    plan = square_plan(a, A)
    for n, step in enumerate(plan):
        if step[0] == "swap":
            a.swap(step[1])
        elif step[0] == "dup":
            a.dup(a.st[step[1] - 1])
        elif step[0] == "mul":
            a.op("mul", 2, "p")
        elif step[0] == "add":
            a.op("add", 2, "c4" if n == len(plan) - 1 else "p")
        elif step[0] == "shl":
            a.push("1")
            a.op("shl", 2, "p")


def square_plan(a, A):
    """The cheapest instructions for column 4 of a square whose operands are used up, found by a search: the
    region is the carry and the five operands, at the top of the stack in some order."""
    import heapq
    region = a.st[:6]
    assert set(region[1:]) == set(A), a.say()
    index = {x: i for i, x in enumerate(A)}
    # symbols: ('a', i) an operand; ('s', frozenset of terms, inner) a sum: terms 'c' the carry, (1,3), (0,4), (2,2)
    start = tuple([("s", frozenset(["c"]), False)] + [("a", index[x]) for x in region[1:]])
    goal_terms = frozenset(["c", (1, 3), (0, 4), (2, 2)])
    cost_of = {"swap": 3, "dup": 3, "mul": 5, "add": 3, "shl": 6}
    best = {start: 0}
    heap = [(0, 0, start, ())]
    n = 0
    while heap:
        g, _, st, path = heapq.heappop(heap)
        if best.get(st, 1 << 30) < g:
            continue
        if len(st) == 1 and st[0][0] == "s" and st[0][1] == goal_terms and not st[0][2]:
            return path
        moves = []
        for k in range(1, len(st)):
            s2 = list(st)
            s2[0], s2[k] = s2[k], s2[0]
            moves.append((("swap", k), tuple(s2)))
        if st[0] == ("a", 2) and ("a", 2) not in st[1:]:
            moves.append((("dup", 1), (st[0],) + st))
        if len(st) >= 2:
            x, y = st[0], st[1]
            if x[0] == "a" and y[0] == "a":
                t = tuple(sorted((x[1], y[1])))
                if t in ((1, 3), (0, 4)):
                    moves.append((("mul",), (("s", frozenset([t]), True),) + st[2:]))
                if t == (2, 2):
                    moves.append((("mul",), (("s", frozenset([t]), False),) + st[2:]))
            if x[0] == "s" and y[0] == "s" and x[2] == y[2]:
                moves.append((("add",), (("s", x[1] | y[1], x[2]),) + st[2:]))
        if st[0][0] == "s" and st[0][2] and st[0][1] == frozenset([(1, 3), (0, 4)]):
            moves.append((("shl",), (("s", st[0][1], False),) + st[1:]))
        for m, s2 in moves:
            g2 = g + cost_of[m[0]]
            if g2 < best.get(s2, 1 << 30) and g2 < 60:
                best[s2] = g2
                n += 1
                heapq.heappush(heap, (g2, n, s2, path + (m,)))
    raise AssertionError("no plan for column 4 of a square")


def carry(a, limbs, store, keep):
    """The last carry: from the column 4 on the top, l4 keeps 101 bits and the rest goes to l0, whose carry goes
    to l1. Writes the limbs at `store`, leaves them on the stack if `keep` (their names), or both."""
    c4 = a.st[0]
    l0, l1 = limbs[0], limbs[1]
    if not keep:
        assert a.st[1] is l0 and a.st[2] is l1, a.say()
        a.dup(c4)
        a.push("M4")
        a.op("and", 2, "l4")
        a.store(store, 4)
        a.push("101")
        a.op("shr", 2, "cy")
        c = a.op("add", 2, "c")
        a.dup(c)
        a.push("M")
        a.op("and", 2, "l0")
        a.store(store, 0)
        a.push("105")
        a.op("shr", 2, "cy")
        a.op("add", 2, "l1")
        a.store(store, 1)
        return None
    a.dup(c4)
    a.push("101")
    a.op("shr", 2, "cy")
    a.swap(1)
    a.push("M4")
    r4 = a.op("and", 2, keep[4])                # [l4, cy, ..]
    a.swap(a.depth(l0))                         # [l0, cy, .., l4, ..]
    c = a.op("add", 2, "c")
    a.dup(c)
    a.push("105")
    a.op("shr", 2, "cy")
    a.swap(1)
    a.push("M")
    r0 = a.op("and", 2, keep[0])                # [l0', cy, ..]
    a.swap(a.depth(l1))                         # [l1, cy, .., l0', ..]
    r1 = a.op("add", 2, keep[1])
    for i in (2, 3):
        limbs[i].role = None
    out = [r0, r1, limbs[2], limbs[3], r4]
    if store:
        for i in sorted(range(5), key=lambda i: a.depth(out[i])):
            a.dup(out[i])
            a.store(store, i)
    return out


# ---- the routines

def names(e):
    return ["%s%d" % (e, i) for i in range(5)]


def element(a, base, e):
    """The limbs of the element at `base`, read from memory: the last on the top."""
    return [a.load(base, i, "%s%d" % (e, i)) for i in range(5)]


def diff(a, k, e, terms):
    """Pushes 2^e p - sum of the 2^s b[k] for (b, s) in terms, limb k: 2^e M (2^e M4 for limb 4) minus limbs that
    are carried, which is not negative (2^e > 1 + the sum of the 2^s, and a carried limb is at most M + 2^51). b is
    an element in memory, or the limb itself, an Item on the stack."""
    for n, (base, s) in enumerate(terms):
        if isinstance(base, Item):
            a.dup(base)
        else:
            a.load(base, k, "b")
        if s:
            a.push(str(s))
            a.op("shl", 2, "b")
        if n:
            a.op("add", 2, "b")
    a.push("%s << %d" % ("M4" if k == 4 else "M", e))
    return a.op("sub", 2, "k")


def jump(a):
    del a.st[0]
    a.emit("jump", 8)


def label(a, name):
    a.raw((name + ":").ljust(COL) + "; " + a.say())


def multiply(a):
    a.raw(";;; RES = OPA OPB, for operands whose limbs are carried: what a program multiplies outside the routines")
    a.raw(";;; of points.")
    label(a, "Multiply")
    B = element(a, "OPB", "b")
    A = element(a, "OPA", "a")
    product(a, A, B, store="RES", used=A + B)
    jump(a)


def double(a, inline=False):
    if inline:
        double_body(a)
        return
    a.raw(""";;; The point becomes its double; it is not the point at infinity. With X, Y, Z carried:
;;;
;;;     T = 3 (X - Z^2) (X + Z^2)    X' = T^2 - 8 X Y^2    Y' = T (4 X Y^2 - X') - 8 Y^4    Z' = 2 Y Z
;;;
;;; Z' is not zero: the curve has no point of order 2 (its order is odd), so Y is not zero. Y^2, Z^2 and T stay on
;;; the stack (s, w, t), and so do the limbs of Z between Z' and Z^2.""")
    label(a, "Double")
    double_body(a)
    jump(a)


def double_body(a):
    a.note("s = Y^2, on the stack")
    Y = element(a, "RY", "y")
    s = product(a, Y, keep=names("s"), used=Y)
    a.note("T4 = s^2 = Y^4")
    product(a, s, store="T4")
    a.note("q = X s = X Y^2, on the stack until X' and Y'")
    X = element(a, "RX", "x")
    q = product(a, X, s, keep=names("q"), used=X + s)
    a.note("Z = 2 Y Z: the limbs of Z stay")
    z = element(a, "RZ", "z")
    dy = []
    for i in range(5):
        a.load("RY", i, "y")
        a.push("1")
        dy.append(a.op("shl", 2, "dy%d" % i))
    product(a, dy, z, store="RZ", used=dy)
    a.note("w = Z^2, on the stack")
    w = product(a, z, keep=names("w"), used=z)
    a.note("m = 3 (X + 2 p - w) and n = X + w, limb by limb")
    m, n = [None] * 5, [None] * 5
    for i in sorted(range(5), key=lambda i: a.depth(w[i])):
        a.top_to(w[i])
        x = a.load("RX", i, "x")
        a.dup(w[i])
        a.dup(x)
        n[i] = a.op("add", 2, "n%d" % i)
        a.swap(2)
        a.push("M4 << 1" if i == 4 else "M << 1")
        a.op("sub", 2, "k")
        a.op("add", 2, "k")
        a.push("3")
        m[i] = a.op("mul", 2, "m%d" % i)
    a.note("t = m n = 3 (X - Z^2) (X + Z^2), on the stack")
    t = product(a, m, n, keep=names("t"), used=m + n)
    a.note("X = t^2 - 8 q")
    product(a, t, store="RX", start=lambda a, k: diff(a, k, 4, [(q[k], 3)]))
    a.note("Y = t (4 q - X) - 8 T4: d = 4 q + 2 p - X")
    d = [None] * 5
    for i in sorted(range(5), key=lambda i: a.depth(q[i])):
        a.top_to(q[i])
        a.push("2")
        a.op("shl", 2, "b")
        a.push("M4 << 1" if i == 4 else "M << 1")
        a.op("add", 2, "b")
        a.load("RX", i, "x")
        a.swap(1)
        d[i] = a.op("sub", 2, "d%d" % i)
    product(a, t, d, store="RY", used=t + d, start=lambda a, k: diff(a, k, 4, [("T4", 3)]))


def is_zero(a, d=None):
    """Whether the element D is zero modulo p, on the top: the code of the routine IsZero. D is at RD, or its limbs
    are the Items d on the stack (read with DUP)."""
    read = (lambda i: a.load("RD", i, "d%d" % i)) if d is None else (lambda i: a.dup(d[i]))
    a.note("the limbs n0 to n4 of a number below 2^521 + 2^105 that is D modulo p")
    d0 = read(0)
    a.dup(d0)
    a.push("M")
    a.op("and", 2, "n0")
    a.swap(1)
    a.push("105")
    a.op("shr", 2, "cy")
    for i in range(1, 5):
        read(i)
        c = a.op("add", 2, "c")
        a.dup(c)
        a.push("M4" if i == 4 else "M")
        a.op("and", 2, "n%d" % i)
        a.swap(2)
        a.swap(1)
        a.push("101" if i == 4 else "105")
        a.op("shr", 2, "cy")
    a.op("add", 2, "n0")
    a.note("it is zero if they are all zero")
    n0 = a.st[0]
    a.dup(n0)
    for k in (3, 4, 5, 6):
        a.dup(a.st[k - 1])
        a.op("or", 2, "any")
    a.op("iszero", 1, "is0")
    a.note("and it is p if they are the limbs of p, M four times and M4")
    a.swap(5)
    a.op("and", 2, "all")
    a.swap(1)
    a.push("M ^ M4", "pad")
    a.op("or", 2, "n4 | pad")
    a.op("and", 2, "all")
    a.op("and", 2, "all")
    a.op("and", 2, "all")
    a.push("M")
    a.op("eq", 2, "isp")
    return a.op("or", 2, "zero")


def is_zero_routine(a):
    a.raw(""";;; Whether the element at RD is zero modulo p: its limbs are below 2^200, not carried. One pass of carries, the
;;; last limb keeping 101 bits and its carry going to limb 0, gives limbs n1, n2, n3 below 2^105, n4 below 2^101
;;; and n0 below 2^105 + 2^100, of a number that is D modulo p and below 2 p: it is 0 or p. It is 0 if the limbs
;;; are all zero. It is p if they are the limbs of p: p has no other limbs here, since n0 is below 2^106 - 1.""")
    label(a, "IsZero")
    is_zero(a)
    a.swap(1)
    jump(a)


def copy(a, to, frm, size):
    a.push(str(size))
    a.push(frm)
    a.push(to)
    del a.st[:3]
    a.emit("mcopy", 3 + 3 * ((size + 31) // 32))


def mixed(a):
    a.raw(""";;; The point becomes its sum with the point (x2, y2) at RX2, RY2, which is not the point at infinity and has
;;; z = 1. If the point is the point at infinity, it becomes (x2, y2, 1).""")
    label(a, "AddMixed")
    a.push("INF", "at")
    a.op("mload", 1, "inf")
    del a.st[0]
    a.emit("jumpi @AddMixedFirst", 10, 3)
    a.note("U1 = X and S1 = Y are where they are; ZF = Z")
    copy(a, "RZF", "RZ", 160)
    a.emit("jump @AddCore", 8, 3)
    a.st = [Item("ret")]
    label(a, "AddMixedFirst")
    copy(a, "RX", "RX2", 320)
    a.push("1")
    a.push("RZ")
    del a.st[:2]
    a.emit("mstore", 3)
    a.push("128")
    a.st.insert(0, Item("size"))
    a.emit("calldatasize", 2)
    a.push("RZ + 32")
    del a.st[:3]
    a.emit("calldatacopy", 3 + 12)
    a.push("0")
    a.push("INF")
    del a.st[:2]
    a.emit("mstore", 3)
    jump(a)


def full(a):
    a.raw(""";;; The point becomes its sum with the point (X2, Y2, Z2) at RX2, RY2, RZ2, which is not the point at infinity:
;;; RZZ2 and RZZZ2 are the square and the cube of Z2. If the point is the point at infinity, it becomes that one.
;;; The point is brought to the other's z, U1 = X Z2^2 and S1 = Y Z2^3, and the rest is the addition of a point
;;; with z = 1, the new Z having the factor Z Z2 in place of Z.""")
    label(a, "AddFullFirst")
    copy(a, "RX", "RX2", 480)
    a.push("0")
    a.push("INF")
    del a.st[:2]
    a.emit("mstore", 3)
    jump(a)
    a.st = [Item("ret")]
    a.raw("")
    label(a, "AddFull")
    a.push("INF", "at")
    a.op("mload", 1, "inf")
    del a.st[0]
    a.emit("jumpi @AddFullFirst", 10, 3)
    for what, x, y, out in (("U1 = X ZZ2, in the place of X", "RX", "RZZ2", "RX"), ("S1 = Y ZZZ2, in the place of Y", "RY", "RZZZ2", "RY"), ("ZF = Z Z2", "RZ", "RZ2", "RZF")):
        a.note(what)
        B = element(a, y, "b")
        A = element(a, x, "a")
        product(a, A, B, store=out, used=A + B)
    a.emit("jump @AddCore", 8, 3)


def core(a):
    a.raw(""";;; The addition of the point (U1, S1) at RX, RY, with the factor ZF of its z at RZF, and of the point (X2, Y2)
;;; with z = 1: U2 = X2 Z^2, S2 = Y2 Z^3, H = U2 - U1, R = S2 - S1, and
;;;
;;;     X' = R^2 - H^3 - 2 U1 H^2    Y' = R (U1 H^2 - X') - S1 H^3    Z' = ZF H
;;;
;;; Z^3, S2 and U2 stay on the stack (e, s, u), and so do R and H from where they are computed to the end, H^2 and
;;; H^3 (t, f), and the limbs of Z between two products.""")
    label(a, "AddCore")
    a.note("T0 = Z^2: the limbs of Z stay")
    z = element(a, "RZ", "z")
    product(a, z, store="T0")
    a.note("e = Z T0 = Z^3, on the stack")
    w = element(a, "T0", "w")
    e = product(a, w, z, keep=names("e"), used=w + z)
    a.note("s = Y2 e = S2, on the stack")
    y = element(a, "RY2", "y")
    s = product(a, y, e, keep=names("s"), used=y + e)
    a.note("R = s + 2 p - S1, on the stack")
    r = [None] * 5
    for i in sorted(range(5), key=lambda i: a.depth(s[i])):
        a.top_to(s[i])
        a.load("RY", i, "b")
        a.push("M4 << 1" if i == 4 else "M << 1")
        a.op("sub", 2, "k")
        r[i] = a.op("add", 2, "r%d" % i)
    a.note("u = X2 T0 = U2, on the stack")
    v = element(a, "T0", "v")
    x = element(a, "RX2", "x")
    u = product(a, x, v, keep=names("u"), used=x + v)
    a.note("H = u + 2 p - U1, on the stack")
    h = [None] * 5
    for i in sorted(range(5), key=lambda i: a.depth(u[i])):
        a.top_to(u[i])
        a.load("RX", i, "b")
        a.push("M4 << 1" if i == 4 else "M << 1")
        a.op("sub", 2, "k")
        h[i] = a.op("add", 2, "h%d" % i)
    a.note("is H zero?")
    is_zero(a, h)
    del a.st[0]
    same = list(a.st)
    a.emit("jumpi @AddSameX", 10, 3)
    a.note("t = H^2, on the stack: H stays, and a copy of it")
    hc = [a.copy(h[i]) for i in range(5)]
    t = product(a, hc, keep=names("t"))
    a.note("T5 = U1 t = U1 H^2, which is V")
    u1 = element(a, "RX", "u")
    product(a, u1, t, store="T5", used=u1)
    a.note("T4 = t H = H^3, in memory and on the stack (f)")
    f = product(a, t, hc, store="T4", keep=names("f"), used=t + hc)
    a.note("T6 = S1 f = S1 H^3")
    s1 = element(a, "RY", "s")
    product(a, s1, f, store="T6", used=s1 + f)
    a.note("Z = ZF H")
    zf = element(a, "RZF", "z")
    product(a, zf, h, store="RZ", used=zf + h)
    a.note("X = R^2 - T4 - 2 T5: R stays")
    product(a, r, store="RX", start=lambda a, k: diff(a, k, 2, [("T4", 0), ("T5", 1)]))
    a.note("Y = R (T5 - X) - T6: d = T5 + 2 p - X")
    d = []
    for i in range(5):
        a.load("RX", i, "x")
        a.load("T5", i, "b")
        a.push("M4 << 1" if i == 4 else "M << 1")
        a.op("add", 2, "b")
        d.append(a.op("sub", 2, "d%d" % i))
    product(a, r, d, store="RY", used=r + d, start=lambda a, k: diff(a, k, 1, [("T6", 0)]))
    jump(a)
    a.raw("")
    a.raw(""";;; The two points have the same x: they are the same point, and the sum is its double, or they are opposite, and
;;; the sum is the point at infinity. D = S2 - S1 is R, on the stack under H.""")
    a.st = same
    label(a, "AddSameX")
    is_zero(a, r)
    a.swap(10)
    for _ in range(10):
        a.pop()
    a.op("iszero", 1, "opposite")
    del a.st[0]
    a.emit("jumpi @AddOpposite", 10, 3)
    a.note("(U1, S1, ZF) is the point (X, Y, Z), brought to the other's z by AddFull")
    copy(a, "RZ", "RZF", 160)
    a.emit("jump @Double", 8, 3)
    label(a, "AddOpposite")
    a.push("1")
    a.push("INF")
    del a.st[:2]
    a.emit("mstore", 3)
    jump(a)


def routines():
    """The four macros of the routines, as text, and the gas of each straight part."""
    out = {}
    a = Asm(["i"])
    double(a, inline=True)
    out["P521DoubleInline"] = "\n".join(a.lines)
    for macro, parts in (("P521Mixed", (double, mixed)), ("P521Full", (full,)), ("P521Core", (core,)), ("P521Zero", (is_zero_routine, multiply))):
        text = []
        for part in parts:
            a = Asm(["ret"])
            part(a)
            text += a.lines + [""]
        out[macro] = "\n".join(text).rstrip("\n")
    return out


def gas_of(part):
    a = Asm(["ret"])
    part(a)
    return a.gas, a.size


def text():
    """The file: the header and the constants as they are in it, the routines, and the table of G as it is in it."""
    old = open(FILE).read()
    head = old[:re.search(r"^#define %P521(Routines|Mixed) \{", old, re.M).start()]
    table = old[old.index(";;; The multiples (2 i + 1) G"):]
    r = routines()
    inline = r.pop("P521DoubleInline")
    body = "".join(("#define %%%s {" % m).ljust(COL) + "; [ret]\n%s\n}\n\n" % r[m] for m in r)
    whole = "#define %P521Routines {\n" + "".join("    %%%s\n" % m for m in r) + "}\n\n"
    whole += (";;; The code of Double for a program that places it where it doubles, and not a routine: the stack is [i]\n"
              ";;; there, and stays. It is the same code as Double's, without the jump there and back.\n")
    whole += "#define %P521DoubleInline {".ljust(COL) + "; [i]\n" + inline + "\n}\n\n"
    return head + body + whole + table


if __name__ == "__main__":
    if "--gas" in sys.argv:
        for part in (double, multiply, core, full, mixed, is_zero_routine):
            print("%-16s %6d gas %6d bytes (as written: both branches)" % ((part.__name__,) + gas_of(part)))
        sys.exit()
    new = text()
    if "--check" in sys.argv:
        assert open(FILE).read() == new, "src/p521/geas/lib/P521Field.eas is not what tools/p521_gen.py writes"
        print("src/p521/geas/lib/P521Field.eas is what tools/p521_gen.py writes")
        sys.exit()
    open(FILE, "w").write(new)
    print("wrote", FILE)
