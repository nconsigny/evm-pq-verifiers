#!/usr/bin/env python3
"""Writes the sources of the hinted verifier of ECDSA P-521: src/p521/geas/lib/P521HField.eas, src/p521/geas/P521H.eas and the two
programs that run their parts alone, units/P521HField.eas and units/P521HRecode.eas.

    python3 tools/p521h_gen.py            writes the four files, formats them with geas and assembles them
    python3 tools/p521h_gen.py --bounds   prints the bounds of the limbs that the routines were written with

The long parts of these sources are the same few shapes many times (25 products of limbs in 5 columns, a chain of
carries), so they are written by this script, with tools/p521h_asm.py, which gives every instruction the stack
comment that geas checks and follows, for every word of the stack, the interval of the integers that it can be:
the script stops if a sum or a product could leave a word, if a word that may be negative is shifted as a
positive one, or if a limb is stored outside the bounds that the routines read it with. What is computed, and
why it is what ref/p521h.py computes, is written in the headers of the two sources, which are part of this script.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p521h_asm import Asm, Item, WORD

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
import p521 as curve

GEAS = os.environ.get("GEAS", "/projects/.t-ls5/geas-bin/geas")

P, N = curve.P, curve.N
M, M4 = (1 << 105) - 1, (1 << 101) - 1
SPLIT = 261
POSITIONS = 272                         # the places of the digits of a scalar: 0 to 271 (267 is the last that can be taken)

# ---------------------------------------------------------------------------------------------------------------
# The bounds of the limbs, inclusive: of what a chain of carries leaves, of a y that may be an opposite
# (2 p - y, limb by limb), of a slope read in 66 bytes.
CARRIED = [(0, M), (0, M + (1 << 51)), (0, M), (0, M), (0, M4)]
LOOSE = [(0, 2 * M), (0, 2 * M), (0, 2 * M), (0, 2 * M), (0, 2 * M4)]
SLOPE = [(0, M), (0, M), (0, M), (0, M), (0, (1 << 108) - 1)]
BOUNDS = {"RX": CARRIED, "RY": LOOSE, "RX2": CARRIED, "RY2": LOOSE, "T0": CARRIED}
PTR = (0, 1 << 32)                      # a place in the calldata

MUTANT = None                           # for the tests: a name, and the program is written without one of its tests


def mutant(name):
    return MUTANT == name


OFF = 130                               # a chain adds 2^130 p to what it carries: -2^130 in column 0, 2^231 in column 4
NEG = "NEG_OFF"                         # (1 << 256) - (1 << OFF)
NEG3 = "NEG_OFF3"                       # the same, less 3
TOP = "TOP_OFF"                         # 1 << (OFF + 101)
NEG_VALUE, TOP_VALUE = -(1 << OFF), 1 << (OFF + 101)


def addr(reg, k):
    return reg if k == 0 else "%s + 32*%d" % (reg, k)


def ld(a, reg, k, name):
    lo, hi = BOUNDS[reg][k]
    a.mload(addr(reg, k), name, lo, hi)


LIMB1 = [0]                             # the most that a chain leaves in a limb 1, above 2^105 - 1


def st(a, reg, k, bounds=None):
    lo, hi = (bounds or BOUNDS[reg])[k]
    if k == 1:
        LIMB1[0] = max(LIMB1[0], a.top().hi - M)
    a.mstore(addr(reg, k), lo, hi)


def names(prefix):
    return ["%s%d" % (prefix, i) for i in range(5)]


# ---------------------------------------------------------------------------------------------------------------
# The columns of a product and of a square. 2^525 is 16 modulo p: the products of limbs i and j with i + j = k + 5
# are in column k, 16 times.

def col_mul(a, A, B, k):
    """Leaves the column k of the product of the elements whose limbs are the words named A[i] and B[j]."""
    high = [(i, k + 5 - i) for i in range(5) if 0 <= k + 5 - i <= 4]
    low = [(i, k - i) for i in range(5) if 0 <= k - i <= 4]
    first = True
    for i, j in high:
        a.dup(A[i]); a.dup(B[j]); a.mul("p")
        if not first:
            a.add("p")
        first = False
    if high:
        a.shl_by(4, "p")
    for i, j in low:
        a.dup(A[i]); a.dup(B[j]); a.mul("p")
        if not first:
            a.add("p")
        first = False


def col_sqr(a, A, k):
    """Leaves the column k of the square of the element whose limbs are the words named A[i]."""
    def t(i, j):
        a.dup(A[i]); a.dup(A[j]); a.mul("p")
    if k == 0:                              # a0^2 + 32 (a1 a4 + a2 a3)
        t(1, 4); t(2, 3); a.add("p"); a.shl_by(5, "p"); t(0, 0); a.add("p")
    elif k == 1:                            # 2 (a0 a1 + 16 a2 a4) + 16 a3^2
        t(2, 4); a.shl_by(4, "p"); t(0, 1); a.add("p"); a.shl_by(1, "p"); t(3, 3); a.shl_by(4, "p"); a.add("p")
    elif k == 2:                            # 2 (a0 a2 + 16 a3 a4) + a1^2
        t(3, 4); a.shl_by(4, "p"); t(0, 2); a.add("p"); a.shl_by(1, "p"); t(1, 1); a.add("p")
    elif k == 3:                            # 2 (a0 a3 + a1 a2) + 16 a4^2
        t(0, 3); t(1, 2); a.add("p"); a.shl_by(1, "p"); t(4, 4); a.shl_by(4, "p"); a.add("p")
    else:                                   # 2 (a0 a4 + a1 a3) + a2^2
        t(0, 4); t(1, 3); a.add("p"); a.shl_by(1, "p"); t(2, 2); a.add("p")


def offset(a, k, name, neg=NEG, neg_value=NEG_VALUE):
    """The multiple of p that a chain adds: to the column 0 and to the column 4."""
    if k == 0:
        a.push(neg, neg_value, "off")
        a.add(name)
    if k == 4:
        a.push(TOP, TOP_VALUE, "off")
        a.add(name)


# ---------------------------------------------------------------------------------------------------------------
# The chains of carries. A column is a word in two's complement; its carry is taken with SAR. With the multiple
# of p that `offset` adds, the last carry is not negative.

def zstep(a, k):
    """A step of the chain that tests a zero: the column k is on the top, its carry-in added if k is not 1 (the
    carry of the column 0 is under the column 1, and is added here). The columns 0 and 1 are kept as they are, e0
    and e1, and A is the AND of the limbs 2, 3 and 4 (the last with the bits 101 to 104 set)."""
    if mutant("zero_skip_%d" % k) and k >= 2:           # a limb that the test does not look at
        if k == 2:
            a.push("M", M, "A"); a.swap(1)
        a.sar_by(105 if k < 4 else 101, "cy" if k < 4 else "c")
    elif k == 0:
        a.rename("e0")
        a.dup(1); a.sar_by(105, "cy")
    elif k == 1:                                        # [e1, cy, e0]: the column 1 without its carry-in
        a.rename("e1")
        a.dup(1); a.swap(2); a.add("t"); a.sar_by(105, "cy")
    elif k == 2:
        a.dup(1); a.mask("M", M, "A"); a.swap(1); a.sar_by(105, "cy")
    elif k == 3:
        a.swap(1); a.dup(2); a.and_("A"); a.swap(1); a.sar_by(105, "cy")
    else:
        a.swap(1); a.dup(2); a.push("M ^ M4", M ^ M4, "pad"); a.or_("t"); a.and_("A"); a.swap(1); a.sar_by(101, "c")


def zfinish(a, what, reject="Reject"):
    """[c, A, e1, e0]: with n0 the low 105 bits of e0 and n1 those of e1 and the carry of e0, the number is
    n0 + c + n1 B + .. + n4 B^4, above 0 and below 2 p, and it is 0 modulo p if it is p: n2, n3, n4 are those of
    p, which A says, and n0 + n1 B + c is 2^210 - 1. c is below 2^200, so that sum has no bit above 210 when its
    low 210 bits are ones; they are those of e0 + c + (e1 << 105), computed in a word (e0 is n0 and its carry
    times B): what leaves the word is above them. Jumps to `reject` if the number is not p."""
    assert a.top().lo >= 1 and a.top().hi < 1 << 200, a.top()        # what is carried is above 2^521
    a.swap(1); a.swap(3)                             # [e0, c, e1, A]
    a.op("add", 2, "v", None, None)                  # [e0 + c, e1, A]
    a.swap(1); a.num(105); a.op("shl", 2, "t", None, None)
    a.op("add", 2, "v", None, None)                  # [v, A]
    a.op("not", 1, "v", None, None); a.push("MASK210", (1 << 210) - 1); a.op("and", 2, "z", 0, (1 << 210) - 1)     # [z, A]
    if mutant("zero_skip_0"):
        a.push("MASK210 - M", ((1 << 210) - 1) - M); a.and_("z")
    elif mutant("zero_skip_1"):
        a.mask("M", M, "z")
    a.swap(1); a.push("M", M); a.xor("y"); a.or_("bad")
    if mutant("no_test_" + what):
        a.pop()
    else:
        a.jump_out(reject)


def sstep(a, k, reg, bounds=CARRIED):
    """A step of the chain that stores an element at `reg`: the limbs 0 and 1 are kept on the stack."""
    if k == 0:
        a.dup(1); a.mask("M", M, "n0"); a.swap(1); a.sar_by(105, "cy")
    elif k == 1:
        a.dup(1); a.mask("M", M, "n1"); a.swap(2); a.swap(1); a.sar_by(105, "cy")
    elif k < 4:
        a.dup(1); a.mask("M", M, "n"); st(a, reg, k, bounds); a.sar_by(105, "cy")
    else:
        a.dup(1); a.mask("M4", M4, "n"); st(a, reg, k, bounds); a.sar_by(101, "c")


def sfinish(a, reg, bounds=CARRIED):
    """[c, n0, n1]: 2^521 is 1, the last carry goes to the limb 0, whose carry goes to the limb 1."""
    assert a.top().lo >= 0, a.top()
    a.add("u")
    a.dup(1); a.mask("M", M, "m0"); st(a, reg, 0, bounds)
    a.shr_by(105, "uh"); a.add("m1"); st(a, reg, 1, bounds)


def slope(a, prefix, tail=None, skip=0):
    """The five limbs of the 66 bytes at ptr + skip of the calldata, low first: three words of the calldata.
    `tail` is called after each limb, which is then on the top of the stack."""
    def word(at):
        a.dup("ptr")
        if at:
            a.num(at); a.add("at")
        a.op("calldataload", 1, "w", 0, WORD - 1)
    done = tail or (lambda i: None)
    word(skip + 34)
    a.dup(1); a.mask("M", M, prefix + "0"); done(0)
    a.swap(1); a.shr_by(105, "w"); a.mask("M", M, prefix + "1"); done(1)
    word(skip + 8)
    a.dup(1); a.shr_by(2, "t"); a.mask("M", M, prefix + "2"); done(2)
    a.swap(1); a.shr_by(107, "w"); a.mask("M", M, prefix + "3"); done(3)
    word(skip)
    a.shr_by(148, prefix + "4"); done(4)


def near(a, x, t, label, skip=False):
    """Jumps to `label` if the limb 0 of the element at t is that of the element at x, or one more or one less
    modulo 2^105. Two elements whose limbs are carried and that are equal modulo p cannot avoid it: the limb 0 of
    such an element is its value modulo 2^105, the value is below 2 p, and p is -1 modulo 2^105."""
    ld(a, x, 0, "x0"); ld(a, t, 0, "t0"); a.sub("f")
    a.num(1); a.add("f"); a.mask("M", M, "f"); a.num(3); a.cmp("gt", "near")
    if skip:
        a.pop()
    else:
        a.jumpi(label)


def entry(a, label):
    a.label(label, [Item("ptr", *PTR), Item("ret")])


# ---------------------------------------------------------------------------------------------------------------
# The routines on a point (x, y) at RX, RY, the slopes being read in the calldata at ptr: [ptr, ret] -> [ptr].

def x3_chain(a, L, twice_x=False, less_t=False, plus_q=False):
    """The x of the new point: the square of the slope whose limbs are named L, less 2 x (twice_x) or less x and
    the x of the other point (less_t), plus the element at T0 (plus_q). It is carried and stored at RX, and
    d = x - x3, for the x that was there, is left on the stack, limb by limb: [d4, d3, d2, d1, d0]."""
    for k in range(5):
        col_sqr(a, L, k)
        if k:
            a.add("b")
        if plus_q:
            ld(a, "T0", k, "q"); a.add("b")
        ld(a, "RX", k, "x")
        if k >= 2:                              # the limbs 2, 3, 4 are final when they leave the chain: d needs x
            a.swap(1); a.dup(2)
        if twice_x:
            a.shl_by(1, "x2")
        a.swap(1); a.sub("b")
        if less_t:
            ld(a, "RX2", k, "t"); a.swap(1); a.sub("b")
        offset(a, k, "b")
        if k < 2:
            a.dup(1); a.mask("M", M, "n%d" % k); a.swap(1); a.sar_by(105, "cy")
        else:                                   # [b, x, .., .., d..]: d goes under the limbs 0 and 1, which change places
            a.dup(1); a.mask("M" if k < 4 else "M4", M if k < 4 else M4, "n")
            a.dup(1); st(a, "RX", k, CARRIED)
            a.swap(1); a.swap(2); a.sub("d%d" % k)
            a.swap(3); a.swap(1); a.sar_by(105 if k < 4 else 101, "cy" if k < 4 else "c")
    assert a.top().lo >= 0, a.top()
    # [c, n0, n1, d4, d3, d2]
    assert [i.name for i in a.stack[1:3]] == ["n0", "n1"], a.say()
    a.add("u")
    a.dup(1); a.mask("M", M, "m0")
    a.dup(1); ld(a, "RX", 0, "x"); a.sub("d0")
    a.swap(1); st(a, "RX", 0, CARRIED)          # [d0, u, n1, d4, d3, d2]
    a.swap(2); a.swap(1)                        # [u, n1, d0, d4, d3, d2]
    a.shr_by(105, "uh"); a.add("m1")
    a.dup(1); ld(a, "RX", 1, "x"); a.sub("d1")
    a.swap(1); st(a, "RX", 1, CARRIED)          # [d1, d0, d4, d3, d2]


def y3_chain(a, L, D):
    """The y of the new point, l d - y, carried and stored at RY."""
    for k in range(5):
        col_mul(a, L, D, k)
        if k:
            a.add("c")
        ld(a, "RY", k, "y"); a.swap(1); a.sub("c")
        offset(a, k, "c")
        sstep(a, k, "RY")
    sfinish(a, "RY")


def leave(a, slopes):
    """[ptr, ret]: the slopes are read."""
    a.num(66 * slopes); a.add("ptr"); a.swap(1); a.ret()


def exact_zero(a, back, form):
    """Calls IsZero on the element that `form` gives limb by limb, stored at RD: the stack gets the answer."""
    for k in range(5):
        form(k)
        a.mstore(addr("RD", k), 0, (1 << 200) - 1)
    under = [i.copy() for i in a.stack]
    a.label_ref(back)
    a.jump_out("IsZero", cond=False)
    a.label(back, [Item("zero", 0, 1)] + under)


def a_double(a):
    a.raw(";;; The point becomes its double; it is not the point at infinity. The slope l is read: 3 x^2 - 3 - 2 l y")
    a.raw(";;; must be zero, and x3 = l^2 - 2 x, y3 = l (x - x3) - y. The curve has no point of order 2: y is not zero,")
    a.raw(";;; and one slope only passes the test.")
    entry(a, "ADouble")
    X, L, Y, W = names("x"), names("l"), names("y"), names("w")
    a.note("w = 3 x^2 - 3, in columns, with the multiple of p of the chain")
    for k in range(5):
        ld(a, "RX", k, X[k])
    for k in range(5):
        col_sqr(a, X, k); a.num(3); a.mul(W[k])
        offset(a, k, W[k], NEG3, NEG_VALUE - 3)
    for _ in range(5):
        a.swap(5); a.pop()
    a.note("the slope")
    slope(a, "l")
    a.note("3 x^2 - 3 - 2 l y is zero")
    for k in range(5):
        ld(a, "RY", k, Y[k])
    for k in range(5):
        a.dup(W[k])
        if k > 1:
            a.add("e")
        col_mul(a, L, Y, k)
        a.shl_by(1, "p"); a.swap(1); a.sub("e")
        zstep(a, k)
    zfinish(a, "double")
    a.pop(5)
    a.note("x3 = l^2 - 2 x, and d = x - x3")
    x3_chain(a, L, twice_x=True)
    a.note("y3 = l d - y")
    y3_chain(a, L, names("d"))
    a.pop(15)
    leave(a, 1)


def chord(a, L):
    """[l.., ptr, ret], the slope of the line through the point and the other one, whose x differ: the test of
    the slope, l (xT - x) - (yT - y) = 0."""
    G = names("g")
    for k in range(5):
        ld(a, "RX", k, "x"); ld(a, "RX2", k, "t"); a.sub(G[k])
    for k in range(5):
        col_mul(a, L, G, k)
        if k > 1:
            a.add("e")
        ld(a, "RY", k, "y"); a.add("e"); ld(a, "RY2", k, "ty"); a.swap(1); a.sub("e")
        offset(a, k, "e")
        zstep(a, k)
    zfinish(a, "chord")
    a.pop(5)


def same_x(a, back):
    """The exact test of xT - x = 0 modulo p, by IsZero."""
    def form(k):
        ld(a, "RX2", k, "t"); a.push("M << 1" if k < 4 else "M4 << 1", 2 * (M if k < 4 else M4), "k"); a.add("t")
        ld(a, "RX", k, "x"); a.swap(1); a.sub("t")
    exact_zero(a, back, form)


def a_plus(a):
    a.raw()
    a.raw(";;; The point becomes its sum with the point (xT, yT) at RX2, RY2, which is not the point at infinity. If it is")
    a.raw(";;; the point at infinity, it becomes that one. If the two have the same x, which is tested before a slope is")
    a.raw(";;; read, they are the same point, which is doubled, or opposite ones, and the sum is the point at infinity.")
    a.raw(";;; Else the slope l is read: l (xT - x) - (yT - y) must be zero, x3 = l^2 - x - xT, y3 = l (x - x3) - y.")
    a.raw(";;; AAdd is the last case alone, for two points that are known to have different x.")
    entry(a, "APlus")
    L = names("l")
    a.mload("INF", "inf", 0, 1); a.jumpi("PlusFirst")
    near(a, "RX", "RX2", "PlusNear", skip=mutant("plus_same_x"))
    a.label("AAdd")
    slope(a, "l")
    a.note("l (xT - x) - (yT - y) is zero")
    chord(a, L)
    a.note("x3 = l^2 - x - xT, and d = x - x3")
    x3_chain(a, L, less_t=True)
    a.note("y3 = l d - y")
    y3_chain(a, L, names("d"))
    a.pop(10)
    leave(a, 1)
    a.label("PlusFirst")
    a.num(320); a.push("RX2"); a.push("RX"); a.op("mcopy", 3)
    a.num(0); a.mstore("INF")
    a.swap(1); a.ret()
    a.label("PlusNear", [Item("ptr", *PTR), Item("ret")])
    a.note("the limbs 0 are near: xT - x is tested exactly")
    same_x(a, "PlusNearX")
    a.iszero("differ"); a.jumpi("AAdd")
    a.note("the same x: yT - y")

    def form(k):
        ld(a, "RY2", k, "ty"); a.push("M << 1" if k < 4 else "M4 << 1", 2 * (M if k < 4 else M4), "k"); a.add("ty")
        ld(a, "RY", k, "y"); a.swap(1); a.sub("ty")
    exact_zero(a, "PlusNearY", form)
    a.jumpi("ADouble")
    a.num(1); a.mstore("INF")
    a.swap(1); a.ret()


def a_double_add(a):
    a.raw()
    a.raw(";;; The point A becomes 2 A + T, for T at RX2, RY2; neither is the point at infinity. It is (A + T) + A, and")
    a.raw(";;; of A + T only x1 is needed: with d2 = x - x1 = 2 x + xT - l1^2, the slope l2 of the line through A + T and A")
    a.raw(";;; has (l1 + l2) d2 = 2 y, and x3 = l2^2 - x - x1 = l2^2 + d2 - 2 x, y3 = l2 (x - x3) - y. Two slopes are read,")
    a.raw(";;; each after the test that its denominator, xT - x or d2, is not zero. If xT - x is zero, no slope is read;")
    a.raw(";;; if d2 is zero, l1 was read; in both cases A is doubled (ADouble) and T is added (APlus).")
    entry(a, "ADoubleAdd")
    L, K, S, Q = names("l"), names("k"), names("s"), names("q")
    near(a, "RX", "RX2", "DaNear", skip=mutant("da_same_x"))
    a.label("DaGo")
    slope(a, "l")
    a.note("l1 (xT - x) - (yT - y) is zero")
    chord(a, L)
    a.note("d2 = 2 x + xT - l1^2, carried, at T0 and on the stack")
    for k in range(5):
        col_sqr(a, L, k)
        ld(a, "RX", k, "x"); a.shl_by(1, "x2"); ld(a, "RX2", k, "t"); a.add("v"); a.sub("e")
        if k:
            a.add("e")
        offset(a, k, "e")
        if k < 2:
            a.dup(1); a.mask("M", M, "n%d" % k); a.swap(1); a.sar_by(105, "cy")
        else:
            a.dup(1); a.mask("M" if k < 4 else "M4", M if k < 4 else M4, Q[k])
            a.dup(1); st(a, "T0", k)
            a.swap(1); a.sar_by(105 if k < 4 else 101, "cy" if k < 4 else "c")
    assert a.top().lo >= 0, a.top()
    a.dup("n0"); a.add("u")
    a.dup(1); a.mask("M", M, Q[0]); a.dup(1); st(a, "T0", 0)
    a.swap(6); a.pop()
    a.shr_by(105, "uh"); a.dup("n1"); a.add(Q[1]); a.dup(1); st(a, "T0", 1)
    a.swap(4); a.pop()
    a.note("d2 is not zero: its limb 0 is neither 0 nor M, or the exact test says so")
    a.dup(Q[0]); a.num(1); a.add("f"); a.mask("M", M, "f"); a.num(2); a.cmp("gt", "near")
    go2 = [i.copy() for i in a.stack[1:]]
    if mutant("da_second_x"):
        a.pop()
    else:
        a.jumpi("DaNear2")
    a.label("DaGo2")
    a.note("the second slope, l2, in the place of l1, and s = l1 + l2")
    slope(a, "k", tail=lambda i: (a.dup(1), a.swap(a.depth(L[i]) - 1), a.add(S[i])), skip=66)
    a.note("(l1 + l2) d2 - 2 y is zero")
    for k in range(5):
        col_mul(a, S, Q, k)
        if k > 1:
            a.add("e")
        ld(a, "RY", k, "y"); a.shl_by(1, "y2"); a.swap(1); a.sub("e")
        offset(a, k, "e")
        zstep(a, k)
    zfinish(a, "second")
    a.pop(10)
    a.note("x3 = l2^2 + d2 - 2 x, and d = x - x3")
    x3_chain(a, K, twice_x=True, plus_q=True)
    a.note("y3 = l2 d - y")
    y3_chain(a, K, names("d"))
    a.pop(10)
    leave(a, 2)
    a.label("DaNear", [Item("ptr", *PTR), Item("ret")])
    a.note("the limbs 0 are near: xT - x is tested exactly")
    same_x(a, "DaNearX")
    a.iszero("differ"); a.jumpi("DaGo")
    a.label("DaFall")
    a.note("2 A, then + T")
    a.label_ref("DaFallX"); a.swap(1)
    under = [i.copy() for i in a.stack[2:]]
    a.jump_out("ADouble", cond=False)
    a.label("DaFallX", [Item("ptr", *PTR)] + under)
    a.jump("APlus")
    a.label("DaNear2", go2)
    a.note("the limb 0 of d2 is 0 or M: d2 is tested exactly")
    a.num(160); a.push("T0"); a.push("RD"); a.op("mcopy", 3)
    under = [i.copy() for i in a.stack]
    a.label_ref("DaNear2X")
    a.jump_out("IsZero", cond=False)
    a.label("DaNear2X", [Item("zero", 0, 1)] + under)
    a.iszero("differ"); a.jumpi("DaGo2")
    a.note("A + T and A have the same x: the slope l1 was read")
    a.pop(10)
    if not mutant("wasted_slope"):
        a.num(66); a.add("ptr"); a.top().lo, a.top().hi = PTR
    a.jump("DaFall")


def load_tables(a):
    a.raw()
    a.raw(";;; The point at RX2, RY2 becomes the multiple of G (LoadG0) or of 2^261 G (LoadG1) that the digit u says: u is")
    a.raw(";;; odd, the digit is u if u < 128 and u - 256 if not. The entry (u >> 1), or 127 - (u >> 1), of the table is")
    a.raw(";;; copied from the code, 140 bytes; its limbs are 14 bytes each. For a digit below zero, y becomes p - y, limb")
    a.raw(";;; by limb: the limbs of the table are those of numbers below p, and M - y is y with its 105 bits flipped.")
    a.label("LoadG1", [Item("u", 1, 255), Item("ret")])
    a.push("@.G2Table", None, "tb"); a.top().lo, a.top().hi = 0, 65535
    a.jump("LoadG")
    a.label("LoadG0", [Item("u", 1, 255), Item("ret")])
    a.push("@.GTable", None, "tb"); a.top().lo, a.top().hi = 0, 65535
    a.label("LoadG")
    a.swap(1)
    a.dup(1); a.shr_by(7, "neg"); a.push("M", M); a.mul("nm")
    a.swap(2); a.swap(1); a.shr_by(1, "h")
    a.dup(3); a.num(127); a.and_("t"); a.xor("i")
    a.num(140); a.mul("off"); a.add("from")
    a.num(140); a.swap(1); a.push("GBUF"); a.op("codecopy", 3)
    for k in range(5):
        a.num(14); a.push("GBUF + 14*%d" % k if k else "GBUF"); a.push("RX2 + 32*%d + 18" % k if k else "RX2 + 18"); a.op("mcopy", 3)
    for k in range(5):
        a.mload("GBUF + 14*%d - 18" % (5 + k), "wy", 0, WORD - 1)
        a.mask("(1 << 112) - 1", (1 << 112) - 1, "ty")
        a.top().hi = M if k < 4 else M4             # the table: limbs of numbers below p
        a.dup(2)
        if k == 4:
            a.shr_by(4, "nm4")
        a.xor("ty")
        st(a, "RY2", k)
    a.pop()
    a.ret()
    a.raw()
    a.raw(";;; The point at RX2, RY2 becomes the entry (u >> 1) of the tables at QT: for the digit u of |v1|, u odd and below")
    a.raw(";;; 32, the multiple u of Q' if u < 16 and the opposite of the multiple 32 - u if not; for the digit u of v2, 32 is")
    a.raw(";;; added to u, and the entries are those of -R, which follow.")
    a.label("LoadQ", [Item("u", 1, 63), Item("ret")])
    a.num(160); a.mul("off"); a.push("QT - 160", None, "base"); a.top().lo, a.top().hi = 0, 65535
    a.add("from")
    a.num(320); a.swap(1); a.push("RX2"); a.op("mcopy", 3)
    a.ret()


PEAK = [0]                              # the most bits of a sum, a difference or a product of the routines


def routines():
    a = Asm()
    a.dead = True
    a_double(a)
    a_plus(a)
    a_double_add(a)
    load_tables(a)
    PEAK[0] = a.peak
    return a.text()


# ---------------------------------------------------------------------------------------------------------------
# The files.

def limbs(v):
    return [(v >> (105 * i)) & M for i in range(4)] + [v >> 420]


def table_of(base):
    """The multiples (2 i + 1) base, i = 0 to 63, as src/p521/geas/lib/P521Field.eas has those of G: 140 bytes each, the
    five limbs of x then the five of y, a limb in 14 bytes."""
    rows = []
    for i in range(64):
        x, y = curve.mul(2 * i + 1, base)
        rows.append(b"".join(l.to_bytes(14, "big") for l in limbs(x) + limbs(y)).hex())
    return rows


LIB_HEAD = """;;; SPDX-License-Identifier: MIT OR Apache-2.0
;;; NIST P-521 on the EVM, in geas: the points (x, y) of the curve y^2 = x^3 - 3 x + b, added and doubled with a slope
;;; that the caller gives and that is tested, for src/p521/geas/P521H.eas. This file is written by tools/p521h_gen.py,
;;; with its stack comments, and is not edited by hand. It emits no code where it is included: it defines constants
;;; and two macros that a program places after those of src/p521/geas/lib/P521Field.eas, whose field, memory and
;;; routine IsZero these use,
;;;
;;;     %%P521HRoutines   the routines ADouble, APlus (and AAdd in it), ADoubleAdd, LoadG0, LoadG1 and LoadQ
;;;     %%P521HTable      the odd multiples of 2^261 G, as data: after %%P521Table, the code that runs before both
;;;
;;; The point is at RX, RY and the word at INF is 1 when it is the point at infinity; the other point of an
;;; addition is at RX2, RY2. A routine that reads slopes is called with the place of the next slope in the calldata
;;; on the stack, above the place to come back to: [ptr, ret]. It comes back with the place after the slopes that
;;; it read: [ptr]. A slope is 66 bytes, any integer below 2^528: it is used modulo p. A slope that does not pass
;;; its test makes the routine jump to Reject, a label of the program, with whatever is on the stack.
;;;
;;; The arithmetic. An element is five limbs of 105 bits, low first, as in src/p521/geas/lib/P521Field.eas, and a
;;; product is 25 products of limbs in 5 columns, those of limbs i and j with i + j = k + 5 counting 16 times in
;;; column k. Here a limb and a column are integers in two's complement: a difference is taken as it is, with no
;;; multiple of p added limb by limb, and a column may be below zero. A chain of carries keeps the low 105 bits of a
;;; column (AND) and adds the rest (SAR, the quotient by 2^105 rounded down) to the next one; the last column keeps
;;; 101 bits, and its carry c, which counts 2^521, is c modulo p and goes to the limb 0. For c not to be below zero,
;;; every chain adds 2^%(off)d p to what it carries: -2^%(off)d in the column 0 and 2^%(neg)d in the column 4.
;;;
;;; A chain that stores an element leaves it "carried": limbs below 2^105, the limb 1 below 2^105 + 2^51 (here
;;; below 2^105 + 2^%(limb1)d), the limb 4 below 2^101. A chain that tests whether an element is zero modulo p stores
;;; nothing. What it carries is above 2^521 (the multiple of p is more than the columns can be under zero), so
;;; the number n0 + c + n1 B + n2 B^2 + n3 B^3 + n4 B^4 that it has at its end, with B = 2^105, n the limbs kept
;;; and c the last carry, is above zero; it is below 2 p, and it is the element modulo p: the element is zero
;;; modulo p if and only if that number is p, which is n2, n3 and n4 all ones (their AND is kept) and
;;; n0 + n1 B + c = 2^210 - 1. This is the test of IsZero, for columns of any sign. No modular shortcut is taken:
;;; a slope passes if and only if the number that it must make zero is zero modulo p.
;;;
;;; The bounds, which tools/p521h_gen.py follows word by word (it stops if a sum, a difference or a product can
;;; leave the 255 bits of a word in two's complement, if a word that may be below zero is shifted with SHR, or if a
;;; limb is stored outside the bounds below):
;;;
;;;     x of the point, x of the other point, d2      carried
;;;     y of the point, y of the other point          limbs from 0 to 2 (2^105 - 1), the last to 2 (2^101 - 1): a
;;;                                                   carried y, or 2 p - y limb by limb for its opposite
;;;     a slope                                       limbs below 2^105, the last below 2^108 (66 bytes)
;;;     a difference of two x                         limbs between -(2^105 + 2^51) and 2^105 + 2^51
;;;     every sum, difference and product             below 2^%(peak)d in absolute value
;;;
;;; units/test_p521h.py runs the routines on elements whose limbs are at these bounds.
;;;
;;; Two points of the same x. The slope of an addition is tested by l (xT - x) = yT - y, which says nothing when
;;; xT - x is zero: so that case is found first, before the slope is read. An exact test costs a chain; it is made
;;; only when the limbs 0 of the two x are equal or differ by one modulo 2^105. Two carried elements that are
;;; equal modulo p have values that are equal or differ by p (each is below 2 p), the limb 0 of a carried element
;;; is its value modulo 2^105, and p is -1 modulo 2^105: when the limbs 0 are not that near, the x differ, and
;;; when they are, IsZero says whether they do. d2, in ADoubleAdd, is a carried element: it is zero modulo p only
;;; if its limb 0 is 0 or 2^105 - 1, and then IsZero says.
;;;
;;; Every instruction is followed by the stack that it leaves, top first. geas reads those of the first routine;
;;; units/p521h_comments.py has it read all of them.

"""


def lib_text():
    body = routines()
    out = [LIB_HEAD % {"off": OFF, "neg": OFF + 101, "peak": PEAK[0], "limb1": LIMB1[0].bit_length()}]
    out.append("#define GBUF = 0x500                   ; an entry of a table of the code: 140 bytes; the word before a limb starts 18 bytes before it")
    out.append("#define QT = P521_END                  ; the multiples of Q' and of -R: 32 entries of 320 bytes, x and y")
    out.append("#define NEG_OFF = (1 << 256) - (1 << %d)" % OFF)
    out.append("#define NEG_OFF3 = (1 << 256) - (1 << %d) - 3" % OFF)
    out.append("#define TOP_OFF = 1 << %d" % (OFF + 101))
    out.append("#define MASK210 = (1 << 210) - 1")
    out.append("")
    out.append("#define %P521HRoutines {                ; [ptr, ret]")
    out.append(body.rstrip("\n"))
    out.append("}")
    out.append("")
    out.append(";;; The multiples (2 i + 1) 2^261 G of the base point, i = 0 to 63, as %P521Table has those of G: 140 bytes each,")
    out.append(";;; the five limbs of x then the five of y, a limb in 14 bytes. They follow the table of G in the code.")
    out.append("#define %P521HTable {")
    rows = table_of(curve.mul(1 << SPLIT, curve.G))
    out.append("#bytes G2Table: 0x" + rows[0])
    out.extend("#bytes 0x" + row for row in rows[1:])
    out.append("}")
    return "\n".join(out) + "\n"


def unit_field_text():
    a = Asm()
    size = "P521_END - RX + 320*32"
    a.num(32); a.num(32); a.push("INF"); a.op("calldatacopy", 3)
    a.push(size, None, "size"); a.num(96); a.push("RX"); a.op("calldatacopy", 3)
    a.num(0); a.op("calldataload", 1, "which", 0, WORD - 1)
    routines_ = ("ADouble", "APlus", "AAdd", "ADoubleAdd", "LoadG0", "LoadG1", "LoadQ", "Double", "AddMixed", "Multiply", "IsZero")
    for n in range(len(routines_) - 1):
        a.dup(1); a.num(n); a.cmp("eq", "is"); a.jumpi("go%d" % n)
    a.jump("go%d" % (len(routines_) - 1))
    for n, routine in enumerate(routines_):
        a.label("go%d" % n)
        a.pop()
        if n < 4:
            a.label_ref("done"); a.push("96 + " + size, None, "ptr")
        elif n < 7:
            a.label_ref("out"); a.num(64); a.op("calldataload", 1, "u", 0, WORD - 1)
        else:
            a.label_ref("out" if n < 10 else "zero")
        a.jump_out(routine, cond=False)
    a.label("done", ["ptr"])
    a.num(0x40); a.op("mstore", 2)
    a.jump("out")
    a.label("zero", ["zero"])
    a.num(0); a.op("mstore", 2)
    a.label("out")
    a.push("P521_END"); a.num(0); a.stop("return", 2)
    a.label("Reject", [".."])
    a.num(1); a.num(0); a.stop("return", 2)
    head = """;;; SPDX-License-Identifier: MIT OR Apache-2.0
;;; The routines of src/p521/geas/lib/P521HField.eas, and those of src/p521/geas/lib/P521Field.eas that the hinted
;;; verifier places, run alone (written by tools/p521h_gen.py). The input is three words: which routine (0 ADouble, 1
;;; APlus, 2 AAdd, 3 ADoubleAdd, 4 LoadG0, 5 LoadG1, 6 LoadQ, 7 Double, 8 AddMixed, 9 Multiply, 10 IsZero), the word
;;; of INF, and the digit that a load is given; then the bytes of memory from RX to P521_END and those of the 32
;;; entries of the tables at QT; then the slopes. The output is the memory from 0 to P521_END: the word 0 is what
;;; IsZero answers, and the word at 0x40 is the place in the calldata where a routine stopped reading slopes. A slope
;;; that is refused gives one byte.

#pragma target "cancun"

#include "../src/p521/geas/lib/P521Field.eas"
#include "../src/p521/geas/lib/P521HField.eas"

"""
    return head + a.text() + "\n    %P521Mixed\n    %P521Core\n    %P521Zero\n    %P521HRoutines\n    %P521Table\n    %P521HTable\n"


# ---------------------------------------------------------------------------------------------------------------
# The program.

HEAD_BYTES = 328
O_FLAGS, O_TAIL, O_Y, O_G, O_V1, O_V2, O_K1, O_K2, O_SLOPES = 328, 329, 331, 397, 463, 496, 529, 562, 628
N_LIMBS = limbs(N)
B_LIMBS = limbs(curve.B)
INTB = {                                    # the limbs of the integers of the two equalities, in memory
    "IS": [(0, M)] * 4 + [(0, (1 << 108) - 1)], "IR": [(0, M)] * 4 + [(0, (1 << 108) - 1)],
    "IE": [(0, M)] * 4 + [(0, (1 << 92) - 1)], "IG": [(0, M)] * 4 + [(0, (1 << 108) - 1)],
    "IV1": [(-M, M)] * 2 + [(-(1 << 54), 1 << 54)], "INV2": [(-M, 0)] * 2 + [(-(1 << 54), 0)],
    "INK1": [(-M, M)] * 2 + [(-(1 << 54), 1 << 54)], "INK2": [(-M, M)] * 4 + [(-(1 << 108), 1 << 108)]}


def cdl(a, at, name="w"):
    a.num(at); a.op("calldataload", 1, name, 0, WORD - 1)


def limbs66(a, at, top_shift=148, w0=34, w8=8):
    """The five limbs of the integer of 66 bytes at `at` of the calldata: [l4, l3, l2, l1, l0]."""
    cdl(a, at + w0)
    a.dup(1); a.mask("M", M, "l0")
    a.swap(1); a.shr_by(105, "w"); a.mask("M", M, "l1")
    cdl(a, at + w8)
    a.dup(1); a.shr_by(2, "t"); a.mask("M", M, "l2")
    a.swap(1); a.shr_by(107, "w"); a.mask("M", M, "l3")
    cdl(a, at)
    a.shr_by(top_shift, "l4")


def limbs33(a, at):
    """The three limbs of the integer of 33 bytes at `at` of the calldata: [l2, l1, l0]."""
    cdl(a, at + 1)
    a.dup(1); a.mask("M", M, "l0")
    a.swap(1); a.shr_by(105, "w"); a.mask("M", M, "l1")
    cdl(a, at)
    a.shr_by(202, "l2")


def store_limbs(a, reg, count, bounds=None):
    """[l(count-1), .., l0] to memory at reg."""
    for k in range(count - 1, -1, -1):
        lo, hi = (bounds or INTB[reg])[k]
        a.mstore(addr(reg, k), lo, hi)


def flag(a, bit, name):
    """The bit `bit` of the flags."""
    a.mload("FLAGS", "flags", 0, 15)
    if bit:
        a.shr_by(bit, "f")
    a.num(1); a.and_(name)


def in_range(a, at):
    """Whether the integer of 66 bytes at `at` is above 0 and below n: three words, compared from the top."""
    hi = lambda: (cdl(a, at), a.shr_by(240, "hi"))
    mid = lambda: cdl(a, at + 2, "mid")
    low = lambda: cdl(a, at + 34, "lo")
    a.push("N_LO", N & (WORD - 1)); low(); a.cmp("lt", "less")
    a.push("N_MID", (N >> 256) & (WORD - 1)); mid(); a.cmp("eq", "same"); a.and_("less")
    a.push("N_MID", (N >> 256) & (WORD - 1)); mid(); a.cmp("lt", "lower"); a.or_("less")
    a.push("N_HI", N >> 512); hi(); a.cmp("eq", "same"); a.and_("less")
    a.push("N_HI", N >> 512); hi(); a.cmp("lt", "lower"); a.or_("less")
    low(); mid(); a.op("or", 2, "any", 0, WORD - 1); hi(); a.op("or", 2, "any", 0, WORD - 1)
    a.iszero("zero"); a.iszero("some"); a.and_("ok")


def product(a, dst, x, y, back):
    """dst = x y, for carried elements: by Multiply."""
    a.num(160); a.push(x); a.push("OPA"); a.op("mcopy", 3)
    a.num(160); a.push(y); a.push("OPB"); a.op("mcopy", 3)
    under = [i.copy() for i in a.stack]
    a.label_ref(back)
    a.jump_out("Multiply", cond=False)
    a.label(back, under)
    if dst != "RES":
        a.num(160); a.push("RES"); a.push(dst); a.op("mcopy", 3)


def on_curve(a):
    a.raw()
    a.raw(";;; Whether the point (x, y) at RX, RY, carried, is on the curve: y^2 + 3 x - x^3 - b is zero. If not, the input")
    a.raw(";;; is refused.")
    a.label("OnCurve", [Item("ret")])
    product(a, "T0", "RY", "RY", "OnCurveA")
    product(a, "T1", "RX", "RX", "OnCurveB")
    a.num(160); a.push("T1"); a.push("OPB"); a.op("mcopy", 3)
    a.label_ref("OnCurveC")
    a.jump_out("Multiply", cond=False)
    a.label("OnCurveC", [Item("ret")])
    for k in range(5):
        a.mload(addr("T0", k), "t", *CARRIED[k])
        a.mload(addr("RX", k), "x", *CARRIED[k]); a.num(3); a.mul("x3"); a.add("t")
        a.push("M << 2" if k < 4 else "M4 << 2", 4 * (M if k < 4 else M4), "k"); a.add("t")
        a.mload(addr("RES", k), "u", *CARRIED[k]); a.swap(1); a.sub("t")
        a.push("B%d" % k, B_LIMBS[k], "b"); a.swap(1); a.sub("t")
        a.mstore(addr("RD", k), 0, (1 << 200) - 1)
    a.label_ref("OnCurveD")
    a.jump_out("IsZero", cond=False)
    a.label("OnCurveD", [Item("zero", 0, 1), Item("ret")])
    a.iszero("off"); a.jump_out("Reject")
    a.ret()


def table(a):
    a.raw()
    a.raw(";;; The table of a point A, which is at RX, RY: at fwd, A, 3 A, .., 15 A, 320 bytes each, x and y, and after them")
    a.raw(";;; their opposites, -15 A, .., -3 A, -A (y becomes 2 p - y, limb by limb), so that the entry (u >> 1) is the")
    a.raw(";;; multiple that the digit u says. 2 A is a doubling and each entry is the one before plus 2 A, each with a slope")
    a.raw(";;; that is read and tested. No pair of these points has the same x, and the test of it is not made: A is on the")
    a.raw(";;; curve and is not the point at infinity, the order of the curve is the prime n, so k A is the point at infinity")
    a.raw(";;; for no k from 1 to n - 1; two points of the same x are equal or opposite, and (2 j + 1) A = 2 A or -2 A would")
    a.raw(";;; make (2 j - 1) A or (2 j + 3) A the point at infinity, for j from 0 to 6.")
    a.label("Table", [Item("fwd", 0, 1 << 16), Item("ptr", *PTR), Item("ret")])

    def opposite(to):
        """The opposite of the point at RX, RY to the entry whose place is the word named `to`."""
        a.num(160); a.push("RX"); a.dup(to); a.op("mcopy", 3)
        for k in range(5):
            a.push("M << 1" if k < 4 else "M4 << 1", 2 * (M if k < 4 else M4), "k")
            ld(a, "RY", k, "y"); a.swap(1); a.sub("y")
            assert 0 <= a.top().lo and a.top().hi <= LOOSE[k][1]
            a.dup(to); a.num(160 + 32 * k); a.add("at"); a.op("mstore", 2)
    a.num(320); a.push("RX"); a.dup(3); a.op("mcopy", 3)
    a.dup(1); a.num(320 * 15); a.add("neg")                  # [neg, q, ptr, ret]
    opposite("neg")
    a.swap(2)                                                # [ptr, q, neg, ret]
    a.label_ref("TableTwice"); a.swap(1)
    a.jump_out("ADouble", cond=False)
    a.label("TableTwice", [Item("ptr", *PTR), Item("fwd", 0, 1 << 16), Item("neg", 0, 1 << 16), Item("ret")])
    a.num(320); a.push("RX"); a.push("RX2"); a.op("mcopy", 3)
    a.num(320); a.dup(3); a.push("RX"); a.op("mcopy", 3)
    a.label("TableNext", [Item("ptr", *PTR), Item("fwd", 0, 1 << 16), Item("neg", 0, 1 << 16), Item("ret")])
    a.label_ref("TableAdded"); a.swap(1)
    a.jump_out("AAdd", cond=False)
    a.label("TableAdded", [Item("ptr", *PTR), Item("fwd", 0, 1 << 16), Item("neg", 0, 1 << 16), Item("ret")])
    a.swap(1); a.num(320); a.add("fwd"); a.swap(1)
    a.swap(2); a.num(320); a.swap(1); a.sub("neg"); a.swap(2)
    for i in a.stack[1:3]:
        i.lo, i.hi = 0, 1 << 16
    a.num(320); a.push("RX"); a.dup(4); a.op("mcopy", 3)
    opposite("neg")
    a.dup(3); a.dup(3); a.num(320); a.add("next"); a.op("xor", 2, "more", 0, WORD - 1)
    a.jumpi("TableNext")
    a.swap(2); a.pop(); a.pop()
    a.swap(1); a.ret()


def int_check(a, terms, cols, what):
    """The sum of the products of the integers of `terms`, each (A, limbs of A, B, limbs of B), is zero: the columns
    of the products of limbs, in two's complement, are carried with SAR, every limb must be zero and so must the
    last carry. B is an element of memory, or a list of constants."""
    for j in range(cols):
        first = True
        for A, na, B, nb in terms:
            for x in range(na):
                y = j - x
                if not 0 <= y < nb:
                    continue
                a.mload(addr(A, x), "u", *INTB[A][x])
                if isinstance(B, str):
                    a.mload(addr(B, y), "v", *INTB[B][y])
                else:
                    a.push(*B[y])
                a.mul("p")
                if not first:
                    a.add("p")
                first = False
        if j:
            a.add("t")
        skip = mutant("%s_skip_%d" % (what, j))             # a limb, or the last carry, that the test does not look at
        if j == cols - 1:
            if skip:
                a.pop()
            else:
                a.op("or", 2, "bad", 0, WORD - 1)
        elif j == 0:
            a.dup(1); a.mask("M", M, "acc")
            if skip:
                a.pop(); a.num(0, "acc")
            a.swap(1); a.sar_by(105, "cy")
        elif skip:
            a.sar_by(105, "cy")
        else:
            a.dup(1); a.mask("M", M, "low"); a.swap(1); a.swap(2); a.or_("acc"); a.swap(1); a.sar_by(105, "cy")
    a.jump_out("Reject")


def recode(a, slot, w, label, hi_max):
    """[hi, lo]: the digits of the scalar hi 2^256 + lo, hi below 2^11, in windows of w bits, as ref/p521h.py's
    `wnaf` has them: the byte at DIG + 4 i + slot is, for a digit d at the place i, d if d > 0 and d + 2^w if not
    (the low w bits of what is left of the scalar there, an odd number), and 0 where there is no digit."""
    word = lambda name: Item(name, 0, WORD - 1)
    place = Item("at", 0, 1 << 16)
    base, mask = "DIG + %d" % slot, (1 << w) - 1
    under = [i.copy() for i in a.stack[2:]]
    a.push(base, None, "at"); a.swap(2)
    a.label(label + "A", [word("k"), Item("hi", 0, hi_max), place] + under)
    a.push("DIG + %d" % (slot + 4 * 12), None, "lim"); a.dup(4); a.cmp("lt", "low"); a.iszero("far"); a.jumpi(label + "M")
    a.dup(1); a.num(1); a.op("and", 2, "odd", 0, 1); a.jumpi(label + "B")
    a.num(1); a.op("shr", 2, "k", 0, WORD - 1)
    a.swap(2); a.num(4); a.op("add", 2, "at", 0, 1 << 16); a.swap(2)
    a.jump(label + "A")
    a.label(label + "B")
    a.dup(1); a.num(mask); a.op("and", 2, "u", 0, mask); a.dup(1); a.dup(5); a.op("mstore8", 2)
    a.num(w - 1); a.op("shr", 2, "c", 0, 1); a.swap(1); a.num(w); a.op("shr", 2, "k", 0, WORD - 1); a.op("add", 2, "k", 0, WORD - 1)
    a.swap(2); a.num(4 * w); a.op("add", 2, "at", 0, 1 << 16); a.swap(2)
    a.jump(label + "A")
    a.label(label + "M")
    a.swap(1)
    a.dup(3); a.push(base, None, "base"); a.swap(1); a.op("sub", 2, "d", 0, 1 << 16); a.num(2); a.op("shr", 2, "i", 0, 1 << 14)
    a.num(256); a.op("sub", 2, "sh", 0, 256); a.op("shl", 2, "t", 0, WORD - 1); a.op("add", 2, "k", 0, WORD - 1)
    a.dup(1); a.iszero("none"); a.jumpi(label + "E")
    a.label(label + "D", [word("k"), place] + under)
    a.dup(1); a.num(1); a.op("and", 2, "odd", 0, 1); a.jumpi(label + "F")
    a.num(1); a.op("shr", 2, "k", 0, WORD - 1)
    a.swap(1); a.num(4); a.op("add", 2, "at", 0, 1 << 16); a.swap(1)
    a.jump(label + "D")
    a.label(label + "F")
    a.dup(1); a.num(mask); a.op("and", 2, "u", 0, mask); a.dup(1); a.dup(4); a.op("mstore8", 2)
    a.num(w - 1); a.op("shr", 2, "c", 0, 1); a.swap(1); a.num(w); a.op("shr", 2, "k", 0, WORD - 1); a.op("add", 2, "k", 0, WORD - 1)
    a.swap(1); a.num(4 * w); a.op("add", 2, "at", 0, 1 << 16); a.swap(1)
    a.dup(1); a.jumpi(label + "D")
    a.label(label + "E", [word("k"), place] + under)
    a.pop(2)


def main_loops(a):
    """[ptr, at, atail]: the sum, from the top place down."""
    state = [Item("ptr", *PTR), Item("at", 0, 1 << 20), Item("atail", 0, 1 << 20)]
    digits = [Item("ptr", *PTR), Item("e", 0, (1 << 32) - 1)] + [i.copy() for i in state[1:]]

    def step_down():
        a.swap(1); a.num(4); a.swap(1); a.op("sub", 2, "at", 0, 1 << 20); a.swap(1)

    def word():
        a.dup(2); a.op("mload", 1, "word", 0, WORD - 1); a.shr_by(224, "e")

    def load(slot, e_depth):
        """The digit of the scalar `slot` at this place, the byte `slot` of e, which is not zero: its point is
        loaded. The load comes back in the routine whose label is on the stack, which uses the point and comes
        back at the label under it."""
        a.dup(e_depth); a.num(28 + slot); a.byte("u")
        if slot == 3:
            a.num(32); a.add("u")
        a.jump_out(("LoadG0", "LoadG1", "LoadQ", "LoadQ")[slot], cond=False)

    a.raw()
    a.raw(";;; ---- the sum is the point at infinity: nothing is done until a place has a digit")
    a.label("InfLoop", state)
    a.dup(3); a.dup(3); a.cmp("lt", "below"); a.jumpi("TailEnter")
    word()
    a.dup(1); a.jumpi("InfDigits")
    a.pop()
    step_down()
    a.jump("InfLoop")
    a.label("InfDigits")
    a.swap(1)
    a.raw()
    a.raw(";;; the digits of a place after the first, and all of them when the sum was the point at infinity: each is a")
    a.raw(";;; point that is added (APlus). The byte s of e is the digit of the scalar s.")
    for slot in range(4):
        if slot in (1, 2):
            a.label("NQ%d" % slot, digits)
            a.note("no more digit at this place?")
            a.dup(2); a.push("0x%x" % ((1 << (8 * (4 - slot))) - 1), (1 << (8 * (4 - slot))) - 1, "rest"); a.and_("more"); a.iszero("none"); a.jumpi("NPEnd")
        if slot == 3:
            a.label("NP3", digits)
        a.dup(2); a.num(28 + slot); a.byte("u"); a.jumpi("NP%dx" % slot)
    a.label("NPEnd", digits)
    a.swap(1); a.pop()
    step_down()
    a.mload("INF", "inf", 0, 1); a.jumpi("InfLoop")
    a.raw()
    a.raw(";;; ---- the sum is a point (x, y): it is doubled at each place, alone (ADouble) or with the first digit of the")
    a.raw(";;; place (ADoubleAdd)")
    a.label("AffLoop", state)
    a.dup(3); a.dup(3); a.cmp("lt", "below"); a.jumpi("TailEnter")
    word()
    a.dup(1); a.jumpi("AffDigits")
    a.pop()
    step_down()
    a.label_ref("AffLoop"); a.swap(1)
    a.jump_out("ADouble", cond=False)
    a.label("AffDigits", [Item("e", 0, (1 << 32) - 1)] + state)
    a.swap(1)
    a.note("the first digit of the place is that of the first byte of e that is not zero: of v2 if e < 2^8, ..")
    for slot in (3, 2, 1):
        a.num(1 << (8 * (4 - slot)), "2^%d" % (8 * (4 - slot))); a.dup(3); a.cmp("lt", "low"); a.jumpi("PD%dx" % slot)
    for slot in (0, 1, 2, 3):
        if slot:
            a.label("PD%dx" % slot, digits)
        after = "NQ%d" % (slot + 1) if slot < 2 else "NP3" if slot == 2 else "NPEnd"
        a.label_ref(after); a.swap(1); a.label_ref("ADoubleAdd")
        load(slot, 4)
    for slot in range(4):
        a.label("NP%dx" % slot, digits)
        after = "NQ%d" % (slot + 1) if slot < 2 else "NP3" if slot == 2 else "NPEnd"
        a.label_ref(after); a.swap(1); a.label_ref("APlus")
        load(slot, 4)
    a.raw()
    a.raw(";;; ---- below the bit `tail`: the point is (X, Y, 1), and the routines of lib/P521Field.eas go on, with no slope")
    a.label("TailEnter", state)
    a.num(1); a.mstore("RZ")
    a.num(128); a.op("calldatasize", 0, "size", 0, 1 << 32); a.push("RZ + 32"); a.op("calldatacopy", 3)
    a.label("TailLoop", state)
    a.push("DIG", None, "DIG"); a.dup(3); a.cmp("lt", "done"); a.jumpi("Final")
    a.mload("INF", "inf", 0, 1); a.jumpi("TailDoubled")
    a.label_ref("TailDoubled")
    a.jump_out("Double", cond=False)
    a.label("TailDoubled", state)
    word()
    tail_digits = [Item("e", 0, (1 << 32) - 1)] + state
    for slot in range(4):
        if slot:
            a.label("TL%d" % slot, tail_digits)
        a.dup(1); a.num(28 + slot); a.byte("u"); a.jumpi("TL%dx" % slot)
    a.label("TLEnd", tail_digits)
    a.pop()
    step_down()
    a.jump("TailLoop")
    for slot in range(4):
        a.label("TL%dx" % slot, tail_digits)
        a.label_ref("TL%d" % (slot + 1) if slot < 3 else "TLEnd"); a.label_ref("AddMixed")
        load(slot, 3)
    a.raw()
    a.raw(";;; ---- the sum must be the point at infinity, and every byte of the input read")
    a.label("Final", state)
    a.op("calldatasize", 0, "size", 0, 1 << 32); a.op("xor", 2, "left", 0, WORD - 1)
    if mutant("final_ptr"):
        a.pop(); a.num(0, "left")
    a.mload("INF", "inf", 0, 1); a.iszero("point")
    if mutant("final_inf"):
        a.pop(); a.num(0, "point")
    a.op("or", 2, "bad", 0, WORD - 1)
    a.jump_out("Reject")
    a.pop(2)


def program_text():
    a = Asm()
    a.note("the input has the 328 bytes of the signature and the 300 of the hints that are not slopes")
    a.num(O_SLOPES); a.op("calldatasize", 0, "size", 0, 1 << 32); a.cmp("lt", "short"); a.jump_out("Reject")
    a.note("the flags are below 16")
    cdl(a, O_FLAGS); a.shr_by(248, "flags")
    a.dup(1); a.mstore("FLAGS")
    a.num(15); a.swap(1); a.cmp("gt", "high")
    if mutant("flags"):
        a.pop()
    else:
        a.jump_out("Reject")
    a.note("0 < r < n and 0 < s < n")
    in_range(a, 132); in_range(a, 198); a.and_("ok"); a.iszero("bad"); a.jump_out("Reject")
    a.note("Q, in limbs: Qx < p, Qy < p, and Q is on the curve")
    for at, reg in ((0, "RX"), (66, "RY")):
        limbs66(a, at)
        a.note("it is not below p if it has a bit from 521 up, or if it is p, whose limbs are M four times and M4")
        a.dup(1); a.shr_by(101, "over")
        a.dup(2); a.push("M4", M4); a.cmp("eq", "top")
        a.dup(4); a.dup(6); a.and_("all"); a.dup(7); a.and_("all"); a.dup(8); a.and_("all")
        a.push("M", M); a.cmp("eq", "ones"); a.and_("isp"); a.or_("bad")
        a.swap(5)                               # [l0, l4, l3, l2, l1, bad]
        a.mstore(reg); a.mstore(addr(reg, 4)); a.mstore(addr(reg, 3)); a.mstore(addr(reg, 2)); a.mstore(addr(reg, 1))
    a.or_("bad"); a.jump_out("Reject")
    a.label_ref("QOn")
    a.jump_out("OnCurve", cond=False)
    a.label("QOn", [])
    a.note("Q' is Q, or -Q if the flag says that v1 is below zero: y becomes p - y. (For v1 = 0 ref/p521h.py takes Q")
    a.note("whatever the flag is; v1 s - v2 r = k1 n then asks that n divides v2 r, which it does not, v2 and r being")
    a.note("above 0 and below n: the answer is 0 either way.)")
    flag(a, 1, "minus"); a.iszero("plus"); a.jumpi("QPlus")
    for k in range(5):
        a.push("M" if k < 4 else "M4", M if k < 4 else M4)
        a.mload(addr("RY", k), "y", 0, M if k < 4 else M4); a.swap(1); a.sub("y"); a.mstore(addr("RY", k), 0, M)
    a.label("QPlus")
    a.note("the multiples of Q'")
    a.label_ref("QTabled"); a.num(O_SLOPES, "ptr"); a.push("QT", None, "q")
    a.jump_out("Table", cond=False)
    a.label("QTabled", [Item("ptr", *PTR)])
    a.note("r and s, in limbs, for the two equalities")
    limbs66(a, 132); store_limbs(a, "IR", 5)
    limbs66(a, 198); store_limbs(a, "IS", 5)
    a.note("the x of R is r, or r + n if the flag says so, and then r < p - n")
    a.num(160); a.push("IR"); a.push("RX"); a.op("mcopy", 3)
    flag(a, 0, "plus"); a.iszero("same"); a.jumpi("XIsR")
    a.push("PN_LO", (P - N) & (WORD - 1)); cdl(a, 166, "lo"); a.cmp("lt", "less")
    a.push("PN_HI", (P - N) >> 256); cdl(a, 134, "mid"); a.cmp("eq", "same"); a.and_("less")
    a.push("PN_HI", (P - N) >> 256); cdl(a, 134, "mid"); a.cmp("lt", "lower"); a.or_("less")
    cdl(a, 132); a.shr_by(240, "hi"); a.iszero("none"); a.and_("less")
    a.iszero("bad"); a.jump_out("Reject")
    for k in range(5):
        a.mload(addr("IR", k), "r", 0, M if k < 4 else M4)
        a.push("N%d" % k, N_LIMBS[k], "n"); a.add("t")
        if k:
            a.add("t")
        if k < 4:
            a.dup(1); a.mask("M", M, "x"); a.mstore(addr("RX", k), *CARRIED[k]); a.shr_by(105, "cy")
        else:
            a.top().hi = M4                     # r + n is below p
            a.mstore(addr("RX", 4), *CARRIED[4])
    a.label("XIsR")
    a.note("the y of R, 66 bytes that may be above p, carried")
    limbs66(a, O_Y)
    a.dup(1); a.shr_by(101, "c"); a.swap(1); a.mask("M4", M4, "y4"); a.mstore(addr("RY", 4), *CARRIED[4])
    a.swap(1); a.mstore(addr("RY", 3), *CARRIED[3]); a.swap(1); a.mstore(addr("RY", 2), *CARRIED[2])
    a.swap(1); a.swap(2); a.add("u"); a.dup(1); a.mask("M", M, "y0"); a.mstore("RY", *CARRIED[0])
    a.shr_by(105, "uh"); a.add("y1"); a.mstore(addr("RY", 1), *CARRIED[1])
    a.label_ref("ROn")
    a.jump_out("OnCurve", cond=False)
    a.label("ROn", [Item("ptr", *PTR)])
    a.note("-R, whose multiples are the second table: y becomes 2 p - y")
    for k in range(5):
        a.push("M << 1" if k < 4 else "M4 << 1", 2 * (M if k < 4 else M4), "k")
        a.mload(addr("RY", k), "y", *CARRIED[k]); a.swap(1); a.sub("y"); a.mstore(addr("RY", k), *LOOSE[k])
    a.label_ref("RTabled"); a.swap(1); a.push("QT + 320*16", None, "q")
    a.jump_out("Table", cond=False)
    a.label("RTabled", [Item("ptr", *PTR)])
    equalities(a)
    a.raw()
    a.raw(";;; ---- the digits of the four scalars: g mod 2^261, g >> 261, |v1|, v2")
    recode_all(a)
    a.raw()
    a.raw(";;; ---- g G + v1 Q - v2 R, from the point at infinity and from the top place: at is where the digits of the")
    a.raw(";;; place are, atail where those of the bit `tail` are")
    a.num(1); a.mstore("INF")
    cdl(a, O_TAIL); a.shr_by(240, "tail"); a.shl_by(2, "t"); a.push("DIG", None, "DIG"); a.op("add", 2, "atail", 0, 1 << 20)
    a.swap(1); a.push("DIG + 4*%d" % (POSITIONS - 1), None, "at"); a.swap(1)
    main_loops(a)
    a.raw()
    a.raw(";;; a signature")
    a.num(1); a.num(0); a.op("mstore", 2)
    a.num(32); a.num(0); a.stop("return", 2)
    a.raw()
    a.raw(";;; not a signature, or not its hints")
    a.label("Reject", [".."])
    a.num(0); a.num(0); a.op("mstore", 2)
    a.num(32); a.num(0); a.stop("revert", 2)
    return a.text()


def parts_text():
    """The two routines of the program, in a macro as those of the libraries are: geas then reads the stack of
    each from its label, not from the first place that jumps to it."""
    a = Asm()
    a.dead = True
    table(a)
    on_curve(a)
    return a.text().lstrip("\n")


def equalities(a):
    """The two equalities of integers, v1 s - v2 r = k1 n and g s - v2 e = k2 n, and v2 != 0. The flags are at
    FLAGS, the limbs of r at IR and those of s at IS."""
    a.note("the integers of the equalities, in limbs of 105 bits: v1 with its sign, 1 or -1, which the flag 2 says")
    limbs33(a, O_V1)
    flag(a, 1, "minus"); a.shl_by(1, "two"); a.num(1); a.sub("sign")
    signed_store(a, "IV1", 3)
    a.note("-v2, and v2 is not zero")
    limbs33(a, O_V2)
    a.dup(1); a.dup(3); a.or_("any"); a.dup(4); a.or_("any"); a.iszero("none")
    if mutant("v2_zero"):
        a.pop()
    else:
        a.jump_out("Reject")
    for k in (2, 1, 0):
        a.num(0); a.sub("nv"); a.mstore(addr("INV2", k), *INTB["INV2"][k])
    a.note("-k1: the flag 4 says that k1 is below zero")
    limbs33(a, O_K1)
    flag(a, 2, "minus"); a.shl_by(1, "two"); a.num(1); a.swap(1); a.sub("sign")
    signed_store(a, "INK1", 3)
    a.note("the digest, 64 bytes: its limbs")
    cdl(a, 296)
    a.dup(1); a.mask("M", M, "l0")
    a.swap(1); a.shr_by(105, "w"); a.mask("M", M, "l1")
    cdl(a, 270)
    a.dup(1); a.shr_by(2, "t"); a.mask("M", M, "l2")
    a.swap(1); a.shr_by(107, "w"); a.mask("M", M, "l3")
    cdl(a, 264); a.shr_by(164, "l4")
    store_limbs(a, "IE", 5)
    a.note("v1 s - v2 r - k1 n is zero, an integer of seven limbs")
    order = [("N%d" % k, N_LIMBS[k]) for k in range(5)]
    int_check(a, [("IV1", 3, "IS", 5), ("INV2", 3, "IR", 5), ("INK1", 3, order, 5)], 7, "first")
    a.note("g, and -k2 with its sign")
    limbs66(a, O_G); store_limbs(a, "IG", 5)
    limbs66(a, O_K2)
    flag(a, 3, "minus"); a.shl_by(1, "two"); a.num(1); a.swap(1); a.sub("sign")
    signed_store(a, "INK2", 5)
    a.note("g s - v2 e - k2 n is zero, an integer of nine limbs")
    int_check(a, [("IG", 5, "IS", 5), ("INV2", 3, "IE", 5), ("INK2", 5, order, 5)], 9, "second")


def recode_all(a):
    """The digits of the four scalars: g mod 2^261 and g >> 261 in windows of 8 bits, |v1| and v2 in windows of 5."""
    a.raw(";;; A scalar k is recoded from its low bit up, as ref/p521h.py's `wnaf` does: where what is left of k is even, the")
    a.raw(";;; digit is zero and the place goes up by one; where it is odd, the digit d is its low w bits u, taken below zero")
    a.raw(";;; (u - 2^w) if u >= 2^(w-1), what is left becomes (k - d) >> w, which is (k >> w) + (u >> (w-1)), and the place")
    a.raw(";;; goes up by w: the w - 1 digits after a digit are zero. The byte written for the digit is u, at DIG + 4 i + the")
    a.raw(";;; number of the scalar. A scalar has up to 267 bits: k is its low word and hi its bits from 256 up, below 2^11.")
    a.raw(";;; The places below 12 are done on the low word alone, which the low w bits of what is left come from there;")
    a.raw(";;; at the first place i that is 12 or more (19 at most), hi << (256 - i) is added to what is left of the low")
    a.raw(";;; word, which is below 2^(256 - i) + 1, and the rest is done on one word, until nothing is left.")
    a.note("g mod 2^261: the low word of g, and 5 bits")
    cdl(a, O_G + 34, "lo"); cdl(a, O_G + 2); a.num(31); a.op("and", 2, "hi", 0, 31)
    recode(a, 0, 8, "RcA", 31)
    a.note("g >> 261: 267 bits")
    cdl(a, O_G + 2); a.shr_by(5, "lo"); cdl(a, O_G); a.shr_by(240, "top")
    a.dup(1); a.num(251); a.op("shl", 2, "t", 0, WORD - 1); a.swap(1); a.swap(2); a.op("or", 2, "lo", 0, WORD - 1)
    a.swap(1); a.shr_by(5, "hi")
    recode(a, 1, 8, "RcB", 2047)
    a.note("|v1| and v2: 33 bytes each")
    cdl(a, O_V1 + 1, "lo"); cdl(a, O_V1); a.shr_by(248, "hi")
    recode(a, 2, 5, "RcC", 255)
    cdl(a, O_V2 + 1, "lo"); cdl(a, O_V2); a.shr_by(248, "hi")
    recode(a, 3, 5, "RcD", 255)


def unit_recode_text():
    a = Asm()
    recode_all(a)
    a.push("4*%d" % POSITIONS, None, "size"); a.push("DIG", None, "DIG"); a.stop("return", 2)
    head = """;;; SPDX-License-Identifier: MIT OR Apache-2.0
;;; The recoding of the four scalars of src/p521/geas/P521H.eas, run alone (written by tools/p521h_gen.py). The input is
;;; laid out as that of the program: g is the 66 bytes at %d, |v1| the 33 at %d, v2 the 33 at %d. The output is the
;;; digits, 4 bytes a place, %d places: for the place i, the bytes of g mod 2^261, of g >> 261, of |v1| and of v2.

#pragma target "cancun"

#define DIG = 0x80

""" % (O_G, O_V1, O_V2, POSITIONS)
    return head + a.text()


def unit_equal_text():
    a = Asm()
    cdl(a, O_FLAGS); a.shr_by(248, "flags"); a.mstore("FLAGS")
    limbs66(a, 132); store_limbs(a, "IR", 5)
    limbs66(a, 198); store_limbs(a, "IS", 5)
    equalities(a)
    a.num(1); a.num(0); a.op("mstore", 2)
    a.num(32); a.num(0); a.stop("return", 2)
    a.label("Reject", [".."])
    a.num(0); a.num(0); a.op("mstore", 2)
    a.num(32); a.num(0); a.stop("return", 2)
    return program_head(""";;; SPDX-License-Identifier: MIT OR Apache-2.0
;;; The two equalities of integers of src/p521/geas/P521H.eas, v1 s - v2 r = k1 n and g s - v2 e = k2 n with v2 not
;;; zero, run alone (written by tools/p521h_gen.py). The input is laid out as that of the program, of which r, s, the
;;; digest, the flags, g, |v1|, v2, |k1| and |k2| are read: no number is compared with n or with p here. The output is
;;; the word 1 if both hold, and the word 0 if not.

#pragma target "cancun"

#define M = (1 << 105) - 1
""") + a.text()


def signed_store(a, reg, count):
    """[sign, l(count-1), .., l0]: each limb times the sign, 1 or -1, to memory at reg."""
    for k in range(count - 1, 0, -1):
        a.swap(1); a.dup(2); a.mul("v"); a.mstore(addr(reg, k), *INTB[reg][k])
    a.mul("v"); a.mstore(reg, *INTB[reg][0])


PROGRAM_HEAD = """;;; SPDX-License-Identifier: MIT OR Apache-2.0
;;; ECDSA over NIST P-521, verified with hints: the verification of a signature on a digest (FIPS 186-5, 6.4.2), on
;;; the EVM, in geas, for a caller that gives, with the signature, numbers that anyone can compute from it and that
;;; make the verification shorter. This file is written by tools/p521h_gen.py, with its stack comments, and is not
;;; edited by hand; ref/p521h.py is the same computation in Python, step by step, and what makes the hints. The
;;; input is
;;;
;;;     Qx (66 bytes) || Qy (66) || r (66) || s (66) || digest (64)        as src/p521/geas/P521.eas takes them, 328 bytes
;;;     flags (1) || tail (2) || y (66) || g (66) || |v1| (33) || v2 (33) || |k1| (33) || |k2| (66)      300 bytes
;;;     slopes, 66 bytes each
;;;
;;; big-endian integers. It returns the word 1 if (r, s) is a signature of the digest for the key Q and the hints
;;; are ones that this program can follow to its end, and a revert with the word 0 if not. Whatever the
;;; hints are, it returns 1 only for a signature that the standard accepts; and for every such signature there are
;;; hints, those of ref/p521h.py's `hints`, with which it returns 1.
;;;
;;; What is verified. With e the digest as an integer, u1 = e / s and u2 = r / s modulo n, the standard asks that
;;; R = u1 G + u2 Q is not the point at infinity and that its x, modulo n, is r. Here R is given: its x is r, or
;;; r + n if the flag 1 is set (then r + n < p is required), and its y is a hint. The program tests
;;;
;;;     (1)  the checks of src/p521/geas/P521.eas: Qx, Qy < p, Q on the curve, 0 < r < n, 0 < s < n
;;;     (2)  R is on the curve
;;;     (3)  v2 is not zero, and v1 s - v2 r = k1 n and g s - v2 e = k2 n, as equalities of integers
;;;     (4)  g G + v1 Q - v2 R is the point at infinity
;;;
;;; the flags 2, 4 and 8 saying that v1, k1 and k2 are below zero. (4) times s is v2 (e G + r Q - s R) = O by (3);
;;; the points are on the curve, whose order n is prime, and v2 is not zero modulo n (0 < v2 < 2^264 < n): so
;;; s R = e G + r Q, which is R = u1 G + u2 Q, and R is not the point at infinity, being a point (x, y). Nothing
;;; else is assumed of the hints: a wrong y, a wrong slope or a wrong scalar makes one of the tests fail, or leads
;;; to a sum that is the sum (4) of the numbers given, which is not the point at infinity unless (3) and (4) hold.
;;;
;;; The equalities (3) are of integers of up to 1,049 bits, in limbs of 105 bits in two's complement: the columns
;;; of the products of limbs are added, carried with SAR, and every limb and the last carry must be zero.
;;;
;;; The sum (4). g is cut in g0 = g mod 2^261 and g1 = g >> 261, and the sum is g0 G + g1 (2^261 G) + |v1| Q' - v2 R
;;; with Q' = Q, or -Q if v1 is below zero: four scalars, of which each is recoded in signed digits (ref/p521h.py's
;;; `wnaf`: a digit is zero, or odd and below 2^(w-1) in absolute value, w = 8 for g0 and g1 and 5 for |v1| and v2;
;;; a digit of the place i counts 2^i). The multiples 1, 3, .., 127 of G and of 2^261 G are in the code; those of
;;; Q' and of -R, 1, 3, .., 15, are computed first (Table). The sum goes from the top place down: the point is
;;; doubled, and the multiples that the digits of the place say are added, opposite for a digit below zero.
;;;
;;; The points are (x, y), not projective: a doubling and an addition each need a division, whose result, the
;;; slope, the caller gives in the input, in the order in which the program needs them, and the program tests each
;;; (src/p521/geas/lib/P521HField.eas: ADouble, APlus, ADoubleAdd). A doubling that is followed by an addition is one
;;; operation, 2 A + T = (A + T) + A, with two slopes. Before a slope of an addition is read, the two points are
;;; tested to have different x: if they have the same, they are the same point, which is doubled, or opposite
;;; ones, and the sum is the point at infinity (the word at INF), from which the next point starts again. The
;;; slopes of the two tables are read first, then those of the sum; at the end every byte of the input must have
;;; been read.
;;;
;;; The tail. Below the bit `tail` of the scalars (the places i < tail) the sum goes on as src/p521/geas/P521.eas does
;;; it: the point is (X, Y, 1), and Double and AddMixed of src/p521/geas/lib/P521Field.eas need no slope. tail = 0 is
;;; every slope given; tail above the last place is no slope but those of the tables. The caller chooses it: a slope
;;; is 66 bytes of calldata.
;;;
;;; %(gas)s
;;; The code is %(size)s bytes: above the 24,576 of EIP-170, below the 65,536 that Sepolia and hegota-devnet-0 take.
;;;
;;; The field, the points and their memory are src/p521/geas/lib/P521Field.eas's. This program's memory is below them and
;;; above them:
;;;
;;;     0x00           the word returned
;;;     0x20           INF
;;;     FLAGS          the flags
;;;     DIG            the digits: for the place i, the bytes 4 i to 4 i + 3 are those of g0, g1, |v1| and v2
;;;     GBUF           an entry of a table of the code, as it is in the code
;;;     IS .. INK2     the limbs of the integers of the two equalities
;;;     QT             the tables of Q' and of -R: 32 entries of 320 bytes, x and y
;;;
;;; Every instruction is followed by the stack that it leaves, top first. geas reads those that are before the
;;; first call of a routine; units/p521h_comments.py has it read all of them.

#pragma target "cancun"

#include "lib/P521Field.eas"
#include "lib/P521HField.eas"
"""

GAS_NOTE = """Gas (units/p521h_gas.py, 20 random signatures). With every slope given the input is about 28,400 bytes
;;; and the execution takes 915,843 to 940,358 gas (mean 927,726): 143 doublings at 2,297, 117 doublings and
;;; additions at 3,478, 29 additions at 1,987 on average, the two tables 39,258, the loads of the points 23,601,
;;; the recoding 21,336, the loop 38,799, the checks of the input and the two equalities 10,462. Where a
;;; transaction pays 64 gas a byte of calldata at least, a tail of 44 to 46 makes it pay least: 1.53M on average,
;;; for 1.83M with every slope given and 3.70M for src/p521/geas/P521.eas."""


def program_head(head):
    """The constants of the program, after its header."""
    out = [head]
    out.append("#define FLAGS = 0x40                   ; the flags")
    out.append("#define DIG = 0x80                     ; the digits: 4 bytes a place, one a scalar, %d places" % POSITIONS)
    out.append("#define IS = 0x5a0                     ; the limbs of the integers of the two equalities: s, r, the digest, g,")
    out.append("#define IR = IS + 160                  ; and v1, -v2, -k1, -k2 with their signs")
    out.append("#define IE = IS + 320")
    out.append("#define IG = IS + 480")
    out.append("#define IV1 = IS + 640")
    out.append("#define INV2 = IV1 + 96")
    out.append("#define INK1 = IV1 + 192")
    out.append("#define INK2 = IV1 + 288")
    out.append("")
    out.append(";;; n in three words, p - n in two, the limbs of n and those of b.")
    out.append("#define N_HI = 0x%x" % (N >> 512))
    out.append("#define N_MID = 0x%x" % ((N >> 256) & (WORD - 1)))
    out.append("#define N_LO = 0x%x" % (N & (WORD - 1)))
    out.append("#define PN_HI = 0x%x" % ((P - N) >> 256))
    out.append("#define PN_LO = 0x%x" % ((P - N) & (WORD - 1)))
    out.extend("#define N%d = 0x%x" % (k, N_LIMBS[k]) for k in range(5))
    out.extend("#define B%d = 0x%x" % (k, B_LIMBS[k]) for k in range(5))
    out.append("")
    return "\n".join(out) + "\n"


PROGRAM_SIZE = [None]                   # the bytes of the code of the program, once it is assembled


def program_file():
    code_size = PROGRAM_SIZE[0] or 0
    out = [program_head(PROGRAM_HEAD % {"gas": GAS_NOTE, "size": "{:,}".format(code_size)}).rstrip("\n"), ""]
    out.append("#define %P521HParts {                   ; [fwd, ptr, ret]")
    out.append(parts_text().rstrip("\n"))
    out.append("}")
    out.append("")
    out.append(program_text().rstrip("\n"))
    out.append("")
    out.append("    %P521HParts")
    out.append("    %P521Mixed")
    out.append("    %P521Core")
    out.append("    %P521Zero")
    out.append("    %P521HRoutines")
    out.append("")
    out.append("    %P521Table")
    out.append("    %P521HTable")
    return "\n".join(out) + "\n"


def write(path, text):
    full = os.path.join(ROOT, path)
    open(full, "w").write(text)
    said = subprocess.run([GEAS, "-f", "-w", full], capture_output=True, text=True)
    assert said.returncode == 0, said.stderr
    run = subprocess.run([GEAS, "-a", path], capture_output=True, text=True, cwd=ROOT)
    return run.stdout.strip(), run.stderr


if __name__ == "__main__":
    code, said = write("src/p521/geas/lib/P521HField.eas", lib_text())
    if "--bounds" in sys.argv:
        print("every sum, difference and product of the routines is below 2^%d in absolute value; a chain leaves a limb 1 below 2^105 + 2^%d"
              % (PEAK[0], LIMB1[0].bit_length()))
    for path, text in (("units/P521HField", unit_field_text), ("units/P521HRecode", unit_recode_text),
                       ("units/P521HEqual", unit_equal_text), ("src/p521/geas/P521H", program_file), ("src/p521/geas/P521H", program_file)):
        code, said = write(path + ".eas", text())           # the program twice: its header says the size of its code
        if path == "src/p521/geas/P521H":
            PROGRAM_SIZE[0] = len(code) // 2
        assert not said, said
        open(os.path.join(ROOT, path + ".hex"), "w").write(code + "\n")
    for path in ("units/P521HField", "units/P521HRecode", "units/P521HEqual", "src/p521/geas/P521H"):
        print("%-20s %6d bytes" % (path, len(open(os.path.join(ROOT, path + ".hex")).read().strip()) // 2))
