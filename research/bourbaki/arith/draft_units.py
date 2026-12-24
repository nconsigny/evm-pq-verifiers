"""Drafts the two units of research/bourbaki/arith (KB1.eas, KB2.eas) with their constants.

    /projects/pq-evm-verifiers/.venv/bin/python -I research/bourbaki/arith/draft_units.py

KB1: the chirp.  One word of four 64-bit lanes, each lane j multiplied by its own constant
     s^j and reduced below q: the per-lane diagonal that Bluestein, Rader and any twist of
     X^4 - g to Y^4 - g0 need.  The reduction is the kernels' own (Plantard weights, `and`
     with the high halves, `mulmod` by q 2^192 modulo 2^256 - 1, `and` with the low halves).

KB2: one element of a row of ML-DSA-44 in the twisted basis: five products, each ONE `mulmod`
     modulo 2^256 - g0 (which folds c_k+4 by g0 itself), one accumulator, one reduction.
     What a row would cost if the chirp were free.
"""
import os
import sys

Q = 8380417
ALL = (1 << 256) - 1
ONES = sum(1 << (64 * i) for i in range(4))
LOW = 0xffffffff * ONES                      # the low half of each lane
HIGH = (0xffffffff << 32) * ONES             # the high half of each lane
BIAS = (1 << 32) * ONES
SCALE = Q << 192
DME4 = 0xffffffff * ONES                     # the even fields of a key word, at 64-bit pitch
QINV64 = pow(Q, -1, 1 << 64)
G0 = 3                                       # a small root: the twisted ring is Y^4 - 3
S = 1234567                                  # a chirp ratio (any element of F_q)
HERE = os.path.dirname(os.path.abspath(__file__))


def plantard(v):
    """The constant K with which a half x below 2^32 contributes v x to the answer."""
    w = (-(1 << 64) * v) % Q
    return (w * QINV64) % (1 << 64)


def h(x):
    return hex(x)


class Asm:
    def __init__(self, head):
        self.lines = list(head)
        self.stack = []

    def emit(self, op, pops=0, pushes=(), arg=None):
        for _ in range(pops):
            self.stack.pop(0)
        for name in pushes:
            self.stack.insert(0, name)
        text = op if arg is None else "%s %s" % (op, arg)
        self.lines.append("    %-38s ; [%s]" % (text, ", ".join(self.stack)))

    def push(self, value, name):
        self.emit("push", 0, (name,), h(value) if value > 9 else str(value))

    def dup(self, name):
        i = self.stack.index(name) + 1
        self.emit("dup%d" % i, 0, (name,))

    def op(self, name, pops, result):
        self.emit(name, pops, (result,))

    def text(self):
        return "\n".join(self.lines) + "\n"


HEAD1 = """;;; SPDX-License-Identifier: MIT OR Apache-2.0
;;; A kill test of research/BOURBAKI-ARITHMETIC.md (idea W1): the chirp, the per-lane diagonal.
;;;
;;; One word of four 64-bit lanes, each below 2^27, is multiplied lane by lane by s^j and
;;; reduced below q.  That is what Bluestein's and Rader's identities ask of this machine, and
;;; what a twist of Z_q[X]/(X^4 - g) to Z_q[Y]/(Y^4 - g0) with a small g0 would cost on every
;;; word of every transform and on every element of every row.  Four masks, four `mul`, three
;;; `add`, and the kernels' own reduction (Plantard weights, high halves, `mulmod` by q 2^192
;;; modulo 2^256 - 1, low halves).  The answer is the word, each lane s^j w_j modulo q.
;;;
;;; research/bourbaki/arith/test_bourbaki.py runs it against Python and measures it.

#pragma target "cancun\""""

HEAD2 = """;;; SPDX-License-Identifier: MIT OR Apache-2.0
;;; A kill test of research/BOURBAKI-ARITHMETIC.md (idea W1): one element of a row of ML-DSA-44
;;; in a twisted basis, where the ring is Y^4 - g0 with g0 small.
;;;
;;; Modulo 2^256 - g0, one `mulmod` is the whole product of two elements of degree 3: the
;;; linear convolution has seven coefficients c_0 to c_6 at the pitch 64, and 2^256 = g0 brings
;;; c_k+4 back to the lane k already multiplied by g0.  So a product is one instruction and one
;;; accumulator, where L2c takes `mul` and `mulmod` and two accumulators that the reduction
;;; weights by 1 - g and g.  Five products of a key word (even fields, 64-bit pitch) by a word
;;; of a transform, then one reduction of the single accumulator to four times the element,
;;; every lane below q.
;;;
;;; The lanes are exact only for a small g0: see research/bourbaki/arith/modg.py, which gives
;;; g0 <= 17510 at best and 394148 for the smallest root that FIPS 204's quartics give.
;;;
;;; research/bourbaki/arith/test_bourbaki.py runs it against Python and measures it.

#pragma target "cancun\""""


def kb1():
    a = Asm([HEAD1, ""])
    a.push(BIAS, "BIAS")
    a.push(LOW, "LOW")
    a.push(HIGH, "HIGH")
    a.push(SCALE, "SCALE")
    a.push(ALL, "ALL")
    a.push(0, "at")
    a.op("calldataload", 1, "W")
    for j in range(4):
        a.dup("W")
        a.push(((1 << 64) - 1) << (64 * j), "M%d" % j)
        a.op("and", 2, "w%d" % j)
        a.push(plantard(pow(S, j, Q)), "K%d" % j)
        a.op("mul", 2, "t%d" % j)
        if j:
            a.op("add", 2, "T")
    a.emit("swap1", 0, ())
    a.stack[0], a.stack[1] = a.stack[1], a.stack[0]
    a.lines[-1] = "    %-38s ; [%s]" % ("swap1", ", ".join(a.stack))
    a.emit("pop", 1, ())
    a.dup("BIAS")
    a.op("add", 2, "T")
    a.dup("HIGH")
    a.op("and", 2, "h")
    a.dup("SCALE")
    a.op("mulmod", 3, "hq")
    a.dup("LOW")
    a.op("and", 2, "C")
    a.push(0, "at")
    a.emit("mstore", 2, ())
    a.push(32, "size")
    a.push(0, "0")
    a.emit("return", 2, ())
    return a.text()


def kb2(nprod=5):
    a = Asm([HEAD2, ""])
    a.push(BIAS, "BIAS")
    a.push(LOW, "LOW")
    a.push(HIGH, "HIGH")
    a.push(SCALE, "SCALE")
    a.push(DME4, "DME4")
    a.push(ALL, "ALL")
    for j in range(nprod):
        a.push((1 << 256) - G0, "MG")
        a.push(64 * j, "at")
        a.op("calldataload", 1, "W")
        a.push(64 * j + 32, "at")
        a.op("calldataload", 1, "key")
        a.dup("DME4")
        a.op("and", 2, "A")
        a.op("mulmod", 3, "P" if j else "acc")
        if j:
            a.op("add", 2, "acc")
    a.dup("acc")
    a.push(32, "32")
    a.op("shr", 2, "x")
    a.dup("LOW")
    a.op("and", 2, "hi")
    a.push(plantard(4 * (1 << 32) % Q), "KH")
    a.op("mul", 2, "t")
    a.emit("swap1", 0, ())
    a.stack[0], a.stack[1] = a.stack[1], a.stack[0]
    a.lines[-1] = "    %-38s ; [%s]" % ("swap1", ", ".join(a.stack))
    a.dup("LOW")
    a.op("and", 2, "lo")
    a.push(plantard(4), "KL")
    a.op("mul", 2, "u")
    a.op("add", 2, "T")
    a.dup("BIAS")
    a.op("add", 2, "T")
    a.dup("HIGH")
    a.op("and", 2, "h")
    a.dup("SCALE")
    a.op("mulmod", 3, "hq")
    a.dup("LOW")
    a.op("and", 2, "C")
    a.push(0, "at")
    a.emit("mstore", 2, ())
    a.push(32, "size")
    a.push(0, "0")
    a.emit("return", 2, ())
    return a.text()


def main():
    open(os.path.join(HERE, "KB1.eas"), "w").write(kb1())
    open(os.path.join(HERE, "KB2.eas"), "w").write(kb2())
    print("wrote KB1.eas, KB2.eas  (S = %d, g0 = %d)" % (S, G0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
