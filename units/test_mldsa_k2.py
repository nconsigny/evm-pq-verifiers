#!/usr/bin/env python3
"""The kernels on a key given modulo the factors of degree 4 of X^256 + 1 (src/mldsa/geas/MLDSAForward2.eas and
src/mldsa/44/geas/MLDSA44Matrix2.eas, MLDSA65Matrix2.eas, MLDSA87Matrix2.eas; and src/mldsa/44/geas/MLDSA44Matrix3.eas and MLDSA87Matrix3.eas,
which are MLDSA44Matrix2 and MLDSA87Matrix2 with another last stage), alone, against the references. No verifier
calls them yet.

    .venv/bin/python units/test_mldsa_k2.py [cases for each set, default 3000] [seed, default 1]

1. What the programs are made of. Their instructions: none reads storage, calls or creates; none jumps, but
   MLDSA87Matrix2 in the one loop of its last stage. Each word that MLDSAForward2 returns is, as an expression
   of its calldata, the word that the ported kernel MLDSAForward evaluates at four roots: the two programs are
   run on symbols, with one table of expressions for both. Its lanes, by intervals on its code, for any calldata
   whose lanes are below 2 Q: between Q and 15 Q (`intervals` says what it uses of the arithmetic). Each kernel
   of the rows ends with the instructions of the ported one (MLDSA44Matrix, 65, 87) from the first register of
   its last stages, one for one, but for two numbers: the place of the hints in the calldata and, for ML-DSA-87,
   where the loop jumps back to, which is the same instruction of the same stages. Those stages are then run
   from their first instruction on an empty stack, with numbers where they are known (`walk`): they take no
   word that they did not push, read the calldata at the hints only, read of memory nothing but the 64 words
   that the products leave and what they stored themselves, and return the bytes of w1Encode for a row. And the
   products before them read each word of the transforms and each element of the key once, and store the 64
   words and nothing else.
2. MLDSAForward2 alone, against the layers of FIPS 204 (ref/mldsa_k2pk.py's `six`): polynomials with lanes
   anywhere below 2 Q, at the two ends, as z and as c are; every lane returned is in the interval of 1, and its
   residue is the reference's.
3. Each kernel of the rows alone, against ref/mldsa_k2pk.py's `row`: lanes of the transforms anywhere below
   2^27, or as the transform returns them, or all at 2^27 - 1; fields of the key anywhere in 32 bits, or below
   Q, or all 2^32 - 1; hints at random, none, all. And its products alone (its code before the last stages, made
   to return the 64 words that they leave): four times the elements of the row, every lane below Q. And on
   calldata of random bytes, and cut short: it returns the bytes of a row.
4. The two together against the ported kernels and against ref/mldsa.py: for a matrix, a t1, a response, a
   challenge and hints, MLDSAForward and the ported kernel of the rows on the key of ref/mldsa_kpk.py, and
   MLDSAForward2 and the new one on the key of ref/mldsa_k2pk.py, return the same bytes,
   w1Encode(UseHint(h, A z - c t1 2^13)). And the 64 words that the last stages start from are the same in the
   two programs: the products of each, alone, leave what the two first layers of FIPS 204's inverse transform
   (lengths 1 and 2, nothing divided) make of the pointwise products, every lane below Q.
5. Signatures: every vector of vectors/MLDSA44.json (65, 87) whose key is whole and whose hints decode, its key
   expanded by ref/mldsa_k2pk.py: the rows that the kernels return are those of ref/mldsa.py, and hashing them
   gives c~ if and only if the vector says that the signature holds (when z is in range). And for those that
   hold, the last polynomial of each row made by the transform itself, as a verifier with a packed key would:
   MLDSAForward2 of Q - t1 2^13, its lanes, which are not reduced, as the fields of the key.
6. Faults: seven changes of each source, one at a time (a root one more, a transform taken twice, no 2^32
   before the reduction, the odd elements read at the even ones' place, a weight without its 2^32, the sign of
   g, three times the element in the place of four): each is found by the bytes of the rows and by the 64 words.
7. The gas of a call of each kernel, next to that of the ported one. A kernel has no branch that depends on its
   input: its gas is the same on every input, which 2, 3 and 4 check.
8. MLDSA44Matrix3. Its products are the bytes of MLDSA44Matrix2's, its inverse transform the bytes of the ported
   kernel's (from the first register of its last stages to where it reads the hints), and what follows is run
   as in 1: no word taken but its own, the hints, the 64 words. 3, 4, 5 and 6 are run on it as on MLDSA44Matrix2
   (in 4, its answer is that of MLDSA44Matrix2 and of the ported kernel). And its last stage alone, the 64 words
   that it reads copied from the calldata, against the ported one made alone the same way: the same 192 bytes on
   any words and any hints (random words, lanes at each of the 88 boundaries of the index and next to them, the
   extreme words); the 256 values of each of the 32 bytes of hints, the others zero, which with the `or` of the
   four products of a block is every word of hints; and against ref/mldsa.py on rows of coefficients turned to
   phases with an error anywhere in ZKNox's bound: random rows, every coefficient on a boundary of a cell of
   HighBits or next to it, the cells 43 and 0 with hints both ways, no hint, every hint, 80 hints. Faults of the
   stage (the place of a word's indices, a hint moved, 88 left in, a turn of one bit more, the bytes of a group
   not exchanged, no offset, the last shift one bit short) are each found by the rows and by the stage alone.
9. MLDSA87Matrix3. Its products are the bytes of MLDSA87Matrix2's, its inverse transform the bytes of the ported
   kernel of ML-DSA-87 (to after its last store of a word of phases), and its last stage the instructions of
   the ported kernel of ML-DSA-65 from there on, one for one, but for the place of the hints: no jump is left.
   Run as in 1, it takes no word but its own, the hints, the 64 words. That stage and the loop of the ported
   kernel of ML-DSA-87 are run alone on symbols, a number for a word where it is known and an expression of the
   64 words and of the hints where not (`follow`): the 128 bytes that the two return are the same expressions.
   And 3, 4, 5, 6 and 8 as for MLDSA44Matrix3: the rows against the reference, the same answer as MLDSA87Matrix2
   and the ported kernel, the vectors, the two stages alone on arbitrary words and on the phases of coefficients
   (the 16 cells of this set, the cells 15 and 0 with hints both ways) and on every value of every byte of hints,
   and faults of the stage (the hints read a word further, a mask of the indices a bit short, no offset, the
   packing a bit further, the bytes of the hints not exchanged), each found by the rows and by the stage alone.
"""

import concurrent.futures
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import kernels
import mldsa
import mldsa_k2pk as k2
import mldsa_kpk
import pq
import layout
from mldsa import D, Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
ALL = (1 << 256) - 1
ONES = sum(1 << (64 * i) for i in range(4))
LOW = 0xffffffff * ONES
HIGH = LOW << 32
FORWARD_GAS = 10758                                   # what a call takes, which every run below must take
MATRIX_GAS = {"MLDSA44Matrix2": 42373, "MLDSA65Matrix2": 40405, "MLDSA87Matrix2": 48392, "MLDSA44Matrix3": 39279, "MLDSA87Matrix3": 47625}
KERNELS = [(name, "Matrix2") for name in NAMES] + [("MLDSA44", "Matrix3"), ("MLDSA87", "Matrix3")]        # the kernels of the rows
THIRD = ("MLDSA44", "MLDSA87")                        # the sets that have a Matrix3: their last stage is not the ported kernel's
PRELUDE = bytes.fromhex("6108005f601837")             # push2 2048, push0, push1 24, calldatacopy: 64 words to where a last stage reads them
BOUND = 128 * Q + 1                                   # the error of a phase is below this (ZKNox, ADR-014)
COMMUTE = {0x01, 0x02, 0x16, 0x17, 0x18}              # add, mul, and, or, xor
ARITHMETIC = {0x01: 2, 0x02: 2, 0x03: 2, 0x06: 2, 0x08: 3, 0x09: 3, 0x10: 2, 0x11: 2, 0x14: 2, 0x15: 1, 0x16: 2, 0x17: 2, 0x18: 2, 0x19: 1,
              0x1a: 2, 0x1b: 2, 0x1c: 2}              # the instructions that compute, and what each takes
ALLOWED = set(ARITHMETIC) | {0x35, 0x50, 0x51, 0x52, 0xf3}
NAMED = {0x01: "add", 0x02: "mul", 0x03: "sub", 0x06: "mod", 0x09: "mulmod", 0x16: "and"}


def code(name):
    return bytes.fromhex(pq.code_of(name))


def instructions(program):
    """[(byte offset, opcode, immediate)]"""
    out, pc = [], 0
    while pc < len(program):
        n = program[pc] - 0x5f if 0x60 <= program[pc] <= 0x7f else 0
        out.append((pc, program[pc], int.from_bytes(program[pc + 1:pc + 1 + n], "big")))
        pc += 1 + n
    return out


def is_push(op):
    return 0x5f <= op <= 0x7f


def width(name):
    """The bits of a coefficient of w1."""
    return 6 if mldsa.PARAMS[name][4] == (Q - 1) // 88 else 4


# ------------------------------------------------------------------------------------------------- 1. the programs

def symbolic(program, table, watch=None):
    """Straight-line code on expressions of its calldata, numbered in `table`: an expression has the same number
    in every run on that table. Returns the bytes of memory at the end (for each address, the expression of the
    word that was stored there and which of its bytes) and what `watch` kept, called before each instruction."""
    ins = instructions(program)
    stack, memory, seen, consts = [], {}, [], {}
    def node(*key):
        return table.setdefault(key, len(table))
    for i, (pc, op, value) in enumerate(ins):
        if watch:
            got = watch(i, ins, stack)
            if got is not None:
                seen.append(got)
        if is_push(op):
            e = node("const", value)
            consts[e] = value
            stack.insert(0, e)
        elif 0x80 <= op <= 0x8f:
            stack.insert(0, stack[op - 0x80])
        elif 0x90 <= op <= 0x9f:
            stack[0], stack[op - 0x8f] = stack[op - 0x8f], stack[0]
        elif op == 0x50:
            stack.pop(0)
        elif op == 0x35:
            stack.insert(0, node("calldata", consts[stack.pop(0)]))
        elif op == 0x51:
            at = consts[stack.pop(0)]
            parts = tuple(memory.get(at + k) for k in range(32))
            whole = parts[0] is not None and all(p == (parts[0][0], k) for k, p in enumerate(parts))
            stack.insert(0, parts[0][0] if whole else node("memory", parts))
        elif op == 0x52:
            at, e = consts[stack.pop(0)], stack.pop(0)
            for k in range(32):
                memory[at + k] = (e, k)
        elif op == 0xf3:
            return memory, seen
        else:
            args = [stack.pop(0) for _ in range(3 if op == 0x09 else 2)]
            stack.insert(0, node(NAMED[op], *args))
    raise AssertionError("no return")


def evaluation(i, ins, stack):
    """If the instruction i of the ported forward kernel starts the evaluation of a word at its four roots (three
    times dup, dup, push, mul, mod, push, mstore, then push, mul, mod, push, mstore): which word, and what it is."""
    shape = [op for pc, op, value in ins[i:i + 26]]
    if (len(shape) == 26 and all(0x80 <= shape[k] <= 0x8f and shape[k + 1] == 0x81 and is_push(shape[k + 2]) and shape[k + 3:k + 5] == [0x02, 0x06]
                                 and is_push(shape[k + 5]) and shape[k + 6] == 0x52 for k in (0, 7, 14))
            and is_push(shape[21]) and shape[22:24] == [0x02, 0x06] and is_push(shape[24]) and shape[25] == 0x52):
        n, rest = divmod(ins[i + 24][2], 64)
        assert rest == 0 and n < 64
        return n, stack[0]


class Lanes:
    """A word whose four lanes of 64 bits are each between lo and hi."""
    def __init__(self, lo, hi):
        assert 0 <= lo <= hi < 1 << 64, "a lane that can overflow"
        self.lo, self.hi = lo, hi


def intervals(program, below):
    """The lanes of the words that the forward kernel returns when every lane of its calldata is below `below`:
    {address: (least, most)}. What is used of the arithmetic, and nothing else: the sum of two words whose lanes
    are known is known, lane by lane, if no lane can reach 2^64, and their difference if no lane can borrow; the
    low half of each lane of mulmod(x and HIGH, Q 2^192, 2^256 - 1) is floor(h Q / 2^32) for the high half h of
    that lane of x, so below Q, whatever x is (the product by Q 2^192 modulo 2^256 - 1 turns the word by 192
    bits: h Q, below 2^55, lands 32 bits below its lane, and the four do not overlap). Every other result is
    not known."""
    stack, memory = [], {}
    def known(x):
        if isinstance(x, Lanes):
            return x
        if x[0] == "const" and x[1] == (x[1] & (2**64 - 1)) * ONES:
            return Lanes(x[1] & (2**64 - 1), x[1] & (2**64 - 1))
    for pc, op, value in instructions(program):
        if is_push(op):
            stack.insert(0, ("const", value))
        elif 0x80 <= op <= 0x8f:
            stack.insert(0, stack[op - 0x80])
        elif 0x90 <= op <= 0x9f:
            stack[0], stack[op - 0x8f] = stack[op - 0x8f], stack[0]
        elif op == 0x50:
            stack.pop(0)
        elif op == 0x35:
            assert stack.pop(0)[0] == "const"
            stack.insert(0, Lanes(0, below - 1))
        elif op == 0x51:
            stack.insert(0, memory[stack.pop(0)[1]])
        elif op == 0x52:
            at = stack.pop(0)[1]
            assert at % 32 == 0
            memory[at] = stack.pop(0)
        elif op == 0xf3:
            start, size = stack[0][1], stack[1][1]
            assert all(isinstance(memory[at], Lanes) for at in range(start, start + size, 32)), "a returned word whose lanes are not known"
            return {at: (memory[at].lo, memory[at].hi) for at in range(start, start + size, 32)}
        else:
            args = [stack.pop(0) for _ in range(3 if op == 0x09 else 2)]
            a, b = known(args[0]), known(args[1])
            if op == 0x01 and a and b:
                result = Lanes(a.lo + b.lo, a.hi + b.hi)
            elif op == 0x03 and a and b and a.lo >= b.hi:
                result = Lanes(a.lo - b.hi, a.hi - b.lo)
            elif op == 0x16 and ("const", HIGH) in args:
                result = ("high",)
            elif op == 0x09 and sorted(args[:2]) == [("const", Q << 192), ("high",)] and args[2] == ("const", ALL):
                result = ("turned",)
            elif op == 0x16 and ("const", LOW) in args and ("turned",) in args:
                result = Lanes(0, Q - 1)
            else:
                assert op in (0x01, 0x02, 0x03, 0x09, 0x16), "an instruction that is not expected: %#x" % op
                result = ("any",)
            stack.insert(0, result)
    raise AssertionError("no return")


def last_stages(matrix):
    """Where the last stages of a kernel of the rows start: the first of the seven registers that they push
    before their first load of memory."""
    ins = instructions(matrix)
    first = next(i for i, (pc, op, value) in enumerate(ins) if op == 0x51)
    assert ins[first - 9][1] == 0x52 and all(is_push(ins[first - 1 - k][1]) for k in range(8))
    return ins[first - 8][0]


def products_of(name):
    """The code of a kernel of the rows before its last stages, made to return the 64 words that they read."""
    program = code(name)
    return (program[:last_stages(program)] + bytes.fromhex("6108006018f3")).hex()        # push2 2048, push1 24, return


def compute(op, args):
    """An instruction that computes, on numbers."""
    a, b, c = (args + [0, 0])[:3]
    return {0x01: lambda: a + b, 0x02: lambda: a * b, 0x03: lambda: a - b, 0x06: lambda: a % b if b else 0, 0x08: lambda: (a + b) % c if c else 0,
            0x09: lambda: (a * b) % c if c else 0, 0x10: lambda: int(a < b), 0x11: lambda: int(a > b), 0x14: lambda: int(a == b), 0x15: lambda: int(a == 0),
            0x16: lambda: a & b, 0x17: lambda: a | b, 0x18: lambda: a ^ b, 0x19: lambda: ALL - a, 0x1a: lambda: (b >> (8 * (31 - a))) & 0xff if a < 32 else 0,
            0x1b: lambda: b << a if a < 256 else 0, 0x1c: lambda: b >> a if a < 256 else 0}[op]() & ALL


def walk(program, start):
    """The code of `program` from `start`, run on an empty stack with a number for a word where it is known and
    None where it is not (what is read of the calldata or of memory, and what is computed from it). Fails if an
    instruction takes a word that is not there, or if an address or what decides a jump is not known. Returns
    the bytes of memory that were read before the code stored them, the addresses read of the calldata, what is
    returned (address, size), the bytes stored, and the instructions run."""
    ins = instructions(program)
    index = {pc: i for i, (pc, op, value) in enumerate(ins)}
    i, stack, read, written, loads, steps = index[start], [], set(), set(), [], 0
    def take(n):
        assert len(stack) >= n, "the last stages take a word that they did not push"
        return [stack.pop(0) for _ in range(n)]
    while True:
        pc, op, value = ins[i]
        i, steps = i + 1, steps + 1
        assert steps < 10**6
        if is_push(op):
            stack.insert(0, value)
        elif 0x80 <= op <= 0x8f:
            assert len(stack) >= op - 0x7f, "the last stages copy a word that they did not push"
            stack.insert(0, stack[op - 0x80])
        elif 0x90 <= op <= 0x9f:
            assert len(stack) > op - 0x8f, "the last stages move a word that they did not push"
            stack[0], stack[op - 0x8f] = stack[op - 0x8f], stack[0]
        elif op == 0x5b:
            pass
        elif op == 0x57:
            to, taken = take(2)
            assert to is not None and taken is not None, "a jump that depends on what is read"
            if taken:
                assert ins[index[to]][1] == 0x5b
                i = index[to]
        elif op == 0x35:
            at, = take(1)
            assert at is not None
            loads.append(at)
            stack.insert(0, None)
        elif op == 0x51:
            at, = take(1)
            assert at is not None, "a load at a place that depends on what is read"
            read.update(b for b in range(at, at + 32) if b not in written)
            stack.insert(0, None)
        elif op == 0x52:
            at, word = take(2)
            assert at is not None, "a store at a place that depends on what is read"
            written.update(range(at, at + 32))
        elif op == 0x50:
            take(1)
        elif op == 0xf3:
            at, size = take(2)
            return read, loads, (at, size), written, steps
        else:
            args = take(ARITHMETIC[op])
            stack.insert(0, None if None in args else compute(op, args))


def made_forward():
    forward, forward2 = code("MLDSAForward"), code("MLDSAForward2")
    ins = instructions(forward2)
    assert len(forward2) <= pq.CODE_LIMIT and all(is_push(op) or 0x80 <= op <= 0x9f or op in ALLOWED for pc, op, value in ins)
    assert [op for pc, op, value in ins].count(0xf3) == 1 and ins[-1][1] == 0xf3
    table = {}
    memory, seen = symbolic(forward, table, evaluation)
    words = dict(seen)
    assert sorted(words) == list(range(64))
    size = len(table)
    memory2, seen2 = symbolic(forward2, table)
    for n in range(64):
        parts = [memory2.get(32 * n + k) for k in range(32)]
        assert all(p == (words[n], k) for k, p in enumerate(parts)), "MLDSAForward2: the word %d is not the one that MLDSAForward evaluates" % n
    assert len(table) == size and forward2.endswith(bytes.fromhex("6108005ff3"))          # push2 2048, push0, return
    bounds = intervals(forward2, 2 * Q)
    least, most = min(lo for lo, hi in bounds.values()), max(hi for lo, hi in bounds.values())
    assert sorted(bounds) == [32 * n for n in range(64)] and Q < least and most < 15 * Q < 1 << 27
    assert max(hi for lo, hi in intervals(forward2, 3 * Q).values()) < 1 << 27
    return len(forward2), least, most


def made_rows(name):
    k, l = mldsa.PARAMS[name][:2]
    cols = l + 1
    matrix, matrix2 = code(name + "Matrix"), code(name + "Matrix2")
    assert len(matrix2) <= pq.CODE_LIMIT
    start, start2 = last_stages(matrix), last_stages(matrix2)
    old, new = [x for x in instructions(matrix) if x[0] >= start], [x for x in instructions(matrix2) if x[0] >= start2]
    before = [x for x in instructions(matrix2) if x[0] < start2]
    # the last stages: the ported ones, instruction for instruction, but for the place of the hints and that of the loop
    assert len(old) == len(new) and len(matrix) - start == len(matrix2) - start2
    changed = []
    for i, ((pc, op, value), (pc2, op2, value2)) in enumerate(zip(old, new)):
        assert op == op2 and pc - start == pc2 - start2, "%sMatrix2: the last stages are not the ported ones" % name
        assert is_push(op) or 0x80 <= op <= 0x9f or op in ALLOWED or op in (0x57, 0x5b)
        if value != value2:
            after = old[i + 1][1]
            assert op == 0x61 and after in (0x35, 0x57), "%sMatrix2: a constant of the last stages is not the ported one" % name
            if after == 0x35:
                assert (value, value2) == (4096 * cols, 2048 * cols)
            else:
                assert value - start == value2 - start2 and matrix[value] == matrix2[value2] == 0x5b
            changed.append(after)
    jumps = [op for pc, op, value in new if op in (0x56, 0x57, 0x5b)]
    assert sorted(changed) == ([0x35, 0x57] if name == "MLDSA87" else [0x35]) and jumps == ([0x5b, 0x57] if name == "MLDSA87" else [])
    assert [op for pc, op, value in new].count(0xf3) == 1 and new[-1][1] == 0xf3
    # what they take: nothing of the stack, the hints, the 64 words
    read, loads, answer, written, steps = walk(matrix2, start2)
    assert loads == [2048 * cols] and answer == (0, 32 * width(name))
    assert read <= set(range(24, 24 + 2048)), "%sMatrix2: the last stages read memory that the products did not store" % name
    assert set(range(answer[0], answer[0] + answer[1])) <= written
    # the products: no jump, each word of the transforms and each element of the key read once, the 64 words stored
    assert all(is_push(op) or 0x80 <= op <= 0x9f or op in ALLOWED for pc, op, value in before) and not any(op in (0x51, 0xf3) for pc, op, value in before)
    assert all(is_push(before[i - 1][1]) for i in range(len(before)) if before[i][1] in (0x52, 0x35))
    stores = sorted(before[i - 1][2] for i in range(len(before)) if before[i][1] == 0x52)
    assert stores == [24 + 32 * n for n in range(64)]
    loads = sorted(before[i - 1][2] for i in range(len(before)) if before[i][1] == 0x35)
    row = 2048 * cols
    assert loads == sorted([2048 * j + 32 * n for j in range(cols) for n in range(64)] + [row + 1056 * j + 32 + 32 * (n // 2) - 4 * (n % 2) for j in range(cols) for n in range(64)])
    return name, len(matrix2), len(matrix2) - start2, start, steps


def hints_at(matrix):
    """Where a kernel of the rows pushes the place of the hints: the push before its one load of the calldata
    after the products."""
    ins = instructions(matrix)
    cut = last_stages(matrix)
    loads = [i for i, (pc, op, value) in enumerate(ins) if op == 0x35 and pc >= cut]
    assert len(loads) == 1 and ins[loads[0] - 1][1] == 0x61
    return ins[loads[0] - 1][0]


def stage_start(matrix):
    """Where the last stage of a kernel of the rows starts: after the last store of the inverse transform, which
    is the last store before the hints are read."""
    ins, hints = instructions(matrix), hints_at(matrix)
    at = next(i for i, (pc, op, value) in enumerate(ins) if pc == hints)
    while ins[at][1] != 0x52:
        at -= 1
    return ins[at + 1][0]


def alone(program, cols):
    """The last stage of the kernel `program`, made a program of its own: the 64 words that it reads are copied
    from the calldata to their place, the hints are the word after them, and a loop jumps back to where it is now."""
    start = stage_start(program)
    stage = bytearray(program[start:])
    at = hints_at(program) - start
    stage[at + 1:at + 3] = (int.from_bytes(stage[at + 1:at + 3], "big") - 2048 * cols + 2048).to_bytes(2, "big")       # the hints: after the 64 words
    ins = instructions(bytes(stage))
    for i, (pc, op, value) in enumerate(ins):
        if op == 0x57:
            to = ins[i - 1][2]
            assert ins[i - 1][1] == 0x61 and program[to] == 0x5b
            stage[ins[i - 1][0] + 1:ins[i - 1][0] + 3] = (to - start + len(PRELUDE)).to_bytes(2, "big")
    return (PRELUDE + stage).hex()


def stage_alone(name, kind):
    return alone(code(name + kind), mldsa.PARAMS[name][1] + 1)


def follow(program, start, table):
    """The code from `start`, on an empty stack, with a number for a word where it is known and an expression
    where it is not: the calldata is a symbol a word, memory is the 64 words of phases at 24, symbols a byte, and
    zero elsewhere. Expressions are numbered in `table`, the same one the same number in every run on it, the two
    operands of an addition, a product, an `and`, an `or` or a `xor` in one order. A jump must not depend on a
    symbol, nor an address. Returns what the code returns, byte by byte: a number, a byte of the memory it found,
    or which byte of which expression; and the instructions run."""
    ins = instructions(program)
    index = {pc: i for i, (pc, op, value) in enumerate(ins)}
    i, stack, memory, steps = index[start], [], {}, 0
    def node(*key):
        return ("e", table.setdefault(key, len(table)))
    def byte_at(a):
        return memory[a] if a in memory else ("m", a) if 24 <= a < 24 + 2048 else 0
    while True:
        pc, op, value = ins[i]
        i, steps = i + 1, steps + 1
        assert steps < 10**6
        if is_push(op):
            stack.insert(0, value)
        elif 0x80 <= op <= 0x8f:
            stack.insert(0, stack[op - 0x80])
        elif 0x90 <= op <= 0x9f:
            stack[0], stack[op - 0x8f] = stack[op - 0x8f], stack[0]
        elif op == 0x5b:
            pass
        elif op == 0x57:
            to, taken = stack.pop(0), stack.pop(0)
            assert isinstance(to, int) and isinstance(taken, int), "a jump that depends on what is read"
            if taken:
                i = index[to]
        elif op == 0x35:
            at = stack.pop(0)
            assert isinstance(at, int)
            stack.insert(0, node("calldata", at))
        elif op == 0x51:
            at = stack.pop(0)
            assert isinstance(at, int), "a load at a place that depends on what is read"
            parts = tuple(byte_at(at + k) for k in range(32))
            if all(isinstance(b, int) for b in parts):
                stack.insert(0, int.from_bytes(bytes(parts), "big"))
            elif all(isinstance(b, tuple) and b[0] == "b" and b[1:] == (parts[0][1], k) for k, b in enumerate(parts)):
                stack.insert(0, ("e", parts[0][1]))             # a word that was stored, whole
            else:
                stack.insert(0, node("load", parts))
        elif op == 0x52:
            at, word = stack.pop(0), stack.pop(0)
            assert isinstance(at, int), "a store at a place that depends on what is read"
            for k in range(32):
                memory[at + k] = (word >> (8 * (31 - k))) & 0xff if isinstance(word, int) else ("b", word[1], k)
        elif op == 0x50:
            stack.pop(0)
        elif op == 0xf3:
            at, size = stack.pop(0), stack.pop(0)
            return [byte_at(at + k) for k in range(size)], steps
        else:
            args = [stack.pop(0) for _ in range(ARITHMETIC[op])]
            if all(isinstance(a, int) for a in args):
                stack.insert(0, compute(op, args))
            else:
                stack.insert(0, node(op, *(sorted(args, key=repr) if op in COMMUTE else args)))


def made_rows3():
    name = "MLDSA44"
    ported, matrix2, matrix3 = code(name + "Matrix"), code(name + "Matrix2"), code(name + "Matrix3")
    cut, cut2, cut3 = last_stages(ported), last_stages(matrix2), last_stages(matrix3)
    inverse = stage_start(ported) - cut
    assert len(matrix3) <= pq.CODE_LIMIT and cut3 == cut2 and matrix3[:cut3] == matrix2[:cut2], "MLDSA44Matrix3: the products are not MLDSA44Matrix2's"
    assert matrix3[cut3:cut3 + inverse] == ported[cut:cut + inverse] and stage_start(matrix3) == cut3 + inverse, "MLDSA44Matrix3: the inverse transform is not the ported one"
    ins = instructions(matrix3)
    assert all(is_push(op) or 0x80 <= op <= 0x9f or op in ALLOWED for pc, op, value in ins) and [op for pc, op, value in ins].count(0xf3) == 1 and ins[-1][1] == 0xf3
    read, loads, answer, written, steps = walk(matrix3, cut3)
    assert loads == [2048 * 5] and answer == (0, 192) and read <= set(range(24, 24 + 2048)) and set(range(192)) <= written
    read, loads, answer, written, last = walk(matrix3, cut3 + inverse)             # the last stage: what it reads was stored by the inverse
    assert loads == [2048 * 5] and answer == (0, 192) and read == set(range(24, 24 + 2048))
    return len(matrix3), cut3, inverse, len(matrix3) - cut3 - inverse, steps, last


def made_rows3_87():
    """MLDSA87Matrix3: the products of MLDSA87Matrix2, the inverse of the ported kernel of ML-DSA-87, the last
    stage of the ported kernel of ML-DSA-65; and that stage is the loop of ML-DSA-87's, on symbols."""
    ported, other = code("MLDSA87Matrix"), code("MLDSA65Matrix")
    matrix2, matrix3 = code("MLDSA87Matrix2"), code("MLDSA87Matrix3")
    cut, cut2, cut3 = last_stages(ported), last_stages(matrix2), last_stages(matrix3)
    inverse = stage_start(ported) - cut
    assert len(matrix3) <= pq.CODE_LIMIT and cut3 == cut2 and matrix3[:cut3] == matrix2[:cut2], "MLDSA87Matrix3: the products are not MLDSA87Matrix2's"
    assert matrix3[cut3:cut3 + inverse] == ported[cut:cut + inverse] and stage_start(matrix3) == cut3 + inverse, "MLDSA87Matrix3: the inverse transform is not the ported one"
    there = stage_start(other)
    theirs = [x for x in instructions(other) if x[0] >= there]
    ours = [x for x in instructions(matrix3) if x[0] >= cut3 + inverse]
    assert len(theirs) == len(ours) and len(other) - there == len(matrix3) - cut3 - inverse
    changed = [(a[2], b[2]) for a, b in zip(theirs, ours) if a[1:] != b[1:]]
    assert all(a[1] == b[1] and a[0] - there == b[0] - cut3 - inverse for a, b in zip(theirs, ours)) and changed == [(4096 * 6, 2048 * 8)], \
        "MLDSA87Matrix3: the last stage is not that of the ported kernel of ML-DSA-65 but for the place of the hints"
    ins = instructions(matrix3)
    assert all(is_push(op) or 0x80 <= op <= 0x9f or op in ALLOWED for pc, op, value in ins) and [op for pc, op, value in ins].count(0xf3) == 1 and ins[-1][1] == 0xf3
    read, loads, answer, written, steps = walk(matrix3, cut3)
    assert loads == [2048 * 8] and answer == (0, 128) and read <= set(range(24, 24 + 2048)) and set(range(128)) <= written
    read, loads, answer, written, last = walk(matrix3, cut3 + inverse)             # the last stage alone: it reads of the 64 words, at addresses of its own
    assert loads == [2048 * 8] and answer == (0, 128) and read <= set(range(24, 24 + 2048)) and len(read) > 1800
    table = {}
    loop, turns = follow(matrix2, stage_start(matrix2), table)
    size = len(table)
    line, straight = follow(matrix3, stage_start(matrix3), table)
    assert len(loop) == 128 and loop == line and len(table) == size, "MLDSA87Matrix3: the last stage is not the loop of MLDSA87Matrix, as expressions"
    assert all(isinstance(b, tuple) and b[0] == "b" for b in loop)                 # every byte returned is one of a word that was computed
    return len(matrix3), cut3, inverse, len(matrix3) - cut3 - inverse, steps, last, turns, size


# ------------------------------------------------------------------------------------------------- 2. the transform

def a_polynomial(rng, kind):
    if kind == 0:
        return [rng.randrange(2 * Q) for _ in range(256)]
    if kind == 1:
        return [rng.choice([0, 2 * Q - 1]) for _ in range(256)]
    if kind == 2:                       # as z is: Q + GAMMA1 - f for a field f of 18 or 20 bits
        g1 = 1 << rng.choice([17, 19])
        return [Q + g1 - rng.choice([0, 2 * g1 - 1, rng.randrange(2 * g1)]) for _ in range(256)]
    if kind == 3:                       # as c is
        c = [0] * 256
        for i in rng.sample(range(256), rng.choice([39, 49, 60])):
            c[i] = rng.choice([1, Q - 1])
        return c
    if kind == 4:
        return [rng.choice([0, 1, Q - 1, Q, Q + 1, 2 * Q - 1, rng.randrange(2 * Q)]) for _ in range(256)]
    value = rng.choice([0, 1, Q - 1, Q, 2 * Q - 1])          # one number everywhere, or in a part
    part = rng.choice([1, 2, 4, 8, 64, 128, 256])
    return [value if (i // part) % 2 == 0 or part == 256 else rng.choice([0, 2 * Q - 1]) for i in range(256)]


def forward(args):
    seed, count = args
    rng = random.Random(hashlib.sha256(repr((seed, "forward2")).encode()).digest())
    program = pq.code_of("MLDSAForward2")
    least, most = 1 << 64, 0
    for n in range(count):
        p = a_polynomial(rng, n % 6)
        out, gas = pq.run(program, k2.lanes(p))
        assert out is not None and len(out) == 2 + 2 * 2048 and gas == FORWARD_GAS, "MLDSAForward2: %d bytes, %d gas" % (len(out or "") // 2 - 1, gas)
        got = k2.unlanes(bytes.fromhex(out[2:]))
        assert [x % Q for x in got] == k2.six([x % Q for x in p]), "MLDSAForward2 differs from the layers of FIPS 204, seed %r, case %d" % (seed, n)
        least, most = min(least, min(got)), max(most, max(got))
    return count, least, most


# ------------------------------------------------------------------------------------------------- 3. a row

def a_row(rng, kind, cols):
    """Transforms, fields and hints for a kernel of the rows alone."""
    top = (1 << 27) - 1
    lanes = (lambda: rng.randrange(1 << 27), lambda: rng.randrange(Q, 15 * Q), lambda: rng.choice([0, top]), lambda: top)[kind % 4]
    fields = (lambda: rng.getrandbits(32), lambda: rng.randrange(Q), lambda: rng.choice([0, 2**32 - 1, Q - 1, Q]), lambda: 2**32 - 1)[(kind // 4) % 4]
    density = rng.choice([0, 20, 128, 256])
    transforms = [[lanes() for _ in range(256)] for _ in range(cols)]
    cells = [[fields() for _ in range(256)] for _ in range(cols)]
    if kind % 16 == 15 and rng.randrange(2):       # one polynomial alone, the others zero
        keep = rng.randrange(cols)
        cells = [p if j == keep else [0] * 256 for j, p in enumerate(cells)]
    return transforms, cells, [int(rng.randrange(256) < density) for _ in range(256)]


def rows(args):
    name, kind, seed, count = args
    cols = mldsa.PARAMS[name][1] + 1
    rng = random.Random(hashlib.sha256(repr((name, seed, "matrix2")).encode()).digest())        # the same rows for the kernels of a set
    program, products = pq.code_of(name + kind), products_of(name + kind)
    for n in range(count):
        transforms, cells, hints = a_row(rng, n % 16 if n % 3 else rng.randrange(16), cols)
        if n % 17 == 5:                 # every element zero, by fields that are multiples of Q: every coefficient of the row is 0
            cells = [[rng.choice([0, Q, 2 * Q, 511 * Q]) for _ in range(256)] for _ in range(cols)]
        out, gas = pq.run(program, k2.row_input(transforms, cells, hints))
        assert gas == MATRIX_GAS[name + kind], "%s%s: %d gas" % (name, kind, gas)
        assert out == "0x" + k2.row(name, transforms, cells, hints).hex(), "%s%s differs from ref/mldsa_k2pk.py, seed %r, case %d" % (name, kind, seed, n)
        out, gas = pq.run(products, k2.row_input(transforms, cells, hints))
        assert k2.unlanes(bytes.fromhex(out[2:])) == [4 * x % Q for x in k2.elements(transforms, cells)], "the products of %s%s, seed %r, case %d" % (name, kind, seed, n)
    size = (2048 + 1056) * cols
    for n in range(max(count // 20, 4)):           # any calldata: the bytes of a row, the same gas
        data = rng.randbytes(rng.choice([0, 1, 31, 2048, size - 1, size, size + 77]))
        out, gas = pq.run(program, data)
        assert out is not None and len(out) == 2 + 2 * 32 * width(name) and gas == MATRIX_GAS[name + kind]
    return name, kind, count, max(count // 20, 4)


# ------------------------------------------------------------------------------------------------- 3b. a last stage alone

def phases_of(w, errors):
    """The 64 words of phases for the coefficients w of a row: 2^64 w / Q, with the error of each."""
    return [sum(((((1 << 64) * w[4 * n + j]) // Q + errors[4 * n + j]) % (1 << 64)) << (64 * j) for j in range(4)) for n in range(64)]


def stage_input(words, hints):
    return b"".join(x.to_bytes(32, "big") for x in words) + sum(bit << i for i, bit in enumerate(hints)).to_bytes(32, "big")


def edges(g2):
    """The coefficients on the boundaries of the cells of HighBits, and next to them."""
    alpha, out = 2 * g2, {0, 1, Q - 1, Q - 2, Q - g2, Q - g2 - 1, Q - g2 + 1}
    for r1 in range((Q - 1) // alpha):
        for r in (r1 * alpha, r1 * alpha + g2, r1 * alpha - g2 + 1):
            out.update(x % Q for x in (r - 1, r, r + 1))
    return sorted(out)


def some_hints(rng, kind):
    if kind < 2:
        return [kind] * 256
    if kind == 2:
        on = set(rng.sample(range(256), 80))
        return [int(i in on) for i in range(256)]
    return [rng.randrange(2) for _ in range(256)]


def stage_cases(rng, count, name):
    """Inputs of a last stage alone: (what, the 64 words, the hints, the bytes of ref/mldsa.py if the words are the
    phases of coefficients)."""
    g2 = mldsa.PARAMS[name][4]
    B, edge, alpha, cells, bits = 1 << 64, edges(g2), 2 * g2, (Q - 1) // (2 * g2), width(name)
    parts = 2 * cells                           # the index of a phase is one of them
    lanes = lambda f: sum(f() << (64 * j) for j in range(4))
    near = lambda: ((rng.randrange(parts + 1) << 64) // parts + (1 << 33) + rng.choice([-2**32, -1, 0, 1, 2**32 - 1, 2**32, rng.randrange(-2**33, 2**33)])) % B
    for n in range(count):
        kind = n % 10
        hints = some_hints(rng, (n // 10) % 4)
        if kind < 5:
            words = ([rng.getrandbits(256) for _ in range(64)] if kind == 0 else
                     [lanes(near) for _ in range(64)] if kind == 1 else
                     [rng.choice([0, ALL, HIGH, LOW, rng.getrandbits(256) & rng.getrandbits(256)]) for _ in range(64)] if kind == 2 else
                     [lanes(lambda: rng.choice([0, B - 1, 2**33, 2**33 - 1, 2**33 + 1, 2**63, rng.getrandbits(64)])) for _ in range(64)] if kind == 3 else
                     [lanes(lambda: ((rng.randrange(parts) << 64) // parts + rng.randrange(1 << 36)) % B) for _ in range(64)])
            yield "arbitrary words", words, hints, None
            continue
        if kind == 5:
            what, w = "random rows", [rng.randrange(Q) for _ in range(256)]
        elif kind == 6:
            what, w = "coefficients on the boundaries of the cells", [rng.choice(edge) for _ in range(256)]
        elif kind == 7:
            first = rng.randrange(len(edge))
            what, w = "coefficients on the boundaries of the cells", [edge[(first + i) % len(edge)] for i in range(256)]
        elif kind == 8:
            top = cells - 1
            what, w = "the last cell and the cell 0", [rng.choice([rng.randrange(top * alpha - g2 + 1, Q), rng.randrange(0, g2 + 1), top * alpha, top * alpha + g2, top * alpha + g2 + 1, Q - 1, 0, 1, g2])
                                                        for _ in range(256)]
            hints = some_hints(rng, rng.choice([0, 1, 1, 3]))
        else:
            what, w = "one coefficient everywhere", [rng.choice(edge)] * 256
        error = (lambda: rng.randrange(-BOUND + 1, BOUND), lambda: BOUND - 1, lambda: -BOUND + 1, lambda: 0, lambda: rng.choice([-BOUND + 1, BOUND - 1]))[(n // 40) % 5]
        want = sum(mldsa.use_hint(hints[i], w[i], g2) << (bits * i) for i in range(256)).to_bytes(32 * bits, "little")
        yield what, phases_of(w, [error() for _ in range(256)]), hints, "0x" + want.hex()


def stage(args):
    """The last stage of a Matrix3 alone against the ported one of its set, and against ref/mldsa.py."""
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "stage")).encode()).digest())
    ported, ours = stage_alone(name, "Matrix2"), stage_alone(name, "Matrix3")
    tally, gases = {}, set()
    for what, words, hints, want in stage_cases(rng, count, name):
        data = stage_input(words, hints)
        a, gas_a = pq.run(ported, data)
        b, gas_b = pq.run(ours, data)
        assert a is not None and len(a) == 2 + 64 * width(name) and a == b, "the last stage of %sMatrix3 is not the ported one, seed %r (%s)" % (name, seed, what)
        assert want is None or a == want, "%s: the last stages differ from ref/mldsa.py, seed %r (%s)" % (name, seed, what)
        tally[what] = tally.get(what, 0) + 1
        gases.add((gas_a, gas_b))
    return name, tally, gases


def stage_hints(args):
    """The 256 values of each of the four bytes of hints of a block, the other hints zero: the two last stages."""
    name, block = args
    rng = random.Random(hashlib.sha256(repr((name, block, "hints")).encode()).digest())
    ported, ours = stage_alone(name, "Matrix2"), stage_alone(name, "Matrix3")
    words = b"".join(rng.getrandbits(256).to_bytes(32, "big") for _ in range(64))
    for k in range(4):
        for value in range(256):
            data = words + (value << (8 * (4 * block + k))).to_bytes(32, "big")
            assert pq.run(ported, data)[0] == pq.run(ours, data)[0], "the hints of %sMatrix3: byte %d, value %d" % (name, 4 * block + k, value)
    return name, 4 * 256


# ------------------------------------------------------------------------------------------------- 4. the two, and the ported ones

def inverse_two(w):
    """Algorithm 42 of FIPS 204 stopped after its layers of lengths 1 and 2, nothing divided."""
    w, m, n = list(w), 256, 1
    while n <= 2:
        for start in range(0, 256, 2 * n):
            m -= 1
            z = -mldsa.ZETAS[m]
            for j in range(start, start + n):
                t = w[j]
                w[j] = (t + w[j + n]) % Q
                w[j + n] = z * (t - w[j + n]) % Q
        n *= 2
    return w


def together(args):
    name, seed, count = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    g1 = 1 << g1bits
    rng = random.Random(hashlib.sha256(repr((name, seed, "together")).encode()).digest())
    forward1, matrix1 = pq.code_of("MLDSAForward"), pq.code_of(name + "Matrix")
    forward2, matrix2 = pq.code_of("MLDSAForward2"), pq.code_of(name + "Matrix2")
    products1, products2 = products_of(name + "Matrix"), products_of(name + "Matrix2")
    gases = set()
    for n in range(count + 3):
        if n < count:
            A = [[rng.randrange(Q) for _ in range(256)] for _ in range(l)]
            t = [rng.randrange(Q) for _ in range(256)]
            z = [[rng.randrange(-g1 + 1, g1 + 1) for _ in range(256)] for _ in range(l)]
            c = [0] * 256
            for i in rng.sample(range(256), tau):
                c[i] = rng.choice([1, Q - 1])
            h = [int(rng.randrange(256) < rng.choice([0, 20, 256])) for _ in range(256)]
        else:               # the largest: every cell Q - 1, every lane of z at a bound, c full of one sign, every hint
            A, t = [[Q - 1] * 256 for _ in range(l)], [Q - 1] * 256
            z = [[(g1, -g1 + 1, g1 if i % 2 else -g1 + 1)[n - count]] * 256 for i in range(l)]
            c = [(1, Q - 1, 1)[n - count]] * tau + [0] * (256 - tau)
            h = [1] * 256
        polys = [[Q + x for x in p] for p in z] + [c]
        # the ported kernels, on the key of ref/mldsa_kpk.py: A and t are the transforms of the matrix and of t1 2^13
        split = b""
        for p in polys:
            out, gas = pq.run(forward1, k2.lanes(p))
            split += bytes.fromhex(out[2:])
            gases.add(("MLDSAForward", gas))
        key = b"".join(mldsa_kpk.poly(p) for p in A + [t])
        out1, gas = pq.run(matrix1, split + sum(bit << j for j, bit in enumerate(h)).to_bytes(32, "big") + key[32:])
        gases.add((name + "Matrix", gas))
        words1 = pq.run(products1, split + key)[0]
        # the new ones, on the key of ref/mldsa_k2pk.py for the same matrix and t1
        transforms = []
        for p in polys:
            out, gas = pq.run(forward2, k2.lanes(p))
            transforms.append(k2.unlanes(bytes.fromhex(out[2:])))
            gases.add(("MLDSAForward2", gas))
        cells = [k2.six(mldsa.intt(p)) for p in A] + [[(Q - x) % Q for x in k2.six(mldsa.intt(t))]]
        out2, gas = pq.run(matrix2, k2.row_input(transforms, cells, h))
        gases.add((name + "Matrix2", gas))
        words2 = pq.run(products2, k2.row_input(transforms, cells, h))[0]
        if name in THIRD:
            out3, gas = pq.run(pq.code_of(name + "Matrix3"), k2.row_input(transforms, cells, h))
            gases.add((name + "Matrix3", gas))
            assert out3 == out2, "%sMatrix3 differs from %sMatrix2, seed %r, case %d" % (name, name, seed, n)
        zh, ch = [mldsa.ntt([x % Q for x in p]) for p in z], mldsa.ntt(c)
        pointwise = [(sum(A[s][i] * zh[s][i] for s in range(l)) - ch[i] * t[i]) % Q for i in range(256)]
        assert words1 == words2 == "0x" + k2.lanes(inverse_two(pointwise)).hex(), "%s: the words that the last stages start from, seed %r, case %d" % (name, seed, n)
        w = mldsa.intt(pointwise)
        bits = width(name)
        want = sum(mldsa.use_hint(h[i], w[i], g2) << (bits * i) for i in range(256)).to_bytes(32 * bits, "little")
        assert out1 == out2 == "0x" + want.hex(), "%s: the kernels differ, seed %r, case %d" % (name, seed, n)
    return name, count + 3, sorted(gases)


# ------------------------------------------------------------------------------------------------- 5. signatures

def signatures(args):
    name, kind = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    g1 = 1 << g1bits
    forward2, matrix2 = pq.code_of("MLDSAForward2"), pq.code_of(name + kind)
    transform = lambda p: k2.unlanes(bytes.fromhex(pq.run(forward2, k2.lanes(p))[0][2:]))
    held = refused = 0
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "input" in vec or len(vec["pk"]) != 2 * mldsa.sizes(name)[0]:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        trace = {}
        said = mldsa.verify_internal(name, pk, b"\x00\x00" + msg, sig, trace)
        assert said == vec["valid"]
        if "enc" not in trace:              # the length, or hints that do not decode: nothing reaches the kernels
            continue
        xpk = k2.expand(name, pk)
        assert len(xpk) == mldsa_kpk.size(name) and k2.verify_k2(name, xpk, sig, msg) == said and xpk == k2.from_k(name, mldsa_kpk.expand(name, pk))
        A, t, tr = k2.unpack(name, xpk)
        polys = [[Q + (x if x <= Q // 2 else x - Q) for x in p] for p in trace["z"]] + [trace["c"]]
        transforms = [transform(p) for p in polys]
        enc = b"".join(bytes.fromhex(pq.run(matrix2, k2.row_input(transforms, A[r] + [t[r]], trace["h"][r]))[0][2:]) for r in range(k))
        assert enc == trace["enc"], "%s: the rows of the kernels are not those of ref/mldsa.py: %s" % (name, vec["name"])
        zmax = max(min(x, Q - x) for p in trace["z"] for x in p)
        assert (zmax < g1 - tau * mldsa.ETA[name] and hashlib.shake_256(trace["mu"] + enc).digest(ctb) == sig[:ctb]) == said
        if said:                            # the last polynomial of each row by the transform itself, not reduced
            t1 = [mldsa.bits_le(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)]
            made = [transform([Q - (x << D) for x in p]) for p in t1]
            assert all(Q < x < 15 * Q for p in made for x in p) and [[x % Q for x in p] for p in made] == t
            again = b"".join(bytes.fromhex(pq.run(matrix2, k2.row_input(transforms, A[r] + [made[r]], trace["h"][r]))[0][2:]) for r in range(k))
            assert again == enc, "%s: with the last polynomial of a row as MLDSAForward2 returns it: %s" % (name, vec["name"])
        held += said
        refused += not said
    return name, kind, held, refused


# ------------------------------------------------------------------------------------------------- 6. faults

FAULTS = {   # what is changed in a source of a kernel of the rows: each pattern is there once
    "a root one more": (r"%Pair\(7, 1159875\)", "%Pair(7, 1159876)"),
    "a transform taken twice": (r"    %Next\(3, \$n\) ", "    %Next(2, $n) "),
    "no 2^32 before the reduction": (r"    push Lanes\(R\)  ", "    push Lanes(0)  "),
    "the odd elements read at the even ones' place": (r"32\*\(\$n/2\) - 4\*\(\$n%2\)", "32*($n/2) - 0*($n%2)"),
    "a weight without its 2^32": (r"#define K_CH\(g\) = Plantard\(FOUR \* R \* \$g\)", "#define K_CH(g) = Plantard(FOUR * $g)"),
    "the sign of g": (r"    %Word\(2\*\$m, \$g\) ", "    %Word(2*$m, Q - $g) "),
    "three times the element": (r"#define FOUR = Q - \(1 << 66\) % Q", "#define FOUR = Q - (3 << 64) % Q"),
}
STAGE_FAULTS = {   # and in the last stage of a Matrix3
    "MLDSA44": {
        "the indices of a word a byte further": (r"#define U3 = 72\n", "#define U3 = 80\n"),
        "the hints of a byte one bit further": (r"#define HK1 = (0x[0-9a-f]+)\n", lambda m: "#define HK1 = %#x\n" % (2 * int(m.group(1), 16))),
        "88 left in": (r"\n    push 88 +; \[88, one,", lambda m: m.group(0).replace("push 88", "push 0 ").replace("[88,", "[0,")),
        "a turn of one bit more": (r"#define TURN2 = 140\n", "#define TURN2 = 141\n"),
        "the bytes of a group not exchanged": (r"#define LOWBYTES = 0x[0-9a-f]+\n", "#define LOWBYTES = 0\n"),
        "no offset": (r"    push Lanes\(\(1 << 64\) - \(1 << 33\)\) ", "    push Lanes(0)                   "),
        "the last shift one bit short": (r"#define LAST = 23\n", "#define LAST = 22\n"),
    },
    "MLDSA87": {   # a ported stage: its constants, as the replay writes them
        "the hints read a word further": (r"    push 0x4000( +); \[0x4000, k1460,", lambda m: m.group(0).replace("0x4000", "0x4020")),
        "a mask of the indices a bit short": (r"    push 0xf800000000000000f800000000000000f800000000000000f800000000000000 ; \[k4099,",
                                              "    push 0xf000000000000000f000000000000000f000000000000000f000000000000000 ; [k4099,"),
        "no offset": (r"    push 0xfffffffe00000000fffffffe00000000fffffffe00000000fffffffe00000000 ; \[k3794,", "    push 0x10000000000000000000000000000000000000000000000000000000000000000 - 1 + 1 - 0x10000000000000000000000000000000000000000000000000000000000000000 ; [k3794,"),
        "the packing a bit further": (r"    push 0x80000000000000080000000000000000008000000000000008 ; \[k5209,", "    push 0x100000000000000100000000000000000010000000000000010 ; [k5209,"),
        "the bytes of the hints not exchanged": (r"    push 0x10000000001( +); \[k6295,", lambda m: "    push 1" + " " * (len(m.group(1)) + 12) + "; [k6295,"),
    },
}


def faults(args):
    name, kind = args
    cols = mldsa.PARAMS[name][1] + 1
    source = open(os.path.join(ROOT, layout.geas(name + kind) + ".eas")).read()
    rng = random.Random(hashlib.sha256(repr((name, "faults")).encode()).digest())
    cases = [a_row(rng, n % 16, cols) for n in range(16)]
    cases += [(t, [[rng.choice([0, Q, 2 * Q]) for _ in range(256)] for _ in range(cols)], [1] * 256) for t, c, h in cases[:2]]       # rows of zero coefficients, every hint
    of_stage = STAGE_FAULTS[name] if kind == "Matrix3" else {}
    inputs = list(stage_cases(rng, 40, name)) if of_stage else []           # 40: no hint, every hint, 80 hints, hints at random
    ported = stage_alone(name, "Matrix2") if of_stage else None
    found = {}
    with tempfile.TemporaryDirectory() as tmp:
        for what, (pattern, to) in {**FAULTS, **of_stage}.items():
            changed, count = re.subn(pattern, to, source)
            assert count == 1, "%s%s.eas: %r is not there once" % (name, kind, pattern)
            open(os.path.join(tmp, "fault.eas"), "w").write(changed)
            run = subprocess.run([pq.GEAS, "-a", "fault.eas"], capture_output=True, text=True, cwd=tmp)
            assert run.returncode == 0 and not run.stderr, run.stdout + run.stderr
            program = bytes.fromhex(run.stdout.strip())
            products = (program[:last_stages(program)] + bytes.fromhex("6108006018f3")).hex()
            by_bytes = by_words = by_stage = 0
            for transforms, cells, hints in cases:
                data = k2.row_input(transforms, cells, hints)
                by_bytes += pq.run(program.hex(), data)[0] != "0x" + k2.row(name, transforms, cells, hints).hex()
                by_words += k2.unlanes(bytes.fromhex(pq.run(products, data)[0][2:])) != [4 * x % Q for x in k2.elements(transforms, cells)]
            if what in of_stage:
                mine = alone(program, cols)
                for which, words, hints, want in inputs:
                    by_stage += pq.run(mine, stage_input(words, hints))[0] != pq.run(ported, stage_input(words, hints))[0]
                assert by_bytes and by_stage and not by_words, "%s%s: a fault of the last stage that is not found: %s" % (name, kind, what)
                found[what] = (by_bytes, by_stage)
            else:
                assert by_bytes and by_words, "%s%s: a fault that is not found: %s" % (name, kind, what)
                found[what] = (by_bytes, by_words)
    return name, kind, len(cases), len(inputs), found


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    size, least, most = made_forward()
    print("MLDSAForward2, %d bytes: its 64 words are, as expressions of the calldata, those that MLDSAForward evaluates; for lanes below 2 Q each lane returned is from %d to %d, between Q and 15 Q" % (size, least, most))
    for name in NAMES:
        print("%sMatrix2, %d bytes: its last %d are the instructions of %sMatrix from its byte %d, but for the place of the hints%s; run alone (%d instructions) they take no word but theirs, the hints and the 64 words of the products" % (
            (lambda n, size, tail, start, steps: (n, size, tail, n, start, " and of the loop" if n == "MLDSA87" else "", steps))(*made_rows(name))))
    size, cut, inverse, last, steps, staged = made_rows3()
    print("MLDSA44Matrix3, %d bytes: its first %d are MLDSA44Matrix2's products, the next %d the inverse transform of MLDSA44Matrix, the last %d its own stage; run from the products on (%d instructions, %d of them the last stage) they take no word but theirs, the hints and the 64 words" % (
        size, cut, inverse, last, steps, staged))
    size, cut, inverse, last, steps, staged, turns, expressions = made_rows3_87()
    print("MLDSA87Matrix3, %d bytes: its first %d are MLDSA87Matrix2's products, the next %d the inverse transform of MLDSA87Matrix, the last %d the last stage of MLDSA65Matrix but for the place of the hints; run from the products on (%d instructions, %d of them the last stage) they take no word but theirs, the hints and the 64 words; on symbols the 128 bytes of that stage are those of the loop of MLDSA87Matrix (%d instructions run, %d expressions, none more for the stage)" % (
        size, cut, inverse, last, steps, staged, turns, expressions))
    workers = 16
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
        done = list(pool.map(forward, [((seed, w), cases // workers + 1) for w in range(workers)]))
        print("MLDSAForward2 alone: %d polynomials, all as the layers of FIPS 204, %d gas each; lanes returned from %d to %d" % (
            sum(d[0] for d in done), FORWARD_GAS, min(d[1] for d in done), max(d[2] for d in done)))
        assert least <= min(d[1] for d in done) and max(d[2] for d in done) <= most
        done = list(pool.map(rows, [(name, kind, (seed, w), cases // workers + 1) for name, kind in KERNELS for w in range(workers)]))
        for name, kind in KERNELS:
            mine = [d for d in done if d[:2] == (name, kind)]
            print("%s%s alone: %d rows, all as ref/mldsa_k2pk.py, %d gas each, their products four times the elements and below Q; and %d bytes for %d calldatas of random bytes" % (
                name, kind, sum(d[2] for d in mine), MATRIX_GAS[name + kind], 32 * width(name), sum(d[3] for d in mine)))
        done = list(pool.map(stage, [(name, (seed, w), cases // workers + 1) for name in THIRD for w in range(workers)]))
        tried = list(pool.map(stage_hints, [(name, block) for name in THIRD for block in range(8)]))
        for name in THIRD:
            tally = {}
            for d in done:
                for what, n in (d[1].items() if d[0] == name else ()):
                    tally[what] = tally.get(what, 0) + n
            assert len({g for d in done if d[0] == name for g in d[2]}) == 1
            print("%sMatrix3, its last stage alone: the %d bytes of the ported stage on %d inputs (%s), those of ref/mldsa.py where the words are the phases of coefficients, with errors up to %d either way; and on the %d values of the 32 bytes of hints, one at a time" % (
                name, 32 * width(name), sum(tally.values()), ", ".join("%s: %d" % kv for kv in sorted(tally.items())), BOUND - 1, sum(n for nm, n in tried if nm == name)))
        done = list(pool.map(together, [(name, (seed, w), max(cases // 10, 16) // workers + 1) for name in NAMES for w in range(workers)]))
        gas = {}
        for name in NAMES:
            gas.update({g for d in done if d[0] == name for g in d[2]})
            assert len({g for d in done if d[0] == name for g in d[2]}) == (5 if name in THIRD else 4), "a kernel whose gas is not the same on every input"
            print("%s, the two together: %d rows, the same bytes as MLDSAForward and %sMatrix on the key of ref/mldsa_kpk.py, and as ref/mldsa.py%s; the last stages start from the same 64 words in the two, below Q" % (
                name, sum(d[1] for d in done if d[0] == name), name, ", with %sMatrix2 and with %sMatrix3" % (name, name) if name in THIRD else ""))
        for name, kind, held, refused in pool.map(signatures, KERNELS):
            print("%s%s, signatures: %d vectors of vectors/%s.json, %d that hold and %d that do not: the rows of the kernels are those of ref/mldsa.py; and for those that hold, with the last polynomial of each row as MLDSAForward2 returns it" % (
                name, kind, held + refused, name, held, refused))
        for name, kind, count, alone, found in pool.map(faults, KERNELS):
            print("%s%s, faults: %d found on %d rows%s, each by the bytes and by the words%s (%s)" % (
                name, kind, len(found), count, " and %d inputs of the last stage alone" % alone if alone else "", ", or by the stage alone for those of the last stage" if alone else "",
                ", ".join("%s: %d and %d" % (what, a, b) for what, (a, b) in found.items())))
    for name in NAMES:
        k, l = mldsa.PARAMS[name][:2]
        less = (l + 1) * (gas["MLDSAForward"] - gas["MLDSAForward2"]) + k * (gas[name + "Matrix"] - gas[name + "Matrix2"])
        print("%s, gas of a call: MLDSAForward2 %d (MLDSAForward %d), %sMatrix2 %d (%sMatrix %d); for the %d transforms and %d rows of a signature, %d less" % (
            name, gas["MLDSAForward2"], gas["MLDSAForward"], name, gas[name + "Matrix2"], name, gas[name + "Matrix"], l + 1, k, less))
    for name in THIRD:
        k, l = mldsa.PARAMS[name][:2]
        print("%s, with %sMatrix3: %d a call, %d less than %sMatrix2; for a signature, %d less than with the ported kernels" % (
            name, name, gas[name + "Matrix3"], gas[name + "Matrix2"] - gas[name + "Matrix3"], name,
            (l + 1) * (gas["MLDSAForward"] - gas["MLDSAForward2"]) + k * (gas[name + "Matrix"] - gas[name + "Matrix3"])))
    print("addresses (tools/kernels.py's rule): " + ", ".join("%s 0x%s" % (name, kernels.address(name).hex()) for name in ["MLDSAForward2"] + [name + kind for name, kind in KERNELS]))
