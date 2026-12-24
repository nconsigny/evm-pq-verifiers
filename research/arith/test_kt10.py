#!/usr/bin/env python3
"""The kill test of the lever A1 of research/BOURBAKI-ARITHMETIC.md (section 6): the last stage of the ML-DSA-44
kernel of the rows, which applies the hints and packs w1, on 32 coefficients a word (research/arith/KT10.eas),
against the ported stage and against ref/mldsa.py; and the gas of the two for the same span.

    .venv/bin/python research/arith/test_kt10.py [cases, default 2000] [seed, default 1]

What the stage takes, in the ported kernel: not coefficients. The last pass of the inverse transform leaves 64
words at 24 + 32 n of memory, four lanes of 64 bits a word, and a lane is a phase: 2^64 w / q for the coefficient
w of the row, modulo 2^64, to less than 128 q + 1 units (ZKNox, DECISIONS.md ADR-014). The stage reads those
words, and one word of the calldata, the hints, the bit i for the coefficient i; it stores the 192 bytes of
w1Encode(UseHint(h, w)) at 0 and returns them. The ported span is the code of src/mldsa/44/geas/MLDSA44Matrix2.hex from the
push of the hints' place to its end (the same bytes as in src/mldsa/44/geas/MLDSA44Matrix.hex, but for that place).

1. The ported span alone takes no word of the stack that it did not push: so it runs as it is after a copy of
   the 64 words to memory, which is what both programs here start with.
2. The same answer as the ported span, byte for byte, on any 64 words and any hints: random words, lanes at
   and next to each of the 88 boundaries of the index, the extreme words. The new stage is the same function of
   its input as the ported one, not only on the phases that the inverse can leave.
3. Against ref/mldsa.py, on rows of coefficients turned to phases with an error anywhere in ZKNox's bound, and
   at its two ends: random rows; rows where every coefficient is on a boundary of a cell of HighBits (the
   centre, the two ends, and one more on each side, for each of the 44 cells; 0 and q - 1); rows of cells 43
   and 0 only, with hints both ways; no hint, every hint, 80 hints.
4. The gas of the two spans: what `evm run` charges for each program, whose difference is that of the spans, and
   the gas of the instructions of each span.
"""

import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import mldsa
import pq
from mldsa import Q

G2 = (Q - 1) // 88
ALPHA = 2 * G2
ALL = (1 << 256) - 1
B = 1 << 64
BOUND = 128 * Q + 1                                   # the error of a phase is below this (ADR-014)
PRELUDE = bytes.fromhex("6108005f601837")             # push2 2048, push0, push1 24, calldatacopy
STATIC = {0x01: 3, 0x02: 5, 0x03: 3, 0x06: 5, 0x08: 8, 0x09: 8, 0x16: 3, 0x17: 3, 0x18: 3, 0x19: 3, 0x1a: 3, 0x1b: 3, 0x1c: 3, 0x35: 3,
          0x37: 3, 0x50: 2, 0x51: 3, 0x52: 3, 0x5f: 2, 0xf3: 0}


def instructions(program):
    out, pc = [], 0
    while pc < len(program):
        n = program[pc] - 0x5f if 0x60 <= program[pc] <= 0x7f else 0
        out.append((pc, program[pc], int.from_bytes(program[pc + 1:pc + 1 + n], "big")))
        pc += 1 + n
    return out


def gas_of(program):
    """The gas of the instructions of straight-line code, without what memory costs."""
    return sum(3 if 0x60 <= op <= 0x9f else STATIC[op] for pc, op, value in instructions(program))


def ported_span():
    """The last stage of the ported kernel, as it is in src/mldsa/44/geas/MLDSA44Matrix2.hex, its hints read at 2048."""
    code = bytes.fromhex(pq.code_of("MLDSA44Matrix2"))
    ins = instructions(code)
    load = next(i for i, (pc, op, value) in enumerate(ins) if op == 0x35 and pc > 11014 and ins[i - 1][2] == 2048 * 5)
    start = ins[load - 1][0]
    assert ins[load - 1][1] == 0x61 and ins[load - 2][1] == 0x52          # push2, after the last store of the inverse
    span = bytearray(code[start:])
    span[1:3] = (2048).to_bytes(2, "big")
    # it takes nothing that it did not push
    height = 0
    for pc, op, value in instructions(bytes(span)):
        if 0x5f <= op <= 0x7f:
            height += 1
        elif 0x80 <= op <= 0x8f:
            assert height >= op - 0x7f
            height += 1
        elif 0x90 <= op <= 0x9f:
            assert height > op - 0x8f
        else:
            pops = {0x35: 1, 0x51: 1, 0x19: 1, 0x08: 3, 0x09: 3}.get(op, 2)
            assert height >= pops
            height += (0 if op in (0x52, 0xf3) else 1) - pops
    return bytes(span), start, len(code)


def phases_of(w, errors):
    """The 64 words for the coefficients w: the phase of each, with its error."""
    return [sum((((B * w[4 * n + j]) // Q + errors[4 * n + j]) % B) << (64 * j) for j in range(4)) for n in range(64)]


def data_of(words, hints):
    return b"".join(x.to_bytes(32, "big") for x in words) + sum(bit << i for i, bit in enumerate(hints)).to_bytes(32, "big")


def reference(w, hints):
    return sum(mldsa.use_hint(hints[i], w[i], G2) << (6 * i) for i in range(256)).to_bytes(192, "little")


def edges():
    """The coefficients on the boundaries of the cells of HighBits, and next to them."""
    out = {0, 1, Q - 1, Q - 2, Q - G2, Q - G2 - 1, Q - G2 + 1}
    for r1 in range(44):
        for r in (r1 * ALPHA, r1 * ALPHA + G2, r1 * ALPHA - G2 + 1):
            out.update(x % Q for x in (r - 1, r, r + 1))
    return sorted(out)


def an_error(rng, kind):
    return (lambda: rng.randrange(-BOUND + 1, BOUND), lambda: BOUND - 1, lambda: -BOUND + 1, lambda: 0, lambda: rng.choice([-BOUND + 1, BOUND - 1]))[kind]


def some_hints(rng, kind):
    if kind == 0:
        return [0] * 256
    if kind == 1:
        return [1] * 256
    if kind == 2:
        on = set(rng.sample(range(256), 80))
        return [int(i in on) for i in range(256)]
    return [rng.randrange(2) for _ in range(256)]


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    rng = random.Random(hashlib.sha256(repr((seed, "kt10")).encode()).digest())
    span, start, end = ported_span()
    old = (PRELUDE + span).hex()
    new = open(os.path.join(ROOT, "research", "arith", "KT10.hex")).read().strip()
    assert bytes.fromhex(new)[:len(PRELUDE)] == PRELUDE
    print("the ported span: the bytes %d to %d of src/mldsa/44/geas/MLDSA44Matrix2.hex, %d bytes; it takes no word that it did not push" % (start, end, len(span)))

    # 2. any words, any hints
    lanes = lambda f: sum(f() << (64 * j) for j in range(4))
    near = lambda: ((rng.randrange(89) << 64) // 88 + (1 << 33) + rng.choice([-2**32, -1, 0, 1, 2**32 - 1, 2**32, rng.randrange(-2**33, 2**33)])) % B
    gases = set()
    for n in range(cases):
        kind = n % 5
        words = ([rng.getrandbits(256) for _ in range(64)] if kind == 0 else
                 [lanes(near) for _ in range(64)] if kind == 1 else
                 [rng.choice([0, ALL, ALL // 0xffffffff * 0xffffffff, rng.getrandbits(256) & rng.getrandbits(256)]) for _ in range(64)] if kind == 2 else
                 [lanes(lambda: rng.choice([0, B - 1, 2**33, 2**33 - 1, 2**33 + 1, 2**63, rng.getrandbits(64)])) for _ in range(64)] if kind == 3 else
                 [lanes(lambda: (rng.randrange(88) << 64) // 88 + rng.randrange(1 << 36)) % (1 << 256) for _ in range(64)])
        hints = some_hints(rng, n % 4)
        data = data_of(words, hints)
        a, gas_old = pq.run(old, data)
        b, gas_new = pq.run(new, data)
        assert a is not None and len(a) == 2 + 384 and a == b, "the two stages differ on arbitrary words, seed %r, case %d" % (seed, n)
        gases.add((gas_old, gas_new))
    assert len(gases) == 1
    print("the same 192 bytes as the ported span on %d inputs of arbitrary words and hints" % cases)

    # 3. coefficients, against ref/mldsa.py
    edge = edges()
    tally = {}
    for n in range(cases):
        kind = n % 6
        if kind == 0:
            what, w = "random rows", [rng.randrange(Q) for _ in range(256)]
        elif kind == 1:
            what, w = "every coefficient on a boundary of a cell or next to it", [rng.choice(edge) for _ in range(256)]
        elif kind == 2:
            first = rng.randrange(len(edge))
            what, w = "the boundaries in order", [edge[(first + i) % len(edge)] for i in range(256)]
        elif kind == 3:                 # the cells 43 and 0: 43 from its centre up, 0 from the top of 43 round to its own top
            what, w = "the cells 43 and 0", [rng.choice([rng.randrange(43 * ALPHA - G2 + 1, 43 * ALPHA + G2 + 1), rng.randrange(43 * ALPHA + G2 + 1, Q), rng.randrange(0, G2 + 1),
                                                         43 * ALPHA, 43 * ALPHA + 1, 43 * ALPHA + G2, 43 * ALPHA + G2 + 1, Q - 1, 0, 1, G2, G2 + 1]) for _ in range(256)]
        elif kind == 4:
            what, w = "one coefficient everywhere", [rng.choice(edge)] * 256
        else:
            what, w = "random rows", [rng.randrange(Q) for _ in range(256)]
        error = an_error(rng, (n // 6) % 5)
        hints = some_hints(rng, (n // 30) % 4 if kind != 3 else rng.choice([0, 1, 1, 3]))
        words = phases_of(w, [error() for _ in range(256)])
        want = "0x" + reference(w, hints).hex()
        data = data_of(words, hints)
        assert pq.run(new, data)[0] == want, "KT10 differs from ref/mldsa.py, seed %r, case %d (%s)" % (seed, n, what)
        assert pq.run(old, data)[0] == want, "the ported span differs from ref/mldsa.py, seed %r, case %d (%s)" % (seed, n, what)
        tally[what] = tally.get(what, 0) + 1
    print("as ref/mldsa.py on %d rows of coefficients, their phases with an error up to %d either way (%s)" % (
        cases, BOUND - 1, ", ".join("%s: %d" % kv for kv in sorted(tally.items()))))

    # 4. the gas
    gas_old, gas_new = gases.pop()
    static_old, static_new = gas_of(span), gas_of(bytes.fromhex(new)[len(PRELUDE):])
    assert gas_old - gas_new == static_old - static_new
    print("gas of the instructions: the ported span %d, KT10's %d: %d less a row (charged with the copy and memory: %d and %d); %.1f and %.1f gas a coefficient; %d and %d bytes" % (
        static_old, static_new, static_old - static_new, gas_old, gas_new, static_old / 256, static_new / 256, len(span), len(bytes.fromhex(new)) - len(PRELUDE)))
