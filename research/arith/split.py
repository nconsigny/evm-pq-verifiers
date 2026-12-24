"""Where the gas of the ported kernels is: src/mldsa/geas/MLDSAForward.hex and src/mldsa/44/geas/MLDSA44Matrix.hex (65, 87), by stage.

    python3 research/arith/split.py

The kernels are straight-line (ML-DSA-87's matrix kernel loops four times at its end, and only there): the gas of
a stage is the sum of the prices of its instructions, counted from the code. The stages are found by what the
code does: the forward kernel loads memory first when its second pass starts, and uses `mod` only to evaluate a
word at its four roots; a matrix kernel multiplies a word of the key by a word of z right after loading them,
uses `mod` only for the in-word layers of the inverse, loads memory first when the inverse's tail starts, and
loads its calldata again (the hints) when the tail is done."""
import collections
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GAS = {0x01: 3, 0x02: 5, 0x03: 3, 0x06: 5, 0x08: 8, 0x09: 8, 0x10: 3, 0x11: 3, 0x14: 3, 0x15: 3, 0x16: 3, 0x17: 3, 0x18: 3, 0x19: 3,
       0x1a: 3, 0x1b: 3, 0x1c: 3, 0x35: 3, 0x50: 2, 0x51: 3, 0x52: 3, 0x57: 10, 0x5b: 1, 0x5f: 2, 0xf3: 0}
ARITY = {0x01: 2, 0x02: 2, 0x03: 2, 0x06: 2, 0x08: 3, 0x09: 3, 0x16: 2, 0x17: 2, 0x18: 2, 0x19: 1, 0x1a: 2, 0x1b: 2, 0x1c: 2,
         0x35: 1, 0x51: 1, 0x52: 2, 0xf3: 2, 0x57: 2, 0x5b: 0, 0x50: 1}
NO_RESULT = (0x52, 0xf3, 0x57, 0x5b, 0x50)
MUL, MOD, MULMOD, CALLDATALOAD, MLOAD, MSTORE = 0x02, 0x06, 0x09, 0x35, 0x51, 0x52


def decode(name):
    code = bytes.fromhex(open(os.path.join(ROOT, "src", name + ".hex")).read().strip())
    out, pc = [], 0
    while pc < len(code):
        n = code[pc] - 0x5f if 0x60 <= code[pc] <= 0x7f else 0
        out.append((pc, code[pc]))
        pc += 1 + n
    return code, out


def gas(op):
    return 3 if 0x60 <= op <= 0x9f else GAS[op]


def total(ins):
    return sum(gas(op) for _, op in ins)


def count(ins, op):
    return sum(1 for _, o in ins if o == op)


def evaluations(ins):
    """The gas of the sequences that end with `mod` and a store: the `mul` before the `mod`, its constant, the
    copies of the word and of q that it takes, the store."""
    spent = 0
    for i, (_, op) in enumerate(ins):
        if op != MOD:
            continue
        k = i
        while ins[k][1] != MUL:
            spent += gas(ins[k][1])
            k -= 1
        spent += 5 + 3                      # the `mul` and its constant
        k -= 2
        while 0x80 <= ins[k][1] <= 0x8f:    # the copies taken
            spent += 3
            k -= 1
        spent += 6                          # the place and the store
    return spent


def traffic(ins):
    slots = sum(ARITY[op] for _, op in ins if not 0x5f <= op <= 0x9f)
    results = sum(1 for _, op in ins if not 0x5f <= op <= 0x9f and op not in NO_RESULT)
    brought = sum(1 for _, op in ins if 0x5f <= op <= 0x8f)
    swaps = sum(1 for _, op in ins if 0x90 <= op <= 0x9f)
    return slots - results, brought, swaps


def forward():
    code, ins = decode("MLDSAForward")
    second = next(i for i, (_, op) in enumerate(ins) if op == MLOAD) - 1
    roots = evaluations(ins[second:])
    print("MLDSAForward: %d bytes, %d instructions, %d gas" % (len(code), len(ins), total(ins)))
    print("  registers and first pass (layers 128, 64, 32): %5d gas, %5d bytes, %d mul, %d mulmod" % (
        total(ins[:second]), ins[second][0], count(ins[:second], MUL), count(ins[:second], MULMOD)))
    print("  second pass (layers 16, 8, 4):                 %5d gas, %d mul, %d mulmod" % (
        total(ins[second:]) - roots, count(ins[second:], MUL) - count(ins, MOD), count(ins[second:], MULMOD)))
    print("  each word at its four roots (layers 2, 1):     %5d gas, %d mul, %d mod, %d stores" % (
        roots, count(ins, MOD), count(ins, MOD), count(ins, MSTORE)))
    report(ins)


def matrix(level):
    code, ins = decode("MLDSA%sMatrix" % level)
    tail = next(i for i, (_, op) in enumerate(ins) if op == MLOAD) - 1
    hints = tail + next(i for i, (_, op) in enumerate(ins[tail:]) if op == CALLDATALOAD) - 1
    groups = ins[:tail]
    products = [i for i, (_, op) in enumerate(groups) if op == MUL and groups[i - 1][1] == CALLDATALOAD]
    spent = sum(total(groups[i - 6:i + 1]) + (3 if groups[i + 1][1] == 0x01 else 0) for i in products)
    inword = evaluations(groups)
    print("MLDSA%sMatrix: %d bytes, %d instructions, %d gas%s" % (level, len(code), len(ins), total(ins), " (its last stage counted once of four)" if level == "87" else ""))
    print("  products (%d mul, two coefficients each):       %5d gas (%.1f a coefficient product)" % (len(products), spent, spent / 2 / len(products)))
    print("  offsets, masks, sums and differences:           %5d gas" % (total(groups) - spent - inword))
    print("  in-word layers of the inverse (%d mul and mod): %5d gas;   these three are %d bytes" % (count(groups, MOD), inword, ins[tail][0]))
    print("  the inverse's tail, to phases:                  %5d gas, %d bytes, %d mul, %d mulmod" % (
        total(ins[tail:hints]), ins[hints][0] - ins[tail][0], count(ins[tail:hints], MUL), count(ins[tail:hints], MULMOD)))
    print("  hints, UseHint on the phases, w1 packed:        %5d gas, %d bytes, %d mul" % (
        total(ins[hints:]), len(code) - ins[hints][0], count(ins[hints:], MUL)))
    report(ins)


def report(ins):
    least, brought, swaps = traffic(ins)
    print("  operands that must be pushed or copied: at least %d; pushes and dups: %d; swaps: %d (%d gas)" % (least, brought, swaps, 3 * swaps))


if __name__ == "__main__":
    forward()
    for level in ("44", "65", "87"):
        matrix(level)
