"""Runs and measures the units of research/bourbaki/arith against Python.

    /projects/pq-evm-verifiers/.venv/bin/python -I research/bourbaki/arith/test_bourbaki.py [cases]

The gas printed is that of the instructions of the straight-line unit (its loads and its store
included), counted from the code and checked against what go-ethereum's `evm` charges.
"""
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq                                                    # noqa: E402

sys.path.insert(0, HERE)
from draft_units import Q, G0, S, ALL, DME4                  # noqa: E402

GAS = {0x01: 3, 0x02: 5, 0x03: 3, 0x06: 5, 0x08: 8, 0x09: 8, 0x16: 3, 0x17: 3, 0x18: 3,
       0x19: 3, 0x1a: 3, 0x1b: 3, 0x1c: 3, 0x35: 3, 0x37: 3, 0x50: 2, 0x51: 3, 0x52: 3,
       0x5f: 2, 0xf3: 0}


def static_gas(code):
    total, pc = 0, 0
    while pc < len(code):
        op = code[pc]
        if 0x60 <= op <= 0x7f:
            total, pc = total + 3, pc + op - 0x5e
        else:
            total, pc = total + (3 if 0x80 <= op <= 0x9f else GAS[op]), pc + 1
    return total


def assemble(name):
    run = subprocess.run([pq.GEAS, "-a", os.path.join("research", "bourbaki", "arith", name + ".eas")],
                         capture_output=True, text=True, cwd=ROOT)
    assert run.returncode == 0 and not run.stderr, run.stdout + run.stderr
    open(os.path.join(HERE, name + ".hex"), "w").write(run.stdout.strip() + "\n")
    return run.stdout.strip()


def pack(v, pitch=64):
    return sum(x << (pitch * i) for i, x in enumerate(v))


def lanes(w, n=4, pitch=64):
    return [(w >> (pitch * i)) & ((1 << pitch) - 1) for i in range(n)]


def call(code, data, words):
    out, gas = pq.run(code, data)
    assert out is not None and len(out) == 2 + 64 * words, out
    return [int(out[2 + 64 * i:66 + 64 * i], 16) for i in range(words)], gas


def test_kb1(code, cases):
    """The chirp: lane j of the answer is s^j w_j modulo q."""
    bad = 0
    for i in range(cases):
        w = [random.randrange(15 * Q) if i % 3 else (15 * Q - 1 if i % 2 else 0) for _ in range(4)]
        out, gas = call(code, pack(w).to_bytes(32, "big"), 1)
        want = [(pow(S, j, Q) * w[j]) % Q for j in range(4)]
        if lanes(out[0]) != want:
            bad += 1
    return bad, gas


def test_kb2(code, cases):
    """Five products in Z_q[Y]/(Y^4 - g0), one mulmod each; the answer is 4 times the element."""
    bad = 0
    for i in range(cases):
        data = b""
        acc = [0] * 4
        for _ in range(5):
            w = [random.randrange(Q) if i % 3 else (Q - 1 if i % 2 else 0) for _ in range(4)]
            a = [random.randrange(Q) if i % 3 else (Q - 1 if i % 2 else 0) for _ in range(4)]
            data += pack(w).to_bytes(32, "big")
            # the key word: the element in the even fields of 32 bits, at 64-bit pitch
            data += (pack(a) & DME4).to_bytes(32, "big")
            c = [0] * 7
            for x in range(4):
                for y in range(4):
                    c[x + y] += a[x] * w[y]
            for k in range(4):
                acc[k] += c[k] + (G0 * c[k + 4] if k < 3 else 0)
        out, gas = call(code, data, 1)
        want = [(4 * x) % Q for x in acc]
        if lanes(out[0]) != want:
            bad += 1
    return bad, gas


def main():
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 400
    random.seed(5)
    for name, fn in (("KB1", test_kb1), ("KB2", test_kb2)):
        code = assemble(name)
        bad, gas = fn(code, cases)
        sg = static_gas(bytes.fromhex(code[2:] if code.startswith("0x") else code))
        print("%s: %d wrong of %d; gas %d (instructions %d, %d bytes)"
              % (name, bad, cases, gas, sg, len(code) // 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
