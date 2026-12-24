#!/usr/bin/env python3
"""The gas of SLHDSA128s2 next to ParallaxProtocol/slh-dsa-sha2-128s-evm's runtime (ref/slhdsa_parallax.py), the
best public verifier of SLH-DSA-SHA2-128s that this repository knows, and next to SLHDSA128s, its first one.

The three are run on the same inputs: the 21 signatures by OpenSSL of Parallax's test data, each with its
32-byte digest as the message and an empty context (their `verify` with a key of 32 bytes; ours with
pk || sig || digest). These signatures were made with a context, so most are refused here, by all three alike:
the gas of none of the three depends on the answer, only on how many steps the chains of the seven one-time
signatures run, which the message and the signature give (`steps`). For each program the law
gas = fixed + slope x steps is fitted on the 21 by least squares, and printed with what it gives at the mean
number of steps of a signature (1,869.86, research/SLH-SCHEME.md) and at the most (3,570: every digit 0).

SLHDSA128s2I, which is given M', is set against their `verifyInternal`, on M' of 34 bytes (0 || 0 || digest) and
on M' of 53 bytes (their context, under which 12 of the 21 are valid).

Then the gas of the instructions of each program, the price of the precompile's calls left out, by part of the
verification, on the first of the signatures: what `evm run --trace` counts between the calls.

The script fails if SLHDSA128s2 does not take less gas than Parallax's runtime on every signature, or
SLHDSA128s2I on every M'.

    python3 units/slhdsa2_gas.py
"""

import collections
import json
import os
import statistics
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import slhdsa_parallax as parallax

MEAN, MOST = 1869.86, 3570


def law(steps, gas):
    """gas = fixed + slope x steps, by least squares, and the residuals' bounds."""
    mx, my = statistics.mean(steps), statistics.mean(gas)
    slope = sum((x - mx) * (y - my) for x, y in zip(steps, gas)) / sum((x - mx) ** 2 for x in steps)
    fixed = my - slope * mx
    rest = [y - fixed - slope * x for x, y in zip(steps, gas)]
    return fixed, slope, min(rest), max(rest)


def compared(title, steps, rows):
    """rows: name -> the gas on each input. Prints the laws; the first row must be below the second on each input."""
    print(title)
    names = list(rows)
    for name in names:
        fixed, slope, low, high = law(steps, rows[name])
        print("  %-28s %9.0f + %7.3f x steps (within %+.0f to %+.0f)   at %.2f: %7.0f   at %d: %7.0f" % (
            name, fixed, slope, low, high, MEAN, fixed + slope * MEAN, MOST, fixed + slope * MOST))
    ours, theirs = rows[names[0]], rows[names[1]]
    margins = [b - a for a, b in zip(ours, theirs)]
    print("  %s is below %s by %d to %d gas on the %d inputs, %.0f on average (%.2f%%)" % (
        names[0], names[1], min(margins), max(margins), len(margins), statistics.mean(margins), 100 * statistics.mean(margins) / statistics.mean(theirs)))
    assert min(margins) > 0, "%s is not below %s on every input" % (names[0], names[1])


def traced(code, data):
    """Each instruction that a run executes at depth 1: (pc, opcode, gas it took)."""
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "code"), "w").write(code)
        open(os.path.join(tmp, "input"), "w").write("0x" + data.hex())
        out = subprocess.run([pq.EVM, "run", "--codefile", os.path.join(tmp, "code"), "--inputfile", os.path.join(tmp, "input"),
                              "--trace", "--trace.format", "json"], capture_output=True, text=True)
    steps = [json.loads(line) for line in (out.stderr + out.stdout).splitlines() if line.startswith("{") and '"pc"' in line]
    top = [s for s in steps if s.get("depth", 1) == 1]
    number = lambda v: int(v, 16) if isinstance(v, str) else v
    return [(a["pc"], a.get("opName", a["op"]), number(a["gas"]) - number(b["gas"])) for a, b in zip(top, top[1:])]


def parts(code, data):
    """The gas of the instructions of a run, the calls left out, by part of the verification. The parts are told
    by the calls, which both programs make in the same order: 2 for H_msg, 13 a FORS tree, T_k, then in each of the
    7 layers the steps of the chains, T_len and 9 of the path."""
    run = traced(code, data)
    count = collections.Counter(pc for pc, op, gas in run)
    calls = sorted(set(pc for pc, op, gas in run if op == "STATICCALL"))
    own = lambda low, high: sum(gas for pc, op, gas in run if low <= pc < high and op != "STATICCALL")
    looped = [pc for pc in count if count[pc] == 7]
    first, last = min(looped), max(looped)
    price = collections.Counter()
    for pc, op, gas in run:
        if op == "STATICCALL":
            price[pc] += gas
    t_k = next(pc for pc in calls if price[pc] == 280)
    t_len = next(pc for pc in calls if price[pc] == 7 * 412)
    before_t_k = max(pc for pc in calls if pc < t_k)
    step = min(pc for pc in calls if pc > first)
    entered = max(pc for pc, op, gas in run if pc < step and op == "JUMP")
    ended = max(pc for pc, op, gas in run if pc < t_len and op == "JUMPDEST" and count[pc] == 7)
    return [("the input, the first hash of H_msg", own(0, calls[0] + 1)), ("the second", own(calls[0] + 1, calls[1] + 1)),
            ("the digest, the regions, the first FORS leaf", own(calls[1] + 1, calls[2] + 1)), ("the FORS trees", own(calls[2] + 1, before_t_k + 1)),
            ("T_k, and what is before the layers", own(before_t_k + 1, first)), ("the layers' heads, to their first chain", own(first, entered + 1)),
            ("the 35 chains of each layer", own(entered + 1, ended + 1)), ("T_len, the paths, the layers' ends", own(ended + 1, last + 1)),
            ("the answer", own(last + 1, 1 << 24)), ("all the instructions", sum(gas for pc, op, gas in run if op != "STATICCALL")),
            ("the calls of the precompile", sum(gas for pc, op, gas in run if op == "STATICCALL"))]


def main():
    new, internal, old, theirs = pq.code_of("SLHDSA128s2"), pq.code_of("SLHDSA128s2I"), pq.code_of("SLHDSA128s"), parallax.code()
    signatures = parallax.openssl()
    print("code: SLHDSA128s2 %d bytes, SLHDSA128s2I %d, Parallax %d, SLHDSA128s %d" % tuple(len(c) // 2 for c in (new, internal, theirs, old)))
    gas = lambda code, data: pq.run(code, data)[1]
    empty = [b"\x00\x00" + digest for pk, digest, sig, valid, note in signatures]
    steps = [parallax.steps(pk, sig, m) for (pk, digest, sig, valid, note), m in zip(signatures, empty)]
    compared("a message of 32 bytes, an empty context (%d to %d steps):" % (min(steps), max(steps)), steps, {
        "SLHDSA128s2": [gas(new, pk + sig + digest) for pk, digest, sig, valid, note in signatures],
        "Parallax, verify": [gas(theirs, parallax.verify(pk, digest, sig)) for pk, digest, sig, valid, note in signatures],
        "SLHDSA128s": [gas(old, pk + sig + digest) for pk, digest, sig, valid, note in signatures]})
    compared("M' of 34 bytes, 0 || 0 || digest:", steps, {
        "SLHDSA128s2I": [gas(internal, pk + sig + m) for (pk, digest, sig, valid, note), m in zip(signatures, empty)],
        "Parallax, verifyInternal": [gas(theirs, parallax.verify_internal(pk, m, sig)) for (pk, digest, sig, valid, note), m in zip(signatures, empty)]})
    context = [bytes([0, len(parallax.CONTEXT)]) + parallax.CONTEXT + digest for pk, digest, sig, valid, note in signatures]
    steps = [parallax.steps(pk, sig, m) for (pk, digest, sig, valid, note), m in zip(signatures, context)]
    for (pk, digest, sig, valid, note), m in zip(signatures, context):
        assert pq.run(internal, pk + sig + m)[0] == (pq.ONE if valid else pq.REFUSED)
    compared("M' of 53 bytes, their context (%d of the %d are valid):" % (sum(v[3] for v in signatures), len(signatures)), steps, {
        "SLHDSA128s2I": [gas(internal, pk + sig + m) for (pk, digest, sig, valid, note), m in zip(signatures, context)],
        "Parallax, verifyInternal": [gas(theirs, parallax.verify_internal(pk, m, sig)) for (pk, digest, sig, valid, note), m in zip(signatures, context)],
        "Parallax, verify": [gas(theirs, parallax.verify(pk, digest, sig, parallax.CONTEXT)) for pk, digest, sig, valid, note in signatures]})
    pk, digest, sig, valid, note = signatures[0]
    ours, others = parts(new, pk + sig + digest), parts(theirs, parallax.verify(pk, digest, sig))
    print("the instructions by part, on the first signature (%d steps):" % parallax.steps(pk, sig, empty[0]))
    print("  %-46s %11s %9s %7s" % ("", "SLHDSA128s2", "Parallax", ""))
    for (name, a), (same, b) in zip(ours, others):
        print("  %-46s %11d %9d %+7d" % (name, a, b, a - b))


if __name__ == "__main__":
    main()
