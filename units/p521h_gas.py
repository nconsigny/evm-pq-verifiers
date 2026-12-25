#!/usr/bin/env python3
"""The gas of src/p521/geas/P521H.eas, the hinted verifier of ECDSA P-521, on random signatures, and where it goes.

For each of the signatures (random keys, digests and nonces; ref/p521.py signs, ref/p521h.py makes the hints):

  - the execution with every slope given (tail 0), as go-ethereum's `evm run` counts it: the mean, the least and the
    most, and the same by part of the verification, from a trace of each run (`evm run --trace`): the gas of every
    instruction is given to the part that the run is in (the parts follow each other: the checks of the input, the
    two tables, the two equalities, the recoding, the sum) and, in the sum, to the routine that the instruction is
    in, which the labels of the sources and the JUMPDESTs of the code tell;
  - what a transaction pays where the rule measured on Sepolia and hegota-devnet-0 holds (src/mldsa/README.md, "What a
    transaction pays"): 15,000 + max(16 per non-zero byte + 4 per zero byte + execution, 64 per byte of calldata),
    with tail 0, with the tail that makes it least (every tail from 0 to 272 is tried by steps of 8, then every
    tail around the best), with tail 65535 (no slope but those of the tables), and for src/p521/geas/P521.eas, which takes
    the same signature without hints.

    python3 units/p521h_gas.py [signatures] [seed]          (20 signatures if no number is given)
"""

import bisect
import collections
import hashlib
import json
import multiprocessing
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import p521 as c
import p521h as h

PLACED = [("P521HParts", "src/p521/geas/P521H.eas"), ("P521Mixed", "src/p521/geas/lib/P521Field.eas"), ("P521Core", "src/p521/geas/lib/P521Field.eas"),
          ("P521Zero", "src/p521/geas/lib/P521Field.eas"), ("P521HRoutines", "src/p521/geas/lib/P521HField.eas")]
TABLES = 2 * 64 * 140                   # the two tables are the end of the code


def signature(seed):
    """A key, a digest and a signature: (q, r, s, digest)."""
    rng = random.Random(seed)
    d = rng.randrange(1, c.N)
    digest = hashlib.sha512(b"p521h gas %d" % seed).digest()
    r, s = c.sign(d, int.from_bytes(digest, "big"), rng.randrange(1, c.N))
    return c.mul(d, c.G), r, s, digest


def given(sig, tail):
    q, r, s, digest = sig
    return h.base(q, r, s, digest) + h.hints(q, r, s, int.from_bytes(digest, "big"), tail=tail)


def pays(data, execution):
    """What a transaction of this calldata and this execution pays, by the rule of the two networks."""
    zeros = data.count(0)
    return 15000 + max(16 * (len(data) - zeros) + 4 * zeros + execution, 64 * len(data))


def labels():
    """The labels of the code in its order: those of the program, then those of the macros that it places."""
    text = {path: open(os.path.join(ROOT, path)).read() for path in set(path for name, path in PLACED)}
    program = text["src/p521/geas/P521H.eas"]
    body = lambda source, macro: re.search(r"^#define %" + macro + r" \{[^\n]*\n(.*?)^\}", source, re.M | re.S).group(1)
    parts = [program[program.index("\n}\n", program.index("#define %P521HParts")):]] + [body(text[path], name) for name, path in PLACED]
    return ["start"] + [name for part in parts for name in re.findall(r"^([A-Za-z]\w*):", part, re.M)]


def jumpdests(code):
    code = bytes.fromhex(code)
    out, pc = [0], 0
    while pc < len(code) - TABLES:
        if code[pc] == 0x5b:
            out.append(pc)
        pc += 1 + (code[pc] - 0x5f if 0x60 <= code[pc] <= 0x7f else 0)
    return out


def traced(code, data):
    """The instructions of a run, in order: (pc, the gas it took)."""
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "code"), "w").write(code)
        open(os.path.join(tmp, "input"), "w").write("0x" + data.hex())
        run = subprocess.Popen([pq.EVM, "run", "--codefile", os.path.join(tmp, "code"), "--inputfile", os.path.join(tmp, "input"),
                                "--trace", "--trace.format", "json", "--trace.nostack"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        steps, last = [], None
        for line in run.stdout:
            if line.startswith('{"pc"'):
                step = json.loads(line)
                gas = int(step["gas"], 16) if isinstance(step["gas"], str) else step["gas"]
                if last is not None:
                    steps.append((last[0], last[1] - gas))
                last = (step["pc"], gas)
            elif line.startswith('{"output"') and last is not None:
                used = json.loads(line)["gasUsed"]
                used = int(used, 16) if isinstance(used, str) else used
                steps.append((last[0], used - sum(g for pc, g in steps)))
        run.wait()
    return steps


PARTS = ["the input: its size, r, s, Q and R on the curve", "the table of Q': a doubling, 7 additions, 16 entries",
         "the table of -R: the same", "the two equalities of integers", "the recoding of the four scalars",
         "the sum: doublings", "the sum: doublings and additions", "the sum: additions", "the sum: the points loaded from the code",
         "the sum: the points loaded from the tables", "the sum: the loop, the digits of a place", "the end"]


def breakdown(code, data, names, dests):
    """The gas of a run by part, and the number of times each routine of the sum was run."""
    at = {name: pc for name, pc in zip(names, dests)}
    region = lambda pc: names[bisect.bisect_right(dests, pc) - 1]
    routine = {"ADouble": 5, "ADoubleAdd": 6, "DaGo": 6, "DaGo2": 6, "DaNear": 6, "DaNearX": 6, "DaFall": 6, "DaFallX": 6, "DaNear2": 6, "DaNear2X": 6,
               "APlus": 7, "AAdd": 7, "PlusFirst": 7, "PlusNear": 7, "PlusNearX": 7, "PlusNearY": 7, "LoadG1": 8, "LoadG0": 8, "LoadG": 8, "LoadQ": 9}
    gas, count, part, tables = [0] * len(PARTS), collections.Counter(), 0, 0
    for pc, g in traced(code, data):
        if pc == at["Table"]:
            tables += 1
            part = tables
        elif pc in (at["QTabled"], at["XIsR"]) and part == 1:
            part = 0
        elif pc == at["RTabled"]:
            part = 3
        elif pc == at["RcAA"]:
            part = 4
        elif pc == at["InfLoop"] and part == 4:
            part = 10
        elif pc == at["Final"]:
            part = 11
        if part == 10:
            name = region(pc)
            gas[routine.get(name, 10)] += g
            if pc in (at["ADouble"], at["ADoubleAdd"], at["APlus"], at["LoadG"], at["LoadQ"], at["Double"], at["AddMixed"]):
                count[name] += 1
        else:
            gas[part] += g
    return gas, count


def measured(job):
    """(seed, the tail) -> the bytes of the input and the gas of the execution, which must answer 1."""
    seed, tail = job
    data = given(signature(seed), tail)
    out, gas = pq.run(pq.code_of("P521H"), data)
    assert out == pq.ONE, (seed, tail, out)
    return seed, tail, len(data), data.count(0), gas


def profiled(seed):
    code = pq.code_of("P521H")
    data = given(signature(seed), 0)
    gas, count = breakdown(code, data, labels(), jumpdests(code))
    return seed, gas, count


def plain(seed):
    q, r, s, digest = signature(seed)
    data = h.base(q, r, s, digest)
    out, gas = pq.run(pq.code_of("P521"), data)
    assert out == pq.ONE
    return seed, pays(data, gas), gas


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 20
    first = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    seeds = list(range(first * 1000, first * 1000 + count))
    code = pq.code_of("P521H")
    assert len(labels()) == len(jumpdests(code)), "the labels of the sources are not the JUMPDESTs of the code"
    tx = lambda size, zeros, gas: 15000 + max(16 * (size - zeros) + 4 * zeros + gas, 64 * size)
    with multiprocessing.Pool(min(16, os.cpu_count())) as pool:
        coarse = pool.map(measured, [(seed, tail) for seed in seeds for tail in list(range(0, 273, 8)) + [65535]], chunksize=4)
        by = collections.defaultdict(dict)
        for seed, tail, size, zeros, gas in coarse:
            by[seed][tail] = (size, zeros, gas)
        best = {seed: min((t for t in by[seed] if t <= 272), key=lambda t: tx(*by[seed][t])) for seed in seeds}
        fine = pool.map(measured, [(seed, tail) for seed in seeds for tail in range(max(best[seed] - 8, 0), min(best[seed] + 9, 273)) if tail not in by[seed]], chunksize=4)
        for seed, tail, size, zeros, gas in fine:
            by[seed][tail] = (size, zeros, gas)
        profiles = pool.map(profiled, seeds)
        plains = dict((seed, rest) for seed, *rest in pool.map(plain, seeds))
    three = lambda values: "mean %s, %s to %s" % ("{:,.0f}".format(statistics.mean(values)), "{:,}".format(min(values)), "{:,}".format(max(values)))
    print("src/p521/geas/P521H.eas: %s bytes of code; %d random signatures" % ("{:,}".format(len(code) // 2), count))
    zero = [by[seed][0] for seed in seeds]
    print("\nevery slope given (tail 0): the input is %s bytes" % three([size for size, zeros, gas in zero]))
    print("  execution: %s gas" % three([gas for size, zeros, gas in zero]))
    total = [sum(gas) for seed, gas, counts in profiles]
    assert total == [gas for size, zeros, gas in zero], "the trace does not add up to the gas of the run"
    runs = lambda name: statistics.mean(counts[name] for seed, gas, counts in profiles)
    for n, name in enumerate(PARTS):
        mean = statistics.mean(gas[n] for seed, gas, counts in profiles)
        note = {5: "%.1f, %.0f gas each" % (runs("ADouble"), mean / runs("ADouble")), 6: "%.1f, %.0f gas each" % (runs("ADoubleAdd"), mean / runs("ADoubleAdd")),
                7: "%.1f, %.0f gas each" % (runs("APlus"), mean / runs("APlus")), 8: "%.1f, %.0f gas each" % (runs("LoadG"), mean / runs("LoadG")),
                9: "%.1f, %.0f gas each" % (runs("LoadQ"), mean / runs("LoadQ"))}.get(n, "")
        print("    %-52s %9s  %5.1f%%  %s" % (name, "{:,.0f}".format(mean), 100 * mean / statistics.mean(total), note))
    print("\nwhat a transaction pays, 15,000 + max(16 per non-zero byte + 4 per zero byte + execution, 64 per byte):")
    rows = [("tail 0", [by[seed][0] for seed in seeds]), ("the best tail", [min((by[seed][t] for t in by[seed] if t <= 272), key=lambda v: tx(*v)) for seed in seeds]),
            ("tail 65535", [by[seed][65535] for seed in seeds])]
    for name, values in rows:
        print("  %-14s %s gas (input %s bytes, execution %s)" % (name, three([tx(*v) for v in values]), "{:,.0f}".format(statistics.mean(v[0] for v in values)),
                                                              "{:,.0f}".format(statistics.mean(v[2] for v in values))))
    tails = [min((t for t in by[seed] if t <= 272), key=lambda t: tx(*by[seed][t])) for seed in seeds]
    print("  the best tail is %s" % three(tails))
    print("  %-14s %s gas (input 328 bytes, execution %s)" % ("src/p521/geas/P521.eas", three([plains[seed][0] for seed in seeds]), "{:,.0f}".format(statistics.mean(plains[seed][1] for seed in seeds))))


if __name__ == "__main__":
    main()
