#!/usr/bin/env python3
"""What signer/slhgrind.c buys: the gas of SLHDSA128s2 on the signatures it finds, for several settings of the
search, on several keys and messages, next to what the model expects.

The model: the 32 digits that a WOTS+ signature signs are uniform, so the steps of one layer have an exact law
(mean 267.12); a level of the ladder takes the least of 512 draws of it (mean 189.34), and the candidates the least
of `candidates` draws of the sum of the layers that are left.

    python3 research/slh/signer/slhgrind_gas.py [keys] [messages]         (4 and 3; needs the signer built by research/slh/signer/test_slhgrind.py)
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq

BIN = os.path.join(ROOT, ".scratch", "slhgrind", "slhgrind")
SETTINGS = [(0, 1), (1, 16), (2, 16), (2, 256), (2, 2048)]


def layer_law():
    law = [1.0]
    for _ in range(32):
        nxt = [0.0] * (len(law) + 15)
        for i, p in enumerate(law):
            for d in range(16):
                nxt[i + d] += p / 16
        law = nxt
    out = {}
    for c, p in enumerate(law):
        s = c + 45 - ((c & 15) + ((c >> 4) & 15) + ((c >> 8) & 15))
        out[s] = out.get(s, 0) + p
    return out


def plus(a, b):
    out = {}
    for x, p in a.items():
        for y, q in b.items():
            out[x + y] = out.get(x + y, 0) + p * q
    return out


def least(law, t):
    """The mean of the least of t draws."""
    tail, mean = 1.0, 0.0
    for x in sorted(law):
        above = max(tail - law[x], 0.0)
        mean += x * (tail**t - above**t)
        tail = above
    return mean


def expected(levels, candidates, law=layer_law()):
    rest = law
    for _ in range(6 - levels):
        rest = plus(rest, law)
    return levels * least(law, 512) + least(rest, candidates)


def main():
    keys = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    messages = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    code = pq.code_of("SLHDSA128s2")
    tmp = tempfile.mkdtemp(prefix="slhgrind-gas-")
    made = []
    for i in range(keys):
        seeds = [hashlib.sha256(b"slhgrind gas key %d part %d" % (i, j)).digest()[:16].hex() for j in range(3)]
        key = json.loads(subprocess.run([BIN, "keygen"] + seeds, capture_output=True, text=True, check=True).stdout)
        path = os.path.join(tmp, "key%d" % i)
        open(path, "w").write(key["sk"])
        made.append((path, bytes.fromhex(key["pk"])))
    print("%d keys, %d messages of 32 bytes each, an empty context; gas of SLHDSA128s2" % (keys, messages))
    print("levels candidates   draws (mean)  seconds (mean)   steps: model   mean   least  most      gas: mean   least    most")
    for levels, candidates in SETTINGS:
        steps, gas, draws, secs = [], [], [], []
        for i, (path, pk) in enumerate(made):
            for m in range(messages):
                msg = hashlib.sha256(b"slhgrind gas message %d %d %d %d" % (i, m, levels, candidates)).digest()
                mpath = os.path.join(tmp, "msg")
                open(mpath, "wb").write(msg)
                got = json.loads(subprocess.run([BIN, "sign", "--key", path, "--msg", mpath, "--levels", str(levels), "--candidates", str(candidates),
                                                 "--ladder", path + ".ladder"], capture_output=True, text=True, check=True).stdout)
                out, g = pq.run(code, pk + bytes.fromhex(got["sig"]) + msg)
                assert out == pq.ONE, "SLHDSA128s2 does not accept"
                steps.append(got["steps"]), gas.append(g), draws.append(got["draws"]), secs.append(got["seconds"])
        n = len(steps)
        print("%6d %10d %14.3g %15.2f %14.1f %6.1f %7d %5d %14d %7d %7d" % (
            levels, candidates, sum(draws) / n, sum(secs) / n, expected(levels, candidates), sum(steps) / n, min(steps), max(steps),
            sum(gas) / n, min(gas), max(gas)))
        sys.stdout.flush()


if __name__ == "__main__":
    main()
