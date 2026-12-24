"""Profile src/slhdsa/geas/SLHDSA128s.hex on one valid vector by a JSON trace: gas by opcode, and gas by span of PC.

    python3 research/slh/verifier/trace.py [vector-index]

Writes research/slh/verifier/trace.json (the raw trace) and prints the counts. The spans are read from the
disassembly: a span is [lo, hi) of program counters, named here.
"""
import collections
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq


def vector(i=1):
    v = json.load(open(os.path.join(ROOT, "vectors", "SLHDSA128s.json")))[i]
    return bytes.fromhex(v["pk"] + v["sig"] + v["msg"]), v


def trace(code, data, gas=10**9):
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "code"), "w").write(code)
        open(os.path.join(tmp, "input"), "w").write("0x" + data.hex())
        out = subprocess.run([pq.EVM, "run", "--codefile", os.path.join(tmp, "code"),
                              "--inputfile", os.path.join(tmp, "input"), "--gas", str(gas),
                              "--trace", "--trace.format", "json", "--statdump"],
                             capture_output=True, text=True)
    steps = []
    for line in (out.stderr + out.stdout).splitlines():
        line = line.strip()
        if line.startswith("{") and '"pc"' in line:
            try:
                steps.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return steps, out.stdout


def main():
    i = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    code = open(os.path.join(ROOT, "src", "SLHDSA128s.hex")).read().strip()
    data, v = vector(i)
    steps, stdout = trace(code, data)
    print(v["name"], "steps", len(steps))
    # cost of a step = its gas minus the next step's gas, at depth 1; a staticcall's own cost includes the frame
    byop = collections.Counter()
    nop = collections.Counter()
    bypc = collections.Counter()
    npc = collections.Counter()
    top = [s for s in steps if s.get("depth", 1) == 1]
    for a, b in zip(top, top[1:]):
        c = int(a["gas"], 16) - int(b["gas"], 16) if isinstance(a["gas"], str) else a["gas"] - b["gas"]
        byop[a["op"] if isinstance(a["op"], str) else a["opName"]] += c
        nop[a.get("opName", a["op"])] += c
        bypc[a["pc"]] += c
        npc[a["pc"]] += 1
    json.dump({"bypc": {str(k): v for k, v in bypc.items()}, "npc": {str(k): v for k, v in npc.items()}},
              open(os.path.join(HERE, "profile.json"), "w"))
    print("total gas of top-frame steps:", sum(bypc.values()))
    for k, c in sorted(nop.items(), key=lambda kv: -kv[1])[:25]:
        print(f"  {k:12s} {c:8d}")
    print(stdout.strip().splitlines()[-1] if stdout.strip() else "")


if __name__ == "__main__":
    main()
