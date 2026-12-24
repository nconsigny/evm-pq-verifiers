"""The permutation of src/keccak/geas/lib/Keccak4x.eas against ref/keccak.py, on random states: four states in each call."""
import os, random, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import keccak, pq

code = open(os.path.join(ROOT, "units", "Keccak4x.hex")).read().strip()
random.seed(1)
gases = set()
for trial in range(20):
    states = [[random.getrandbits(64) if trial else 0 for _ in range(25)] for _ in range(4)]
    if trial == 1:
        states = [[2**64 - 1] * 25, [0] * 25, [2**63] * 25, [1] * 25]
    data = b"".join(sum(states[j][i] << (64 * j) for j in range(4)).to_bytes(32, "big") for i in range(25))
    out, gas = pq.run(code, data)
    want = [keccak.f1600(s) for s in states]
    assert out == "0x" + b"".join(sum(want[j][i] << (64 * j) for j in range(4)).to_bytes(32, "big") for i in range(25)).hex(), trial
    gases.add(gas)
print("ok, gas of the unit program:", sorted(gases))
