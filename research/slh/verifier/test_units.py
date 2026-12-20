"""The units of research/SLH-VERIFIER.md: each is assembled, run against a FIPS 205 model written here, and
measured.

    .venv/bin/python research/slh/verifier/test_units.py [unit ...]

The gas reported for a unit is what `evm run` charges minus the price of the precompile's calls, which is
100 + 60 + 12 ceil(bytes / 32) each: what is left is the unit's own instructions, the figure the brief's profile
counts. Needs geas and evm (tools/pq.py).
"""
import hashlib
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq

N = 16
K = 14
A = 12
LEN = 35
HP = 9
LAYERS = 7


def call_price(nbytes):
    """What one STATICCALL of the SHA-256 precompile on `nbytes` bytes costs."""
    return 100 + 60 + 12 * ((nbytes + 31) // 32)


def assemble(name):
    run = subprocess.run([pq.GEAS, "-a", os.path.join(HERE, name + ".eas")], capture_output=True, text=True, cwd=ROOT)
    err = "\n".join(l for l in run.stderr.splitlines() if "warning" not in l)
    assert run.returncode == 0 and not err, run.stdout + run.stderr
    code = run.stdout.strip()
    open(os.path.join(HERE, name + ".hex"), "w").write(code + "\n")
    return code


def run(code, data):
    out, gas = pq.run(code, data)
    assert out is not None, "the run failed"
    return bytes.fromhex(out[2:]), gas


# ------------------------------------------------------------------ FIPS 205 (SHA2-128s), the model

def adrsc(layer, tree, typ, w1, w2):
    """The 22 bytes of a compressed address: the layer, the tree, the type, then three words of 4 bytes of
    which the first is always the key pair."""
    return bytes([layer]) + tree.to_bytes(8, "big") + bytes([typ]) + w1.to_bytes(4, "big") + w2.to_bytes(8, "big")


def Fh(seed, a, m):
    return hashlib.sha256(seed + bytes(48) + a + m).digest()[:N]


def chain(seed, a22, v, start, steps):
    """chain(X, i, s, PK.seed, ADRS) of FIPS 205 Algorithm 5: the hash positions start .. start + steps - 1."""
    for j in range(start, start + steps):
        a = a22[:18] + j.to_bytes(4, "big")
        v = Fh(seed, a, v)
    return v


# ------------------------------------------------------------------ U1: the ladder

def u1(cases):
    code = assemble("U1Ladder")
    base, worst = None, {}
    for digit in range(16):
        seed = bytes(range(16))
        a22 = adrsc(3, 0x0102030405060708, 0, 0x11223344, 0x5566770000000000)
        v = bytes(range(0x20, 0x30))
        data = seed + a22 + v + bytes([digit])
        out, gas = run(code, data)
        want = chain(seed, a22, v, digit, 15 - digit)
        assert out[:N] == want, (digit, out[:N].hex(), want.hex())
        gas -= call_price(102) * (15 - digit)
        if digit == 15:
            base = gas
        worst[digit] = gas
    per = (worst[0] - base) / 15
    print(f"U1 ladder    exact for the 16 digits; own gas of a step = {per:.2f} "
          f"(15 steps {worst[0] - base}, entry overhead {base})")
    # random addresses and values, every digit
    for _ in range(cases):
        seed = random.randbytes(16)
        a22 = adrsc(random.randrange(7), random.getrandbits(64), 0, random.getrandbits(32), random.getrandbits(32) << 32)
        v = random.randbytes(16)
        digit = random.randrange(16)
        out, _ = run(code, seed + a22 + v + bytes([digit]))
        assert out[:N] == chain(seed, a22, v, digit, 15 - digit)
    print(f"             {cases} random (seed, address, value, digit): exact")
    return per


UNITS = {"u1": u1}


# ------------------------------------------------------------------ U2: wots_pkFromSig

def wots_digits(m):
    """The 35 digits of FIPS 205 Algorithm 8 for a 16-byte message."""
    d = [(m[i // 2] >> (4 if i % 2 == 0 else 0)) & 15 for i in range(32)]
    csum = sum(15 - x for x in d)
    two = (csum << 4).to_bytes(2, "big")
    return d + [(two[0] >> 4) & 15, two[0] & 15, (two[1] >> 4) & 15]


def wots_pk(seed, a22, m, vals):
    d = wots_digits(m)
    ends = b""
    for i in range(LEN):
        a = a22[:14] + i.to_bytes(4, "big") + bytes(4)
        ends += chain(seed, a, vals[i], d[i], 15 - d[i])
    apk = a22[:9] + bytes([1]) + a22[10:14] + bytes(8)
    return hashlib.sha256(seed + bytes(48) + apk + ends).digest()[:N], sum(15 - x for x in d)


def u2(cases):
    code = assemble("U2Wots")
    print(f"U2 wots      code {len(code) // 2} bytes")
    pts = []
    for c in range(max(cases, 6)):
        seed = random.randbytes(16)
        a22 = adrsc(random.randrange(7), random.getrandbits(54), 0, random.getrandbits(32), 0)
        m = random.randbytes(16) if c else bytes(16)
        if c == 1:
            m = b"\xff" * 16
        vals = [random.randbytes(16) for _ in range(LEN)]
        out, gas = run(code, seed + a22 + m + b"".join(vals))
        want, steps = wots_pk(seed, a22, m, vals)
        assert out[:N] == want, (c, out[:N].hex(), want.hex())
        pts.append((steps, gas - call_price(646) - call_price(0) - 208 * steps))
    lo, hi = min(pts), max(pts)
    slope = (hi[1] - lo[1]) / (hi[0] - lo[0]) if hi[0] != lo[0] else 0
    own = sum(p[1] for p in pts) / len(pts)
    print(f"             {len(pts)} cases exact (all-zero and all-ff messages included); steps "
          f"{lo[0]}..{hi[0]}; own gas around the calls {lo[1]}..{hi[1]} (residual slope {slope:.2f}), "
          f"mean {own:.0f}")
    return pts


UNITS["u2"] = u2


# ------------------------------------------------------------------ U3: one FORS tree

def fors_root(seed, a22, u, secret, auth):
    """One tree of fors_pkFromSig (FIPS 205 Algorithm 14): the leaf F(secret) at index u, then A levels."""
    a = a22[:14] + (0).to_bytes(4, "big") + u.to_bytes(4, "big")
    node = Fh(seed, a, secret)
    idx = u
    for z in range(A):
        sib = auth[z]
        pair = node + sib if idx % 2 == 0 else sib + node
        idx >>= 1
        a = a22[:14] + (z + 1).to_bytes(4, "big") + idx.to_bytes(4, "big")
        node = Fh(seed, a, pair)
    return node


def u3(cases):
    code = assemble("U3Fors")
    print(f"U3 FORS tree code {len(code) // 2} bytes")
    gases = []
    for c in range(max(cases, 4)):
        seed = random.randbytes(16)
        a22 = adrsc(0, random.getrandbits(54), 3, random.getrandbits(32), 0)
        u = [0, (1 << 16) - 1, 0xaaaa, random.getrandbits(16)][c % 4] if c < 4 else random.getrandbits(16)
        secret = random.randbytes(16)
        auth = [random.randbytes(16) for _ in range(A)]
        data = seed + a22 + u.to_bytes(4, "big") + secret + b"".join(auth)
        out, gas = run(code, data)
        want = fors_root(seed, a22, u, secret, auth)
        assert out[:N] == want, (c, u, out[:N].hex(), want.hex())
        gases.append(gas - 13 * call_price(102) - call_price(0))
    print(f"             {len(gases)} cases exact (u = 0, 65535, 0xaaaa and random); own gas "
          f"{min(gases)}..{max(gases)} for the leaf and 12 levels")
    return gases


UNITS["u3"] = u3


# ------------------------------------------------------------------ U1b: the ladder with the flag carried

def u1b(cases):
    code = assemble("U1bLadder")
    base, g = None, {}
    for digit in range(15, -1, -1):
        seed, v = bytes(range(16)), bytes(range(0x20, 0x30))
        a22 = adrsc(3, 0x0102030405060708, 0, 0x11223344, 0x5566770000000000)
        out, gas = run(code, seed + a22 + v + bytes([digit]))
        want = chain(seed, a22, v, digit, 15 - digit)
        assert out[:N] == want, (digit, out[:N].hex(), want.hex())
        g[digit] = gas - call_price(102) * (15 - digit) - call_price(0)
    steps = {d: g[d] - g[d + 1] for d in range(15)}
    print("U1b ladder   exact for the 16 digits; own gas by step: " +
          ", ".join(f"{d}:{steps[d]}" for d in range(15)))
    for _ in range(cases):
        seed = random.randbytes(16)
        a22 = adrsc(random.randrange(7), random.getrandbits(64), 0, random.getrandbits(32),
                    random.getrandbits(32) << 32)
        v, digit = random.randbytes(16), random.randrange(16)
        out, _ = run(code, seed + a22 + v + bytes([digit]))
        assert out[:N] == chain(seed, a22, v, digit, 15 - digit)
    print(f"             {cases} random (seed, address, value, digit): exact")
    return steps


UNITS["u1b"] = u1b


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.isdigit()]
    cases = next((int(a) for a in sys.argv[1:] if a.isdigit()), 20)
    for name in (args or UNITS):
        UNITS[name](cases)
