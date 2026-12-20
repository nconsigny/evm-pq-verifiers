#!/usr/bin/env python3
"""The gas of the ML-DSA verifiers with kernels, by where the key is and with or without a hint, on signatures of
random 32-byte messages: MLDSA*K and MLDSA*H (the expanded key in the input), MLDSA*KC and MLDSA*HC (the key in
the code of contracts).

    .venv/bin/python units/mldsa_c_gas.py [signatures for each set, default 100] [seed, default 1]

Two figures for each, the mean over the signatures (those of units/mldsa_k_gas.py and units/mldsa_h_gas.py):

- the execution of the verifier alone, as `evm run` counts it, every account that it reaches being cold: the two
  kernels (2,600 gas each in the place of 100) and, for a key in code, the contracts of the key (2,600 each);
- what a transaction that carries the input pays where calldata has a floor of 64 gas a byte (measured on
  Sepolia and on hegota-devnet-0: research/CLAIMS.md, C5):

      15,000 + max(16 nz + 4 z + execution, 64 (nz + z))

  nz and z being the bytes of the input that are not zero and that are. With the key in the input, the floor is
  what is paid, whatever the verifier executes; with the key in code, the execution is. (The transaction is the
  call of the verifier itself: an account that calls it adds its own execution and its own calldata. Putting
  the key in code is paid once, about 1,543 gas a byte on those networks: C7.)"""

import concurrent.futures
import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import kernels
import mldsa_ckey
import mldsa_hint
import mldsa_kpk
import mldsa_vectors as v
import pq

KINDS = ("K", "H", "KC", "HC")


def pays(data, execution):
    zeros = data.count(0)
    return 15000 + max(16 * (len(data) - zeros) + 4 * zeros + execution, 64 * len(data))


def measure(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "gas")).encode()).digest())        # the signatures of units/mldsa_k_gas.py
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    xpk = mldsa_kpk.expand(name, pk)
    codes = mldsa_ckey.codes(name, xpk)
    addresses = b"".join(mldsa_ckey.address(c) for c in codes)
    held = {"0x" + mldsa_ckey.address(c).hex(): c.hex() for c in codes}
    accounts = kernels.kernels(name + "K")
    out = {kind: [] for kind in KINDS}
    for _ in range(count):
        msg = rng.randbytes(32)
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        hint = mldsa_hint.hint(name, xpk, sig, msg)
        inputs = {"K": xpk + sig + msg, "H": xpk + sig + hint + msg, "KC": addresses + sig + msg, "HC": addresses + sig + hint + msg}
        for kind, data in inputs.items():
            answer, gas = pq.run(pq.code_of(name + kind), data, accounts={**accounts, **held} if kind.endswith("C") else accounts)
            assert answer == pq.ONE
            out[kind].append((gas, len(data), pays(data, gas), 15000 + 64 * len(data)))
    return name, out, [len(c) for c in codes]


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as pool:
        for name, out, codes in pool.map(measure, [(name, seed, count) for name in ("MLDSA44", "MLDSA65", "MLDSA87")]):
            print("%s, the mean of %d signatures (the key in code: %s, of %s bytes)" % (
                name, count, "one contract" if len(codes) == 1 else "%d contracts" % len(codes), ", ".join(str(c) for c in codes)))
            print("    %-10s %12s %12s %12s %14s" % ("", "input", "execution", "pays", "of which floor"))
            for kind in KINDS:
                rows = out[kind]
                mean = lambda i: sum(r[i] for r in rows) / len(rows)
                floor = sum(r[2] == r[3] for r in rows)
                print("    %-10s %12d %12.1f %12.1f %14s" % (name + kind, mean(1), mean(0), mean(2), "all" if floor == len(rows) else "none" if not floor else "%d of %d" % (floor, len(rows))))
