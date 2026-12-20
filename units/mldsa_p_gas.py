#!/usr/bin/env python3
"""The gas of the ML-DSA verifier on a packed key (MLDSA*KP: the key in the input, 13,120, 24,064 or 43,840
bytes), next to the verifiers on an expanded key in the input (MLDSA*K) and in the code of contracts (MLDSA*KC,
and MLDSA*HC, which takes a hint), on signatures of random 32-byte messages.

    .venv/bin/python units/mldsa_p_gas.py [signatures for each set, default 100] [seed, default 1]

For each, the mean over the signatures (those of units/mldsa_k_gas.py and units/mldsa_c_gas.py):

- the bytes of the input;
- the execution of the verifier alone, as `evm run` counts it, every account that it reaches being cold;
- what a transaction that carries the input pays where calldata has a floor of 64 gas a byte (research/CLAIMS.md,
  C5): 15,000 + max(16 nz + 4 z + execution, 64 (nz + z)), nz and z being the bytes of the input that are not
  zero and that are;
- whether the floor is what is paid, and the room: by how much the execution could grow before it is not (or,
  where the execution is what is paid, by how much it is above the floor: a negative room).

With the key in the input the floor is what is paid: a byte of key is 64 gas, and what the verifier executes to
unpack it is free as long as there is room. (The transaction is the call of the verifier itself: an account that
calls it adds its own execution and its own calldata.)"""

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
import mldsa_pkey
import mldsa_vectors as v
import pq

KINDS = ("K", "KC", "HC", "KP")


def measure(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "gas")).encode()).digest())        # the signatures of units/mldsa_k_gas.py
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    xpk, pkey = mldsa_kpk.expand(name, pk), mldsa_pkey.from_pk(name, pk)
    codes = mldsa_ckey.codes(name, xpk)
    addresses = b"".join(mldsa_ckey.address(c) for c in codes)
    held = {"0x" + mldsa_ckey.address(c).hex(): c.hex() for c in codes}
    accounts = kernels.kernels(name + "K")
    out = {kind: [] for kind in KINDS}
    for _ in range(count):
        msg = rng.randbytes(32)
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        hint = mldsa_hint.hint(name, xpk, sig, msg)
        inputs = {"K": xpk + sig + msg, "KC": addresses + sig + msg, "HC": addresses + sig + hint + msg, "KP": pkey + sig + msg}
        for kind, data in inputs.items():
            answer, gas = pq.run(pq.code_of(name + kind), data, accounts={**accounts, **held} if kind.endswith("C") else accounts)
            assert answer == pq.ONE
            zeros = data.count(0)
            priced = 16 * (len(data) - zeros) + 4 * zeros + gas
            out[kind].append((len(data), gas, 15000 + max(priced, 64 * len(data)), 64 * len(data) - priced))
    return name, out


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as pool:
        for name, out in pool.map(measure, [(name, seed, count) for name in ("MLDSA44", "MLDSA65", "MLDSA87")]):
            print("%s, the mean of %d signatures" % (name, count))
            print("    %-10s %10s %12s %12s %10s %12s %22s" % ("", "input", "execution", "pays", "the floor", "room", "room, least to most"))
            for kind in KINDS:
                rows = out[kind]
                mean = lambda i: sum(r[i] for r in rows) / len(rows)
                floor = sum(r[3] >= 0 for r in rows)
                print("    %-10s %10d %12.1f %12.1f %10s %12.1f %22s" % (
                    name + kind, mean(0), mean(1), mean(2), "all" if floor == len(rows) else "none" if not floor else "%d of %d" % (floor, len(rows)),
                    mean(3), "%d to %d" % (min(r[3] for r in rows), max(r[3] for r in rows))))
