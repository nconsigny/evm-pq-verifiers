#!/usr/bin/env python3
"""The gas of the ML-DSA verifiers with kernels on signatures of random 32-byte messages.

    .venv/bin/python units/mldsa_k_gas.py [signatures for each set, default 100] [seed, default 1]

The execution of the verifier alone, as `evm run` counts it, the two kernels being cold (their accounts are
accessed for the first time: 2,600 gas each in the place of the 100 of a warm call). This is what ZKNoxHQ/ETHDILITHIUM
reports for its verifiers (bench/mldsa/validation: the mean over 100 signed 32-byte messages, cold, without the
transaction's base cost and its calldata)."""

import concurrent.futures
import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import kernels
import mldsa_kpk
import mldsa_vectors as v
import pq

ZKNOX = {"MLDSA44": 517535.98, "MLDSA65": 618041.67, "MLDSA87": 863406.57}


def measure(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "gas")).encode()).digest())
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    xpk, code, accounts = mldsa_kpk.expand(name, pk), pq.code_of(name + "K"), kernels.kernels(name + "K")
    gases = []
    for _ in range(count):
        msg = rng.randbytes(32)
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        out, gas = pq.run(code, xpk + sig + msg, accounts=accounts)
        assert out == pq.ONE
        gases.append(gas)
    return name, gases


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as pool:
        for name, gases in pool.map(measure, [(name, seed, count) for name in ZKNOX]):
            mean = sum(gases) / len(gases)
            print("%sK: mean %.1f (least %d, most %d) over %d signatures, kernels cold; %.1f warm; ZKNox %.1f: %+.2f%%" % (
                name, mean, min(gases), max(gases), len(gases), mean - 5000, ZKNOX[name], 100 * (mean / ZKNOX[name] - 1)))
