#!/usr/bin/env python3
"""The gas of the hinted ML-DSA verifiers on signatures of random 32-byte messages, next to that of the verifiers
with kernels on the same signatures.

    .venv/bin/python units/mldsa_h_gas.py [signatures for each set, default 100] [seed, default 1]

The execution of the verifier alone, as `evm run` counts it, the two kernels being cold (their accounts are
accessed for the first time: 2,600 gas each in the place of the 100 of a warm call), as units/mldsa_k_gas.py
measures the K programs and as ZKNoxHQ/ETHDILITHIUM reports its own. And what the hint costs as calldata, which
is not in that figure: 16 gas for a byte that is not zero and 4 for one that is (the mean of the hints), and 10
gas a token (4 tokens for a byte that is not zero, 1 for one that is) where the floor of EIP-7623 is what a
transaction pays."""

import concurrent.futures
import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import kernels
import mldsa_hint
import mldsa_kpk
import mldsa_vectors as v
import pq

ZKNOX = {"MLDSA44": 517535.98, "MLDSA65": 618041.67, "MLDSA87": 863406.57}


def measure(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "gas")).encode()).digest())        # the signatures of units/mldsa_k_gas.py
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    xpk, accounts = mldsa_kpk.expand(name, pk), kernels.kernels(name + "H")
    hinted, plain = pq.code_of(name + "H"), pq.code_of(name + "K")
    gases, before, calldata, tokens = [], [], [], []
    for _ in range(count):
        msg = rng.randbytes(32)
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        hint = mldsa_hint.hint(name, xpk, sig, msg)
        out, gas = pq.run(hinted, xpk + sig + hint + msg, accounts=accounts)
        assert out == pq.ONE
        gases.append(gas)
        out, gas = pq.run(plain, xpk + sig + msg, accounts=accounts)
        assert out == pq.ONE
        before.append(gas)
        zeros = hint.count(0)
        calldata.append(16 * (len(hint) - zeros) + 4 * zeros)
        tokens.append(4 * (len(hint) - zeros) + zeros)
    return name, gases, before, calldata, tokens, len(hint)


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as pool:
        for name, gases, before, calldata, tokens, size in pool.map(measure, [(name, seed, count) for name in ZKNOX]):
            mean, k = sum(gases) / len(gases), sum(before) / len(before)
            print("%sH: mean %.1f (least %d, most %d) over %d signatures, kernels cold; %.1f warm; %sK on the same signatures %.1f: %+.2f%%; ZKNox %.1f: %+.2f%%" % (
                name, mean, min(gases), max(gases), len(gases), mean - 5000, name, k, 100 * (mean / k - 1), ZKNOX[name], 100 * (mean / ZKNOX[name] - 1)))
            print("    the hint: %d bytes, %.0f gas of calldata (%.0f at the floor of EIP-7623); with it, %.1f: %+.2f%% of %sK" % (
                size, sum(calldata) / len(calldata), 10 * sum(tokens) / len(tokens), mean + sum(calldata) / len(calldata), 100 * ((mean + sum(calldata) / len(calldata)) / k - 1), name))
