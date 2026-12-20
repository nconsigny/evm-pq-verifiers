#!/usr/bin/env python3
"""The gas of the ML-DSA verifiers on the kernels MLDSAForward2 and MLDSA*Matrix2 (MLDSA*K2, H2, KC2, HC2, and
J2, JC2, which take junctions: ref/mldsa_junctions.py) next to the verifiers on the ported kernels (MLDSA*K, H,
KC, HC), on signatures of random 32-byte messages. And the verifiers with junctions that are given M' (J2I, JC2I:
the two bytes of an empty context and the message) or mu (J2M, JC2M: its 64 bytes), for the same signatures.

    .venv/bin/python units/mldsa_2_gas.py [signatures for each set, default 100] [seed, default 1]

For each, the mean over the signatures (those of units/mldsa_k_gas.py, units/mldsa_c_gas.py and
units/mldsa_p_gas.py):

- the bytes of the input;
- the execution of the verifier alone, as `evm run` counts it, every account that it reaches being cold: the two
  kernels and, for a key in code, the contracts of the key. ZKNoxHQ/ETHDILITHIUM's verifier, which takes the
  key in its input, is 517,536, 618,042 and 863,407 for the three sets by its own figures;
- what a transaction that carries the input pays where calldata has a floor of 64 gas a byte (research/CLAIMS.md,
  C5): 15,000 + max(16 nz + 4 z + execution, 64 (nz + z)), nz and z being the bytes of the input that are not
  zero and that are; and whether the floor is what is paid;
- the same with the execution as Sepolia and hegota-devnet-0 counted it on 2026-12-19, which is not as
  go-ethereum 1.16.8's `evm` does under Cancun's rules: 400 gas more for the first access of an account (3,000
  for 2,600: here the two kernels and the contracts of a key) and 100 more for each EXTCODESIZE and EXTCODECOPY
  (of a key in code: one size a contract, two copies a row and one for tr). Found by the least gas limit at
  which those nodes run small programs and these verifiers, with code overrides (`eth_call` with an explicit
  gas): at that figure a verifier answers 1 on both networks, and with one gas less the call fails.

With the key in the input (K, H, K2, H2, J2) the floor is what is paid, whatever is executed: the execution is
what those programs are set against other verifiers by. With the key in code (KC, HC, KC2, HC2, JC2) the
execution is what is paid. (The transaction is the call of the verifier itself: an account that calls it adds
its own execution and its own calldata.) The last line of a set is what the 600 bytes of the junctions add to
the calldata of a verifier that takes them, at 16 gas a byte that is not zero and 4 a byte that is."""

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
import mldsa_junctions
import mldsa_k2pk
import mldsa_kpk
import mldsa_vectors as v
import pq

KINDS = ("K", "K2", "H", "H2", "KC", "KC2", "HC", "HC2", "J2", "JC2", "J2I", "JC2I", "J2M", "JC2M")
ZKNOX = {"MLDSA44": 517536, "MLDSA65": 618042, "MLDSA87": 863407}
NODE_COLD, NODE_CODE = 400, 100         # what the networks measured count more: a first access of an account, an EXTCODESIZE or EXTCODECOPY


def node_more(name, kind):
    """What the networks measured count more than `evm run` for a verification."""
    chunks = len(mldsa_ckey.sizes(name)) if "C" in kind else 0
    return NODE_COLD * (2 + chunks) + NODE_CODE * (chunks + 2 * mldsa_ckey.mldsa.PARAMS[name][0] + 1 if chunks else 0)


def measure(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "gas")).encode()).digest())        # the signatures of units/mldsa_k_gas.py
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    keys = {"": mldsa_kpk.expand(name, pk), "2": mldsa_k2pk.expand(name, pk)}
    codes = {two: mldsa_ckey.codes(name, key) for two, key in keys.items()}
    addresses = {two: b"".join(mldsa_ckey.address(c) for c in codes[two]) for two in keys}
    held = {two: {"0x" + mldsa_ckey.address(c).hex(): c.hex() for c in codes[two]} for two in keys}
    out = {kind: [] for kind in KINDS}
    out["junctions"] = []
    for _ in range(count):
        msg = rng.randbytes(32)
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        hints = {"": mldsa_hint.hint(name, keys[""], sig, msg), "2": mldsa_hint.hint(name + "H2", keys["2"], sig, msg)}
        assert hints[""] == hints["2"]
        given = mldsa_junctions.junctions(name, keys["2"], sig, msg)
        out["junctions"].append(16 * (len(given) - given.count(0)) + 4 * given.count(0))
        for kind in KINDS:
            two = "2" if "2" in kind else ""
            start = addresses[two] if "C" in kind else keys[two]
            # M' of the same message for a verifier that takes M', and mu for one that takes mu: the same junctions
            last = b"\0\0" + msg if kind.endswith("I") else hashlib.shake_256(keys[two][-64:] + b"\0\0" + msg).digest(64) if kind.endswith("M") else msg
            data = start + sig + (hints[two] if kind.startswith("H") else given if kind.startswith("J") else b"") + last
            accounts = {**kernels.kernels(name + kind), **(held[two] if "C" in kind else {})}
            answer, gas = pq.run(pq.code_of(name + kind), data, accounts=accounts)
            assert answer == pq.ONE
            zeros = data.count(0)
            priced = 16 * (len(data) - zeros) + 4 * zeros + gas
            out[kind].append((len(data), gas, 15000 + max(priced, 64 * len(data)), 64 * len(data) - priced, 15000 + max(priced + node_more(name, kind), 64 * len(data))))
    return name, out


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as pool:
        for name, out in pool.map(measure, [(name, seed, count) for name in ("MLDSA44", "MLDSA65", "MLDSA87")]):
            print("%s, the mean of %d signatures (ZKNox's verifier, by its figures: %d of execution)" % (name, count, ZKNOX[name]))
            print("    %-11s %8s %12s %10s %12s %10s %14s %8s" % ("", "input", "execution", "of ZKNox's", "pays", "the floor", "pays, measured", "more"))
            for kind in KINDS:
                rows = out[kind]
                mean = lambda i: sum(r[i] for r in rows) / len(rows)
                floor = sum(r[3] >= 0 for r in rows)
                print("    %-11s %8d %12.1f %9.1f%% %12.1f %10s %14.1f %8d" % (
                    name + kind, mean(0), mean(1), 100 * mean(1) / ZKNOX[name], mean(2), "all" if floor == len(rows) else "none" if not floor else "%d of %d" % (floor, len(rows)),
                    mean(4), node_more(name, kind)))
            print("    the junctions: %d bytes, %.1f gas of calldata" % (mldsa_junctions.BYTES, sum(out["junctions"]) / len(out["junctions"])))
