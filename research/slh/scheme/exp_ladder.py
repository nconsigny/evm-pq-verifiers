#!/usr/bin/env python3
"""The ladder of question B, on a real key: precompute the 512 XMSS trees of a level, keep the
cheapest, filter addrnd until the index's prefix matches, sign, and measure the gas of the
resulting standard signature on src/slhdsa/geas/SLHDSA128s.hex.

    python3 exp_ladder.py <levels k> <candidates t'> [filter processes]
"""

import json
import os
import sys
import time
import multiprocessing as mp

ROOT = "/projects/pq-evm-verifiers"
sys.path.insert(0, os.path.join(ROOT, "research/slh/scheme"))
sys.path.insert(0, os.path.join(ROOT, "ref"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import signer
import slhdsa_ref as REF

SEED = (b"grind-sk-seed-01"[:16], b"grind-sk-prf-002"[:16], b"grind-pk-seed-03"[:16])
MSG = bytes.fromhex("5a" * 32)
KEY = None


def key():
    global KEY
    if KEY is None:
        KEY = signer.Key(*SEED)
    return KEY


def root_cost(arg):
    layer, tree = arg
    k = key()
    r = k.xmss_root(layer, tree)
    k._xmss.pop((layer, tree), None)
    return signer.layer_cost(r), r.hex()


def filter_chunk(arg):
    """Draw addrnd values, return those whose tree index has the wanted prefix."""
    lo, n, shift, want = arg
    k = key()
    mprime = bytes([0, 0]) + MSG
    out = []
    pre = os.urandom(8)
    for i in range(lo, lo + n):
        rnd = pre + i.to_bytes(8, "big")
        r = k.PRFmsg(rnd, mprime)
        md, tree, leaf = k.split_digest(k.digest_of(r, mprime))
        if (tree >> shift) == want:
            out.append(rnd.hex())
    return out


def main():
    kk = int(sys.argv[1])
    tp = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    procs = int(sys.argv[3]) if len(sys.argv) > 3 else 32
    t0 = time.time()
    k = key()
    print("pk = %s   (%.1f s)" % (k.pk.hex(), time.time() - t0))

    prefix, bits = 0, 0
    report = {"pk": k.pk.hex(), "k": kk, "tprime": tp, "levels": []}
    pool = mp.Pool(procs)
    for level in range(5, 5 - kk, -1):
        t1 = time.time()
        idx = [(level, (prefix << 9) | j) for j in range(512)]
        got = pool.map(root_cost, idx, chunksize=8)
        costs = [c for c, _ in got]
        j = min(range(512), key=lambda i: costs[i])
        prefix = (prefix << 9) | j
        bits += 9
        print("level %d: 512 roots in %.1f s   costs min %d  mean %.1f  max %d   chose child %d  prefix=%d (%d bits)"
              % (level, time.time() - t1, min(costs), sum(costs) / 512, max(costs), j, prefix, bits))
        report["levels"].append({"level": level, "min": min(costs), "mean": sum(costs) / 512,
                                 "max": max(costs), "child": j, "prefix": prefix})

    # the filter: addrnd such that tree >> (54 - bits) == prefix
    shift = 54 - bits
    need = tp
    found = []
    base = 0
    t1 = time.time()
    per = max(1 << 14, (1 << bits) // procs)
    while len(found) < need:
        args = [(base + p * per, per, shift, prefix) for p in range(procs)]
        base += procs * per
        for res in pool.imap_unordered(filter_chunk, args):
            found += res
        print("   filter: %d draws, %d hits, %.1f s" % (base, len(found), time.time() - t1))
        if bits == 0:
            found = found[:need]
            break
    pool.close()
    report["filter_draws"] = base
    report["hits"] = len(found)

    # evaluate the candidates and keep the cheapest
    best = None
    for h in found[:max(need, 1)]:
        rnd = bytes.fromhex(h)
        _, tree, leaf, s = signer.steps_of(k, MSG, rnd)
        k._xmss = {key_: v for key_, v in k._xmss.items() if key_[0] >= 6 - kk}
        if best is None or sum(s) < best[0]:
            best = (sum(s), rnd, s, tree, leaf)
        print("   candidate %s  S=%d  layers=%s" % (h[:16], sum(s), s))
    report["best_S"] = best[0]
    report["best_layers"] = best[2]
    report["addrnd"] = best[1].hex()

    sig = k.sign(MSG, best[1])
    assert REF.verify(REF.P128S, k.pk, MSG, sig), "the ground signature must verify under FIPS 205"
    import pq
    out, gas = pq.run(pq.code_of("SLHDSA128s"), k.pk + sig + MSG)
    print("\nFIPS 205 slh_verify: True;  SLHDSA128s.hex returns %s, gas %d  (S=%d, calls=%d)"
          % (out, gas, best[0], 255 + best[0]))
    report["gas"] = gas
    report["returns"] = out
    report["sig"] = sig.hex()
    json.dump(report, open(os.path.join(ROOT, "research/slh/scheme/out_ladder_k%d_t%d.json" % (kk, tp)), "w"))
    print("total %.1f s" % (time.time() - t0))


if __name__ == "__main__":
    main()
