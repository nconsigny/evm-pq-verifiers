#!/usr/bin/env python3
"""Does the modeled distribution of S hold on real keys? Samples real (key, message, addrnd),
computes the seven layers' chain steps from the key, and compares with dist.py's convolution."""

import os
import sys
import multiprocessing as mp

sys.path.insert(0, "/projects/pq-evm-verifiers/research/slh/scheme")
import signer


def batch(seed_n):
    seed, n = seed_n
    key = signer.Key(sk_seed=(b"sk" + seed.to_bytes(14, "big")),
                     sk_prf=(b"pf" + seed.to_bytes(14, "big")),
                     pk_seed=(b"ps" + seed.to_bytes(14, "big")))
    out = []
    for i in range(n):
        key._xmss = {k: v for k, v in key._xmss.items() if k[0] >= 5}   # keep the cache small
        _, _, _, s = signer.steps_of(key, b"\x5a" * 32, os.urandom(16))
        out.append(s)
    return out


if __name__ == "__main__":
    keys = int(sys.argv[1]) if len(sys.argv) > 1 else 16
    per = int(sys.argv[2]) if len(sys.argv) > 2 else 24
    with mp.Pool(32) as p:
        res = p.map(batch, [(k, per) for k in range(keys)])
    rows = [s for r in res for s in r]
    tot = [sum(s) for s in rows]
    import statistics
    print("samples %d (over %d keys)" % (len(tot), keys))
    print("S  mean %.2f  sd %.2f  min %d  max %d" % (statistics.mean(tot), statistics.stdev(tot), min(tot), max(tot)))
    flat = [x for s in rows for x in s]
    print("one layer  mean %.3f  sd %.3f  min %d max %d  n=%d" %
          (statistics.mean(flat), statistics.stdev(flat), min(flat), max(flat), len(flat)))
    for j in range(7):
        col = [s[j] for s in rows]
        print("  layer %d mean %.2f" % (j, statistics.mean(col)))
    import json
    json.dump(rows, open("/projects/pq-evm-verifiers/research/slh/scheme/out_dist.json", "w"))
