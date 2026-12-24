#!/usr/bin/env python3
"""The grinding curves of question B, from the exact distribution of dist.py.

Two kinds of freedom, because the seven WOTS+ messages are not alike:

  W_0 = the FORS public key      -> a fresh value for every addrnd      (costs a FORS tree set)
  W_j = root_{j-1}, j = 1..6     -> a function of  T0 >> 9(j-1)  alone  (2^(54-9(j-1)) values per key)

so the layers 1..6 take only finitely many values per key: 2^54, 2^45, 2^36, 2^27, 2^18, 2^9.
A signer that precomputes XMSS trees can therefore pick the cheapest value of the top layers and
then *filter* addrnd until the index lands on the chosen prefix: 2^(9k) filter draws for k layers.

Costs, in SHA-256 compressions (a 64-byte block):
  one filter draw      HMAC-SHA-256 over 48 B (4) + inner SHA-256 of 82 B (2) + MGF1 of 68 B (2) = 8
  one WOTS+ public key 35 PRF (2 each) + 35*15 F (2 each) + 1 T_len (11)                   = 1 131
  one XMSS tree        2^9 WOTS+ pk + 511 H (2 each)                                       = 579 894
  one FORS key set     14 * (4096 * (PRF 2 + F 2) + 4095 * H 2) + T_k 6                    = 573 460
  one signature        FORS + 7 XMSS trees (6 fresh after keygen)                       ~= 4 053 000
"""

import math
import sys
from fractions import Fraction

sys.path.insert(0, "/projects/pq-evm-verifiers/research/slh/scheme")
import dist

C_DRAW = 8
C_WOTSPK = 35 * 2 + 35 * 15 * 2 + 11
C_TREE = (1 << 9) * C_WOTSPK + 511 * 2
C_FORS = 14 * (4096 * 4 + 4095 * 2) + 6
C_SIGN = C_FORS + 7 * C_TREE
GAS_PER_STEP = 236           # measured: src/slhdsa/geas/SLHDSA128s.hex, gas = 129,374 + 236 S (32-byte message)
GAS_BASE = 129374


def emin(d, m):
    """E[min of m iid draws of the distribution d], and the full distribution of that minimum."""
    ks = sorted(d)
    tail = 1.0
    e = 0.0
    out = {}
    for k in ks:
        nxt = tail - float(d[k])
        p = tail ** m - (nxt if nxt > 0 else 0.0) ** m
        if p:
            out[k] = p
            e += k * p
        tail = nxt
        if tail <= 0:
            break
    return e, out


def conv_f(d1, d2):
    out = {}
    for a, pa in d1.items():
        for b, pb in d2.items():
            out[a + b] = out.get(a + b, 0.0) + pa * pb
    return out


def main():
    L, _, _ = dist.layer_dist()
    Lf = {k: float(v) for k, v in L.items()}
    mu1 = sum(k * v for k, v in Lf.items())
    print("one layer: mean %.3f  min %d  max %d" % (mu1, min(Lf), max(Lf)))
    print("\nE[min of m iid layer costs] (what a ladder level buys):")
    for m in (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 4096):
        e, _ = emin(Lf, m)
        print("   m=%-5d  %7.2f   saves %6.2f steps = %7.0f gas" % (m, e, mu1 - e, (mu1 - e) * GAS_PER_STEP))

    # --- strategy 1: plain rejection sampling on addrnd, every try fully evaluated ---
    S = {0: 1.0}
    for _ in range(7):
        S = conv_f(S, Lf)
    muS = sum(k * v for k, v in S.items())
    print("\n--- strategy P (plain): t tries, each one a full evaluation ---")
    print("   base E[S] = %.2f, gas %.0f" % (muS, GAS_BASE + GAS_PER_STEP * muS))
    print("   t        E[S]     gas      saved gas   cost/sig (compressions)  = signatures")
    for t in (1, 2, 4, 8, 16, 32, 64, 128, 256, 1024, 4096):
        e, _ = emin(S, t)
        # a try needs the FORS set and the 6 lower trees (the top tree is the key's own)
        cost = t * (C_FORS + 6 * C_TREE)
        print("   %-7d  %7.2f  %8.0f  %8.0f     %12.3e  = %8.1f" %
              (t, e, GAS_BASE + GAS_PER_STEP * e, GAS_PER_STEP * (muS - e), cost, cost / C_SIGN))

    # --- strategy L: a k-level ladder on the subtree roots, then t' candidates past the filter ---
    print("\n--- strategy L (ladder): fix the top k layers at min-of-512, then t' candidates ---")
    print("   one-time per key: k*512 XMSS trees = k * %.3e compressions = k * %.1f signatures"
          % (512 * C_TREE, 512 * C_TREE / C_SIGN))
    print("   k  t'      E[S]      gas     saved     filter draws   filter cost   eval cost   total/sig   =sigs")
    best = {}
    for k in range(0, 7):
        topmin, topd = emin(Lf, 512)
        # the k fixed layers each cost E[min of 512]; the 7-k free ones are ground over t' candidates
        free = {0: 1.0}
        for _ in range(7 - k):
            free = conv_f(free, Lf)
        fixed = k * topmin
        for tp in (1, 2, 4, 16, 64, 256):
            e_free, _ = emin(free, tp)
            e = fixed + e_free
            draws = tp * (512 ** k)
            fcost = draws * C_DRAW
            # a candidate past the filter needs the FORS set and the trees of the layers still free
            ecost = tp * (C_FORS + max(0, 6 - k) * C_TREE)
            tot = fcost + ecost
            print("   %d  %-6d  %7.2f  %8.0f  %8.0f   %12.3e  %12.3e %11.3e %11.3e  %9.1f" %
                  (k, tp, e, GAS_BASE + GAS_PER_STEP * e, GAS_PER_STEP * (muS - e),
                   draws, fcost, ecost, tot, tot / C_SIGN))
            best.setdefault(k, []).append((tot, e))
        print()
    print("reference: 1 ordinary signature = %.3e compressions; at 5e7 compressions/s/core that is %.2f s"
          % (C_SIGN, C_SIGN / 5e7))


if __name__ == "__main__":
    main()
