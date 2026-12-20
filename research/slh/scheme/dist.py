#!/usr/bin/env python3
"""Exact distribution of the number of SHA-256 precompile calls of one SLH-DSA-SHA2-128s
verification, by formula (convolution), and the order statistics of the minimum over t tries.

Parameters: n=16, h=63, d=7, h'=9, a=12, k=14, w=16, len1=32, len=35, m=30.

Fixed calls (independent of the signature's digits):
  H_msg        : 1 (inner, 82 B) + 1 (MGF1 block, 68 B)                        = 2
  FORS         : k*(1 F leaf + a H climbs) + 1 T_k                 14*13 + 1   = 183
  hypertree    : d*(1 T_len + h' H climbs)                          7*10       = 70
                                                                   total         255
Variable calls: the WOTS+ chain steps of the d = 7 one-time signatures.
Per layer, the signed value is a uniform 16-byte hash output (the FORS public key at layer 0,
the XMSS root below at layers 1..6), so its 32 base-16 digits X_i are i.i.d. uniform{0..15}.
  C    = sum_i (15 - X_i)                      in [0, 480]      (the checksum before <<4)
  csum digits = the 3 base-16 digits of C      (C <= 480 < 16^3)
  steps = C + sum_j (15 - c_j) = C + 45 - ds16(C)
"""

import sys
from fractions import Fraction

W = 16
LEN1 = 32
D = 7
FIXED = 255

# --- gas model of the precompile calls (STATICCALL 100 + 60 + 12 per 32-byte word) ---
def call_gas(nbytes):
    return 100 + 60 + 12 * ((nbytes + 31) // 32)

G_F = call_gas(64 + 22 + 16)        # 102 B  -> 208
G_H = call_gas(64 + 22 + 32)        # 118 B  -> 208
G_TLEN = call_gas(64 + 22 + 35 * 16)  # 646 B -> 412
G_TK = call_gas(64 + 22 + 14 * 16)  # 310 B  -> 280
G_HMSG1 = call_gas(16 + 16 + 16 + 34)  # 82 B -> 196
G_HMSG2 = call_gas(16 + 16 + 32 + 4)   # 68 B -> 196

PRECOMP_FIXED = (G_HMSG1 + G_HMSG2) + (14 * (G_F + 12 * G_H) + G_TK) + D * (G_TLEN + 9 * G_H)


def ds16(c):
    return (c & 15) + ((c >> 4) & 15) + ((c >> 8) & 15)


def layer_dist():
    """P[steps] for one WOTS+ layer, as exact Fractions over 16^32."""
    # distribution of C = sum of 32 iid uniform{0..15}
    p = [1]
    for _ in range(LEN1):
        q = [0] * (len(p) + W - 1)
        for i, v in enumerate(p):
            if v:
                for d in range(W):
                    q[i + d] += v
        p = q
    tot = W ** LEN1
    assert sum(p) == tot
    out = {}
    for c, w in enumerate(p):
        if w:
            s = c + 45 - ds16(c)
            out[s] = out.get(s, 0) + w
    return {s: Fraction(w, tot) for s, w in out.items()}, p, tot


def convolve(d1, d2):
    out = {}
    for a, pa in d1.items():
        for b, pb in d2.items():
            out[a + b] = out.get(a + b, 0) + pa * pb
    return out


def moments(d):
    m1 = sum(k * v for k, v in d.items())
    m2 = sum(k * k * v for k, v in d.items())
    return m1, m2 - m1 * m1


def main():
    L, raw, tot = layer_dist()
    m1, var = moments(L)
    print("--- one WOTS+ layer (32 message digits + 3 checksum digits) ---")
    print("min steps  %d   max steps %d" % (min(L), max(L)))
    print("mean       %.6f   sd %.6f" % (float(m1), float(var) ** 0.5))

    # the 7 layers are iid
    S = {0: Fraction(1)}
    for _ in range(D):
        S = convolve(S, L)
    sm, sv = moments(S)
    print("\n--- S = total WOTS+ chain steps over the 7 layers ---")
    print("min %d  max %d  mean %.6f  sd %.6f" % (min(S), max(S), float(sm), float(sv) ** 0.5))

    N = {FIXED + s: p for s, p in S.items()}
    nm, nv = moments(N)
    print("\n--- N = SHA-256 precompile calls per verification ---")
    print("min %d  max %d  mean %.6f  sd %.6f" % (min(N), max(N), float(nm), float(nv) ** 0.5))

    print("\n--- precompile gas  (fixed %d + %d per chain step) ---" % (PRECOMP_FIXED, G_F))
    print("mean %.1f  sd %.1f  min %d  max %d" % (
        PRECOMP_FIXED + G_F * float(sm), G_F * float(sv) ** 0.5,
        PRECOMP_FIXED + G_F * min(S), PRECOMP_FIXED + G_F * max(S)))
    print("gas of the F/H call %d, T_len %d, T_k %d, H_msg %d/%d" % (G_F, G_TLEN, G_TK, G_HMSG1, G_HMSG2))

    # quantiles of S
    ks = sorted(S)
    acc = Fraction(0)
    qs = [0.001, 0.01, 0.05, 0.25, 0.5, 0.75, 0.95, 0.99, 0.999]
    qi = 0
    print("\nquantiles of S:")
    for k in ks:
        acc += S[k]
        while qi < len(qs) and acc >= qs[qi]:
            print("  p%-6s %d" % (qs[qi], k))
            qi += 1

    # --- order statistics: E[min of t iid draws of S] ---
    print("\n--- grinding: E[min of t iid S], exact from the cdf ---")
    cdfs = []
    acc = Fraction(0)
    for k in ks:
        acc += S[k]
        cdfs.append(acc)
    import math
    print("  t      E[min S]   E[min N]   dSteps   P(min<=mean-3sd)")
    rows = []
    for t in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 4096, 16384, 65536,
              1 << 20, 1 << 24, 1 << 30, 1 << 40]:
        # E[min] = sum_k k * ((1-F(k-1))^t - (1-F(k))^t); use floats (exponents are large)
        e = 0.0
        prev = 1.0
        for idx, k in enumerate(ks):
            cur = float(1 - cdfs[idx])
            cur_t = cur ** t if cur > 0 else 0.0
            e += k * (prev - cur_t)
            prev = cur_t
            if prev == 0.0 and idx > 0:
                break
        rows.append((t, e))
        print("  %-6d %9.2f  %9.2f  %7.2f" % (t, e, FIXED + e, float(sm) - e))
    return rows


if __name__ == "__main__":
    main()
