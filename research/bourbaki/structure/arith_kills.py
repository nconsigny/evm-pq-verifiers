"""Kill tests for the analysis / algebra directions on the Z_q[X]/(X^256+1) side that are
NOT number theory: harmonic analysis on finite abelian groups, tensor rank and bilinear
complexity, lifting (Bruhat / elementary-matrix) factorisations, and lane-dependent
diagonal scalings.

q = 8380417 = 2^23 - 2^13 + 1, 512 | q-1.

  K1  Every F_q-algebra isomorphism R = Z_q[X]/(X^256+1) -> F_q^256 is evaluation at the
      256 primitive 512th roots of unity, composed with a permutation of coordinates.
      (The primitive idempotents of F_q^256 are the e_i, those of R the Lagrange
      idempotents; an isomorphism permutes them.)  So no choice of a group G of order 256
      with F_q[G] = F_q^256 -- (Z/2)^8 with its multiplication-free Walsh transform, say --
      changes the transform: only the map FROM THE COEFFICIENT BASIS, and that map is
      multipoint evaluation at those same 256 points whatever G is.  Measured here: the
      change of basis to the (Z/2)^8 group basis is a DENSE 256x256 matrix over F_q.

  K2  One 256-bit MUL is a bilinear primitive of tensor rank 16 (d=4, 64-bit lanes) or 25
      (d=5, 51-bit lanes) at 5 gas; MULMOD modulo 2^(lL)+-1 reaches rank 256 at 8 gas.
      A rank-reducing bilinear algorithm (Karatsuba, Toom, CRT, Strassen) replaces one
      such instruction by several, so on this machine rank is the WRONG cost function.

  K3  mulmod(A, B, 2^256 - g) would be the whole product in Z_q[X]/(X^4 - g) -- one 8-gas
      instruction instead of MUL + MULMOD + fold -- if and only if no folded lane
      overflows 64 bits, i.e. 3(q-1)^3 + (q-1)^2 < 2^64, i.e. q < about 2^20.8.
      ML-DSA's q = 2^23 misses it.  Exact threshold computed below.

  K4  A lane-dependent diagonal scaling diag(c_0..c_3) of four 64-bit lanes cannot be done
      by one MUL or MULMOD: a 256-bit multiplication is a convolution, its 16 products need
      16 disjoint windows of 48 bits = 768 > 256 bits, and letting the 12 off-diagonal
      products collide makes them carry into the 4 diagonal windows.  Exhaustive search
      over lane placements below.

  K5  Lifting / elementary-matrix (Bruhat, Bass) factorisation of a butterfly:
      [[1, w], [1, -w]] already costs ONE multiplication; the 3-shear factorisation costs
      three.  Counted below.

Run: /projects/pq-evm-verifiers/.venv/bin/python arith_kills.py
"""
import itertools
import math

Q = 8380417
N = 256


# ------------------------------------------------------------------ K1
def k1():
    print("K1  generalized Fourier transforms on other groups of order 256")
    g = 3
    while pow(g, (Q - 1) // 2, Q) == 1 or pow(g, (Q - 1) // 3, Q) == 1:
        g += 1
    w = pow(g, (Q - 1) // 512, Q)
    assert pow(w, 256, Q) == Q - 1, "w is not a primitive 512th root"
    roots = [pow(w, 2 * i + 1, Q) for i in range(256)]
    assert len(set(roots)) == 256
    print(f"    q = {Q}: X^256+1 has 256 distinct roots in F_q (512 | q-1).")
    print("    THEOREM.  Every F_q-algebra isomorphism R = Z_q[X]/(X^256+1) -> F_q^256 is")
    print("    evaluation at those 256 roots composed with a permutation of coordinates.")
    print("    (An isomorphism carries primitive idempotents to primitive idempotents; those")
    print("     of F_q^256 are the e_i, those of R the Lagrange idempotents at the roots.)")
    print("    So the POINT SET is forced; only its labelling is free, and a labelling by a")
    print("    group G of order 256 does not change the cost of reaching it from the")
    print("    coefficient basis {1, X, ..., X^255}.")
    # Illustration: (Z/2)^8 with its multiplication-free Walsh transform W over F_q.
    # The entry of W^{-1} V factorises, which lets us count its support exactly.
    inv256 = pow(256, Q - 2, Q)

    def entry(gg, j):                       # slow, by definition
        s = 0
        for chi in range(256):
            sgn = 1 if bin(gg & chi).count("1") % 2 == 0 else Q - 1
            s = (s + sgn * pow(roots[chi], j, Q)) % Q
        return s * inv256 % Q

    def entry_fast(gg, j):                  # (w^j/256) prod_k (1 + (-1)^{g_k} w^{j 2^{k+1}})
        v = pow(w, j, Q) * inv256 % Q
        for k in range(8):
            f = pow(w, (j * (1 << (k + 1))) % 512, Q)
            if (gg >> k) & 1:
                f = (Q - f) % Q
            v = v * (1 + f) % Q
        return v

    import random
    rng = random.Random(2)
    pairs = [(rng.randrange(256), rng.randrange(256)) for _ in range(40)]
    assert all(entry(a, b) == entry_fast(a, b) for a, b in pairs), "factorisation wrong"
    nz = sum(1 for gg in range(256) for j in range(256) if entry_fast(gg, j))
    closed = 1 + sum((256 >> (v + 1)) * (1 << (7 - v)) for v in range(8))
    print(f"    change of basis (coefficient basis -> (Z/2)^8 group basis), full 256x256:")
    print(f"      nonzero entries {nz} of 65536 = {100 * nz / 65536:.1f}%  "
          f"(closed form {closed}: the entry factorises over the 8 bits, checked on 40 pairs)")
    print(f"    => {nz} mulmods to reach the basis in which the transform is free, against")
    print("       1,024 butterflies (10,758 gas) for the whole six-layer NTT.  21x worse.")
    print("    STATUS: refuted (proved, and the illustration counted).")
    print()


# ------------------------------------------------------------------ K2
def k2():
    print("K2  tensor rank is the wrong cost function on this machine")
    import random
    rng = random.Random(5)
    # d = 4 at 64-bit lanes: one 256-bit MUL + one MULMOD by 2^256-1 give the 7 clean lanes
    bad = 0
    for _ in range(2000):
        a = [rng.randrange(Q) for _ in range(4)]
        b = [rng.randrange(Q) for _ in range(4)]
        A = sum(v << (64 * i) for i, v in enumerate(a))
        B = sum(v << (64 * i) for i, v in enumerate(b))
        P = A * B
        c = [(P >> (64 * k)) & ((1 << 64) - 1) for k in range(7)]
        want = [sum(a[i] * b[k - i] for i in range(max(0, k - 3), min(3, k) + 1))
                for k in range(7)]
        if c != want:
            bad += 1
    print(f"    d=4, 64-bit lanes: 2000 random pairs, lanes != schoolbook: {bad} "
          f"(max lane 4(q-1)^2 = 2^{math.log2(4 * (Q - 1) ** 2):.1f} < 2^64)")
    cost = {"one 256-bit MUL (16 coefficient products)": 5,
            "one MULMOD, 2^(15*16)+1 (256 products, small operands)": 8}
    for k, v in cost.items():
        print(f"    {k}: {v} gas")
    print("    Karatsuba for d=4 uses 9 scalar products -> 9 MUL = 45 gas; Toom/CRT 7 -> 35;")
    print("    schoolbook inside ONE MUL = 5.  Every rank reduction is a 7x to 9x LOSS.")
    print("    STATUS: refuted (counted).  The EVM gives a rank-16 bilinear form for 5 gas;")
    print("            Strassen-style theory optimises the quantity this machine gives away.")
    print()


# ------------------------------------------------------------------ K3
def k3():
    print("K3  one-instruction product in Z_q[X]/(X^4 - g): mulmod(A, B, 2^256 - g)")
    # folded lane k is c_k + g c_{k+4}; bounds c_0..c_6 <= (1,2,3,4,3,2,1)(q-1)^2
    def ok(q, g):
        s = (q - 1) ** 2
        cb = [1 * s, 2 * s, 3 * s, 4 * s, 3 * s, 2 * s, 1 * s]
        folded = [cb[k] + g * cb[k + 4] for k in range(3)] + [cb[3]]
        return max(folded) < (1 << 64)
    print(f"    ML-DSA q = {Q}: worst folded lane = 3(q-1)^3 + (q-1)^2 = "
          f"2^{math.log2(3 * (Q - 1) ** 3 + (Q - 1) ** 2):.2f} > 2^64  -> FAILS")
    lo, hi = 2, 1 << 24
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if ok(mid, mid - 1):
            lo = mid
        else:
            hi = mid - 1
    print(f"    largest q for which it is exact for every g < q: {lo} = 2^{math.log2(lo):.2f}")
    print(f"    ML-DSA misses the threshold by {math.log2(Q) - math.log2(lo):.2f} bits of q "
          f"({math.log2((3 * (Q - 1) ** 3) / (1 << 64)):.1f} bits of product).")
    # verify at a q below the threshold that the identity really holds
    import random
    rng, qq, bad = random.Random(3), 1048573, 0          # a prime below 2^20.8
    for _ in range(3000):
        gg = rng.randrange(1, qq)
        a = [rng.randrange(qq) for _ in range(4)]
        b = [rng.randrange(qq) for _ in range(4)]
        A = sum(v << (64 * i) for i, v in enumerate(a))
        B = sum(v << (64 * i) for i, v in enumerate(b))
        got = (A * B) % ((1 << 256) - gg)
        want = [0] * 4
        for i in range(4):
            for j in range(4):
                k = i + j
                if k < 4:
                    want[k] += a[i] * b[j]
                else:
                    want[k - 4] += gg * a[i] * b[j]
        W = sum(v << (64 * i) for i, v in enumerate(want))
        if got != W:
            bad += 1
    print(f"    sanity at q = {qq} (< the threshold): 3000 random (g, A, B), mismatches {bad}")
    print("    STATUS: refuted for ML-DSA (a 2.2-bit miss), but the identity is real and")
    print("            exact for any prime below 2^20.8 -- reopen only for another scheme.")
    print()


# ------------------------------------------------------------------ K4
def k4():
    print("K4  a lane-dependent diagonal (the twist to Y^4 - 1) by one MUL or MULMOD")
    W = 48          # a 46-bit product plus room for a carry from below
    def placements(plist, step):
        out = []
        for ps in plist:
            for ds in itertools.combinations(range(0, 256 - W + 1, step), 4):
                if any(ds[i + 1] - ds[i] < W for i in range(3)):
                    continue                        # the four windows must be disjoint
                qs = [d - p for d, p in zip(ds, ps)]
                if any(x < 0 or x > 255 for x in qs):
                    continue
                bad = False
                for i in range(4):
                    for j in range(4):
                        if i == j:
                            continue
                        sdx = ps[i] + qs[j]
                        if sdx >= 256:
                            continue                # truncated away by MUL
                        if any(not (sdx + 46 <= d or sdx >= d + W) for d in ds):
                            bad = True
                            break
                    if bad:
                        break
                if not bad:
                    out.append((ps, qs, ds))
        return out
    nat = placements([(0, 64, 128, 192)], 8)
    print(f"    data at the natural 64-bit pitch (0,64,128,192): {len(nat)} placement(s)")
    print("    PROOF that there are none: with the data at p_i = 64i, the cross product")
    print("    (i,j) sits at d_j + 64(i-j), so for windows d_0 < d_1 it must miss d_1 for")
    print("    i-j = 1, 2, 3: d_1 - d_0 must avoid (17,111) u (81,175) u (145,239) = (17,239),")
    print("    while two disjoint 48-bit windows inside 256 bits force 48 <= d_1-d_0 <= 208.")
    any16 = placements(list(itertools.combinations(range(0, 256, 16), 4)), 16)
    print(f"    data at any 16-bit-aligned pitch (1820 x 1001 placements): {len(any16)} "
          f"placement(s)  (a first search that forgot to force the windows disjoint found")
    print("     one at p = (0,72,136,208) with windows 8 bits apart: 20,000 of 20,000")
    print("     random inputs came out wrong)")
    print("    STATUS: refuted (proved at the natural pitch, searched elsewhere).  A per-lane")
    print("            constant costs one masked MUL a lane, about 90 gas a word: that is the")
    print("            figure already in DEAD-LEVERS for the twist, now with a reason.")
    print()


# ------------------------------------------------------------------ K5
def k5():
    print("K5  lifting / elementary-matrix (Bruhat, Bass K_1) factorisation of a butterfly")
    print("    Cooley-Tukey butterfly over F_q: (u, v) -> (u + wv, u - wv).")
    print("    cost now:        1 mul (5) + 1 reduction (shared over 4 lanes) + add + sub")
    print("    3-shear lifting: [[1,a],[0,1]][[1,0],[b,1]][[1,c],[0,1]] = 3 mul + 3 reductions")
    print("    Bruhat/Gauss decomposition of a 2x2 over a field is exactly that lifting.")
    print("    Bass's theorem (SK_1 of a field is trivial, every matrix is a product of")
    print("    elementaries) says a factorisation EXISTS; it does not say it is short, and")
    print("    for a dense n x n it needs O(n^2) elementaries where the NTT needs O(n log n).")
    print("    Integer-to-integer lifting exists to make a transform invertible over Z;")
    print("    over F_q every butterfly is already invertible, so there is nothing to buy.")
    print("    STATUS: refuted (counted): 3 multiplications for 1.")
    print()


if __name__ == "__main__":
    k1()
    k2()
    k3()
    k4()
    k5()
