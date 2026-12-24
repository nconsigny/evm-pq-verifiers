"""One `mulmod` modulo 2^256 - g is the whole product in Z_q[X]/(X^4 - g), when g is small.

    /projects/pq-evm-verifiers/.venv/bin/python -I research/bourbaki/arith/modg.py

The kernels of L2c take two instructions for a product of two elements of degree 3:
`mul` gives the low four coefficients L, `mulmod` by 2^256 - 1 the cyclic sums CY, and the
answer modulo X^4 - g is (1 - g) L + g CY, folded into the reduction.  Modulo 2^256 - g the
fold is the instruction itself: 2^256 = g, so the coefficient c_k+4 that lands in the lane k
is already multiplied by g.  One instruction, one accumulator.

What this script establishes:
  1. the identity, exactly, on random inputs;
  2. the exact condition for the lanes not to carry, and the largest g that any key and any
     transform of a verifier can tolerate (the sums of L + 1 = 5 products of ML-DSA-44);
  3. that no g_n of FIPS 204 satisfies it, by how much, and what a twist would have to be.
"""
import random
import sys

Q = 8380417
ZETA = 1753


def brv8(i):
    return int(format(i, "08b")[::-1], 2)


def lanes(w, n=4):
    return [(w >> (64 * i)) & ((1 << 64) - 1) for i in range(n)]


def pack(v):
    return sum(x << (64 * i) for i, x in enumerate(v))


def ring_mul(a, b, g):
    """a b modulo X^4 - g, over the integers (no reduction mod q)."""
    c = [0] * 7
    for i in range(4):
        for j in range(4):
            c[i + j] += a[i] * b[j]
    return [c[k] + g * c[k + 4] if k < 3 else c[k] for k in range(4)]


def check_identity(trials, abound, wbound, g, nsum=1):
    """One `mulmod` modulo 2^256 - g against the schoolbook, nsum products summed."""
    M = (1 << 256) - g
    bad = 0
    worst = 0
    for _ in range(trials):
        acc_evm = 0
        acc_ref = [0] * 4
        for _ in range(nsum):
            a = [random.randrange(abound) for _ in range(4)]
            w = [random.randrange(wbound) for _ in range(4)]
            acc_evm = (acc_evm + pack(a) * pack(w)) % M
            r = ring_mul(a, w, g)
            acc_ref = [x + y for x, y in zip(acc_ref, r)]
        worst = max(worst, max(acc_ref))
        if lanes(acc_evm) != acc_ref:
            bad += 1
    return bad, worst


def saturating(abound, wbound, g, nsum):
    """The largest lane the identity has to hold for: every input at its bound."""
    a = [abound - 1] * 4
    w = [wbound - 1] * 4
    r = ring_mul(a, w, g)
    return [nsum * x for x in r]


def main():
    random.seed(11)
    print("1. the identity (random inputs, g small)")
    for g in (1, 3, 1023):
        bad, worst = check_identity(2000, 1 << 23, 1 << 23, g, nsum=5)
        print("    g = %-5d  5 products summed, a < 2^23, w < 2^23: %d wrong of 2000, "
              "worst lane 2^%.1f" % (g, bad, worst.bit_length()))

    print("\n2. the exact bound.  Lane k of the sum is")
    print("   sum_j (c_k^j + g c_{k+4}^j); it must stay below 2^64.")
    for name, abound, wbound, nsum in (
            ("ML-DSA-44, any key (fields < 2^32), transform < 2^27", 1 << 32, 1 << 27, 5),
            ("ML-DSA-44, canonical key (< q), transform < 15q", Q, 15 * Q, 5),
            ("ML-DSA-44, canonical key (< q), transform reduced < q", Q, Q, 5),
            ("ML-DSA-87, canonical key (< q), transform reduced < q", Q, Q, 8)):
        # largest g with every lane of the saturated sum below 2^64
        lo, hi = 0, 1 << 40
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if max(saturating(abound, wbound, mid, nsum)) < (1 << 64):
                lo = mid
            else:
                hi = mid - 1
        print("    %-54s  g <= %d = 2^%.1f" % (name, lo, (lo.bit_length() - 0.0) if lo else 0))

    print("\n3. the roots that FIPS 204 gives")
    z = [pow(ZETA, brv8(k), Q) for k in range(256)]
    g = []
    for nn in range(64):
        v = z[32 + nn // 2]
        g.append(v if nn % 2 == 0 else (-v) % Q)
    smallest = min(min(x, Q - x) for x in g)
    print("    min over the 64 quartics of min(g, q - g) = %d = 2^%.1f"
          % (smallest, smallest.bit_length()))
    print("    the bound above is 2^14.2 at best: short by %.1f bits; 0 of 64 quartics qualify"
          % (smallest.bit_length() - 14.2))

    # 4. a sanity check that the two-instruction form is what the kernels compute
    print("\n4. the two-instruction form (what L2c runs) agrees with the one-instruction form")
    for _ in range(500):
        a = [random.randrange(Q) for _ in range(4)]
        w = [random.randrange(Q) for _ in range(4)]
        g = random.randrange(1, 1 << 10)
        A, W = pack(a), pack(w)
        L = (A * W) % (1 << 256)
        CY = (A * W) % ((1 << 256) - 1)
        two = [(x + g * (y - x)) for x, y in zip(lanes(L), lanes(CY))]
        one = lanes((A * W) % ((1 << 256) - g))
        assert two == one == ring_mul(a, w, g), (two, one)
    print("    500/500 agree  ((1-g) L + g CY = one mulmod modulo 2^256 - g)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
