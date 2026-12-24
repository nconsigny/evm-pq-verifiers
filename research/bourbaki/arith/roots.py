"""The roots of the ML-DSA transform, measured against the shapes a 256-bit machine likes.

    /projects/pq-evm-verifiers/.venv/bin/python -I research/bourbaki/arith/roots.py

Answers, for q = 8380417 = 2^23 - 2^13 + 1 and X^256 + 1:
  1. the 63 twiddles of the six word-level layers, and whether any is +/- a power of two
     small enough for `shl` to stay inside a 64-bit lane (a free butterfly);
  2. the 64 roots g_n of the quartics X^4 - g_n after six layers, and the size of their
     smallest representatives (the modulus 2^256 - g trick needs |g| small);
  3. the multiplicative order of 2 mod q, and the orders of the 2-power roots.
"""
import sys

Q = 8380417
ZETA = 1753  # FIPS 204: zeta, a primitive 512th root of unity mod q


def brv8(i):
    return int(format(i, "08b")[::-1], 2)


def zetas():
    """FIPS 204 Algorithm 41's table: zetas[k] = zeta^brv8(k) mod q."""
    return [pow(ZETA, brv8(k), Q) for k in range(256)]


def signed(x):
    return x - Q if x > Q // 2 else x


def pow2set(bits):
    """{+-2^j mod q : j <= bits} as residues."""
    s = {}
    for j in range(bits + 1):
        s[pow(2, j, Q)] = j
        s[(-pow(2, j, Q)) % Q] = -j
    return s


def main():
    z = zetas()
    print("q = %d = 2^23 - 2^13 + 1, q - 1 = 2^13 * %d" % (Q, (Q - 1) >> 13))

    # --- order of 2 -------------------------------------------------------
    n = Q - 1
    order = n
    for p in (2, 3, 11, 31):
        while order % p == 0 and pow(2, order // p, Q) == 1:
            order //= p
    assert pow(2, order, Q) == 1
    print("ord_q(2) = %d ; 512 | ord ? %s ; 2 is a QR ? %s"
          % (order, order % 512 == 0, pow(2, (Q - 1) // 2, Q) == 1))
    print("    ord(2) factors: 2^%d * %d" % (len(bin(order & -order)) - 3, order // (order & -order)))

    # --- the 63 twiddles of the first six layers --------------------------
    # Layer s (s = 1..6) uses zetas[2^(s-1) .. 2^s - 1]: 63 constants in all.
    tw = [(s, k, z[k]) for s in range(1, 7) for k in range(1 << (s - 1), 1 << s)]
    assert len(tw) == 63
    P = pow2set(40)
    hits = [(s, k, v, P[v]) for (s, k, v) in tw if v in P]
    print("\nsix word-level layers: %d twiddles; +-2^j (j <= 40) among them: %d  %s"
          % (len(tw), len(hits), hits))
    small = [(s, k, signed(v)) for (s, k, v) in tw if abs(signed(v)) < (1 << 16)]
    print("twiddles with |signed| < 2^16: %d  %s" % (len(small), small[:8]))
    sizes = sorted(abs(signed(v)) for (_, _, v) in tw)
    print("smallest |signed| twiddles: %s" % sizes[:6])
    # Hamming / NAF weight: a shift-and-add twiddle would need few terms.
    def naf_weight(x):
        x = abs(x)
        w = 0
        while x:
            if x & 1:
                w += 1
                x -= 2 - (x & 3)      # +-1 so that the next bit is clear
            x >>= 1
        return w
    nafs = sorted(naf_weight(signed(v)) for (_, _, v) in tw)
    print("NAF weights of the 63 twiddles: min %d, median %d, max %d"
          % (nafs[0], nafs[len(nafs) // 2], nafs[-1]))

    # --- the 64 quartic roots g_n -----------------------------------------
    # After six layers the factor n is X^4 - g_n with g_n = zetas[32 + n//2]
    # for an even n and its opposite for an odd one (kernel header).
    g = []
    for nn in range(64):
        v = z[32 + nn // 2]
        g.append(v if nn % 2 == 0 else (-v) % Q)
    assert len(set(g)) == 64
    assert all(pow(x, 64, Q) == Q - 1 for x in g), "g_n^64 = -1"
    gs = sorted(abs(signed(x)) for x in g)
    print("\n64 quartic roots g_n (g^64 = -1): smallest |signed| %s ..." % gs[:6])
    for bound in (1 << 12, 1 << 14, 1 << 16, 1 << 20):
        print("    |g_n| < 2^%-2d : %d of 64" % (bound.bit_length() - 1,
                                                 sum(1 for x in gs if x < bound)))

    # --- after a global twist to the cyclic ring --------------------------
    # f(X) -> f(w X) with w^256 = -1 sends X^256+1 to X^256-1; the quartic roots
    # become the 64th roots of unity. Are THEY small?
    w = pow(ZETA, 2, Q)          # w^256 = zeta^512 = 1 ... need w^256 = -1:
    w = ZETA                     # zeta^256 = -1, zeta primitive 512th root
    assert pow(w, 256, Q) == Q - 1
    eta = sorted({pow(pow(ZETA, 8, Q), j, Q) for j in range(64)})
    assert len(eta) == 64 and all(pow(x, 64, Q) == 1 for x in eta)
    es = sorted(abs(signed(x)) for x in eta)
    print("after the global chirp: 64th roots of unity, smallest |signed| %s" % es[:6])
    print("    |eta| < 2^14 : %d of 64 (1 and -1 only)" % sum(1 for x in es if x < (1 << 14)))

    # --- square roots do not stay small -----------------------------------
    print("\nsquare roots of small elements (why a twist cannot be pushed up a layer):")
    for v in (1, 2, 3, 4, 5, -1, -2):
        r = pow(v % Q, (Q - 1) // 2, Q)
        if r != 1:
            print("    sqrt(%+d) does not exist in F_q" % v)
            continue
        # Tonelli-Shanks via sympy-free: q-1 = 2^13 * 1023
        s = tonelli(v % Q)
        print("    sqrt(%+d) = +-%d  (|signed| = %d)" % (v, s, abs(signed(s))))


def tonelli(a):
    """A square root of a mod Q (Q prime, a a QR)."""
    qq = Q - 1
    e = 0
    while qq % 2 == 0:
        qq //= 2
        e += 1
    n = 2
    while pow(n, (Q - 1) // 2, Q) != Q - 1:
        n += 1
    x = pow(a, (qq + 1) // 2, Q)
    b = pow(a, qq, Q)
    gg = pow(n, qq, Q)
    r = e
    while True:
        t, m = b, 0
        while t != 1:
            t = t * t % Q
            m += 1
        if m == 0:
            return x
        gs = pow(gg, 1 << (r - m - 1), Q)
        gg = gs * gs % Q
        x = x * gs % Q
        b = b * gg % Q
        r = m


if __name__ == "__main__":
    sys.exit(main())
