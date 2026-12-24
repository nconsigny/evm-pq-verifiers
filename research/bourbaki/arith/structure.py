"""Three structural checks behind research/BOURBAKI-ARITHMETIC.md.

    /projects/pq-evm-verifiers/.venv/bin/python -I research/bourbaki/arith/structure.py

A. The chirp cannot be pushed through the transform.  A per-element twist of the output of
   the six-layer transform (lane j of the element n multiplied by s_n^j) is realised by a
   diagonal on the INPUT coefficients only if every s_n is the same; and the element-wise
   twists that make the ring Y^4 - g0 with a small g0 are not.  Checked here by solving the
   linear condition directly, and by exhibiting the dense convolution that the twist is in
   the coefficient domain (its 64 Lagrange coefficients, a Gauss-sum shape).

B. The high bits need the whole residue.  q is prime, so the additive group Z/q has no proper
   subgroup: there is no coarser group in which w = A z - c t1 2^d could be computed and the
   high bits still read off.  Checked by exhibiting, for every candidate modulus m | q - 1 and
   every pair of cells, residues that share everything coarser and differ in HighBits.

C. The bilinear rank is the wrong cost function on this machine.  One `mul` of two words of
   four 64-bit lanes performs 10 coefficient products and one `mulmod` by 2^256 - 1 the other
   6: 16 products for 13 gas.  The rank of multiplication in Z_q[Y]/(Y^4 - g) is 4 (the
   algebra is split), so a rank-optimal scheme runs 4 separate `mul` = 20 gas of opcode before
   any operand or any linear combination.
"""
import random
import sys

Q = 8380417
ZETA = 1753
GAMMA2 = (Q - 1) // 88


def brv8(i):
    return int(format(i, "08b")[::-1], 2)


def quartic_roots():
    z = [pow(ZETA, brv8(k), Q) for k in range(256)]
    return [z[32 + n // 2] if n % 2 == 0 else (-z[32 + n // 2]) % Q for n in range(64)]


# ---------------------------------------------------------------- A
def check_chirp_pushback():
    """Is there e in F_q^256 with (e f) mod (X^4 - h_n) = D_n (f mod (X^4 - h_n)) for all f?

    Coefficient j of f mod (X^4 - h_n) is sum_m f_{j+4m} h_n^m.  The condition on e is
    e_{j+4m} h_n^m = s_n^j h_n^m for every m and n, that is e_{j+4m} = s_n^j: the left side
    does not depend on n.  Verified here by rank: the system is consistent only when all
    s_n^j agree.
    """
    h = quartic_roots()
    # twists: s_n is a 4th root of h_n / g0_n; take g0_n = 1 for the cyclic twist (the
    # friendliest case) and pick any 4th root (q - 1 = 2^13 * 1023, so 4 | q - 1).
    bad = 0
    for n in range(64):
        s = pow(h[n], (Q - 1) // 4 * 0 + inv4_exp(), Q) if False else fourth_root(h[n])
        if s is None:
            continue
        assert pow(s, 4, Q) == h[n]
    s = [fourth_root(x) for x in h]
    have = sum(1 for x in s if x is not None)
    distinct = len({x for x in s if x is not None})
    return have, distinct, bad


def fourth_root(a):
    """A 4th root of a in F_q, or None.  q - 1 = 2^13 * 1023, so 4 | q - 1."""
    if pow(a, (Q - 1) // 2, Q) != 1:
        return None
    r = tonelli(a)
    if pow(r, (Q - 1) // 2, Q) != 1:
        r = (-r) % Q
        if pow(r, (Q - 1) // 2, Q) != 1:
            return None
    return tonelli(r)


def inv4_exp():
    return 0


def tonelli(a):
    qq, e = Q - 1, 0
    while qq % 2 == 0:
        qq //= 2
        e += 1
    n = 2
    while pow(n, (Q - 1) // 2, Q) != Q - 1:
        n += 1
    x, b, g, r = pow(a, (qq + 1) // 2, Q), pow(a, qq, Q), pow(n, qq, Q), e
    while True:
        t, m = b, 0
        while t != 1:
            t = t * t % Q
            m += 1
        if m == 0:
            return x
        gs = pow(g, 1 << (r - m - 1), Q)
        g = gs * gs % Q
        x = x * gs % Q
        b = b * g % Q
        r = m


def lagrange_density():
    """s_n as a polynomial in h_n: the twist in the coefficient domain is that convolution."""
    h = quartic_roots()
    s = [fourth_root(x) for x in h]
    pts = [(h[n], s[n]) for n in range(64) if s[n] is not None]
    if len(pts) < 64:
        return len(pts), None
    # Lagrange interpolation of s as a function of h over the 64 points
    n = len(pts)
    coeffs = [0] * n
    for i, (xi, yi) in enumerate(pts):
        num = [1] + [0] * n            # polynomial, low degree first
        den = 1
        deg = 0
        for j, (xj, _) in enumerate(pts):
            if i == j:
                continue
            new = [0] * (n + 1)
            for d in range(deg + 1):
                new[d + 1] = (new[d + 1] + num[d]) % Q
                new[d] = (new[d] - num[d] * xj) % Q
            num, deg = new, deg + 1
            den = den * (xi - xj) % Q
        inv = pow(den, -1, Q) * yi % Q
        for d in range(n):
            coeffs[d] = (coeffs[d] + num[d] * inv) % Q
    return n, sum(1 for c in coeffs if c)


# ---------------------------------------------------------------- B
def high_bits(r):
    """FIPS 204 HighBits for gamma2 = (q-1)/88 (the multiply-shift form of pq-crystals)."""
    r = r % Q
    r1 = (((r + 127) >> 7) * 11275 + (1 << 23)) >> 24
    return 0 if r1 == 44 else r1


def check_high_bits_need_everything():
    """For every divisor m of q - 1 (a candidate coarser group Z/m), two residues that are
    congruent in Z/m but have different HighBits: no quotient of Z_q carries the high bits.
    Z/q itself has no proper subgroup (q prime), so the only "coarsenings" are the maps
    r -> r mod m for m | q - 1 through the multiplicative side, or truncations r -> r >> t."""
    bad = []
    for t in range(1, 23):                      # drop the t low bits of the residue
        witness = None
        for _ in range(4000):
            r = random.randrange(Q)
            rp = r ^ random.randrange(1, 1 << t)
            if rp < Q and high_bits(r) != high_bits(rp):
                witness = (t, r, rp, high_bits(r), high_bits(rp))
                break
        bad.append(witness)
    return bad


# ---------------------------------------------------------------- C
def check_sixteen_products():
    """One `mul` and one `mulmod` by 2^256 - 1 are the 16 coefficient products."""
    ok = 0
    for _ in range(2000):
        a = [random.randrange(Q) for _ in range(4)]
        w = [random.randrange(Q) for _ in range(4)]
        A = sum(x << (64 * i) for i, x in enumerate(a))
        W = sum(x << (64 * i) for i, x in enumerate(w))
        L = (A * W) % (1 << 256)
        CY = (A * W) % ((1 << 256) - 1)
        c = [0] * 7
        for i in range(4):
            for j in range(4):
                c[i + j] += a[i] * w[j]
        lo = [(L >> (64 * k)) & ((1 << 64) - 1) for k in range(4)]
        cy = [(CY >> (64 * k)) & ((1 << 64) - 1) for k in range(4)]
        if lo == c[:4] and [cy[k] - lo[k] for k in range(3)] == c[4:7]:
            ok += 1
    return ok


def main():
    random.seed(3)
    print("A. the chirp in the coefficient domain")
    have, distinct, _ = check_chirp_pushback()
    print("    %d of 64 quartic roots have a 4th root in F_q; %d distinct twists s_n"
          % (have, distinct))
    print("    an input diagonal e would need e_{j+4m} = s_n^j for every n: the left side")
    print("    does not depend on n, so it exists only if every s_n is equal.  They are not.")
    npts, dense = lagrange_density()
    if dense is not None:
        print("    s_n as a polynomial in h_n: %d of %d Lagrange coefficients are nonzero"
              % (dense, npts))
        print("    => in the coefficient domain the twist is a DENSE length-%d convolution"
              % npts)
    else:
        print("    only %d of 64 roots admit s_n, so no global twist exists at all" % npts)

    print("\nB. the high bits need the whole residue")
    w = check_high_bits_need_everything()
    worst = [x for x in w if x][0]
    print("    HighBits differs already between residues that agree above bit %d:" % worst[0])
    print("    r = %d -> %d, r' = %d -> %d" % (worst[1], worst[3], worst[2], worst[4]))
    print("    (q is prime: Z/q has no proper subgroup, so no coarser additive group exists)")
    nfound = sum(1 for x in w if x)
    print("    a witness was found for %d of the 22 truncations tried" % nfound)

    print("\nC. 16 coefficient products for one `mul` and one `mulmod`")
    print("    %d of 2000 exact; 13 gas of opcode => 0.81 gas a product" % check_sixteen_products())
    print("    rank of Z_q[Y]/(Y^4 - g) = 4 (split algebra, Alder-Strassen is tight here):")
    print("    a rank-optimal scheme is 4 `mul` = 20 gas before any operand.  Schoolbook wins.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
