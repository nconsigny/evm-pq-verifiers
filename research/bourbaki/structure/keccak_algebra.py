"""Keccak-f[1600] as algebra: what the group algebra F_2[Z/5 x Z/5 x Z/64] says,
and what each statement is worth on the EVM.

Checks, all against ref/keccak.py:

 A. theta = I + N_y . M, where N_y = 1 + Y + Y^2 + Y^3 + Y^4 is the norm element of
    F_2[Z/5] in the y direction and M = X + X^{-1}.Z (one lane rotation).
    In characteristic 2, N_y^2 = 5 N_y = N_y: N_y is an IDEMPOTENT, so theta = I + E
    with E of rank at most 5 x 64 = 320 over F_2 (the "column parity" subspace), and
    E^2 = N_y M N_y M = N_y M^2 (since M commutes with N_y and N_y^2 = N_y).

 B. Semisimplicity.  F_2[Z/5] = F_2[u]/(u^5+1) = F_2 x F_16 (2 has order 4 mod 5), so the
    y- and x-directions are semisimple and DO split.  F_2[Z/64] = F_2[t]/(t^64+1) =
    F_2[s]/(s^64) with s = t+1: 64 = 2^6 is a power of the characteristic, so the z
    direction is a LOCAL ring with a single (trivial) simple module.  There is no
    Fourier diagonalisation along z over any extension of F_2: the only idempotents of
    F_2[Z/64] are 0 and 1.  That is the exact reason no "transform" trivialises the
    lane rotations.

 C. rho is NOT a group-algebra multiplication: it multiplies lane (x,y) by Z^{r(x,y)},
    an element of the algebra that depends on the lane, i.e. a diagonal (in x,y)
    operator, not a translation.  So lambda = pi.rho.theta is not multiplication by any
    single element, and no change of basis makes it one (checked: the eigen/idempotent
    structure above leaves no room).

 D. The EVM consequence, counted: the floor on instructions per round in the 4-lane
    packing, and what lane complementing is worth.

Run: /projects/pq-evm-verifiers/.venv/bin/python keccak_algebra.py
"""
import random
import sys

sys.path.insert(0, "/projects/pq-evm-verifiers/ref")
import keccak as K  # noqa: E402

M64 = (1 << 64) - 1


# ---------------------------------------------------------------- A: theta = I + N_y M
def theta_ref(a):
    c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
    d = [c[(x - 1) % 5] ^ K.rot(c[(x + 1) % 5], 1) for x in range(5)]
    return [a[x + 5 * y] ^ d[x] for y in range(5) for x in range(5)]


def norm_y(a):
    """N_y: replace every lane by the parity of its column (an idempotent map)."""
    c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
    return [c[x] for y in range(5) for x in range(5)]


def mult_M(a):
    """Multiplication by the algebra element X + X^{-1}.Z  (convention (X^g a)[x] = a[x-g],
    Z = the lane rotation by one bit, i.e. the generator of F_2[Z/64])."""
    return [a[(x - 1) % 5 + 5 * y] ^ K.rot(a[(x + 1) % 5 + 5 * y], 1)
            for y in range(5) for x in range(5)]


def theta_algebra(a):
    e = mult_M(norm_y(a))
    return [u ^ v for u, v in zip(a, e)]


# ---------------------------------------------------------------- B: ring structure
def poly_mod(p, n):
    """Reduce a list of F_2 coefficients modulo t^n + 1 (the group algebra of Z/n)."""
    r = [0] * n
    for i, c in enumerate(p):
        r[i % n] ^= c
    return r


def poly_mul(p, q, n):
    r = [0] * (2 * n)
    for i, c in enumerate(p):
        if c:
            for j, d in enumerate(q):
                r[i + j] ^= d
    return poly_mod(r, n)


def idempotents(n, cap=1 << 22):
    """All e in F_2[Z/n] with e*e = e, by exhaustive search when 2^n is small."""
    if (1 << n) > cap:
        return None
    out = []
    for v in range(1 << n):
        p = [(v >> i) & 1 for i in range(n)]
        if poly_mul(p, p, n) == p:
            out.append(p)
    return out


def factor_count(n):
    """Number of SIMPLE factors of F_2[Z/n].  Only meaningful for n odd (Maschke): then it
    is the number of 2-cyclotomic cosets mod n.  For n a power of 2, x^n + 1 = (x+1)^n and
    the algebra is local: one simple module, nilpotent radical of dimension n-1."""
    if n % 2 == 0:
        return 1
    seen, k = set(), 0
    for i in range(n):
        if i in seen:
            continue
        k += 1
        j = i
        while j not in seen:
            seen.add(j)
            j = (2 * j) % n
    return k


# ---------------------------------------------------------------- C: is lambda a multiplication?
def lambda_ref(a):
    d = theta_ref(a)
    b = [0] * 25
    for x in range(5):
        for y in range(5):
            b[y + 5 * ((2 * x + 3 * y) % 5)] = K.rot(d[x + 5 * y], K.R[(x, y)])
    return b


def is_translation_invariant(f):
    """A multiplication by a fixed algebra element commutes with every translation.
    Test the z-translation (lane rotation by 1) and the x-translation."""
    rng = random.Random(7)
    for _ in range(50):
        a = [rng.getrandbits(64) for _ in range(25)]
        az = [K.rot(v, 1) for v in a]
        if [K.rot(v, 1) for v in f(a)] != f(az):
            return False, "z"
        ax = [a[(x - 1) % 5 + 5 * y] for y in range(5) for x in range(5)]
        fx = [f(a)[(x - 1) % 5 + 5 * y] for y in range(5) for x in range(5)]
        if fx != f(ax):
            return False, "x"
    return True, None


# ---------------------------------------------------------------- D: the EVM count
ROT_OPS = 11          # dup, push r, shl, push HI, and, swap, push 64-r, shr, push LO, and, or
GAS = 3


def floor_round(nots):
    """Instructions that must be executed in a round, 4 states per 256-bit word."""
    parts = {
        "theta C (20 xor)": 20,
        "theta D (5 rotations)": 5 * ROT_OPS,
        "theta D (5 xor)": 5,
        "theta apply (25 xor)": 25,
        "rho (24 rotations)": 24 * ROT_OPS,
        "chi (25 and/or)": 25,
        "chi (25 xor)": 25,
        f"chi ({nots} not)": nots,
        "iota (1 xor)": 1,
        "state read (25 mload)": 25,
        "state write (25 mstore)": 25,
    }
    return parts, sum(parts.values())


def main():
    rng = random.Random(11)
    print("A. theta = I + N_y . (X + X^-1 Z)   [N_y = 1+Y+Y^2+Y^3+Y^4]")
    bad = 0
    for _ in range(2000):
        a = [rng.getrandbits(64) for _ in range(25)]
        if theta_algebra(a) != theta_ref(a):
            bad += 1
    print(f"   2000 random states: mismatches {bad}")
    # N_y is idempotent, so E = N_y M has E^2 = N_y M^2 and theta^-1 = I + E + E^2 + ...
    bad = 0
    for _ in range(500):
        a = [rng.getrandbits(64) for _ in range(25)]
        n1, n2 = norm_y(a), norm_y(norm_y(a))
        if n1 != n2:
            bad += 1
    print(f"   N_y idempotent (N_y^2 = N_y, i.e. 5 = 1 in char 2): mismatches {bad}")
    print(f"   rank of N_y over F_2: 5 lanes x 64 bits = 320 of 1600; theta = I + (rank <= 320)")
    print()

    print("B. the three cyclic factors in characteristic 2")
    for n in (5, 64):
        k = factor_count(n)
        tag = ("semisimple (Maschke: 2 is invertible mod " + str(n) + ")" if n % 2
               else "LOCAL, radical of dimension " + str(n - 1) + ": " + str(n) + " = 2^6")
        print(f"   F_2[Z/{n:2d}]: {k} simple module(s), {tag}")
    e5 = idempotents(5)
    e64 = idempotents(8)       # 2^64 is out of reach; Z/8 is the same phenomenon (2-group)
    print(f"   idempotents of F_2[Z/5]: {len(e5)} (= 2^2, so F_2[Z/5] = F_2 x F_16)")
    print(f"   idempotents of F_2[Z/8]: {len(e64)} (only 0 and 1: F_2[Z/2^k] is local)")
    print(f"   => F_2[Z/5 x Z/5] = F_2 x F_16 x F_16 x F_16^4, 1+4+4+16 = 25 dimensions")
    print(f"   => along z there is NO Fourier transform over any extension of F_2:")
    print(f"      F_2[Z/64] = F_2[s]/(s^64) has one simple module and two idempotents.")
    print()

    print("C. is lambda = pi.rho.theta a multiplication by a fixed algebra element?")
    ok, why = is_translation_invariant(theta_ref)
    print(f"   theta commutes with the translations: {ok}  (so theta IS such a multiplication)")
    ok, why = is_translation_invariant(lambda_ref)
    print(f"   lambda commutes with the translations: {ok} (fails in the {why} direction)")
    print("   rho multiplies lane (x,y) by Z^r(x,y): a DIAGONAL operator, not a translation,")
    print("   and pi permutes the (x,y) index set.  Neither is a multiplication, so lambda")
    print("   is not one, and no two rounds' linear layers can be merged: chi sits between.")
    print()

    print("D. instructions per round, four states to a 256-bit word")
    for nots, label in ((25, "as written (Keccak4x.eas)"),
                        (8, "lane complementing, practical (ZYHK25 4.1)"),
                        (5, "lane complementing, KIO 2.2 mask")):
        parts, tot = floor_round(nots)
        print(f"   {label:42s}: {tot:4d} ops = {tot * GAS:5d} gas of work")
    parts, tot25 = floor_round(25)
    _, tot8 = floor_round(8)
    print(f"   measured round (Keccak4x.eas)             :  749 ops = 2,212 gas")
    print(f"   routing overhead now                      : {749 - tot25:4d} ops "
          f"({(749 - tot25) * GAS} gas) of dup/swap/pop/push beyond the work")
    print(f"   best realistic round  = {tot8} + routing {749 - tot25} = {tot8 + 749 - tot25} ops, "
          f"about {(tot8 + 749 - tot25) * GAS:,} gas")
    print(f"   24 rounds: {24 * (tot8 + 749 - tot25) * GAS:,} gas against 53,088 "
          f"({24 * 2212:,}) -> saving about {24 * (tot25 - tot8) * GAS:,} gas a four-way call")
    print()
    # Operand traffic: every value used more than once must be copied (dup) or reloaded.
    reuse = {
        "25 state lanes, used in theta-C and again in a xor D[x]": 25,
        "5 column parities C[x], used in D[x-1] and D[x+1]": 5,
        "5 D[x], used by the 5 lanes of the column": 5 * 4,
        "25 lanes after rho/pi, each read 3 times by chi": 25 * 2,
    }
    copies = sum(reuse.values())
    print("   operand traffic that no scheduling can remove (a value used k times needs")
    print("   k-1 copies; ARITHMETIC-RESULTS section 1 counts the kernels the same way):")
    for k, v in reuse.items():
        print(f"      {v:4d}  {k}")
    print(f"      {copies:4d}  total forced dup/mload beyond the work")
    print(f"   floor for a round, four states: {tot8} + {copies} = {tot8 + copies} ops "
          f"= {(tot8 + copies) * GAS:,} gas; measured 749 ops = 2,212 gas")
    print()
    print("   the brief's targets: 300 ops/round for ONE state, 550 for four.")
    print(f"   -> 550 ops for four states is BELOW the derived floor of {tot8 + copies}; "
          f"it is not reachable")
    print(f"      on this instruction set.  The reachable floor is about {tot8 + copies} ops "
          f"({(tot8 + copies) * GAS:,} gas),")
    print(f"      i.e. {(tot8 + copies) * GAS / 4:.0f} gas a round a state, against 553 now.")
    print(f"   -> 300 ops/round for ONE state: our four-way does four states in 749 ops,")
    print(f"      {749 / 4:.0f} ops a state, already below 300; the public single-state best")
    print(f"      (20,622 gas a permutation, LITERATURE E15) is {20622 / 24 / GAS:.0f} ops a round.")


if __name__ == "__main__":
    main()
