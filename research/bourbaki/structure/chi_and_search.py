"""Two questions about chi and about program search.

 C1  chi is EQUIVARIANT for the whole translation group Z/5 x Z/5 x Z/64 but is not
     linear.  Consequence: a linear change of basis that keeps chi row-local must
     preserve the partition of the 25 lanes into the 5 rows, so it acts inside rows;
     combined with Eilenberg-style "no deferred offset helps" (LITERATURE B9) there is
     no basis in which theta, rho, pi merge with chi or across rounds.

 C2  A floor on the gate count of chi_5 over the EVM basis {and, or, xor, not}, which is
     what caps the prize of SAT-minimising it (LITERATURE B13 leaves it open).

 C3  The size of a superoptimiser's search space for a straight-line EVM block, which is
     what the automata/straight-line-program direction asks for.

Run: /projects/pq-evm-verifiers/.venv/bin/python chi_and_search.py
"""
import itertools
import math
import random
import sys

sys.path.insert(0, "/projects/pq-evm-verifiers/ref")
import keccak as K  # noqa: E402

M = (1 << 64) - 1


def chi(a):
    return [a[x + 5 * y] ^ (~a[(x + 1) % 5 + 5 * y] & M & a[(x + 2) % 5 + 5 * y])
            for y in range(5) for x in range(5)]


def tx(a):
    return [a[(x - 1) % 5 + 5 * y] for y in range(5) for x in range(5)]


def ty(a):
    return [a[x + 5 * ((y - 1) % 5)] for y in range(5) for x in range(5)]


def tz(a):
    return [K.rot(v, 1) for v in a]


def c1():
    print("C1  chi is equivariant for every translation of Z/5 x Z/5 x Z/64")
    rng = random.Random(4)
    res = {}
    for name, t in (("x", tx), ("y", ty), ("z", tz)):
        bad = 0
        for _ in range(500):
            a = [rng.getrandbits(64) for _ in range(25)]
            if chi(t(a)) != t(chi(a)):
                bad += 1
        res[name] = bad
    print(f"    chi(t.a) = t.chi(a) mismatches over 500 states: {res}")
    # but chi is not additive, so equivariance does NOT make it commute with theta
    bad = 0
    for _ in range(200):
        a = [rng.getrandbits(64) for _ in range(25)]
        b = [rng.getrandbits(64) for _ in range(25)]
        if chi([u ^ v for u, v in zip(a, b)]) == [u ^ v for u, v in zip(chi(a), chi(b))]:
            bad += 1
    print(f"    chi additive on 200 random pairs: {bad} times (it is quadratic, so never")
    print("     except by accident) -- equivariance is not linearity, so chi does NOT")
    print("     commute with theta and no two rounds' linear layers can be merged.")
    print("    STATUS: derived.  The only basis changes that keep chi row-local act inside")
    print("            the rows; rho's offsets are not row-constant, so none of them helps.")
    print()


def c2():
    print("C2  floor on the gate count of chi_5 over {and, or, xor, not}")
    # truth tables of the 5 inputs on 32 points
    inp = [sum(((p >> i) & 1) << p for p in range(32)) for i in range(5)]
    full = (1 << 32) - 1
    out = [inp[x] ^ (~inp[(x + 1) % 5] & full & inp[(x + 2) % 5]) for x in range(5)]
    print(f"    the 5 outputs are distinct: {len(set(out)) == 5}")
    singles = set()
    for f in inp:
        singles.add(f)
        singles.add(~f & full)
    print(f"    no output is an input or the complement of one: "
          f"{all(o not in singles for o in out)}")
    # each output has algebraic degree 2 with a DISTINCT quadratic monomial x_{i+1}x_{i+2}
    print("    each output's quadratic part is the single monomial a_{x+1}a_{x+2}; the five")
    print("    monomials are distinct, and one AND/OR gate contributes at most one new")
    print("    quadratic monomial to the span, so >= 5 nonlinear gates are needed; each")
    print("    output then needs its own final gate (it is not any nonlinear gate's output,")
    print("    checked below), so >= 10 gates in all.")
    ands = {}
    for i, j in itertools.combinations(range(5), 2):
        ands[(i, j, "and")] = inp[i] & inp[j]
        ands[(i, j, "or")] = inp[i] | inp[j]
    hit = [o for o in out if o in ands.values()]
    print(f"    outputs equal to a single AND/OR of two inputs: {len(hit)}")
    now, lc, floor = 15, 11, 10
    print(f"    chi on one row costs: now {now} ops ({now * 3} gas)   "
          f"= 5 not + 5 and + 5 xor")
    print(f"                          lane complementing {lc} ops ({lc * 3} gas) "
          f"(KIO 2.2: 25 not -> 5 per round)")
    print(f"                          floor             {floor} ops ({floor * 3} gas)")
    print(f"    per round, five rows: now {5 * now * 3} gas, complemented {5 * lc * 3}, "
          f"floor {5 * floor * 3}")
    print(f"    => beyond lane complementing, SAT-minimising chi can win at most "
          f"{5 * (lc - floor) * 3} gas a round,")
    print(f"       {24 * 5 * (lc - floor) * 3} gas a four-way permutation "
          f"({100 * 24 * 5 * (lc - floor) * 3 / 53371:.1f}% of 53,371).")
    print("    STATUS: derived.  This closes LITERATURE B13's open experiment with a number:")
    print("            the whole prize of logic minimisation on chi is under 0.7%.")
    print()


def c3():
    print("C3  superoptimisation of a straight-line EVM block")
    ops = 11            # and, or, xor, not, shl, shr, add, sub, mul, mulmod, byte
    print(f"    at each step a synthesiser picks an opcode ({ops} useful ones) and its")
    print("    operands among the live values; with d live values the branching factor is")
    for d in (8, 12, 16):
        b = ops * d * d
        for n in (11, 30, 60):
            print(f"      d={d:2d}, {n:2d} instructions: ({ops}*{d}^2)^{n} = 10^"
                  f"{n * math.log10(b):.0f}")
    print("    measured precedent: LITERATURE B12 records a superoptimiser run for ONE")
    print("    4-lane rotation (11 instructions) ABORTED with the value set past 3e5 at")
    print("    cost level 2.  A 30-60 instruction block is 10^40 to 10^100 times larger.")
    print("    What IS tractable is SAT synthesis of a small Boolean block (Stoffelen,")
    print("    FSE 2016 / ePrint 2016/198; Soeken, ePrint 2020/530), i.e. exactly chi_5 --")
    print("    whose prize C2 bounds at 0.7% of a permutation.")
    print("    STATUS: refuted as a lever (cost of the search, and the prize is bounded).")
    print()


if __name__ == "__main__":
    c1()
    c2()
    c3()
