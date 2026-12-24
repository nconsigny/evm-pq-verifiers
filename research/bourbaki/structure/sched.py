"""Exact scheduling of ML-DSA's SHAKE256 permutations onto a 4-way EVM Keccak kernel.

Model (HINTED-SPONGE.md section 5, exact variant: every hint is a full 1600-bit state
compared in full against what FIPS 204 computes).

Nodes
  MU   : f(pad_shake(tr || M'))                       -- 1 permutation, no dependency
  SIB  : f(pad_shake(c~))                             -- 1 permutation, no dependency
  P_1..P_n : the absorb chain of c~' = SHAKE256(mu || w1Encode(w1'), lambda/4)
             S_0 = 0, S_i = f(S_{i-1} xor B_i), B_i the i-th 136-byte block.

Dependencies
  Every block B_i needs mu (B_1 carries it) and w1', which needs c, i.e. SIB.
  A NON-hinted P_i therefore needs:  wave > max(wave(MU), wave(SIB))  and  wave > wave(P_{i-1}).
  A HINTED P_i has its input supplied: no dependency at all.  Its check
  (hint == S_{i-1} xor B_i) is a comparison done after every wave, so it never constrains
  the schedule, only requires that P_{i-1} be computed somewhere (it always is).

Cost
  A wave of s independent permutations is run with a four-way calls and b single calls,
  4a + b >= s, cost a*C4 + b*C1.   C4 = 53371, C1 = 22150 (measured, see BOURBAKI-BRIEF).
  A hint is 200 bytes of calldata at GB gas a byte.

Run:  /projects/pq-evm-verifiers/.venv/bin/python sched.py
"""
import itertools
import sys

C4 = 53371          # gas of one four-way Keccak-f[1600] call (4 states)
C1 = 22150          # gas of one single-state permutation
HINT_BYTES = 200
GB = 16             # gas per non-zero calldata byte (EIP-7623 standard cost)


def wave_cost(s):
    """Cheapest way to run s independent permutations in one wave."""
    if s == 0:
        return 0
    best = None
    for a in range(0, (s + 3) // 4 + 1):
        b = max(0, s - 4 * a)
        c = a * C4 + b * C1
        best = c if best is None else min(best, c)
    return best


def search(n, W_max=4, gb=GB, verbose=True):
    """n = length of the absorb chain. Returns the best (cost, schedule)."""
    best = None
    for W in range(1, W_max + 1):
        for wmu in range(W):
            for wsib in range(W):
                wdep = max(wmu, wsib)
                for waves in itertools.product(range(W), repeat=n):
                    hints = []
                    for i in range(1, n + 1):
                        w = waves[i - 1]
                        ok = (w > wdep) and (i == 1 or w > waves[i - 2])
                        if not ok:
                            hints.append(i)
                    sizes = [0] * W
                    sizes[wmu] += 1
                    sizes[wsib] += 1
                    for w in waves:
                        sizes[w] += 1
                    cost = sum(wave_cost(s) for s in sizes) + len(hints) * HINT_BYTES * gb
                    if best is None or cost < best[0]:
                        best = (cost, W, wmu, wsib, tuple(waves), tuple(hints), tuple(sizes))
    return best


def report(name, n, gb=GB):
    base = (n + 2) * C1
    cost, W, wmu, wsib, waves, hints, sizes = search(n, gb=gb)
    print(f"--- {name}: chain of {n}, {n + 2} permutations in all, {gb} gas a calldata byte")
    print(f"    sequential baseline        : {base:,} gas ({n + 2} x {C1})")
    print(f"    best schedule              : {cost:,} gas  (saving {base - cost:,})")
    print(f"    waves                      : {W}, sizes {sizes} -> "
          f"{[wave_cost(s) for s in sizes]}")
    print(f"    MU in wave {wmu}, SIB in wave {wsib}")
    print(f"    P_i -> wave                : {dict(enumerate(waves, 1))}")
    print(f"    hinted inputs              : {hints}  ({len(hints) * HINT_BYTES} bytes, "
          f"{len(hints) * HINT_BYTES * gb:,} gas)")
    # the 3-four-way variant recorded as CLAIMS C4, for comparison
    allfour = 3 * C4
    print(f"    CLAIMS C4 (3 four-way calls, 2 hints): "
          f"{allfour + 2 * HINT_BYTES * gb:,} gas (saving {base - allfour - 2 * HINT_BYTES * gb:,})")
    print()
    return cost, waves, hints


if __name__ == "__main__":
    gb = int(sys.argv[1]) if len(sys.argv) > 1 else GB
    print(f"four-way call {C4:,} gas; single {C1:,}; break-even at "
          f"{C4 / C1:.2f} states, so a wave of 3 or more is worth a four-way call.")
    print(f"wave_cost(s) for s=0..8: {[wave_cost(s) for s in range(9)]}\n")
    report("ML-DSA-44 (mu 64 B + w1 768 B = 832 B -> 7 blocks)", 7, gb)
    report("ML-DSA-65 (mu 64 B + w1 768 B = 832 B -> 7 blocks)", 7, gb)
    report("ML-DSA-87 (mu 64 B + w1 1024 B = 1088 B -> 9 blocks)", 9, gb)
