#!/usr/bin/env python3
"""Question C and E: what a shared-prefix cache or a batch call saves, and what the transaction
pays on the user's networks once the calldata floor is taken into account.

Measured anchors (src/slhdsa/geas/SLHDSA128s.hex, geas v0.3.3, `evm run`, 32-byte message):
    execution gas = 129,374 + 236 * S     (S = the WOTS+ chain steps; slope exact over 19 vectors)
    precompile gas = 54,676 + 208 * S     (counted from the trace: 1844 F, 231 H, 7 T_len, 1 T_k,
                                           2 H_msg, 1 zero-length call of 160)
so the program's own instructions are 74,698 + 28 * S.

Transaction model, from research/SLH-BRIEF.md (Sepolia and hegota-devnet-0):
    tx = 15,000 + max(16*nonzero + 4*zero + execution, 64 * bytes of calldata)
    input = pk(32) + sig(7,856) + msg(32) = 7,920 bytes; floor = 506,880
"""

import sys
sys.path.insert(0, "/projects/pq-evm-verifiers/research/slh/scheme")
import dist
import grind

GAS_BASE, GAS_STEP = 129374, 236
G_H, G_TLEN = 208, 412
INSTR_PER_CALL = 60          # the brief's measured average of the program's own gas per hash call
NBYTES = 7920
FLOOR = 64 * NBYTES
EXPECTED_ZEROS = NBYTES / 256.0
CALLDATA_STD = int(16 * (NBYTES - EXPECTED_ZEROS) + 4 * EXPECTED_ZEROS)
TX_FIXED = 15000


def tx_gas(exec_gas):
    return TX_FIXED + max(CALLDATA_STD + exec_gas, FLOOR)


LAYER_FIXED = G_TLEN + 9 * G_H + INSTR_PER_CALL * 10      # 2,884: the T_len, the 9 climbs, their glue


def layer_gas(s):
    """What one hypertree layer costs the verifier: the 10 fixed calls plus 236 a chain step
    (236 is measured marginal; the 600 of instructions on the 10 fixed calls is modeled at 60 a call)."""
    return LAYER_FIXED + GAS_STEP * s


def main():
    L, _, _ = dist.layer_dist()
    Lf = {k: float(v) for k, v in L.items()}
    mu = sum(k * v for k, v in Lf.items())
    print("calldata: %d bytes, standard term %d, floor %d; the floor binds below execution %d"
          % (NBYTES, CALLDATA_STD, FLOOR, FLOOR - CALLDATA_STD))
    print("one layer at the natural cost (%.1f steps) is %d gas to the verifier" % (mu, layer_gas(mu)))
    print("one layer ground to min-of-512 (%.1f steps) is %d gas" % (grind.emin(Lf, 512)[0], layer_gas(grind.emin(Lf, 512)[0])))

    # --- E[min over t' of a sum of j layers] ---
    def summin(j, t):
        d = {0: 1.0}
        for _ in range(j):
            d = grind.conv_f(d, Lf)
        return grind.emin(d, t)[0]

    print("\n--- C: a cache (or a batch) that skips the k shared top layers ---")
    print("  the signer fixes the top k subtrees (filter 512^k draws); every signature of the key then")
    print("  carries byte-identical layer-(7-k)..6 pieces, so one verification of them is enough.")
    print("  k  t'   S(remaining)  exec cached   tx          saved exec   saved tx   one-time SSTORE")
    for k in (1, 2, 3, 4):
        for tp in (1, 16, 64):
            s = summin(7 - k, tp)
            # the k top layers are not walked at all: their 10 fixed calls and their chain steps go
            e = GAS_BASE + GAS_STEP * s - k * LAYER_FIXED + 2100 * k + 30 + 6 * ((704 * k + 63) // 32)
            base = GAS_BASE + GAS_STEP * 7 * mu
            print("  %d  %-4d %10.1f  %11d  %9d  %10d  %9d   %6d"
                  % (k, tp, s, e, tx_gas(e), base - e, tx_gas(base) - tx_gas(e), 20000 * k))
        print()

    print("--- E: the transaction for each strategy ---")
    print("  strategy                       exec      tx        tx saved")
    rows = [("baseline (mean signature)", GAS_BASE + GAS_STEP * 7 * mu),
            ("measured vector S=1830", 561254),
            ("ladder k=1, t'=1 (modeled)", GAS_BASE + GAS_STEP * (grind.emin(Lf, 512)[0] + summin(6, 1))),
            ("ladder k=1, t'=1 (MEASURED)", 515234),
            ("ladder k=2, t'=4 (MEASURED)", 529394),
            ("ladder k=3, t'=16 (modeled)", GAS_BASE + GAS_STEP * (3 * grind.emin(Lf, 512)[0] + summin(4, 16))),
            ("ladder k=4, t'=16 (modeled)", GAS_BASE + GAS_STEP * (4 * grind.emin(Lf, 512)[0] + summin(3, 16)))]
    base = GAS_BASE + GAS_STEP * 7 * mu
    for name, e in rows:
        print("  %-30s %7d  %7d  %8d" % (name, e, tx_gas(e), tx_gas(base) - tx_gas(e)))
    print("\n  floor-bound transaction (any execution <= %d): %d" % (FLOOR - CALLDATA_STD, TX_FIXED + FLOOR))


if __name__ == "__main__":
    main()
