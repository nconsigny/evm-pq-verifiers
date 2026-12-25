# The verifiers in Yul, to measure what geas gives

For each verifier below and each of its parts, `src/SCHEME/yul/` has a program with the same input, the same output and the same
algorithm as the geas one, compiled by solc 0.8.38 with the best settings found for it. The gas is that of the execution
of a valid signature, by go-ethereum's `evm run`, as in the rest of the repository.

**In short: on most of these programs geas does not save gas by itself.** At commit 9e48b4e, Yul took from 7.1% less to
4.4% more, and less on eight verifiers of nine. Geas is ahead where the program needs something that Yul cannot say (a
computed jump) or where a loop is short, and it is clearly ahead in code size on two programs. The gaps where Yul is ahead
are mostly choices of arrangement that the geas could copy.

**What the Yul taught is now in the geas** (P-521's arrangement, and the savings of [its section](#savings-ported-to-the-geas)):
Yul takes from 4.4% less (SHRINCS, which it unrolls) to 4.4% more (SLHDSA128s2), and is ahead on five verifiers of nine,
by 1.1% at most apart from SHRINCS.

**P521 shows it.** Its arrangement, ported from the Yul into the geas, made the geas 1.0% cheaper than the Yul; with more
values on the stack, which solc's code does not take as well, 2.5% cheaper, both programs having the same algorithm
again ([below](#p-521-the-arrangement-of-the-yul-in-the-geas)). The geas is now 10.1% below what it was.

## Results

The geas as it was at commit 9e48b4e, and as it is now; the Yul as it is now. A negative number means that Yul is cheaper.

| Verifier | geas at 9e48b4e (gas) | geas now | Yul now | Yul against geas now | Code now, geas / Yul (bytes) |
|---|---|---|---|---|---|
| MLDSA44J2 | 387,039 | 384,683 | 381,367 | −0.86% | 24,335 / 23,015 |
| MLDSA65J2 | 493,488 | 490,672 | 491,560 | +0.18% | 24,259 / 23,857 |
| MLDSA87J2 | 711,806 | 707,932 | 705,715 | −0.31% | 21,348 / 20,608 |
| FNDSA512 | 823,936 | 815,239 | 807,000 | −1.01% | 9,099 / 8,995 |
| FNDSA1024 | 1,625,897 | 1,607,220 | 1,589,117 | −1.13% | 10,123 / 10,029 |
| SLHDSA128s2 | 513,090 | 513,107 | 535,689 | **+4.40%** | 16,512 / 9,799 |
| SLHDSA192s | 8,590,252 | 8,349,290 | 8,406,225 | +0.68% | 10,288 / 21,008 |
| SHRINCS | 111,664 | 111,692 | 106,828 | −4.35% | 1,801 / 10,180 |
| P521 | 4,078,958 | 3,668,270 | 3,761,479 | **+2.54%** | 22,862 / 24,119 |

At 9e48b4e the Yul took 808,137 and 1,591,260 for FN-DSA (it has the lifted Keccak1x, which lost its writes of zeros too)
and 3,790,316 for P521 (before the loop that both have now).

Each figure is the mean over the valid vectors of `vectors/`. The ML-DSA programs call their kernels, geas kernels for the
geas program and Yul kernels for the Yul one; the code sizes do not count the kernels.

| Part | geas (gas) | Yul (gas) | Yul against geas | Code, geas / Yul (bytes) |
|---|---|---|---|---|
| MLDSAForward2 | 10,758 | 10,656 | −0.95% | 7,093 / 6,061 |
| MLDSA44Matrix3 | 39,279 | 38,496 | −1.99% | 21,917 / 23,761 |
| MLDSA65Matrix2 | 40,405 | 40,682 | +0.69% | 20,307 / 24,138 |
| MLDSA87Matrix3 | 47,625 | 47,541 | −0.18% | 20,777 / 23,502 |
| KeccakF2 | 20,622 | 20,647 | +0.12% | 22,512 / 22,275 |
| Keccak1x | 43,473 | 44,295 | +1.89% | 4,702 / 4,756 |
| Keccak1y | 42,247 | 43,381 | +2.68% | 5,455 / 5,477 |
| Keccak4y | 93,286 | 94,561 | +1.37% | 4,331 / 4,435 |
| Sha512 | 39,798 | 40,107 | +0.78% | 8,405 / 14,290 |
| FN-DSA-512: hash to a point | 442,459 | 450,353 | +1.78% | |
| FN-DSA-512: decode the signature | 99,466 | 89,878 | −9.64% | |
| FN-DSA-512: the product and the norm | 364,082 | 347,942 | −4.43% | |
| P-521: multiply | 1,758 | 1,770 | +0.7% | |
| P-521: double | 5,367 | 5,439 | +1.3% | |
| P-521: add an affine point | 7,366 | 7,585 | +3.0% | |
| P-521: add two points | 9,023 | 9,242 | +2.4% | |

Each figure is a run of the part alone, over random inputs (the vectors, for FN-DSA). A run of Keccak1x, 1y or 4y does one
to three permutations. A run of a P-521 routine includes about 1,250 gas that copy its input.

"Now" has the corrections that the audit of 2026-12-23 made to SHRINCS and SLHDSA192s, 11 gas each, and the refusals of
2026-12-24, in both languages: what is not a signature makes the call revert, with the word 0, where it was returned.
That is 17 gas on a valid signature, 13 for the J programs and none for P521 in geas, and 0 to 19 in Yul. The figures of
the sections below are of before that change.

## How to read the gaps

Part of each gap is the language and part is the arrangement of the program. The Yul was written second, with the geas to
learn from, so the table alone flatters Yul.

- **SLHDSA128s2 (+4.4%): the language.** A chain of a one-time key takes 0 to 15 steps. The geas jumps into the middle of
  a written-out ladder of 15; Yul has no computed jump, so each step tests whether it is one of those to do. That is about
  90 gas for each of the 245 chains. Leaving out the calls of SHA-256, the Yul spends 32% more (92,366 against 69,740 on
  the signature that `tools/yul.py profile` runs).
- **SHRINCS (−4.4%): the arrangement.** The Yul is unrolled and the geas has loops. With the geas's loops, the Yul takes
  3.1% more than the geas on stateless signatures (426,793 against 413,903) and 3.5% more on stateful ones (80,197 against
  77,448): `research/yul/shrincs_loops.py`. Unrolling takes the Yul from 3,153 bytes of code to 10,169.
- **ML-DSA (−0.9% to +0.2%): about even.** At 9e48b4e it was −0.4% to −1.5%; the geas now has the three savings below.
- **FN-DSA (−1.0% and −1.1%): the order of the instructions.** At 9e48b4e it was −2%; with the two savings below in the
  geas, Yul is still 1% cheaper, by an order of the instructions that an automatic search found.
- **SLHDSA192s (+0.7%): the arrangement of SHA-512.** At 9e48b4e the Yul was 2.1% cheaper; with the rounds of the Yul,
  the geas takes 8,349,262, with half the code.
- **P521 (−7.1% at 9e48b4e): the arrangement.** The Yul left elements on the stack between two products where the geas
  wrote them to memory and read them back: 25,600 MLOAD and 11,100 MSTORE fewer in a verification. Ported to the geas,
  that arrangement put the geas ahead (next section).
- **The kernels and the permutations (−2.0% to +2.7%): the scheduler.** Their Yul has the operations of the geas in the
  geas's order (see Method), so the gap is only how solc places values on the stack. The order, which is most of the
  work, came from the geas.

## P-521: the arrangement of the Yul in the geas

The routines of `src/p521/geas/lib/P521Field.eas` are now written by `tools/p521_gen.py`, from a description of each routine: which
elements stay on the stack between two products, in what order the products come. The arrangement is the Yul's, and
the script places the instructions itself. A product reads its operands with DUP in columns 0 to 3, as before. In column 4,
which reads each operand for the last time, a SWAP brings each operand's partner under it and the MUL takes both. So no
operand is left to POP. The limbs that the last carry changes go below the operands as they are computed. That is the
shape of solc's code for one product, and the script's Multiply takes 12 gas less than solc's. Every value is the one the
earlier geas and the Yul compute: the same products of the same limbs, added in another order.

Measured on the vectors, step by step:

| Change | geas (gas) | Yul (gas) | Yul against geas |
|---|---|---|---|
| At 9e48b4e | 4,078,958 | 3,790,316 | −7.08% |
| The routines with the Yul's arrangement (the geas still calls Double, which solc places in the loop) | 3,751,332 | 3,790,316 | +1.04% |
| R and H on the stack from where they are computed to the end of the addition, not written and read back | 3,730,488 | | |
| Double in the loop; no test of INF once the sum is a point; the counter | 3,701,335 | | |
| The two digits of a bit in one word | 3,688,829 | | |
| X loaded once for m and n; AddFull writes U1 and S1 in the places of X and Y, so AddMixed copies only Z | 3,679,135 | | |
| X Y^2 on the stack until X' and Y' | 3,668,270 | | |
| The same loop, the same copies, and R and H in variables, in the Yul | 3,668,270 | 3,761,479 | +2.54% |

The changes of the loop and of the copies have nothing to do with the language. The Yul has them too, so both programs
have the same algorithm again. The difference that is left is the stack:

- **The same arrangement, product by product, is about even.** Multiply 1,758 against 1,770. The geas's routines were at
  first 1% cheaper than solc's.
- **More values on the stack help the geas more.** R and H kept to the end of the addition save the geas 126 gas an
  addition, and solc 63. X Y^2 kept to the end of the doubling saves the geas 21 gas a doubling and costs solc 45, at
  its best settings: that one is in the geas and not in the Yul. In geas the extra values cost only the DUPs and SWAPs
  that are written. In Yul they change how solc places everything else.

`python3 tools/p521_gen.py --gas` prints the gas of each routine as the script counts it. `units/test_yul_p521_field.py`
compares the routines with the Yul's, limb for limb. There are two exceptions. Where AddFull adds a point and itself, it
doubles (U1, S1, Z Z2), which is the same point, so the affine point is compared. Where a sum is the point at infinity,
X, Y and Z are anything.

### What geas gives besides gas

- Smaller code on two programs: SHRINCS is 5.8 times smaller (1.8 times with the same loops), SLHDSA192s 2 times. For
  SLHDSA128s2 it is the Yul that is smaller.
- What is written is what runs. The gas of a Yul program depends on settings that have no stable best choice (below).

## Savings ported to the geas

Found while writing the Yul, and in `src/` since 2026-12-23. Each is written with its stack comments, as the rest of the
repository is, and tested as below. Gas is the mean of the valid vectors, before and after.

| Change | Program | Before | After | Saves |
|---|---|---|---|---|
| Keccak1x without its two writes of zeros | MLDSA44X, 65X, 87X | | | 641, 643, 775 |
| The same; and FN-DSA's transforms: a half block ends where `a & hb` is not zero, not where `a & (hb - 1)` is zero, and a constant is subtracted by adding its opposite | FNDSA512 | 823,936 | 815,222 | 8,714 |
| | FNDSA1024 | 1,625,897 | 1,607,203 | 18,694 |
| z written at `msize`; one shift for the checks of the junctions; the lanes of w1 turned four a turn | MLDSA44J2 | 387,039 | 384,670 | 2,369 |
| | MLDSA65J2 | 493,488 | 490,659 | 2,829 |
| | MLDSA87J2 | 711,806 | 707,919 | 3,887 |
| SHA-512: h is where T1 is added up, and Maj is b ^ ((a ^ b) & (b ^ c)) with b ^ c from the round before | SLHDSA192s | 8,590,252 | 8,349,262 | 240,990 |

How each is made:

- **Keccak1x.** The helper that the routine is ported from zeroed two ranges of its working memory, the state being at
  0; here the writes were at the addresses 88 and 504 wherever the state is. What they made zero there and was read
  is the 24 bytes above a lane, which the routine's contract already makes zero: with random bytes in the places of the
  lanes of those ranges the permutation is the same, with random bytes in all of them it is not, the state being at 0
  or at 0x60 (`research/yul/keccak1x_zeros.py`). So they are gone from every program; `units/test_keccak1x.py` runs
  2,000 states with any bytes in the 64 bytes above the state. 67 gas a permutation.
- **FN-DSA.** A block starts at a multiple of 2 hb (PA is a multiple of 8 N), so within its first half `a & hb` is zero
  exactly where `a & (hb - 1)` is not. `push X; swap1; sub` is `push 2^256 - X; add`: 3 gas less, and 31 bytes more,
  which makes the codes 365 bytes longer.
- **ML-DSA J2, z at `msize`.** The decoder of z is shared by every family, and the others have their polynomials of z
  apart (the ported kernels: PLACE 4096). So the J programs place a second decoder, `%ZDecodeAtSizeRoutine` of
  `src/mldsa/geas/lib/MLDSAKCore.eas`, which writes each word at `msize`, and their plan makes memory end at ZS before it and
  refuses the signature if it does not (18 gas): nothing before the decoder depends on the input, and the message is
  hashed after it, so this holds for every input or for none. The other two are in the J files alone.
- **SHA-512.** The places of the variables then turn with a period of 7 rounds: `tools/sha512_gen.py` writes the seven
  round macros and the part of the routine that runs them, each value of the 80 rounds with a name of its own.

Tested: every vector of the 24 verifiers whose code changed; NIST's ACVP cases for ML-DSA through four paths (180 of
180) and for SLH-DSA-192s; `units/test_mldsa_j.py`, `test_mldsa_x.py`, `test_fndsa.py`, `test_sha512.py`,
`test_keccak1x.py`; and against the Yul, `units/fuzz_yul_mldsa.py` (with SampleInBall's second block forced),
`fuzz_yul_fndsa.py`, `test_yul_fndsa_stages.py`, `fuzz_yul_slh.py` and `test_yul_env.py`, with no difference.

Not tried in geas, so these are estimates:

- SHRINCS on the layout of SLHDSA128s2: about 37,000 gas on a stateless signature.
- FN-DSA's decoding in the order of the Yul; the ML-DSA-44 kernels as solc schedules them, about 3,600 gas a signature.

## Method

- **The kernels and the permutations are lifted.** `tools/yul_lift.py` runs the geas bytecode on symbols and writes the
  same operations in the same order as Yul expressions. The files say so at the top; do not edit them.
- **The verifiers are written by hand**, with the algorithm and the layout of the geas as the starting point, then arranged
  for solc.
- **`verbatim` is refused.** It lets assembly through, and would measure geas against itself. With it, SLHDSA128s2 would
  take 514,101 gas, level with the geas.
- **solc is given every chance**: `tools/yul.py tune` compiles a program under many settings, and the best is written in
  its first line, `//@solc`.

### What solc needs

- The runtime code must be a nested object whose name ends by `_deployed`. solc takes any other for creation code and
  writes long constants the short way, not the cheap way: MLDSAForward2 then costs twice the gas.
- Its default sequence for the optimizer often fails on programs of this size (stack too deep, or out of memory), or gives
  dearer code. Short sequences do better: see the `//@solc` lines.
- Arguments are evaluated from right to left. `and(eq(returndatasize(), 32), staticcall(..))` reads the size after the
  call; the other order reads it before, and is a bug.
- A small change to a source can change which settings are best, so run `tune` again after an edit.

## Checks

The answers of the geas and the Yul were equal on every input tried:

- every vector of the nine programs, and 200 random inputs for each kernel and permutation (`tools/yul.py test`);
- inputs made by changing valid ones, new signatures under new keys, short and random inputs (`units/fuzz_yul_*.py`);
- the ends of the ranges of the kernels' lanes, the stages of FN-DSA, the routines of P-521, and the permutations at other
  places in memory (`units/test_yul_*.py`);
- the hash-based programs with no precompile at its address, and with too little gas (`units/test_yul_env.py`).

The last test found two faults, which the Yul had taken from the geas before it was corrected. SLHDSA192s accepted a forged
signature where there is no SHA-256 at address 2, and SHRINCS could answer 0 for a valid signature when the gas ran out in
the hash of the message. Both are fixed in the Yul.

These programs are a measure and have had no review of their own: tests are all that stands behind them. In ML-DSA, the case
where SampleInBall needs a second block was reached only in a build that forces it, not with blocks of the real size.

## What has no Yul

The ML-DSA families other than J2 (the standard key, X, K, H, C, P, Expand, Register), SLHDSA128s and P521H. SLHDSA128s2I
is SLHDSA128s2 with another constant.

## Running

    python3 tools/yul.py build [Name ...]     # needs solc 0.8.38 (SOLC=path/to/solc), and geas and evm as tools/pq.py
    python3 tools/yul.py check                # the codes are those of the sources
    python3 tools/yul.py test [Name ...]      # answers, and gas against the geas
    python3 tools/yul.py profile Name         # where the gas goes, by instruction, in both
    python3 tools/yul.py tune Name            # tries the settings of solc
    python3 tools/yul_lift.py --check         # the lifted files are those of the geas codes

`src/SCHEME/yul/Name.yul` is the equivalent of `src/SCHEME/geas/Name.eas`, and `units/yul/Name.yul` of `units/Name.eas`.
`src/SCHEME/yul/lib/` is what several include, by the line `//@include SCHEME/yul/lib/File.yul`; `python3 tools/yul.py
source Name` prints a source that solc takes as it is.
