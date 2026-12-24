# Brief: the mathematics of the Bourbaki members, searched for an exact trick

Written by the main session, 2026-12-20, for the researchers of this campaign. The user's words: "keep exploring
with our researcher and look into all the Nicolas Bourbaki members' work to try to find crazy trick but we want
to stay in FIPS".

## The objective and the contract

Lower the gas of verifying a standard ML-DSA signature (FIPS 204, pure mode, empty context) on the EVM, and
stay exact:

- the verifier must accept exactly what FIPS 204 Verify accepts: no computational assumption beyond the
  standard's, no probabilistic check, no approximate answer;
- keys and signatures are the standard's bytes. What may be precomputed is anything that is a function of the
  public key alone (the caller, or a registration contract, supplies it: today ExpandA(rho) transformed, t1 2^13
  transformed, tr), in any layout or representation, as long as its size is counted (64 gas per byte of calldata
  on the target networks, about 1,543 gas per byte of code once);
- extra inputs computed from (key, message, signature) are allowed only if the verifier's answer stays
  unconditionally sound (every equality checked in full), and must be flagged as changing the interface.

## The machine

The EVM: 256-bit words. add, sub, and, or, xor, not, shl, shr, lt, gt, eq, byte: 3 gas. mul, div, mod: 5.
addmod, mulmod (512-bit intermediate, any modulus below 2^256): 8. Every operand brought to the top of the
stack costs 3 (push, dup, mload or calldataload after its pushed offset). mstore 3. KECCAK256 30 + 6 a word.
STATICCALL 100 (2,600 the first time for an account). No rotate, no carry-less product, no vector instruction,
no instruction for the Keccak permutation. Code of a program at most 24,576 bytes on mainnet.

## Where the gas is now (ML-DSA-44, program MLDSA44K2, 481,499 gas; q = 8380417 = 2^23 - 2^13 + 1)

| part | gas | what it is |
|---|---|---|
| SHAKE256: 9 permutations of Keccak-f[1600] | about 208,000 | mu (1), the first block of SampleInBall (1), the challenge hash of mu and the 768 bytes of w1 (7); 22,150 a permutation in the best code we have, 20,622 in the best public one |
| 5 forward transforms (z_0..z_3, c) | about 57,000 | 10,758 each: six layers of a negacyclic transform on words of four 64-bit lanes, each multiplication by a root being `mul`, `and`, `mulmod`, `and` on a word (34 gas for four coefficients), down to 64 elements of Z_q[X]/(X^4 - g) |
| 4 rows of the product and its inverse transform | about 175,000 | 42,373 each: products in Z_q[X]/(X^4 - g) by one `mul` and one `mulmod` by 2^256 - 1 a polynomial (16 coefficient products), about 25,000 a row; then the inverse transform, UseHint and the packing of w1, about 17,000 a row |
| decoding z (1,024 fields of 18 bits) with its range check | 28,754 | |
| SampleInBall beyond its permutation, the hints, the rest | about 20,000 | |

ML-DSA-65 and 87 have more of the same (6 and 8 transforms, 6 and 8 rows, 9 and 11 permutations).

## What is already known (read these before proposing anything)

`research/CLAIMS.md`, `DEAD-LEVERS.md`, `ARITHMETIC-RESULTS.md`, `LITERATURE.md`, `SYNTHESIS.md`. In short: a
single modulus cannot reduce several lanes (Z/M is cyclic); probabilistic checks fail on the size of q; MODEXP
is too dear; lazy rotations and bit interleaving lose on this machine; K-RED loses; 128-bit lanes lose; the
ported kernels' operand traffic is within 0.5% of the minimum for their instruction sequences.

Ideas the main session has thought through and believes dead; a researcher who finds the twist that revives
one has found something:

1. **Several coefficients in one residue by the Chinese remainder theorem** (M a product of four 64-bit primes
   each with a 512th root of unity; `mulmod` and plain `add` then act on four fields at once, about 26 gas a
   butterfly on four components against about 46 now). The components must never mix, so they can only be
   different polynomials; a product of key and z needs both in the same field, so either each z is carried in
   all components (one coefficient a word: four times the work) or each row's terms are in different fields and
   cannot be summed before the inverse transform (one inverse transform a row at one coefficient a word).
2. **Transforms whose roots of unity are free** (Nussbaumer, Schoenhage: the ring seen as S[Y]/(Y^m - X) with
   X a root of unity of S; Fermat-number transforms modulo 2^128 + 1, where the roots are powers of two): the
   multiplications by roots disappear, but either the pointwise products become products in S (dear: there are
   k (l + 1) = 20 to 72 products for l + 1 + k = 9 to 16 transforms) or a coefficient takes a whole word.
3. **The freedom to scale** (the key side is precomputed, so the transform of z may be any diagonal scaling and
   any ordering of the standard one): it removes at most the last layers, which are already gone.
4. **A small Fourier transform as one cyclic convolution** (Bluestein, Rader; `mulmod` by 2^256 - 1 is a cyclic
   convolution of four lanes): it needs lane-wise twists by different constants, which is four multiplications.
5. **The KECCAK256 opcode as a way to compute SHAKE256**: the paddings make it impossible; it only fingerprints
   a state, which needs an assumption (set aside by the user).

## What a researcher delivers

For every member of the collective (the list is yours to establish from primary sources and to print: founders
and each later generation, with years), one line: which of their works you examined for this problem, and the
verdict. For anything that looks alive, an entry with:

- the mathematical statement relied on (work, theorem, section), and the trick it suggests for this machine;
- the modeled gain in gas for ML-DSA-44 from the table above, with the arithmetic shown;
- the cheapest experiment that could kill it, and its result if you can run it (Python is at
  `/projects/pq-evm-verifiers/.venv/bin/python`; `ref/` has a plain FIPS 204 and Keccak; the assembler and `evm` are in
  `.scratch/BRIEF.md`; small straight-line programs can be measured as `research/arith/KT*.eas` were);
- its status in the vocabulary of the crypto-research skill (modeled, measured, refuted, conjectured), and
  whether it changes the interface.

A dead idea with the reason and a number is a result; a list of fields "that might be relevant" is not.
Do not edit files outside the one you are told to write. Do not run git.
