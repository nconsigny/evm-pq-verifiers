# The arithmetic of the kernel verifiers: where the gas is, and what could lower it

Status: working notes of the main session, 2026-12-19. Every figure marked *modeled* is an estimate to be
killed or confirmed by measurement; nothing here is a result yet.

## Where the gas is (ML-DSA-44, MLDSA44K, 517,474 in all)

| stage | gas | note |
|---|---|---|
| Keccak: 9 permutations and their glue | about 219,000 | being replaced: HINTED-SPONGE.md |
| forward kernel, 5 calls | 87,183 | 16,805 a call (ZKNox's kernel, ported) |
| matrix kernel, 4 calls, with the row copies | 178,599 | 43,335 a call |
| z decoded with its range check | 28,754 | 28 gas a coefficient |
| hints | 4,483 | |

Static count of the straight-line kernels (measured, CLAIMS C6):

- forward kernel: 4,747 instructions, 16,390 gas: dup 26.7%, push 17.6%, mul 13.4% (440), mod 7.8% (256),
  mulmod 7.4% (152), mstore 5.9% (320), and 5.6%, swap 4.8%, add 4.7%, sub 3.8%.
- matrix kernel (44): 13,148 instructions, 43,137 gas: dup 22.1%, push 18.9%, mul 15.7% (1,352),
  calldataload 8.9% (1,281), and 8.9% (1,280), add 7.7%, mod 3.0% (256), mulmod 1.8% (96).

Reading: about half of the gas is bringing operands (dup, push, swap, loads), a quarter is multiplications.
The 256 `mod` of each kernel are one exact reduction per coefficient (a `mod` by q 2^192 reduces the top lane
of a word and leaves the rest: 8 gas with its push). The 1,281 `calldataload` and 1,280 `and` of the matrix
kernel are one load and one mask per coefficient product (5 polynomials x 256): the products of a row cost
about 20,000 of its 43,000 (modeled from the counts).

## Levers (each with its cheapest kill test)

**L1. Products as dot products over the polynomials of a row (modeled: -40,000 to -50,000 for ML-DSA-44).**
One `mul` of a word holding z_0[m] .. z_3[m] (64-bit lanes) by a word holding A_i3[m] .. A_i0[m] gives
sum_j A_ij[m] z_j[m] in its top lane: 4 products for 5 gas and two operands, against 4 loads, 4 masks and 2
`mul` now. It needs (a) the transform of z laid out by coefficient index (a word per m, a lane per polynomial),
(b) the key laid out the same way (a word per (i, m): 32 bytes for 4 coefficients, against 16 bytes now: more
calldata, or a key read from code), (c) c t1 as a fifth product (lanes of 51 bits hold five 46-bit products) or
a second `mul`. The X verifiers (MLDSAXCore.eas) do this in loops, at 84 gas per (i, m); straight-line it
should be near 30. Kill test: write the product of one row straight-line in a unit program and measure; count
the cost of bringing the forward kernel's output to that layout (or of a forward kernel that writes it).

**L2. Stopping the transform at factors of degree 4 (modeled: -30,000 to -60,000 for ML-DSA-44).**
The two last layers act inside a word; ZKNox does them as dot products: 256 `mul` and 256 `mod` a transform,
which the counts above put near 7,000 gas of the forward kernel's 16,390. Without them, the key and z are
multiplied in Z_q[X]/(X^4 - g): with four 64-bit lanes, `mul(A, Z)` is the low half of the product and
`mulmod(A, Z, 2^256 - 1) - mul(A, Z)` the half that wraps (every lane below 2^48: no carry), so the product is
lo + g hi, with g applied to an operand once (g Z mod q, shared by the k rows) or to hi after a reduction.
Kill test: measure the two in-word layers in the forward kernel (trace the gas between the last store of the
word-level passes and the end), and write the degree-4 product of one word straight-line and measure it.

**L3. Wider lanes to defer reductions.** With two 128-bit lanes a word can be multiplied by three twiddles in
a row with no reduction (23 + 3 x 23 + 3 bits), then reduced by `mod` (top lane) and a swap. With four 64-bit
lanes one multiplication needs a reduction (Montgomery: two `mul` and masks, about 40 gas a word). Which the
ported kernels do is to be read in ZKNox's generators (`.scratch/zknox/dl2/pythonref/ntt_mont/`).

**L4. Five lanes of 51 bits** for ML-DSA-44's five forward transforms at once (z_0..z_3 and c), in the
layout of L1. Montgomery with R = 2^32 does not fit (56-bit intermediates); R = 2^24 to 2^26 may.

**L5. z decoding** at 28 gas a coefficient: fields of 18 or 20 bits to 64-bit lanes; ideal is nearer 15.

**L6. The key read from code** (EXTCODECOPY, 3 gas a word) rather than from calldata: not an execution saving,
but what a transaction pays (CLAIMS C5: with the key in calldata the floor of EIP-7623 already binds for
ML-DSA-65 and 87), and it frees the key's layout from the price of calldata (L1 wants 32 bytes per 4
coefficients).

## What is already known not to work

See DEAD-LEVERS.md: probabilistic checks of the lattice relation, hinted transforms, MODEXP as a multiplier, a
single modulus acting on several lanes.
