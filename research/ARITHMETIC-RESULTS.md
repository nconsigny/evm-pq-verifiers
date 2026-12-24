# The arithmetic of the kernel verifiers: what is measured, and what each lever is worth

Session of 2026-12-19 (fork of the main session). Question: can the arithmetic of MLDSA44K / 65K / 87K be made
cheaper than the ZKNox kernels that were ported. Answer: yes, by one lever at an unchanged key size. The
transforms are stopped two layers early, at the factors X^4 - g of X^256 + 1, and the key keeps its fields of 32
bits but interleaves two elements in a word (L2c, section 5). Four kernels were built and tested alone, one
transform and a kernel of the rows for each set: **34,083 / 40,902 / 51,464 gas less for a signature of
ML-DSA-44 / 65 / 87, measured at the kernels** (a transform is 10,758 for 16,805; a row 42,373 / 40,405 / 48,392
for 43,335 / 41,175 / 48,778). No verifier of the repository calls them yet: section 6 says what one must change
to, and gives what the twelve verifiers K, H, KC, HC take in a scratch copy that does (35,978 / 43,369 / 55,286
less). A fifth kernel, MLDSA44Matrix3, is the ML-DSA-44 kernel of the rows with a last stage of its own (the
hints and the packing of w1 on 32 coefficients a word, section 7): **3,094 gas less a row**, 39,279 for 42,373,
which makes 46,459 less for a signature of ML-DSA-44 than with the ported kernels. A sixth, MLDSA87Matrix3, is
the ML-DSA-87 kernel of the rows with the straight-line last stage of the ML-DSA-65 kernel in the place of its
loop: 767 gas less a row, 57,600 less for a signature of ML-DSA-87 than with the ported kernels. Every other
lever is below 15,000 gas for ML-DSA-44, or needs a larger key, or is dead: sections 1 to 4 are stage 1, the measured split of
the kernels, a kill test for each lever of ARITHMETIC-LEVERS.md and for L7, and what each would be worth in each
configuration.

Status of a figure: **measured** (a command of this repository gives it), **modeled** (computed from measured
parts: never a result). Reproduce with

    python3 research/arith/split.py              # the stages of the ported kernels: research/arith/split.txt
    python3 research/arith/test_arith.py 400     # the 15 units against Python, and their gas: research/arith/test_arith.txt
    .venv/bin/python units/test_mldsa_k2.py      # the six new kernels alone (sections 5 and 7): 3,000 cases a set by default
    .venv/bin/python research/arith/test_kt10.py # the last stage of section 7 as a unit, against the ported one: research/arith/test_kt10.txt

The units are `research/arith/KT*.eas` (geas sources with their stack comments; drafted by
`.scratch/arith/draft_units.py`). The gas of a unit is that of its instructions (they are straight-line), with
its loads of the calldata and its stores: what a kernel would pay for the same work.

## 1. Where the gas of the ported kernels is (measured)

Forward kernel, 16,386 gas of instructions (16,805 with the memory of its frame), 15,983 bytes:

| stage | gas | what it is |
|---|---|---|
| registers, first pass (layers 128, 64, 32) | 5,041 | 8 blocks of 8 words; 88 `mul`, 56 reductions; 2,639 bytes |
| second pass (layers 16, 8, 4) | 5,329 | 96 multiplications, each reduced |
| each word at its four roots (layers 2, 1) | 6,016 | 256 x (`mul` by a 32-byte constant, `mod` q, store): 23.5 gas a coefficient; with the second pass 13,344 bytes |

Matrix kernels (instructions; 43,335 / 41,175 / 48,778 measured with memory):

| stage | 44 | 65 | 87 |
|---|---|---|---|
| products: 640 / 768 / 1,024 `mul`, two coefficient products each | 16,255 | 19,583 | 26,239 |
| offsets, masks, sums and differences | 3,302 | 3,302 | 3,302 |
| in-word layers of the inverse: 256 x (`mul`, `mod`, store) | 6,400 | 6,400 | 6,400 |
| the inverse's tail, to phases (200 `mul`, 96 reductions) | 9,313 | 9,268 | 9,478 |
| hints, UseHint on the phases, w1 packed | 7,862 | 2,416 | about 3,360 (a loop of four) |
| bytes: the first three / tail / last | 14,992 / 5,055 / 3,287 | 16,528 / 6,781 / 1,023 | 19,600 / 4,558 / 358 |

Per unit of work: a coefficient product 12.7 gas (key load and mask 6, z load 3, `mul` 2.5, sum 1.5); a
word-level butterfly 52.5 to 55.5 gas for four coefficients; an in-word layer pair 23.5 to 25 gas a coefficient;
the decoder of z 28.1 gas a coefficient (28,754 for ML-DSA-44); UseHint and packing 30.7 gas a coefficient for
ML-DSA-44 (88 cells, 6 bits), 9.4 for 65.

By function, ML-DSA-44 (294.5k of the 517.5k): decoder 28.8k; forward word-level passes 54.4k; forward in-word
27.5k; products 65.0k; sums and masks 13.2k; inverse in-word 25.6k; inverse tail 37.3k; UseHint and packing 31.4k;
calls, row copies, memory of the frames and the two cold accounts about 11k.

**The multiplication of the kernels** (measured in Python by `test_arith.py`, and in the EVM by KT3b, KT4, KT7):
a word of four lanes is multiplied by one 64-bit constant with one `mul`, and reduced with `and`, `mulmod` by
q 2^192 modulo 2^256 - 1, `and`: the high half h of each lane becomes floor(h q / 2^32) in its low half. 34 gas a
word with its operands, 8.5 a coefficient. The constant of the kernels is ceil(2^64 w / q) (checked on the
first twiddle: 0x92e0bb0900ca2087 for w = 4808194): Shoup's precomputed quotient, the residue read as a fraction.
Plantard's constant w q^-1 mod 2^64 has the same instructions and the same price (KT3b). The product of a lane
by 64 bits overflows into the next lane; that is harmless, because only the high half is read and the result
tolerates what the overflow adds: exact for lanes below 2^36 (Shoup constant, with the bias the kernels add or
fold) and 2^40 (Plantard). **This corrects DEAD-LEVERS ("Shoup/Harvey butterflies, Plantard arithmetic") and
LITERATURE C7 ("needs 128-bit lanes"): that multiplication is what the ported kernels run, and it is 29% cheaper
than a multiplication with a Montgomery reduction on lanes (48 gas a word: the reduction alone is 40 in KT2a).**

**Stack traffic** (C6 said half the gas): it is at its least. The forward kernel's operations take 4,154
operands and leave 1,744 results, so at least 2,410 operands must be pushed or copied: it has 2,418 pushes and
dups, and 264 swaps (792 gas). The ML-DSA-44 matrix kernel: at least 5,870, has 5,901, and 417 swaps (1,251
gas). Scheduling cannot give more than those swaps.

## 2. The units (measured, 400 cases each, random and saturating inputs)

| unit | what | gas | 
|---|---|---|
| KT0 | the products of one packed word of one row as the ported kernel makes them, 5 polynomials (10 `mul`) | 303 (277 without registers and return) |
| KT1a | L1: a column of the key times a scalar of z: two coefficient indices, FOUR rows, 5 polynomials (10 `mul`, 40 products) | 390 (364) |
| KT1b | L1: the four products A z of a row and an index as the top lane of one `mul` | 42 (28) |
| KT1c | sixteen lanes from "a lane a row" to "a word a row" (or polynomial) | 264 (200) |
| KT1d | L1: the two accumulators of KT0, their A z products by KT1b (6 `mul` for 10) | 238 (209) |
| KT2a | L2: one word of a row modulo X^4 - g, key at 64 bits a coefficient: `mul` + `mulmod` a polynomial, two reductions, the product by g | 369 (349) |
| KT2b | L2 with the key's fields of 32 bits, an element in four consecutive fields: the products alone (20 `mul`) | 557 (531) |
| KT2c | L2 with the key's fields of 32 bits, two elements interleaved in a word: TWO packed words of a row modulo X^4 - g and X^4 + g, all included (masks, `mul` + `mulmod` a polynomial, one reduction a word to four times the element, below q) | 808 (392 a word) |
| KT3a | L3: three multiplications on two lanes of 128 bits, one reduction (`mod`, `mulmod`, `mod`) | 75 (53) |
| KT3b | three multiplications on four lanes, each reduced as the kernels do | 159 (128; 108 without the bias) |
| KT4 | L4: one such multiplication on FIVE lanes of 51 bits; exact below 2^26 (0 wrong of 300,000 at 2^25 and 2^26, 142 at 2^27) | 73 (42) |
| KT5 | L5: a window of twelve coefficients of z, the ported products, constant offsets | 296 (269) |
| KT7 | L1: the layers of length 2 and 1 on four words that have a lane a polynomial | 346 (299) |
| KT8 | L7: eight shifted copies of a polynomial of 16-bit fields added, 128 word additions | 1,983 (14.2 an addition) |
| KT9 | key layout: eight coefficients packed at 23 bits to the kernels' fields of 32 bits (3 `mul`) | 90 (74) |
| derived | the first six layers of src/mldsa/geas/MLDSAForward.hex alone (its 64 evaluations replaced by stores), against FIPS 204's layers, each lane for itself | 10,882 (11,082 with memory; the kernel built from it, section 5, is 10,758) |

## 3. The levers

Gas is execution, per verification, against MLDSA44K / 65K / 87K (517,474 / 619,705 / 865,897). Every total is
modeled from the units above, but those of L2c, which are measured.
The hinted verifiers (MLDSA44H: 364,427 on its vectors) run the same kernels: a lever is worth the same gas
there, and a larger share.

| lever | verdict | ML-DSA-44 | 65 | 87 | key | evidence |
|---|---|---|---|---|---|---|
| **L1a** products as a column of the key times a scalar of z (4 products a `mul`, a lane a row) | dead for 44 and 65: what the products gain, the change of layout takes back | about +4k | about 0 | -25k (looped) to -48k (65,536 bytes of code) | same size, other order | KT1a twice (728) for what costs 4 x 277 = 1,108: -24.3k on the products of 44; but the rows come out a lane a row: KT1c 200 and 84 of masks a packed word to give each row its two accumulators (18.2k), their stores and loads (6.2k), a kernel more (2,600 cold, its call and data) |
| **L1b** products as a row times the word of four z (KT1b), z transformed with a lane a polynomial | alive, below the bar for 44 | **-12.4k** | **-21.1k** | **-71.9k** | same size, other order | KT1d 209 against KT0 277: -68 a packed word of a row (-17.4k, -26.1k; 87: -150, its eight polynomials in two words, c among them, -76.8k). The transform: the ported first six layers act on each lane alone (derived kernel, measured), run on four sub-arrays, then KT7 for the two last layers: 65.8k for four polynomials against 67.7k. The decoder must write a lane a polynomial: one KT1c per four windows, +4.3k a batch. One account more for 44 and 65 (c still needs the per-polynomial kernel): +2,600. The matrix kernels keep everything after the products; their constant DBIAS must rise to q 2^30 (lanes of z below 20 q instead of q) |
| **L2** transforms stopped at degree 4, key in fields of 32 bits, an element in four consecutive fields | dead | about +35k | worse | worse | same | KT2b: products 531 against 277 a packed word of a row (+65k for 44), for -28.6k on the forward and about -1k on the rows |
| **L2c** the same with two elements interleaved in a word of the key: a0 b0 a1 b1 a2 b2 a3 b3 | **alive, built for the three sets** (section 5) | **-34.1k** | **-40.9k** | **-51.5k** (the three measured at the kernels; -36.0k / -43.4k / -55.3k in a scratch integration, section 6) | same size, other content | the mask of the even fields gives an element at 64-bit pitch, the same mask on the load 4 bytes earlier the other one: 12 gas an element for its operand, 6 more than with a key at 64 bits. KT2c 392 a packed word of a row (390 in the kernel) for 405.0 now; the forward kernel without its two last layers 10,758 for 16,805 |
| **L2** the same with the key at 64 bits a coefficient | superseded by L2c: about 6 gas an element less, for a key twice as large | about -41.8k | about -54.7k | about -76.0k | **doubles**: +20,480 / +36,864 / +65,536 bytes | KT2a 349 all included against 277 + 28 + 100 = 405 now, with a reduction that leaves lanes below 2 q; with L2c's reduction (below q, which the tail's lifts ask) it is L2c less one `and` and its `dup` an element: -7.7k / -13.8k / -24.6k more than L2c (modeled) |
| **L3** lanes of 128 bits, reductions deferred | dead | - | - | - | - | KT3a: 8.9 gas a coefficient-multiplication against 9.0 to 10.7 (KT3b): no dearer, but a word holds 2 coefficients, so every load, store, sum and difference is paid twice: about 17.9 against 13.1 gas a coefficient-butterfly |
| **L4** five lanes of 51 bits | dead by dependency | - | - | - | - | KT4 works (8.4 gas a coefficient) below 2^26; it needs a lane to be a polynomial, and the ported six layers reach 16 q = 2^27 on lanes of 64 bits |
| **L5** z decoded nearer 15 gas a coefficient | dead on mainnet | 0 (-5.8k with 65,536 bytes of code) | 0 (-7.3k) | 0 (-10.2k) | - | KT5: 22.4 gas a coefficient straight-line, of which the placing of the pieces is 12.1 (ZKNox's: they report no valid grouping with fewer products); the rest of the 28.1 is pointers, the loop and first-touch memory. Straight-line it is 0.8 KB a window, 17 KB a polynomial: no room in a verifier of 17.1 KB |
| **L7** c t1 in the time domain | dead | about +15k | worse | worse | t1 smaller | KT8: 14.2 gas a word addition, not 6: 2,496 additions are 35.4k for ML-DSA-44, plus about 9k to make the copies, bring the sums to the kernels' lanes and take them from the phases, against 29.9k today (16,917 for the transform of c, 4 x 3,251 for its products). With every pointer on the stack (9 gas: dup, mload, add) it is still 31.5k |
| scheduling, constants on the stack, fewer masks | dead | at most -0.8k a forward call, -1.3k a row | | | - | section 1: the traffic is at its least |
| one program instead of three (fact 3: 65,536 bytes) | alive there, small | -6.3k | about -7k | about -9k | - | measured parts: 2 cold accounts 5,200, the frames' memory 2,285, calls 783; minus about 1,900 to copy each transform where the rows read it (a STATICCALL writes its answer in place, a subroutine at fixed places does not). Not trivial: about 18,000 instructions that read their calldata at constant offsets and end by `return` |
| fewer kernel calls | dead | at most -3.2k | | | - | measured: 112 gas a forward call, 665 a row call with its copy of the row |
| z decoding fused into the first pass | = L5 | | | | | the first pass reads its words in another order than the decoder writes them: the store and the load stay |
| the product fused into a transform | = L2 (forward), done (inverse) | | | | | the inverse's in-word layers already take the products' accumulators (ZKNox ADR-011); folding the key into the forward evaluation takes 32 bytes of key a coefficient |
| UseHint cells of ML-DSA-44 by `mulmod` | too small | about -1.5k | - | - | - | 26 gas a word against 32 (counted, not built) |

## 4. What a transaction pays (facts 1 and 2 of the coordinator)

**Key in calldata, floor of 64 gas a byte** (CLAIMS C5): a transaction pays 15,000 + max(standard calldata +
execution, 64 x bytes); for the K verifiers that is the floor, 1,529,752 / 2,667,992 / 4,644,696, and execution
is free below about 1.21M / 2.12M / 3.70M. So there:

- no lever of section 3 changes what is paid, except by the bytes of the key: L2c, whose key has the size of
  ZKNox's, pays the same 1,529,752 / 2,667,992 / 4,644,696 there, and its 34.1k are execution that was free;
- L2 with 64 bits a coefficient would pay 2,840,472 / 5,027,288 / 8,839,000: dead in this configuration;
- the lever is the size of the key, paid for with execution that is free (measured part: KT9, 9.3 gas a
  coefficient to bring a 23-bit packed key to the kernels' fields):

| key in calldata | bytes of the key | a transaction pays | execution added (free) |
|---|---|---|---|
| ZKNox's (now) | 21,216 / 38,112 / 67,680 | 1,529,752 / 2,667,992 / 4,644,696 | - |
| A and NTT(t1 2^13) at 23 bits a coefficient, tr | 14,784 / 26,560 / 47,168 | 1,118,104 / 1,928,664 / 3,331,928 (-27%) | 47.6k / 85.7k / 152.4k |
| A at 23 bits, t1 as the standard's 10 bits, tr | 13,120 / 24,064 / 43,840 | 1,011,608 / 1,768,920 / 3,118,936 (-33%) | 123k / 199k / 304k (k transforms more) |

This is not arithmetic and was not built: it is a front program that unpacks and calls the verifier, or a change
of the verifier's core (another fork's file). It is the first thing to do for this configuration.

**Key read from code** (C7, C9: 1,543 gas a byte once; execution is what is paid, about 580k for ML-DSA-44):

| lever | per verification | once | worth it |
|---|---|---|---|
| L2c (same size) | -34.1k / -40.9k / -51.5k (measured at the kernels) | 0 (the kernels of a set are 12,659 / 12,915 / 13,427 bytes smaller than the ported ones) | from the first verification |
| L1b (same size) | -12.4k / -21.1k / -71.9k | 0 | from the first verification |
| one program (65,536 bytes) | -6.3k / -7k / -9k | 0 | from the first |
| L2 with the key at 64 bits a coefficient, over L2c | -7.7k / -13.8k / -24.6k more (modeled) | +31.6M / +56.9M / +101.1M | after about 4,100 verifications, whatever the set |
| key packed at 23 bits | +47.6k / +85.7k / +152.4k | -9.9M / -17.8M / -31.7M | below 208 verifications (all three sets) |
| t1 as its 10 bits, on top of that | +75k / +113k / +151k | -2.6M / -3.9M / -5.1M | below 34 verifications |

## 5. Stage 2: the kernels of L2c for the three sets, alone

**The lever.** FIPS 204's transform has eight layers. After six, a polynomial is 64 elements of four
coefficients, the element n being the polynomial modulo X^4 - g_n (g_n = zetas[32 + n/2] for an even n, its
opposite for an odd one), and a product of polynomials is the product of their elements. Four coefficients are a
word of four lanes, so the six layers are the two word-level passes of the ported forward kernel and nothing
else, and the product of two elements is two instructions on whole words: `mul` gives the low coefficients c_0
to c_3 of the product of the two polynomials of degree 3, `mulmod` by 2^256 - 1 gives c_k + c_k+4, and the
product modulo X^4 - g is (1 - g) L + g CY for those two words. The two last layers of the transforms and the
two first layers of the inverse, which the ported kernels compute a coefficient at a time (`mul`, `mod`, store:
23.5 to 25 gas a coefficient), are not computed.

**The key** (ref/mldsa_k2pk.py, for the three sets) has the bytes of ZKNox's placed the same way (21,216 /
38,112 / 67,680), each polynomial given by its 64 elements, two in a word: a0 b0 a1 b1 a2 b2 a3 b3 in fields of
32 bits. The mask of the even fields on the word is the element a at 64-bit pitch; the same mask on the 32 bytes
that start 4 bytes earlier is b. The last polynomial of a row is the opposite of t1 2^13, so that a row is L + 1
products added.

**What was built** (sources with their bounds argued in their headers; gas of a call, measured, the same on
every input):

| program | bytes | gas | ported | |
|---|---|---|---|---|
| src/mldsa/geas/MLDSAForward2.eas: 64 words in, 64 out, the six layers | 7,093 | **10,758** | MLDSAForward: 15,983 bytes, 16,805 | -6,047 |
| src/mldsa/44/geas/MLDSA44Matrix2.eas: 5 transforms and a row of the key in, 192 bytes of w1 out | 19,565 | **42,373** | MLDSA44Matrix: 23,334 bytes, 43,335 | -962 |
| src/mldsa/65/geas/MLDSA65Matrix2.eas: 6 transforms and a row, 128 bytes out | 20,307 | **40,405** | MLDSA65Matrix: 24,332 bytes, 41,175 | -770 |
| src/mldsa/87/geas/MLDSA87Matrix2.eas: 8 transforms and a row, 128 bytes out | 19,979 | **48,392** | MLDSA87Matrix: 24,516 bytes, 48,778 | -386 |
| a signature of ML-DSA-44: 5 transforms, 4 rows | | **223,282** | 257,365 | **-34,083** |
| a signature of ML-DSA-65: 6 transforms, 6 rows | | **306,978** | 347,880 | **-40,902** |
| a signature of ML-DSA-87: 8 transforms, 8 rows | | **473,200** | 524,664 | **-51,464** |

- MLDSAForward2 is the ported kernel without its last stage: each evaluation of a word at its four roots is
  replaced by a store of the word, and the 64 copies of q that the evaluations took are removed with the push
  of q (323 gas; the ported kernel has no such word to remove). Checked on symbols: each of its 64 words is, as
  an expression of the calldata, the word that the ported kernel evaluates.
- A kernel of the rows is new for the products (five macros with parameters: `%First`, `%Next`, `%Reduce`,
  `%Word`, `%Pair`, and 32 lines, one for each word of the key's polynomials; the three sources differ by the
  number of `%Next` in `%Word` and by ROW) and is the ported kernel from there: its instructions from byte
  14,783 / 16,319 / 19,391 to the end, one for one, with the place of the hints changed and, for ML-DSA-87,
  the destination of the one loop of its last stage, which is the same instruction of those stages. Per
  element of a row: 390 / 445 / 555 gas (3 + 43 + 55 for each product after the first and its sums, 124 for the
  reduction and the store) for 405.0 / 457.0 / 561.0 in the ported kernels (ML-DSA-44: products 254.0,
  offsets, masks and sums 51.0, in-word layers 100.0).
- The reduction is one for an element, on sums that were never reduced: the lanes of L and CY, below 2^64, are
  cut in halves of 32 bits, the four words of halves are multiplied by four Plantard constants (w / q modulo
  2^64 for the weights of the halves in -4 2^64 ((1 - g) L + g CY)) and summed with 2^32, and the kernels' own
  last step (high halves, `mulmod` by q 2^192 modulo 2^256 - 1, low halves) gives four times the element, each
  lane below q. The header of each source proves it for any halves.

**What the inverse starts from** (asked: from the code, not from a reading of it). In each ported kernel the
last stages (the six word-level layers of the inverse, UseHint, the packing) begin with seven registers of
their own. Run from their first instruction on an empty stack, with a number for a word where it is known and
nothing where it is not (`walk` of the unit test: 5,270 / 3,588 / 3,897 instructions, the four turns of the loop
of ML-DSA-87 included), they take no word that they did not push, read the calldata once (the hints), read of
memory nothing but the 64 words at 24 + 32 n and what they stored themselves, and return the bytes of w1. Those
64 words, measured by running the code before those stages alone: what the layers of lengths 1 and 2 of
Algorithm 42 make of the pointwise products, with nothing divided, every lane below q. That is exactly four
times the elements of the row. The products of the new kernels leave the same 64 words (`together()` compares
the two programs' words on the same matrix: 1,008 rows a set), so the inverse needs none of its in-word layers
and the last stages are used unchanged.

**Bounds, for any calldata that a verifier can pass** (section 6.4 composes them).
- MLDSAForward2: for lanes below 2 q, every lane returned is between q and 15 q: found by intervals on the code
  (lanes of sums and differences; a product reduced by the kernels' last step is below q whatever was
  multiplied), from q + 6 to 15 q - 7, and still below 2^27 for input lanes up to 3 q. That each product is the
  right residue is ZKNox's argument for their two passes, which these are; tested here on 9,024 polynomials.
- The kernels of the rows: a field of the key is at most 2^32 - 1 whatever the key is, a lane of a transform at
  most 2^27 - 1: a lane of `mul` or `mulmod` is at most four products of the two, a lane of a sum of L + 1 at
  most 4 (L + 1) (2^32 - 1)(2^27 - 1), below 2^64 (for ML-DSA-87 it is 2^64 - 2^37 - 2^32 + 32: there is no room
  for a ninth polynomial, and the test runs that case). The reduction is exact for any halves. So a kernel is
  exact for every key, a field acting as its residue modulo q: ref/mldsa_k2pk.py says what the answer is for
  any key, which ref/mldsa_kpk.py does not for the ported kernels. Nothing is asked of the hints.

**Tests** (`.venv/bin/python units/test_mldsa_k2.py`; run with 3,000 cases a set, seed 1, and 6,000, seed 7):
- the transform alone on 3,008 + 6,016 polynomials (random below 2 q, at 0 and 2 q - 1, as z and c are),
  residues as FIPS 204's layers and lanes in the interval;
- for each set, the rows alone on 3,008 + 6,016 inputs (lanes random below 2^27, as the transform returns them,
  all at 2^27 - 1; fields random in 32 bits, below q, all 2^32 - 1; hints random, none, all), the bytes as the
  reference and the 64 words of the products exactly four times the elements;
- for each set, the two together on 352 + 656 rows: the same bytes as the ported kernels on ZKNox's key for the
  same matrix, and as ref/mldsa.py;
- the vectors of vectors/MLDSA44.json, 65 and 87 whose hints decode (39 / 37 / 41, of which 13 / 12 / 13 hold),
  each row as ref/mldsa.py's; and for those that hold, again with the last polynomial of each row as
  MLDSAForward2 returns it for q - t1 2^13, not reduced (what a packed key gives: section 6.2);
- calldata of random bytes: the bytes of a row back, the same gas;
- seven faults put in each source one at a time (a root one more, a transform taken twice, no 2^32, the odd
  elements read at the even ones' place, a weight without its 2^32, the sign of g, three times in the place of
  four): all found, by the bytes and by the words.

**L1b or L2c.** For ML-DSA-44 and 65, L2c: -34.1k and -40.9k for L1b's -12.4k and -21.1k. For ML-DSA-87 the
model still says L1b: -71.9k for -51.5k; but L1b is modeled from units only, and it needs a transform with a
lane a polynomial, a kernel for the two last layers, the decoder writing another layout and the matrix kernel
with a constant raised, where L2c is built and tested. They cannot be combined: L1b makes a row's products as
one `mul` a coefficient of the fully split transform, with a lane a polynomial, so it needs the eight layers
that L2c does not compute; L2c multiplies elements of degree 3, with a lane a coefficient. An element of
degree 3 with a lane a polynomial is 16 `mul` for four polynomials, where L2c takes 8 instructions.

**Considered and not built** (modeled from the measured instructions; rows of DEAD-LEVERS.md): twisting each
element to Y^4 - 1 so that one `mulmod` is the whole product (the twist is a product by a different constant in
each lane, about 90 gas a word of each transform and again in each row: more than the 23 gas a product that it
saves); a key with (1 - g) a and g a, for one sum instead of two (-13 gas an element, the key doubles);
stopping after five layers (a product of two words by two words, about +45 gas a product, for 1.7k a transform);
making the first layer of the inverse in the reduction (8 `mul` more a pair of words for one butterfly, 49 gas).

## 6. Integrating the L2c kernels

For whoever changes the cores. Everything below was run in a scratch copy of the twelve verifiers K, H, KC and
HC (`.scratch/arith/k2/`: the sources of src/ as they were on 2026-12-19 with the changes of 6.3, built there;
it is not part of the repository): on keys of ref/mldsa_k2pk.py they accept 100 signatures a set and messages
of 0 to 700 bytes, refuse them with a byte of the signature or the message changed, and answer the vectors of
the K and H programs whose key is whole and has its cells below q, the key converted (`from_k`), as they say
(50 + 113, 51 + 113, 54 + 117 vectors).

### 6.1 The two calls

**MLDSAForward2**, at 0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3 (7,093 bytes), in the place of MLDSAForward.

- Calldata: 2,048 bytes, as MLDSAForward takes them: 64 words, the coefficient 4 m + j of the polynomial in the
  lane j (the 64 bits from 64 j) of the word m. Each lane must be below 2 q.
- Answer: 2,048 bytes (not 4,096): 64 words, the word n the polynomial modulo X^4 - g_n, four lanes, each
  between q and 15 q, not reduced. `returndatasize` is 2,048.
- Gas: 10,758, whatever the calldata.
- The call can be in place, the answer over its own input.

**MLDSA44Matrix2**, at 0x6c4c54e541e11403fad2a78ce9ff2992793a0ffc (19,565 bytes); **MLDSA65Matrix2**, at
0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6 (20,307); **MLDSA87Matrix2**, at
0xeeadd55075f11cb37082416d24f04034db99f8ba (19,979): in the place of MLDSA44Matrix, 65, 87. (An address is a
function of the kernel's code, by tools/kernels.py's rule: it changes with any byte.)

- Calldata: (2,048 + 1,056) (L + 1) bytes: 15,520 / 18,624 / 24,832.
  - at 2,048 j, for j below L: the 2,048 bytes that MLDSAForward2 answers for z[j]; at 2,048 L, those for c. As
    they are answered: nothing reduced, nothing moved.
  - at ROW = 2,048 (L + 1): one word, the hints of the row, the bit j the hint of the coefficient j: the word
    that the cores keep at HM + 32 r, as now.
  - at ROW + 1,056 j + 32, for j from 0 to L: the 32 words of the polynomial j of the row r of the key, those
    that are at 1,056 (L r + j) + 32 of the key for j below L, and at 1,056 (K L + r) + 32 for j = L: what
    %KeyRow copies now, to the same places from ROW. The words at ROW + 1,056 j for j from 1 to L are not read
    (their last four bytes are loaded with the element that follows, and masked).
- Answer: W1ROW bytes, 192 / 128 / 128: w1Encode of the row, byte for byte what the ported kernel answers for
  the same matrix, t1, z, c and hints.
- Gas: 42,373 / 40,405 / 48,392, whatever the calldata.

**MLDSA44Matrix3** (section 7), at 0xb14402f07a897109776c2b40042de73d8d5635e3 (21,917 bytes), is
MLDSA44Matrix2 for whoever calls it: the same calldata, the same 192 bytes, 39,279 gas. **MLDSA87Matrix3**
(section 7), at 0x8ae255f80e2b5047dbb2c189d318247b96da3f47 (20,777 bytes), is MLDSA87Matrix2 likewise: the same
calldata, the same 128 bytes, 47,625 gas.

A call that fails, or does not answer those sizes, is to be treated as now: the verifier has no answer.

### 6.2 The key

It is the key of ref/mldsa_k2pk.py: `expand(name, pk)` makes it of a standard key, `from_k(name, xpk)` of
ZKNox's expanded key, and `verify_k2` is what a verifier on it must answer. Its size and its places are those
of ZKNox's (1,056 bytes a polynomial, A[i][j] at 1,056 (L i + j), the polynomial of t1[i] at 1,056 (K L + i),
then a word and tr), so %KeyCheck, %KeyRow, %KeyTr and the cutting of a key into the codes of contracts
(ref/mldsa_ckey.py, tools/keyblob.py) apply to it as they are. What differs is in the 32 words of a polynomial:

- they hold its 64 elements (`six` of the polynomial: the transform stopped after six layers), two in a word:
  the coefficient j of the element 2 m in the field 2 j of the word m, that of the element 2 m + 1 in the field
  2 j + 1 (a field is 32 bits, the field f the bits from 32 f);
- the polynomial of t1[i] is the opposite of t1[i] 2^13.

A field is any 32 bits and acts as its residue modulo q: the answer is `verify_k2` for every string of bytes in
the place of the key, and what lib/MLDSAKCore.eas says of cells that are not below q ("nothing bounds it") no
longer holds for a verifier on these kernels.

For a packed key (lib/MLDSAKeyPacked.eas):

- A: a number of the packed key is the eight fields of a word, 23 bits each, spread to 32 bits in the same
  order. Nothing changes in the program if the packed key lists the fields of the words of ref/mldsa_k2pk.py
  (a0 b0 a1 b1 a2 b2 a3 b3); the packer changes. A field at or above q acts as the field less q, by the
  kernel's own bound (it asks nothing of a field but 32 bits).
- t1: put q - t1 2^13 in the lanes where t1 2^13 is put now (it is between 1 and q, t1 2^13 being at most
  q - 1), call MLDSAForward2 on it, and make the word m of the row's last polynomial of the words 2 m and
  2 m + 1 of its answer: W_2m + (W_2m+1 << 32). The lanes of the answer are between q and 15 q, below 2^27:
  they fit the fields as they are, and the kernel takes them as they are. `signatures()` of the unit test runs
  the kernels on the vectors that hold with the last polynomial made so.

### 6.3 What changes in a verifier

In lib/MLDSAKCore.eas and lib/MLDSAHCore.eas as they were on 2026-12-19 (the scratch copy has these changes and
no other): the place of a transform is 2,048 bytes, not 4,096, its polynomial at its start and its transform
over it.

1. `ROW = ZS + 2048 * (L + 1)`.
2. `%ZPoly(n)`: the polynomial n of z is decoded to `ZS + 2048*$n` (it was the second half of a place).
3. `%Forward(n)`: input and output at `ZS + 2048*$n`, 2,048 bytes each; `returndatasize` compared with 2,048.
4. `%Row(r)`: the size of the input is `(2048 + 1056) * (L + 1)`.
5. `%Ball`: c is written at `ZS + 2048*L` (two pushes); in the hinted core, `C_LANES = (ZS + 2048*L) + 24`. That
   address is still a multiple of 2,048, which %BallH's `xor` asks.
6. FORWARD and MATRIX of each program; tools/kernels.py's KERNELS; `kernel("MLDSAForward")` of
   test/Verifiers.t.sol, which is the same for every program now; the keys of the vectors.

The places KECCAK_B, SS and SAVE of the hinted core (ZS, ZS + 1,024, ZS + 2,048) were left where they are: the
scratch copy accepts short and long messages with them. The frame is 2,048 (L + 1) bytes shorter, which is
1,895 / 2,467 / 3,822 gas of memory less for a verification.

### 6.4 What a caller must guarantee, and why the cores do

- MLDSAForward2 asks lanes below 2 q. For z the cores write q + GAMMA1 - f for a field f of ZBITS bits of the
  signature, whatever it is and before its range is tested: from q - GAMMA1 + 1 to q + GAMMA1, which is 8,249,346
  to 8,511,489 for ML-DSA-44 and 7,856,130 to 8,904,705 for 65 and 87, and 2 q is 16,760,834. For c they write 0,
  1 or q - 1. For a packed key, q - t1 2^13 is between 1 and q.
- Then every lane that it answers is between q + 6 and 15 q - 7 (intervals on its code: units/test_mldsa_k2.py),
  and 15 q is below 2^27, which is all that a kernel of the rows asks of the transforms. (For lanes up to 3 q the
  answer is still below 2^27.)
- A kernel of the rows asks nothing of the key, whose fields are 32 bits, nor of the hints.
- So for every input of a verifier the rows are those of `verify_k2`, exactly: no input can make a sum of the
  kernels carry.

### 6.5 Gas

Kernels, measured: the table of section 5. The twelve verifiers, the mean of 100 signatures of 32-byte messages
(the signatures of units/mldsa_c_gas.py's keys; `.scratch/arith/k2/measure.py`), kernels and the contracts of a
key cold: measured on the scratch copy, which is not the integration that will be kept.

| execution | now | with the L2c kernels (scratch) | |
|---|---|---|---|
| MLDSA44K / H / KC / HC | 517,371.5 / 364,747.9 / 520,978.5 / 368,354.9 | **481,393.5 / 328,769.9 / 485,000.5 / 332,376.9** | -35,978 each |
| MLDSA65K / H / KC / HC | 619,697.5 / 467,077.1 / 626,366.5 / 473,746.1 | **576,328.5 / 423,708.1 / 582,997.5 / 430,377.1** | -43,369 each |
| MLDSA87K / H / KC / HC | 865,893.7 / 666,946.2 / 875,620.7 / 676,673.2 | **810,607.7 / 611,660.2 / 820,334.7 / 621,387.2** | -55,286 each |

The difference is the kernels' (34,083 / 40,902 / 51,464) and the memory of the shorter frame (1,895 / 2,467 /
3,822): what the model gave before the copy was built. What a transaction pays where calldata has a floor of 64
gas a byte (15,000 + max(calldata + execution, 64 a byte)):

| a transaction pays | now | with the L2c kernels (scratch) |
|---|---|---|
| K, the key in calldata | 1,529,752 / 2,667,992 / 4,644,696 | the same: the floor, whatever is executed |
| H, the key in calldata | 1,553,304 / 2,690,520 / 4,666,200 | the same |
| KC, the key in code | 575,188.6 / 695,097.7 / 965,685.9 | **539,222.6 / 651,716.7 / 910,387.9** |
| HC, the key in code | 428,436.3 / 548,092.7 / 772,098.4 | **392,470.3 / 504,711.7 / 716,800.4** |

## 7. A1: the last stages of the kernels of the rows (ML-DSA-44; and the loop of ML-DSA-87)

The lever is the researcher's (research/BOURBAKI-ARITHMETIC.md, section 6): the ported kernel spends 30.7 gas a
coefficient on the hints, UseHint and the packing of w1 for ML-DSA-44, 9.4 for ML-DSA-65, and a floor near 15 is
modeled there. **Verdict: alive, built as src/mldsa/44/geas/MLDSA44Matrix3.eas: 3,094 gas less a row (measured), 18.6 gas a
coefficient; not by the instructions that the note models, and not from coefficients.**

**What the stage takes, in the ported code.** Not reduced coefficients. The last pass of the inverse transform
does not reduce (ZKNox, ADR-014): it leaves in the 64 words at 24 + 32 n, four lanes of 64 bits a word, a
*phase* for each coefficient w of the row, 2^64 w / q modulo 2^64 to less than 128 q + 1 either way. q - 1 is
88 gamma2, so the 88 halves of the 44 cells of HighBits are 88 equal parts of the circle, and with the phase
moved back by 2^33 the part that it is in, i = floor(88 (phase - 2^33) / 2^64), is 2 r1 - 1 + [r0 > 0] modulo
88; UseHint(h, w) is then ((i xor h) + 1 modulo 88) >> 1. The stage reads the 64 words, and the hints in one word
of the calldata. So the proposal should start from those phases, where UseHint starts now: from coefficients it
would first pay what ADR-014 removed (a reduction a word, 23 gas, to have them), and from a phase the index is
one product by 88, which is not dearer than HighBits from a coefficient (a product by 11275 and two shifts).

**The ported span, measured.** The bytes 20,047 to 23,334 of MLDSA44Matrix (16,278 to 19,565 of
MLDSA44Matrix2), 3,287 bytes: **7,862 gas of instructions** (their sum; it is also the difference of what
`evm run` charges, below). It takes no word of the stack that it did not push, so it runs alone after a copy of
the 64 words. It works on 8 coefficients a word, two words of phases at a time, 244 gas for the 8: the byte of
hints spread to 8 lanes of 32 bits 23; the indices of the two words 82 (offset, shift, mask, product by 88,
shift or mask, for each); their sum, the hints and the 1 added 12; 88 taken out 32; the packing, four masked
products for the 12 pieces of the 8 fields in the byte order of w1, 89; the store 6.

**What the note models, against that.** (1) HighBits as (((r + 127) >> 7) 11275 + 2^23) >> 24 on eight lanes
of 32 bits: there is no r, and a phase needs its 32 high bits times 88, a product of 39 bits, so four a word
and not eight. (2) The 6-bit packing by one `mulmod` gather a word: eight fields 32 bits apart cannot go to 6
bits apart by one product, the terms one lane away land in the 48 bits of the result; the ported code's four
masked products are what that takes. (3) The 44 -> 0 fix and the two end corrections of UseHint: ZKNox's form
has one wrap, at 88, and it is kept. What holds of the note is its point: this block was the largest that
nobody had opened, and it is cheaper on more lanes.

**What was built** (%Block of the source, for 8 words of phases: 32 coefficients, 24 bytes of w1; 590 gas a
block): a coefficient has a byte of one word.

| step | gas a block | what it does |
|---|---|---|
| %Indices | 325 | for each word: the load 6, the offset 6, the low halves cleared 6, `mulmod` by 88 2^U modulo 2^256 - 1 with its operands 14, the mask of the four indices 6, the sum 3. The rotation puts the index of the lane j of the word g at the bit 64 (j + 1) + 144 - 24 g: a byte of its own |
| %Hints | 92 | the four bytes of hints of the block, each times a constant that puts its 8 bits at the bit 0 of their coefficients' bytes; the four products joined by `or`, one mask |
| %UseHint | 38 | in each byte (index xor hint) + 1, and 88 taken out where it is reached: no byte passes 255 |
| %Pack | 135 | the six bits of the coefficients j = 1, 2, 3 turned next to those of j = 0 (three `mulmod` by a power of two, 87 with their masks), the bytes 0 and 2 of each group of three exchanged (36), a shift and a store (12) |

The layout (U = 144 - 24 g modulo 256) is what makes %Pack three rotations: the turn of a coefficient then
depends on j alone. With the 45 gas of the registers and the 5 of the return: **4,768 gas a row** for 7,862.
Of the 18.6 gas a coefficient, 10.2 are the indices: four phases a word, each needing its own product and two
masks (the 32 bits of fraction under an index overlap any other word's indices), is where the floor of this
form is. Tried and left out: the hints 16 at a time (no layout of the 32 bytes lets one product spread 16 bits
without a carry into a place that is kept: searched over the 32 layouts and six ways to split the hints; 8 at a
time is exact); two rotations in the place of three (pairing j = 0 with 1 and 2 with 3 first still takes
three, or forms pairs over bytes that are still in use); the offset taken out of the stage (it is what puts w = 0 under the boundary 0, and folding it
into the inverse's last pass would change ported code).

**Why it is exact.** The stage is, for any 64 words and any word of hints, the function that the ported span
is, not only on the phases that the inverse can leave: the same addition of the offset to the whole word, the
same 32 bits kept, the same product by 88 and the same 7 bits of it; (index xor hint) + 1; 88 taken out at 88;
bits 1 to 6. So its correctness is the ported stage's, and the header of the source argues each step for any
input. Tests: the unit research/arith/KT10.eas (`test_kt10.py`, 2,000 + 2,000 inputs: output in
`test_kt10.txt`) and, on the kernel's own bytes, `units/test_mldsa_k2.py` (run with 3,000 cases, seed 1, and
6,000, seed 7): the stage alone against the ported one on 3,008 + 6,016 inputs (arbitrary words; lanes at each
of the 88 boundaries of the index and next to them; the extreme words; and rows of coefficients turned to phases
with errors up to 128 q either way, against ref/mldsa.py: every coefficient on a boundary of a cell or next to
it, the cells 43 and 0 with hints both ways, no hint, every hint, 80 hints), and on the 256 values of each of
the 32 bytes of hints; the kernel on 3,008 + 6,016 rows against ref/mldsa_k2pk.py (rows whose coefficients are
all 0 among them, which is where an error of the offset shows); 352 + 656 rows the same as MLDSA44Matrix2 and
the ported kernel; the 39 vectors; 14 faults found (the 7 of the products, and 7 of the stage: the place of a
word's indices, a hint moved, 88 left in, a turn of one bit more, the bytes not exchanged, no offset, the last
shift one bit short).

**Measured.**

| | gas | |
|---|---|---|
| the ported span / the new one (instructions, a row) | 7,862 / **4,768** | **-3,094** |
| MLDSA44Matrix (ported) / MLDSA44Matrix2 / MLDSA44Matrix3, a call | 43,335 / 42,373 / **39,279** | -4,056 from the ported kernel |
| a signature of ML-DSA-44 at the kernels: ported / Forward2 and Matrix2 / Forward2 and Matrix3 | 257,365 / 223,282 / **210,906** | **-46,459** |
| scratch copy of section 6 with MLDSA44Matrix3: MLDSA44K / H / KC / HC (the mean of the same 100 signatures) | **469,017.5 / 316,393.9 / 472,624.5 / 320,000.9** | -48,354 from now, -12,376 from Matrix2 |
| what a transaction pays there, KC / HC (K and H pay the floor) | 526,846.6 / 380,094.3 | |

MLDSA44Matrix3 is 21,917 bytes, takes the calldata of MLDSA44Matrix2 and returns its bytes: section 6 applies
to it as it is, with its address in the place of MLDSA44Matrix2's. For tools/kernels.py, when a verifier names
it (the address is a function of the code, and changes with any byte of it):

    "MLDSA44K": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},     # MLDSA44Matrix3 0xb14402f07a897109776c2b40042de73d8d5635e3

**What is ported in it.** The six layers of the inverse transform: the bytes 14,783 to 20,047 of MLDSA44Matrix,
unchanged (5,264 of the 21,917). The products and the last stage are this repository's instructions; the method
of the last stage (UseHint read from a phase) is ZKNox's, and the header says so. The file stays under MIT with
ZKNox's notice.

**ML-DSA-87: the loop taken out (src/mldsa/87/geas/MLDSA87Matrix3.eas).** The same idea does nothing for the sets with 16
cells (below), but the tail of ML-DSA-87 had something else in it. ZKNox's kernel for that set has its last
stage as a loop of four turns, on addresses that it computes, because the kernel is 60 bytes under the code
limit; MLDSA87Matrix2 kept the loop, and is not short of room. MLDSA87Matrix3 is MLDSA87Matrix2 with, in the
place of the loop, the last stage of ZKNox's kernel for ML-DSA-65, which is that stage in a straight line (the
two sets have the same gamma2: the same 16 cells, the same 4 bits a coefficient, the same phases): the bytes
22,970 to 24,332 of MLDSA65Matrix, with the place of the hints changed. Nothing in it is new arithmetic.

| | gas | |
|---|---|---|
| MLDSA87Matrix (ported) / MLDSA87Matrix2 / MLDSA87Matrix3, a call | 48,778 / 48,392 / **47,625** | **-767** from MLDSA87Matrix2 |
| a signature of ML-DSA-87 at the kernels: ported / Forward2 and Matrix2 / Forward2 and Matrix3 | 524,664 / 473,200 / **467,064** | **-57,600** |
| scratch copy of section 6 with MLDSA87Matrix3: MLDSA87K / H / KC / HC (the mean of the same 100 signatures) | **804,471.7 / 605,524.2 / 814,198.7 / 615,251.2** | -61,422 from now, -6,136 from Matrix2 |
| what a transaction pays there, KC / HC (K and H pay the floor) | 904,251.9 / 710,664.4 | |

It is 20,777 bytes, has no jump, and takes the calldata of MLDSA87Matrix2 and returns its bytes. That its stage
is the loop's function is not left to tests: the two stages are run alone on symbols (`follow` of the unit test:
a number for a word where it is known, an expression of the 64 words and of the hints where not; the four turns
of the loop are 1,046 instructions and 405 expressions), and each of the 128 bytes that the straight line
returns is the same expression as the loop's, with no expression that the loop did not have. Tested besides as
MLDSA44Matrix3 is (3,000 cases, seed 1, and 6,000, seed 7): the two stages alone on 3,008 + 6,016 inputs
(arbitrary words, lanes at the 32 boundaries of the index, the phases of coefficients on the boundaries of the
16 cells and in the cells 15 and 0 with hints both ways, against ref/mldsa.py) and on the 256 values of each
byte of hints; the kernel on 3,008 + 6,016 rows against ref/mldsa_k2pk.py, 352 + 656 rows the same as
MLDSA87Matrix2 and the ported kernel, the 41 vectors; 12 faults found (the 7 of the products, and 5 of the
stage: the hints read a word further, a mask of the indices a bit short, no offset, the packing a bit further,
the bytes of the hints not exchanged). Its header argues it for any calldata: eight polynomials a row, a lane of
a sum at most 32 (2^32 - 1)(2^27 - 1) = 2^64 - 2^37 - 2^32 + 32; the stage asks nothing of its input. For
tools/kernels.py, when a verifier names it:

    "MLDSA87K": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},     # MLDSA87Matrix3 0x8ae255f80e2b5047dbb2c189d318247b96da3f47

What is ported in it: everything after the products, from two of ZKNox's kernels. The six layers of the inverse
transform are the bytes 19,391 to 23,952 of MLDSA87Matrix, unchanged (4,561); the last stage is the bytes 22,970
to 24,332 of MLDSA65Matrix with the place of the hints changed (1,362): 5,923 of the 20,777 bytes. The products
are this repository's. The file is under MIT with ZKNox's notice.

**ML-DSA-65, and the rest of the tail.**

- The stage of MLDSA44Matrix3 for 16 cells: no. Their index is the top 5 bits of a phase, which a load at a
  shifted address places for nothing: the ported stage of ML-DSA-65 is 146 gas for 16 coefficients (9.4 a
  coefficient, 2,416 a row), of which 87 are the four loads with their offsets and masks, which stay. On 32
  coefficients a word the rest would lose about 23 gas for 32 coefficients: about 180 gas a row (modeled from
  the measured split). ML-DSA-65's kernel has that stage straight-line already: nothing is built for it.
- The six layers of the inverse (9,334 / 9,289 / 9,499 gas a row): nothing from narrower lanes. A phase needs
  its 64 bits: its error is below 128 q units, 2^-34 of the circle in a lane of 64 bits and an eighth of the
  circle in one of 32, and UseHint asks 1/(88 q), about 2^-29.5; and a lane of the layers before holds a
  residue times a constant of 64 bits.

## 8. What to try next, by configuration

1. The integration of section 6, by whoever holds the cores: the K, H, KC, HC programs and, for a packed key,
   6.2, with MLDSAForward2 and MLDSA44Matrix3, MLDSA65Matrix2, MLDSA87Matrix3. Its test is the vectors of those
   programs on converted keys, as the scratch copy was tested.
2. Key in calldata, floor of 64 gas a byte: the packed key (section 4), which the L2c kernels take as well as
   the ported ones (6.2), and whose t1 costs 6,047 gas less a row with MLDSAForward2.
3. Key in code, ML-DSA-87: a kill test of L1b before anything is built (the ML-DSA-87 matrix kernel with KT1d's
   products against the vectors, its constant raised), since the model puts it 20k under L2c (14k with
   MLDSA87Matrix3).
4. What is left of the row for ML-DSA-44 after section 7: the products 24,974, the six layers of the inverse
   9,334 and the last stage 4,768, of which the indices are 2,600 (four phases a word).
5. Where code can be 65,536 bytes: one program (-6.3k), a straight-line decoder (-5.8k).

## 9. The repository

Added in src/: MLDSAForward2.eas, MLDSA44Matrix2.eas, MLDSA65Matrix2.eas, MLDSA87Matrix2.eas,
MLDSA44Matrix3.eas and MLDSA87Matrix3.eas with their codes (.hex); in ref/: mldsa_k2pk.py; in units/: test_mldsa_k2.py. Nothing else of src/, tools/ or test/ was changed:
no verifier names the new kernels, so tools/kernels.py and test/Verifiers.t.sol have nothing to register yet.
Added in research/: this note, rows of DEAD-LEVERS.md (with a correction of its row on Shoup and Plantard), and
research/arith/: the 16 units and their codes, `test_arith.py` and its output (`test_arith.txt`), `test_kt10.py`
and its output (`test_kt10.txt`), `split.py` and its output (`split.txt`). In `.scratch/arith/`: `gen_k2.py`, which drafted the four sources, `deadq.py`, which
removes the words that nothing takes, `a1/`, which drafted the last stage of section 7 (`model.py`, `stage.py`
and the searches `hints.py`, `hints2.py`), and `k2/`, the scratch copy of the twelve verifiers of section 6 with
`measure.py`, `longer.py` and `vectors.py`. At the end of the session: `python3 tools/pq.py build MLDSAForward2
MLDSA44Matrix2 MLDSA65Matrix2 MLDSA87Matrix2 MLDSA44Matrix3 MLDSA87Matrix3`, then `python3 tools/pq.py check` passes (every code of src/ is
what geas assembles from its source), `python3 tools/pq.py test` has no failure on the programs that have
vectors, `forge test` passes. The whole `tools/pq.py build` was not run: it rewrites every code of src/, where
other forks were working; `check` says that it would change no byte.
