# Synthesis: lower-gas ML-DSA verification on the EVM (campaign of 2026-12-19)

Statuses are those of `CLAIMS.md`. A figure marked *modeled* is not a result.

## 1. What is now known

**The price of a verification is not its execution gas.** On Sepolia and hegota-devnet-0 a transaction pays
at least 64 gas per byte of calldata (measured, C5). With the expanded key in calldata, which is how the
ZKNox verifiers and our K, X and H programs take it, a verification pays about 1.53M / 2.67M / 4.64M gas for
ML-DSA-44 / 65 / 87 whatever it executes (C5a). The execution figures of the public comparison (0.52M to
0.87M) are a different quantity. On mainnet today (EIP-7623, 10 gas per token) the floor binds for 65 and 87
and is 55,000 gas away for 44.

**Hashing can be cut to one call, with an assumption.** MLDSA44H / 65H / 87H: 364,854 / 467,065 / 666,998
gas of execution (measured, C3), against 517,536 / 618,042 / 863,407 for the best published verifiers: the
nine or eleven Keccak permutations become one four-way call, the challenge hash being checked through two
fingerprints of its sponge state given by the KECCAK256 opcode (HINTED-SPONGE.md). An independent review could
not break it (2^256 classical, 2^170 quantum in the random permutation model: the level of ML-DSA-87's own
challenge hash), but it is an assumption on Keccak-f that FIPS 204 Verify does not need and that does not
follow from the collision resistance of Keccak-256 (REVIEW-HINTED-SPONGE.md). ZKNox withdrew a weaker
shortcut of the same family for that reason (LITERATURE.md A23, A24).

**The arithmetic of the ported kernels was near its floor, and one change of structure lowers it.** Their
stack traffic is within 0.5% of the minimum for their instruction sequences, and seven levers tried gain less
than 15,000 gas for ML-DSA-44 or lose (ARITHMETIC-RESULTS.md). What gains is to stop the transforms at
factors of degree 4 and multiply there with one `mul` and one `mulmod` a polynomial, the key's 32-bit fields
interleaved so that a mask gives an element (C10): the forward kernel goes from 16,805 to 10,758 gas, a
signature costs 34,083 / 40,902 / 51,464 gas less at the kernels (measured), and the key keeps its size.
Products of a row as one multiplication per index stay modeled at -72,000 for ML-DSA-87 (against -51,000),
untested, and cannot be combined with it.

**No published shortcut exists** for the lattice part: probabilistic checks fail on the size of q
(DEAD-LEVERS.md), and precomputation beyond the expanded key is complete (LITERATURE.md D).

## 2. Options, ranked by what a transaction pays (Sepolia and hegota-devnet-0 rules; ML-DSA-44 / 65 / 87)

The user decided on 2026-12-20 to stay with exact FIPS 204 verification: the hinted programs (H) are set aside.
All rows below are exact.

| configuration | pays per verification | once | condition | status |
|---|---|---|---|---|
| expanded key in calldata: K2, J2, ZKNox's design | 1,529,752 / 2,667,992 / 4,644,696 or more | 0 | the caller binds the key | measured rule (C5, C11) |
| packed key in calldata: KP | 1,011,608 / 1,768,920 / 3,118,936 | 0 | the caller binds the key | measured (C11) |
| key in code: KC2 | 514,547 / 638,952 / 888,836 | 32.7M / 58.8M / 104.4M | the caller binds the addresses | measured (C17) |
| key in code, junction states: JC2 | 448,248 / 572,849 / 806,708 | the same | the same; 600 more bytes of input computed by the caller | measured (C17) |
| standard key in calldata: MLDSA44 / 65 / 87 | about 3.15M / 4.83M / 7.41M | 0 | none | modeled (the rule of C5 on measured execution) |

Execution alone, key in calldata (the yardstick of the public repositories): ZKNox 517,536 / 618,042 / 863,407;
K2 454,492 / 560,407 / 785,233 (9 to 12% under); J2 378,605 / 484,740 / 693,517 (20 to 27% under) (C17).

What made the difference, in gas per ML-DSA-44 verification: our kernels (transforms stopped at degree 4,
C10) 36,000; the batched SampleInBall 5,700; Keccak1y 8,900; the last stage of the 44 row kernel 12,400; the
junction schedule on Keccak4y about 76,000.

## 3. What to try next (each with its cheapest kill test)

1. (Done, C18.) On-chain registration of a key from the standard public key: MLDSA*Register, Expand, ExpandP.
   With it a verifier's answer is FIPS 204's for the registered public key, trusting no other party, on two
   conditions (src/mldsa/README.md, Register): the code at MLDSAForward2's address is that kernel, and the expansion is right.
   Tested byte for byte and end to end, not proved: a proof (or a second, independent implementation of the
   expansion compared on chain) is what would turn "tested" into more.
2. (Done, C20.) MLDSA44JC2 and MLDSA65JC2 deployed and tested on both networks: the receipts are the
   computed figures to the unit (448,248 and 572,849), and registration from a standard public key works on chain.
3. Where code can be 65,536 bytes: one program per level, Keccak1y unrolled, both permutations in code at
   ML-DSA-87: about -2,400 to -10,000, modeled.
4. Products of a row as one multiplication per index, for ML-DSA-87 only: -20,000 modeled against the current
   kernels; kill test, the 87 row kernel with its products replaced, on the vectors.
5. Small and modeled: a second plane of the four-way state kept on the stack (-430 a call), one byte reversal
   of mu || w1 in place (-800), the memory map moved down (-150).
6. FN-DSA: the same tools (key hash and hash-to-point by junction states, Keccak4y, a key in code).
7. ML-DSA-87 with long messages under the junction schedule: a single-state permutation as a kernel for the
   slow path (one include line, a third contract).

## 4. Open questions for the user

- (Answered 2026-12-20: no assumption beyond FIPS 204; exact verification only; junction states accepted.)
- Which configuration matters: accounts that verify often (key in code) or rarely (packed key in calldata)?
- Whether to deploy a configuration on Sepolia and hegota-devnet-0 for receipts (the key's code alone is about
  33M gas for ML-DSA-44, the kernels and the verifier about 90M more, once for all keys).

## SLH-DSA-SHA2-128s (2026-12-20)

Status: measured (CLAIMS C23). `SLHDSA128s2` (geas, 16,498 bytes) costs 83,744 + 233.863 x chain steps:
521,035 at the mean of all signatures, against 523,088 for the best public verifier found (ParallaxProtocol,
Yul, commit 7790162) on the same 21 signatures, and 570,661 for the deployed `SLHDSA128s`. The margin is
0.40%: both programs make the same SHA-256 precompile calls (438,276 gas on the first signature, 84% of the
cost), and the chain step, the ladder and the tree level are ported from Parallax's MIT source. What is ours is
the raw input, the FORS reading in place and the overheads.

What remains, ranked:
1. Signer-side search of the randomizer: **built and measured** (CLAIMS C25, research/slh/signer/slhgrind.c). Standard
   signatures, no verifier changed: 443,299 gas in 2 s of search, 437,750 in 14 s, 420,475 in one run of 105 s,
   against 521,035. What is left there: a filter of single-block hashes (about 1.5 times the draws a second),
   the table of the level under the ladder to skip one tree in four of a candidate, a GPU filter. The security
   statement is argued, not proved (SLH-SCHEME.md B.5): a proof, or a published analysis, is the real gap.
2. A stateful cache of verified upper layers (research/SLH-SCHEME.md): not the stateless verifier the user
   asked for; set aside.
3. About 250 gas of unrolling left in `SLHDSA2Core.eas` (builder's estimate, not measured).
4. Formal verification (Lean), cf. lambdaclass/evm-fv-shake-slhdsa (SHAKE sets only): the user keeps it as a
   later step.

No lever was found that lowers the precompile cost while staying exact: 255 + S calls of SHA-256 on 102 or
118 bytes are forced by FIPS 205, and MAX_VERIFY_GAS = 100,000 (CLAIMS C24) is below their floor.

## ECDSA P-521 (2026-12-21)

Status: measured (CLAIMS C26, C27). The field multiplication is not the lever: five limbs of 105 bits cost about
590 gas a product and 440 a square, and no other representation was found cheaper on 256-bit words (two words
cannot hold 521 bits; three words need double-word products for every limb pair; residue systems need a base
extension for every reduction; MODEXP costs at least 500 a call). The lever is the number of multiplications:
`P521H` halves the doublings (hinted short scalars, SAC:ABGLSV05) and replaces projective formulas by affine ones
with hinted, tested slopes (4 products a doubling in place of 8, 3 an addition in place of 11): 927,918 gas of
execution against 4,092,884, and 1.56M a transaction against 4.11M where calldata has a floor of 64 gas a byte.

What remains, ranked:
1. The key's tables in contract code (as ML-DSA's C family): the standard equation u1 G + u2 Q with comb tables of
   256 points for G and for Q, 66 doublings and 132 additions, each with a hinted slope: modeled at about 0.4M
   of execution and about 0.75M a transaction; a table is 33.8 kB of code (about 52M gas once at the deposit
   price measured). Not built. Cheapest kill test: the op counts in a Python model, as ref/p521h.py's.
2. The affine routines by hand: about 2,300 gas a doubling of which 1,120 are the 80 products with their DUPs;
   the builder lists about 1% of ideas; a few percent more is plausible, not more.
3. The hint-free P521: signed windows, a 3M + 5S doubling, an inverse without MODEXP: about 8%, not built.
