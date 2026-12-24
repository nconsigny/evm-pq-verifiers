# Brief: SLH-DSA-SHA2-128s on the EVM, the best exact verifier

Written by the main session, 2026-12-20. The user's words: "now let's focus on SLH-DSA-128s, use crypto
researcher profile and top capacities to find the best optimisations and let's write one in geas".

## The objective and the contract

The cheapest verifier of FIPS 205 `slh_verify` for SLH-DSA-SHA2-128s (pure, empty context: M' = 0x00 || 0x00
|| M), in geas, that is exact: it answers 1 for exactly the (pk, M, sig) that FIPS 205 accepts. No assumption
beyond the standard's, no probabilistic check. The user wants to be able to say "FIPS compliant", and wants
NIST's ACVP cases to pass. An extra input computed by the caller is allowed only if the answer stays
unconditionally sound, and must be flagged as changing the interface. Standard keys (32 bytes) and standard
signatures (7,856 bytes).

Parameters: n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, w = 16, len = 35 (32 + 3), m = 30.
Hashes: all SHA-256 with the 64-byte block PK.seed || 0^48 first, then the 22-byte compressed address, then
the payload: F 102 bytes, H 118 bytes, T_len 646 bytes, T_k 310 bytes; H_msg is MGF1-SHA-256.

## The machine

The EVM: 256-bit words. add, sub, and, or, xor, not, shl, shr, lt, gt, eq, byte: 3 gas. mul: 5. Every operand
brought to the stack: 3 (push, dup, mload after its pushed offset), push0 and `gas` 2, pop 2, jumpdest 1, jump
8, jumpi 10, mstore and mstore8 3. SHA-256 is the precompile at address 2: STATICCALL 100 (a precompile is
always warm) + 60 + 12 per 32-byte word of input, started from the standard IV every time (no midstate), one
hash a call. KECCAK256 is an opcode but is not SHA-256. Code of a program at most 24,576 bytes on mainnet.
On Sepolia and hegota-devnet-0 a transaction pays 15,000 + max(16 per non-zero byte + 4 per zero byte +
execution, 64 per byte of calldata): for 7,920 bytes of input the second term is 506,880, so execution counts.

## Where we are

`src/slhdsa/geas/SLHDSA128s.eas` with `src/slhdsa/geas/lib/SLHDSACore.eas` (672 lines, 1,108 bytes of code), deployed on both
networks: 550,622 to 579,503 gas for a signature that holds (it depends on the digits of the seven one-time
signatures); a verification sent as a transaction used 709,191 gas. The best other public verifier we know
(glaux-eth/slh-dsa-verifier, LITERATURE.md E19) is at 831,665 median.

One valid signature of a 32-byte message, by instruction (measured, `evm run --trace`):

    45,123 instructions; 2,086 STATICCALL (about 435,000 gas: 100 + 108 for most of them)
    everything else: 125,938 gas, 60 a hash:
    PUSH1 17,102 (51,306)   MSTORE8 2,075 (6,225)   ADD 1,780 (5,340)     MUL 1,022 (5,110)
    JUMPI 499 (4,990)       SWAP1 1,526 (4,578)     DUP1 1,481 (4,443)    POP 2,140 (4,280)
    PUSH0 2,094 (4,188)     GAS 2,086 (4,172)       JUMP 491 (3,928)      DUP4 1,008 (3,024)
    JUMPDEST 2,818 (2,818)  PUSH2 808 (2,424)       MSTORE 782 (2,364)    AND 558, OR 534, SHR 528, XOR 498
    CALLDATACOPY 234 (1,480)   PUSH5 483

So the precompile is 78% and cannot be avoided by an exact verifier (one hash a call, each chain step depends
on the one before); the program's own instructions are 22%, 60 gas a hash, where a chain step needs by my count
about 28 (its six arguments and `gas`, the byte of the address that changes, the flag popped, a jumpdest).

## What is known from this campaign (read before proposing)

`research/DEAD-LEVERS.md` (a midstate for PK.seed is impossible with the precompile; "sound advice" for SHA-2
hashing has no analogue of the Keccak fingerprint), `research/LITERATURE.md` (rows on SLH-DSA: E19 and around,
D for verification shortcuts), `research/CLAIMS.md`. The geas verifier of leanSPHINCS, a relative of this one
on Keccak, is at /projects/lean-sphincs-shell-4-geas/evm/src/LeanSphincsCore.eas: its ladder (a chain enters
the unrolled steps at the place its digit gives, no loop counter), its digit sum on lanes, and its branch-free
placing of a node and its sibling are the kind of trick wanted; some are already in SLHDSACore.eas.

## What a researcher delivers

Claims with status (measured / modeled / proved / refuted), each lever with its gain in gas against the figures
above, the cheapest kill test and its result. A straight-line or looped geas unit measured with `evm run` is
the standard of evidence for a unit cost (tools in `.scratch/BRIEF.md`; `research/arith/test_arith.py` shows
how units were measured; `ref/slhdsa_ref.py` is a plain FIPS 205 verify; Python at `.venv/bin/python`).
Do not edit files outside the one you are told to write and your own directory. Do not run git.
