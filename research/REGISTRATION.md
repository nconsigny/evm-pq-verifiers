# Registration: the expansion of a standard ML-DSA public key on chain

Arithmetic fork, 2026-12-20. Asked by the coordinator after the user's decision to claim FIPS 204 compliance
without the condition "the caller expanded the key correctly". Statuses as in CLAIMS.md: proved | measured |
modeled | conjectured | refuted. Nothing was deployed and no key was used; what is said of networks comes from
read-only calls.

## 1. What is built

A verifier that takes an expanded key trusts its bytes (K2, J2, KP: the key in the input; KC2, JC2: the key in
the code of contracts). Nine programs now compute those bytes from a public key of FIPS 204, pk = rho || t1.
Their input is pk || c, one byte after the key; n is the number of chunks of ref/mldsa_ckey.py (1, 2, 3).

| program | c | answer | bytes of code | calls |
|---|---|---|---|---|
| MLDSA44Expand, 65, 87 | below n | the chunk c of `mldsa_k2pk.expand(pk)` (`mldsa_ckey.chunks`) | 14,526 | MLDSAForward2 (STATICCALL) |
| | n | the whole expanded key, 21,216 / 38,112 / 67,680 bytes | | |
| MLDSA44Register, 65, 87 | below n | 20 bytes: the address of the contract whose code is 0x00 and that chunk, created if it is not there | 14,665 | MLDSAForward2, one EXTCODEHASH twice, one CREATE2 |
| MLDSA44ExpandP, 65, 87 | 0 | the packed key `mldsa_pkey.from_pk(pk)`, 13,120 / 24,064 / 43,840 bytes | 6,529 | nothing |

Any other input (another length, another c) has no bytes for its answer, and the call does not fail. Every
string of the length of a key is a key. `ref/mldsa_register.py` is the reference of the answers (`expanded`,
`packed`, `register`, `registered`, `addresses`, `holds`).

Sources: `src/mldsa/geas/lib/MLDSAExpand.eas` (ExpandA and tr on `lib/Keccak4y.eas`, with two hooks for the layout),
`src/mldsa/geas/lib/MLDSAExpandKey2.eas` (the key of ref/mldsa_k2pk.py), `src/mldsa/geas/lib/MLDSAExpandKeyPacked.eas` (the packed
key), `src/mldsa/geas/lib/MLDSARegister.eas` (the creation), and nine files of parameters. Units:
`units/MLDSA44ExpandRejections.eas`, 65, 87 (A_BELOW = 2^22) and `units/MLDSAExpandSix.eas` (the conversion
alone).

Where the programs are, if the deterministic deployer creates them with the salt 0 (`tools/kernels.py`):

| program | address |
|---|---|
| MLDSA44Expand | 0xe1a070a325ec27031979ccd784e71e0d31f8e67b |
| MLDSA44Register | 0xdbbf4e3cf329fd4321e7f3cb90a864b9a269a9c9 |
| MLDSA44ExpandP | 0x7fa39e9232e223dffa9cdade5b36bd0a2a21e9fb |
| MLDSA65Expand | 0x5d1786382b145616c5f310f1cb6534979912af0d |
| MLDSA65Register | 0x52f0cc7f2c55c1784e74c90ae4a68d83313f2c55 |
| MLDSA65ExpandP | 0x42dbd37da598bccbae6a966c1cb96235e9d81e25 |
| MLDSA87Expand | 0x30c70ab5c38302cd379582dc8df83994f65b2642 |
| MLDSA87Register | 0xfe34b977a12f2af14cbded219678ae8c83a16ac3 |
| MLDSA87ExpandP | 0xc84407018cd8685667679959afbad5e4286a80da |

These addresses are functions of the codes: they change with any byte of a source that changes a code.

## 2. What it gives

Let R be the address of MLDSA44Register (65, 87).

**The key in code (KC2, JC2).** An account that calls R with pk || c for each chunk c, takes an answer only if
it is 20 bytes, and keeps those addresses in the order of the chunks, then gives them to MLDSA44KC2 or
MLDSA44JC2 before a signature and a message, gets ML-DSA.Verify of FIPS 204 for pk, trusting no other party, on
two conditions: the code at MLDSAForward2's address is that kernel (Register checks only that the call succeeds and
returns 2,048 bytes; the audit of 2026-12-23 registered a wrong key with other code there), and the expansion is
right (tested, not proved).

- What the account must do: keep what R returned to it, in a call that it made itself (or the hash of it).
  Nothing else.
- What it must not do: take the address of a key contract from anywhere else (its caller, an event, another
  contract, a computation off chain that it does not redo). KC2 and JC2 trust the code at the addresses that
  they are given; R is the only thing that knows what that code is.

Why it holds, each step with its status:

| id | step | status | evidence |
|---|---|---|---|
| R1 | R returns 20 bytes only after it has read that the code at that address has the hash of 0x00 \|\| chunk, the chunk being what its own expansion left in memory | proved (reading of `%Register`: the two `jumpi @Registered` follow `extcodehash`, `eq` on H = keccak256 of the bytes at OUT - 1) and measured (section 4, items 7 and 8) | `src/mldsa/geas/lib/MLDSARegister.eas` |
| R2 | The expansion is the standard's: for every pk, the bytes at OUT are `mldsa_k2pk.expand(pk)` cut by `mldsa_ckey.chunks` | measured, not proved: byte for byte on every key of section 4; the arithmetic of each step is argued in the headers for any input (R3 to R5) | `units/test_mldsa_expand.py` |
| R3 | The conversion of a polynomial of ExpandA to its 64 elements is exact for any lanes below 2^23: `(V k mod 2^256) mod Q` is the sum of the four coefficients by the four weights | proved (header of `lib/MLDSAExpandKey2.eas`: the products with i + j above 3 are multiples of 2^256, the others add to less than 2^240) and measured (the 193 constants recomputed from the zetas; saturated lanes) | test items 1 and 2 |
| R4 | `%ExpandCanonical` is the residue of each lane below 2^27; the lanes that MLDSAForward2 returns for inputs from 1 to Q are below 2^27 | proved (header: BARRETT) on the kernel's own bound (its header, by intervals on its code: `units/test_mldsa_k2.py`) | - |
| R5 | RejNTTPoly: a candidate is the 23 low bits of three bytes, taken if below Q, in the order of the stream, as many blocks as it takes | measured: keys searched for with a candidate equal to Q and to Q - 1, dropped candidates on block boundaries; bounds 2^21, 2^22, 2^23 - 2^17, 2^23 against the references changed the same way (streams of 5 to 22 blocks) | test items 4 and 6 |
| R6 | The code of a contract that starts with 0x00 cannot change: it runs nothing | proved from the EVM's rules (a contract's code changes only if it runs SELFDESTRUCT, and not even then since EIP-6780) | - |
| R7 | For a key that `expand` made, KC2 and JC2 answer as ML-DSA.Verify on pk | measured by the other agent's tests of those families, and here end to end (item 8) | `units/test_mldsa_2.py`, `test_mldsa_j.py`, section 4 |
| R8 | R is the program of this repository on any chain where it is at its address: the address is a function of its code (CREATE2 of the deterministic deployer), and an account that has no code there answers no bytes, which the account refuses | proved from CREATE2's rule, given collision resistance of Keccak-256 | `tools/kernels.py` |

**The key in the input (K2, J2, KP).** The same by a hash: the account calls MLDSA44Expand with pk || n
(MLDSA44ExpandP with pk || 0) once, keeps the Keccak-256 hash of what is returned, and later gives MLDSA44K2 or
MLDSA44J2 (MLDSA44KP) only a key that has that hash. Measured end to end as the other (item 8).

Two things to know.

- A chunk that has no t1 depends on rho alone: two keys of the same rho have the same first chunks, at the
  same addresses (measured: item 7). Nothing follows for the claim: a contract is what its code is.
- A static call of R for a chunk that is not registered fails and takes all the gas that it was given (CREATE2
  is refused there); for a chunk that is registered it returns the address. An account that only wants to
  read can so read, and one that registers must use a call that can change the state.

## 3. How it is computed

`src/mldsa/geas/lib/MLDSAExpand.eas` says it in full. In short:

- **Four states, each with a job.** Keccak4y permutes four states at once (46,834 gas). Each state runs a
  stream of SHAKE128, or, for the state 3 when the end of the key is asked for, absorbs the key for tr
  (SHAKE256). A state that completes its polynomial starts the next stream in the same round, whatever the
  others are at. With streams of 5 blocks the permutations are 5 for every four "jobs", tr counting for 2, 3
  or 4: 25 (ML-DSA-44); 25, 20, whole key 45 (65); 30, 30, 25, whole key 75 (87). Since every job is a multiple
  of 5 permutations, that is the least that four states allow with tr kept in one state.
- **A stream** is read 8 candidates at a time when the 8 are below Q and 8 are needed, one by one if not; the
  coefficients are written 8 bytes each from the end of 2,048 bytes, so that a word read anywhere has four of
  them in its lanes. About 11,500 gas a polynomial with its start.
- **The elements** (the two last layers of the transform undone, and a quarter): one `mul` and one `mod` a
  field, 256 stores from the last field to the first. 7,000 gas a polynomial.
- **t1**: the key is written once in the reverse order of its bytes, so that any 32 bytes of it are read as a
  little-endian number; a multiplication spreads four fields of 10 bits; MLDSAForward2 transforms Q - t1 2^13;
  each lane is reduced by a multiplication and a shift. 22,000 gas a polynomial, 10,758 of them the kernel's.
- **tr**: 17 lanes of the reversed key are added to the state 3 before each of the first 10, 15 or 20
  permutations: about 650 gas a block, and no permutation of its own.

Levers looked at and not built (all figures modeled, none measured):

| lever | what it would save | why not |
|---|---|---|
| A state that is alone in a round permuted by Keccak1y (21,406) instead of Keccak4y | 127,000 gas where a stream is alone for 5 permutations: the last chunk and the whole key of ML-DSA-65, the two first chunks of ML-DSA-87; 1.2% of a registration at 200 gas a byte of code, 0.3% at 1,543 | 4,500 bytes of code and a second layout of the state; nothing for ML-DSA-44 |
| tr moved from state to state, so that 23 permutations do for ML-DSA-44 (90 state-permutations of 92) | 94,000 gas (6%) | the state of tr has to be parked and put back; one more thing to get exactly right |
| The 7 groups of a block unrolled | about 1,300 gas a polynomial (1.3%) | 1,000 bytes of code |

Dead (refuted by a short computation, recorded so that nobody tries again):

| lever | dead because |
|---|---|
| The four candidates of a word spread to its lanes by one multiplication | the places of the lanes fix the four powers of two of the multiplier, and the copy of the candidate 2 that is not shifted (bit 48) then overlaps the lane at 64: two multiplications are the least (`%ExpandSpread`) |
| The conversion read straight on candidates at 24 bits, without lanes | the triangular system needs the products with i + j = 3 to stay below 2^256 and those with i + j = 4 to be multiples of 2^256: a spacing of 48 bits or more |
| Four lanes packed at 23 bits by one multiplication (the packed key) | the copy of the lane 1 at 64 bits above the window overlaps the fields 2 and 3 for any place of the window that fits in 256 bits; shifts and masks instead (`%ExpandPack4`) |
| Clearing the bit 23 of a candidate as a fault to test | not a fault: with either of the two masks left out the other one corrects it (the group is read one by one); only both together change an answer, with probability about 3 in 100,000 a group |

## 4. Exactness: what was run

`.venv/bin/python units/test_mldsa_expand.py 300 1` (about two and a half minutes on 16 cores; output kept
in `.scratch/arith/reg/test_300_1.txt`). All measured.

1. The 193 constants of the conversion, recomputed from the zetas, are the pushes of `units/MLDSAExpandSix`;
   the weights are `six(intt())` of each coefficient alone, for the 256 of them. No program has an instruction
   that reads or writes storage, sends value, calls another contract than its kernel, or destroys itself.
2. The conversion alone: 1,200 polynomials (below Q, 23 bits, all 2^23 - 1, all Q - 1, the ends, one
   coefficient, one element saturated, zero), 8,754 gas each with its copy of the input.
3. 304 public keys a set, every chunk, the whole key and the packed key byte for byte the references', tr
   hashlib's: 189 of random bytes, 32 of a key generation, 16 of each of t1 zero, t1 all 1023, t1 of 0 and
   1023, rho zero, rho 0xff (the other part at random), and the keys whose bytes are all zero, all 0xff, all
   0x01. 1,303 / 2,149 / 4,328 candidates dropped in all; no stream of more than 5 blocks. A second run with
   another seed (`300 2`) passes the same way.
4. Keys searched for (848 / 1,137 / 1,683 values of rho tried): a candidate equal to Q, one equal to Q - 1, a
   dropped candidate that ends a block, one that starts a block, three dropped candidates in a stream.
5. 791 / 789 / 787 inputs refused by the three programs: every other last byte, other lengths. No bytes, no
   failure, less than 200 gas.
6. Other bounds, the references changed the same way: 2^22 (`units/MLDSA*ExpandRejections`, 104 keys a set,
   streams of 8 to 11 blocks), 2^21 (28 keys, 16 to 23 blocks), 2^23 - 2^17 (28 keys: one candidate in 64
   dropped, which puts the last coefficients anywhere in a group), 2^23 (28 keys: nothing dropped).
7. Registration, the program at its own address and each run from the state that the one before left
   (`pq.run_at`: `evm run --receiver --prestate --dump`): 6 keys a set; the address is the rule's, the code is
   tools/keyblob.py's; a second registration returns the same address and leaves the state as it was; 0 / 1 / 2
   chunks shared by two keys of the same rho; nothing returned nor created for the inputs that are refused
   (the whole key among them), at 22 / 44 / 66 gas limits below the least that registers (found by bisection),
   and at an address that has a nonce; no answer without the kernel.
8. End to end: the 48 / 47 / 50 vectors of vectors/MLDSA44.json (65, 87) that have a whole key (13 / 12 / 13 that
   hold; NIST's ACVP cases among them), 9 / 8 / 8 keys registered, and 52 / 54 / 48 signatures made and changed
   here (13 / 9 / 10 more keys): KC2 and JC2 on the addresses returned, K2 and J2 on the whole key returned, KP on the packed key
   returned, and the verifier on the standard key, all answer as ref/mldsa.py (and dilithium-py for those made
   here). The same vectors are `vectors/MLDSA*Register.json`, run by `tools/pq.py test` (48 programs with
   vectors, 0 failures) and by `forge test` (51 passed: `test_MLDSA44Register`, 65, 87 run KC2, JC2, K2 and J2
   on each vector; `test_MLDSA44ExpandP`, 65, 87 run KP; the Solidity side also checks the address rule, the
   code, a static call before and after, and a call with too little gas).
9. Faults, 16 for each set, each found by the check named: a constant of the conversion; its quarter; the bound
   Q + 1 and the bound Q - 1 (found by the keys of 4 and by no other key); 8 candidates taken without the
   test of the bound; 8 taken when 7 are left (found with the bound 2^23 - 2^17, on 6 to 8 keys of 8); a block
   of 6 groups; the row and the column exchanged; SHAKE128's padding; two elements of the matrix exchanged;
   the odd elements of t1 taken from the even ones; the sign of t1; t1 not reduced; SHAKE256's padding; 8
   bytes of tr; one block less for tr.

Repository checks at the end: `python3 tools/pq.py build` (65 programs), `check` passes, `test` has 0
failures on 48 programs, `forge test` 51 passed; `units/test_mldsa_c.py`, `test_mldsa_j.py` and
`test_mldsa_p.py` run at 40 cases without failure. Of the 470 files that were there before (sources, codes,
units, references, tools, tests, vectors, notes), 465 are byte for byte what they were
(`.scratch/arith/reg/before.sha256`): every code and every source among them. The five others were extended
(tools/pq.py, tools/kernels.py, tools/keyblob.py, test/Verifiers.t.sol, and research/DEAD-LEVERS.md by four
rows) and are what they were once what was added is taken out (`.scratch/arith/reg/additions.py`).

## 5. Gas

Execution, go-ethereum 1.16.8's `evm` under Cancun's rules, mean of 304 keys (least to most), the kernel's
account cold. Measured.

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Expand, chunk 0 | 1,576,629 (1,572,613 to 1,582,033) | 1,544,750 (1,540,237 to 1,548,823) | 1,800,051 (1,796,091 to 1,806,453) |
| Expand, chunk 1 | - | 1,281,710 (1,279,578 to 1,288,056) | 1,800,175 (1,796,091 to 1,805,511) |
| Expand, chunk 2 | - | - | 1,640,176 (1,636,748 to 1,646,168) |
| Expand, the whole key | 1,576,629 | 2,824,618 (2,818,915 to 2,831,161) | 4,765,093 (4,757,389 to 4,776,229) |
| ExpandP | 1,500,580 (1,496,564 to 1,505,984) | 2,709,633 (2,703,930 to 2,716,176) | 4,606,299 (4,598,595 to 4,617,435) |
| Register, by chunk (6 keys) | 5,871,641 | 5,820,105 + 4,729,594 | 6,288,857 + 6,289,422 + 6,362,112 |
| Register, a key | 5,871,641 | 10,549,699 | 18,940,392 |
| of which code at 200 gas a byte | 4,243,400 (21,217 bytes) | 7,622,800 (38,114) | 13,536,600 (67,683) |
| Register again (nothing created) | 1,585,928 | 1,553,965 + 1,290,838 | 1,810,215 + 1,810,080 + 1,652,896 |
| least limit of a registration that uses U | U + 67,291 | U + 66,986, U + 53,864 | U + 70,343, U + 70,343, U + 74,005 |

The last line: CREATE2 is given all the gas that is left but a 64th, so a registration needs a limit above
what it uses by a 63rd of what the creation takes (measured by bisection on one key a set: 5,938,304 for
5,871,013 used). With less, the program returns no bytes and nothing is created.

What a transaction pays where code costs 200 gas a byte and a transaction is limited to 16,777,216 gas
(mainnet's rules; modeled from the table: 21,000, 16 gas a byte of the input, and the execution):

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| a call of Register, by chunk | 5.91M | 5.87M, 4.78M | 6.35M, 6.35M, 6.42M |
| a key | 5.91M | 10.65M | 19.13M |
| below 16,777,216 | yes | each call, and the two together | each call; not the three together |

So each call stays well below the limit in execution (the largest limit that a call needed is 6,436,274), and
a key of ML-DSA-87 takes two transactions at least.

Where code costs about 1,543 gas a byte (CLAIMS C7), the nodes' own figures, `eth_estimateGas` with the
program and its kernel as code overrides, from 0x00..aa, on 2026-12-20
(`research/tools/register_estimate.py`). Measured, the same on Sepolia (chain 11155111, block 12,376,859) and
on hegota-devnet-0 (chain 705632405, block 44,085); `eth_call` with the same overrides returns the address of
the rule for the six chunks on both.

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| a call of Register, by chunk | 34,567,272 | 34,398,270, 27,763,628 | 36,295,145, 36,296,106, 37,910,864 |
| a key | 34.57M | 62.16M | 110.50M |

Each of those is above 16,777,216. `eth_call` on Sepolia with an explicit gas says what happens: with
16,777,216, 16,777,217 or 20,000,000 the answer is no bytes (the expansion runs, the creation cannot be paid,
nothing is returned, as designed), and with 36,000,000 it is the address. Whether a transaction of that size is
accepted there is not something this task could try (nothing is deployed). What the chains show (read-only,
measured on 2026-12-20): on Sepolia, in the 150 blocks before 12,376,892, 4 transactions used more than
16,777,216 gas, among them 0x205207a1..73e2, which created a contract of 21,344 bytes for 33,450,718 gas
(1,567 gas a byte, all told), the size of a key contract of ML-DSA-44; on hegota-devnet-0, in the 300 blocks
before 44,162, one did (0xee02e7fa..8192, 20,013,420 gas). So those networks mine transactions above that
limit today, and a registration call is of the size of one that was mined. Status of "a registration would be
accepted there": conjectured from that, not tried.

## 6. Doubts, and what is not done

- R2 is measured, not proved: no proof that the program is `expand` for every key. What is argued for every
  input is the arithmetic of each step (R3, R4) and the bounds of memory; the control flow (which candidate
  goes where) is tested, at five bounds.
- Termination. FIPS 204's RejNTTPoly has no bound on the blocks of a stream, and neither has the program: a key
  whose stream needed many more blocks would cost more gas, in proportion. None is known that needs a sixth
  (it takes 25 dropped candidates in 280, each of probability 1 in 1,024).
- `tools/pq.py`'s `run` does not apply its `gas` when it is given `accounts`: go-ethereum's `evm run` takes the
  limit of the prestate's genesis, which `run` writes as 10^10. So the tests of the other families that give
  a gas limit below what a verifier takes, with kernels there ("with less gas than it takes, the call fails
  or answers 1": `lacking` in units/test_mldsa_c.py, and the like in test_mldsa_j.py), run with all the gas
  and prove nothing about limits. Not changed here (it is not an addition); `run_at`, added here, applies its
  limit, and the tests of the registration use it. To be fixed by whoever owns those tests.
- A value sent to a registration program stays there: it has no instruction that sends anything.
- The registration is not tried on a network. Section 5 says what the nodes answer to calls and estimates.
- The programs depend on MLDSAForward2 at its address for t1, as KC2 and JC2 do. ExpandP depends on nothing.
- A fork that changed the cost or the rules of CREATE2, EXTCODEHASH or of code deposit would change the gas,
  not the answers: an address is returned only after the code has been read.
- The whole key of ML-DSA-87 is 67,680 bytes of return data and 84,064 bytes of memory in one call (4.77M gas):
  fine for a call, and for a transaction where the limit allows it.

## 7. The repository

Added: `src/mldsa/geas/lib/MLDSAExpand.eas`, `MLDSAExpandKey2.eas`, `MLDSAExpandKeyPacked.eas`, `MLDSARegister.eas`;
`src/mldsa/44/geas/MLDSA44Expand.eas`, `MLDSA44Register.eas`, `MLDSA44ExpandP.eas` and the same for 65 and 87, with their
codes; `units/MLDSA44ExpandRejections.eas`, 65, 87 and `units/MLDSAExpandSix.eas` with their codes;
`units/test_mldsa_expand.py`; `ref/mldsa_register.py`, `ref/mldsa_r_vectors.py`;
`vectors/MLDSA44Register.json`, 65, 87; `research/tools/register_estimate.py`; this note.

Extended, by additions only: `tools/kernels.py` (the six programs that call MLDSAForward2), `tools/keyblob.py`
(`registered`, `register_address`, `registered_key`, `--registered`), `tools/pq.py` (`run_at`, the vectors of a
registration program), `test/Verifiers.t.sol` (six tests).

Drafting scripts, not in the repository: `.scratch/arith/reg/` (`model.py`, `emit.py`, `gen.py`, `headers.py`,
`write.py`, the outputs of the tests and of the nodes).
