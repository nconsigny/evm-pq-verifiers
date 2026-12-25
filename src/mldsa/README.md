# ML-DSA (FIPS 204)

The programs of ML-DSA-44, 65 and 87 are in `44/`, `65/` and `87/`, each with its `geas/` and its `yul/`; what the
three sets share is in `geas/` and `yul/` here (the kernels MLDSAForward and MLDSAForward2, and `lib/`). Gas is that
of the execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork). The call and its answer are
in the [README](../../README.md) of the repository.

## Which program

A verifier needs the public key expanded: a matrix of thousands of coefficients that the standard key only seeds.
Where that expansion is done, and where its result is kept, is most of the price. The two main forms:

| The key | Programs | Execution, 44 / 65 / 87 | A transaction pays |
|---|---|---|---|
| in contract code, expanded once on chain | MLDSA\*Register, then MLDSA\*KC2 | 458,112 / 567,089 / 794,973 | 514,547 / 638,952 / 888,836 |
| packed in the calldata | MLDSA\*KP | 626,072 / 804,308 / 1,156,031 | 1,011,608 / 1,768,920 / 3,118,936 |

The other forms, each described below:

| Form | Programs | Execution, 44 / 65 / 87 | A transaction pays |
|---|---|---|---|
| key in code, with junctions: 600 more bytes of input, the same answer | MLDSA\*JC2 | 379,856 / 488,593 / 699,370 | 445,867 / 569,966 / 802,989 |
| key in code, hinted hashing: one more assumption, not ML-DSA.Verify exactly | MLDSA\*HC2 | 320,120 / 430,378 / 615,316 | 382,487 / 507,763 / 714,587 |
| standard key in the calldata | MLDSA44, MLDSA65, MLDSA87 | 3.07M / 4.73M / 7.28M | the execution, and its calldata |
| expanded key in the calldata | MLDSA\*K2, MLDSA\*J2 | 454,505 / 560,420 / 785,246 (K2) | 1,529,752 / 2,667,992 / 4,644,696 |
| M' or mu given, for a context or a pre-hash | MLDSA\*J2I, JC2I, J2M, JC2M | as J2 and JC2 | as J2 and JC2 |

With the expanded key in the calldata the execution is as low as with the key in code, but a transaction pays at
least 64 gas a byte of calldata, and the key is most of it. The rest of this file says what each family is, what it
assumes and how it was measured.

## The standard key: MLDSA44, MLDSA65, MLDSA87

The input is `pk || sig || msg`, the public key and the signature as FIPS 204 encodes them.

| Program | Scheme | pk, sig (bytes) | Code (bytes) | Gas |
|---|---|---|---|---|
| MLDSA44 | FIPS 204 ML-DSA-44 | 1312, 2420 | 18,595 | 3.07M (32-byte message) |
| MLDSA65 | FIPS 204 ML-DSA-65 | 1952, 3309 | 18,598 | 4.73M |
| MLDSA87 | FIPS 204 ML-DSA-87 | 2592, 4627 | 18,597 | 7.28M |

MLDSA44/65/87 are the pure function with an empty context string (M' = 0x00 || 0x00 || M). Other contexts and the
pre-hash variants are reached through the programs that take M' (the I programs, below) or mu (the M programs): the
caller builds M' as FIPS 204 says. The standard lets M' be built outside the module that verifies, but the pre-hash of
HashML-DSA must be computed in a FIPS 140-validated module, which a caller on the EVM is not: through these programs
the pre-hash variants are the caller's computation, checked by nothing. The constant PREFIX of the cores, set to 0,
gives the internal function (units/MLDSA*Internal.eas). A longer message costs about 54k gas per 136 bytes.

## On an expanded key

The MLDSA44/65/87 programs take the standard public key. The other families take a key that is already expanded
(ExpandA(rho) transformed, t1 2^13 transformed, tr), which the verifier cannot check to be the expansion of a public
key, and whose tr it reads without computing it: the caller binds the key, by a hash of all its bytes or by the
addresses of its code. A signature can hold under a key that differs from the signer's in t1 alone.

A name says how the program is made:

| letter | meaning |
|---|---|
| X | one program, expanded key in the calldata (ref/mldsa_xpk.py) |
| K | a verifier and two kernels (the transform, the rows) that it calls at the CREATE2 addresses tools/kernels.py computes from their codes (deployer 0x4e59b44847b379578588920cA78FbF26c0B4956C, salt 0); it fails with no data if a kernel does not answer, and refuses if other code there returns as many bytes |
| H | K with hinted hashing: one more input, and one more assumption (below) |
| J | K with junctions: 600 more bytes of input, three states of the last hash, each compared in full with what the verifier computes, so that the hashes are done four at a time; 1 exactly when ML-DSA.Verify accepts and the junctions are the 600 bytes the signature fixes, no assumption (below) |
| C | the key read from the code of contracts, whose addresses the input gives |
| I | after J2 or JC2: the input ends with M', the message as ML-DSA.Verify_internal takes it, formatted by the caller |
| M | after J2 or JC2: the input ends with mu, 64 bytes, in the place of a message; nothing of the message is hashed |
| P | the key packed in the calldata, 23 bits a coefficient |
| 2 | this repository's kernels (MLDSAForward2, MLDSA44Matrix3, MLDSA65Matrix2, MLDSA87Matrix3) in place of the ported ones |

The kernels of K, H, KC, HC, KP (MLDSAForward, MLDSA44Matrix, 65, 87), the decoding of z
(src/mldsa/geas/lib/MLDSA*KZ.eas) and src/keccak/geas/lib/Keccak1x.eas are ports of ZKNoxHQ/ETHDILITHIUM's generated
code (MIT, attributed in each file; not MIT OR Apache-2.0), and K takes ZKNox's key (ref/mldsa_kpk.py). The kernels of
the "2" programs stop the transforms at factors of degree 4 and multiply there, on a key of the same size and another
content (ref/mldsa_k2pk.py, not ZKNox's): the layers of their inverse transforms are still the ported ones, and so is
the last stage of MLDSA65Matrix2 (MLDSA44Matrix3 and MLDSA87Matrix3 have one of their own). K, K2, KC, KC2 and KP hash
with src/keccak/geas/lib/Keccak1y.eas, the rounds of pq-ratchets PR #943 in the verifier's own code (one include of a
program chooses it: src/mldsa/geas/lib/MLDSAHashKeccak1y.eas, or MLDSAHashKeccak1x.eas for Keccak1x), and draw the
challenge 32 coefficients at a time, by the method of ZKNox's sampler.

Execution, mean of 100 signatures of 32-byte messages, every account cold (go-ethereum's `evm`):

| ML-DSA | 44 | 65 | 87 |
|---|---|---|---|
| ZKNox, perf/mldsa-evm-kernels b530378 (their figure) | 517,536 | 618,042 | 863,407 |
| MLDSA*, standard key | 3.07M | 4.73M | 7.28M |
| X | 796k | 1.10M | 1.20M |
| K | 502,859 | 603,789 | 846,668 |
| K2 | 454,505 | 560,420 | 785,246 |
| H (hinted) | 364,867 | 467,078 | 667,011 |
| H2 (hinted) | 316,513 | 423,709 | 605,589 |
| J2 (junctions) | 376,249 | 481,924 | 689,643 |
| KC, KC2 (key in code) | 506,466, 458,112 | 610,458, 567,089 | 856,395, 794,973 |
| HC, HC2 (hinted, key in code) | 368,474, 320,120 | 473,747, 430,378 | 676,738, 615,316 |
| JC2 (junctions, key in code) | 379,856 | 488,593 | 699,370 |
| J2I, JC2I (M' given) | 376,252, 379,859 | 481,927, 488,596 | 689,646, 699,373 |
| J2M, JC2M (mu given) | 353,801, 357,300 | 459,251, 465,811 | 688,424, 698,042 |
| KP (packed key) | 626,072 | 804,308 | 1,156,031 |

### Hinted hashing (H)

The H programs take a hint of 368 / 352 / 336 bytes that the caller computes from the key, the message and the
signature (ref/mldsa_hint.py): `key || sig || hint || msg`. With it the nine or eleven Keccak permutations of a
verification become one call of the four-way permutation: mu and the first block of SampleInBall are the standard's
computations, done together; the challenge hash is checked through two fingerprints of its sponge state that the
KECCAK256 opcode gives (research/HINTED-SPONGE.md).

These are not ML-DSA.Verify. They accept every signature that Verify accepts, given its hint, and they accept nothing
else unless someone finds a Keccak-f state with two matching fingerprints: an assumption that Verify does not need,
that does not follow from the collision resistance of Keccak-256, and that an independent review
(research/REVIEW-HINTED-SPONGE.md) puts at about 2^256 for a classical adversary and 2^170 for a quantum one if
Keccak-f is an ideal permutation: the level of ML-DSA-87's own challenge hash, above that of 44 and 65.

### Junctions (J)

The J programs take 600 bytes that the caller computes from the key, the signature and the message
(ref/mldsa_junctions.py): `key || sig || junctions || msg`. The last hash of a verification absorbs mu and
w1Encode(w1') in seven blocks (nine for ML-DSA-87), one permutation after the other; the junctions are the inputs of
three of those permutations, the second, fourth and sixth (second, fifth and eighth), 200 bytes each. Given them, the
verifier permutes four states at a time (src/keccak/geas/lib/Keccak4y.eas): the nine permutations of ML-DSA-44 and 65
are two calls of four and one of a single state (src/keccak/geas/lib/Keccak1y.eas, in the same code), and the eleven
of ML-DSA-87 are three calls of four.

These answer 1 exactly when ML-DSA.Verify accepts and the junctions are those of the signature, with no assumption: a
wrong junction makes a valid signature refused, never an invalid one accepted. The verifier computes mu and
SampleInBall itself, starts the chain from the zero state, and compares each junction on its 1,600 bits, the capacity
as the rate, with the state that it computed before it and the block: if the three comparisons hold, every state of
the chain is the standard's, by induction, and so is the challenge that it compares with the signature's. The
junctions of a signature are the only 600 bytes that are answered 1 with it (src/mldsa/geas/lib/MLDSAJCore.eas has the
proof; units/test_mldsa_j.py changes each of their 4,800 bits).

### From a standard public key (Register, Expand)

The verifiers that take an expanded key cannot tell whether its bytes are the expansion of a key. `MLDSA44Register`,
`MLDSA65Register` and `MLDSA87Register` compute a chunk of the expanded key on chain from a FIPS 204 public key
(ExpandA with RejNTTPoly, t1, tr), create the contract that holds it by CREATE2, or find it there, and return its
address: 20 bytes, or nothing. Their input is `pk || c`, the public key and the number of the chunk in one byte (one,
two or three chunks a key). An account that calls the program at its address once for each chunk of its key, keeps the
addresses it was returned, in order, and gives them to `MLDSA44KC2` or `MLDSA44JC2`, gets ML-DSA.Verify of FIPS 204,
with an empty context (for JC2, given the junctions of the signature), for that public key, trusting no other party,
on two conditions: that the code at the address of the transform kernel MLDSAForward2 is that kernel, which holds
wherever 0x4e59b44847b379578588920cA78FbF26c0B4956C is the keyless deterministic deployer and CREATE2 is EIP-1014's
(Register checks only that the call succeeds and returns 2,048 bytes: with other code there it registers a wrong key,
a finding of the audit of 2026-12-23); and that Register computes the expansion as FIPS 204 does, which is tested, not
proved (below). It must keep what the program returned to it, in a call it made itself, and nothing else: a
key-contract address that comes from its caller, an event or another contract is a key that somebody chose. The
addresses are for the "2" programs (KC2, JC2, JC2I, JC2M) only: the ported KC reads another layout, of chunks of the
same sizes.

For the verifiers whose key is in their input the same holds by a hash: `MLDSA44Expand` returns the expanded key (a
chunk, or the whole key) and `MLDSA44ExpandP` the packed key of KP, and the account keeps the Keccak-256 hash of what
it was returned: the same two conditions, and the second-preimage resistance of Keccak-256.

Registering a key executes 5.87M / 10.55M / 18.94M gas in one, two and three calls where code costs 200 gas a byte (of
which 4.24M / 7.62M / 13.54M are the code); where it costs about 1,543 the nodes of Sepolia and hegota-devnet-0
estimate 34.6M / 62.2M / 110.5M. The expansion alone executes 1.58M / 2.82M / 4.77M. Tested byte for byte against the
references on 304 public keys a level and on rejection bounds that make streams of up to 23 blocks, and end to end on
every standard vector, NIST's ACVP cases among them, through KC2, JC2, K2, J2 and KP; not proved
(research/REGISTRATION.md).

### NIST's ACVP cases (I, M)

NIST's file of ML-DSA signature verification cases (ACVP, ML-DSA-sigVer-FIPS204, pinned and checked by
ref/mldsa_vectors.py) has four groups of 15 cases a level, each case with its own public key: ML-DSA.Verify with a
context, HashML-DSA.Verify (a pre-hash, twelve hash functions), ML-DSA.Verify_internal on a given M', and the same
with mu given. All four are Verify_internal on a formatted message M', or on mu. The I programs take M' as the last
field of their input and the M programs take mu; both are J2 or JC2 otherwise, exact, with the same junctions.

They do not format M' and compute no pre-hash: the caller does. For ML-DSA.Verify M' is 0x00, the length of the
context, the context and the message; for HashML-DSA.Verify it is 0x01, the length of the context, the context, the
identifier of the hash function and the hash of the message (ref/mldsa_acvp.py does it for the tests). An M program
hashes nothing of the message and does not read tr: what it accepts is a signature of mu, and that mu is H(tr || M')
for this key's tr, and of which M', is the caller's to know. FIPS 204 lets mu be computed in another module (Algorithm
8, step 7; NIST's FAQ "FIPS 204: Computing mu", 2025-03-19) and lets M' be formatted outside the module; the pre-hash
of HashML-DSA must be computed in a FIPS 140-validated module (5.4), which a caller on the EVM is not. FIPS 204 also
says (3.6.2) that an implementation that takes keys or signatures of other lengths shall answer false: these programs
cannot see a length, since the message is the rest of the input, and keeping to the standard lengths is the caller's.
Messages are bytes, not bits. Formatting M' with a context before the call would be a copy of the input, about 3 gas
for each 32 bytes of it, and the call (not built); HashML-DSA's hashing on chain is not built either.

units/test_mldsa_acvp.py runs every case, 60 a level and 180 in all, and compares each answer with NIST's testPassed,
through four paths. Each entry below is the cases answered as NIST says, of 15 a group:

| ML-DSA-44, 65 and 87, each | pure | pre-hash | M' given | mu given |
|---|---|---|---|---|
| K2 units (units/MLDSA*K2Internal, K2Mu), the key expanded by the reference | 15 | 15 | 15 | 15 |
| J2I / J2M, the same key, the junctions of the case | 15 | 15 | 15 | 15 |
| JC2I / JC2M, the key in contracts that MLDSA*Register creates from the standard key | 15 | 15 | 15 | 15 |
| J2I / J2M, the key that MLDSA*Expand returns for the standard key | 15 | 15 | 15 | 15 |

The forge test runs the same 180 cases through the last two paths.

### What a transaction pays

Execution is not the whole price. On Sepolia and hegota-devnet-0 (measured 2026-12-19) a transaction pays

    15,000 + max(16 per non-zero byte + 4 per zero byte + execution, 64 per byte of calldata)

and the nodes refuse a gas limit one unit under it. With the expanded key in the calldata the second term wins,
whatever is executed: that is the case of K, K2, H, H2, X, and of the design they are compared with.

- **C**: `a_1 || .. || a_n || sig || [hint ||] msg`, one, two or three addresses of 20 bytes. The key is cut at whole
  rows into chunks of at most 24,575 bytes, each the code of a contract after one byte 0x00 (tools/keyblob.py). Code
  costs about 1,543 gas a byte on those networks: 32.7M / 58.8M / 104.4M once for a key.
- **P**: `pkey || sig || msg`, pkey of 13,120 / 24,064 / 43,840 bytes: A at 23 bits a coefficient and t1 as FIPS 204's
  public key has it (ref/mldsa_pkey.py). It unpacks row by row and transforms t1 itself: more execution, which the
  floor does not charge.

| a transaction pays, ML-DSA | 44 | 65 | 87 | once |
|---|---|---|---|---|
| K, K2: expanded key in calldata | 1,529,752 | 2,667,992 | 4,644,696 | - |
| KP: packed key in calldata | 1,011,608 | 1,768,920 | 3,118,936 | - |
| KC: key in code | 562,891 | 682,274 | 950,454 | the key's code |
| KC2 | 514,547 | 638,952 | 888,836 | the key's code |
| J2: expanded key and junctions in calldata | 1,568,152 | 2,706,392 | 4,683,096 | - |
| JC2 (junctions) | 445,867 | 569,966 | 802,989 | the key's code |
| HC (hinted) | 430,770 | 551,178 | 776,158 | the key's code |
| HC2 (hinted) | 382,487 | 507,763 | 714,587 | the key's code |

The KC2, JC2 and HC2 figures are the least gas with which the nodes of both networks answer 1 to the call of one
vector, the programs and the key given as code overrides (one gas less: out of gas); the others are the rule on the
bytes of real inputs, with the nodes' count of an account's first access (3,000, and 100 more a read of code than the
local `evm`). JC2's figures are of that rule too (units/mldsa_2_gas.py), since the change of 2026-12-23 that took
about 2,400, 2,800 and 3,900 gas off the J programs; the nodes answered 1 at 448,248, 572,849 and 806,708 before it.
Each program takes 13 gas more than in this table since 2026-12-24 (a refusal reverts). What is deployed is in
research/deployments/README.md.

research/CLAIMS.md has the measurements, research/SYNTHESIS.md the options and what was tried and does not work
(research/DEAD-LEVERS.md).
