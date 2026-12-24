# pq-evm-verifiers

EVM verifiers of signature schemes, written by hand in [geas](https://github.com/fjl/geas), the assembler of Ethereum's
system contracts: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and ECDSA on P-521 (FIPS 186-5); FN-DSA as Thomas Pornin's
fn-dsa anticipates FIPS 206, which is not published; and SHRINCS, a draft BIP. Which programs compute a standard's
function exactly, and under what conditions, is said with each; the audit of 2026-12-23 is summed up below.

## The call

Every verifier is a contract with no storage and no ABI. The programs of the first table below take

    pk || sig || msg

the public key and the signature in the encoding of the scheme's standard, at their standard lengths, and the
message, which is the rest of the input (P521 takes a digest in place of the message, and P521H hints after it).
Such a program returns one word, 1, if the signature is one of the message for that key. If it is not, whatever the
input is (too short, badly encoded), the call reverts, with the word 0 as its data. The length of the signature is
not given: a signature of another length moves the place where the message starts, and the input is then read as the
signature of the standard length and the rest. The families of "ML-DSA on an expanded key" take the inputs that
their letters say.

| The call | Its data | Meaning |
|---|---|---|
| succeeds | the word 1 | a signature |
| reverts | the word 0 | not a signature |
| fails | nothing | no answer: too little gas, or a kernel that is absent or ran out of gas |

A caller should ask for the success of the call and for the word 1: a call to an address with no code succeeds too,
and returns nothing. A caller that is to go on after a bad signature must handle the call that fails.

Until 2026-12-24 these programs returned the word 0 for what is not a signature, in a call that succeeded, and **the
contracts under Deployments still do**. A caller that looks at nothing but the success of the call accepts every
signature there. A proof frame of EIP-8141 is such a caller ("the claim holds if and only if the call succeeds,
whatever it returns"): never name one of those addresses as the verifier of a claim. The programs of src/ refuse in a
proof frame (units/test_refusals.py), but none is made for one: a frame gives its verifier the key and the message
first and then the proof, and those bytes would be read as the input above. A true claim is refused, and one that
passed would say nothing of the message that it names.

## Layout

    src/SCHEME/geas/Name.eas     a verifier; Name.hex beside it is its runtime code, as geas v0.3.3 assembles it
    src/SCHEME/geas/lib/*.eas    what several verifiers include: constants and macros, no code of their own
    src/SCHEME/yul/Name.yul      the same verifier in Yul, for nine of them and their parts, to measure what geas
                                 gives (research/yul/README.md); Name.hex is its code, as solc 0.8.38 compiles it
    src/SCHEME/yul/lib/*.yul     what several of those include
    units/                       parts run alone (units/Name.eas; units/yul/Name.yul), and the tests
    ref/                         reference code in Python, and what writes the vectors
    vectors/Name.json            the vectors of the program Name: {"name", "pk", "sig", "msg", "valid"}, in hexadecimal
    tools/pq.py                  build, check, run, test; tools/yul.py for the Yul; tools/layout.py says where files are

SCHEME is `mldsa`, `fndsa`, `slhdsa`, `shrincs` or `p521`, and `keccak` for the permutation, which ML-DSA and FN-DSA
both use. ML-DSA has a folder for each parameter set, `src/mldsa/44/`, `65/` and `87/`, each with its own `geas/` and
`yul/`; what the three sets share is beside them, in `src/mldsa/geas/` and `src/mldsa/yul/` (the kernels MLDSAForward
and MLDSAForward2, and `lib/`). A name is unique across the schemes and says its scheme and its set, so the tools take
a program by its name alone (`python3 tools/pq.py test MLDSA44`). The deployed contracts are geas codes: no Yul code
is deployed.

    python3 tools/pq.py build            # needs geas v0.3.3 (GEAS=path/to/geas)
    python3 tools/pq.py test             # needs go-ethereum's evm (EVM=path/to/evm)

The sources are written as those of lean-sphincs are: every instruction is followed by the stack that it leaves,
top first, and geas checks these comments; `tools/pq.py build` fails if geas has anything to say. geas follows the
stack only through the code it reaches without a computed jump: of a program made of routines it reads the code
before the first call and the first routine. units/slhdsa_comments.py, units/slhdsa2_comments.py and
units/p521h_comments.py have it read the rest for the SLH-DSA programs and for P521H (with the routines of
src/p521/geas/lib/P521Field.eas that P521H places); the other programs that have routines are not covered that way.

`forge test -vv` deploys each code and runs the same vectors in Foundry (test/Verifiers.t.sol).

## The verifiers

Gas is that of the execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork).

| Program | Scheme | pk, sig (bytes) | Code (bytes) | Gas |
|---|---|---|---|---|
| MLDSA44 | FIPS 204 ML-DSA-44 | 1312, 2420 | 18,595 | 3.07M (32-byte message) |
| MLDSA65 | FIPS 204 ML-DSA-65 | 1952, 3309 | 18,598 | 4.73M |
| MLDSA87 | FIPS 204 ML-DSA-87 | 2592, 4627 | 18,597 | 7.28M |
| FNDSA512 | FN-DSA-512 (provisional, see below) | 897, 666 | 9,099 | 0.78M to 0.95M |
| FNDSA1024 | FN-DSA-1024 (provisional) | 1793, 1280 | 10,123 | 1.57M to 1.77M |
| SLHDSA128s | FIPS 205 SLH-DSA-SHA2-128s | 32, 7856 | 1,129 | 0.55M to 0.58M |
| SLHDSA128s2 | FIPS 205 SLH-DSA-SHA2-128s, written for gas | 32, 7856 | 16,512 | 0.50M to 0.53M |
| SLHDSA128s2I | the same, given M' (slh_verify_internal) | 32, 7856 | 16,512 | 0.50M to 0.53M |
| SLHDSA192s | FIPS 205 SLH-DSA-SHA2-192s | 48, 16224 | 10,288 | 8.15M to 8.24M (short message) |
| SHRINCS | BIP 363 SHRINCS (draft, see below) | 48, 548 to 4615 or 5777 | 1,801 | 64k to 156k stateful, 0.40M to 0.44M stateless |
| P521 | ECDSA P-521 on a digest of 64 bytes | 132, 132 | 22,862 | 3.61M to 3.74M (random signatures) |
| P521H | the same, with hints (see below) | 132, 132, and 300 bytes and 66 a slope | 36,231 | 0.92M to 0.94M with every slope |

- **ML-DSA and SLH-DSA**: MLDSA44/65/87 and the SLH-DSA programs other than SLHDSA128s2I are the pure functions
  with an empty context string (M' = 0x00 || 0x00 || M). Other contexts and the pre-hash variants are reached
  through the programs that take M' (SLHDSA128s2I, the ML-DSA I programs) or mu (the ML-DSA M programs): the
  caller builds M' as FIPS 204 and FIPS 205 say. Both standards let M' be built outside the module that verifies
  (FIPS 205, 10.3), but the pre-hash of HashSLH-DSA and HashML-DSA must be computed in a FIPS 140-validated
  module, which a caller on the EVM is not: through these programs the pre-hash variants are the caller's
  computation, checked by nothing. The constant PREFIX of the cores, set to 0, gives the internal function
  (units/MLDSA*Internal.eas, units/test_slhdsa_acvp.py). A longer message costs about 54k gas
  per 136 bytes (ML-DSA) and 20k per 128 bytes (SLH-DSA-192s).
- **SLH-DSA** is the SHA2 sets: SHA-256 is the precompile, SHA-512 is src/slhdsa/geas/lib/Sha512.eas (about 19.6k gas a
  block, 91% of the gas of 192s). The SHAKE sets would take a Keccak permutation for each of about 2,100 hashes.
- **SLHDSA128s2** takes the call of SLHDSA128s and has answered every input of the tests as it does (its vectors,
  the 2,520 inputs of units/fuzz_slhdsa2.py, the 410 outside vectors of the audit), for about 50,000 gas less: on
  the same 21 signatures, 83,755 + 233.87 gas a step of the chains (521,050 at the mean of a signature, 1,869.86
  steps), where SLHDSA128s takes 129,396 + 236. The steps of its chains and the levels of its trees are ported
  from ParallaxProtocol/slh-dsa-sha2-128s-evm (Yul, MIT), the best public verifier that we know, which takes
  86,877 + 233.29 a step there (523,088 at the mean): SLHDSA128s2 is below it on each of the 21, by 1,805 to
  2,227 gas (0.39%), and units/slhdsa2_gas.py, which prints the three laws and the instructions of the two
  programs by part, fails if it is not. src/slhdsa/geas/lib/SLHDSA2Core.eas says what is ported and what is not (the raw
  call, the signature read or copied in place, the entries of the chains, the sum of the digits, the answer);
  it and the two programs are MIT, with Parallax's notice, not MIT OR Apache-2.0. The answer is 1 only if the
  first and the last calls of the precompile succeeded and the last returned 32 bytes. SLHDSA128s2I is the same
  program given M' in the place of the message (PREFIX = 0): NIST's ACVP cases of this set pass on it, 42 of 42
  (units/test_slhdsa_acvp.py). units/test_slhdsa2.py runs both on Parallax's test data, each answer compared
  with ref/slhdsa_ref.py (399 ACVP cases of several releases, 150 of the SPHINCS+ reference implementation, 21
  of OpenSSL), at gas limits below what a run takes, and assembled for an address where SHA-256 is not;
  units/fuzz_slhdsa2.py compares SLHDSA128s2, SLHDSA128s, the reference and Parallax's runtime on thousands of
  tampered inputs; units/slhdsa2_comments.py has geas check every stack comment.
- **The SHA-256 precompile.** The SLH-DSA programs and SHRINCS call SHA-256 at address 2. Each answers 1 only if
  its last call returned a hash (the test is the bit 5 of the size returned, which 32 bytes set: 32 to 63 bytes
  pass it): on a chain where address 2 has no code, every call would succeed and compute nothing, and the
  signature is refused. If a call that hashes the message fails for want of gas, SLHDSA128s and SHRINCS execute
  INVALID, and SLHDSA128s2 and SLHDSA128s2I go on with the 64th of the gas that is left, which does not reach
  their end: the call fails with no data, and gives no answer, at every gas limit that a chain has (111,673 limits tried on the five programs in the audit of
  2026-12-24). Two cases that no chain reaches do refuse a valid signature: as the 1025th call of a stack, where
  every call fails (SLHDSA192s, SLHDSA128s2, SLHDSA128s2I; that takes about 4 x 10^12 gas at the first call), and
  SLHDSA128s2 on a message of 100 MB at one gas limit near 19 x 10^9. Until 2026-12-23 SLHDSA128s, SLHDSA192s and
  SHRINCS did neither: with no code at address 2 SLHDSA128s accepted a signature of zeros and SLHDSA192s a
  forgery made from one valid signature, and SLHDSA128s answered 0 to a valid signature of a 65,536-byte message
  at gas limits from 37,250 to 46,075 (findings of the audit; units/test_slhdsa_env.py runs the first case on
  the five programs, with a forgery for each core, and the second on the four that call the precompile for the
  message, SHRINCS on both its paths). The first deployments of SLHDSA128s and SHRINCS (Deployments, "earlier code") are that code.
- **FN-DSA** is not a standard yet: FIPS 206 is not published. The verifiers match Thomas Pornin's fn-dsa
  (github.com/pornin/rust-fn-dsa, commit 0629bb1, v0.4.0; raw message, empty context), which differs from
  round-3 Falcon. They must be checked again when FIPS 206 is published.
- **SHRINCS** is not a standard: BIP 363 is a draft, and the verifier matches its version 0.2.0
  (github.com/SHRINCS/shrincs-bip, commit 72c56c1), for an empty context. It must be checked again when the
  draft changes. The first byte of a signature gives its kind and its length, and the message starts where it
  ends. A stateful signature is one one-time signature and the siblings up a tree: 64k gas and 548 bytes with
  one sibling, about 364 gas and 16 bytes for each one more, up to 255 of them. A stateless one is the SLH-DSA
  construction of FIPS 205 with n = 16, h = 45, d = 5, a = 13, k = 10 (2^40 signatures), a parameter set that
  FIPS 205 does not approve, and BIP 363's message digest: not a FIPS 205 signature. It runs on the code of
  SLHDSA128s. The verifier does
  not know which signatures a key has made: not signing twice with the same one-time key is the signer's work.
- **P521** takes `Qx || Qy || r || s || digest`, 66 bytes each and a digest of 64: 328 bytes exactly. It does
  not hash, and e is the digest whole: for SHA-512 and SHA3-512 that is the e of FIPS 186-5, and for a shorter
  hash (SHA-256, SHA-384, SHAKE128's 256 bits) the caller passes the hash left-padded with zeros to 64 bytes, the
  same integer. No approved hash is longer than 512 bits, so every signature that FIPS 186-5 accepts can be
  passed. It tests Qx, Qy < p and Q on the curve (the cofactor is 1, so that is the full validation of the
  public key), and 0 < r, s < n. A caller that decodes DER signatures must refuse every encoding that is not
  strict DER: the program sees r and s only. It calls MODEXP, whose price depends on the fork (130,804 gas under
  EIP-7883, about 15,000 before); on a chain with no MODEXP at address 5 it refuses every signature.
  The routines of its field and points (src/p521/geas/lib/P521Field.eas) are written by tools/p521_gen.py.
- **P521H** takes the 328 bytes of P521 and, after them, hints that anyone can compute from them (ref/p521h.py):
  300 bytes (flags, a number `tail`, the y of the point R = u1 G + u2 Q whose x is r, three integers g, v1, v2
  with v1 s = v2 r and g s = v2 e modulo n, v1 and v2 of half the size of n, and the two quotients by n), then
  slopes of 66 bytes. It tests that R is on the curve, the two equalities as integers, and that
  g G + v1 Q - v2 R is the point at infinity, a sum of four multiples by scalars of 261 bits computed on points
  (x, y): the division that each addition and doubling needs is a slope of the input, tested by a
  multiplication. Since v2 is not zero and is below n, that test is equivalent to the verification of FIPS
  186-5 (argued by hand in ref/p521h.py and src/p521/geas/P521H.eas, not machine-checked; CLAIMS C26): whatever the hints
  are, the answer is 1 only for a signature that P521 accepts, and the hints of ref/p521h.py make it 1 for every
  such signature (units/test_p521h.py: the 425 vectors of P521 that are a key, a signature and a digest, with
  their hints; 2,400 inputs
  compared with ref/p521h.py; every routine at the bounds of its limbs; 34 programs written without one of
  the tests, each failing a test). It calls no precompile. With every slope given, 20 random signatures take
  915,843 to 940,358 gas (mean 927,726) on inputs of about 28,400 bytes. Below the bit `tail` of the scalars
  the sum goes on with P521's routines, which need no slope: the caller chooses it. Where a transaction pays
  at least 64 gas a byte of calldata (below), those signatures pay 1.83M with every slope, 1.53M with the
  tail that makes it least (44 to 46), 2.19M with no slope but those of the two tables, and 3.70M for P521
  (`python3 units/p521h_gas.py`, which also prints the execution by part). The code is 36,231 bytes: above
  the 24,576 of EIP-170, below the 65,536 that Sepolia and hegota-devnet-0 take. It is not deployed. The hints
  are not unique (y, g, k2 and the slopes are read modulo p or n from 66 bytes, and other pairs v1, v2 do), so
  the bytes of an input are not a name for a signature.
- The Keccak permutations: src/keccak/geas/lib/Keccak1y.eas permutes one state in code (21,138 gas; the round of
  MuncleUscles/pq-ratchets #943, looped) and src/keccak/geas/lib/Keccak4y.eas four states at once (46,834); the exact
  ML-DSA families use them. src/keccak/geas/lib/Keccak1x.eas (22,080), src/keccak/geas/lib/Keccak4x.eas (53,393) and the kernel
  src/keccak/geas/KeccakF2.eas (20,753 a call, a program of its own) are the earlier and the alternative forms
  (research/KECCAK-RESULTS.md).

A call that runs out of gas fails, as any call does, and gives no answer; no input makes a verifier return 1 for
a signature that the scheme refuses, in any of the tests below: for the expanded-key families, given a key that
is the expansion of a public key, and for H, under the assumption of research/HINTED-SPONGE.md.

## ML-DSA on an expanded key

The MLDSA44/65/87 programs take the standard public key. The other families take a key that is already
expanded (ExpandA(rho) transformed, t1 2^13 transformed, tr), which the verifier cannot check to be the
expansion of a public key, and whose tr it reads without computing it: the caller binds the key, by a hash of
all its bytes or by the addresses of its code. A signature can hold under a key that differs from the signer's
in t1 alone.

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

The kernels of K, H, KC, HC, KP (MLDSAForward, MLDSA44Matrix, 65, 87), the decoding of z (src/mldsa/geas/lib/MLDSA*KZ.eas)
and src/keccak/geas/lib/Keccak1x.eas are ports of ZKNoxHQ/ETHDILITHIUM's generated code (MIT, attributed in each file; not
MIT OR Apache-2.0), and K takes ZKNox's key (ref/mldsa_kpk.py). The kernels of the "2" programs stop the
transforms at factors of degree 4 and multiply there, on a key of the same size and another content
(ref/mldsa_k2pk.py, not ZKNox's): the layers of their inverse transforms are still the ported ones, and so is
the last stage of MLDSA65Matrix2 (MLDSA44Matrix3 and MLDSA87Matrix3 have one of their own). K, K2, KC, KC2 and
KP hash with src/keccak/geas/lib/Keccak1y.eas, the rounds of pq-ratchets PR #943 in the verifier's own code (one include of
a program chooses it: src/mldsa/geas/lib/MLDSAHashKeccak1y.eas, or MLDSAHashKeccak1x.eas for Keccak1x), and draw the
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
signature (ref/mldsa_hint.py): `key || sig || hint || msg`. With it the nine or eleven Keccak permutations of
a verification become one call of the four-way permutation: mu and the first block of SampleInBall are the
standard's computations, done together; the challenge hash is checked through two fingerprints of its sponge
state that the KECCAK256 opcode gives (research/HINTED-SPONGE.md).

These are not ML-DSA.Verify. They accept every signature that Verify accepts, given its hint, and they accept
nothing else unless someone finds a Keccak-f state with two matching fingerprints: an assumption that Verify
does not need, that does not follow from the collision resistance of Keccak-256, and that an independent review
(research/REVIEW-HINTED-SPONGE.md) puts at about 2^256 for a classical adversary and 2^170 for a quantum one if
Keccak-f is an ideal permutation: the level of ML-DSA-87's own challenge hash, above that of 44 and 65.

### Junctions (J)

The J programs take 600 bytes that the caller computes from the key, the signature and the message
(ref/mldsa_junctions.py): `key || sig || junctions || msg`. The last hash of a verification absorbs mu and
w1Encode(w1') in seven blocks (nine for ML-DSA-87), one permutation after the other; the junctions are the
inputs of three of those permutations, the second, fourth and sixth (second, fifth and eighth), 200 bytes
each. Given them, the verifier permutes four states at a time (src/keccak/geas/lib/Keccak4y.eas): the nine permutations of
ML-DSA-44 and 65 are two calls of four and one of a single state (src/keccak/geas/lib/Keccak1y.eas, in the same code), and
the eleven of ML-DSA-87 are three calls of four.

These answer 1 exactly when ML-DSA.Verify accepts and the junctions are those of the signature, with no
assumption: a wrong junction makes a valid signature refused, never an invalid one accepted. The verifier
computes mu and SampleInBall itself, starts the chain
from the zero state, and compares each junction on its 1,600 bits, the capacity as the rate, with the state
that it computed before it and the block: if the three comparisons hold, every state of the chain is the
standard's, by induction, and so is the challenge that it compares with the signature's. The junctions of a
signature are the only 600 bytes that are answered 1 with it (src/mldsa/geas/lib/MLDSAJCore.eas has the proof;
units/test_mldsa_j.py changes each of their 4,800 bits).

### From a standard public key (Register, Expand)

The verifiers that take an expanded key cannot tell whether its bytes are the expansion of a key.
`MLDSA44Register`, `MLDSA65Register` and `MLDSA87Register` compute a chunk of the expanded key on chain from a
FIPS 204 public key (ExpandA with RejNTTPoly, t1, tr), create the contract that holds it by CREATE2, or find it
there, and return its address: 20 bytes, or nothing. Their input is `pk || c`, the public key and the number of
the chunk in one byte (one, two or three chunks a key). An account that calls the program at its address once
for each chunk of its key, keeps the addresses it was returned, in order, and gives them to `MLDSA44KC2` or
`MLDSA44JC2`, gets ML-DSA.Verify of FIPS 204, with an empty context (for JC2, given the junctions of the
signature), for that public key, trusting no other party, on two conditions: that the code at the address of
the transform kernel MLDSAForward2 is that kernel, which holds wherever 0x4e59b44847b379578588920cA78FbF26c0B4956C
is the keyless deterministic deployer and CREATE2 is EIP-1014's (Register checks only that the call succeeds and
returns 2,048 bytes: with other code there it registers a wrong key, a finding of the audit of 2026-12-23); and
that Register computes the expansion as FIPS 204 does, which is tested, not proved (below). It must keep what the
program returned to it, in a call it made itself, and nothing else: a key-contract address that comes from its
caller, an event or another contract is a key that somebody chose. The addresses are for the "2" programs (KC2,
JC2, JC2I, JC2M) only: the ported KC reads another layout, of chunks of the same sizes.

For the verifiers whose key is in their input the same holds by a hash: `MLDSA44Expand` returns the expanded
key (a chunk, or the whole key) and `MLDSA44ExpandP` the packed key of KP, and the account keeps the Keccak-256
hash of what it was returned: the same two conditions, and the second-preimage resistance of Keccak-256.

Registering a key executes 5.87M / 10.55M / 18.94M gas in one, two and three calls where code costs 200 gas a
byte (of which 4.24M / 7.62M / 13.54M are the code); where it costs about 1,543 the nodes of Sepolia and
hegota-devnet-0 estimate 34.6M / 62.2M / 110.5M. The expansion alone executes 1.58M / 2.82M / 4.77M. Tested
byte for byte against the references on 304 public keys a level and on rejection bounds that make streams of up
to 23 blocks, and end to end on every standard vector, NIST's ACVP cases among them, through KC2, JC2, K2, J2
and KP; not proved (research/REGISTRATION.md).

### NIST's ACVP cases (I, M)

NIST's file of ML-DSA signature verification cases (ACVP, ML-DSA-sigVer-FIPS204, pinned and checked by
ref/mldsa_vectors.py) has four groups of 15 cases a level, each case with its own public key: ML-DSA.Verify
with a context, HashML-DSA.Verify (a pre-hash, twelve hash functions), ML-DSA.Verify_internal on a given M',
and the same with mu given. All four are Verify_internal on a formatted message M', or on mu. The I programs
take M' as the last field of their input and the M programs take mu; both are J2 or JC2 otherwise, exact, with
the same junctions.

They do not format M' and compute no pre-hash: the caller does. For ML-DSA.Verify M' is 0x00, the length of
the context, the context and the message; for HashML-DSA.Verify it is 0x01, the length of the context, the
context, the identifier of the hash function and the hash of the message (ref/mldsa_acvp.py does it for the
tests). An M program hashes nothing of the message and does not read tr: what it accepts is a signature of
mu, and that mu is H(tr || M') for this key's tr, and of which M', is the caller's to know. FIPS 204 lets mu be
computed in another module (Algorithm 8, step 7; NIST's FAQ "FIPS 204: Computing mu", 2025-03-19) and lets M'
be formatted outside the module; the pre-hash of HashML-DSA must be computed in a FIPS 140-validated module
(5.4), which a caller on the EVM is not. FIPS 204 also says (3.6.2) that an implementation that takes keys or
signatures of other lengths shall answer false: these programs cannot see a length, since the message is the
rest of the input, and keeping to the standard lengths is the caller's. Messages are bytes, not bits. Formatting M' with a context before the call would be a copy of the input, about 3 gas for each 32 bytes
of it, and the call (not built); HashML-DSA's hashing on chain is not built either.

units/test_mldsa_acvp.py runs every case, 60 a level and 180 in all, and compares each answer with NIST's
testPassed, through four paths. Each entry below is the cases answered as NIST says, of 15 a group:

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

- **C**: `a_1 || .. || a_n || sig || [hint ||] msg`, one, two or three addresses of 20 bytes. The key is cut at
  whole rows into chunks of at most 24,575 bytes, each the code of a contract after one byte 0x00
  (tools/keyblob.py). Code costs about 1,543 gas a byte on those networks: 32.7M / 58.8M / 104.4M once for a
  key.
- **P**: `pkey || sig || msg`, pkey of 13,120 / 24,064 / 43,840 bytes: A at 23 bits a coefficient and t1 as
  FIPS 204's public key has it (ref/mldsa_pkey.py). It unpacks row by row and transforms t1 itself: more
  execution, which the floor does not charge.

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

The KC2, JC2 and HC2 figures are the least gas with which the nodes of both networks answer 1 to the call of
one vector, the programs and the key given as code overrides (one gas less: out of gas); the others are the
rule on the bytes of real inputs, with the nodes' count of an account's first access (3,000, and 100 more a
read of code than the local `evm`). JC2's figures are of that rule too (units/mldsa_2_gas.py), since the change of
2026-12-23 that took about 2,400, 2,800 and 3,900 gas off the J programs; the nodes answered 1 at 448,248,
572,849 and 806,708 before it. Each program takes 13 gas more than in this table since 2026-12-24 (a refusal
reverts). What is deployed is under Deployments, below.

research/CLAIMS.md has the measurements, research/SYNTHESIS.md the options and what was tried and does not
work (research/DEAD-LEVERS.md).


## The audit of 2026-12-23

Five independent reviews, each read-only on the code, checked every program that claims a standard against its
text and against outside vectors this repository had not used, with oracles that share no code with ref/:
NIST's ACVP files, Wycheproof, BoringSSL, Botan, CIRCL, CAVP and the samples of Anthropic's crypto-notes (note
000014, whose Lean transcriptions of FIPS 204, 205 and 186-5 served as a second reading of each step; its
pinned hashes checked every download). research/CLAIMS.md C28 to C31 have the counts; .scratch/audit/ the
scripts.

- **ML-DSA** (39 programs, and Register, Expand, ExpandP): no input on which a program differs from FIPS 204,
  in about 95,000 runs; our kernels exact on every input a verifier gives them; no kernel state makes a verifier
  answer 1. Conditions, now stated above: a C program's key is whatever its addresses hold; Register trusts
  the code at MLDSAForward2's address; the programs cannot enforce the lengths of FIPS 204's 3.6.2.
- **SLH-DSA**: no difference in 410 outside cases, 13,650 fuzz runs and 39,936 single-byte changes, with the
  precompile there and the gas unlimited. Outside that, two findings in SLHDSA128s and SLHDSA192s (and the same
  code in SHRINCS), fixed the same day ("The SHA-256 precompile", above; units/test_slhdsa_env.py).
- **ECDSA P-521** (P521, P521H): no difference in 1,836 outside cases, 7,790 differential fuzz cases and about
  29,000 white-box runs; every signature that FIPS 186-5 accepts can be passed (the digest left-padded).
- **FN-DSA**: there is no FIPS 206 text, draft or final; the programs match fn-dsa 0.4.0 at its bounds.
- Wordings that claimed more than this were corrected, in this file, in research/ and in the headers of the
  programs. None of this is a proof: agreement on every input tested, and the arguments the sources give.

## The audit of 2026-12-24

Before publication, of what had changed since the audit above (the field of P-521, the rounds of SHA-512, the
transforms of FN-DSA, z written at `msize` in the J programs, Keccak1x without its writes of zeros, and the
refusals by a revert), by four reviewers who did not write the changes, each with one family, and a static
reading of every code. research/CLAIMS.md C33 has the counts.

- **No input was found on which a program accepts what it must not, refuses a valid signature, or differs from
  its reference or from its code before the changes**: about 48,000 differential inputs on FN-DSA, 90,000 on
  ML-DSA, 20,000 on the hash-based programs and 9,600 on P-521, with the outside vectors of the first audit run
  again on every family.
- **Proved on the assembled codes, not tested**: SHA-512's routine stores, bit for bit, the words of FIPS 180-4
  for every state and block (a symbolic execution of its 6,361 instructions); no sum or product of the P-521
  routines leaves a word and no difference borrows, for what their callers give (intervals; the largest word has
  220 bits); the J programs' memory ends at ZS before z is decoded, on every input; and, for the 60 verifiers, a
  call that succeeds has returned the word 1 (units/test_endings.py).
- **Tests that could not fail were found and made to**: units/test_slhdsa_env.py had no forgery and no stateless
  signature for SHRINCS, units/test_refusals.py did not reach SHRINCS's stateless path, units/test_p521_field.py
  passed on 77 programs with one instruction of a test of zero changed, and units/test_mldsa_j.py on a program
  that gathers the differences of the junctions by `xor`. Each now fails on the wrong programs that the reviewers
  built. The codes of src/ were right in every case.
- **Statements corrected**: a valid signature is refused in two cases that no chain reaches ("The SHA-256
  precompile", above); the reason given for the writes of zeros of Keccak1x (research/yul/keccak1x_zeros.py);
  gas figures and wordings of headers that were those of before the changes.
- Not covered: the Yul programs (a measure, with no review of their own), the deployed codes, and a
  second reading of the reviewers' own checkers. None of this is a proof of the verifiers: the proofs above are
  of the properties they state.

## Tests

Beyond `tools/pq.py test` (the vectors: official ones where they fit the call, signatures of reference
implementations, and negatives that each fail one check):

    .venv/bin/python units/mldsa_fuzz.py            # ML-DSA against dilithium-py and ref/mldsa.py
    python3 tools/pq.py test units/MLDSA44Internal  # ACVP cases on Verify_internal (also 65, 87, *Rejections)
    .venv/bin/python ref/fndsa_vectors.py --fuzz 5000
    python3 units/test_fndsa.py                     # the stages of FN-DSA alone, at their bounds
    .venv/bin/python units/test_slhdsa_acvp.py      # every ACVP case of the two sets
    .venv/bin/python units/fuzz_slhdsa.py
    .venv/bin/python units/fuzz_shrincs.py          # SHRINCS against the BIP's implementation and ref/shrincs.py
    python3 units/slhdsa_comments.py                # the stack comments geas does not follow alone
    .venv/bin/python units/test_slhdsa_env.py       # SLH-DSA and SHRINCS without the precompile, and under a gas limit
    python3 units/test_refusals.py                   # every verifier: the call fails on what holds no signature, a proof frame's input among them
    python3 units/test_endings.py                    # every verifier, in its code: a call that succeeds has returned the word 1, on any input
    python3 units/test_p521_field.py; .venv/bin/python units/fuzz_p521.py
    python3 units/test_p521h.py                     # P521H: P521's vectors with hints, a fuzz against ref/p521h.py, the routines at their bounds, programs less one test
    python3 units/p521h_gas.py                      # P521H: the execution by part, what a transaction pays by tail
    python3 units/p521h_comments.py                 # P521H: the stack comments geas does not follow alone
    .venv/bin/python units/test_mldsa_k.py          # the K family: kernels alone, vectors, ACVP, fuzz
    .venv/bin/python units/test_mldsa_h.py          # H: each comparison alone, SampleInBall's bound, forced builds, fuzz
    .venv/bin/python units/test_mldsa_c.py          # KC, HC: keys in contracts, changed contracts
    .venv/bin/python units/test_mldsa_p.py          # KP: the unpacking and t1 alone, fuzz with any key bytes
    .venv/bin/python units/test_mldsa_k2.py         # the "2" kernels alone, against Python and the ported ones
    .venv/bin/python units/test_mldsa_2.py          # K2, H2, KC2, HC2
    .venv/bin/python units/test_mldsa_j.py          # J2, JC2: every bit of the junctions, forced builds, fuzz
    .venv/bin/python units/test_mldsa_acvp.py       # every NIST ACVP sigVer case, 180, through four paths
    .venv/bin/python units/test_mldsa_ball.py       # SampleInBall of the exact families on any first block
    .venv/bin/python units/test_mldsa_j.py          # J2, JC2: the comparisons with every bit flipped, forced builds, fuzz
    .venv/bin/python units/test_mldsa_expand.py     # Expand, ExpandP, Register against the references, and end to end
    python3 research/tools/gas_limits.py MLDSA44KC2  # with less gas than it takes: a failed call, never an answer
    python3 units/test_keccak1y.py; python3 units/test_keccakf2.py   # the newer Keccak-f, in code and as a kernel
    .venv/bin/python units/mldsa_2_gas.py           # the execution figures above (also mldsa_h_gas, mldsa_c_gas, mldsa_p_gas)
    .venv/bin/python research/check_fingerprint.py  # the identity the hinted hashing rests on
    python3 units/test_keccak4x.py; python3 units/test_keccak1x.py; python3 units/test_sha512.py

The vectors are written by ref/*_vectors.py (`.venv`: pycryptodome, dilithium-py, slh-dsa,
cryptography; FN-DSA's signer is the Rust tool of ref/fndsa_tool; SHRINCS's is the BIP's own implementation,
which ref/shrincs_vectors.py downloads at a pinned commit).

## Deployments

| Program | Network | Address | Deployment |
|---|---|---|---|
| SLHDSA128s | Sepolia (11155111) and hegota-devnet-0 (705632405) | `0x91a0f60b7d6acfc1df1d44ea1b706aca5f37a355` | 2026-12-23, the code of commit a89c65a: Sepolia tx `0x116c160ddf01298e8b0e3c84e1b9c697c071bbbd6c52931801b9a7b68fc47451`, Hegota tx `0x993487e98c5cfa2185da0888cc7a8077007dbfea0a35cd6940d0e7087ac85d7c`, 1,933,867 gas each |
| SLHDSA128s, earlier code | Sepolia (11155111) | `0xffca9ce037938dc3081285ac5ec83120f2bdd823` | tx `0x0dd740b6a9e671761537f72dd25a23519b979b3340a93a1d13dfcac2e9032eef`, 1,919,400 gas |
| SLHDSA128s, earlier code | hegota-devnet-0 (705632405) | `0x6594157f1d690cbebaa93dd13579feb14e81f5c9` | tx `0x415aaf6543fc7199a7f18b2c9d2a41f6ccf80d8826340117b54bc9814aa4818c`, 1,919,400 gas |
| SHRINCS | Sepolia (11155111) | `0x813636ea32fa45cc86b6eab662ac5b41c7980217` | 2026-12-23, the code of commit a89c65a: tx `0x74832a96171506eb6f533d8b5f8fb7d21eedca61c1a2630c514759276ca1db64`, 2,950,475 gas |
| SHRINCS, earlier code | Sepolia (11155111) | `0xc9bcda853252232da2f52669665d1625274264e5` | tx `0xcb50cc64be5ec31a5dd18843e123736de99ce45a0afe1fe64a1cae0ad2c61b70`, 2,928,036 gas |

All of these are codes from before 2026-12-24: they return the word 0, in a call that succeeds, for what is not a
signature ("The call", above). A caller must look at the word, and no proof frame of EIP-8141 may name them. The code
of src/ is not deployed.

**SHRINCS at 0x813636ea32fa45cc86b6eab662ac5b41c7980217** is src/shrincs/geas/SHRINCS.hex as of commit a89c65a, with the fixes of
the audit, created by the deterministic deployer (research/tools/deploy_slhdsa.py with the argument SHRINCS). The code
there is that file, the 176 vectors of vectors/SHRINCS.json are answered as expected (`eth_call`), and the first valid signature
of the BIP sent as a transaction used 88,135 gas in all (tx
`0xad7f33ff5120f164c33c5e221c39562126b9e65eeaa6881c9244316f784e830a`). A contract that calls it with 46,075 gas
on a valid stateful signature of a 65,536-byte message gets a failed call; the earlier address answers 0 there
(its window is 37,525 to 46,300), and both answer 1 with 2,000,000 gas.

The code at SHRINCS's earlier address is src/shrincs/geas/SHRINCS.hex as of commit 5de9986 (the sha256 of its code is e4337913…, read on chain and equal), before the fix of
2026-12-23 (its answer did not require 32 bytes from address 2, which is SHA-256 on Sepolia; the gas of a call
chosen by its caller could still have a valid signature of a long message answered 0). The deployment's record is
not in this repository. The 176 vectors of vectors/SHRINCS.json are answered there
as expected (`eth_call`). A stateful verification sent as a transaction, the first valid signature of the BIP
(548 bytes, one sibling; 601 bytes of calldata), used 88,124 gas in all
(tx `0x2c0142d7ff90483b04385ab536a975fd3a5afa42a8e76078c592de55351f5290`).

**SLHDSA128s at 0x91a0f60b7d6acfc1df1d44ea1b706aca5f37a355** is src/slhdsa/geas/SLHDSA128s.hex as of commit a89c65a, with the
fixes of the audit, created on both networks by the deterministic deployer (salt 0), so the address is a function of the code
(research/tools/deploy_slhdsa.py; research/deployments/*.json). On both, the code there is that file, the 50
vectors of vectors/SLHDSA128s.json are answered as expected (`eth_call`), and a verification sent as a
transaction used 709,202 gas in all (Sepolia tx `0x5ed6956129caf818b376e54caa4bbe03a3970d06bde1403de821825ece11134d`,
Hegota tx `0x7910f1d14271ae01d21c42d10fc230bdae0f36a6f1a5160df9724d33ef13fcbe`). A contract that calls it with
37,250 or 46,075 gas on a valid signature of a 65,536-byte message (an `eth_call` with that contract as a state
override) gets a failed call; the earlier address answers 0 there, and both answer 1 with 2,000,000 gas.

The code at each earlier address of SLHDSA128s is src/slhdsa/geas/SLHDSA128s.hex as of commit 5de9986 (the sha256 of its code is 11391db1…), before the
fixes of 2026-12-23 ("The SHA-256 precompile", above): address 2 is SHA-256 on both networks, so the deployed
code answers as FIPS 205 does, except that a caller who chooses the gas of a call can have a valid signature of a
long message answered 0 in place of a failed call. The receipts are research/deployments/slhdsa128s-*-receipt.json.
The 50 vectors of vectors/SLHDSA128s.json are answered there as expected (`eth_call`), and a verification sent as a transaction used 709,191 gas in all on both
(Sepolia tx `0x36ed77cc4c4f5edaae10920d3393bbcc5eede9dbd58794280d6da35c139e25ec`, Hegota tx
`0xba57b656d60be6fecd909adf20600b0df5b2339307904af151dac06dcc2b4429`: the execution, the 21,000 of a
transaction and 7,920 bytes of calldata).

### ML-DSA-44 and ML-DSA-65, junction states, key in code (2026-12-20)

On Sepolia (11155111) and hegota-devnet-0 (705632405), at the same addresses on both: the programs are created
by the deterministic deployer, so each address is a function of the code, and the test keys by the registration
programs, from standard public keys.

| what | address | gas | Sepolia transaction | hegota-devnet-0 transaction |
|---|---|---|---|---|
| MLDSAForward2 (kernel) | `0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3` | 11,167,271 | `0x0c51a37327e5463ca5c7d8af32a081a9c0c65c0b33635d53e0c03a9f9f32f9ad` | `0x7c33ef3e4b4af198946acb7eb5ff77c63bd7c20f911babf6dd130297a3743774` |
| MLDSA44Matrix3 (kernel) | `0xb14402f07a897109776c2b40042de73d8d5635e3` | 34,075,614 | `0xdc984c3926219ae345ddfde56b6d82fd96d2095c3b88961b1ca33d14731b78c6` | `0xebd618924a3468417051e5f6ec07bbe31451101c0aa2a39cf417e88fb5fdb092` |
| MLDSA65Matrix2 (kernel) | `0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6` | 31,608,559 | `0x9b513cb478bef523b3ca9405629eb6b9d9111cf6214cc00a08c95c925ff3e909` | `0x07e1027894c19b795605f69d4ce358426b8a9323ba255fd553c9cef7c5a805bf` |
| MLDSA44JC2 | `0xe75eee8febfca0a0aaec006a511dfa12fc50fdcc` | 37,852,803 | `0x44adea44b9a9fa6cc7064eb3f2611dbabee3dd197bd86edd51a774a3aaf7814e` | `0xcc52c316540b75251d6d794c4bd33199b74c01e030c630076021cbbfc0499243` |
| MLDSA65JC2 | `0x7e72fe454ef08c8a6eeae25f8ce3288348b991b7` | 37,800,206 | `0x1f07922f9d51fea193c2313d6331b542b7144f95d9d56f5140097e62baa65202` | `0x9f31588e7c882c083d6f23caa2f253d1a4e9a19dc3322e88852b745bf0ccdab6` |
| MLDSA44Register | `0xdbbf4e3cf329fd4321e7f3cb90a864b9a269a9c9` | 22,838,519 | `0x9dbc524c7a33c566adaf1f8f9fd1fd593aabd04b897000e930181b57742610bc` | `0xce9f562efbea6e6c59285a707afe625338b915ddd894e63350a92a7885ddd280` |
| MLDSA65Register | `0x52f0cc7f2c55c1784e74c90ae4a68d83313f2c55` | 22,838,507 | `0x433b90589b33d0972ac90e7169b050b8546e5e8bf7f690a20ea6618cba4acaa2` | `0xf114430a3bdeee2a0a3483f61eff85e83f19e4ef25babef4f40f40875b067455` |
| test key, ML-DSA-44 | `0x5525bfcf6b5f1634fe3adc6a1304a376e57c6692` | 34,293,931 | `0x7bfd03067c5c2fab440c10ee350116ed17f1ccd6b3c75815cbc90527a031f50f` | `0xf19bf8e917b9ead5b16087046b2e4312139d53458f469b547f11f9a96debd5d1` |
| test key, ML-DSA-65, chunk 0 | `0xfa07ebda3df0cc3efff3da29450e36f1ace08cf0` | 34,126,259 | `0x3aa5330657c8257e6619bbb24bd46d4abf75c6afa52129e8b0b6a865afdaeb45` | `0xac70e91b41dd7057b2c246ccf9bcffc36a8a026752f28a49fc972f7ff38dcb13` |
| test key, ML-DSA-65, chunk 1 | `0x561b77624954ec7020b72646d9f935ef07e1bc2c` | 27,543,859 | `0x4ab39d92635aa60679c42986a848db2ddaf4a3fbd4d44f12b78d710e00baf838` | `0x76c8cb7e11aec02a3373cf10731c1c235e410649be8535b7b6a496830fe0c014` |

- The code at each address is the program's `.hex` (compared after each creation). The test keys are the public
  keys that most vectors of vectors/MLDSA44.json and vectors/MLDSA65.json use; each was given, as its 1,312 or
  1,952 standard bytes, to MLDSA44Register or MLDSA65Register, which expanded it on chain and created the key
  contract: the code there is the reference's expansion (compared), and a second call returns the same address.
- `eth_call` of MLDSA44JC2 and MLDSA65JC2 on those key contracts, on both networks: the 39 standard vectors of
  the key with their junctions (12 and 11 signatures that hold, the others not), one bit changed in the
  junctions at three places, an account without code as the key, an input cut by a byte, an empty input: 45
  inputs each, every answer as expected.
- One verification of a 32-byte message sent as a transaction used **448,248** gas (ML-DSA-44) and **572,849**
  (ML-DSA-65), on both networks, the figures computed before deploying. Sepolia: `0xd9cffed994ae5e24343ce9aec3dd5c4f485f15e917daf12e3461afcf3b531d9f`, `0x1bd71e8e7b5220e5a5a6fc572d841ac22040ed7277cf34e4ddd618b20c434aed`; hegota-devnet-0:
  `0x1cfa40641cc6869d4f606c143a078e7d9076d56210f69979ec6486cfb4e6d8b7`, `0xacb8648ce8781881244fb3dc1c3007ecf0ce0c27921d9b2f1f5038f0ff1865e5`.
- In all: 12 transactions and 295,166,625 gas a network, of which 198,181,479 once for the seven programs and
  95,964,049 for the three key contracts. research/tools/deploy_jc2.py did it and research/deployments/ has
  its log.

### ML-DSA-87, junction states, key in code (2026-12-20)

The same on the same two networks, with the forward kernel that is already there:

| what | address | gas | Sepolia transaction | hegota-devnet-0 transaction |
|---|---|---|---|---|
| MLDSA87Matrix3 (kernel) | `0x8ae255f80e2b5047dbb2c189d318247b96da3f47` | 32,343,937 | `0x1318d4b834662d2b26afaff8e8e4b484765759f4f5d5cec65906fd54285a828f` | `0x4818151edffd9bfc1bf7da6eb97863c55d2ac1af4d8f7ccd8c733231ecbbe9d3` |
| MLDSA87JC2 | `0x7fe6c4a6b912fd95c7ac706fcee817cd22300354` | 33,179,891 | `0x5e7973d2fae5b1dd6e19b016dd14bf549db2a508f15adf7ac39619f363a1241a` | `0x848a92947d7d6349a21f29f14c27f7d201bcb42e7c862ddb6702c9b2da3fe51f` |
| MLDSA87Register | `0xfe34b977a12f2af14cbded219678ae8c83a16ac3` | 22,838,507 | `0xf49440d79c63aa4b17dbc32e4ed68a98fdfd171763a82a088ffe2c585a2c5440` | `0x8c5583864b45b091667ce21388b7442769019193b68c8d90157ba28eabb648ac` |
| test key, ML-DSA-87, chunk 0 | `0xa1336edef4b2d597f2bc109435986f2a151b5294` | 36,008,198 | `0xbe9a4bb63b4d944a545839cc271cb8e3302fa31ddff39100a515efa9a058aa34` | `0xeaafa925dd65c755f0d723cfd0b8dccaa9c62e0235b3c10b290e4f191b4c0f3b` |
| test key, ML-DSA-87, chunk 1 | `0xe28c7ec42ae19ad55776f5ab4d63a5e9a0347fb8` | 36,009,152 | `0x6527a4715165db4d7382485dc41cd36986611baccc48b817e8e3bd4e12ad593f` | `0xcb6945029038540d0187292294502d0b7c3e18ad66887137c1e3f931bb2cfcb1` |
| test key, ML-DSA-87, chunk 2 | `0xf00fb327ed634dff8c8f39e3e082bb919b05b7de` | 37,611,195 | `0x6eece0171058b94b8bec2d995a8dd184a4946b7024a7b284bcf3d468a9536c97` | `0x3bb8ba5b331ba804bc1f9971013f5e6c0a36e88d112e66b8a065a62bb98c77af` |

- The test key (the public key that most vectors of vectors/MLDSA87.json use, 2,592 bytes) was registered by
  MLDSA87Register in three calls; the code of each key contract is the reference's expansion (compared).
- `eth_call` of MLDSA87JC2 on both networks: 48 inputs (12 signatures that hold), every answer as expected.
- A verification of a 32-byte message sent as a transaction used **806,720** gas on both networks (Sepolia `0x0eaed32999f00e5d105ce30b834e188a9582ecd1fd6aff6f1c76f42b8cc610d1`,
  hegota-devnet-0 `0xa3885c96f48f19fb287313af8cca4439d8c50fc7fffbf06f0ed0347f6637cb0e`).
- 197,990,880 gas a network for these six transactions.

### NIST's ACVP cases against deployed programs (2026-12-20)

The expansion and the two other interfaces of the junction family, at the three levels, on the same two
networks (the kernels are those above):

| what | address | gas | Sepolia transaction | hegota-devnet-0 transaction |
|---|---|---|---|---|
| MLDSA44Expand | `0xe1a070a325ec27031979ccd784e71e0d31f8e67b` | 22,623,769 | `0xcb03a900382ce170ea21804a0268dc621af71e57687771c06acfa87ea091aff1` | `0x8a4720a095d32d35288ae3a6dc52fe7a1355fc7b5f285f5a8766cf114cf79e6e` |
| MLDSA44J2I | `0x15b0616197299b80d70dd808fffac5568049aede` | 37,763,059 | `0xedfbf55d752bd78a652c87427a7008398bfa5914ec755449a302bfa0b2601034` | `0x74689c48c4226e8ab5184745e50bf8307e88a7ce0fc496ea3266f75496b548c4` |
| MLDSA44J2M | `0x1403c712f923730c4d0596c6a8936603b39712f4` | 27,414,314 | `0x90aa31d88fec829d91f7c052456706a544e3d36ba0b2a804890be3ae92cfaf58` | `0x9761b6b21ce6ab5069fd7e72e92b67f15e3e8a5373a5ad6eb4f420ca6a09270e` |
| MLDSA65Expand | `0x5d1786382b145616c5f310f1cb6534979912af0d` | 22,623,757 | `0xb4425106bf75dc44f564366460907befcf723f9f886ab27834927f2fbf43eff3` | `0xe851fe919b799915f8c0418989d392bfdfff210b301f150dcbfe255fb6b114c2` |
| MLDSA65J2I | `0x63e6189d65335b4836d9b57f1c7c7567544537c5` | 37,647,020 | `0xf10d5aec86557eeb6c5493f3cbc2d2060667ccf4e583cb5b819836821bcbf905` | `0xea23785df4316cc2e9642e5de3fef70eb3698f719b6e3883cc6d95ba3da798a5` |
| MLDSA65J2M | `0x3bf9d5d885161673bce07fc41137c2bb06082564` | 28,633,293 | `0xd448f8a27dc4e9cb4f9931c21016d9f74a698faa57529bd55d66559be0656691` | `0x6f72dca8261a9cff2576683c8270d6516d84a2900e0298017827d85db0ec6f89` |
| MLDSA87Expand | `0x30c70ab5c38302cd379582dc8df83994f65b2642` | 22,623,757 | `0xc7ebd018ab2efe865f91dd1367dfaf6c54bb9b783ed06264c130b45e307c10e3` | `0x207e61c1bf4d44cb01584c5c034e59859915bf264a31bb0fadbd8d7b62c77ccb` |
| MLDSA87J2I | `0x1c29110c043d1829ced4f77f39c0301821a14671` | 33,153,558 | `0x85556c7860424d6fa198074c0d22a5fd233aa3d83904694179725aa3bb8f44c0` | `0x9f09cd42ed6b61bb20ddf97f5cbdbfce8b3bbd5febe09282998f3cdeb2621977` |
| MLDSA87J2M | `0xfabbad7a6ddd97ca5021c7bd4fd35891e0a6a4af` | 30,882,453 | `0x8672bf0a934636bc1dcf09b2c9ebde0d7f8c0bd3eb41878eb98efcb7f2244057` | `0xb9a66bad2170ca30f5ac317963fb49816e8fc3fc608d1873e643a1fc109ea4b9` |

Every case of NIST's ACVP file for ML-DSA signature verification (60 a level, 180 in all, each with its own
public key) was run on each network by `eth_call`, nothing sent: the case's standard public key is given to
MLDSA*Expand, which returns the expanded key (equal to the reference's for the 180 keys); that key, the
signature, the junctions and the case's M' are given to MLDSA*J2I, or its mu to MLDSA*J2M; the answer is
compared with NIST's testPassed.

| ML-DSA-44, 65 and 87, on Sepolia and on hegota-devnet-0 | external, pure | external, pre-hash | internal, M' given | internal, mu given |
|---|---|---|---|---|
| answered as NIST says | 15 of 15 | 15 of 15 | 15 of 15 | 15 of 15 |

M' is formatted by the caller as FIPS 204 says (here research/tools/acvp_onchain.py with ref/mldsa_acvp.py):
the programs do not format it and compute no pre-hash, so the pre-hash group is ML-DSA.Verify_internal on
the M' of HashML-DSA, not HashML-DSA.Verify with its hash computed on chain. The registered-key path (JC2I,
JC2M on contracts made by MLDSA*Register) runs the same 180 cases in units/test_mldsa_acvp.py and in the forge
test, not on the networks: each case has its own key, and 180 keys would be about 12 GB of gas of code.
