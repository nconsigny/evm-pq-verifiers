# pq-evm-verifiers

EVM verifiers of signature schemes, written by hand in [geas](https://github.com/fjl/geas), the assembler of Ethereum's
system contracts: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and ECDSA on P-521 (FIPS 186-5); FN-DSA as Thomas Pornin's
fn-dsa anticipates FIPS 206, which is not published; and SHRINCS, a draft BIP. Each verifier is a contract with no
storage and no ABI.

## Gas

The execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork). Each scheme has a page with
its programs, their conditions and how they were measured.

| Scheme | Program | Gas | Page |
|---|---|---|---|
| ML-DSA-44, 65, 87 (FIPS 204), key in contract code | MLDSA44KC2, MLDSA65KC2, MLDSA87KC2 | 458k, 567k, 795k | [src/mldsa](src/mldsa/README.md) |
| SLH-DSA-SHA2-128s (FIPS 205) | SLHDSA128s2 | 0.50M to 0.53M | [src/slhdsa](src/slhdsa/README.md) |
| SLH-DSA-SHA2-192s (FIPS 205) | SLHDSA192s | 8.15M to 8.24M | [src/slhdsa](src/slhdsa/README.md) |
| FN-DSA-512, 1024 (not a standard yet) | FNDSA512, FNDSA1024 | 0.78M to 0.95M, 1.57M to 1.77M | [src/fndsa](src/fndsa/README.md) |
| SHRINCS (BIP 363, a draft) | SHRINCS | 64k to 156k stateful, 0.40M to 0.44M stateless | [src/shrincs](src/shrincs/README.md) |
| ECDSA P-521 (FIPS 186-5) | P521H, with hints in its input | 0.92M to 0.94M (1.53M to 1.83M as a transaction: 28 kB of input) | [src/p521](src/p521/README.md) |
| | P521 | 3.61M to 3.74M | |

### ML-DSA

A verifier needs the public key expanded, which is most of the work. The two main forms differ in where the
expanded key is:

| The key | Programs | Execution (44, 65, 87) | What a transaction pays, in all |
|---|---|---|---|
| In contract code, registered once | MLDSA44KC2, MLDSA65KC2, MLDSA87KC2 | 458k, 567k, 795k | 515k, 639k, 889k |
| Packed in the calldata of each call | MLDSA44KP, MLDSA65KP, MLDSA87KP | 626k, 804k, 1.16M | 1.01M, 1.77M, 3.12M |

- **In code.** An account gives its standard public key once to `MLDSA44Register` (65, 87), which expands it on chain
  and creates the contracts that hold it: 5.9M, 10.6M and 18.9M gas where code costs 200 gas a byte. A verification
  then gives the addresses of those contracts, the signature and the message.
- **In the calldata.** Nothing is registered: each call carries the packed key (13,120, 24,064 and 43,840 bytes), and
  pays for those bytes. The caller binds the key by a hash of it.

[src/mldsa/README.md](src/mldsa/README.md) has the inputs of both, their conditions, and the other forms.

## The call

The programs of the first table other than the ML-DSA ones take

    pk || sig || msg

the public key and the signature in the encoding of the scheme's standard, at their standard lengths, and the
message, which is the rest of the input (P521 takes a digest in place of the message, and P521H hints after it). The
ML-DSA families take the inputs that their page says.

| The call | Its data | Meaning |
|---|---|---|
| succeeds | the word 1 | a signature |
| reverts | the word 0 | not a signature |
| fails | nothing | no answer: too little gas, or a kernel that is absent or ran out of gas |

A caller should ask for the success of the call and for the word 1: a call to an address with no code succeeds too,
and returns nothing. A caller that is to go on after a bad signature must handle the call that fails. The length of
the signature is not given: a signature of another length moves the place where the message starts, and the input is
then read as the signature of the standard length and the rest.

No input makes a verifier return 1 for a signature that the scheme refuses, in any of the tests; the page of each
scheme has the conditions of its programs.

**The contracts deployed so far are older codes, which return the word 0 in a call that succeeds.** A caller that
looks at nothing but the success of the call accepts every signature there, and a proof frame of EIP-8141 is such a
caller: [research/deployments/README.md](research/deployments/README.md) has the addresses and what they answer. No
program here is made to be the verifier of a proof frame, which gives its verifier other bytes.

## Layout

    src/SCHEME/geas/Name.eas     a verifier; Name.hex beside it is its runtime code, as geas v0.3.3 assembles it
    src/SCHEME/geas/lib/*.eas    what several verifiers include: constants and macros, no code of their own
    src/SCHEME/yul/Name.yul      the same verifier in Yul, for nine of them and their parts, to measure what geas
                                 gives (research/yul/README.md); Name.hex is its code, as solc 0.8.38 compiles it
    src/SCHEME/README.md         the programs of the scheme, their conditions and their figures
    units/                       parts run alone, and the tests (units/README.md)
    ref/                         reference code in Python, and what writes the vectors
    vectors/Name.json            the vectors of the program Name: {"name", "pk", "sig", "msg", "valid"}, in hexadecimal
    tools/pq.py                  build, check, run, test; tools/yul.py for the Yul; tools/layout.py says where files are
    research/                    measurements, what was tried, the audits and the deployments

SCHEME is `mldsa`, `fndsa`, `slhdsa`, `shrincs` or `p521`, and `keccak` for the permutation, which ML-DSA and FN-DSA
both use. ML-DSA has a folder for each parameter set, `src/mldsa/44/`, `65/` and `87/`, each with its own `geas/` and
`yul/`. A name says its scheme and its set, so the tools take a program by its name alone:

    python3 tools/pq.py build            # needs geas v0.3.3 (GEAS=path/to/geas)
    python3 tools/pq.py test MLDSA44     # needs go-ethereum's evm (EVM=path/to/evm); every program if none is named
    forge test -vv                       # deploys each code and runs the same vectors in Foundry

## Tests, audits, deployments

- [units/README.md](units/README.md): the tests, beyond the vectors, and what each one covers.
- [research/AUDITS.md](research/AUDITS.md): the audits of 2026-12-23 and 2026-12-24. No input was found on which a
  program accepts what it must not, refuses a valid signature or differs from its reference; a few properties are
  proved on the assembled codes. None of this is a proof of the verifiers.
- [research/deployments/README.md](research/deployments/README.md): what is on Sepolia and hegota-devnet-0 (SLHDSA128s,
  SHRINCS, and ML-DSA with the key in code at the three levels), with the transactions.
- research/CLAIMS.md has the measurements, research/SYNTHESIS.md the options, and research/DEAD-LEVERS.md what was
  tried and does not work.

## Licence

MIT ([LICENSE](LICENSE)). The files ported from other projects name them in their headers.
