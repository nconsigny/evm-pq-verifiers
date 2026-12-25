# The audits

## The audit of 2026-12-23

Five independent reviews, each read-only on the code, checked every program that claims a standard against its text
and against outside vectors this repository had not used, with oracles that share no code with ref/: NIST's ACVP
files, Wycheproof, BoringSSL, Botan, CIRCL, CAVP and the samples of Anthropic's crypto-notes (note 000014, whose Lean
transcriptions of FIPS 204, 205 and 186-5 served as a second reading of each step; its pinned hashes checked every
download). research/CLAIMS.md C28 to C31 have the counts; .scratch/audit/ the scripts.

- **ML-DSA** (39 programs, and Register, Expand, ExpandP): no input on which a program differs from FIPS 204, in about
  95,000 runs; our kernels exact on every input a verifier gives them; no kernel state makes a verifier answer 1.
  Conditions, now stated in src/mldsa/README.md: a C program's key is whatever its addresses hold; Register trusts the
  code at MLDSAForward2's address; the programs cannot enforce the lengths of FIPS 204's 3.6.2.
- **SLH-DSA**: no difference in 410 outside cases, 13,650 fuzz runs and 39,936 single-byte changes, with the
  precompile there and the gas unlimited. Outside that, two findings in SLHDSA128s and SLHDSA192s (and the same code
  in SHRINCS), fixed the same day (src/slhdsa/README.md, "The SHA-256 precompile"; units/test_slhdsa_env.py).
- **ECDSA P-521** (P521, P521H): no difference in 1,836 outside cases, 7,790 differential fuzz cases and about 29,000
  white-box runs; every signature that FIPS 186-5 accepts can be passed (the digest left-padded).
- **FN-DSA**: there is no FIPS 206 text, draft or final; the programs match fn-dsa 0.4.0 at its bounds.
- Wordings that claimed more than this were corrected, in the README files, in research/ and in the headers of the
  programs. None of this is a proof: agreement on every input tested, and the arguments the sources give.

## The audit of 2026-12-24

Before publication, of what had changed since the audit above (the field of P-521, the rounds of SHA-512, the
transforms of FN-DSA, z written at `msize` in the J programs, Keccak1x without its writes of zeros, and the refusals
by a revert), by four reviewers who did not write the changes, each with one family, and a static reading of every
code. research/CLAIMS.md C33 has the counts.

- **No input was found on which a program accepts what it must not, refuses a valid signature, or differs from its
  reference or from its code before the changes**: about 48,000 differential inputs on FN-DSA, 90,000 on ML-DSA,
  20,000 on the hash-based programs and 9,600 on P-521, with the outside vectors of the first audit run again on every
  family.
- **Proved on the assembled codes, not tested**: SHA-512's routine stores, bit for bit, the words of FIPS 180-4 for
  every state and block (a symbolic execution of its 6,361 instructions); no sum or product of the P-521 routines
  leaves a word and no difference borrows, for what their callers give (intervals; the largest word has 220 bits); the
  J programs' memory ends at ZS before z is decoded, on every input; and, for the 60 verifiers, a call that succeeds
  has returned the word 1 (units/test_endings.py).
- **Tests that could not fail were found and made to**: units/test_slhdsa_env.py had no forgery and no stateless
  signature for SHRINCS, units/test_refusals.py did not reach SHRINCS's stateless path, units/test_p521_field.py
  passed on 77 programs with one instruction of a test of zero changed, and units/test_mldsa_j.py on a program that
  gathers the differences of the junctions by `xor`. Each now fails on the wrong programs that the reviewers built.
  The codes of src/ were right in every case.
- **Statements corrected**: a valid signature is refused in two cases that no chain reaches (src/slhdsa/README.md,
  "The SHA-256 precompile"); the reason given for the writes of zeros of Keccak1x (research/yul/keccak1x_zeros.py);
  gas figures and wordings of headers that were those of before the changes.
- Not covered: the Yul programs (a measure, with no review of their own), the deployed codes, and a second reading of
  the reviewers' own checkers. None of this is a proof of the verifiers: the proofs above are of the properties they
  state.
