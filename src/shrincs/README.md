# SHRINCS (BIP 363, a draft)

Gas is that of the execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork). The call and
its answer are in the [README](../../README.md) of the repository.

| Program | Scheme | pk, sig (bytes) | Code (bytes) | Gas |
|---|---|---|---|---|
| SHRINCS | BIP 363 SHRINCS (draft, see below) | 48, 548 to 4615 or 5777 | 1,801 | 64k to 156k stateful, 0.40M to 0.44M stateless |

SHRINCS is not a standard: BIP 363 is a draft, and the verifier matches its version 0.2.0
(github.com/SHRINCS/shrincs-bip, commit 72c56c1), for an empty context. It must be checked again when the draft
changes. The first byte of a signature gives its kind and its length, and the message starts where it ends. A stateful
signature is one one-time signature and the siblings up a tree: 64k gas and 548 bytes with one sibling, about 364 gas
and 16 bytes for each one more, up to 255 of them. A stateless one is the SLH-DSA construction of FIPS 205 with n =
16, h = 45, d = 5, a = 13, k = 10 (2^40 signatures), a parameter set that FIPS 205 does not approve, and BIP 363's
message digest: not a FIPS 205 signature. It runs on the code of SLHDSA128s. The verifier does not know which
signatures a key has made: not signing twice with the same one-time key is the signer's work.

It calls the SHA-256 precompile as the SLH-DSA programs do: what happens where the precompile is absent, or when a
call of it runs out of gas, is in [src/slhdsa/README.md](../slhdsa/README.md), "The SHA-256 precompile".
