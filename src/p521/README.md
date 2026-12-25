# ECDSA on P-521 (FIPS 186-5)

Gas is that of the execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork). The call and
its answer are in the [README](../../README.md) of the repository.

| Program | Scheme | pk, sig (bytes) | Code (bytes) | Gas |
|---|---|---|---|---|
| P521 | ECDSA P-521 on a digest of 64 bytes | 132, 132 | 22,862 | 3.61M to 3.74M (random signatures) |
| P521H | the same, with hints (see below) | 132, 132, and 300 bytes and 66 a slope | 36,231 | 0.92M to 0.94M with every slope |

P521H is P521 with hints in its input, which anyone can compute from the signature: a quarter of the execution, on an
input of about 28,400 bytes. Where a transaction pays at least 64 gas a byte of calldata, a signature costs 1.53M to
1.83M with P521H and 3.70M with P521.

## P521

It takes `Qx || Qy || r || s || digest`, 66 bytes each and a digest of 64: 328 bytes exactly. It does not hash, and e
is the digest whole: for SHA-512 and SHA3-512 that is the e of FIPS 186-5, and for a shorter hash (SHA-256, SHA-384,
SHAKE128's 256 bits) the caller passes the hash left-padded with zeros to 64 bytes, the same integer. No approved hash
is longer than 512 bits, so every signature that FIPS 186-5 accepts can be passed. It tests Qx, Qy < p and Q on the
curve (the cofactor is 1, so that is the full validation of the public key), and 0 < r, s < n. A caller that decodes
DER signatures must refuse every encoding that is not strict DER: the program sees r and s only. It calls MODEXP,
whose price depends on the fork (130,804 gas under EIP-7883, about 15,000 before); on a chain with no MODEXP at
address 5 it refuses every signature. The routines of its field and points (src/p521/geas/lib/P521Field.eas) are
written by tools/p521_gen.py.

## P521H

It takes the 328 bytes of P521 and, after them, hints that anyone can compute from them (ref/p521h.py): 300 bytes
(flags, a number `tail`, the y of the point R = u1 G + u2 Q whose x is r, three integers g, v1, v2 with v1 s = v2 r
and g s = v2 e modulo n, v1 and v2 of half the size of n, and the two quotients by n), then slopes of 66 bytes. It
tests that R is on the curve, the two equalities as integers, and that g G + v1 Q - v2 R is the point at infinity, a
sum of four multiples by scalars of 261 bits computed on points (x, y): the division that each addition and doubling
needs is a slope of the input, tested by a multiplication. Since v2 is not zero and is below n, that test is
equivalent to the verification of FIPS 186-5 (argued by hand in ref/p521h.py and src/p521/geas/P521H.eas, not
machine-checked; CLAIMS C26): whatever the hints are, the answer is 1 only for a signature that P521 accepts, and the
hints of ref/p521h.py make it 1 for every such signature (units/test_p521h.py: the 425 vectors of P521 that are a key,
a signature and a digest, with their hints; 2,400 inputs compared with ref/p521h.py; every routine at the bounds of
its limbs; 34 programs written without one of the tests, each failing a test). It calls no precompile. With every
slope given, 20 random signatures take 915,843 to 940,358 gas (mean 927,726) on inputs of about 28,400 bytes. Below
the bit `tail` of the scalars the sum goes on with P521's routines, which need no slope: the caller chooses it. Where
a transaction pays at least 64 gas a byte of calldata (src/mldsa/README.md, "What a transaction pays"), those
signatures pay 1.83M with every slope, 1.53M with the tail that makes it least (44 to 46), 2.19M with no slope but
those of the two tables, and 3.70M for P521 (`python3 units/p521h_gas.py`, which also prints the execution by part).
The code is 36,231 bytes: above the 24,576 of EIP-170, below the 65,536 that Sepolia and hegota-devnet-0 take. It is
not deployed. The hints are not unique (y, g, k2 and the slopes are read modulo p or n from 66 bytes, and other pairs
v1, v2 do), so the bytes of an input are not a name for a signature.
