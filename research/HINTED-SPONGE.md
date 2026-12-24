# Hinted sponge states: SHAKE256 checked with the KECCAK256 opcode

Status of this note: a proposal, reviewed once. The identity of section 1 is checked numerically
(`research/check_fingerprint.py`). Section 4 is the security claim as an independent reviewer left it
(`research/REVIEW-HINTED-SPONGE.md`, 2026-12-19: it could not break it, and corrected what the first version
said of quantum adversaries and of the assumption). See `CLAIMS.md` for the status of each statement.

## 1. The identity

Keccak-256 (the EVM opcode `KECCAK256`, 30 gas + 6 per word) and SHAKE256 are the same sponge: Keccak-f[1600],
rate 136 bytes, capacity 512 bits. They differ by their padding (0x01 .. 0x80 against 0x1f .. 0x80) and by what
they output (32 bytes against a stream).

Let X be a byte string, `pad_shake(X) = X || 0x1f || 0.. || 0x80` its n padded blocks of SHAKE256, and S_n(X)
the 1600-bit state after those blocks are absorbed: SHAKE256(X) outputs the first 136 bytes of S_n(X), then of
f(S_n(X)), and so on. For a tail of at most 134 bytes, write
`D(tail) = tail || 0x01 || 0.. || 0x80` (136 bytes, then 64 zero bytes: a state). Then

    keccak256(pad_shake(X) || tail) = trunc_256( f( S_n(X) xor D(tail) ) )

because Keccak-256 absorbs the n full blocks exactly as SHAKE256 does, and then its own last block.

So the opcode gives, for 36 to 250 gas, a 256-bit *fingerprint* of the state S_n(X), one for each tail. It does
not give S_n(X): only what f makes of it one permutation later.

## 2. The check

A verifier that must test `trunc(S_n(X)) == c` (the first bytes of a SHAKE256 output against a given value),
and has X in memory, can be given a *hint* S* (200 bytes, claimed to be S_n(X)) and test instead

    trunc(S*) == c
    trunc_256(f(S* xor D(t1))) == keccak256(pad_shake(X) || t1)
    trunc_256(f(S* xor D(t2))) == keccak256(pad_shake(X) || t2)

for two fixed distinct tails t1, t2 (the empty tail and one zero byte). That is two permutations, on inputs
that do not depend on each other, whatever n is; the plain computation is n permutations, each on the output
of the one before.

Completeness: if `trunc(S_n(X)) == c`, the hint S* = S_n(X) passes.

## 3. ML-DSA verification with hints

FIPS 204 Verify hashes with SHAKE256 three times:

    mu  = SHAKE256(tr || M', 64)                    1 block for a 32-byte message
    c   = SampleInBall(c~): the first block of SHAKE256(c~), and a second one with probability
          2^-203.2 / 2^-140.6 / 2^-88.1 (ML-DSA-44 / 65 / 87; review R10)
    c~' = SHAKE256(mu || w1Encode(w1'), lambda/4)   7 blocks (ML-DSA-44, 65), 9 blocks (ML-DSA-87)

that is 9 or 11 permutations, about 22,000 gas each in the best known EVM code: 199,000 to 243,000 gas.

With the hint `R* (200 - lambda/4 bytes) || mu* (64 bytes) || O* (136 bytes)`, in that order, exactly that long
(368 / 352 / 336 bytes; the message is what follows it). mu* is the bytes of mu as FIPS 204 has them. R* (the
state without its first lambda/4 bytes, which are c~) and O* (the first block of SHAKE256(c~)) have the 8 bytes
of each of their lanes reversed: a lane is then the 64-bit number that Keccak makes of it, written as the EVM
reads a number. O* is last, so that what follows it in the input is the message and not the hinted state (review
I2); the program reads SampleInBall's stream in a copy of its 136 bytes and nowhere else
(`src/mldsa/geas/lib/MLDSAHCore.eas`, `ref/mldsa_hint.py`).

1. c = SampleInBall read from O*, claimed to be the first block of SHAKE256(c~).
2. w1' is computed from the signature, c and the key as FIPS 204 says.
3. X = mu* || w1Encode(w1'); g1 = keccak256(pad_shake(X)), g2 = keccak256(pad_shake(X) || 0x00).
4. S* = c~ || R*. Four permutations of states that do not depend on each other, done at once by the four-way
   permutation of `src/keccak/geas/lib/Keccak4x.eas` (one call, about 54,000 gas):
   - f(pad_shake(tr || M'))            its first 64 bytes must be mu*          (exact)
   - f(pad_shake(c~))                  its first 136 bytes must be O*          (exact)
   - f(S* xor D(""))                   its first 32 bytes must be g1           (fingerprint)
   - f(S* xor D(0x00))                 its first 32 bytes must be g2           (fingerprint)
5. Accept if all four hold and the other checks of FIPS 204 (the norm of z, the hints) hold.

The first two are the standard's own computations, done late: a wrong mu* or O* is refused, always. The last
two replace the 7 or 9 permutations of c~'.

A message longer than 69 bytes makes `tr || M'` more than one block, and SampleInBall can need a second block:
both are handled by plain computation (slower, exact). The second is a path an adversary can reach for
ML-DSA-87 (2^88 trials of c~): the bytes read from O* must be bounded at its 136, and nothing that follows O* in
the input may be read as its continuation (review I2).

Of the four inputs of the permutations, that of c~ differs from the two fingerprint inputs only by the byte
0x01 of Keccak-256's padding, and from that of mu because `tr || M'` is longer than c~; that of mu can be made
equal to a fingerprint input, which gains nothing (review R11). These are invariants of the construction: the
tails and the layout are not to be changed without redoing that analysis.

## 4. The claim

**The game (random permutation model).** f is a uniformly random permutation of {0,1}^1600, the adversary
queries it in both directions, at most q times. It wins if it outputs a string m of full 136-byte blocks and a
state S* that differs from the sponge state S(m) after m is absorbed, with

    trunc_256(f(S* xor D(t1))) = trunc_256(f(S(m) xor D(t1)))   and
    trunc_256(f(S* xor D(t2))) = trunc_256(f(S(m) xor D(t2))).

A classical adversary wins with probability about q^2 / 2^512 + q / 2^255 at most, and that is tight (review
R1): a two-list search on the 512 bits; an inverse query for one fingerprint and a forward one for the other;
and S* = S(m) xor D(t1) xor D(t2), which swaps the two inputs and wins whenever the two fingerprints of m are
equal (review R2). A quantum adversary wins the game in about 2^128 queries (Grover on either of the last two).

**ML-DSA.** An input (key, message, signature, hint) that the hinted verifier accepts and FIPS 204 Verify
refuses gives such a pair, with m = pad_shake(mu || w1Encode(w1')): mu* and O* are each compared, whole, with
what the standard computes, so the message that is fingerprinted is the standard's (review R14). And there the
adversary has less room than in the game: S* must start with c~, and c~ decides c, hence w1' and m. The swap
and the inverse query then each need the 2 lambda bits of c~ to come out right as well. What is left is the
two-list search with c~ fixed: about 2^256 for a classical adversary, about 2^170 for a quantum one (a claw on
512 bits), for the three parameter sets (review R6, R9, modeled).

That is the level of c~ itself in ML-DSA-87 (512 bits: 2^256 and 2^170), with no margin, and above it in
ML-DSA-44 and 65 (256 and 384 bits). One fingerprint instead of two gives 2^128 and 2^85: the level of
ML-DSA-44's c~ only.

**The assumption (HS2 in the review).** That for Keccak-f[1600] nobody finds X and S* != S(pad_shake(X))
with the two fingerprints equal. It is a statement about the permutation on states of which the adversary
chooses all 1600 bits, the capacity included. It follows from f being an ideal permutation, the object that
the proofs of the sponge start from; it does *not* follow from the collision or preimage resistance of
Keccak-256, nor from the indifferentiability of the sponge (EC:BDPV08; FOCS:ACMT25 for quantum adversaries),
which are statements about the construction, where no adversary sets the capacity (review R7). The published
attacks on problems of this kind for Keccak-f reach 5 to 8 of its 24 rounds (sources in the review).

**What is not claimed.** That the hinted verifier is the function FIPS 204 Verify. It is a relation with one
more input: it contains Verify (every accepted signature has a hint), exceeds it only on inputs that break HS2,
and cannot be evaluated without the hint, which whoever calls must compute off chain (review I5). The hint
costs calldata: 368 / 352 / 336 bytes, about 5,900 / 5,600 / 5,400 gas (review R13).

## 5. The same idea without any assumption

The sequential chain of a SHAKE256 computation can be cut at *junction states* given as hints, each piece then
being computed from its junction and compared, in full, with the next: the pieces do not depend on each other
and four are permuted at once. This is exact (every equality is of whole states) and gains only what a
four-way permutation gains over four single ones: 9 permutations become 3 calls (161,000 gas against 199,000).
This is exact if and only if the chain starts from the all-zero state and every junction is compared on its
1,600 bits: comparing the rate alone would leave the capacity free (review R12).
