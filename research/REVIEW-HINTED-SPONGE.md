# Adversarial review of HINTED-SPONGE.md

Reviewer: independent agent, 2026-12-19. Target: `research/HINTED-SPONGE.md` sections 1-5 and
`CLAIMS.md` C2/C3/C4. Method: `~/.claude/skills/crypto-research`. Artifacts:
`research/attacks/keccak_inv.py`, `research/attacks/structure.py` (both run with
`/projects/pq-evm-verifiers/.venv/bin/python`).

## Verdict

**The game bound of section 4 survives classically and the reduction to ML-DSA is sound.** I could
not break either. Three things are wrong or missing and one is an implementation hazard that is
reachable inside ML-DSA-87's own security budget:

1. The bound `q^2/2^512 + q/2^255` is a **classical-query** bound. The `q/2^255` term is a plain
   unstructured search, so a quantum adversary with superposition access to `f` wins the *game* in
   about `2^128` queries (Grover). Section 4's headline, "256 bits", is not a post-quantum
   statement and must not be read as one.
2. The *ML-DSA instantiation* is strictly harder than the game (about `2^256` classical,
   `>= 2^170` quantum), but section 4 never argues this: it argues the game and then transfers the
   game's number. The number that matters for a post-quantum verifier only comes out of the
   constraint `S* = c~ || R*` **plus** the circularity `c~ -> c -> w1' -> X`, which the note
   mentions only for the one-fingerprint variant.
3. Section 4 calls the random permutation model "the model in which SHAKE256's own security is
   proved". That is a slide. Sponge indifferentiability (EC:BDPV08) and its quantum analogue
   (FOCS:ACMT25) are theorems *about the construction*; the hinted verifier evaluates `f` on an
   adversary-chosen 1600-bit state, capacity included, and so reaches under the sponge
   abstraction. See R7 for the exact added assumption.
4. For ML-DSA-87, `SampleInBall` needs a second SHAKE256 block with probability `2^-88.1`, not
   "negligible" at a 2^256 target. See R10.

Section 5 is confirmed exact, under one condition the note does not state (R12).

## The bound, as tight as I can justify

Write `D1 = D("")`, `D2 = D(0x00)`, `Delta = D1 xor D2`. Measured:
`Delta = 01 01 00 ... 00` - it is non-zero in bytes 0 and 1 only
(`attacks/keccak_inv.py`).

### Game of section 4 (unconstrained `S*`), q classical two-sided queries

```
Pr[win]  <=  ~ q^2 / 2^512  +  ~ q / 2^255          (confirmed, see R1)
```

and this is **tight**: three attacks all reach it.

* (a) two-list birthday on the 512-bit pair `(g1, g2)`: `2^256` queries and `2^256` memory.
* (b) one inverse query onto a chosen 256-bit prefix, then one forward query: `2^-256` per
  attempt, no multi-target amplification (the second target is tied to the first by the choice of
  the inverse-query prefix).
* (c) `delta = Delta`. This is the structural one and it is **exact, not probabilistic**:
  with `S* = S(m) xor Delta`,

  ```
  S* xor D1 == S(m) xor D2     and     S* xor D2 == S(m) xor D1
  ```

  (verified on 200/200 random states, `attacks/keccak_inv.py`). The two fingerprint inputs of `S*`
  are the two fingerprint inputs of `S(m)`, swapped, so **the two 256-bit checks collapse into the
  single condition `g1 == g2`**: a 256-bit search, not 512. Demonstrated end to end on 16-bit
  fingerprints: a forged `S* != S(m)` accepted after 28,450 messages (expected `~2^16`).

  `delta = Delta` is the *only* degeneracy: with `A = S xor D1, B = S xor D2, A* = S* xor D1,
  B* = S* xor D2`, the coincidences `A*=A` and `B*=B` need `delta = 0` and `A*=B`, `B*=A` both
  need `delta = Delta`.

So the game is a **256-bit classical / 128-bit quantum** problem. Grover applies to (b) and to (c)
unchanged: both are searches for a 256-bit equality with density `2^-256`.

### One fingerprint

* **Unconstrained `S*`: broken outright, 3 queries, at the full 256 bits.** Demonstrated with a
  written inverse permutation (`f1600_inv`, checked against `keccak.f1600` in both directions on
  20 random states): take any `m`, read `g1`, inverse-query any `y` with `y[0:32] = g1`, set
  `S* = f^-1(y) xor D1`. Confirms the note's own statement.
* **With `S*` forced to start with `c~`**: `q^2/2^256`, i.e. `2^128` classical. The note's figure
  is right and I reproduced its shape: with a *fixed* `c~`, list A = many `(z,h) -> X -> g1`,
  list B = many `R* -> trunc f((c~||R*) xor D1)`; both lists are adversary-generated, so this is a
  plain 256-bit birthday. Measured at 16 and 24 bits: collisions after 245/244 and 7,952/7,948
  entries, against `2^8` and `2^12` expected (`attacks/structure.py`). Quantum: `2^85` (BHT with
  QRAM), `2^102` (CNS), `2^128` memoryless.

### ML-DSA instantiation of section 3 (two fingerprints)

The same two-list birthday with `c~` fixed, now on 512 bits: **`2^256` classical**. Confirmed at
32 bits (59,236/59,234 entries against `2^16`). Varying `c~` across the lists does not help - a
match only counts when both sides share `c~`, so `T` values of `c~` divide the match count by `T`.

The `delta = Delta` shortcut does **not** transfer: it forces
`c~ = c~'(c~,z,h) xor (01,01,0,...)`, a further `2*lambda`-bit circular condition on top of
`g1 == g2`, i.e. 512/640/768 bits for ML-DSA-44/65/87. The inverse-query route likewise picks up
the `2*lambda`-bit prefix condition. So:

| | classical | quantum (QRAM, BHT) | quantum (CNS, classical memory) | quantum (memoryless) |
|---|---|---|---|---|
| section 4 game | `2^256` | `2^128` | `2^128` | `2^128` |
| section 3, ML-DSA, 2 fingerprints | `2^256` | `2^170` | `2^205` | `2^256` |
| section 3 with 1 fingerprint | `2^128` | `2^85` | `2^102` | `2^128` |

Compare with what ML-DSA already spends on the same object: `c~` is `2*lambda` bits
(256/384/512), worth `2^lambda` classical and `2^(2 lambda/3)` quantum collision resistance.

| | own `c~` (classical / quantum) | hint, 2 fingerprints | verdict |
|---|---|---|---|
| ML-DSA-44 | `2^128 / 2^85` | `2^256 / 2^170` | hint is not the weakest link |
| ML-DSA-65 | `2^192 / 2^128` | `2^256 / 2^170` | hint is not the weakest link |
| ML-DSA-87 | `2^256 / 2^170` | `2^256 / 2^170` | **exact parity, zero margin** |

That is the defensible version of section 4's "for the three parameter sets". One fingerprint is
at parity for ML-DSA-44 only and is a loss of 64 and 128 bits for 65 and 87.

## The exact assumption added

**(HS2)** For Keccak-f[1600] it is infeasible to find `X` and `S* != S(pad_shake(X))` with

```
trunc_256(f(S* xor D("")))   = keccak256(pad_shake(X))
trunc_256(f(S* xor D(0x00))) = keccak256(pad_shake(X) || 0x00)
```

This is a double truncated-collision / CICO problem on the **full 24-round** permutation in which
the adversary sets all 1600 input bits, **including the 512 capacity bits**.

* It is **not** implied by collision or preimage resistance of Keccak-256 or SHAKE256, nor by
  sponge indifferentiability: a sponge adversary can never choose the capacity, which is exactly
  the freedom the hint grants.
* The sub-case `S* = S(m) xor Delta` *is* reducible to collision resistance of Keccak-256 (it is a
  collision between `P` and `P || 0x00`), but that reduction only yields `2^128`, not `2^256`.
  There is no reduction for the general case.
* It is implied by modelling `f` as an ideal invertible permutation - the same ideal object
  EC:BDPV08 and FOCS:ACMT25 start from, which is why the proposal is not unreasonable; but the
  hinted verifier consumes that object directly rather than through the sponge theorem.

Literature on the hardness of exactly this freedom: CICO and inner-state manipulation of Keccak-f
are broken only round-reduced - EC:DMPSS15 (cube-attack-like, keyed modes), AC:GuoLiuSon16
(linear structures, 4 rounds), EC:LiSun19 and ToSC:LinHeYu21/ToSC:LinHeYu25 and DCC:LHLSRY25
(preimages, 3-5 rounds), EC:QHDYW23 and C:DZQHZW24 and ToSC:QZHJWD25 (MitM on sponge hashing,
the closest analogue to choosing an inner state). Nothing reaches 24 rounds; full-round statements
remain generic. C:CarPor24 (ePrint 2024/414) proves the double-sided zero-search problem in a
random `2n`-bit permutation needs `Omega(2^(n/2))` quantum queries, tight by Grover - that is
positive evidence that inner-state-choosing problems of this shape admit no quantum speedup past
Grover.

## Claims

| id | claim | status | evidence | depends on |
|---|---|---|---|---|
| R1 | The game bound of section 4, `q^2/2^512 + q/2^255`, is correct as a **classical**-query bound and tight | confirmed | own analysis; three attacks all at `~2^256`; degeneracy analysis exhaustive over the four points `A,B,A*,B*` | C1, RPM |
| R2 | `S* = S(m) xor Delta` makes the two fingerprint inputs of `S*` the two of `S(m)` **swapped**, exactly, so the two 256-bit checks collapse to the one condition `g1 == g2` | proved (XOR identity) + measured 200/200 | `attacks/keccak_inv.py`; `Delta = 0101 00..` | - |
| R3 | A forged `S* != S(m)` passing **both** checks, built from R2, on 16-bit fingerprints | measured | `attacks/keccak_inv.py`: accepted after 28,450 messages (expect `2^16`) | R2 |
| R4 | One fingerprint with unconstrained `S*` is broken in **3 queries at the full 256 bits** | measured | `attacks/keccak_inv.py`, with a written `f1600_inv` verified against `keccak.f1600` both ways on 20 random states | - |
| R5 | One fingerprint with `S*` forced to start with `c~`: `q^2/2^256` (`2^128` classical), by a two-list birthday with `c~` **fixed** and both lists adversary-generated | confirmed + measured at 16/24 bits | `attacks/structure.py`: 245/244 and 7,952/7,948 against `2^8`/`2^12` | - |
| R6 | Two fingerprints in the ML-DSA setting of section 3: `2^256` classical; `delta=Delta` and the inverse-query route both pick up a further `2*lambda`-bit circular condition and do not transfer | confirmed + measured at 32 bits | `attacks/structure.py`: 59,236/59,234 against `2^16` | R2, R5 |
| R7 | The model is **stronger** than "SHAKE256 is a random oracle": the adversary supplies the capacity, which no sponge theorem covers. Assumption (HS2) above | confirmed | EC:BDPV08 (sponge indiff., `2^(-c/2)`); FOCS:ACMT25 / EPRINT:ACMT25 (quantum, `O(poly(q) 2^(-min(r,c)/4))` = `2^128` for SHAKE256) | - |
| R8 | **Quantum**: the *game* is `2^128` (Grover on the `q/2^255` term). Section 4's "256 bits" is classical only and is never qualified per adversary model | refutes the post-quantum reading of section 4 | R1, R2; LATIN:BraHoyTap98, STOC:Aaronson02, FOCS:Shi02, AC:ChaNaySch17, C:JaqSch19 | R2 |
| R9 | The ML-DSA instantiation is nevertheless at parity with ML-DSA's own `c~` for all three sets, and has **zero margin** for ML-DSA-87 | confirmed (modelled costs) | table above; `c~` is `2*lambda` bits | R6, R8 |
| R10 | `SampleInBall` needs a **second** SHAKE256 block with probability `2^-203.2 / 2^-140.6 / 2^-88.1` for ML-DSA-44/65/87 | modeled (exact DP over the rejection-sampling geometric draws) | `/tmp/sib.py`, reproduced below | FIPS 204 Alg. 29, `tau = 39/49/60` |
| R11 | Of the six pairs of the four permutation inputs, `P1!=P2`, `P2!=P3`, `P2!=P4`, `P3!=P4` are **structurally forced**; `P1=P3` and `P1=P4` **are** reachable by the adversary but give no gain | confirmed + measured | `attacks/structure.py`, 2000 random tries per parameter set | - |
| R12 | Section 5 (junction states) is exact and adds no assumption, **iff** the chain is anchored at the true all-zero initial state and every junction is compared on all **1600** bits | confirmed, conditional | induction on the chain; a rate-only (1088-bit) comparison would leave the capacity free and collapse to R4 | - |
| R13 | C3/C4 ignore the calldata cost of the hint: 368/352/336 bytes (section 3) = 5,888/5,632/5,376 gas at 16 gas/byte; 2 junction states (section 5) = 400 bytes = 6,400 gas, i.e. **17% of C4's claimed 40,000** | modeled | byte counts from section 3's layout; EIP-7623 floor may absorb it per C5 | C3, C4, C5 |
| R14 | The reduction "hinted accepts and FIPS 204 refuses => game event" is **sound**: `mu*` and `O*` are each pinned uniquely and unconditionally by their exact check, so `X` is the real `mu \|\| w1Encode(w1')`; used-before-checked is not exploitable | confirmed | step-by-step over section 3 steps 1-5 | R11 |
| R15 | `\|X\| = 832 / 832 / 1088` bytes -> 7/7/9 SHAKE blocks; for ML-DSA-87 `\|X\|` is a multiple of 136 so `pad_shake` adds a full block, and `keccak256` of the 1224-byte result adds a tenth. The identity C1 holds there | measured | `attacks/structure.py`; `check_fingerprint.py` already covers n=832 and n=1088 | C1 |

## Issues, ranked

**I1 (must fix, wording and scope).** Section 4's "256 bits against a classical search" is the
*game's* classical level, and the note presents it as the security of the ML-DSA construction for
a post-quantum signature. State the quantum level explicitly. The game is `2^128` quantum; only
the `c~` prefix plus the `c~ -> c -> w1' -> X` circularity lifts the real construction to
`>= 2^170`, and that argument is missing from the note. Add it, because it is the whole
post-quantum case.

**I2 (must fix, implementation).** `SampleInBall` second block, ML-DSA-87: `2^-88.1`. An adversary
can *find* a `c~` that reaches the fallback branch with about `2^88` SHAKE256 evaluations - far
inside ML-DSA-87's budget, and inside ML-DSA-65's at `2^140.6`. The hint layout
`mu* || O* || R*` puts the adversary-controlled `R*` **immediately after** `O*` in memory, so an
implementation that reads the `SampleInBall` stream past `O*`'s 136 bytes takes `c` from attacker
bytes. The exact check on `O*` does **not** catch this: the honest `O*` is supplied, the overflow
is real, and the extra bytes are never checked. Requirements: (i) bound the read at 136 bytes and
take the plain-computation fallback on overflow, (ii) reorder the hint to `R* || mu* || O*` so an
overrun hits nothing useful. "More blocks with negligible probability" (section 3 step 1) is false
at a `2^256` target and should be struck.

**I3 (should fix, zero margin for ML-DSA-87).** R9. Two fingerprints give exactly the security of
ML-DSA-87's own `c~`, no more. Any improvement over generic claw-finding on 512 bits, or any
future reduction of the fingerprint width, lands below category 5. A third tail
(`t3 = 0x0000`, 768 bits matched, one more slot in a permutation call that already has idle
slots for ML-DSA-44/65) restores margin cheaply. Note also that `D(t1) xor D(t2)` should be kept
large-weight: the 2-byte `Delta` of the current choice is what makes R2 work at all.

**I4 (should state).** R7/R11. Three of the six input pairs are kept distinct only by the single
byte `0x01` of the Keccak-256 padding and by `|tr||M'| >= 66 > lambda/4`. These are load-bearing
and should be written down as invariants, not left implicit, because `P1 = P3` and `P1 = P4`
*are* reachable (`S* = pad_shake(tr||M') xor D1` forces `c~ = (tr[0] xor 0x01) || tr[1:lambda/4]`)
and then one fingerprint check degenerates to `mu*[0:32] == g1`. It costs the adversary more, not
less, but any future change to the tails or to the hint layout must be re-checked against it.

**I5 (should state).** The hinted verifier is not a function of `(pk, M, sig)`. Consequences for
deployment: a contract cannot re-verify a stored signature without the hint; anyone recomputing
on chain must run full SHAKE256; the saving accrues only to a party that can compute the hint off
chain. Not a soundness issue. **Malleability is fine**: `mu*` and `O*` are pinned exactly and
`R*` is pinned to `2^-256` by R6, so the 336-368 byte hint is unique in practice - provided the
implementation rejects over-long hints and does not ignore trailing bytes.

**I6 (correction).** R13: the gas claims omit the hint's calldata. C4's "about 40,000 gas less"
is about 32,000 net at 16 gas/byte.

**I7 (scope).** The one-block fast path for `mu` needs `64 + 2 + |ctx| + |M| <= 135`, i.e.
`|M| <= 69 - |ctx|`. HashML-DSA **never** takes it (`M'` is at least 77 bytes with SHA-512), so
every pre-hash signature falls back. Worth saying, since HashML-DSA is the common case for large
payloads.

**I8 (no finding).** I looked for and did not find: a way to make the exact checks pass "for a
different reason" (R11/R14); a gain from messages of different lengths or multi-block `tr||M'`;
multi-target amplification in any of (a), (b), (c); a replay of a hint across messages (`mu*`
pins it); a differential shortcut for `trunc_256(f(S xor D1)) = trunc_256(f(S xor D2))` on
24 rounds (best published differential/CICO distinguishers reach 5-8 rounds, see R7's citations).

## What I could not check

* Whether the deployed `.eas` code actually enforces what section 3 describes: I reviewed the
  note, not `src/`. I2, I4 and I5 are implementation requirements and are untested here.
* FOCS:ACMT25 and C:CarPor24 were read at the abstract and bound level only (ePrint landing
  pages); I did not read their theorem statements in the PDFs. The `O(poly(q) 2^(-min(r,c)/4))`
  shape is from the authors' own abstract.
* Exact NIST category gate counts under MAXDEPTH. I deliberately framed R9 against ML-DSA's own
  `c~` length instead, which is self-contained; a category-by-category gate-count comparison
  would need NIST's table and a Keccak-f circuit cost.
* No Lean. Everything here is Python plus hand analysis.

## Reproduction

```
/projects/pq-evm-verifiers/.venv/bin/python /projects/pq-evm-verifiers/research/attacks/keccak_inv.py
/projects/pq-evm-verifiers/.venv/bin/python /projects/pq-evm-verifiers/research/attacks/structure.py
/projects/pq-evm-verifiers/.venv/bin/python /projects/pq-evm-verifiers/research/check_fingerprint.py
```

R10, exact DP over the rejection sampling of FIPS 204 Alg. 29 (`8` header bytes, then for
`i = 256-tau .. 255` a geometric number of draws with rejection probability `(255-i)/256`;
probability that the total exceeds 136 bytes):

```
ML-DSA-44: tau=39  P[> 136 bytes] = 6.910e-62  = 2^-203.2
ML-DSA-65: tau=49  P[> 136 bytes] = 4.792e-43  = 2^-140.6
ML-DSA-87: tau=60  P[> 136 bytes] = 2.922e-27  = 2^-88.1
```

## Sources

| key | ePrint / venue | what is used |
|---|---|---|
| EC:BDPV08 | EUROCRYPT 2008 | sponge indifferentiability, `2^(-c/2)`; the classical justification of "SHAKE256 is a RO". Status: refereed |
| FOCS:ACMT25 / EPRINT:ACMT25 | FOCS 2025, ePrint 2025/731 | the sponge is quantum indifferentiable, bound `O(poly(q) 2^(-min(r,c)/4))` = `2^128` for SHAKE256. Status: refereed (bound read from the authors' abstract, not the theorem) |
| EPRINT:Czajkowski21a | ePrint 2021/192 | "Quantum Indifferentiability of SHA-3" - **WITHDRAWN 2024-07-27**. Do not cite |
| C:CarPor24 | CRYPTO 2024, ePrint 2024/414 | double-sided zero-search in a random `2n`-bit permutation needs `Omega(2^(n/2))` quantum queries, tight by Grover. Status: refereed |
| LATIN:BraHoyTap98 | LATIN 1998 | BHT quantum collision, `2^(n/3)` with `2^(n/3)` QRAM |
| STOC:Aaronson02, FOCS:Shi02 | STOC/FOCS 2002 | `Omega(2^(n/3))` quantum lower bound for collision |
| AC:ChaNaySch17 | ASIACRYPT 2017, ePrint 2017/847 | quantum collision with classical memory, `2^(2n/5)` |
| C:JaqSch19 | CRYPTO 2019, ePrint 2019/103 | claw-finding in the RAM model is not cheaper than Grover-like once memory is costed |
| EC:DMPSS15, AC:GuoLiuSon16, EC:LiSun19, ToSC:LinHeYu21, ToSC:LinHeYu25, DCC:LHLSRY25 | various | CICO / preimage / inner-state cryptanalysis of Keccak-f: round-reduced only (<= 5-8 rounds) |
| EC:QHDYW23, C:DZQHZW24, ToSC:QZHJWD25 | EUROCRYPT 2023, CRYPTO 2024, ToSC 2025 | MitM preimage attacks on sponge hashing - the closest published analogue to choosing an inner state; still round-reduced |
| FIPS 202, FIPS 204 | NIST | rate/capacity/padding; Verify, `SampleInBall` (Alg. 29), `lambda = 128/192/256`, `tau = 39/49/60` |
