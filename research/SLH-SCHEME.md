# SLH-DSA-SHA2-128s: the scheme, the signer, the transaction around an exact verifier

Scheme fork, 2026-12-20. Brief: `research/SLH-BRIEF.md`. Nothing here changes the verifier: it stays
`src/slhdsa/geas/SLHDSA128s.eas`, an exact FIPS 205 `slh_verify` of standard 7,856-byte signatures under standard
32-byte keys. What is examined is everything around it — the cost law of the scheme, what a *compliant*
signer may choose, what a caching or batching caller may skip, the public state of the art, and the
transaction.

Scripts: `research/slh/scheme/` (`dist.py`, `count.py`, `signer.py`, `exp_dist.py`, `grind.py`,
`exp_ladder.py`, `tx.py`). Measurements with `/projects/.t-ls5/geas-bin/evm` through `tools/pq.py`,
geas v0.3.3, execution only.

---

## 0. The two measured cost laws

Counted from the trace of `src/slhdsa/geas/SLHDSA128s.hex` on `vectors/SLHDSA128s.json`
(`evm run --json`, one vector; 2,086 `STATICCALL`, bucketed by input size):

| input size | calls | gas each | what it is |
|---|---|---|---|
| 82 B | 1 | 196 | `H_msg` inner SHA-256 |
| 68 B | 1 | 196 | the one MGF1 block (m = 30 ≤ 32) |
| 102 B | 1,844 | 208 | `F`: 14 FORS leaves + **1,830 WOTS+ chain steps** |
| 118 B | 231 | 208 | `H`: 168 FORS climbs + 63 XMSS climbs |
| 310 B | 1 | 280 | `T_k` over the 14 FORS roots |
| 646 B | 7 | 412 | `T_len` over the 35 chain ends, one a layer |
| **0 B** | **1** | **160** | a zero-length call the program makes; 160 gas, constant |

> **Lever for the instruction fork**: that zero-length `STATICCALL` is **160 gas** that an exact verifier
> does not owe. It is the only call the FIPS 205 count does not explain (2,086 measured against 2,085).

**Law 1 (calls).** `N = 255 + S`, where `S` is the total of the seven WOTS+ chain-step counts and
`255 = 2 (H_msg) + 183 (FORS: 14·(1 F + 12 H) + 1 T_k) + 70 (7·(1 T_len + 9 H))`.
Checked on all 50 vectors, valid and invalid: **0 mismatches** (`research/slh/scheme/count.py`).

**Law 2 (gas).** For a 32-byte message, **`execution gas = 129,374 + 236·S`**, exactly affine.
Measured: the slope is `236.0` from *every* pair of the 19 vectors with a 32-byte message and from the
two with a 0-byte message — no residual. Of the 236, **208 is the precompile** and **28 the program's
own instructions**, which confirms the brief's count of "about 28" a chain step.
Precompile part alone: `54,676 + 208·S` (54,516 of FIPS 205 calls + the 160 above).

Everything below is expressed in `S`.

---

## A. The exact distribution of the number of calls and of the gas

### A.1 By formula

Each of the seven layers signs a 16-byte hash output (the FORS public key at layer 0; the XMSS root of
the layer below at layers 1–6), so its 32 base-16 digits `x_i` are i.i.d. uniform on `{0,…,15}`.
With `C = Σ_{i=1}^{32}(15 − x_i) ∈ [0,480]` the pre-shift checksum, FIPS 205 §5 gives three checksum
digits that are exactly the base-16 digits of `C` (because `C·2^4 < 2^16` and `base_2b` drops the low
nibble), so one layer's chain steps are

```
s = C + 45 − ds16(C),      ds16(C) = (C & 15) + ((C>>4) & 15) + ((C>>8) & 15)
```

**Structural fact.** `16 ≡ 1 (mod 15)` gives `C ≡ ds16(C) (mod 15)`, so **every layer's step count is a
multiple of 15**, hence `S` and `N = 255 + S` are multiples of 15. Confirmed on all 50 vectors.

Exact convolution over `16^32` (`dist.py`, exact `Fraction`s):

| | mean | sd | min | max |
|---|---|---|---|---|
| one layer `s` | **267.122905** | 30.247388 | 45 (`C ≤ 15`) | 510 (`C = 480`) |
| `S` (7 layers) | **1 869.860333** | 80.027067 | 315 | 3 570 |
| `N = 255 + S` calls | **2 124.860333** | 80.027067 | **570** | **3 825** |
| precompile gas | 443 607 | 16 646 | 120 196 | 797 236 |
| **execution gas** | **570 661** | **18 886** | **203 714** | **971 894** |

Quantiles of `S` (and the execution gas they give):

| p | 0.001 | 0.01 | 0.05 | 0.25 | 0.5 | 0.75 | 0.95 | 0.99 | 0.999 |
|---|---|---|---|---|---|---|---|---|---|
| `S` | 1 635 | 1 695 | 1 740 | 1 815 | 1 875 | 1 920 | 2 010 | 2 055 | 2 130 |
| gas | 515 234 | 529 394 | 540 014 | 557 714 | 571 874 | 582 494 | 603 734 | 614 354 | 632 054 |

The **absolute worst case of our verifier is 971,894 gas** (all 224 message digits zero at all seven
layers). That is a bound an adversary cannot be made to exceed, and it is a number we did not have
(glaux-eth report a *worst observed* 1,148,620, LITERATURE E19). Note **3,825 = our maximum call count**
is also the compression figure draft **EIP-8538** prices on.

### A.2 By simulation on real keys

`exp_dist.py`: 32 freshly generated SLH-DSA-SHA2-128s keys, 32 random `addrnd` each, the seven layer
costs taken from the real FORS public key and the real XMSS roots (`signer.py`, a FIPS 205 signer
checked against `ref/slhdsa_ref.verify`).

```
samples 1024 (over 32 keys)
S  mean 1874.81  sd 81.31  min 1635  max 2145
one layer  mean 267.830  sd 30.172  min 150  max 360   (n = 7168)
per-layer means 268.74 268.90 268.24 267.79 267.10 265.85 268.18
```

Model `1869.86 ± 2.54` (standard error) against measured `1874.81`; sd `80.03` against `81.31`. **Agrees.**

> **Correction to `LITERATURE.md` S6.** That row's baseline "128s F-chain 1,837.5" is **wrong by −32.4
> steps**: it takes the three checksum digits to be uniform (mean 7.5 each). They are not — `C`
> concentrates at `240 ± 26.1`, where `E[ds16(C)] = 17.88`, not 22.5. The true baseline is **1,869.86**.
> S6's grinding figures (1,609 at t = 10, 1,573 at t = 14) are therefore not comparable with the curve of
> section B; and its claim that "each SLH-DSA trial costs a full signature" is refuted below.

---

## B. The signer's freedom inside FIPS 205

### B.1 What FIPS 205 allows, verbatim

FIPS 205 (Aug 2024), **§9.2**, the paragraph after Algorithm 19:

> "The message randomizer may be set in either a non-deterministic or deterministic way, depending on
> whether `addrnd` is provided as an input. For the 'hedged' variant, `addrnd` is provided as an input,
> and `opt_rand` is set to `addrnd`. The hedged variant is the default … When using the hedged version,
> `addrnd` **shall be an n-byte random value**. While `addrnd` should ideally be generated by an approved
> random bit generator, **other methods for generating fresh random values may be used**."

**§10.2**:

> "If the default hedged variant of `slh_sign_internal` is used, the n-byte random value `addrnd`
> **shall be generated by the cryptographic module that runs `slh_sign_internal`**."

Glossary: *"fresh random value: A previously unused output of a random bit generator."*

**Verdict (textual).** A signer that draws `t` fresh RBG outputs `addrnd_1 … addrnd_t`, runs Algorithm 19
on each and outputs one of the resulting signatures satisfies both sentences: the value used *is* an
`n`-byte, previously unused RBG output. The standard nowhere requires it to be the first one drawn or
independent of the signature produced. **But §10.2 forces the search to live inside the cryptographic
module**: a wrapper that feeds a chosen `addrnd` to a validated module from outside is not compliant.
A module that grinds internally is. ACVP `sigGen` is unaffected either way — it supplies `addrnd` and
tests Algorithm 19, which the grinding module still implements unchanged. **The output is a bit-for-bit
standard signature and `src/slhdsa/geas/SLHDSA128s.hex` is untouched.**

### B.2 The structure that makes grinding cheap — and the structure that makes it expensive

The seven WOTS+ messages are **not alike**:

| layer | signs | depends on | how many values exist, for a fixed key |
|---|---|---|---|
| 0 | the FORS public key | `md`, `idx_tree`, `idx_leaf` — i.e. all of `R` | fresh every try |
| 1 | `root_0` | `T0` (54 bits) | 2^54 |
| 2 | `root_1` | `T0 >> 9` | 2^45 |
| 3 | `root_2` | `T0 >> 18` | 2^36 |
| 4 | `root_3` | `T0 >> 27` | 2^27 |
| 5 | `root_4` | `T0 >> 36` | 2^18 |
| 6 | `root_5` | `T0 >> 45` | **2^9 = 512** |

(`T0 = idx_tree`; the layer-`j` XMSS root is a function of the key and of `T0 >> 9j` **only** — never of
the message. Verified: `signer.steps_of` reproduces the seven per-layer step counts of a real signature
from the key alone, without producing a signature.)

Consequences:

* Evaluating `S` for one `addrnd` "the hard way" costs the FORS key set plus six XMSS trees — about
  **3.83 × 10^6 SHA-256 compressions**, 87 % of a signature. That is BHRV's regime and S6's assumption.
* But a signer that **precomputes the 512 layer-5 XMSS trees once** knows `s_6` for free thereafter;
  one more level of 512 trees fixes `s_5`, and so on. The price of fixing `k` levels is **not** tree work
  (`k·512` trees, `k·2.97 × 10^8` compressions, **once per key**) but the *index filter*: the signer must
  draw `addrnd` until `T0 >> 9(6−k)` equals the chosen prefix, i.e. **512^k draws, 8 compressions each**
  (one HMAC-SHA-256 over 48 B, one 82-byte SHA-256, one 68-byte SHA-256).

**This is the whole answer to "which subtrees must be recomputed":** none of the top `k`, ever again,
and the search is a hash-rate problem, not a tree-building problem.

### B.3 The curves (`grind.py`, exact order statistics of the A.1 distribution)

What one ladder level buys (`E[min of 512 layer costs]` = 189.34 against the mean 267.12):

| m | 2 | 8 | 32 | 128 | 512 | 4096 |
|---|---|---|---|---|---|---|
| `E[min]` | 250.32 | 228.18 | 212.54 | 200.00 | **189.34** | 175.80 |
| gas saved per layer | 3 966 | 9 190 | 12 881 | 15 841 | **18 356** | 21 551 |

**Strategy P — plain rejection** (every try fully evaluated, S6's assumption):

| t | 1 | 8 | 64 | 256 | 1024 | 4096 |
|---|---|---|---|---|---|---|
| `E[S]` | 1 869.9 | 1 758.5 | 1 691.9 | 1 658.5 | 1 629.9 | 1 604.7 |
| exec gas | 570 661 | 544 387 | 528 659 | 520 771 | 514 040 | 508 091 |
| cost / signature | 0.9 sig | 6.9 | 55.6 | 222 | 889 | 3 557 |

**Strategy L — the `k`-level ladder, then `t'` candidates past the filter.** One-time per key:
`k × 512` XMSS trees `= k × 67.4` signature-equivalents (measured: **512 trees in 3.5–7.3 s on 32 cores**
in Python). Per signature: `t'·512^k` filter draws plus `t'` candidate evaluations.

| k | t' | `E[S]` | exec gas | gas saved | filter draws | cost/sig (compressions) | ≈ core-seconds in C† |
|---|---|---|---|---|---|---|---|
| 1 | 1 | 1 792.1 | 552 305 | 18 356 | 512 | 3.25e6 | 0.07 |
| 1 | 16 | 1 666.0 | 522 555 | 48 106 | 8.2e3 | 5.20e7 | 1.0 |
| 2 | 1 | 1 714.3 | 533 950 | 36 711 | 2.6e5 | 4.76e6 | 0.10 |
| 2 | 16 | 1 599.8 | 506 921 | 63 740 | 4.2e6 | 7.62e7 | 1.5 |
| 2 | 64 | 1 565.8 | 498 892 | 71 769 | 1.7e7 | 3.05e8 | 6 |
| 3 | 1 | 1 636.5 | 515 594 | 55 067 | 1.3e8 | 1.08e9 | 22 |
| 3 | 16 | 1 534.8 | **491 588** | 79 073 | 2.1e9 | 1.72e10 | 344 |
| 4 | 1 | 1 558.8 | 497 238 | 73 423 | 6.9e10 | 5.50e11 | 1.1e4 (3 core-h) |
| 4 | 16 | 1 471.6 | **476 682** | 93 979 | 1.1e12 | 8.80e12 | 1.8e5 (49 core-h) |
| 5 | 1 | 1 481.0 | 478 882 | 91 779 | 3.5e13 | 2.82e14 | 5.6e6 (65 core-days) |

† at a conservative 5 × 10^7 SHA-256 compressions/s/core with SHA-NI. Measured in Python on 32 cores:
**5.7 × 10^6 filter draws/s** (1.48 × 10^9 draws in 260 s) and **1.85 × 10^6 compressions/s/core**, i.e.
the C figure is ~26–33× the Python one, which is what the k = 3 run below shows.

`k = 5` is **dominated** by `k = 4, t' = 16` (478,882 against 476,682 at 3,000× the cost). The frontier is
`k ≤ 4`.

### B.4 Measured, on a real key, on the deployed-equivalent verifier

`exp_ladder.py`, one key (`pk = 6772696e64…441a`), 32 cores, Python. Each run ends with
`ref.verify(FIPS 205) = True` and a run of `src/slhdsa/geas/SLHDSA128s.hex`.

| run | ladder | measured layer costs over 512 real trees | `S` | calls | **measured gas** | wall clock |
|---|---|---|---|---|---|---|
| k=1, t'=1 | level 5: min 180, mean 267.8, max 360 | — | 1 635 | 1 890 | **515 234** | 10.7 s |
| k=2, t'=4 | + level 4: min 180, mean 269.2, max 375 | — | 1 695 | 1 950 | **529 394** | 10.0 s |
| k=3, t'=16 | + level 3: min 195, mean 267.5, max 360 | 1.48e9 filter draws, 19 hits | **1 545** | **1 800** | **493 994** | 281 s |

The k=3 run's modelled expectation was 491,588; it measured 493,994. All three returned
`0x…01` and `ref.verify` accepted. The real trees' cost distribution (min 180/180/195, mean
267.8/269.2/267.5, max 360/375/360 over 512 each) matches A.1 (mean 267.12, min of 512 → 189.3).

**Headline: 570,661 (mean) → 493,994 gas measured, −76,667 (−13.4 %), signature and verifier untouched,
for 281 s of Python on 32 cores (≈ 6 core-minutes of C) per signature and ~3.5 core-minutes once per key.**

### B.5 Security

**Reduction (argued, not proved).** Let `G_t` be the grinding signer that, per signature, draws `t` fresh
`addrnd` and releases the cheapest of the `t` resulting signatures. Any EUF-CMA adversary `A` against
`G_t` making `q` queries is simulated by an adversary `A'` against the *standard hedged* signer making
`q·t` queries: `A'` queries each message `t` times (legal — hedged signing of a repeated message uses
fresh randomness), computes each answer's verification cost (a public function of the signature), and
forwards the cheapest. `A'` reproduces `A`'s view exactly and wins whenever `A` does. Hence

> **`Adv^{EUF-CMA}_{G_t}(q) ≤ Adv^{EUF-CMA}_{standard}(q·t)`.**

For the ladder (B.3) the simulator must also *choose the prefix*, which needs the subtree roots. It can
get them from the oracle: every signature reveals `root_5` for its prefix as the layer-6 WOTS message, so
`A'` first collects the table with `O(512·ln 512) ≈ 3.5 × 10^3` queries per level, then filters. The query
count stays `Θ(q·t)` with `t = 512^k·t'`.

**Verdict.** FIPS 205 §9.2/Table 2 note 20 states that the standard's parameter sets "may be used to sign
up to **2^64** messages" and that the security-category claims are made at that bound. The grinding signer
therefore inherits the standard's own claim **as long as `q·t ≤ 2^64`**:

| strategy | effective `t` | largest `q` still inside the 2^64 budget |
|---|---|---|
| plain, t = 1024 | 2^10 | 2^54 |
| ladder k=2, t'=16 | 2^22 | 2^42 |
| ladder k=3, t'=16 | 2^31 | 2^33 ≈ 8.6 × 10^9 |
| ladder k=4, t'=16 | 2^40 | 2^24 ≈ 1.7 × 10^7 |
| ladder k=5, t'=1 | 2^45 | 2^19 |

For an on-chain account (`q` far below 2^24) **every row up to k = 4 is free of security loss by this
accounting**. The concrete bound to compare against is Kudinov–Wagner–Wambsgans, ePrint **2026/2626**
(Lean 4, 2026-10-24): *"a tight bound of **127 bits** of strong unforgeability for SLH-DSA-128s"* — one of
the very few machine-checked concrete bounds for this scheme; read from the abstract, the `q`-dependence
is not quoted there and I did **not** obtain the PDF (eprint.iacr.org serves 403 for PDFs from here).

**What is really given up.** Three things, named:

1. **The index is no longer uniform.** With a `k`-level ladder the hypertree leaf is confined to a
   sub-hypertree of `2^{63−9k}` leaves (k = 3 → 2^36, k = 4 → 2^27) for the life of the key. The FORS
   few-time argument (FIPS 205 §8: *"the security of a FORS key degrades gradually as the number of
   signatures increases"*; tight proof Hülsing–Kudinov, AC 2022 / ePrint 2022/346, formalized
   Barbosa–Dupressoir–Hülsing–Meijers–Strub, AC 2024 / ePrint 2024/910) is driven by how often two
   signatures land on the same FORS key: `q^2/2^{63}` becomes `q^2/2^{63−9k}`. At `k = 4` and `q = 2^20`
   that is `q^2/(2·2^{27}) = 2^{12}` colliding pairs — **the FORS keys *are* reused**, exactly as
   the `q·t` accounting says, and the margin must come from FORS's graceful degradation, not from
   non-reuse. This is the honest statement of the cost, and it is why `k ≥ 4` should not be used by a key
   that signs often.
2. **Visibility.** The bias is public: anyone seeing two signatures of the key sees the shared 9k-bit
   prefix. That is not a secret-key leak (the roots are public values), but it does fingerprint the key
   as a ground one.
3. **Prior art and what it does *not* cover.** The technique for XMSS is Perin–Zambonin–Martins–Custódio–
   Martina (ISCC 2018), improved by **Bos–Hülsing–Renes–van Vredendaal, TCHES 2021(1) 137–168** (`TCHES:BHRV21`,
   ePrint 2020/898): *"a probabilistic method … that changes the XMSS signing algorithm to search for fast
   verifiable signatures … At a signing time of about one minute … signatures that are verified about 1.44
   times faster"*, with an **RFC-8391-compliant verifier**. Their security notion is **cnM-eTCR**, needed
   because their signer puts an *arbitrary* randomizer in the signature. **Our setting is strictly milder**:
   `R = PRF_msg(SK.prf, addrnd, M)` stays a PRF output, so only the *selection* is adversarial, not the
   value. BHRV treat **XMSS only**, and their one-layer scheme has no analogue of the subtree-root
   structure of B.2. **No published analysis covers SLH-DSA grinding.** Status: `conjectured`.

---

## C. Cheaper verification of standard signatures: caching, batching, precomputation

### C.1 Nothing in the literature does it for FIPS 205 signatures

cryptobib: `rapidly verifiable signatures` → only BHRV (XMSS). `batch verification hash-based signatures`,
`SPHINCS verification`, `amortized verification Merkle`, `aggregate SPHINCS`, `interleaved target subset`
→ **0 hits each**. ePrint `SLH-DSA` (47 results, read): every 2025–2026 paper that shortens SPHINCS+
changes the scheme — **2026/2502** (BGS-CC, DAG few-time, 2,228 B), **2026/2374**, **2026/1328**,
**2025/2069** (forced pruning), **2025/2236** (varying tree heights), SPHINCS+C / SPHINCS-α
(already refuted as verifier levers, LITERATURE S5), the `SPHINCS-`/`SPHINCS-G` EVM family
(WOTS+C/FORS+C counter grinding — the counter goes *in the signature*, so not FIPS 205).
The closest is **ePrint 2026/1708, "Prepared Episodes for Short Online Hash Based Signatures"**
(Ren–Zhang–Cui–Yu, major revision of a PKC 2027 paper, 2026-12-18): it splits the hypertree at an episode
boundary and says explicitly *"Full signatures remain self-contained, while **recurring verifiers may cache
the upper certificate**."* That is the same lever as C.2 below — **as a new scheme**. C.2 is its
FIPS-205-compatible analogue, bought by the signer-side prefix fixing of section B instead of by a
redesign.

### C.2 The lever: cache (or batch) the shared top layers

Two SLH-DSA signatures under the same key whose indices agree on `T0 >> 9(j−1)` have **byte-identical**
layer-`j`…6 pieces: same WOTS+ key, same message (`root_{j−1}` is a function of the key and the tree index
alone), same authentication paths. Without grinding this is useless — a random pair shares the top layer
with probability 1/512 and layer 5 with 1/2^18. **With the ladder of B, every signature of the key shares
the top `k` layers by construction.**

So a verifier that keeps one slot per key, holding
`keccak256(PK ‖ j ‖ idx_tree_j ‖ idx_leaf_j ‖ root_{j−1} ‖ the 704·k shared signature bytes) → verified`,
written only at the end of a *full* FIPS 205 verification, may skip layers `7−k …6` on every later
signature. **This stays exactly FIPS 205**: the cached entry pins the exact byte string and the exact root,
so what is skipped is a computation whose input and output are both already certified. (The naive version —
caching only "`root_j` chains to `PK.root`" — is **not** exact: it would accept a signature with garbage
upper bytes that FIPS 205 rejects. That is malleability, and it is the trap in this lever.)

Per skipped layer the verifier saves `2,884 + 236·s_j` gas (the `T_len` 412 + nine `H` 1,872 + ~600 of
glue, modeled at 60 gas a call; plus the measured 236 a chain step), i.e. **65,925 gas at the natural layer
cost**. Note the grind and the cache do **not** add: a skipped layer's cost is zero whether or not it was
ground, so with a cache the signer should spend its `t'` candidates on the *remaining* layers.

| k cached | t' | `S` walked | exec gas | **saved exec** | transaction | one-time `SSTORE` |
|---|---|---|---|---|---|---|
| 1 | 16 | 1 476.7 | 477 253 | 93 407 | 618 601 | 20 000 |
| 2 | 16 | 1 221.1 | 416 282 | 154 378 | 557 630 | 40 000 |
| **3** | **1** | 1 068.5 | **379 618** | **191 043** | **521 880 (floor)** | 60 000 |
| 3 | 16 | 966.8 | 355 611 | 215 049 | 521 880 (floor) | 60 000 |
| 4 | 16 | 714.3 | 295 368 | 275 292 | 521 880 (floor) | 80 000 |

`k = 3, t' = 1` already puts the execution under the calldata floor (section E) at a signer cost of
**~22 core-seconds** of C. Below that the transaction stops improving.

**What it changes in the interface** (must be flagged): the verifier becomes **stateful** — it cannot be a
`view`/`STATICCALL` function any more, it needs one cold `SLOAD` (2,100) per cached layer per call, and
the first verification under a key pays `20,000·k`. Modeled, not measured: no such verifier is written.

**The stateless half of the same lever is free of all that.** A call that verifies `n` signatures of one
key in one transaction compares the shared `704·k` bytes across them (one `keccak256`, ~430 gas) and
verifies the shared upper part **once**: it saves `(n−1)·k·65,925` gas — for `k = 3`, **197,775 gas per
extra signature**, no storage, no interface state, exactly FIPS 205. Modeled.

### C.3 Precomputation on the public key: nothing left

The only key-derived constants a verifier uses are `PK.seed` (the first 64-byte block of every `F`/`H`/`T`)
and `PK.root` (the final comparison). The `PK.seed` midstate is **proved impossible** for 128s
(DEAD-LEVERS; LITERATURE S1: precompile `0x02` always starts from the FIPS-180 IV). There is nothing else
to precompute. `nothing-found`, consistent with S2.

---

## D. The public state of the art on the EVM

| project | figure | boundary / interface | comparable? |
|---|---|---|---|
| **ours, `src/slhdsa/geas/SLHDSA128s.hex`** | **550,622 – 579,503** measured over the vectors; mean **570,661**, median 571,874, **proved worst case 971,894** | `evm run`, execution only, `pk‖sig‖msg`, standard 32-B key and 7,856-B signature | — |
| ours + ladder k=3 | **493,994 measured** (k=1 515,234; k=2 529,394) | same code, same bytes, ground `addrnd` | — |
| `ParallaxProtocol/slh-dsa-sha2-128s-evm` | **≈529,000 average** (32 random sigs, cold); worst case 920,246 verifier-only, 946,216 through Solidity; `VERIFY_GAS_BOUND() = 950,000`; 17,970 B runtime, Yul | `verify(bytes key, bytes32 hash, bytes sig)` returning the magic `0x024ad318`; key = seed‖root plus a 0–255 B context | **The only published 128s figure at our level.** It averages over 32 signatures, so it is the analogue of our mean 570,661 — **but it hashes a `bytes32`, not a message**, and vendors a 255-byte-context worst case |
| `glaux-eth/slh-dsa-verifier` v0.1.0 | **831,665 median**, 758,525–880,420, worst observed 1,148,620; 2,058 B runtime, zero storage | `verifyPure(bytes pk, bytes ctx, bytes message, bytes sig) view returns (bool)`; Solidity 0.8.28; SHA-256 precompile only | Same interface shape as ours. Its README **does not discuss the digit-dependent gas** at all |
| "Everleaf's Solidity library" | **≈935,000** on the same 32 signatures | vendored unmodified by ParallaxProtocol (`d93cab9`) for differential testing | `Everleafapp/pq-verifiers` is **404**; the only trace of the figure is ParallaxProtocol's README |
| `dallonby/pq-multisig-slhdsa` | ≈554k | Solidity + Solar-compiled assembly, multisig wallet | claimed-by-author |
| SPHINCS− (`lfglabs-dev/SPHINCS-`, ethresear.ch 25165) | 94k (Keccak-128-24), 127k (C13), **142k (SLH-DSA-SHA2-128-24)**, 276k (C12) | Foundry `gasleft()`, calldata excluded | **Not FIPS 205** except the SP 800-230 set |
| `MuncleUscles/pq-ratchets` | **SLH-DSA is not a ratchet target.** The 14 enrolled targets are Falcon/ML-DSA/leanPCS/Keccak kernels (`ethfalcon-core-evm` 398,271; `keccak-f1600-24r-evm` 22,861; `sphincs-fors-wots-evm` **17,037**, a synthetic FORS+WOTS kernel, PR #5) | per-target symbolic worst case | **No** — kernels, not a verify. The absence of an SLH-DSA ratchet is itself a finding |
| ZKNox | **no SLH-DSA.** ETHFALCON / ETHDILITHIUM only | — | — |

**Precompile and fork proposals.**

| proposal | status | price | effect on us |
|---|---|---|---|
| **EIP-8538**, hash-based verification precompiles (`0x14/0x15/0x16`, SLH-DSA-SHA2-128s/192s/256s) | **merged into the EIPs repo 2026-12-16** as a draft; created 2026-12-05 | **230,000** + 6 per message word for 128s (priced on 3,825 SHA-2 compressions — our exact maximum call count) | A precompile at 230,000 beats our best ground+cached execution (≈356k) by 1.5×, and the transaction would still be floor-bound at 521,880 |
| Monad **MIP-24**, BNB **BEP-736** | other chains' SLH-DSA precompile proposals | — | out of scope for the user's networks |
| **EIP-8141** Frame Transaction, `LEANSPHINCS_VERIFIER` at `0x81a3` | draft, SFI Hegotá | 21,200, pk 36 B, sig 5,646 B | Keccak-256 leanSPHINCS, not FIPS 205 |
| **EIP-8563** `KECCAKF1600` | draft 2026-12-17 | 60 | irrelevant: SLH-DSA-SHA2 uses no Keccak |
| **EIP-7954** (65,536-byte code) | live on Sepolia and hegota-devnet-0 | — | our verifier is 1,108 B; the limit never bound. It would matter only for an unrolled variant |
| **EIP-7907** (code-size/charging) | draft | — | no effect at 1,108 B |

**If the networks' rules changed:** a cheaper `STATICCALL` would move us a lot — 100 of the 208 gas of
every `F`/`H` call is the call itself, i.e. **`100·N` ≈ 212,000 gas of the mean 570,661 is pure call
overhead** (37 %). A SHA-256 *compression* opcode (no EIP exists) would additionally kill the 160 bytes of
re-hashed prefix per call and reopen the `PK.seed` midstate (S1). ePrint **2026/3265** finds the same split
off-chain ("the hash driver ~3,000 cycles dwarfs the compression ~150 cycles" on an ESP32-C3).

---

## E. The transaction

Model of the brief (Sepolia, hegota-devnet-0): `tx = 15,000 + max(16·nonzero + 4·zero + execution,
64 · bytes of calldata)`; input `= pk(32) + sig(7,856) + msg(32) = 7,920 B`; floor `= 506,880`; with the
~31 expected zero bytes the standard calldata term is **126,348**.

> **The floor binds below an execution of `506,880 − 126,348 = 380,532` gas.** Beneath that the
> transaction is pinned at **521,880** and *no further verifier or signer optimisation buys anything.*

| strategy | execution | transaction | tx saved |
|---|---|---|---|
| mean signature (modeled) | 570 661 | 712 009 | 0 |
| measured vector `S = 1830` | 561 254 | 702 602 | 9 407 |
| ladder k=1 (**measured**) | 515 234 | 656 582 | 55 427 |
| ladder k=2 (**measured**) | 529 394 | 670 742 | 41 267 |
| ladder k=3, t'=16 (**measured**) | **493 994** | **635 342** | **76 667** |
| ladder k=4, t'=16 (modeled) | 476 682 | 618 029 | 93 979 |
| grind k=3 + cache 3 layers (modeled) | 379 618 | **521 880** | **190 129** |

**Does anything exact lower the calldata? No.** Plainly: the signature is 7,856 standard bytes of
hash output and is incompressible; the public key is 32 bytes and is already minimal; blobs are not
readable by the EVM, only their versioned hash is. The one *theoretical* handle — grinding `addrnd` to
produce more zero bytes in the signature, at 12 gas saved a byte — is worth `≈ 6 sd ≈ 34` extra zero bytes
even at 2^27 tries, i.e. **≈ 400 gas**, and is worth exactly **0** once the floor binds. Registering the
public key on-chain would remove 32 bytes (512 gas standard, 2,048 under the floor) and changes the
interface. **Nothing else.** This matches arXiv **2611.08108**, which concludes for PQ signatures on
Ethereum that "the calldata floor rather than verification sets the price".

---

## Claims

| id | claim | source or evidence | status | gain in gas | what it changes |
|---|---|---|---|---|---|
| **SC1** | `N = 255 + S` precompile calls, `S` the WOTS+ chain steps; `N` is always a multiple of 15 | `research/slh/scheme/count.py`, 50/50 vectors; `16 ≡ 1 mod 15` | **measured** + proved | — | nothing |
| **SC2** | execution gas `= 129,374 + 236·S` for a 32-byte message, exactly affine (208 precompile + 28 instructions a step) | `tools/pq.py run` on 19+2 vectors, every pair gives slope 236.0 | **measured** | — | nothing |
| **SC3** | per-layer steps `= C + 45 − ds16(C)`; one layer mean **267.122905**, sd 30.2473, min 45, max 510 | `dist.py`, exact `Fraction` convolution over 16^32 | **proved** (exact) | — | nothing |
| **SC4** | `S`: mean **1 869.860333**, sd **80.027**, min **315**, max **3 570**; calls 570…3 825; execution gas mean **570 661**, **worst case 971 894** | `dist.py` | **proved** (exact) | — | nothing |
| **SC5** | the model holds on real keys: 1,024 samples over 32 keys give `S` mean 1 874.81, sd 81.31; per-layer mean 267.830 (n = 7 168) | `exp_dist.py` + `signer.py` (checked against `ref/slhdsa_ref.verify`) | **measured** | — | nothing |
| **SC6** | `LITERATURE.md` S6's baseline 1,837.5 is wrong by −32.4 steps (it assumes uniform checksum digits) | SC3 vs S6 | **refuted** | — | a ledger correction |
| **SC7** | the layer-`j` WOTS+ message is a function of `T0 >> 9(j−1)` and the key only: 2^9 values at layer 6, 2^18 at 5, … 2^54 at 1 | FIPS 205 Alg. 11/12; `signer.steps_of` reproduces every layer cost from the key, 0 mismatches | **measured** + proved | — | nothing |
| **SC8** | FIPS 205 **permits** a grinding signer: §9.2 "`addrnd` shall be an n-byte random value … other methods for generating fresh random values may be used"; glossary "fresh random value: a previously unused output of an RBG". §10.2 requires the search to be **inside the cryptographic module** | FIPS 205 §9.2 (after Alg. 19), §10.2, glossary, verbatim | **refereed** (standard text) | — | signer only; verifier byte-identical; ACVP `sigGen` unaffected |
| **SC9** | **ladder k=1** (512 trees once, 512 filter draws): `E[gas] 552,305`; **measured 515,234** on a real key | `grind.py`, `exp_ladder.py 1 1 32` | **measured** | −18,356 expected | signer only |
| **SC10** | **ladder k=3, t'=16**: `E[gas] 491,588`; **measured 493,994** (`S = 1 545`, 1 800 calls), `ref.verify = True`, verifier returns 1 | `exp_ladder.py 3 16 32`, 1.48e9 filter draws, 281 s on 32 cores | **measured** | **−76,667** | signer only |
| **SC11** | ladder k=4, t'=16 → 476,682 gas at ~49 core-hours of C per signature; k=5 is dominated | `grind.py` | **modeled** | −93,979 | signer only |
| **SC12** | `Adv^{EUF-CMA}_{grind,t}(q) ≤ Adv^{EUF-CMA}_{std}(q·t)` by a query-doubling simulation; FIPS 205 claims its categories up to `q = 2^64`, so `q·t ≤ 2^64` keeps the standard's own claim (k=3,t'=16 → `q ≤ 2^33`; k=4 → `q ≤ 2^24`) | FIPS 205 Table 2 note 20 + footnote 22; simulation argument of §B.5 | **conjectured** (argument given, not proved) | — | the hypertree leaf is confined to 2^{63−9k} leaves; FORS keys *are* reused at k≥4 |
| **SC13** | the concrete bound to compare against is **127 bits of strong unforgeability for SLH-DSA-128s**, machine-checked in Lean 4 | Kudinov–Wagner–Wambsgans, ePrint **2026/2626**, abstract (PDF not obtained: eprint 403) | **formalized**, abstract only | — | — |
| **SC14** | prior art is XMSS-only: PZMCM ISCC 2018, improved by **BHRV TCHES 2021(1) 137–168** / ePrint **2020/898** — 1.44× faster verification at ~1 min of signing, RFC-8391-compliant verifier, notion **cnM-eTCR**. Nothing covers SLH-DSA | ePrint 2020/898 abstract; cryptobib `rapidly verifiable signatures` → 2 hits, both BHRV | **refereed** (abstract read; PDF 403) | — | our setting is milder: `R` stays a `PRF_msg` output |
| **SC15** | signatures sharing `T0 >> 9(j−1)` have **byte-identical** layers `j…6`; a grinding signer with a `k`-level ladder makes that true for **every** signature of the key | SC7 + the measured runs (layers 5,6 identical at 180/180 across all 16 k=3 candidates) | **measured** | — | — |
| **SC16** | a per-key cache of `keccak256(PK ‖ j ‖ idx ‖ root ‖ the shared bytes)`, written only by a full verification, lets later verifications skip `k` layers and **stays exactly FIPS 205**; caching only "`root_j` chains to `PK.root`" is **malleable** and is not | §C.2 | **modeled** | 65,925 a skipped layer; k=3+t'=1 → exec **379,618** | verifier becomes **stateful**: no `STATICCALL`, 20,000·k once, 2,100·k a call |
| **SC17** | a stateless **batch** of `n` signatures of one ground key saves `(n−1)·k·65,925` — **197,775 per extra signature** at k=3 — with no storage and no loss of exactness | §C.2 | **modeled** | −197,775 a signature | one call verifies many signatures |
| **SC18** | the only comparable published 128s figure is `ParallaxProtocol` **≈529,000 average** / 920,246 worst; `glaux-eth` is 831,665 median / 1,148,620 worst; "Everleaf" ≈935,000 survives only in ParallaxProtocol's README (`Everleafapp/pq-verifiers` is 404) | repo READMEs, 2026-12-20 | claimed-by-author | — | our mean 570,661 and ground 493,994 are below all of them |
| **SC19** | **SLH-DSA is not a `pq-ratchets` target**; the 14 targets are Falcon/ML-DSA/Keccak/leanPCS kernels, plus a synthetic `sphincs-fors-wots-evm` at 17,037 | repo scan 2026-12-20 | **nothing-found** | — | — |
| **SC20** | **EIP-8538** was merged as a draft on **2026-12-16**: `0x14` SLH-DSA-SHA2-128s at **230,000** + 6 a message word, priced on 3,825 compressions = our exact maximum call count | eips.ethereum.org, press 2026-12-16 | EIP draft | would be −264k against our ground figure | a precompile, not our code |
| **SC21** | the calldata floor binds below **380,532** gas of execution; under it the transaction is pinned at **521,880** | brief's rule, `tx.py`; corroborated by arXiv **2611.08108** ("the calldata floor rather than verification sets the price") | **modeled** | caps every lever at −190,129 of transaction | — |
| **SC22** | **nothing exact lowers the calldata.** The signature is 7,856 incompressible standard bytes; blobs are unreadable by the EVM; zero-byte grinding is worth ≈400 gas and 0 under the floor; registering the key saves 2,048 under the floor | §E | **proved** / **modeled** | ≤2,048 | key registration changes the interface |
| **SC23** | `src/slhdsa/geas/SLHDSA128s.hex` makes **one zero-length `STATICCALL`**, 160 gas, that FIPS 205 does not require (2,086 calls measured against 2,085 counted) | `evm run --json`, bucketed by `argsSize` | **measured** | −160 | nothing (for the instruction fork) |
| **SC24** | caching the "upper certificate" is independently proposed — as a **new scheme** — in ePrint **2026/1708** (SPHINCS-PE, PKC 2027 major revision): "recurring verifiers may cache the upper certificate" | ePrint 2026/1708 abstract | ePrint-only, abstract | — | SC16 is its FIPS-205-compatible analogue |

## Dead levers added

| lever | why dead | what would reopen it |
|---|---|---|
| Grinding `addrnd` **and** caching the same top layers, hoping the gains add | they do not add: a skipped layer's cost is 0 whether ground or not. With a cache, the ladder's only job is to *fix* the prefix; the `t'` candidates must be spent on the layers still walked | — |
| A ladder deeper than `k = 4` | `k = 5, t' = 1` (478,882 gas, 2.8e14 compressions) is **dominated** by `k = 4, t' = 16` (476,682 gas, 8.8e12): 3,000× the cost for +2,200 gas. And `k = 6` fixes the whole 54-bit tree index, i.e. one FORS key for the whole key's life | a cost law where the filter is not exponential in `k` |
| Caching only "`root_j` chains to `PK.root`" (the natural form of a verified-root cache) | **not exact**: it accepts signatures whose upper bytes are arbitrary, which FIPS 205 rejects — a malleability bug. The fix (hash the shared bytes into the cache key) costs ~430 gas and is kept | — |
| Grinding `addrnd` for zero bytes in the signature, to pay 4 instead of 16 gas a byte | counted: `E[zeros] = 30.7`, sd 5.5; even 2^27 tries buy ≈34 extra zeros = **≈400 gas**, and **0** once the calldata floor binds | a chain with no calldata floor and a very wide zero/non-zero spread |
| Compressing or truncating the signature or the key in calldata | the signature is 7,856 bytes of hash output (incompressible) and the standard fixes it; blobs are not readable by the EVM | a scheme with a smaller signature — SP 800-230's `SLH-DSA-SHA2-128-24` at 3,856 B (LITERATURE S4) |
| Any further verifier or signer optimisation below 380,532 gas of execution, *measured as a transaction* | the calldata floor pins the transaction at 521,880 | a chain without the floor, or a caller whose calldata is not priced by the transaction |

## Next

**The one thing to build, cheapest kill test first.** `SC16`/`SC17` — the shared-upper-layer skip — is
worth more than all of grinding (−191,043 against −76,667 of execution) and takes the transaction to the
floor. Its cheapest kill test does not need the stateful version at all: write the **batch** form
(`verifyBatch(pk, sig[], msg[])`), which is stateless, exactly FIPS 205, and needs only a `keccak256` of
the shared `704·k` bytes plus an equality check; measure `n = 2` against `2 ×` the single-signature gas.
If the measured saving is not within 10 % of `k·65,925`, the 60-gas-a-call model of the per-layer fixed
cost is wrong and the whole C section must be re-costed. Second: a C signer (the Python one is 26–33× off
the achievable rate) to put `k = 4, t' = 16` (476,682) inside a few core-hours and to confirm the filter
rate; third: get the PDFs of ePrint 2020/898, 2024/910 and 2026/2626 by a route that is not
`eprint.iacr.org` (403 from here) and replace SC12's argument by the actual `q`-dependence of the bound.
