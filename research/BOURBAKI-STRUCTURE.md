# The structural half of the Bourbaki search: Keccak, analysis, algebra, logic

Session of 2026-12-20, fork of the main session, answering `research/BOURBAKI-BRIEF.md`.
This researcher took everything that is **not** the number theory of `Z_q[X]/(X^256 + 1)`: the Keccak side
(43% of the gas), harmonic analysis, representation theory, topology, homological and categorical algebra,
operator algebras, dynamics, automata and logic. The arithmetic researcher keeps the members listed in §1.3.

Statuses are the vocabulary of `~/.claude/skills/crypto-research`: **proved**, **measured**, **modeled**,
**conjectured**, **refuted**. A modeled figure is never a result.

Scripts and their saved output are in `research/bourbaki/structure/`. Reproduce with

    P=/projects/pq-evm-verifiers/.venv/bin/python
    $P research/bourbaki/structure/sched.py          # the schedule search            -> sched.txt
    $P research/bourbaki/structure/exact_chain.py    # exactness on real Keccak        -> exact_chain.txt
    $P research/bourbaki/structure/keccak_algebra.py # the group algebra, the op floor -> keccak_algebra.txt
    $P research/bourbaki/structure/chi_and_search.py # chi, and program search         -> chi_and_search.txt
    $P research/bourbaki/structure/arith_kills.py    # the five arithmetic kills       -> arith_kills.txt

and the two kernel units measured here (go-ethereum 1.16.8, `evm` of `.scratch/BRIEF.md`):

    /projects/.t-ls5/geas-bin/evm run --input $(python3 -c "print('aa'*800)") --statdump \
        "$(cat /projects/pq-evm-verifiers/units/Keccak4x.hex)"      # EVM gas used: 53,763  (four states)
    ... units/Keccak1x.hex                                     # EVM gas used: 22,630  (one state)

---

## 1. The collective

### 1.1 What the list is, and what it is not

The **Association des collaborateurs de Nicolas Bourbaki** (bourbaki.fr) publishes **only a founders list**,
never a roster: *"Le groupe Bourbaki s'est formé en 1935. Ses membres fondateurs étaient : Henri Cartan, Claude
Chevalley, Jean Coulomb, Jean Delsarte, Jean Dieudonné, Charles Ehresmann, René de Possel, Szolem Mandelbrojt,
André Weil. L'Association ... a été créée en 1952."* Everything else is reconstructed from the **Bourbaki
Archives** (Archives Henri-Poincaré, Nancy, `archives-bourbaki.ahp-numerique.fr`), whose open REST API
(`/api/items`) exposes a transcribed **"Présent"** field for 102 congresses, **10 Dec 1934 to 24 Sept 1973**;
and from the memoirs of Borel (*Notices AMS* 45 (1998) 373–380), Cartier (*Math. Intelligencer* 20 (1998)
22–28), Mashaal (*Bourbaki*, Belin 2017) and Audin (*Nicolas Bourbaki, un mathématicien auvergnat ?*, Revue
d'Auvergne 2014). **The public archive stops in 1973, so every member from Connes onward is attested only by
scholarly or insider sources, never by a primary roll-call.** The grades are `cobaye` (originally *Kobaï*) →
`chrysalide` → `membre de plein droit`; *membre honoraire* and *membre étranger* **do not exist**. Retirement
at 50 is a rule of the group, not of the Association (Borel p. 378 n. 10; strictly followed from Weil's 1956
letter on). Attestation below: **P** primary (archives), **S** scholarly/insider, **W** Wikipedia only.

How many founders is itself contested: Borel names **five** "true founding fathers" (Cartan, Chevalley,
Delsarte, Dieudonné, Weil) and demotes Mandelbrojt and de Possel; the Association says **nine**; Cartan in his
late years said **seven**. The honest answer is to state the definition, not a number.

### 1.2 Members I examined, with one verdict each

"Verdict" = what their mathematics is worth for *this* problem (an exact, cheaper ML-DSA verifier on the EVM).

**Founders (P, bourbaki.fr; archives 1934–1935 onward)**

| Member | Years attested | Work examined | Verdict |
|---|---|---|---|
| Henri Cartan (1904–2008) | 1934–35, 1941–64, 1968 (P) | Cartan–Eilenberg *Homological Algebra* (1956); Cartan seminar on filtered/spectral sequences; Cartan–Godement harmonic analysis on locally compact abelian groups | **Dead, but the most useful frame.** Pontryagin duality over `Z/512` is the NTT; Cartan–Godement says nothing new about *which* basis costs what. The homological side gives Koszul resolutions → Karatsuba-like schemes, killed by A2 (rank is the wrong cost function here). |
| Szolem Mandelbrojt (1899–1983) | **1935 only**, 5 meetings (P); left c. 1939 | Lacunary (Hadamard-gap) series, quasi-analyticity | **Nothing, as the brief expected.** Lacunarity governs analytic continuation of a function on a disc; `c` is sparse in a *finite* ring, where sparsity is already lever L7 and measured dead (KT8, 14.2 gas a word addition). One line, as asked. |
| René de Possel (1905–1974) | 1934–36, 1940, 1946 (P); left 1941 | Measure and integration; early computing machines | Nothing applicable. |
| Jean Coulomb (1904–1999) | **1935 only**, 3 meetings (P); left 1937 | Geophysics, potential theory | Nothing applicable. |
| Charles Ehresmann (1905–1979) | 1936–1950 (P); co-opted July 1935 into Leray's vacated seat | Fibre bundles, connections, groupoids, categories | Nothing applicable: the obstruction here is not a global-to-local one. (Audin is internally inconsistent on whether he counts as a founder.) |
| Jean Delsarte (1903–1968) | 1934–54 (P); 1st president of the Association, 1952 | Mean-periodic functions, hypergroups, transmutation operators | Nothing: transmutation moves between *differential* operators. |
| Jean Dieudonné (1906–1992) | 1934–1970 (P) | Infinite-dimensional linear algebra; *Treatise on Analysis* | Expository for us; nothing operative. |
| André Weil (1906–1998) | 1934–1966 (P), retired 1956 | *L'intégration dans les groupes topologiques et ses applications* (1940) | **Left to the arithmetic researcher** for its number-theoretic half. Its harmonic-analysis half (Haar measure, Poisson summation, Weil's converse) is examined in **A1 below and refuted**: the point set of the transform is forced. |
| Claude Chevalley (1909–1984) | 1934–1970 (P) | Algebraic groups, Lie theory, Chevalley bases | **Left to the arithmetic researcher.** The structure-theoretic half (Bruhat decomposition) is mine and is killed in A3. |

**Second generation (c. 1940–1951)** — Cartier's own list

| Member | Years | Work examined | Verdict |
|---|---|---|---|
| Laurent Schwartz (1915–2002) | *chrysalide* 1940–42; 1946–66 (P) | *Théorie des distributions* (1950–51); kernel theorem | **Nothing, as the brief expected.** Distributions are a completion of a function space under a topology; `Z_q^256` is finite and discrete, carries no non-trivial topology, and every "approximation" the theory offers is exactly what the contract forbids. One line. |
| Pierre Samuel (1921–2009) | 1947–1971 (P, his own words) | Commutative algebra (with Zariski) | **Left to the arithmetic researcher.** |
| Roger Godement (1921–2016) | 1947–1969 (P) | *Analyse mathématique*; Godement's theory of spherical functions; positive-definite functions on groups | **Examined, refuted (A1).** Godement's own framing — a transform is diagonalisation of a commutative convolution algebra — is exactly what proves our point set is forced. |
| Jacques Dixmier (b. 1924) | 1950–1970 (P) | `C*`-algebras, von Neumann algebras, enveloping algebras | **Dead by finiteness.** `F_q^256` is a commutative semisimple finite algebra; the operator-algebra classification has no content for it (every projection is one of `2^256` idempotents, all explicit). The one structural statement that *is* used is the char-2 analogue in K2 below. |
| Jean-Louis Koszul (1921–2018) | 1950–1972 (P) | Koszul complexes, Koszul duality | **Refuted (A2).** A Koszul resolution of the multiplication tensor gives Karatsuba-type schemes, which reduce *rank*; on the EVM rank is already bought at 1 gas per product inside one `MUL`. |
| Jean-Pierre Serre (b. 1926) | 1949–1972 (P) | *Représentations linéaires des groupes finis*, part III (modular representations, char `p`) | **Examined, used, and it closes a door (K2).** Serre's part III is the right tool: in characteristic 2, `F_2[Z/64]` is **local** (`64 = 2^6`), so no Fourier transform exists along `z` over any extension of `F_2`; `F_2[Z/5] = F_2 × F_16` is semisimple, which is exactly why `θ`'s `y`-sum is an idempotent and `θ = I + (rank ≤ 320)`. This explains why the lane rotations cannot be transformed away, and gives no saving. |
| Samuel Eilenberg (1913–1998) | c. 1950–1966 (P 1950–63) | Cartan–Eilenberg; **Eilenberg, *Automata, Languages and Machines* (1974), the theory of transducers and rational relations** | **Refuted with a number (K6).** The verifier's kernels are straight-line programs; the relevant formal method is program synthesis, not transducer theory. Search space counted: `10^85` to `10^207` for a 30–60 instruction block; the only tractable target is `χ_5`, whose entire remaining prize is bounded at **0.7% of a permutation** (K5). |

**Third generation (c. 1951–1960)**

| Member | Years | Work examined | Verdict |
|---|---|---|---|
| Armand Borel (1923–2003) | c. 1953–1973 (S, his own memoir) | Arithmetic groups, Lie group cohomology | Nothing applicable. |
| Alexander Grothendieck (1928–2014) | *cobaye* 1950–51; 1955–1965 (P); left after the 1960 clash with Weil | **His functional analysis is mine**: *Produits tensoriels topologiques et espaces nucléaires* (Mem. AMS 16, 1955), the "Résumé" of 1953 and the 14 natural tensor norms | **Refuted (A2).** The metric theory of tensor products is about norms on infinite-dimensional spaces; what transfers to us is only the *algebraic* notion of tensor rank, and A2 shows rank is the wrong cost function on a machine whose `MUL` is a rank-16 bilinear form at 5 gas. His algebraic geometry is the arithmetic researcher's. |
| François Bruhat (1929–2007) | 1953–1973 (P) | **Bruhat decomposition** `G = ⊔ BwB`; Bruhat–Tits | **Refuted (A3).** The Bruhat/Gauss factorisation of a `2×2` over a field *is* the 3-shear lifting; a Cooley–Tukey butterfly already costs one multiplication, the lifting costs three. |
| Pierre Cartier (1932–2024) | 1955–1983 (S, his own words) | Duality for finite commutative group schemes; *Cartier duality* | **Examined, feeds A1.** Cartier duality is the right abstract statement of "the algebra does not know which group it came from"; it is also why the brief's phrasing is correct and why the lever fails. |
| Serge Lang (1927–2005) | 1955–1963 (P) | Algebra, diophantine geometry | **Left to the arithmetic researcher.** |
| John Tate (1925–2019) | 1958–1969 (P) | Local fields, Tate's thesis | **Left to the arithmetic researcher.** |
| Bernard Malgrange (1928–2024) | *cobaye* 1955; named in the 1968 *faire-part* (P+S); dates poorly attested | Division theorem, `D`-modules, Malgrange–Ehrenpreis | **Member (attested), nothing applicable**: division of distributions by a polynomial is an analytic statement. |

**Fourth generation (c. 1962–1985)**

| Member | Years | Work examined | Verdict |
|---|---|---|---|
| Adrien Douady (1935–2006) | 1962–1973+ (P) | Complex dynamics, the Mandelbrot set; Douady–Hubbard | **Refuted (A4).** Rotation dynamics and continued fractions govern the *quality* of a reciprocal approximation (Barrett, Shoup). On the EVM a `PUSH32` is 3 gas whatever the constant, so a better constant costs nothing and saves nothing: the cost is the instruction count, and the measured reduction is 34 gas a word of four lanes. |
| Jean-Louis Verdier (1935–1989) | 1964–1973+ (P) | Derived categories, Verdier duality, triangulated categories | Nothing: there is no derived structure to exploit in a straight-line program over a finite field. |
| Michel Demazure (b. 1937) | c. 1965–1985 (P+S) | SGA3, reductive group schemes | **Left to the arithmetic researcher.** |
| Michel Raynaud (1938–2018) | 1967–1973 (P) | Néron models | **Left to the arithmetic researcher.** |
| Hyman Bass (b. 1932) | **1970–1982** (P 1970–73; his own words, *Notices AMS* 72 (2025) no. 6) | *Algebraic K-theory* (1968); `SK_1`, stable range, generation by elementary matrices | **Refuted (A3).** `SK_1` of a field is trivial, so every matrix factors into elementaries — the theorem gives existence, not length. A dense `n×n` needs `O(n^2)` elementaries where the NTT needs `O(n log n)`. |
| Louis Boutet de Monvel (1941–2014) | **1971–1991** (P 1970–73; SMF notice) | Pseudodifferential and Toeplitz operators, boundary value problems | Nothing: a symbol calculus needs an asymptotic parameter; we have an exact finite ring. |
| André Gramain (1940–2013), Jean Giraud (1936–2007), Barry Mazur (b. 1937, 1972–73) | P | Topology; non-abelian cohomology; deformation theory | Nothing applicable here; Mazur is arguably the arithmetic researcher's. |
| Bernard Teissier (b. 1945) | *cobaye* 1973, *invité permanent* 1973–; chaired the 1995 AG (P+S) | Singularities, Newton polyhedra, **toric degenerations and valuations** | **Examined, refuted (A2/A5).** A Newton-polyhedron view of the packed-lane product is exactly the "which monomials land in which 64-bit window" question; that is what A5's counting argument uses, and it gives a kill, not a lever. |

**Fifth generation and after** (post-1973: **S only**, chiefly the Association's general assembly of
20 Oct 1995 recorded by Mashaal p. 26)

| Member | Attestation | Work examined | Verdict |
|---|---|---|---|
| Alain Connes (b. 1947) | S (Mashaal p. 28) | Noncommutative geometry; classification of type III factors; cyclic cohomology | **Dead by finiteness**, like Dixmier. Nothing in NCG distinguishes two isomorphic finite commutative algebras, which is precisely the obstruction in A1. |
| Jean-Christophe Yoccoz (1957–2016) | S (1995 AG) | Circle diffeomorphisms, Brjuno numbers, renormalisation | **Refuted (A4)**, with Douady: the three-distance theorem and Brjuno conditions are about *arithmetic quality* of a rotation number; `PUSH32` is 3 gas regardless. |
| Georges Skandalis (b. 1955) | S (1995 AG) | `KK`-theory, groupoids, Baum–Connes | Nothing applicable. |
| Olivier Mathieu (b. 1960) | S (1995 AG) | Modular representations, Kac–Moody, the Mathieu subalgebra | **Feeds K2** (char-`p` representation theory) and nothing more. |
| Daniel Bennequin (b. 1952) | S (1995 AG) | Contact topology, the Bennequin invariant; information topology | Nothing applicable. |
| Arnaud Beauville (b. 1947, to 1997), Gérard Ben Arous (b. 1957), Patrick Gérard (b. 1961), Guy Henniart (b. 1953), Pierre Julg, Marc Rosso, Joseph Oesterlé (b. 1954) | S (1995 AG) | Algebraic surfaces; random matrices and spin glasses; dispersive PDE and semiclassical measures; local Langlands; `KK`; quantum groups; Oesterlé–Masser | Henniart and Oesterlé are the arithmetic researcher's. Ben Arous's large deviations and Gérard's semiclassical measures are **asymptotic** statements — the contract forbids approximation, so nothing. Rosso's quantum groups give no finite-field transform. Beauville, Julg: nothing applicable. |
| Antoine Chambert-Loir (b. 1971) | S (self-identified; *"membrifié"* Sept 2001, retired 2021) | Arakelov geometry, heights | **Left to the arithmetic researcher.** |
| Claude Chabauty (1910–1990), Charles Pisot (1910–1984), Frédéric Roger (1910–1984) | P (*chrysalides* 1938; members through 1950) | Chabauty's method; Pisot–Vijayaraghavan numbers | Chabauty and Pisot are the arithmetic researcher's. (PV numbers are a near miss for A4 and die there with it.) |

**Named in the brief but NOT members** — with the source that says so, since the error matters for
attribution: **Jean Leray** (1906–1998): joined the preparatory committee in January 1935, attested at
**exactly four meetings**, and **expelled at the founding congress**, Besse-en-Chandesse, 10 July 1935 —
*"Leray, en état de dégonflage, est exclu ; on se réserve de le consulter sur des points spéciaux. (N.B. En fin
de congrès, on décide de proposer à Ehresmann de prendre la place vacante)."* (archives, quoted by Audin 2014
p. 2; Mashaal p. 29 lists him among non-members). **Not a founder, never a member, an éphémère participant of
six months.** His sheaves and spectral sequences are examined only to say they give nothing here.
**Pierre Gabriel** (1933–2015): **no source attests membership** — Séminaire Bourbaki exposés only; his
quiver/representation theory was examined all the same and gives nothing (our algebras are commutative and
split). **Jean-Pierre Kahane**: Mashaal p. 204, *"qui n'est pas un Bourbaki"*. **Jean-Benoît Bost, Christophe
Soulé**: no source attests membership (Séminaire speakers). Also wrongly listed elsewhere, with sources:
Jacques Tits, Saunders Mac Lane, René Thom, Marcel Berger, Paul-André Meyer, Michael Atiyah, Pierre Deligne,
Lichnerowicz, J.-L. Lions, Houzel, Bourguignon, Mandelbrot, Queneau, Choquet, and the phantom *"A. Mirlès"*
and *"Jean Dixmier"* (the member is **Jacques** Dixmier).

### 1.3 Left to the arithmetic researcher

Weil (number theory), Chevalley (class field theory, algebraic groups as arithmetic), Serre (Galois cohomology,
local fields, modular forms), Tate, Lang, Samuel, Grothendieck's algebraic geometry, Demazure, Raynaud,
Henniart, Oesterlé, Chambert-Loir, Chabauty, Pisot, Mazur. Grothendieck's **functional analysis and tensor
products** are mine and are treated in A2; Serre's **modular representation theory** is mine and is treated in
K2; Chevalley's **Bruhat decomposition** is mine and is treated in A3.

---

## 2. The ideas, with their verdicts

| id | member and work | the trick on this machine | modeled gain, ML-DSA-44 | kill test | status |
|---|---|---|---|---|---|
| **S1** | the exact junction-hint schedule (HINTED-SPONGE §5), optimised as a scheduling problem | 9 permutations in **two waves** `(5, 4)` = one four-way + one single, then one four-way; **3** hinted permutation inputs of 200 bytes, each compared on all 1,600 bits | **−55,000 net** (−64,900 execution, +9,600 calldata); **+22,400 better than CLAIMS C4** | `sched.py` (exhaustive over hint sets and wave assignments), `exact_chain.py` (80 honest runs, 800 single-bit tamperings) | **alive, modeled; exactness proved and checked** |
| S2 | — | can the schedule use fewer calls? | 0 | `sched.py`: 3 is the floor for 9 permutations at 4 a call, and the `(5,4)` shape attains the same cost in 2 program points | **refuted** (floor reached) |
| S3 | — | can the benefit be had with **no** extra input? | 0 | the chain `S_i = f(S_{i-1} ⊕ B_i)` has oracle-depth `n`; with no hint every wave holds ≤1 chain permutation | **refuted** (proved) |
| **K1** | Keccak team, *Implementation overview* §2.2; and the brief's "several steps commute or merge" | state in `F_2[Z/5 × Z/5 × Z/64]`: `θ = I + N_y·(X + X^{-1}Z)` with `N_y` **idempotent**; merge `λ = π∘ρ∘θ` across rounds | 0 | `keccak_algebra.py` A, C: `λ` is **not** a translation (fails in `x`); `χ` is translation-*equivariant* but not additive, so it does not commute with `θ` | **refuted** (proved + checked) |
| **K2** | **Serre**, *Représentations linéaires des groupes finis*, part III (modular case); Dixmier/Connes by analogy | diagonalise the lane direction: a Fourier transform over `F_2` or an extension that trivialises the rotations | 0 | `keccak_algebra.py` B: `F_2[Z/64] = F_2[s]/(s^64)` is **local** — one simple module, two idempotents. `F_2[Z/5] = F_2 × F_16` is semisimple, which is only why `θ` is `I` + rank ≤ 320 | **refuted** (proved + checked) |
| K3 | B9 of `LITERATURE.md` (deferred offsets), re-derived | store lanes pre-rotated so some rotations vanish | 0 | `θ` forces the offset `y`-independent, `χ` forces it `x`-independent, so it is constant every round | **refuted** (already in B9; confirmed) |
| K4 | — | fewer than **550 instructions a round for four states** | 0 | `keccak_algebra.py` D: work alone is **478** ops; forced operand copies **100**; floor **578** ops = 1,734 gas. 550 is below the floor | **refuted** (derived) |
| **K5** | **Eilenberg**-style logic minimisation; Boyar–Peralta, Stoffelen (ePrint 2016/198), Soeken (2020/530) | SAT-minimise `χ_5`, closing `LITERATURE` B13 | ≤ **−360** gas a four-way call (0.7%) beyond lane complementing | `chi_and_search.py` C2: `χ_5` needs ≥5 nonlinear gates (5 distinct quadratic monomials) and ≥5 final gates (no output is a single AND/OR of inputs, checked) ⇒ **floor 10 gates**; lane complementing already reaches 11 | **refuted as a lever** (derived); **B13 is now closed with a number** |
| **K6** | **Eilenberg**, *Automata, Languages and Machines*; straight-line program synthesis | superoptimise a 30–60 instruction kernel block | 0 | `chi_and_search.py` C3: branching `11·d^2` per instruction ⇒ `10^85` (d=8, n=30) to `10^207`; precedent, `LITERATURE` B12's run on **one** 11-instruction rotation aborted | **refuted** (counted) |
| K7 | — | lane complementing in `Keccak4x` / `Keccak1x` (KIO §2.2, `TCHES:ZYHK25` §4.1) — **already in `LITERATURE` B2, still unbanked** | −1,224 to −1,440 a four-way call; about **−4,000** a signature at 9 permutations | not run here (it is a build, not a research question) | **modeled, unbanked** — hand to the builder |
| K8 | — | first round cheaper when the capacity is known zero (`S_0 = 0`, `mu`, SampleInBall) | −48 gas a permutation, 3 of 9 ⇒ **−144** | counted: 8 parity XORs + 8 apply XORs saved | **refuted as a lever** (too small) |
| K9 | — | last round truncated when only `λ/4` bytes of the output are read | 0 in a batched schedule | the four lanes of a four-way call share the code; the truncatable permutation never ends up alone | **refuted** (counted) |
| **A1** | **Weil**, *L'intégration dans les groupes topologiques* (1940); **Cartan–Godement**; **Cartier** duality | use a different group of order 256 — `(Z/2)^8`, whose Walsh transform over `F_q` has **no multiplications** | 0 | `arith_kills.py` K1: every `F_q`-algebra isomorphism `Z_q[X]/(X^256+1) → F_q^256` is evaluation at the 256 roots up to a permutation (idempotents go to idempotents). The change of basis to the `(Z/2)^8` group basis is **21,846 nonzero of 65,536** (33%, closed form verified) ⇒ 21,846 mulmods against 1,024 butterflies | **refuted** (proved; illustration counted) |
| A1b | Poisson summation, the uncertainty principle; sparsity of `c` (τ = 39) and smallness of `z` (18 bits) | exploit sparse input / high-bits-only output | 0 | sparsity of `c` is lever **L7**, measured dead (KT8, 14.2 gas a word addition, +15k); the uncertainty principle gives `|supp f|·|supp f̂| ≥ 512`, vacuous at τ = 39 | **refuted** (already measured) |
| **A2** | **Grothendieck**, *Produits tensoriels topologiques* (1955) and the 1953 Résumé; **Koszul** complexes; Strassen and after | reduce the tensor rank of the degree-4 (or 8, 16) multiplication | **negative**: Karatsuba `d=4` is 9 `MUL` = 45 gas, Toom/CRT 7 = 35, against **one** `MUL` = 5 gas for the full `4×4` schoolbook | `arith_kills.py` K2 (2,000 random pairs, 0 mismatches): one 256-bit `MUL` **is** a rank-16 bilinear form at 5 gas; `MULMOD` mod `2^(15·16)+1` reaches rank 256 at 8 | **refuted** (counted). The metric theory of tensor norms is a statement about infinite-dimensional spaces and does not transfer at all |
| **A2b** | the same, pushed the other way | `mulmod(A, B, 2^256 − g)` would be the **whole** product in `Z_q[X]/(X^4 − g)` in one 8-gas instruction | −23 gas a product if it worked | `arith_kills.py` K3: exact iff `3(q−1)^3 + (q−1)^2 < 2^64`, i.e. `q < 2^20.81`. ML-DSA's `q = 2^23` **misses by 2.19 bits**; verified exact at `q = 1048573` (3,000 cases, 0 mismatches), fails at `q = 8380417` | **refuted for ML-DSA** — the sharpest near miss of this search. **Reopen for any lattice scheme with `q < 2^20.8`** |
| **A3** | **Bruhat** decomposition; **Bass**, *Algebraic K-theory* (1968), `SK_1` and elementary matrices; integer-to-integer lifting | factor the transform into unipotent/elementary (lifting) steps | **negative**: 3 multiplications for 1 | `arith_kills.py` K5, counted | **refuted** |
| **A4** | **Douady**, **Yoccoz**: rotation dynamics, continued fractions, the three-distance theorem; Pisot numbers | better Barrett/Shoup constants; a cheaper exact lane-safe reduction | 0 | the reduction is `mul, and, mulmod, and` = **34 gas a word of four lanes** (ARITHMETIC-RESULTS §1, measured). The constant's quality changes nothing: `PUSH32` is 3 gas for every 256-bit constant. Counting floor ≥ 2 multiplicative ops + 2 masks + 2 pushes ≈ 25–28 gas; **no construction found below 34** | **refuted as a lever** (derived); residual headroom ≤ 9 gas a word, unrealised |
| **A5** | **Teissier**-style Newton-polyhedron counting | a lane-dependent diagonal (the twist to `Y^4 − 1`) by **one** `MUL`/`MULMOD` | would save ~5,800 a transform, which is what stopping at 6 layers already saved | `arith_kills.py` K4: at the natural 64-bit pitch, **proved impossible** (with `p_i = 64i` the cross product `(i,j)` sits at `d_j + 64(i−j)`, so `d_1 − d_0` must avoid `(17, 239)` while two disjoint 48-bit windows inside 256 bits force `48 ≤ d_1 − d_0 ≤ 208`); 0 placements at any 16-bit-aligned pitch over 1,820 × 1,001 candidates | **refuted** (proved + searched). This supplies the missing *reason* for the twist row of `DEAD-LEVERS.md` |
| A6 | **Schwartz**, distributions | — | — | `Z_q^256` is finite and discrete; every approximation the theory offers is what the contract forbids | **refuted in one line**, as the brief asked |
| A7 | **Mandelbrojt**, lacunary series | — | — | lacunarity is an analytic-continuation statement about a disc; sparsity in a finite ring is lever L7, measured dead | **refuted in one line**, as the brief asked |

---

## 3. What is alive: S1, the exact two-wave schedule

### 3.1 The statement relied on

`HINTED-SPONGE.md` §5, and review R12: a SHAKE256 absorb chain may be cut at **junction states** supplied as
hints, each piece computed from its junction and compared **in full** with the next; this is exact **iff** the
chain starts from the all-zero state and every junction is compared on its 1,600 bits. `CLAIMS.md` **C4**
records the consequence as *"3 four-way calls: about 40,000 gas less in execution, about 32,000 net of its 400
bytes of hints"*.

**What is new here is that C4's schedule is not optimal.** Treating it as a scheduling problem — which
permutations may share a call, and what a call costs — gives a strictly better answer.

### 3.2 The structure

For ML-DSA-44 and 65 the nine permutations are: `MU = f(pad(tr‖M'))`, `SIB = f(pad(c̃))`, and the seven-block
absorb chain `P_1 … P_7` of `X = μ ‖ w1Encode(w1')` (64 + 768 = 832 bytes → 7 blocks). ML-DSA-87 has
64 + 1024 = 1088 bytes → 9 blocks, 11 permutations.

Dependencies: every block `B_i` needs `μ` (carried in `B_1`) and `w1'`, which needs `c`, i.e. `SIB`. So a
**non-hinted** `P_i` needs a wave strictly after `MU`, after `SIB`, and after `P_{i-1}`. A **hinted** `P_i` has
its 1600-bit input supplied and therefore **no dependency at all** — its check `I_i = S_{i-1} ⊕ B_i` is a
comparison done afterwards and never constrains the schedule.

Measured unit costs (this session, `evm run --statdump`, and the brief's own figures in brackets):

    Keccak4x, four states   53,763 gas  [53,371]
    Keccak1x, one state     22,630 gas  [22,150]      ratio 2.376 [2.410]

so a wave of `s` independent permutations costs `min over a of (a·C4 + max(0, s−4a)·C1)`:
`s = 1: 22,630 · 2: 45,260 · 3: 53,763 · 4: 53,763 · 5: 76,393`. **A four-way call pays from three states on.**

### 3.3 The schedule found (exhaustive search, `sched.py`)

**ML-DSA-44 and 65** — hints at the inputs of `P_2, P_4, P_6`, two waves of sizes `(5, 4)`:

| wave | permutations | calls | gas |
|---|---|---|---|
| 0 (before the lattice arithmetic) | `MU`, `SIB`, `P_2`(hint), `P_4`(hint), `P_6`(hint) | one `Keccak4x` + one `Keccak1x` | 76,393 |
| 1 (after `w1'` is computed) | `P_1`, `P_3`, `P_5`, `P_7` | one `Keccak4x` | 53,763 |

`P_1` takes `0 ⊕ B_1`; `P_3` takes `S_2 ⊕ B_3` with `S_2` from wave 0; likewise `P_5`, `P_7`. The three checks
are then `I_2 = S_1 ⊕ B_2`, `I_4 = S_3 ⊕ B_4`, `I_6 = S_5 ⊕ B_6`, with `S_1, S_3, S_5` the wave-1 outputs, and
`c̃' = trunc_{λ/4}(S_7)`.

**ML-DSA-87** — hints at `P_2, P_5, P_8`, three waves `(4, 4, 3)`, `3 × Keccak4x = 161,289`.

### 3.4 The exactness argument

Let `inp_i = I_i` if `i ∈ H` and `T_{i-1} ⊕ B_i` otherwise (`T_0 = 0`), `T_i = f(inp_i)`, and accept only if
`I_i = T_{i-1} ⊕ B_i` on all 1,600 bits for every `i ∈ H`. **Claim: all checks pass ⇒ `T_i = S_i` for every
`i`.** By induction. `i = 1`: either `P_1` is not hinted, so `inp_1 = 0 ⊕ B_1 = S_0 ⊕ B_1`, or it is and the
check forces `I_1 = T_0 ⊕ B_1 = S_0 ⊕ B_1`. Step: `inp_i` is either `T_{i-1} ⊕ B_i = S_{i-1} ⊕ B_i` by the
induction hypothesis, or `I_i`, which the check equates to the same thing. Hence `T_i = f(S_{i-1} ⊕ B_i) =
S_i`. ∎ So `c̃'` is the standard's value, the hint vector is **uniquely determined** by `(pk, sig, msg)` and
computable by anyone, and the relation is FIPS 204 Verify with one extra input — **no assumption beyond the
standard's**, unlike the fingerprint variant (HS2) of `HINTED-SPONGE.md` §§2–4.

The 1,600-bit comparison is load-bearing: comparing only the 1,088-bit rate would leave the 512-bit capacity
free (review R12). `exact_chain.py` checks this on real `Keccak-f[1600]`:

    ML-DSA-44/65: 40 honest runs, output matches SHAKE256 (64 bytes) every time
                  400 single-bit tamperings of a hint (135 of them in the CAPACITY, lanes 17..24): accepted 0
    ML-DSA-87:    40 honest runs; 400 tamperings (121 in the capacity): accepted 0

### 3.5 The gas, with the arithmetic shown (ML-DSA-44; the brief's units)

    sequential baseline                 9 x 22,150            = 199,350
    S1 calls                       (53,371 + 22,150) + 53,371 = 128,892
    raw execution saving                                        -70,458
    glue: pack 3 hints into the wave-0 lanes (25 x ~21 gas)        +525
          build the three block-words B_2, B_4, B_6 (17 x ~45)     +765
          three 1600-bit comparisons in one pass (25 x ~33)        +825
          S_6 from Keccak1x's layout into lane 3 of Keccak4x        +525
          margin                                                   +360
          -------------------------------------------------      +3,000   (modeled)
    one more cold account (Keccak4x beside Keccak1x)              +2,600
    -------------------------------------------------------------------
    execution saving                                             -64,858
    3 hints x 200 bytes at 16 gas a non-zero calldata byte        +9,600
    -------------------------------------------------------------------
    NET                                                          -55,258   (modeled)

    for comparison, CLAIMS C4 (3 four-way calls, 2 hints): -39,237 + 6,400  = -32,837
    S1 is better by                                                           22,421

With the units measured in this session (53,763 / 22,630) the raw execution saving is **−73,514** and the net
**−58,314**. **ML-DSA-65: the same, −55,258.** **ML-DSA-87:** `3 × 53,371 = 160,113` against `11 × 22,150 =
243,650`, raw −83,537, glue ~3,500, no extra account (all three calls are four-way, so `Keccak1x` is dropped),
calldata +9,600 ⇒ **net ≈ −70,400**.

Against the measured `MLDSA44K2` total of **481,499** gas (C10a), S1 would put the exact verifier at about
**426,000** of execution with 600 extra bytes of calldata — still exact, no HS2.

### 3.6 Answers to the brief's three questions on this lever

- **"Can the schedule be better — fewer calls, fewer hinted bytes?"** Fewer *calls*: no, 3 calls (or the
  equivalent `(5, 4)` two-wave form) is the floor for 9 permutations at 4 a call, and `sched.py` reaches it.
  Fewer *bytes*: 2 hints are enough only for the `(4, 3, 2)` shape, which costs 151,042 and loses by 22,000;
  1 hint cannot cover the chain in three waves at all. **3 hints / 600 bytes is optimal under this cost model.**
- **"Is there an exact way to get the benefit without an extra input?"** No. `S_i` depends on `S_{i-1}` only
  through `f`, so with no hint the chain has oracle-depth `n` and every wave holds at most one chain
  permutation; the four-way call then has nothing to fill it with. **Refuted (proved).**
- **"What is the best exact use of a four-way permutation at 53,371 against 22,150 for one state?"**
  `53,371 / 22,150 = 2.41`, so **use the four-way call for a wave of three or more states and the single-state
  code for one or two**. Every published scheme we know uses one or the other throughout; mixing them is what
  makes `(5, 4)` beat three four-way calls.

### 3.6b How S1 interacts with `KECCAK-RESULTS.md` (written in parallel, 2026-12-20)

That fork lowers the **single-state** permutation from 22,147 to **20,742** gas (`%Keccak1RoutineUnrolled`, in
the verifier's own code where a program may be 65,536 bytes) or 20,753 as a warm kernel. Re-running the cost
model with `C1 = 20,742`, `C4 = 53,371`:

- the break-even is `53,371 / 20,742 = 2.57` states — **still three**, so the schedule shape is unchanged;
- baseline `9 × 20,742 = 186,678`; S1 `(53,371 + 20,742) + 53,371 = 127,484`; **raw saving 59,194**;
- the `+2,600` cold account **disappears** (the single permutation is a routine, not a contract), so
  net ≈ `59,194 − 3,000 − 9,600 =` **−46,600**, against C4's `160,113` ⇒ `−26,565 − 6,400 =` −20,165.
  **S1 still beats C4 by about 26,400 gas.**

The two levers **compose**: the cheaper single permutation shrinks the baseline, S1 shrinks the number of
sequential permutations. The obvious next question, which neither fork answered, is whether #943's
*deferred-iota* round structure carries over to the **four-lane** layout of `Keccak4x` — if it does, `C4`
falls too and S1's margin over C4 widens further.

### 3.7 What it costs the interface, and what to do next

It **changes the interface**: 600 bytes more input (368/352/336 bytes for the H family today), computed off
chain from `(pk, sig, msg)` by the caller — the same shape as C4 and as the H family, but **with no assumption
beyond FIPS 204**. The cheapest kill test, in this order:

1. (ran) `sched.py`, `exact_chain.py` — the schedule and its exactness. **Done, above.**
2. Build the wave-0/wave-1 glue as a unit (`research/arith/KT*.eas` style) and measure it. If the glue exceeds
   about 10,000 gas the lever still wins; if it exceeds 60,000 it dies. **The modeled 3,000 is the one number
   in §3.5 that is not measured, and it is the number to attack first.**
3. Put `Keccak4x` and `Keccak1x` in one contract (code may be 65,536 bytes on Sepolia and hegota-devnet-0,
   `CLAIMS` C7) and the +2,600 disappears.

**The one structural risk, stated plainly.** `Keccak4x` packs four states as 25 words of four 64-bit lanes;
`Keccak1x` uses gapped two-lane words with `MUL` replication (`LITERATURE` B11). The `(5, 4)` schedule mixes
them, so `S_6` — the output of the single-state call — has to be moved into lane 3 of the four-way input
buffer, about 525 gas by the count above. That is inside the margin, but it is **modeled, not measured**, and
it is the only place where the lever could be eaten: if the conversion turned out to cost more than about
22,000 gas the `(5, 4)` shape would lose to three four-way calls (161,289 with 3 hints, or C4's 160,113 with
2). That is a 40× margin, so the lever is not fragile — but the conversion must be written and measured
before S1 is called anything but modeled. A verifier for ML-DSA-87 is free of the risk entirely: its optimal
schedule `(4, 4, 3)` uses only `Keccak4x`.

---

## 4. Rows to add to `DEAD-LEVERS.md` (not applied — for the main session)

| lever | why dead | what would reopen it |
|---|---|---|
| Generalized Fourier transforms on other groups of order 256 or 512 (`(Z/2)^8` and its multiplication-free Walsh transform over `F_q`) | proved impossible: every `F_q`-algebra isomorphism `Z_q[X]/(X^256+1) → F_q^256` is evaluation at the 256 roots of `X^256+1` up to a permutation of coordinates (primitive idempotents map to primitive idempotents), so the point set is forced and only the labelling is free. Counted: the change of basis to the `(Z/2)^8` group basis has **21,846 of 65,536** entries nonzero (`research/bourbaki/structure/arith_kills.py` K1) | a scheme whose transform is not an evaluation map |
| Reducing the tensor rank of the base multiplication (Karatsuba, Toom, CRT, Strassen, Koszul resolutions) | measured worse: one 256-bit `MUL` already computes the full `4×4` schoolbook (16 coefficient products, 2,000/2,000 exact) for **5 gas**; Karatsuba's 9 products are 9 `MUL` = 45 gas, Toom's 7 are 35. Rank is the wrong cost function when the machine sells a rank-16 bilinear form for 5 gas (`arith_kills.py` K2) | an instruction set without a wide multiplier |
| `mulmod(A, B, 2^256 − g)` as the whole product in `Z_q[X]/(X^4 − g)` in one instruction | proved impossible **for this `q`**: exact iff `3(q−1)^3 + (q−1)^2 < 2^64`, i.e. `q < 2^20.81`; ML-DSA's `q = 8380417 = 2^23` misses by **2.19 bits** (worst folded lane `2^70.58`). Verified exact at `q = 1048573` (3,000 cases, 0 mismatches) (`arith_kills.py` K3) | **any lattice scheme with `q < 2^20.8` and a degree-4 base ring** — then it is one 8-gas instruction for a whole base multiplication |
| A lane-dependent diagonal scaling (the twist of an element to `Y^4 − 1`) by one `MUL` or `MULMOD` | proved impossible at the natural 64-bit pitch: with data at `p_i = 64i` the cross product `(i,j)` lands at `d_j + 64(i−j)`, so `d_1 − d_0` must avoid `(17, 239)` while two disjoint 48-bit windows inside 256 bits force `48 ≤ d_1 − d_0 ≤ 208`; 0 placements at any 16-bit-aligned pitch over 1,820 × 1,001 candidates (`arith_kills.py` K4). This is the missing reason for the existing twist row | a pitch the transform produces for free (none known) |
| Lifting / elementary-matrix (Bruhat, Bass `SK_1`) factorisations of the transform; integer-to-integer transforms | proved worse by counting: a Cooley–Tukey butterfly already costs **one** multiplication, the 3-shear (Bruhat/Gauss) factorisation costs **three**; `SK_1` of a field being trivial gives existence, not length, and a dense `n×n` needs `O(n^2)` elementaries where the NTT needs `O(n log n)` (`arith_kills.py` K5) | — |
| Diophantine approximation (continued fractions, three-distance, Brjuno/Pisot) for cheaper Barrett/Shoup reduction | proved useless: the theory improves the *quality* of the reciprocal constant, and a `PUSH32` is 3 gas for every 256-bit constant. The measured reduction is 34 gas a word of four lanes; a counting floor is 25–28 and **no construction reaches it** | an instruction whose cost depends on its immediate |
| Keccak as algebra: a basis in which `θ, ρ, π, χ` commute or merge over several rounds | proved impossible: `θ = I + N_y·(X + X^{-1}Z)` **is** a multiplication in `F_2[Z/5 × Z/5 × Z/64]` (3,000 states, 0 mismatches), but `λ = π∘ρ∘θ` is **not** (it fails translation-equivariance in `x`), and `χ` is translation-equivariant yet quadratic, so it does not commute with `θ`. `χ` sits between every pair of linear layers (`keccak_algebra.py` A, C; `chi_and_search.py` C1) | — |
| A Fourier transform along the lane direction of Keccak (modular representation theory in characteristic 2) | proved impossible: `64 = 2^6`, so `F_2[Z/64] = F_2[s]/(s^64)` is **local** — one simple module, only the idempotents 0 and 1 — over `F_2` and over every extension. Nothing diagonalises a lane rotation (Serre, *Représentations linéaires*, part III; `keccak_algebra.py` B) | — |
| Fewer than 550 instructions a round for four Keccak states | proved impossible: the work alone is **478** ops (29 rotations at 11, 51 XOR, 25 AND, 5 NOT with lane complementing, 50 memory), and 100 operand copies are forced by reuse (each lane twice in `θ`, each `C[x]` twice, each `D[x]` five times, each `ρ/π` lane three times in `χ`) ⇒ **floor 578 ops = 1,734 gas**, against 749 ops = 2,212 measured (`keccak_algebra.py` D) | an instruction set with a rotate, or with free lane boundaries |
| SAT-minimising `χ_5` (LITERATURE B13's open experiment) | proved bounded: `χ_5` needs ≥5 nonlinear gates (its 5 quadratic monomials are distinct and one AND/OR adds at most one) and ≥5 further gates (no output is a single AND/OR of two inputs, checked) ⇒ **floor 10 gates**; lane complementing already gives 11. The whole remaining prize is **15 gas a round, 360 a four-way call, 0.7%** (`chi_and_search.py` C2) | — |
| Superoptimisation / program synthesis over a 30–60 instruction kernel block (Eilenberg-style automata, pebbling, register allocation) | cost exceeds benefit, counted: branching `11·d^2` per instruction gives `10^85` (d=8, n=30) to `10^207` (d=16, n=60); `LITERATURE` B12 already records an aborted run on **one** 11-instruction rotation. The only tractable target is a small Boolean block, i.e. `χ_5`, whose prize the row above bounds at 0.7% | an SMT encoding with a proved-complete pruning, and a block of ≤12 instructions |
| Keccak's first round made cheaper because the capacity is zero | measured too small: 8 parity XORs + 8 apply XORs = **48 gas a permutation**, and only 3 of the 9 permutations have a known-zero capacity: **−144 gas** | — |
| Schwartz distributions; Mandelbrojt lacunary series | not applicable: `Z_q^256` is finite and discrete and the contract forbids approximation; sparsity in a finite ring is lever **L7**, measured dead (KT8) | — |

Also, for `CLAIMS.md`: **C4 should be superseded by S1** (3 hints and a `(5, 4)` two-wave schedule, about
22,400 gas better than its 3 four-way calls), and `LITERATURE` **B13** should be marked closed by K5.

---

## 5. What could not be accessed

- `ToSC:StoDae18`, Stoffelen–Daemen, *Column Parity Mixers*, ToSC 2018(1) 126–159 — the obvious published home
  for "`θ` as multiplication in a polynomial ring" and the column-parity kernel. `tosc.iacr.org` and the COSIC
  mirror are both behind an anti-bot wall from this sandbox. **Everything attributed to that framing here is
  re-derived and script-checked (`keccak_algebra.py`), not cited from it.** A reader with access should check
  whether their invertibility results say anything about `θ^{-1}` that we have missed.
- `EPRINT:Soeken20` (2020/530) and `FSE:Stoffelen16` (2016/198) were used only by name and date, from
  cryptobib; the `χ_5` floor in K5 is derived here, not taken from them.
- Post-1973 Bourbaki attendance: the public tier of the Bourbaki Archives ends at *La Tribu* N°89 (Varenna,
  24–30 Sept 1973), and the scans carry no OCR layer. **Every member from Connes onward is scholarly-source
  only.** The 1953 *règlement* (item 763), which would settle the formal grades and the age-50 rule, could not
  be read. Beaulieu's *Math. Intelligencer* 15 (1993) 27–35 and her 1989 Montréal thesis, and Aubin's *Science
  in Context* 10 (1997) 297–342, are paywalled; what is attributed to Beaulieu here reaches us through Mashaal
  and Audin quoting her. Wikipedia's lists of 44–48 names carry **no per-row citation** and were not relied on.
- The glue of §3.5 (3,000 gas) is **modeled, not measured**: no `.eas` was written for it in this session.
