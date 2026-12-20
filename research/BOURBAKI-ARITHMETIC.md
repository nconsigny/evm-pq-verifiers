# The Bourbaki collective, read for an exact arithmetic saving in ML-DSA verification

Researcher's note, 2026-12-20, arithmetic side (the negacyclic products and transforms of
Z_q[X]/(X^256 + 1), q = 8380417 = 2^23 - 2^13 + 1, and the reductions and bit manipulations
around them). The brief is `research/BOURBAKI-BRIEF.md`; the ledgers read first are
`CLAIMS.md`, `DEAD-LEVERS.md`, `ARITHMETIC-RESULTS.md`, `LITERATURE.md` C and D, `SYNTHESIS.md`.
A second researcher takes analysis, topology, representation theory, homological and categorical
methods, automata, dynamics and the Keccak side; §2 names which members are left to them.

Everything numeric here is against the measured baseline of `CLAIMS.md` C10 and C10a:
**MLDSA44K2 481,499 gas**, of which MLDSAForward2 10,758 a call (5 calls) and MLDSA44Matrix2
42,373 a call (4 calls), **390 gas an element of a row** (64 elements a row), and the
corresponding 576,317 / 810,657 for ML-DSA-65 / 87 at 445 / 561 gas an element.

Reproduce:

    .venv/bin/python -I research/bourbaki/arith/roots.py          # the roots of the transform
    .venv/bin/python -I research/bourbaki/arith/modg.py           # the modulus 2^256 - g
    .venv/bin/python -I research/bourbaki/arith/structure.py      # three impossibility checks
    .venv/bin/python -I research/bourbaki/arith/draft_units.py    # writes KB1.eas, KB2.eas
    .venv/bin/python -I research/bourbaki/arith/test_bourbaki.py 400   # runs and measures them

---

## 1. The one structural finding, stated first

**On this machine a multiplication is not a cost and a linear map is.** Two measured facts:

- `mul` of two words of four 64-bit lanes performs the 10 low coefficient products of the
  linear convolution of two degree-3 polynomials; `mulmod` by 2^256 - 1 performs the other 6.
  **16 coefficient products for 13 gas of opcode = 0.81 gas a scalar multiplication**
  (`structure.py` C: 2000/2000 exact; the primitive is LITERATURE C18, independently
  reproduced here).
- `add` on a word is 3 gas for 4 lanes = 0.75 gas a scalar addition. A *distinct operand*
  brought to the top of the stack is 3 gas whatever is done with it, and
  `ARITHMETIC-RESULTS.md` §1 measures the kernels' operand traffic at its minimum (within 8
  pushes of the floor in the forward kernel, 31 in the ML-DSA-44 matrix kernel).

So a scalar multiplication and a scalar addition cost the same, and what costs is operands.
Every classical technique whose content is *fewer bilinear multiplications at the price of more
linear combinations* — Karatsuba, Toom–Cook, Winograd, Strassen, and the Chudnovsky–Chudnovsky
multiplication algorithms from curves with many points — is at best neutral here and loses on
the operands it adds. That one sentence kills directions 5 and most of 3 of the brief, and it
is the reason L2c (stop at degree 4, multiply with `mul` + `mulmod`) beat everything the
arithmetic fork tried.

The sharp form, for the base ring:

> **Proposition (the degree of the base ring is forced).** Let the base ring be
> Z_q[Y]/(Y^d - g) with the d coefficients in lanes of p bits of one 256-bit word, products
> summed over L + 1 polynomials. Exactness needs d p ≤ 256 and
> p ≥ 2 log2 q + log2(d (L + 1)) ≈ 46 + log2(d(L+1)). For ML-DSA-44 (L + 1 = 5) that is
> p ≥ 51, hence d ≤ 5; and d must divide 256. **d = 4 is the unique maximum**, and it is what
> L2c runs. d = 2 halves the products an instruction and adds a transform layer; d = 8 needs
> two words and four linear products a product (DEAD-LEVERS, "stopping after five layers").

This is the certificate the campaign did not have that L2c sits at the optimum of its family,
and it is why "more layers" (the ported kernels, d = 1) and "fewer layers" both lose.

---

## 2. The collective, with one verdict line each

The list is established from primary sources: the Association's own site
(https://www.bourbaki.fr/, which publishes **only the nine founders** and no later member
list), the Bourbaki Archives (http://archives-bourbaki.ahp-numerique.fr/, AHP-PReST /
Université de Lorraine / CNRS, scientific direction C. Houzel with L. Beaulieu), whose index
"Membres présents aux réunions" transcribes the attendance roll at the head of every meeting
record and of every *Tribu* and encodes status in the name (bare = member, `(chrysalide)`,
`(cobaye)`, `(cobaye transformé)`, `(invité)`, `(visiteur)`); and the standard histories:
L. Beaulieu, "A Parisian Café and Ten Proto-Bourbaki Meetings (1934–1935)", *Math.
Intelligencer* 15/1 (1993) 27–35; A. Borel, "Twenty-Five Years with Nicolas Bourbaki,
1949–1973", *Notices AMS* 45/3 (1998) 373–380; P. Cartier interviewed by M. Senechal, "The
Continuing Silence of Bourbaki", *Math. Intelligencer* 20/1 (1998) 22–28; M. Mashaal,
*Bourbaki: A Secret Society of Mathematicians* (AMS 2006); G. Ricotier, thèse, Strasbourg 2021.

**The archives end at *La Tribu* N°89, 24–30 September 1973.** Dates below that end in 1973
mean "the corpus ends", not "left". The generation scheme is Cartier's and is single-source.
Membership after 1973 rests on the minutes of the general assembly of 20 October 1995 printed
in Mashaal p. 17, and on interviews.

### 2.1 Founders (the nine of the Besse-en-Chandesse engagement roll, July 1935)

| member | years | verdict for this problem |
|---|---|---|
| **André Weil** (1906–1998), number theory and algebraic geometry | 1934–1956 (rolls to 1966) | **The direction examined hardest.** "Sur certains groupes d'opérateurs unitaires", *Acta Math.* 111 (1964) 143–211 (the metaplectic representation; §I.3–I.6 for a finite abelian group, where the Fourier transform factors as chirp · convolution · chirp) and "Numbers of solutions of equations in finite fields", *Bull. AMS* 55 (1949) 497–508 (Gauss and Jacobi sums). Gives Bluestein's and Rader's identities their algebraic reason. **Refuted on this machine by measurement**: idea W1, §4. |
| **Claude Chevalley** (1909–1984), class field theory, algebraic groups | 1934–c.1956 (rolls to 1970) | Chevalley–Warning ("Démonstration d'une hypothèse de M. Artin", *Abh. Math. Sem. Hamburg* 11 (1935) 73–75) counts solutions of low-degree forms; it bounds nothing about the *cost* of evaluating one. *Théorie des groupes de Lie* II–III and the theory of algebraic groups give the split-torus picture of F_q^256 used in §4 W4. **Nothing exact.** |
| **Jean Delsarte** (1903–1968), harmonic analysis, association schemes | 1934–c.1954 | The Delsarte theory of commutative association schemes (via his students; "An algebraic approach to the association schemes of coding theory", Philips Res. Rep. Suppl. 10, 1973) is the right frame for "two bases of a commutative algebra, and the eigenmatrix between them": our NTT *is* the eigenmatrix of the negacyclic translation scheme. **Verdict: the frame is right and empty** — any coarsening (fusion scheme) loses the ring product, which the verifier needs in full. See W6. |
| **Jean Dieudonné** (1906–1992), algebra, formal groups | 1934–c.1956 (rolls to 1970) | Dieudonné modules and the classification of formal groups over a perfect field of characteristic p: our modulus is a prime q ≈ 2^23 and the machine's word is 2-adic; there is no common base. The 2-adic content we use (Hensel inversion of q mod 2^64) is one precomputed constant. **Nothing exact**; see W5. |
| **Henri Cartan** (1904–2008) | 1934–c.1956 (rolls to 1968) | sheaves, homological algebra — **left to the second researcher.** |
| **Szolem Mandelbrojt** (1899–1983) | 1935–1938 | Dirichlet series, quasi-analytic classes — **left to the second researcher.** |
| **René de Possel** (1905–1974) | 1934–at least 1946 | measure and integration — **left to the second researcher.** |
| **Jean Coulomb** (1904–1999) | May 1935–1937 | geophysics; 0 rédactions — **nothing.** |
| **Charles Ehresmann** (1905–1979) | 1936–1950 | fibre bundles, jets, groupoids — **left to the second researcher.** |

### 2.2 The original nine of 14 January 1935 who are not on the official list

| member | verdict |
|---|---|
| **Paul Dubreil** (1904–1994), ideal theory, semigroups | On the nine-man list of 14 Jan 1935, attended one meeting (11 Feb 1935), resignation announced 8 Apr 1935 (Ricotier p. 26: "n'a donc pas concrètement participé"). His ideal theory (*Algèbre*, and the theory of quotients of ideals) says nothing about Z_q[X]/(X^4 - g), which is a product of 4 fields and has no interesting ideal structure: the 4 maximal ideals are the 4 roots, and splitting into them **is** the two transform layers that L2c deliberately does not compute. **Dead, with the reason.** |
| **Jean Leray** (1906–1998) | Four café meetings, expelled at Besse, July 1935; PDE, sheaves, spectral sequences — **left to the second researcher.** |

### 2.3 The chrysalides of 1938 and the wartime cohort

| member | years (archive rolls) | verdict |
|---|---|---|
| **Claude Chabauty** (1910–1990), Diophantine geometry, geometry of numbers | chrysalide Sept 1938; rolls 1942-08-05 → 1950-04-05 | Chabauty's method and the Chabauty topology bound *rational points*; the Chabauty-style question here would be "an integer polynomial with small coefficients that agrees with A z - c t1 2^d on its high bits". **Proved impossible**, see W6: q is prime, Z/q has no proper subgroup, so the high bits are not a function of anything coarser than the full residue (`structure.py` B: HighBits already differs between residues agreeing above bit 4). |
| **Charles Pisot** (1910–1984), Pisot–Vijayaraghavan numbers, beta-expansions | chrysalide Sept 1938; rolls 1945-07-15 → 1950-04-05 | Beta-expansions and redundant number systems. **Already spent and quantified**: the lane layout of the kernels *is* a β-expansion with β = 2^64 and its redundancy is the lane slack. In the row accumulator a lane is at most 20 (2^32 - 1)(2^27 - 1) < 2^64, i.e. **9.7 bits of slack**, which is the whole of the carry-freedom available and is 54 bits short of a fifth lane. **Dead with a number.** |
| **Laurent Schwartz** (1915–2002) | chrysalide 1940; member 1946–1966 | distributions — **left to the second researcher.** |

### 2.4 Second generation (Cartier's list; archive dates)

| member | years (rolls) | verdict |
|---|---|---|
| **Pierre Samuel** (1921–2009), commutative algebra | cobaye 1945; member 1947-11-08 → 1971-03-17 | Zariski–Samuel *Commutative Algebra* I–II; "About Euclidean rings", *J. Algebra* 19 (1971) 282–301. The factorial/Euclidean structure of Z and of Z_q[X] is what makes the Euclidean divisions of `Decompose`/`UseHint` what they are. **The one place where this bites is the form of q - 1** (§5, idea A1): q - 1 = 2^13 · 3 · 11 · 31, so ML-DSA-44's γ2 = (q-1)/88 gives 44 cells and the `UseHint` wrap is modulo 44, where ML-DSA-65/87 (16 cells) wrap by a mask. That is the one measured anomaly in the kernels (30.7 against 9.4 gas a coefficient). **Alive as a flagged lever, not as a Bourbaki result.** |
| **Jean-Pierre Serre** (b. 1926) | cobaye 1949; member 1949-12-01 → 1972-06-07 | *Corps locaux* (ramification, the tower Q_p ⊂ …) and *Cours d'arithmétique* ch. I (quadratic Gauss sums). Two tests run against his material: the cyclotomic tower Z[ζ_512] ⊃ Z[ζ_256] ⊃ … as Karatsuba over the tower (**refuted**, W3), and Gauss sums as the density of the chirp (**refuted**, W1). Also "Sur le nombre des points rationnels d'une courbe algébrique sur un corps fini" (*CRAS* 296 (1983) 397–402), the curves that feed Chudnovsky-type multiplication: **irrelevant here because q is huge and the algebra is split** (rank = dimension = 4, no AG construction needed or useful). |
| **Serge Lang** (1927–2005) | cobaye 1954; member 1955-05-30 → 1963-06-23 | *Algebra* ch. VI (Galois theory, normal bases), *Cyclotomic Fields*. **Normal bases are not available**: F_q^256 = Z_q[X]/(X^256+1) is a *split* algebra, a product of 256 copies of F_q, not a field extension, so there is no Galois extension to carry a normal basis or Gauss periods. The Galois action on the 512th roots permutes the 256 slots, but the slot values of a polynomial with rational coefficients at conjugate roots are **independent** (the polynomial is not fixed by anything), so there is no descent and no saving. **Dead, proved by inspection.** |
| **John Tate** (1925–2019) | visiteur 1954; member 1958-06-25 → 1969-06-17 | Lubin–Tate formal groups ("Formal complex multiplication in local fields", *Ann. Math.* 81 (1965) 380–387), p-divisible groups. Same verdict as Dieudonné: a 2-adic machine and a q-adic arithmetic with no common base; what we use 2-adically (Montgomery/Plantard) is already maximal, W5. |
| **Roger Godement** (1921–2016) | 1947-03-15 → 1969-06-17 | harmonic analysis, sheaves — **left to the second researcher.** |
| **Jean-Louis Koszul** (1921–2018) | 1950-10-08 → 1972-03-10 | Koszul complexes — **left to the second researcher.** |
| **Jacques Dixmier** (b. 1924) | 1950-10-08 → 1970-06-04 | operator algebras — **left to the second researcher.** |
| **Samuel Eilenberg** (1913–1998) | 1950-10-08 → rolls to 1963-06-23 (sources say left 1966) | category theory, automata — **left to the second researcher.** |
| **Frédéric Roger** | 1947-03-15 → 1950-04-05 (11 rolls) | in no published member list; analysis — **nothing examined.** |

### 2.5 Third generation

| member | years (rolls) | verdict |
|---|---|---|
| **Alexander Grothendieck** (1928–2014) | cobaye 1950; member 1955-10-23 → **1965-07-25** (the widespread "left 1960" is contradicted by the rolls; there is a gap 1960–63) | EGA/SGA: schemes, descent, the six operations. Descent is the right word for "compute on a cover and glue", which is what an NTT is; but the cover here is the full splitting, and §1's proposition says the splitting past degree 4 costs more than it saves. His tensor-product work (*Produits tensoriels topologiques*) is the second researcher's. **Nothing exact.** |
| **Armand Borel** (1923–2003) | visiteur 1951; member 1955-05-30 → 1972-06-07 | linear algebraic groups: the Bruhat decomposition of SL_2(F_q) is exactly the "chirp · Fourier · chirp" factorisation that W1 tests. **Refuted with it.** |
| **François Bruhat** (1929–2007) | cobaye 1950/1955/1956; member 1956-06-24 → 1973-06-06 | Bruhat decomposition, Bruhat–Tits buildings. Same as Borel: the decomposition G = B ∪ BwB makes the Fourier transform a product of three triangular (= diagonal/chirp) factors and one Weyl element. **On this machine the triangular factors are the expensive ones** (measured: 123 gas a word, §4 W1), which is the exact inversion of the usual cost model. **Refuted, with the number.** |
| **Pierre Cartier** (1932–2024) | cobaye 1951/1955/1956; member 1956-06-24 → 1983 (his own account) | Cartier duality for finite commutative group schemes; Witt vectors; "Une nouvelle opération sur les formes différentielles" (*CRAS* 244 (1957) 426–428). Cartier duality is the algebraic statement that the group algebra and its dual are exchanged by the Fourier transform. Tested as W2: the dual basis in which the lane-Hadamard product would be cheap requires a length-4 DFT **in the lane ring Z/2^64**, and 4 is not invertible there, so no such basis exists. **Proved impossible.** |
| **Michel Lazard** (1924–2000), p-adic analytic groups, formal groups, the Lazard ring | **membership unattested**: no attendance roll in all 891 archive items; two rédactions as an outside author (n°432, Feb 1965; n°516 with Cartan, June 1968); absent from Mashaal, from both Wikipedia lists and from Numericana | Lazard's *Groupes analytiques p-adiques* (Publ. IHÉS 26, 1965) and his formal-group work are the deepest "2-adic" material in the collective. **Tested and dead**, W5: the only 2-adic operation the verifier performs is a Hensel inverse of q modulo 2^64, and it is already *shared across four lanes by one `mulmod`* (8.5 gas a coefficient, `ARITHMETIC-RESULTS.md` §1); the sharing is capped at 4 by the lane width a product needs, not by the arithmetic. |

### 2.6 Fourth generation

| member | years (rolls) | verdict |
|---|---|---|
| **Michel Demazure** (b. 1937), algebraic groups and group schemes | cobaye transformé 1965-07-25; member 1966-03-13 → 1973-09-24 | SGA 3 and Demazure–Gabriel *Groupes algébriques*: the split-torus description of the diagonalisable group scheme μ_4, i.e. of the factorisation of X^4 - g. Confirms W4's statement that the quartic splits and that its "diagonal basis" is the last two transform layers. **Nothing exact beyond what §1 proves.** |
| **Michel Raynaud** (1938–2018), Néron models, rigid geometry | invité 1966; cobaye transformé 1967-06-26; member 1967-09-30 → 1973-09-24 | Néron models and the "best integral model" question is the right shape for "which representative of the key is cheapest", but the answer here is finite and already enumerated (§5, A2: the key's freedom is exactly a permutation, 64 scalars and 64 twists). **Nothing exact.** |
| **Pierre Deligne** (b. 1944) | **not attested as a member.** The archive records him as `(cobaye)` at congress N°67, Cargèse, 13–20 March 1966; as `(invité)` at N°80, Calvi, 4–15 June 1970; and as the author of Rédaction n°469, "Catégories abéliennes", May/June 1966, 54 pp. He never receives the `cobaye transformé` label that Douady, Demazure, Verdier and Raynaud each receive on conversion; he is absent from Borel, from Cartier's generation lists, from Mashaal's enumeration and from every published member list. H. Bass (member 1970–1982) refers to that draft: "Deligne wrote a very nice draft on category theory, and these ideas are au frigidaire" (arXiv:2502.09751). **The widely repeated "joined Bourbaki in 1978" could not be sourced to any page that actually contains it and should not be propagated** (it looks like a conflation with his Fields medal year). No resignation is reported because no membership is. | Weil I and II (*Publ. IHÉS* 43 (1974), 52 (1980)) bound exponential sums; the bound that would matter here is a *computational* one and Weil II gives none. His work with Lusztig on representations of finite groups of Lie type is the second researcher's. **Nothing exact.** |
| **Jean-Louis Verdier** (1937–1989) | cobaye transformé 1966-03-13 → 1973-06-06 | derived categories — **left to the second researcher.** |
| **Adrien Douady** (1935–2006) | cobaye transformé 1963-09-26 → 1973-09-24 | complex geometry, holomorphic dynamics — **left to the second researcher.** |
| **André Gramain** (b. 1943) | cobaye 1966–68; member 1969 → 1973-09-24 | geometric topology — **left to the second researcher.** |
| **Hyman Bass** (b. 1932) | **1970–1982** (self-reported, arXiv:2502.09751); rolls 1970-03-06 → 1973-06-06 | algebraic K-theory and noncommutative algebra: he was brought in, in his own words, because Bourbaki "needed strength in algebra, especially noncommutative algebra". K_1 and the stable-range arguments say nothing about the cost of a fixed bilinear map. **Nothing exact.** |
| **Barry Mazur** (b. 1937) | 2 unqualified rolls, 1972–1973, and in the engagements of *Tribu* N°86–89; **in no published member list** | arithmetic geometry, Eisenstein ideal, deformation theory. Nothing bears on an exact word-level saving. **Nothing exact.** |
| **Louis Boutet de Monvel** (1941–2014) | 1970-03-06 → 1973-09-24 | microlocal analysis — **left to the second researcher.** |
| **Bernard Teissier** (b. 1945) | cobaye 1973-03-29; "invité permanent" 1973-09-24; chaired the 1995 assembly | singularity theory, Newton polyhedra and toric methods. Newton polygons are how one reads the 2-adic valuation of the roots of a polynomial — the nearest thing in the collective to "the shape of q = 2^23 - 2^13 + 1". Tested as W5/A1; the shape of q is already fully exploited (K-RED and its variants are dead, LITERATURE C11/C11b) and the only residue is the *factorisation of q - 1* (A1). |

### 2.7 Fifth generation and after (members present at the general assembly of 20 October 1995, Mashaal p. 17)

Teissier (presiding), **Arnaud Beauville**, Gérard Ben Arous, Daniel Bennequin, Patrick Gérard,
**Guy Henniart**, Pierre Julg, Olivier Mathieu, **Joseph Oesterlé**, Marc Rosso, Georges
Skandalis, Jean-Christophe Yoccoz. Plus **Alain Connes** (about one year, c. 1978, his own
account) and **Antoine Chambert-Loir** (September 2001 – 2021, *Quanta*, 9 Nov 2020, the only
publicly self-identified member of the current era).

| member | verdict |
|---|---|
| **Joseph Oesterlé** (b. 1954), number theory | The abc conjecture (Oesterlé–Masser) and his work on Mordell–Weil bound *sizes of integer solutions*; the verifier needs none. His exposés on polylogarithms and on the Bombieri–Vinogradov theorem give no computational identity for Z_q[X]/(X^256+1). **Nothing exact.** |
| **Arnaud Beauville** (b. 1947), complex algebraic geometry | Prym varieties, the Verlinde formula. The Verlinde formula is a finite Fourier sum over a level-k lattice and is evaluated by Gauss sums — the same family as W1 and refuted with it. **Nothing exact.** |
| **Guy Henniart** (b. 1953), local Langlands, p-adic groups | The local Langlands correspondence for GL_n, and in particular the *epsilon factors* (Deligne–Henniart) which are Gauss sums over local fields. Same family as W1; and the representation-theoretic content is the second researcher's. **Nothing exact.** |
| **Daniel Bennequin**, **Georges Skandalis**, **Pierre Julg**, **Alain Connes**, **Gérard Ben Arous**, **Patrick Gérard**, **Jean-Christophe Yoccoz**, **Olivier Mathieu**, **Marc Rosso** | contact topology, operator algebras, KK-theory, noncommutative geometry, probability, dispersive PDE, dynamics, Lie representation theory, quantum groups — **all left to the second researcher.** |
| **Antoine Chambert-Loir** (b. 1971) | arithmetic and Arakelov geometry; heights. Heights measure the arithmetic size of a point, which is the right language for "z is short", but the saving a height inequality could give is a *bound*, and the verifier needs an exact value. Tested as A3 (the shortness of z) and killed by measurement. **Nothing exact.** |

### 2.8 Attended but never members (checked so they are not mistaken for sources)

Emil Artin, Élie Cartan, Yves Rocard, Raymond Queneau (guests of a single meeting);
Jacques Tits (archive shows one unqualified roll, March 1970, but Cartier states flatly
"he wasn't formally a member of Bourbaki"; buildings and the Bruhat–Tits theory were read
under Bruhat above); Saunders Mac Lane ("never a member", Cartier); René Thom, Marcel Berger,
Bernard Malgrange, Jean Giraud, Hervé Jacquet, Jean-Pierre Ramis, Michel Duflo, Renée Elkik
(cobayes who never converted). **Not members and not examined as such:** Gérard Laumon,
John Coates, Jean-Pierre Bourguignon, Christophe Soulé — all Séminaire Bourbaki *speakers*,
which is not membership; French Wikipedia's `Catégorie:Bourbaki` conflates the two and is the
source of most false positives in circulation.

---

## 3. Table of ideas

Gain is execution gas for ML-DSA-44 against MLDSA44K2 (481,499); a negative number is a saving.

| id | member and work | the trick on this machine | modeled gain, ML-DSA-44 | kill test | status |
|---|---|---|---|---|---|
| **W1** | Weil, *Acta Math.* 111 (1964) §I.3–I.6 (metaplectic rep.); Borel/Bruhat decomposition of SL_2; Bluestein; Rader | twist each quartic X^4 - g to Y^4 - g0 with g0 small, so that **one `mulmod` modulo 2^256 - g0 is the whole degree-4 product** (c_{k+4} comes back already multiplied by g0): a product falls from 2 instructions and 2 accumulators to 1 and 1 | **+31,168 (a loss)**; +26,112 for 65, +8,192 for 87 | KB1.eas (the chirp of one word) and KB2.eas (one element, five one-`mulmod` products), assembled and run | **refuted (measured)** |
| **W2** | Cartier duality; Rader's reduction of a DFT to a convolution | do the per-lane diagonal as a Hadamard product in the dual basis, where `mulmod` already convolves the lanes | — | a length-4 DFT in the lane ring Z/2^64 needs 4 invertible there; it is not | **proved impossible** |
| **W3** | Serre, *Corps locaux*; Lang, *Cyclotomic Fields*; Samuel — the tower Z[ζ_512] ⊃ Z[ζ_256] ⊃ … | Karatsuba over the tower: f = f_e(Y) + X f_o(Y) with Y = X², so a product in R_256 is 3 products in R_128 | ≈ **+57,000** (the measured "+45 gas a product" of stopping a layer early, DEAD-LEVERS) | §1: a product is 0.81 gas a scalar multiplication and an operand is 3 gas; Karatsuba buys multiplications with operands | **refuted (modeled from measured parts)** |
| **W4** | Lang, *Algebra* ch. VI; Chevalley; Demazure–Gabriel (normal bases, Gauss periods, split tori) | find a basis of the split algebra F_q^256 in which the transform of a small-coefficient input, or the inverse towards the high bits only, is cheaper | — | F_q^256 is a *product of fields*, not a field extension: no normal basis, no Gauss period. The Galois action permutes the 256 slots but the slot values of a rational-coefficient polynomial are independent | **proved impossible** |
| **W5** | Dieudonné; Lazard, *Groupes analytiques p-adiques*; Cartier (Witt); Serre/Tate (Lubin–Tate); Teissier (Newton polygons) | share one 2-adic (Hensel/Teichmüller) computation between several reductions modulo q inside one 256-bit word | 0 | it is already done: `and`, `mulmod` by q 2^192 modulo 2^256 - 1, `and` reduces **four lanes with one 2-adic step, 8.5 gas a coefficient**; the sharing is capped at 4 by the 64 bits a product needs, not by the arithmetic | **already spent; nothing left** |
| **W6** | Chabauty (integral points); Delsarte (association schemes); Dubreil (ideals) | an exact shortcut for the **high bits** of A z - c t1 2^d: compute in a coarser object and read HighBits off it | — | q is prime, so Z/q has no proper subgroup and no coarser additive quotient exists; `structure.py` B exhibits residues agreeing above bit 4 with different HighBits | **proved impossible** |
| **W7** | Pisot (β-expansions, redundant number systems) | a carry-free or lane-safe redundant representation | 0 | the lane layout *is* a β-expansion with β = 2^64; its redundancy is the lane slack, measured at **9.7 bits** in the row accumulator, 54 short of a fifth lane | **already spent** |
| **W8** | Serre (curves with many points); Chudnovsky–Chudnovsky; Alder–Strassen | fewer bilinear multiplications in Z_q[Y]/(Y^4 - g) or F_q^256 | — | the rank of the split algebra is its dimension, 4; four separate `mul` is 20 gas of opcode before any operand, against 13 for the 16-product schoolbook that `mul` + `mulmod` already runs | **proved worse** |
| **W9** | Weil/Nussbaumer with small data (c ternary, t1 10 bits) | c·t1 as 256 products in R = Z[Y]/(Y^16+1), each one `mulmod` modulo 2^240+1 (256 coefficient products for 8 gas) | ≥ **+5,000**, and the bound fails | coefficients of c·t1 reach τ·1023 = 39,897 > 2^15: they do not fit 15-bit lanes; splitting c doubles the products. Even granting the packing: 18,432 + ≈11,500 of unpacking against ≈25,000 today | **refuted (modeled)** |
| **W10** | Bluestein proper, applied to the 64-word transform | the six word-level layers as 2 chirps and one cyclic convolution of length 128 | **+5,000 before the convolution is written** | two chirps are 2 × 64 × 123 = 15,744 gas, against 10,758 for the whole transform; and the length-128 convolution across *words* is not one instruction | **refuted (measured chirp)** |
| **A1** | Samuel (Euclidean division); the form of q | q - 1 = 2^13 · 3 · 11 · 31, so ML-DSA-44's γ2 = (q-1)/88 gives **44** cells and `UseHint` wraps modulo 44, where 65/87 (16 cells) wrap by a mask. The ported tail pays 30.7 gas a coefficient for 44 and 9.4 for 65 | **-16,000 (modeled, ML-DSA-44 only)** | write the SWAR `UseHint` + `w1Encode` as a unit (8 coefficients in 32-bit lanes) and measure against 7,862 a row | **alive, modeled, untested** |
| **A2** | Raynaud/Demazure (best model, split torus) | the key's layout freedom, made complete | 0 beyond L2c | §5: the freedom is exactly a permutation of the 64 elements, 64 scalars λ_n and 64 twists s_n; λ is already spent, s is W1 | **closed (proved complete)** |
| **A3** | Chambert-Loir (heights); "z is short" | a representation of the key in which the verifier's work on z is smaller because z has 18-bit coefficients and c is sparse | 0 | z's transform does not involve the key, and after one layer z's coefficients are 41 bits and after two 64: the shortness is gone before the second layer. c sparse: ~15 of 16 slices are nonzero, and branching on it is data-dependent code | **refuted (counted)** |
| **A4** | — (the only byte-for-gas trade that survives) | the key at 64 bits a coefficient, so that no `and` is needed on a key operand | **-7,700**, for +20,480 bytes | break-even: 64 gas a byte in calldata ⇒ never; 1,543 gas a byte in code ⇒ **4,103 verifications** | **known (DEAD-LEVERS), re-derived here** |

---

## 4. W1 in full: the chirp, and the one-instruction product that it would buy

This is the idea the brief put first and the only one that reached a measurement.

### 4.1 The statement relied on

A. Weil, "Sur certains groupes d'opérateurs unitaires", *Acta Math.* 111 (1964) 143–211,
§I.3–I.6: over a locally compact abelian group (and, in the finite case, over Z/N), the
Fourier transform together with the "chirps" x ↦ ψ(a x²) generates a projective representation
of SL_2; the Bruhat decomposition of SL_2 then writes the Fourier transform as a product of a
chirp, a convolution and a chirp. That is exactly Bluestein's identity, and Rader's reduction
of a prime-length DFT to a cyclic convolution is its companion. The computational reading on
this machine: **`mulmod(A, W, 2^256 - 1)` is one cyclic convolution of four lanes for 8 gas,
so the machine is a convolution machine; the chirps are the question.**

### 4.2 The trick, and a new primitive that comes out of it

The negacyclic base ring after six layers is Z_q[X]/(X^4 - g_n). Writing X = s Y with
s^4 = g_n/g0 turns it into Z_q[Y]/(Y^4 - g0). And then:

> **For a modulus M = 2^256 - g0, one `mulmod` is the whole product in Z_q[Y]/(Y^4 - g0).**
> The linear convolution of two degree-3 polynomials in four 64-bit lanes is the integer
> Σ_{k≤6} c_k 2^{64k}; modulo 2^256 - g0 one has 2^{64(k+4)} ≡ g0 · 2^{64k}, so the result is
> Σ_{k≤3} (c_k + g0 c_{k+4}) 2^{64k}, which is the product modulo Y^4 - g0, lane for lane.
> (`modg.py`, 500/500 exact against the schoolbook and against L2c's two-instruction form.)

This is not in `LITERATURE.md` (C18 and C19 give the 2^256 - 1 and 2^{ℓL} + 1 cases only) and
it is worth recording for its own sake. It replaces L2c's `mul` + `mulmod` + two accumulators
+ a two-word reduction by one `mulmod`, one accumulator and a one-word reduction.

### 4.3 The exactness condition, and why no g_n qualifies

The lanes must not carry: Σ_j (c_k^{(j)} + g0 c_{k+4}^{(j)}) < 2^64 over the L + 1 products of
a row. `modg.py` computes the largest admissible g0 by saturating every input:

| regime | largest g0 |
|---|---|
| any key (fields < 2^32), transforms < 2^27 — what the kernels promise today | **1** |
| canonical key (< q), transforms < 15q as MLDSAForward2 returns them | **1,167** |
| canonical key (< q), transforms reduced below q | **17,510** |
| ML-DSA-87, canonical key, transforms below q | **10,943** |

And the roots FIPS 204 gives are not small: the 64 quartic roots g_n (the roots of g^64 = -1)
have smallest representative **394,148 = 2^18.6** (`roots.py`), so **0 of 64 qualify, short by
4.8 bits**. A global chirp to the cyclic ring makes the roots the 64th roots of unity, of which
only 1 and -1 are small (2 of 64). Nothing is free; the chirp must be paid.

### 4.4 Why the chirp cannot be moved anywhere cheaper

- **It cannot be pushed back through the transform.** Coefficient j of f mod (X^4 - h_n) is
  Σ_m f_{j+4m} h_n^m, so an input diagonal e realising the twist would need
  e_{j+4m} = s_n^j for every n — the left side does not depend on n and the right side does.
  Expressed in the coefficient domain the twist is instead a *dense* length-64 convolution:
  `structure.py` A interpolates s_n as a polynomial in h_n and finds **64 of 64 Lagrange
  coefficients nonzero** — the finite-field shadow of the fact that the Fourier transform of a
  chirp is a Gauss sum of full support (Weil 1948; Gauss).
- **It cannot be shared up the tree.** The two outputs of a last-layer butterfly could share a
  twist, since h_{2p+1} = -h_{2p}: take g0_{2p+1} = -g0_{2p}, which needs a *signed* fold and
  so lanes of 63 bits and the modulus 2^252 + g0 for the odd element (2^256 + g0 is not a legal
  modulus; 63 bits is still above the 51 the bound asks). Granting that, one inverse layer can
  run before un-twisting — and nothing is gained, because every layer has the same 64 words, so
  the count of chirps does not fall. Pushing
  further needs the children of Y^m - g0, which are Y^{m/2} ∓ √g0, to have small roots too,
  and square roots do not stay small: `roots.py` gives √2 = ±4094 (small, by luck) but
  √3 = 3,427,552, √(-1) = 3,572,223, √(-2) = 853,297. The chain dies at depth 1.
- **It cannot be done in fewer than four `mul`.** A Hadamard product of lanes is not a
  convolution of lanes, and the change of basis that would exchange them is a length-4 DFT in
  Z/2^64, where 4 is not invertible (W2). So the chirp is 4 masked `mul`, 3 `add` and one
  reduction.

### 4.5 The measurement

Two straight-line units were written and run (`research/bourbaki/arith/KB1.eas`, `KB2.eas`;
400 random and saturating cases each, 0 wrong; `test_bourbaki.py`):

| unit | what | gas (whole unit) | gas (body, constants and `return` removed) |
|---|---|---|---|
| **KB1** | the chirp of one word: load, 4 masks, 4 `mul`, 3 `add`, the kernels' reduction, store | 144 | **123** |
| **KB2** | one element of an ML-DSA-44 row twisted: 5 products, each **one** `mulmod` modulo 2^256 - g0, one accumulator, one reduction, store | 259 | **235** (29 for the first product, 32 for each other, 78 for the reduction and the store) |

Against the measured 390 gas an element of MLDSA44Matrix2 (445 / 561 for 65 / 87). The
ML-DSA-44 column is measured on both sides; the 65 and 87 columns extrapolate KB2 by its
measured shape, 107 + 32 L gas an element (L + 1 products), and are modeled:

| | ML-DSA-44 | 65 | 87 |
|---|---|---|---|
| element, now / twisted | 390 / 235 | 445 / 267 | 561 / 331 |
| saved in the rows: k · 64 · Δ | 4·64·155 = **-39,680** | 6·64·178 = **-68,352** | 8·64·230 = **-117,760** |
| chirp of the (L+1) transforms: (L+1) · 64 · 123 | 5·64·123 = +39,360 | +47,232 | +62,976 |
| un-chirp of the k rows: k · 64 · 123 | +31,488 | +47,232 | +62,976 |
| **net** | **+31,168** | **+26,112** | **+8,192** |

Even granting a free un-chirp — which §4.4 shows is not available — the idea gains **320 gas**
for ML-DSA-44. **Refuted, measured.** The interface is unchanged (the key would carry the
twisted elements, same size), so nothing else recommends it.

**What would reopen it:** a transform whose words come out chirped for free (none exists:
§4.4), or a ring whose quartic roots are small, which is a different modulus and a different
standard.

---

## 5. A2 in full: the key's freedom, made complete, and the break-even in bytes

`LITERATURE.md` D2 proves that the set of precomputable values is complete (Â, tr,
NTT(t1·2^d)) and D3 says the remaining freedom is "any basis". That is too generous, and the
exact statement matters because the brief asks for a break-even.

> **Proposition.** Fix the degree-4 base ring. The bases of Z_q[X]/(X^4 - h) in which the
> lane-convolution performed by `mul` and `mulmod` is the ring product are exactly the twisted
> monomial bases {λ, λ s, λ s², λ s³} for λ ∈ F_q^* and s^4 = h/g0. So the key's entire freedom
> is: a permutation of the 64 elements, a scalar λ_n, and a twist s_n.
>
> - the **permutation** is free and worth nothing (the row sums over j, not over n);
> - the **scalar λ_n** is free *on the key side* but must be produced by the verifier on its
>   own transform of z; the only λ that costs nothing is one the transform already produces,
>   and those (the Montgomery and Plantard factors, the factor 4 the inverse expects) are
>   already absorbed into the key by `ref/mldsa_k2pk.py`. **Fully spent.**
> - the **twist s_n** is W1. **Refuted at 123 gas a word.**

So the layout freedom is exhausted, and the only thing bytes can still buy is the removal of
the `and` on each key operand, by storing a coefficient in 64 bits instead of 32: 6 gas an
element (one `and` and its `dup`), -7,700 / -13,800 / -24,600 gas, for +20,480 / +36,864 /
+65,536 bytes of key.

**The break-even.** A lever saving S gas a verification for B extra bytes of key is worth it

- with the key in **calldata** (64 gas a byte, floor, CLAIMS C5) iff S > 64 B: here
  7,700 > 1,310,720 is false by a factor of 170. **Never.**
- with the key in **code** (1,543 gas a byte once, CLAIMS C7) after
  N = 1,543 B / S verifications: **4,103 / 4,121 / 4,110**, the same at the three levels.

Nothing else in the key changes the verifier's work on z: z's transform is a fixed linear map
that does not involve the key, and the products are already 0.81 gas a scalar multiplication.

---

## 6. A1: the one thing left alive, and it is not Bourbaki's

**The anomaly.** `ARITHMETIC-RESULTS.md` §1 measures the ported tail's `UseHint` and
`w1Encode` at **7,862 gas a row for ML-DSA-44 (30.7 gas a coefficient)** and **2,416 for
ML-DSA-65 (9.4)**. The ratio is not an accident of the port: it is the factorisation of q - 1.

q - 1 = 2^13 · 3 · 11 · 31. ML-DSA-44 takes γ2 = (q-1)/88, so α = 2γ2 and the cells are
**44** of them, w1 is 6 bits, and `UseHint`'s wrap is modulo 44 — not a mask. ML-DSA-65 and 87
take γ2 = (q-1)/32: **16** cells, 4 bits, and the wrap *is* a mask. Everything expensive about
ML-DSA-44's tail follows: a non-power-of-two wrap and a 6-bit packing.

**What the floor looks like.** `HighBits` SWARs (LITERATURE D9, 0 mismatches over all r ∈ [0,q)):
`r1 = (((r+127)>>7)·11275 + 2^23) >> 24`, every operand a scalar, so eight 32-bit lanes a word.
Counted at 3 gas an operand: bias (6), `shr 7` (6), mask (6), `mul 11275` (8), bias 2^23 (6),
`shr 24` (6), mask (6) = **44 gas for 8 coefficients = 5.5 a coefficient**. The 44 → 0 fixup is
a sign test in a biased lane, ≈ 3 a coefficient. `UseHint` adds the sign of r0 and two end
corrections (v = 44 → 0, v = -1 → 43: only the two ends wrap, so two masked compares), ≈ 4.
`w1Encode` at 6 bits is one `mulmod` gather a word in the manner of LITERATURE C27, ≈ 2.
**≈ 15 gas a coefficient modeled, against 30.7 measured: -15.7 × 1,024 = about -16,000 gas for
ML-DSA-44, and 0 for 65 and 87.**

**Status: modeled, untested, and honestly not a result of reading Bourbaki** — the only
Bourbaki content is that the obstruction is the factorisation of q - 1, which is Samuel's and
Teissier's language and nobody's theorem. It is the largest unexamined block of the arithmetic
(`ARITHMETIC-RESULTS.md` §7 item 4 flags it and does not open it), it is in the ported ZKNox
tail rather than in this repository's own code, and it changes no interface.

**Cheapest kill test.** One straight-line unit in the style of `research/arith/KT*.eas`:
32 coefficients of a row (four words of eight 32-bit lanes) through `HighBits`, the 44-fixup,
`UseHint` with its hint bits, and the 6-bit packing; run against `ref/mldsa.py` on random and
saturating inputs and measure. If it lands above 25 gas a coefficient the lever is dead; the
ported code is 30.7.

---

## 7. Rows to add to DEAD-LEVERS.md (not applied — for whoever holds that file)

| lever | why dead | what would reopen it |
|---|---|---|
| W1: each quartic twisted to Y^4 - g0 with g0 small, so that one `mulmod` modulo 2^256 - g0 is the whole degree-4 product (Weil's metaplectic/chirp factorisation; Bluestein; Rader) | measured: the chirp of one word is 123 gas (research/bourbaki/arith/KB1.eas) and a twisted element of a row is 235 for 390 (KB2.eas); for ML-DSA-44 the rows save 39,680 and the chirps cost 39,360 + 31,488: **+31,168**, +26,112 for 65, +8,192 for 87. The chirp cannot be pushed back through the transform (it is a dense length-64 convolution there: structure.py A, 64 of 64 Lagrange coefficients nonzero) nor shared up the tree (square roots of small roots are not small: roots.py). This *supersedes and generalises* the existing row "L2c with each element twisted to Y^4 - 1" | a transform whose words come out chirped for free; or quartic roots with a representative below 2^14 (FIPS 204's smallest is 394,148: roots.py) |
| The modulus 2^256 - g itself, with FIPS 204's g_n and no twist | proved impossible by the lane bound: the largest admissible g0 is 1 for the kernels' current promise, 1,167 for a canonical key with transforms below 15q and 17,510 with transforms below q (research/bourbaki/arith/modg.py); the smallest root is 394,148 | a modulus whose quartic roots are small — another standard |
| A length-4 DFT of the lanes (Rader, Cartier duality: convolution and Hadamard exchanged) | proved impossible: the lane ring is Z/2^64 and 4 is not invertible there, so no length-4 DFT exists however the roots are chosen | 64-bit lanes over an odd ring, which the EVM does not have |
| Karatsuba or Toom over the cyclotomic tower Z[ζ_512] ⊃ Z[ζ_256] ⊃ …; Chudnovsky–Chudnovsky multiplication from curves with many points; any scheme that lowers the bilinear rank | proved worse, with the cost law: one `mul` + one `mulmod` is 16 coefficient products for 13 gas = **0.81 gas a scalar multiplication**, an `add` is 0.75 a scalar addition and a distinct operand is 3 gas. The rank of Z_q[Y]/(Y^4 - g) is 4 (split algebra), so a rank-optimal scheme is 4 `mul` = 20 gas of opcode before any operand | a machine where a multiplication costs more than an operand |
| Normal bases, Gauss periods, or any basis of F_q^256 adapted to a small-coefficient input | proved impossible: F_q^256 = Z_q[X]/(X^256+1) is a product of 256 copies of F_q, not a field extension — there is no Galois extension to carry a normal basis; and the slot values of a rational-coefficient polynomial at Galois-conjugate roots are independent, so there is no descent | a scheme over a genuine extension field |
| An exact shortcut for the **high bits** of A z - c t1 2^d (compute in a coarser object, Freivalds-free) | proved impossible: q is prime, so the additive group Z/q has no proper subgroup and no coarser quotient exists; structure.py B exhibits residues that agree above bit 4 and have different HighBits. This closes the family, not only the probabilistic members already listed | a composite modulus — another standard |
| Redundant / β-expansion (Pisot) representations for carry-freedom | already spent and measured: the lane layout is a β-expansion with β = 2^64, and the slack in the row accumulator is 9.7 bits, 54 short of a fifth lane | wider words |
| Sharing one 2-adic (Hensel, Montgomery, Plantard) reduction over more than four lanes | proved capped: a product of two 23-bit residues summed four times needs 50 bits, so a 256-bit word holds at most 4 reducible lanes; one `mulmod` by q 2^192 modulo 2^256 - 1 already reduces all four (8.5 gas a coefficient) | lanes narrower than a product, which only a different modulus gives |
| c·t1 by Nussbaumer over R = Z[Y]/(Y^16+1) with one `mulmod` modulo 2^240+1 a product (256 coefficient products for 8 gas) | refuted on the bound and on the arithmetic: the coefficients of c·t1 reach τ·1023 = 39,897 > 2^15 and do not fit 15-bit lanes; splitting c doubles the products. Granting the packing, 18,432 of products + about 11,500 of unpacking against about 25,000 today | a level with a smaller τ and a smaller t1 |
| **(certificate, not a dead lever)** the degree of the base ring | d p ≤ 256 and p ≥ 2 log2 q + log2(d(L+1)) ≈ 51 force d ≤ 5, and d \| 256 forces d = 4: **L2c is at the optimum of its family** | a ring of degree 5·2^k, or a smaller q |

---

## 8. What could not be accessed, and what is uncertain

- **Bourbaki membership after September 1973** is not documented anywhere except the 1995
  assembly minutes (Mashaal p. 17) and two interviews. That page could not be rendered
  directly here (Google Books gives chrome only, the Books API was quota-exhausted, there is
  no Internet Archive scan of the English edition); the list was recovered from two independent
  reads of Mashaal's French original plus Wikipedia's page-level citations. **Someone with the
  physical book should confirm p. 17 verbatim.** The 1996–2026 window is genuinely dark.
- **Pierre Deligne and Michel Lazard**: no source states either was a member (§2.5, §2.6). The
  circulating "Deligne joined in 1978" could not be sourced to any page that contains it.
- Beaulieu's 1989 thesis (Montréal) and Audin's *Correspondance Cartan–Weil* (SMF Documents
  mathématiques 6, 2011) — the two foundational documents — were not obtainable.
- **Weil's *Acta Math.* 111 (1964) itself** was used at the level of its §I statements as they
  are standard; the paper was not read first-hand in this session. The computational content
  relied on (Bluestein, Rader) is elementary and was checked numerically, so nothing here
  depends on the reading.
- `ARITHMETIC-RESULTS.md`'s per-stage figures for the ported tail (7,862 / 2,416 gas for
  `UseHint` + `w1Encode`) are taken as measured from that note; A1's floor of ≈15 gas a
  coefficient is **modeled by instruction counting and has not been run**.
