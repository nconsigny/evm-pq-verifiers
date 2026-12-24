# Keccak-f[1600] of one state: the newest public helper ported, and what it is worth in a verifier

Section 6, added later the same day, is the four-way permutation: `src/keccak/geas/lib/Keccak4y.eas`, 46,834 gas a call for
`Keccak4x.eas`'s 53,393.

Session of 2026-12-20 (fork of the main session). Question: port the Keccak-f[1600] of pq-ratchets PR #943, the
cheapest public single-state permutation on the EVM, as a kernel and, if its rounds carry over, as a routine of a
verifier's own code. Answer: both are done and tested, and no core or verifier is changed.

| what a verifier pays for one permutation, everything included | gas | code |
|---|---|---|
| (a) `lib/Keccak1x.eas`, `%Keccak1Routine`, as the verifiers have it now | **22,147** | 4,715 bytes in the verifier |
| (b) `lib/Keccak1y.eas`, `%Keccak1Routine` (the round placed twice) | **21,186** (21,138 with the state at 88) | 5,411 bytes (5,311) |
| (b') `lib/Keccak1y.eas`, `%Keccak1RoutineCompact` (once) | **21,406** (21,358) | 4,519 bytes (4,446) |
| (c) `src/keccak/geas/KeccakF2.eas` called as a kernel, its account warm | **20,753** | 38 bytes a call in the verifier; the kernel is 22,512 bytes |
| (c) the first call of a transaction, its account cold | 23,253 (2,500 more, once) | |
| (d) `lib/Keccak1y.eas`, `%Keccak1RoutineUnrolled`, where a program may be 65,536 bytes | **20,742** (20,694) | 23,154 bytes (22,514) |

All of these are **measured** (the commands are at the end). (a), (b), (d): `push @back`, `jump @Keccak1F`, the
routine, the `jumpdest` it comes back to. (c): the call as the cores write theirs (six arguments, `staticcall`,
the two tests of success and of 800 bytes returned, into a flag on the stack), and the kernel's 20,622.

A correction to LITERATURE.md, row E15: the runtime of #943 is **22,512 bytes**, not 15,933. 15,933 is the size of
the rung #241 (22,861 gas). The rungs: #241 15,933 bytes, #524 22,730, #615 22,253, #652 21,942, #943 22,512. It
is under 24,576, so the kernel can be deployed on mainnet as it is.

## 1. What #943 is, checked here

- Repository `MuncleUscles/pq-ratchets`, branch `research`, commit `6828ba57` ("perf(keccak): defer iota into theta
  for 20,622 gas", Evgeniy Kamyshev, evgk), merged as `4cbbf925` on 2026-12-18. Clone, as data:
  `.scratch/keccak/dl-ratchets/repo`.
- The artifact `research/artifacts/keccak-f1600-deferred-iota.json` (89,461 bytes, SHA-256 `d76b774c...85cb5f`, the
  hash that the pull request's record names) holds the code, 25 cut invariants and the generator, a Python program
  of 569 lines with no import (SHA-256 `ec70ed0d...da0973`, the record's `source_sha256`). **The generator, run with
  `python3 -I -B`, prints the artifact's code**: 22,512 bytes, SHA-256
  `748d5eb4925f99f27b862079e1eca2faa62b186ae7d2f273e7d4da32a633ec07`, Keccak-256 `b1a57108...5d0bad`.
- Its record (branch `evidence`, `reports/pr-943-6828ba572847-e73dfcb0640a.json`): `verified: true`, checker
  `evm-staged-keccak-v1`, `exec_gas = 20622`, entry 177, 24 stages (852, 832, then 838), exit 5, 16 states on revm
  all at 20,622; tools z3-solver 5.5.0.0, python-sat 1.9.dev25. **Not re-run here**: the proofs are claimed by the
  record, the bytes and the gas are checked.
- Licence: the repository's notice and the generator's SPDX line are `CC0-1.0 OR MIT OR Apache-2.0` at the
  recipient's choice. Taken here as MIT OR Apache-2.0, the repository's own; the two sources quote the generator's
  attribution (evgk with OpenAI Codex; extends #652 by banse, with #615 Th0rgal, #524 banse, #322 MuncleUscles,
  #204, #213, #241, #273; the call is that of ZKNox's ETHFALCON helper).
- On go-ethereum's `evm` 1.16.8: 20,622 gas on each of 5,000 states. By stage (a tracer of the straight-line
  code, `.scratch/keccak/trace943.py`): 177 for the 25 loads of the calldata, 852 the round 0, 832 the round 1,
  838 each of the rounds 2 to 22, 1,158 the round 23 with the answer, 5 the return. The memory is 896 bytes (85
  gas of the total).
- What makes it cheaper than #615 (ZKNox's helper, which `Keccak1x.eas` is a port of: 21,460 alone, 21,811 in
  ZKNox's two-entry build): the corrections of theta made in two overlapping windows of memory, the words kept
  complemented after the round 0 (`or` does chi's `and` of a complement), and **iota deferred**: a round does not
  add its constant, the next round's theta takes it in two masks that are pushed anyway. And 179 gas of
  shortcuts that only a program of its own can take: 800 is `calldatasize` (120 times), the address 0 is `push0`
  (49), the place of an instruction is the number wanted (`pc`, 8) and so is the size of memory (`msize`, 2).

## 2. `src/keccak/geas/KeccakF2.eas`: the helper, instruction for instruction

A geas source of 1,113 lines: the entry (the round 0), the first half of the round 1, the first half of the other
rounds as one macro of the constant it takes, the second half as another, the exit, and the program, which is
46 lines that place them. **It assembles to the artifact's 22,512 bytes** (`units/test_keccakf2.py` compares the
SHA-256). geas's stack checker follows all of it, the code having no jump.

- **Calldata**: exactly 800 bytes, 25 words; the word x + 5 y is the lane (x, y), the little-endian integer of its
  8 bytes, in the low 64 bits, the 192 bits above zero. That is `Keccak1x.eas`'s state, as it is in memory.
- **Returndata**: 800 bytes, the permuted state in the same form. The program has one path, no revert: it fails
  only for lack of gas.
- **What it assumes and does not check.** *The size*: `calldatasize` is its number 800, so on n bytes it returns
  n bytes, which are not the state (tested for 0, 1, 32, 799, 801, 832, 1,600); a caller that sends 800 and
  tests that 800 come back is safe from an account that has other code or none. *Clean lanes*: with one of the
  192 high bits of a word set, the answer is in general not the permutation of the low bits (122 of 200 such
  inputs; the others are bits that the code does not read, or that fall on a bit already set: the lanes are read
  two a word, the second 16 bytes further). The words of the answer were clean in all 200. Nothing reverts.
- **Its address** by tools/kernels.py's rule (the deterministic deployer, salt 0, the 10-byte creation code):
  `0xba3b30a5eb508d2e3a7d77dee8e5cd0b6783a153`; creation code hash `0xc23d0ae3...6dff789`. Code deposit: 4,502,400
  gas, once a chain.
- **What a caller pays** (`units/KeccakF2Call.eas`, the pattern of `%Forward` in MLDSAKCore): 131 gas around the
  kernel's 20,622: 100 for the call, 17 for its six arguments and `gas`, 14 for the two tests and the flag.
  Nothing is paid for the 800 bytes in or out (no word cost on a call's arguments or on its answer; the caller's
  memory is already there). **20,753 warm; the first call of a transaction 2,500 more.**
- Tests (`units/test_keccakf2.py 5000`): the published bytes; 5,000 states against `ref/keccak.py` (every state
  of one bit, 1,600 of them; lanes of equal bits; one lane of ones; random), 20,622 gas each; 2,770 more
  permutations through the caller in chains of 1 to 40 calls; the caller's answer when there is no code at the
  address (nothing); the sizes and the high bits above.

## 3. `src/keccak/geas/lib/Keccak1y.eas`: the same rounds in a verifier's own code

The rounds carry over. What does not is small, and one thing had to be found.

| from the helper's 20,622 to the routine's 20,742 (the 24 rounds one after the other) | gas |
|---|---|
| no memory to pay for (the verifier's is there), no return | −90 |
| `push @back`, `jump @Keccak1F`, the routine's `jumpdest`, its `jump` back, the `jumpdest` back | +24 |
| 800, the code offsets and the memory size are pushed: `calldatasize` 119, `pc` 8, `msize` 2 | +129 |
| the address 0 of the working memory is pushed, 48 times, unless the state is at 88 (`push0` then) | +48 |
| the address of the lane 0 is pushed (it was the calldata's 0) | +1 |
| the word of the lane 19 written to zero | +8 |

- **The one thing the helper counts on**: its memory is new at each call, and a tracer of its reads and writes
  shows a single run of bytes read before written, the bytes 704 to 727, which it needs zero until the last round
  writes the lane 19 there. With the routine's working memory placed so that the 25 words it writes at the end
  are the state's (the state is 88 bytes into it), those 24 bytes are in the word of the lane 19 of the state:
  the routine writes that word to zero after it has read the lanes. The 114 bytes of the 25 words that it never
  writes are all padding bytes of the words (checked), zero in a clean state.
- **The loop.** The rounds 2 to 23 are the same instructions but for the two masks of theta, which differ each
  round (that is the deferred iota): the round cannot read one constant at one place, as `Keccak1x.eas`'s does.
  A table in memory and a pointer would cost about 47 gas a round (modeled). Instead the 44 masks are pushed before the
  first round, under the words of the state, a round takes its two with `dup11` (they are right under its seven
  words) and they are dropped where the round's stack is one word deep, between theta-rho-pi and chi; a zero
  pushed first ends the loop. A round then costs 6 + 7 + 17 gas more than unrolled (two `dup`, the drop, the
  test), 6 + 5.5 + 8.5 with the round placed twice. Loops: **+664** (once), **+444** (twice) on the 20,742.
- **What differs from `Keccak1x.eas` for the including program** (the file's header says it too):
  1. the routine writes the 896 bytes from `KECCAK_A - 88`: the state, 88 bytes below, 8 above (`Keccak1x.eas`:
     the state and 64 above). `KECCAK_A` must be 88 or more, and 88 is the cheapest place (48 gas a permutation,
     100 bytes of code);
  2. no table of constants: `KECCAK_RC` is unused, `%Keccak1Init` and `%Keccak1Table` are empty macros, kept so
     that a program written for `Keccak1x.eas` assembles unchanged;
  3. the two loops take up to 64 words of stack above `back` (measured; `Keccak1x.eas`: 22), the unrolled one 19;
  4. it reads no calldata and no calldata size (`Keccak1x.eas` writes its zeros with `calldatacopy`).
  The state, the label `Keccak1F`, the call (`push @back`, `jump @Keccak1F`) and the macro names are the same.
- Tests (`units/test_keccak1y.py 3000`): five programs (the three routines with the state high in memory, two
  with it at 88), 3,000 states each against `ref/keccak.py`, 33,000 permutations in all; before each run the 896
  bytes around the state hold zeros, ones or random bytes, and 64 bytes on each side of them must come back
  unchanged; one case in 16 is a chain of 2 to 40 permutations on the memory the routine left; the gas is one
  number per program. And without running anything: **the unrolled routine with the state at 88 is the helper's
  6,692 instructions in the helper's order**, but for the lanes read by `mload` 88 further, the three
  instructions that write the word of the lane 19, the numbers pushed, and the jump back in place of the
  return. The proofs of #943 are of the helper's bytes: this routine has that correspondence and its tests.
- geas is silent on the five programs. In the parts of a round the stack comments end with `..` (what is under
  the round's words differs between the routines); the checker accepts a loop that consumes stack under such a
  comment.

## 4. For the integrator

Per verification, **modeled** from the measured figures above, for the nine to eleven permutations of an ML-DSA
signature of the K families (the session's figure, not measured here):

| | 9 | 10 | 11 | against now |
|---|---|---|---|---|
| (a) now, 22,147 each | 199,323 | 221,470 | 243,617 | |
| (b) `Keccak1y.eas` twice, state at 88, 21,138 each | 190,242 | 211,380 | 232,518 | −9,081 to −11,099 |
| (b') once, state at 88, 21,358 each | 192,222 | 213,580 | 234,938 | −7,101 to −8,679 |
| (c) kernel, 20,753 each and 2,500 once | 189,277 | 210,030 | 230,783 | −10,046 to −12,834 |
| (d) unrolled in the program, state at 88, 20,694 each | 186,246 | 206,940 | 227,634 | −13,077 to −15,983 |

- **Break-even between (b) and (c)**: the kernel is 385 gas a permutation cheaper than (b) with the state at 88
  (433 otherwise) and costs 2,500 once: it wins from **7 permutations** a verification (6 otherwise); against
  (b') from 5 (4). At 9 to 11 it is ahead of (b) by 965 to 1,735 gas a signature, about 0.3% of one. (d) is
  cheaper than the warm kernel by 11 to 59 gas a permutation and has no cold access: where it fits, the kernel
  never wins.
- **Where each can live.** The K2 and KC2 verifiers are 18,720 to 20,189 bytes as their `.hex` stand now (the
  cores are being edited; the session's figure was 17,138 to 17,858), with `Keccak1x.eas`'s 4,715. With (b):
  +596, so 19,316 to 20,785, under 24,576. With (b'): −269. With (c): −4,715 and 38 bytes for each of the three
  calls of the permutation in MLDSAKCore, so about 14,100 to 15,600; the kernel is its own account of 22,512
  bytes, mainnet-sized. With (d): +17,799, about 36,500 to 38,000: only where 65,536 is allowed, and 3.56M gas
  more of code deposit for each verifier.
- FN-DSA uses `Keccak1x.eas` too (18 permutations for a short message of FN-DSA-512): (b) would be about 17,300
  less of its 792k, **modeled**; its `KECCAK_A` is 0x40, with two words kept below it, and would have to move.

### To use `Keccak1y.eas` (b, b', d)

1. In the verifier's source, `#include "lib/Keccak1y.eas"` in place of `lib/Keccak1x.eas`; `%Keccak1Routine` (or
   `%Keccak1RoutineCompact`, `%Keccak1RoutineUnrolled`) and `%Keccak1Table` stay where they are.
2. `KECCAK_A` at 88 or above with the 88 bytes below it free: MLDSAKCore has `KECCAK_A = 0` and `KECCAK_RC =
   0x360`; `KECCAK_A = 88` puts the routine's 896 bytes at 0 to 895, inside what the state, its 64 bytes and the
   table take now (0 to 1,599). Whatever the glue addresses as `KECCAK_A + 32 k` follows; anything that counts
   on `KECCAK_A` being 0, or on the 64 bytes above the state, must be looked at (the tests will say).
3. The state must be clean before each permutation, as now: a lane alone in its word.
4. Rebuild, and the gas figures in the headers change by about −961 a permutation (−1,009 at 88).

### To call `KeccakF2` (c)

1. No `Keccak1x.eas`, no `%Keccak1Init`, `%Keccak1Routine`, `%Keccak1Table`, no `KECCAK_RC`; the state stays
   where it is, 25 clean words, and nothing around it is written any more.
2. Each `push @back` / `jump @Keccak1F` / `back:` (MLDSAKCore: `ShakeAbsorbed`, and twice in the sampling of the
   ball) becomes the call on the state where it is:

       push 800 ; push KECCAK_A ; push 800 ; push KECCAK_A ; push KECCAK ; gas ; staticcall
       returndatasize ; push 800 ; eq ; and ; and          ; [ok], from [done, ok]

   The byte order is unchanged: a lane is the little-endian integer of its 8 bytes, in the low 64 bits of its
   word, as the glue writes it for `Keccak1x.eas`.
3. **Check success and that 800 bytes came back**, as `%Forward` and `%Row` do: a call to an account with no
   code succeeds and returns nothing, and would leave the state unpermuted. The flag has to reach the verifier's
   answer: on the stack where the three sites can carry it (131 gas a call, the figure above), in a word of
   memory (12 more), or by a jump to the rejection when it is 0 (13 more).
4. `tools/kernels.py`: add `"KECCAK": "KeccakF2"` to the entry of each verifier that calls it, for instance

       "MLDSA44K2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix2", "KECCAK": "KeccakF2"},

   and in that verifier's own source (the tool reads it there):

       #define KECCAK = 0xba3b30a5eb508d2e3a7d77dee8e5cd0b6783a153

   `tools/pq.py` then puts the kernel in the accounts of a run, and `check` compares the address.
5. A verifier that calls a kernel cannot be the verifier of a proof frame, which has no calls; the K families
   already call two. `Keccak1y.eas` is made of pushes, `dup`, `swap`, `pop`, loads and stores of memory, `xor`,
   `and`, `or`, `not`, `shl`, `shr`, `add`, `mul` and jumps only.

## 5. Not done, and doubts

- The proofs of #943 were not re-run (they need its pinned checker). What ties `KeccakF2` to them is the equality
  of the bytes; what ties `Keccak1y.eas` to them is the instruction correspondence of section 3 for the unrolled
  routine at 88, and tests for the two loops, which place the same parts of the source.
- No core, verifier, `Keccak1x.eas` or tool was edited: nothing calls `KeccakF2` or includes `Keccak1y.eas` but
  the units. The README does not name the new files.
- Gas is go-ethereum `evm` 1.16.8: the latest fork for the runs of one program, Cancun's rules for the runs with
  the kernel in another account (tools/pq.py's). The 2,500 of the cold account is EIP-2929's.
- Levers seen and left, **modeled**: `codesize` in place of the pushed address 800 of the working memory (119
  gas a permutation, if the state were placed at the program's size less 712: a layout tied to the code size,
  and memory that high to pay once); a loop that jumps to an address kept with the masks (2 gas a round, and
  geas no longer follows it); testing only the last call's answer (14 gas a call, an argument in place of a
  check). A loop on #652's round, which takes one constant a round, would save about 4 gas a round of loop and
  cost what #943 gains on #652 (422 gas, of which few are shortcuts): not built.

## 6. The four-way permutation: `src/keccak/geas/lib/Keccak4y.eas` (same session, later)

Question: make `Keccak4x.eas`, which the junction-state family calls twice or three times a signature, as cheap
as it can be with the same interface. Answer: **46,834 gas a call for 53,393 (−6,559, 12.3%)**, in 4,287 bytes of
code for 6,159; the same state in and out at `KECCAK_A`, exact for each of the four states whatever the three
others hold. The junction-state verifiers take it by one include line: **13,210 gas less a signature for
ML-DSA-44 and 65, 19,773 for 87, measured** on a copy of their sources (below). No core is changed.

| a call, as the program pays it (`push @back`, `jump @KeccakF`, the routine, the `jumpdest` back) | gas | code |
|---|---|---|
| `lib/Keccak4x.eas`, `%KeccakRoutine` (with its table and `%KeccakInit`) | **53,393** | 6,159 bytes |
| `lib/Keccak4y.eas`, `%KeccakRoutine` (two rounds in a loop) | **46,834** (46,794 with the state at 0) | 4,287 bytes |
| `lib/Keccak4y.eas`, `%KeccakRoutineUnrolled` (the 24 rounds) | **46,630** | 42,011 bytes |

All **measured** (`units/test_keccak4y.py`; `Keccak4x.eas` in the same unit). A round is 644 instructions and
1,931 gas for 749 and 2,212.

### 6.1 Each idea alone

Each line is `Keccak4x.eas` with one thing changed, built by the drafting script and run against
`ref/keccak.py` in a unit like `units/Keccak4x.eas`, whose gas is that of a call and 370 of its own (188 when
there is no table to copy): **measured**.

| | gas of the unit | against 53,763 | bytes of the unit |
|---|---|---|---|
| `Keccak4x.eas` | 53,763 | | 6,149 |
| chi takes each lane at its last use: no `pop`, 10 copies a plane for 15 | 50,763 | **−3,000** | 6,049 |
| lane complementing, one `not` a row for five, with the five lanes complemented in and out | 52,469 | **−1,294** | 6,191 |
| theta copies each sum once: 5 `dup` and 4 `swap` for 10 `dup`, 5 `swap`, 5 `pop` | 53,091 | **−672** | 6,127 |
| the round constants on the stack, a zero ending the loop, for a table, a pointer and a comparison | 53,432 | **−331** | 6,093 |
| a rotation with one mask for two: `up ^ ((up ^ down) & lo)` | 53,763 | 0 | 4,293 (−1,856) |
| chi and theta as above, and the last plane taking the corrections from the stack | 49,779 | −312 more | 6,015 |
| all of these | 48,154 | −5,609 | 4,337 |
| and the plane 4 kept on the stack from a round to the next | 47,022 | **−1,132** more | 4,269 |
| and the 24 rounds one after the other (no loop) | 46,818 | −204 more | 41,696 |

- **Chi** was the largest: `Keccak4x.eas` copies each operand and pops the five lanes of a plane (45
  instructions, 130 gas a plane). With the lanes in the order B2, B3, B0, B1, B4 from the top, the lanes 0 and 1
  copy their operands, the lanes 2 and 3 are made on the word on top, the lane 4 of the three words left: 35
  instructions, which is each lane used three times and copied twice.
- **Lane complementing**, the unbanked B2 of LITERATURE.md, with one thing that the literature does not have:
  on this machine a rotation gives the complement of the rotated word for the same 11 instructions,
  `(up | lo) ^ (down | hi)`, so which lanes a row of chi is given complemented is a free choice, not a
  consequence of a fixed mask. Exhaustively, a row then needs one `not` and gives one of its five lanes
  complemented (or two neighbours), and two `not` to give them all true. So five lanes of the state are
  complemented between rounds, one a plane, and the routine complements them going in and coming out (15 gas
  each in memory: 150 of the 1,440 saved). A search over all choices picks the one where the fewest rotations
  give a complement, which costs a second mask of 32 bytes: 3 of the 29. The other way, every second round
  giving true lanes (15 `not` for two rounds and nothing in or out), is 30 gas dearer: **modeled**.
- **The plane kept on the stack** is what #615 and #943 do with the whole state of one permutation; four states
  are 25 words and `dup` reaches 16, so one plane of five is kept: its five lanes are not stored (chi sinks each
  under the lanes that are left, with the `swap` that brings up the lane to take next), theta copies them, and
  each plane of the next round makes one lane of one of them, first. 15 loads and stores less a round, 9 `swap`
  and 5 `dup` more. The constant of the round is then the 16th word of the stack when the plane 0 takes
  it: one more word kept would put it out of reach.

### 6.2 What was tried or weighed and is dead, with its number

- **A rotation under 11 instructions**: none found. The count is two shifts and their two amounts, a copy of the
  word and a `swap` to shift it twice, and a mux of the two shifts by a constant mask, which is three
  instructions and a push either way (`and`, `and`, `or` with two masks; `xor`, `and`, `xor` with one and a
  copy). Masking before the shifts is 12; `up − (down & lo)(2^64 − 1)` is 12 with a `mul`; `mulmod` by 2^r
  modulo 2^256 − 1 is 3 but rotates the word, not its lanes, and is wrong on the word of ones, which an input
  reaches. Two lanes a word rotated by a product, as #615 and #943 do (a lane needs an empty lane beside it),
  is 7 gas a lane for 8.25, and makes the state 50 words: every other instruction of the round twice, about
  +970 gas a round for 145 less of rotations. **Modeled.** Lanes bit-interleaved, where a rotation of the lanes is one of the word (7
  instructions, −8,352 a call), need the 25 words interleaved in and out: twelve delta-swap stages a word,
  about 384 gas, 19,200 a call: dead with this interface. **Modeled.** The 29 rotations are 957 gas of the
  1,931.
- **Fewer rotations by one in theta**: the five corrections take the five rotated sums. A rotation of the whole
  word by one, without masks, is wrong in the low bit of three states' lanes, and the error goes to the five
  lanes of a column. Nothing found. (What theta gave is the copies, −672.)
- **The column sums** made when the lanes are stored (early parity): at best a copy, a `xor` and a `swap` that
  turns the five sums, 9 gas a lane, which is what loading and adding costs, and it puts the sums above the
  lanes of the plane, where chi can no longer take a lane at its last use (+125 a round). Keeping a lane loaded
  for its sum until its plane needs it is 15 gas a lane either way. **Modeled**: no gain.
- **Deferred iota** (#943): the round after must correct one sum and one lane, two instructions each, for the
  two of adding the constant: +6 gas a round. In #943 it is free because a word of one state has bits of its
  masks to spare; a word of four has none. **Modeled.**
- The other things that made #943 cheaper than #615 (corrections of theta in windows of memory, stores that
  overlap, `calldatasize`, `pc`) pack several lanes of one state in a word or belong to a program of its own:
  nothing to take for four states a word.
- **A second plane on the stack**: its lanes would have to pass under the corrections that the last plane still
  needs, and each plane of the next round would take two lanes, the second with two `swap`, which is what a
  load costs. About −430 gas a call, **modeled**, not built.
- **Unrolling**: −204 measured (the twelve tests of the loop). With the constants pushed where they are added
  and the first and last rounds made for true lanes, about −230 more, **modeled**; 42 KB either way.

### 6.3 Against the structure researcher's floor

BOURBAKI-STRUCTURE.md K4 derives 578 instructions a round (1,734 gas): 478 of work and 100 forced copies. This
round is 644. The difference is the addresses: the floor counts a load or a store as one instruction, and each
takes a `push` (60 here, 180 gas; 75 with the 25 lanes all in memory, which the floor assumes). Counted the same
way, the floor is 653 instructions and 1,959 gas, and this round is under it by the plane kept on the stack,
which the floor's model does not have. Instruction for instruction: the same 20 + 5 + 25 + 25 + 1 `xor` and 25
`and` or `or`; 5 `not` for its 8; 29 rotations of 11, as it has; 40 loads and 20 stores for its 75; 60 pushes of
addresses for none; and 99 `dup`, `swap` and `pop` outside the rotations for its 75 (the plane on the stack is
14 of them). What is left to take is in the two things that no schedule changes: the rotations at 11
instructions (957 gas, half the round) and 60 accesses to memory at 6 gas (360).

### 6.4 The interface, and what a program changes

The same: the state (25 words at `KECCAK_A`, the lane of the state j in the bits 64 j of each), the label
`KeccakF`, the call, `%KeccakInit`, `%KeccakRoutine`, `%KeccakTable`, `ONES`. Different:

1. `KECCAK_RC` is not used: the constants are pushed. `%KeccakInit` and `%KeccakTable` are empty.
2. Of the 800 bytes at `KECCAK_B` the first 640 are written.
3. The routine takes up to 41 words of stack above `back` (measured; `Keccak4x.eas`: 13).
4. `ROUNDS` is not defined (`Keccak1y.eas` defines it; the two can be included together).

To use it: `#include "Keccak4y.eas"` in place of `"Keccak4x.eas"`. Done on a copy of `src/` (the line is in
`lib/MLDSAJHashKernel.eas`), with both copies assembled at the same time and run on the verifiers' own vectors,
**measured**:

| | vectors | answers | code | gas of a valid signature |
|---|---|---|---|---|
| MLDSA44J2 | 139 | the same, all as expected | 21,176 → 19,295 bytes | 405,933..493,853 → 392,723..480,643: **−13,210** each |
| MLDSA65J2 | 142 | the same, all as expected | 21,965 → 20,084 | 499,220..587,178 → 486,010..573,968: **−13,210** |
| MLDSA87J2 | 147 | the same, all as expected | 23,485 → 21,604 | 718,792..810,271 → 699,019..790,498: **−19,773** |

(6,605 and 6,591 a call there: the state is at 0, and the copy of the table before the first call goes too.)
The family's sources are being edited: the gas on each side is that of the sources when the run was made (a
later run had MLDSA44J2 at 393,557 → 380,347), and the difference was the same, to the unit, for
every valid vector both times. The H programs and the others that include `Keccak4x.eas` are not touched.

### 6.5 Tests, and doubts

- `units/test_keccak4y.py 3000`: for each of the two routines, 3,000 calls of four states against
  `ref/keccak.py`, each state drawn apart from the three others among lanes of equal bits (zeros, ones, one bit
  at an end, alternate bits), one lane of ones, one bit, random lanes; one case in 16 is a chain of 2 to 20
  calls on the memory the routine left; before each, `KECCAK_B` and 64 bytes around each of the two places hold
  zeros, ones or random bytes, and the 64 bytes and the last 160 of `KECCAK_B` must come back unchanged. The gas
  is one number per routine. The unrolled routine is assembled by the test: at 42 KB it is above the limit that
  `tools/pq.py build` holds a program to.
- geas is silent on the units, and on the three verifiers of the copy.
- The routine is tested, not proven. The schedule of a round (which lane is made when, what each `swap` moves)
  was found by a drafting script that keeps the names of the words on the stack and searches the orders; the
  source is its output, with the comments it wrote, and the tests are what says it is right.
- The unrolled routine is 0.4% cheaper for ten times the code: it is there because it was asked for.

## Reproduce

    python3 tools/pq.py build KeccakF2 units/KeccakF2Call units/Keccak1y units/Keccak1yCompact units/Keccak1yUnrolled units/Keccak1yLow units/Keccak1yLowUnrolled
    python3 units/test_keccakf2.py 5000      # the kernel: its bytes, 5,000 states, the caller's gas warm and cold
    python3 units/test_keccak1y.py 3000      # the routines: the correspondence with the helper, 3,000 states a program, the gas
    python3 units/test_keccak1x.py           # (a): its figure is the unit's less 47 for the unit's loop
    python3 tools/kernels.py                 # addresses (KeccakF2's: python3 -c "import sys; sys.path[:0]=['tools','ref']; import kernels; print(kernels.address('KeccakF2').hex())")

    python3 tools/pq.py build units/Keccak4y  # section 6
    python3 units/test_keccak4y.py 3000       # the two four-way routines: 3,000 calls of four states each, the gas

Drafting scripts, not part of the build: `.scratch/keccak/port943.py` (replays the generator of #943 into geas
text, in the helper's form and in the routine's), `make_f2.py`, `make_y.py`, `trace943.py`; for section 6,
`.scratch/keccak4/gen4.py` (the four-way round with each idea as an option, and the searches), `measure4.py`
(builds and runs a variant: the table of 6.1 is `measure4.txt`), `count4.py`, `make_4y.py`, `jtest.py` (the
verifiers of 6.4 on a copy of `src/`).
