# SLH-DSA-SHA2-128s on the EVM: the cheapest exact verifier, instruction by instruction

Research note, 2026-12-20. Objective, contract and machine: `research/SLH-BRIEF.md` (exact FIPS 205
`slh_verify` for SLH-DSA-SHA2-128s, pure, empty context; 2,086 SHA-256 precompile calls are fixed; the
program's own instructions are what is attacked). Working directory of this note:
`research/slh/verifier/`.

Everything called **measured** below was produced by `geas` + `evm` (go-ethereum 1.16.8) on the units in
that directory and checked against `hashlib` through the FIPS 205 model in
`research/slh/verifier/test_units.py`. Everything called **modeled** is arithmetic over measured pieces and
is not a measurement of a whole program.

    .venv/bin/python research/slh/verifier/test_units.py            # all units: exactness and gas
    python3 research/slh/verifier/trace.py 1                        # profile src/slhdsa/geas/SLHDSA128s.hex by span

---

## 0. The three programs compared

| | own instructions | precompile | total | status |
|---|---|---|---|---|
| `src/slhdsa/geas/SLHDSA128s.eas` (ours, deployed) | 126,775 | 441,544 | **568,319** | measured, vector 1 of `vectors/SLHDSA128s.json`, 1,860 chain steps |
| ParallaxProtocol/slh-dsa-sha2-128s-evm (Yul, MIT) | 79,648 | 441,384 | **521,032** | measured, same vector, `verifyInternal` |
| the design of section 2 | 80,709 | 443,435 | **524,144** | **modeled** at the mean 1,869.86 steps |

Their fixed part is 86,190 gas and their slope 233.65 gas a chain step (the coordinator's regression over 21
signatures). This note's design is modeled at **86,697 fixed and 233.95 a step**: on my own arithmetic it is
**about 1,000 gas worse than Parallax, not better**, and about 46,500 better than our deployed verifier.
Section 4 says where the remaining 1,000 could be and how large the modeling error is. That is the honest
statement the task asked for.

---

## 1. The floor: what an exact program must spend around each STATICCALL

Costs from the brief: `PUSHn` 3, `PUSH0` 2, `DUPn`/`SWAPn` 3, `POP` 2, `JUMPDEST` 1, `JUMP` 8, `JUMPI` 10,
`MSTORE`/`MSTORE8`/`MLOAD`/`CALLDATALOAD` 3, `CALLDATACOPY` 3 + 3 a word, `ADD`/`AND`/`OR`/`XOR`/`SHR`/`SHL`/
`BYTE`/`SUB` 3, `MUL` 5, `GAS` 2, `RETURNDATASIZE` 2, `CALLVALUE` 2.

### 1.1 The call itself

`STATICCALL` pops `gas, address, argsOffset, argsSize, retOffset, retSize` and pushes one flag. The six must
be supplied and the flag disposed of.

| argument | cheapest | why nothing is cheaper |
|---|---|---|
| `retSize` = 32 | `RETURNDATASIZE`, **2** | after any SHA-256 call `returndatasize` is 32; a push is 3. The first call of the program must push 32. |
| `retOffset` | `PUSH1`/`DUP`, **3** | it is ≥ 86 (the payload follows PK.seed's block and the 22-byte address), so it is never 0 and `PUSH0` is out. Output by `RETURNDATACOPY` instead costs 3 + 6 + its own three arguments: refuted. |
| `argsSize` | **3** | 102 or 118; no 2-gas opcode holds them (`MSIZE` is a multiple of 32, `CALLDATASIZE` is the caller's). |
| `argsOffset` | **0** | lay the region at memory 1 and the previous call's success flag, 1, *is* this argument. `SWAP3` (3) puts it in place and replaces `PUSH0` (2) + `POP` (2). Net −1. |
| `address` = 2 | **3** | no 2-gas opcode is 2 (`CHAINID` is 1 on mainnet; a contract may not depend on the chain). |
| `gas` | `GAS`, **2** | any push is 3. |
| the flag | **0** or 2 | 0 when `SWAP3` consumes it (above); 2 (`POP`) when the stack under it is deeper than 3 and `SWAP3` cannot reach it. |

**Floor of one call = 13** where the flag can be carried (`2+3+3+0+3+2`), **17** where it cannot
(`2+3+3+3+3+2+2 − 1` for the `RETURNDATASIZE`, i.e. 18 with a pushed `retSize`).

### 1.2 By kind of hash

| hash | per occurrence | what the gas is | floor | measured in |
|---|---|---|---|---|
| **WOTS+ chain step** | about 1,870 | `JUMPDEST` 1; the hash-address byte `PUSH1 j` 3 + `PUSH1 86` 3 + `MSTORE8` 3; the call 13 | **26** | U1b |
| — step 0 | | the same with `CALLVALUE` (2) for `PUSH1 0` | **25** | U1b |
| — step 1 | | the flag is the address 1 and `MSTORE8` eats it; the six arguments then push in order, no `SWAP3` | **23** | U1b |
| **entering a chain** | 245 | chain byte 9; value `PUSH2 src` + `CALLDATALOAD` + `PUSH1 87` + `MSTORE` 12; `DUP`+`PUSH1 lane`+`BYTE` 9 of the rung table; `PC`+`ADD`+`JUMP` 13; the `JUMPDEST` the no-step case jumps to 1 | **44** | U2 (63 before the per-chain ladder), U1b |
| — a digit of 15 | 15 | the value is the end: `JUMPDEST` 1 + `MLOAD` 6 + `MSTORE` 6 + `PC`+`PUSH1`+`ADD`+`JUMP` 16 | **29** | U1b |
| **FORS leaf** | 14 | index out of the digest 15 + `i<<12` 6; `%Slots` 43; address 15; secret 12; call 24 | **115** | U3 |
| **a tree level** (FORS or XMSS) | 231 | height/index word `>>1` + constant 12; address `DUP`+`DUP`+`OR`+`PUSH`+`MSTORE` 15; the sibling `CALLDATACOPY` 21; the call 24 (the stack is too deep for `SWAP3`) | **72** (69 for XMSS: the index is one byte, two `MSTORE8` and no height constant) | U3 |
| **T_k** | 1 | the FORS_ROOTS address 15 + the call 18 | **33** | — |
| **T_len** | 7 | the call alone, the address being written in the layer's head | **24** | U2 |
| **H_msg** (two calls, MGF1) | 1 | copy R, PK.seed, PK.root, M'; two calls; the four zero bytes | about **230** | — |

### 1.3 What is *not* reducible, with the argument

- **`JUMPDEST` on every rung (1 gas).** Every rung is the entry of some chain, so each needs one, and a
  chain that falls through pays it. Skipping it needs an explicit jump (11), worse.
- **The hash-address byte cannot avoid `MSTORE8` (9).** The precompile writes 32 bytes starting at the
  payload, and FIPS 205 puts the address *before* the payload, so no call output ever covers the address.
  Fifteen copies of the region indexed by `argsOffset` fail because the payload is at a fixed offset from
  the region's start and changes every step.
- **`PC` cannot supply the step index.** It would need `PC_j ≡ j (mod 256)` for all j, i.e. rungs 257 bytes
  apart; the padding between them is executed on fall-through and there is no zero-gas opcode. Refuted.
- **A chain's dispatch is one computed `JUMP` (8).** A ladder entered 15 − d steps from the end is the only
  shape with no per-step loop test; a loop costs ≥ 10 (`JUMPI`) a step.
- **The rung table byte must be ≤ 255**, which forces the rung to be 16 bytes: `LADDER + 15·RUNG < 256`.
  Steps 0 and 1 are 15 bytes of code and pad with `PUSH2` for the address place (Parallax's device).
- **The sibling of a node needs a 16-byte write (21).** `MSTORE` (18) writes 32 and there is no order of the
  level in which the extra 16 bytes are harmless: while the level's call reads the payload it holds the pair
  of the level *below*, so the sibling cannot be placed before that call; and after it, writing the left
  half destroys the right. `CALLDATACOPY` and `MCOPY` both cost 21. (This is the one place where I could not
  reach what Parallax's header claims — see section 4.)

### 1.4 The floor, totalled

At the mean 1,869.86 chain steps: own instructions **80,709**, of which 48,516 are the steps. Fixed part
(own + the 255 calls that are not chain steps) **86,697**; slope **233.95**.

---

## 2. The design

A specification, self-contained. Parameters n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, w = 16,
len = 35, m = 30. Input `pk || sig || msg` as calldata, output one word.

### 2.1 Memory

Everything hashed starts at **1**, so that a call's success flag, 1, is the next call's `argsOffset`.

```
    1 ..  16   PK.seed                          written once
   17 ..  64   zeros                            never written
   65 ..  86   ADRSc, the 22 bytes              written as the word at 55 (its 10 high bytes fall on zeros)
   87 .. 102   payload, place 0
  103 .. 118   payload, place 1
  119 .. 134   slack: what a 32-byte call output or an MSTORE at place 1 spills into
  160 .. 175   PK.seed again, for the buffer     written once
  176 .. 223   zeros
  224 .. 245   ADRSc of the buffer               written as the word at 214
  246 .. 805   the buffer's payload: the 14 FORS roots (T_k), or a layer's 35 chain ends (T_len)
  806 .. 821   slack for the last root's / last end's 32-byte write
  832 ..       R || PK.seed || PK.root || M', then R || PK.seed || the first hash || four zero bytes
```

Named places: `ADRS_WORD` 55, `PAYLOAD` 87, `CHAIN_BYTE` 82, `STEP_BYTE` 86, `STEP_BYTES` 102 (what F
hashes, counted from 1), `NODE_BYTES` 118, `TB` 160, `TBV` 246, `TB_BYTES` 646.

The address is `layer` at 65, `tree` 66..73, `type` 74, `key pair` 75..78, `chain`/`height` 79..82,
`hash`/`index` 83..86 — the compressed 22-byte form of FIPS 205 §11.2.1. It is held on the stack as a number
and written by one `MSTORE` at 55; the word's 10 high bytes land on padding that must be zero and are zero.

**Nothing is ever copied between hashes.** A call's `retOffset` is the place the next hash wants: the FORS
leaf writes into the first tree level's payload, a level writes into the next level's, the top FORS level
writes straight into its slot `TBV + 16i`, T_len writes into the XMSS tree's payload place, the top XMSS
level writes into place 0 where the next layer's WOTS message is read.

### 2.2 The chain ladder, one copy per chain

Each of the 35 chains owns a copy of a 260-byte blob, shared by the 7 layers (35 copies, 9,100 bytes). The
copies differ only in the buffer slot `tp = TBV + 16c` that step 14 and the no-step handler write to. The
chain's code falls into the blob with the entry offset on top of the stack and the flag under it.

```
  offset  0  PC ADD JUMP                     ; PC-relative: the same bytes in every copy
          3  JUMPDEST PUSH1 87 MLOAD PUSH2 tp MSTORE PC PUSH1 249 ADD JUMP   ; digit 15: no step
         16  three bytes of STOP (padding)
         19  step 0:  JUMPDEST CALLVALUE PUSH2 0x0056 MSTORE8 PUSH1 87 PUSH1 102
                      RETURNDATASIZE SWAP3 PUSH1 2 GAS STATICCALL              25 gas, 16 bytes
         35  step 1:  JUMPDEST PUSH2 0x0056 MSTORE8 RETURNDATASIZE PUSH1 87 PUSH1 102
                      PUSH1 1 PUSH1 2 GAS STATICCALL                           23 gas, 16 bytes
   19 + 16h  step h, 2 ≤ h ≤ 13: JUMPDEST PUSH1 h PUSH1 0x56 MSTORE8 PUSH1 87 PUSH1 102
                      RETURNDATASIZE SWAP3 PUSH1 2 GAS STATICCALL              26 gas, 16 bytes
        243  step 14: the same with PUSH2 tp for PUSH1 87                      26 gas, 17 bytes
        260  JUMPDEST                        ; where the no-step handler lands; falls into the next chain
```

- `SWAP3` turns `[32, 102, 87, flag]` into `[flag, 102, 87, 32]`: the flag becomes `argsOffset` = 1.
- Step 1 writes the flag itself as the hash address 1 (`MSTORE8` takes it), and then pushes its six
  arguments in order, so it needs neither `SWAP3` nor a push for the flag: 3 gas less.
- Step 14 writes the chain's end straight to its slot of the buffer and falls through to offset 260, so
  **no chain copies its end** and there is no return jump.
- The entry offset of digit j is `(19 + 16 j) mod 256`: 19 .. 243 for j ≤ 14, and **3 for j = 15**, which
  wraps round to the handler *before* the steps. This is what makes step 14's direct write possible: a
  handler placed after step 14 would be fallen into.

The entry offset word (section 2.3) is built so that each byte is `(16 d + 19) mod 256` without a carry
between bytes: `e = (e & 0x80..) XOR ((e & 0x70..) + 0x13..)`, where `e` starts as the digits already
shifted left by 4 (`16 d` in each byte). For d < 8 the sum `16d + 19` is below 128 and the XOR restores the
high bit; for d ≥ 8 it is `128 ^ (16(d−8) + 19)` = `16d + 19` mod 256, which for d = 15 is 3.

### 2.3 A layer: the digits, the rung table, the 35 chains

The message of the one-time key is the 16 bytes at place 0 of the payload (the FORS public key for the
bottom layer, the root of the tree below for the others).

```
  code = mload(87) >> 128                                                         12
  ; the sum of the 32 nibbles, in lanes
  pairs = (code & 0x0f..0f) + ((code >> 4) & 0x0f..0f)        bytes ≤ 30          30
  fours = (pairs & 0x00ff..) + ((pairs >> 8) & 0x00ff..)      16-bit lanes ≤ 60   27
  sum   = ((fours * 0x0001000100010001...) >> 112) & 0xffff   ≤ 480               20
  csum  = 480 - sum                                                                6
  D4    = (code << 16) | (csum << 4)              36 nibbles d_0..d_34, 0         18
  O = D4 & 0x0f(18 bytes)        byte j = d_{2j+1}                                 9
  E = (D4 >> 4) & 0x0f(18 bytes) byte j = d_{2j}                                  15
  TE = 16 E + 19 in every byte, TO likewise (the XOR/ADD device above)            ~32
```
About **168 gas a layer**. The digits are FIPS 205 Algorithm 7 with b = 4: `csum` is shifted left by
`(8 − (3·4 mod 8)) mod 8 = 4` bits and its first three nibbles taken, which are exactly the three nibbles of
`csum` because `csum ≤ 480 < 2^12`.

Chain c, unrolled, 44 gas (the 35 blocks are written out; the 7 layers are written out too, so every
calldata offset is a constant of the code):

```
  PUSH1 c PUSH1 82 MSTORE8                       the chain byte (chain 0 skips it: the address write zeroed it)
  PUSH2 src CALLDATALOAD PUSH1 87 MSTORE         its value, src a constant
  DUP_TE PUSH1 (14 + c/2) BYTE                   its entry offset, from TE if c is even, TO if odd
  <the blob>                                     PC ADD JUMP, then 15 − d steps
```
Both parities read byte `14 + ⌊c/2⌋`: with 18 bytes of digits in each of E and O placed at the bottom of the
word, chain 2j and chain 2j+1 are both at byte 14 + j; byte 31 of O is the pad nibble and is never read.

After the 35 chains, T_len: `RETURNDATASIZE`, `DUP_Tv PUSH1 lane(0) BYTE` (the leaf's place in the XMSS
tree), `PUSH2 646`, `PUSH2 160`, `PUSH1 2`, `GAS`, `STATICCALL`, `POP` — 24 gas.

### 2.4 A tree: FORS (12 levels) and an authentication path (9)

The two places of the payload at every height are read out of two words, `Tv` (where the node of height z
goes) and `Ts` (where its sibling goes), computed once a tree from the index e of the opened leaf
(leanSPHINCS's `%Slots`, 37 gas + 6 for the mask):

```
  bits = (e * SPREAD) & SIDES          SPREAD = one every 15 bits, SIDES = one every 16
  Tv   = 16 * bits + 87 in every lane
  Ts   = (2*87 + 16) - Tv              = 190 - Tv in every lane
  lane(z) = 31 - 2z                    byte of the word that holds height z
```
`e` **must be masked to LANES bits** (13 for FORS, 10 for a path): a bit 15 of e would give the exponent
`15 + 15k = 0 + 15(k+1)`, the one collision, and carry between lanes. Found by a failing unit
(`u3`, u = 65535); see section 5.

The height and the index of the hash are one number `F` in the low 8 bytes of the address. From a node of
height z to its parent, `(h, i) → (h+1, i>>1)` is `F → (F >> 1) + 2^31 (z + 2)`, a constant a level: the bit
shifted out of the index falls below the fields and the sum does not carry out of them.

A level z, 72 gas:
```
  PUSH1 1 SHR PUSH5 (z+2)<<31 ADD                F for the hash at height z+1          12
  DUP1 DUP_base OR PUSH1 55 MSTORE               the address word                      15
  PUSH1 16 PUSH2 src DUP_Ts PUSH1 lane(z) BYTE CALLDATACOPY   the sibling of height z  21
  RETURNDATASIZE DUP_Tv PUSH1 lane(z+1) BYTE PUSH1 118 PUSH1 1 PUSH1 2 GAS STATICCALL POP   24
```
Order matters: the call of level z−1 writes 32 bytes at the node's place, which may cover the sibling's
place; the sibling is copied (exactly 16 bytes) after it and before this level's call.

An **authentication path** is the same with the address written by two `MSTORE8` (the index is below 512 so
`leaf >> (z+1)` is one byte, and the height is a constant a level), and `F` needing only `>> 1`: 69 gas.

The FORS leaf, 115 gas: the index is 12 bits of the digest at a constant shift, `or` with `i << 12`;
`%Slots` on it masked; the address `DUP1 DUP_base OR PUSH1 55 MSTORE`; the secret from calldata to place 0;
the call with `argsSize` 102.

The top level of a FORS tree writes to `TBV + 16i`, a constant, not to a place of `Tv` (3 gas instead of 9);
the top level of a path writes to 87.

### 2.5 The head and the tail

- Reject if `calldatasize < 32 + 7856`.
- PK.seed to 1 and to 160, masked to its 16 bytes.
- H_msg: `R || PK.seed || PK.root || 0x00 || 0x00 || msg` at 832 by three `CALLDATACOPY`; SHA-256 of it over
  `PK.root`'s place; four zero bytes after; SHA-256 of `R || PK.seed || that || 0^4`, 30 bytes used.
- The digest: 21 bytes of FORS indices, then the 54-bit tree index at bit offset 256 − 8·28 masked to 54
  bits, then the 9-bit leaf at 256 − 8·30 masked to 9. **The split is 54 + 9 inside bytes, not on byte
  boundaries**: the tree index is read from 7 bytes and masked, the leaf from 2 bytes and masked, exactly as
  the deployed verifier does. A naive version that took whole bytes would accept wrong signatures.
- Layer L (unrolled): `tree_L = T >> 9L`, `leaf_L = (T >> 9L) & 511`, constants a layer.
- The answer: `PK.root` from calldata, `XOR` with the root at 87, `>> 128`, `ISZERO`, **`AND` with the flag
  of the last precompile call** (3 gas) instead of `POP` (2), then `MSTORE`/`RETURN`.

### 2.6 Why a failed call cannot give the answer 1, with no probe call

A `STATICCALL` of the SHA-256 precompile fails in exactly two ways.

1. **Depth 1024.** Then *every* call of this frame fails, including the last one, whose flag the answer is
   `AND`ed with: the answer is 0. (Our deployed verifier spends 160 gas on a zero-length probe call for
   this; carrying the last flag costs 1 gas and covers the same case. **Parallax checks no flag at all and
   its header does not treat this case**: at depth 1024 all its hashes fail, `returndatasize` is 0 so
   nothing is written, memory stays zero, and a key whose `PK.root` is zero would be accepted. That is a
   soundness gap in their program, not a gas difference.)
2. **Out of gas.** The call is forwarded 63/64 of what is left; failing means that was below the price p,
   so what remains is under p/63 ≤ 412/63 < 7 gas. The tail after the last call (`AND`, `PUSH0`, `MSTORE`,
   `PUSH1 32`, `PUSH0`, `RETURN`) costs 13 gas and every earlier failure leaves more code to run: the
   execution runs out of gas and returns nothing. No answer is produced.

`returndatasize` as `retSize` is safe under both: after a failed call it is 0, so later calls write nothing
and memory keeps stale values — and case 1 or case 2 already decides the answer.

### 2.7 Code size

| part | bytes |
|---|---|
| 35 chain blobs, shared by the layers | 9,100 |
| 7 layer blocks: digits, rung table, 35 chain prologues, T_len, 9 path levels, head | 7 × 760 = 5,320 |
| 14 FORS trees: leaf and 12 levels | 14 × 400 = 5,600 |
| head, H_msg, digest, T_k, answer | 450 |
| **total** | **about 20,500** of 24,576 |

If it does not fit, loop the 7 layers (one layer block, −4,560 bytes, +about 1,700 gas: the calldata offsets
become `DUP q`/`ADD`).

---

## 3. Evidence: the units

Assembled with `/projects/.t-ls5/geas-bin/geas`, run with `/projects/.t-ls5/geas-bin/evm` through
`tools/pq.py run`, checked against `hashlib` by the FIPS 205 model in `test_units.py`. "own gas" is the gas
`evm` charges less the precompile's price, `100 + 60 + 12⌈bytes/32⌉` a call — the same quantity the brief's
profile counts.

| unit | what it computes | exactness | own gas | against the current program |
|---|---|---|---|---|
| `U1Ladder.eas` | a chain of 15 − d steps entered at any digit, 16-byte rungs, shared ladder, `returndatasize` for `retSize` | 16 digits + 50 random (seed, address, value, digit) | **27.00 a step** | 28.00 (ladder span, 54,285 gas / 1,860 steps less the 245 exits) |
| `U1bLadder.eas` | the same with the flag carried, per-chain copy, step 14 to the buffer, digit-15 handler | 16 digits + 40 random | **25 / 23 / 26** (steps 0 / 1 / 2..14), handler **29** | 28.00 |
| `U2Wots.eas` | a whole `wots_pkFromSig`: 35 digits, checksum, rung table, 35 chains, T_len | 8 messages including all-zero and all-0xff; residual slope **27.00** a step confirms U1 | **2,625** a layer, chains at 63 (shared ladder) | 5,151 (layer head 164 + 35 × 132 + T_len 52 + 35 × 9 of ladder exit) |
| `U3Fors.eas` | one FORS tree: the leaf F and 12 levels, the root straight to the T_k slot | 16 trees, u = 0, 65535, 0xaaaa and random | **1,031** + 91 of memory expansion; **72 a level** | 2,001 a tree (122 + 12 × 150 + 79) |

Spans of the current program, measured by `evm run --trace --trace.format json` and summed by program
counter (`research/slh/verifier/trace.py`, vector 1, 1,860 chain steps, 45,483 instructions):

| span | PCs | runs | own gas | own a run |
|---|---|---|---|---|
| ladder | 0x0004–0x0113 | 1,860 steps | 54,285 | 28.00 a step (+9 a chain for the exit) |
| chain body | 0x032f–0x0365 | 245 | 32,340 | 132 |
| `%Climb` level, FORS | 0x0200–0x0248 | 168 | 25,200 | 150 |
| `%Climb` level, path | 0x03a0–0x03e8 | 63 | 9,450 | 150 |
| FORS leaf | 0x01c3–0x01ff | 14 | 1,708 | 122 |
| FORS tail (root to buffer) | 0x0249–0x0268 | 14 | 1,106 | 79 |
| layer head (digits) | 0x028f–0x032e | 7 | 1,148 | 164 |
| T_len | 0x0366–0x0382 | 7 | 364 | 52 |
| tree address / layer tail | 0x0383–0x039f, 0x03e9–0x0431 | 7 | 735 | 105 |
| T_k | 0x0269–0x028e | 1 | 47 | 47 |
| prologue and H_msg | 0x0114–0x018d | 1 | 260 | 260 |
| digest split | 0x018e–0x01c2 | 1 | 71 | 71 |
| answer (with the probe) | 0x0432– | 1 | 50 + 160 of call | 210 |

Parallax profiled the same way (`research/slh/verifier/parallax_profile.json`, same vector): 30,607
instructions, 2,115 calls, **79,648 own gas**, 441,384 of precompile. Their rungs decoded from the
`verbatim` blob in `src/SlhDsaSha2_128sVerifier.yul` line 1160 are 25 / 23 / 26 gas as in the table above,
so their slope and ours are the same instruction for instruction; the whole of their advantage over our
deployed verifier is the fixed part, 31,351 own against our 74,695.

Attribution: the success-flag-as-input-offset, `CALLVALUE` as hash address 0, the flag as hash address 1,
the per-chain straight-line ladder with a PC-relative entry and the wrap of digit 15 to a handler before the
steps are **ParallaxProtocol/slh-dsa-sha2-128s-evm's ideas (MIT)**; the instruction sequences in
`research/slh/verifier/*.eas` are written here. `%Slots` and the height/index word are leanSPHINCS's.

---

## 4. The modeled total, and the honest margin

| part | count | gas each | gas |
|---|---|---|---|
| chain steps | S | 26 (25 at h = 0, 23 at h = 1) | 26 S − 100 |
| digit-15 handlers | ≈ 15 | 29 | 445 |
| chain prologue and dispatch | 245 | 44 (chain 0: 35) | 10,717 |
| digits and rung table | 7 | 168 | 1,176 |
| T_len | 7 | 24 | 168 |
| FORS trees | 14 | 988 | 13,832 |
| T_k | 1 | 33 | 33 |
| authentication paths | 7 | 9 × 69 + 55 | 4,732 |
| layer heads | 7 | 90 | 630 |
| FORS head, H_msg, digest, answer, memory | | | 460 |
| **own instructions** | | | **26 S + 32,193** |
| precompile, the 255 calls that are not steps | | | 54,504 |
| precompile, the steps | S | 208 | 208 S |

**Total = 86,697 + 233.95 S** (modeled).

| S | this design (modeled) | Parallax (measured) | ours deployed (measured) |
|---|---|---|---|
| 1,500 | 437,600 | 436,700 | 483,400 |
| 1,869.86 (mean) | 524,100 | 523,100 | 570,700 |
| 3,570 (worst) | 922,000 | 920,300 | 971,900 |

**The margin is negative: about −1,000 gas, 0.2%.** The design as specified does not beat Parallax; it
closes about 46,500 of the 47,600 gas between our deployed verifier and theirs. Where the last 1,000 is:

- Their header claims the authentication node is placed with **nothing copied**, which would be `MSTORE`
  (18) where this design must use `CALLDATACOPY` (21): 3 × 231 = **693**, most of the gap. I could not
  construct an ordering in which a 32-byte `MSTORE` of the sibling is harmless (section 1.3) and did not
  finish reading their FORS section, so this is an open question, not a refuted claim. If their device
  exists, the design above inherits it and the two become equal.
- Their ABI decoding and context are inside their 86,190 and are work we do not do; I did not measure it
  separately (their `verifyInternal` on our vector, 521,032 gas, is within 253 of their stated formula, so
  the decode is small — a few hundred at most).
- My figures for the layer head (90), H_msg (230) and the FORS head (40) are estimates, not measured units:
  ±300 between them.

So the right claim is **a tie within the modeling error**, with the design's advantage being correctness,
not gas: section 2.6 makes a failed or short-returning call unable to produce 1 for 1 gas, which their
program does not do.

---

## 5. What does not work, with numbers

| tried | result |
|---|---|
| `PC` as the step index (2 gas instead of 3) | **refuted**: needs `PC_j ≡ j (mod 256)`, i.e. rungs 257 bytes apart; the 241 bytes of padding are executed on fall-through and no opcode is free. |
| `RETURNDATACOPY` instead of the call's output arguments | **refuted**: `PUSH0 PUSH0` saves 2 on `retOffset`/`retSize` but `RETURNDATACOPY` is 6 plus three arguments: +14. |
| the flag as `retSize`, `argsSize`, `retOffset` or `address` | **refuted**: all four must be 32 / 102 / ≥87 / 2; only `argsOffset` can be 1. |
| carrying the flag through a tree level with `SWAP3` | **measured worse**: `SWAP3` only reaches depth 4, so the flag must be on top when the level starts, and putting it there costs two `SWAP1` (6) in the height/index update against the 2 the `POP` costs. Pop it. |
| placing the chain's end by a shared exit block parameterised by the slot | **counted worse**: `PUSH2 to` 3 + the exit's `SWAP1 MLOAD MSTORE JUMP` 24 + the entry's `PUSH2 @end` 3 = 30 a chain, against 25 inline; and 0 once step 14 writes the slot itself. |
| `MSTORE` (18) for a tree level's sibling | **refuted by ordering**: the payload holds the pair of the level below until the level's call reads it, so the sibling cannot be placed before that call; after it, a 32-byte write to the left place destroys the node in the right. `retSize` 16 + a pipelined placement fixes the spill but not the ordering. 21 stands. |
| the entry offsets of the 35 chains kept in memory, one word each (`PUSH2 MLOAD` = 6 against `DUP PUSH BYTE` = 9) | **counted worse**: writing 35 words a layer costs ≥ 15 each (the byte must be extracted first), 525 against 105 saved. |
| 35 copies of the hashed region, one a chain, so that the chain byte comes free with the address | **counted worse**: 35 address words a layer, 15 each = 525, against the 315 of `MSTORE8`; and the values still cannot be scattered by one `CALLDATACOPY`. |
| absolute entry targets in the rung table instead of `PC`-relative | **refuted**: the target is `base_c + offset` > 255 and `base_c` differs per copy, so a `PUSH2` (3) + `ADD` (3) replaces `PC` (2) + `ADD` (3): +1 a chain. |
| per-height buffers (Parallax's) to make the tree level's address one `MSTORE8` | **counted worse for FORS**: the FORS index needs two bytes below height 8, so two `MSTORE8` plus the shift is 30 against 27; it does pay for an authentication path (index < 512, one byte): 69 against 72, −189 over a signature, and it is in the design. |
| `%Slots` without masking the leaf index | **refuted by a unit**: `u = 65535` gave the wrong root (`test_units.py u3`), because a bit 15 of e gives the exponent `15 + 15k = 0 + 15(k+1)`, the one collision among `j + 15k`, and the product carries between lanes. Mask to LANES bits, 6 gas a tree. |
| the zero-length probe call of the deployed verifier | **superseded**: the last hash's flag `AND`ed into the answer covers depth 1024 for 1 gas instead of 160 + 20. |

---

## Claims

| id | claim | status | evidence | depends on |
|---|---|---|---|---|
| V1 | A WOTS+ chain step of an exact verifier costs 26 gas of instructions, 25 at hash address 0 and 23 at 1; that is the floor given section 1.1 | measured (the costs), modeled (the floor) | `research/slh/verifier/U1bLadder.eas`; `.venv/bin/python research/slh/verifier/test_units.py u1b 40` → `0:25, 1:23, 2..14:26`, exact for 16 digits and 40 random inputs | the brief's gas table |
| V2 | A 16-byte rung puts every chain's entry below 256, so the entry is one `BYTE` of a word (9 gas) in place of a shift, `MUL` and `ADD` (23 + 12 to advance the digit word) | measured | `U2Wots.eas` (shared-ladder form); the rung layout of `U1bLadder.eas` | V1 |
| V3 | A whole `wots_pkFromSig` (digits, checksum, rung table, 35 chains, T_len) is exact for any 16-byte message and costs 2,625 gas a layer plus 27 a step in the shared-ladder form | measured | `test_units.py u2 8`, 8 messages incl. all-zero and all-0xff; residual slope 27.00 | V2 |
| V4 | A FORS tree (leaf + 12 levels, root straight to the T_k slot) is 1,031 gas of instructions, 72 a level, branch-free (identical gas on every input) | measured | `test_units.py u3 16`, u = 0, 65535, 0xaaaa, random; gas 1,122 − 91 of memory expansion, constant over the 16 cases | — |
| V5 | `%Slots` is wrong unless the leaf index is masked to LANES bits | refuted-then-fixed | the u = 65535 case of `u3` before the mask | V4 |
| V6 | Parallax's verifier spends 79,648 gas of instructions and 441,384 of precompile on our vector 1 (1,860 steps), 521,032 in all, and its rungs are 25/23/26 gas | measured | `research/slh/verifier/parallax_profile.json`; `parallax.hex` from `out/SlhDsaSha2_128sVerifier.yul/…json`; blob decoded from `src/SlhDsaSha2_128sVerifier.yul:1160` | — |
| V7 | Our deployed verifier spends 126,775 gas of instructions on the same vector, by the spans of section 3 | measured | `python3 research/slh/verifier/trace.py 1` | — |
| V8 | The design of section 2 is modeled at 86,697 + 233.95 S against Parallax's measured 86,190 + 233.65 S: **about 1,000 gas worse**, and about 46,500 better than our deployed verifier | modeled | section 4's table over the measured units V1, V3, V4 | V1, V3, V4, V6 |
| V9 | `AND`ing the last precompile call's flag into the answer makes a failed or short-returning call unable to produce 1, for 1 gas, replacing the 180-gas probe; Parallax has no such check and is unsound at call depth 1024 | conjectured (the argument of section 2.6 is complete; not tested on a 1024-deep stack) | section 2.6; their header, which treats only the out-of-gas case | — |
| V10 | The design fits EIP-170: about 20,500 bytes, with a 4,560-byte fallback (loop the layers) for +1,700 gas | modeled | section 2.7; measured parts: `U2Wots.hex` 1,586 bytes for a layer with the shared ladder, `U3Fors.hex` 693 for a tree | — |

## Dead levers

Added to the list of `research/DEAD-LEVERS.md` (section 5 above has the numbers): `PC` as the step index;
`RETURNDATACOPY` for the output; the flag as any argument but `argsOffset`; the flag carried through a tree
level; a shared chain-exit block; `MSTORE` for a tree level's sibling; the entry offsets in memory; one
hashed region a chain; absolute entry targets; per-height buffers for FORS.

## Next

The one lever that could still turn the −1,000 into a win is Parallax's claim that an authentication node is
placed with **nothing copied** (3 gas × 231 = 693). Cheapest kill test: read
`src/SlhDsaSha2_128sVerifier.yul` from the FORS section to the end of the authentication paths and find the
instruction that writes an auth node; if it is `mstore`, find what makes its 16 extra bytes harmless (a
`retSize` of 16, or a third place in the payload); if it is `calldatacopy`/`mcopy`, their level costs 21 too
and the remaining 1,000 is in their layer heads, which a span profile of their PC range 0x0000–0x1d78 would
localise in one run of `trace.py` against their bytecode.
