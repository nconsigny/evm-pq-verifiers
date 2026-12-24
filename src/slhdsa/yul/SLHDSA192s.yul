//@solc steps=dhfoDesesicT: runs=100000
// SPDX-License-Identifier: MIT OR Apache-2.0
// SLH-DSA-SHA2-192s (FIPS 205): the EVM verifier in Yul, the equivalent of src/slhdsa/geas/SLHDSA192s.eas and of its core,
// src/slhdsa/geas/lib/SLHDSACore.eas, whose headers say what is computed and why it is the scheme.
//
// The input is pk || sig || msg: the public key, 48 bytes (PK.seed, PK.root), the signature, 16,224 bytes, and the
// message, which is the rest. The output is one word: 1 if slh_verify(msg, sig, ctx, pk) of FIPS 205 is true for the
// empty context. If it is not, or if the input is shorter than a public key and a signature, the call reverts, with
// the word 0.
//
// The hashes are those of the geas program, in the same order: SHA-256 by the precompile at address 2 for the steps of
// the chains and the FORS leaves, SHA-512 in EVM code (lib/Sha512.yul, the equivalent of src/slhdsa/geas/lib/Sha512.eas) for the
// rest, from the state after PK.seed's block, which is kept. Nine tenths of the gas is SHA-512. What differs:
//
//   - A chain. The geas enters one ladder of 15 steps by a computed jump, which Yul does not have: chain() of
//     lib/SLHChain.yul says what is done instead. Its last step returns the end to the buffer, and a flag is the place
//     of the next input: the geas has neither.
//   - The levels of a tree and the 51 calls of chain() are written out: the geas has loops. In Yul this takes 17,000
//     gas less (0.2%), and the code still fits.
//   - The digits are read from two words, one for the chains of even number and one for the odd ones, and not from one
//     word that is shifted at each chain.
//
// runs=100000: with 1000000 solc copies the SHA-512 routine to each of its 28 calls, 400 kB; with 20000 or less it makes
// the 64-bit constants from shorter ones, for a quarter to a half more gas.
object "SLHDSA192s" {
    code {
        datacopy(0, dataoffset("SLHDSA192s_deployed"), datasize("SLHDSA192s_deployed"))
        return(0, datasize("SLHDSA192s_deployed"))
    }
    object "SLHDSA192s_deployed" {
        code {
            // The input: PK.seed, PK.root, R, the 17 FORS trees (a secret and 14 siblings each), then for each of the 7
            // layers, bottom first, the 51 values of its chains and the 9 siblings of its leaf; then the message.
            function FORS_AT() -> v { v := 72 }
            function HT_AT() -> v { v := 6192 }
            function HEAD() -> v { v := 16272 }
            function XMSS_BYTES() -> v { v := 1440 }

            // Memory. W, at 1, is what the steps of the chains and the FORS leaves hash with SHA-256.
            function N() -> v { v := 24 }
            //@include slhdsa/yul/lib/SLHChain.yul
            // the state of SHA-512 after PK.seed's block; the state and the schedule of the routine
            function SEED_ST() -> v { v := 128 }
            function SHA_ST() -> v { v := 384 }
            function SHA_W() -> v { v := 656 }
            // the block of a node: an address (22 bytes), the two children, the padding
            function HB() -> v { v := 1952 }
            function NODE_ADRS() -> v { v := 1942 }
            function LEFT() -> v { v := 1974 }
            function RIGHT() -> v { v := 1998 }
            function NODE_PAD() -> v { v := 2022 }
            // the buffer, up to 10 blocks: an address, the FORS roots or the ends of a layer's chains, the padding
            function TB() -> v { v := 2096 }
            function TB_ADRS() -> v { v := 2086 }
            function end(i) -> at { at := add(2118, mul(24, i)) }
            // what the digest is the hash of
            function MB() -> v { v := 3392 }
            // the byte 0x80 that starts the padding
            function PAD() -> v { v := 0x8000000000000000000000000000000000000000000000000000000000000000 }
            //@include slhdsa/yul/lib/Sha512.yul

            // The first 24 bytes of the state, then zeros; and the four words of the state from the word i, 32 bytes.
            function digest() -> v { v := or(or(shl(192, mload(state(0))), shl(128, mload(state(1)))), shl(64, mload(state(2)))) }
            function four(i) -> v { v := or(or(or(shl(192, mload(state(i))), shl(128, mload(state(add(i, 1))))), shl(64, mload(state(add(i, 2))))), mload(state(add(i, 3)))) }

            // T of the buffer: SHA-512 of PK.seed's block and of the blocks of the buffer up to `end_`.
            function T(end_) {
                mcopy(SHA_ST(), SEED_ST(), 256)
                for { let p := TB() } xor(p, end_) { p := add(128, p) } { sha512Block(p) }
            }

            // An input shorter than a public key and a signature has no signature.
            if lt(calldatasize(), HEAD()) {
                mstore(0, 0)
                revert(0, 32)
            }
            {
                let seed := and(calldataload(0), 0xffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000)
                mstore(W(), seed)
                mstore(HB(), seed)
            }
            // the state after PK.seed's block, from which every node starts; and the length of a node, 198 bytes, in bits
            sha512Init()
            sha512Block(HB())
            mcopy(SEED_ST(), SHA_ST(), 256)
            mstore(add(HB(), 96), 1584)
            // The digest: the first 42 bytes of SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || 0 || 0 || msg) ||
            // 0000). The first hash is of 74 bytes and the message, and its padding; the second of 116.
            {
                let length := sub(calldatasize(), HEAD())
                let bytes := add(74, length)
                let last := add(MB(), and(add(bytes, 144), not(127)))
                mstore(sub(last, 32), shl(3, bytes))
                calldatacopy(MB(), 48, 24)
                calldatacopy(add(MB(), 24), 0, 48)
                calldatacopy(add(MB(), 74), HEAD(), length)
                mstore8(add(MB(), bytes), 0x80)
                sha512Init()
                for { let p := MB() } xor(p, last) { p := add(128, p) } { sha512Block(p) }
            }
            mstore(add(MB(), 48), four(0))
            mstore(add(MB(), 80), four(4))
            calldatacopy(add(MB(), 112), calldatasize(), 144)
            mstore8(add(MB(), 116), 0x80)
            mstore(add(MB(), 224), 928)
            sha512Init()
            sha512Block(MB())
            sha512Block(add(MB(), 128))
            // Its first 238 bits are the indices of the FORS leaves, 14 each; then 7 bytes have the index of the bottom tree
            // (54 bits), and 2 that of its leaf (9).
            let tree, leaf
            {
                let md := four(0)
                {
                    let x := or(shl(64, mload(state(3))), mload(state(4)))
                    tree := and(shr(24, x), 0x3fffffffffffff)
                    leaf := and(shr(8, x), 0x1ff)
                }
                // fors_pkFromSig: the 17 trees. u is the index of a node at its height, over all the trees; h, 0 or 24, is
                // the side of the node among the two children of its parent; the sibling goes to the other side.
                let base := or(or(shl(104, tree), shl(64, leaf)), 0x3000000000000000000000000)
                let q := FORS_AT()
                for { let i := 0 } xor(i, 17) { i := add(1, i) } {
                    let u := or(shl(14, i), shr(242, md))
                    md := shl(14, md)
                    mstore(W_ADRS(), or(base, u))
                    mstore(PAYLOAD(), calldataload(q))
                    let h := mul(24, and(u, 1))
                    pop(staticcall(gas(), 2, W(), STEP_BYTES(), add(LEFT(), h), 32))
                    // height 1
                    calldatacopy(sub(RIGHT(), h), add(q, 24), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x100000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 2
                    calldatacopy(sub(RIGHT(), h), add(q, 48), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x200000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 3
                    calldatacopy(sub(RIGHT(), h), add(q, 72), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x300000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 4
                    calldatacopy(sub(RIGHT(), h), add(q, 96), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x400000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 5
                    calldatacopy(sub(RIGHT(), h), add(q, 120), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x500000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 6
                    calldatacopy(sub(RIGHT(), h), add(q, 144), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x600000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 7
                    calldatacopy(sub(RIGHT(), h), add(q, 168), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x700000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 8
                    calldatacopy(sub(RIGHT(), h), add(q, 192), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x800000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 9
                    calldatacopy(sub(RIGHT(), h), add(q, 216), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x900000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 10
                    calldatacopy(sub(RIGHT(), h), add(q, 240), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0xa00000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 11
                    calldatacopy(sub(RIGHT(), h), add(q, 264), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0xb00000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 12
                    calldatacopy(sub(RIGHT(), h), add(q, 288), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0xc00000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 13
                    calldatacopy(sub(RIGHT(), h), add(q, 312), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0xd00000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 14
                    calldatacopy(sub(RIGHT(), h), add(q, 336), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0xe00000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    mstore(end(i), mload(add(LEFT(), h)))
                    q := add(360, q)
                }
                mstore(TB_ADRS(), add(base, 0x1000000000000000000000000))
            }
            // T of the roots, 128 + 430 bytes: the message of the bottom layer
            mstore(end(17), PAD())
            mstore(add(TB(), 480), 4464)
            T(add(TB(), 512))
            let node := digest()

            // ht_verify: the 7 layers. layer is the layer's number at its place in an address.
            let layer := 0
            for { let q := HT_AT() } xor(q, HEAD()) { q := add(XMSS_BYTES(), q) } {
                {
                    // The digits of the message, 48, and the 3 of their checksum, 720 less their sum, each at the top of a
                    // byte: the even ones in `even`, the odd ones in `odd`.
                    let even, odd
                    {
                        let m := shr(64, node)
                        let s := add(and(m, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f), and(shr(4, m), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f))
                        s := add(and(s, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff), and(shr(8, s), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff))
                        s := and(shr(176, mul(s, 0x000100010001000100010001000100010001000100010001)), 0xffff)
                        even := or(shl(64, m), shl(4, sub(720, s)))
                        odd := shl(4, even)
                    }
                    // the addresses of the chains (type 0) and of the one-time public key (type 1)
                    let a := or(or(shl(104, tree), shl(64, leaf)), layer)
                    mstore(W_ADRS(), a)
                    mstore(TB_ADRS(), or(a, 0x1000000000000000000000000))
                    calldatacopy(end(0), q, 1224)
                    chain(0, 0, even, end(0))
                    chain(1, 0, odd, end(1))
                    chain(2, 1, even, end(2))
                    chain(3, 1, odd, end(3))
                    chain(4, 2, even, end(4))
                    chain(5, 2, odd, end(5))
                    chain(6, 3, even, end(6))
                    chain(7, 3, odd, end(7))
                    chain(8, 4, even, end(8))
                    chain(9, 4, odd, end(9))
                    chain(10, 5, even, end(10))
                    chain(11, 5, odd, end(11))
                    chain(12, 6, even, end(12))
                    chain(13, 6, odd, end(13))
                    chain(14, 7, even, end(14))
                    chain(15, 7, odd, end(15))
                    chain(16, 8, even, end(16))
                    chain(17, 8, odd, end(17))
                    chain(18, 9, even, end(18))
                    chain(19, 9, odd, end(19))
                    chain(20, 10, even, end(20))
                    chain(21, 10, odd, end(21))
                    chain(22, 11, even, end(22))
                    chain(23, 11, odd, end(23))
                    chain(24, 12, even, end(24))
                    chain(25, 12, odd, end(25))
                    chain(26, 13, even, end(26))
                    chain(27, 13, odd, end(27))
                    chain(28, 14, even, end(28))
                    chain(29, 14, odd, end(29))
                    chain(30, 15, even, end(30))
                    chain(31, 15, odd, end(31))
                    chain(32, 16, even, end(32))
                    chain(33, 16, odd, end(33))
                    chain(34, 17, even, end(34))
                    chain(35, 17, odd, end(35))
                    chain(36, 18, even, end(36))
                    chain(37, 18, odd, end(37))
                    chain(38, 19, even, end(38))
                    chain(39, 19, odd, end(39))
                    chain(40, 20, even, end(40))
                    chain(41, 20, odd, end(41))
                    chain(42, 21, even, end(42))
                    chain(43, 21, odd, end(43))
                    chain(44, 22, even, end(44))
                    chain(45, 22, odd, end(45))
                    chain(46, 23, even, end(46))
                    chain(47, 23, odd, end(47))
                    chain(48, 30, even, end(48))
                    chain(49, 30, odd, end(49))
                    chain(50, 31, even, end(50))
                }
                // T of the ends, 128 + 1,246 bytes, is the leaf of the tree; then the path to its root (type 2)
                mstore(end(51), PAD())
                mstore(add(TB(), 1248), 10992)
                T(add(TB(), 1280))
                let h := mul(24, and(leaf, 1))
                mstore(add(LEFT(), h), digest())
                {
                    let base := or(or(shl(104, tree), 0x2000000000000000000000000), layer)
                    let u := leaf
                    // height 1
                    calldatacopy(sub(RIGHT(), h), add(q, 1224), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x100000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 2
                    calldatacopy(sub(RIGHT(), h), add(q, 1248), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x200000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 3
                    calldatacopy(sub(RIGHT(), h), add(q, 1272), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x300000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 4
                    calldatacopy(sub(RIGHT(), h), add(q, 1296), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x400000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 5
                    calldatacopy(sub(RIGHT(), h), add(q, 1320), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x500000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 6
                    calldatacopy(sub(RIGHT(), h), add(q, 1344), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x600000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 7
                    calldatacopy(sub(RIGHT(), h), add(q, 1368), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x700000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 8
                    calldatacopy(sub(RIGHT(), h), add(q, 1392), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x800000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                    // height 9
                    calldatacopy(sub(RIGHT(), h), add(q, 1416), 24)
                    u := shr(1, u)
                    h := mul(24, and(u, 1))
                    mstore(NODE_ADRS(), or(add(base, 0x900000000), u))
                    mstore(NODE_PAD(), PAD())
                    mcopy(SHA_ST(), SEED_ST(), 256)
                    sha512Block(HB())
                    mstore(add(LEFT(), h), digest())
                }
                node := mload(LEFT())
                leaf := and(tree, 0x1ff)
                tree := shr(9, tree)
                layer := add(layer, 0x1000000000000000000000000000000000000000000)
            }
            // The answer: the root is PK.root; the precompile can still be called, so that no hash lacked gas; and this
            // call returned the 32 bytes of a hash. Were address 2 an account with no code, every call would succeed and
            // compute nothing, and a signature could be made for any key (units/test_yul_env.py).
            let called := staticcall(gas(), 2, 0, 0, 0, 0)
            mstore(0, and(shr(5, returndatasize()), and(called, iszero(shr(64, xor(node, calldataload(24)))))))
            if mload(0) { return(0, 32) }
            revert(0, 32)
        }
    }
}
