// SPDX-License-Identifier: MIT OR Apache-2.0
// FN-DSA: the verification of a signature, in Yul. The equivalent of src/fndsa/geas/lib/FNDSACore.eas, whose header gives the scheme
// (Thomas Pornin's fn-dsa, github.com/pornin/rust-fn-dsa, commit 0629bb1), the algorithm, the map of the memory, and why
// each number stays within its lane: what is said there holds here and is not repeated. src/fndsa/yul/FNDSA512.yul and
// src/fndsa/yul/FNDSA1024.yul include this file and define the degree, by constant functions: LOGN, N, NINV (1 / N modulo Q), PK and
// SIG (the bytes of a public key and of a signature), SQBETA; and reject(), which ends the call for an input that is too
// short or not of the degree. The permutation is src/keccak/yul/lib/Keccak1x.yul.
//
// The same as in the geas: the input and the output, the numbers (four coefficients a word, 64 bits each, reduced
// lazily), the layers, the loops and what is unrolled in them (four values of a lane, four coefficients of s2, one word
// of a polynomial), the places in memory, the tables. What differs, each time because it costs less from solc:
//   - a half block of the transforms ends when the bit hb of the address is set: and(a, hb), for the geas's
//     and(a, hb - 1), which has one more subtraction;
//   - a number is taken from an address by adding its opposite, add(not(31), a), and not by sub(a, 32), which the stack
//     wants in the other order: a swap less (not(n - 1) is -n);
//   - the squares of s1 are added to those of s2 in memory, at NORM: one value less on the stack of the last loop;
//   - statements and operands are in the order that solc 0.8.38 makes the least stack work of (found by trying them).
// The first two owe nothing to Yul: a copy of the geas with them takes 7,524 gas less (FN-DSA-512; 16,497 for FN-DSA-1024).
//
// Three things to know before changing a loop. In what a loop does to its variables, the literal is the first operand
// (add(32, a), and(mask, a)): when it is the second, solc keeps it on the stack from one turn to the next, under the
// variable, and moves it there each time. `pop(s)` after a loop does nothing but keep s alive up to there: solc then ends a
// turn with the stack that it started with, and the loop has no swaps before its jump. And the optimizer must not remove
// that `pop`: no step `u` in its sequence, and no memoryguard, with which solc may prune the code by itself.

// ---------------------------------------------------------------------------------------------------------------------
// The scheme.

function Q() -> v { v := 12289 }
function B_INF() -> v { v := 840 }                                  // the largest absolute value of a coefficient of s1, s2
function RATE_BYTES() -> v { v := 136 }                             // a block of SHAKE256
function SUFFIX() -> v { v := 0x1f }                                // the byte that follows the input of SHAKE256
function LAST() -> v { v := 0x8000000000000000 }                    // the bit of the last byte of a block, in its lane

// ---------------------------------------------------------------------------------------------------------------------
// The lanes of a word: the coefficient 4 k in the bits 192 to 255, 4 k + 3 in the bits 0 to 63.

function LANE() -> v { v := 0xffffffffffffffff }
function LOW_HALF() -> v { v := 0xffffffffffffffffffffffffffffffff }
function ONES() -> v { v := 0x0000000000000001000000000000000100000000000000010000000000000001 }
function LOW_ONES() -> v { v := 0x10000000000000001 }               // a one in each lane of the low half
function EVEN_ONES() -> v { v := 0x0000000000000001000000000000000000000000000000010000000000000000 }
function ODD_ONES() -> v { v := 0x0000000000000000000000000000000100000000000000000000000000000001 }
function EVEN() -> v { v := 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000 }
function ODD() -> v { v := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff }

// The bit that a test sets in a lane that fails it.
function FLAG() -> v { v := 0x4000 }

// The number of zeros below the lowest one, l, of a number of 7 bits: the byte l mod 11; 7 for the number 0.
function ZEROS() -> v { v := 0x0700010002040000030605000000000000000000000000000000000000000000 }

// The four lanes of x, each reduced to a number below 2 Q, for lanes below 2^38: the quotient by floor(2^38 / Q).
function LAZY() -> v { v := div(shl(38, 1), Q()) }
function LAZY_MASK() -> v { v := 0x0000000003ffffff0000000003ffffff0000000003ffffff0000000003ffffff }
function lazy(x) -> r {
    r := sub(x, mul(and(shr(38, mul(x, LAZY())), LAZY_MASK()), Q()))
}

// The four lanes of x, each reduced to its remainder modulo Q, for lanes below 2^31.
function EXACT() -> v { v := add(div(shl(45, 1), Q()), 1) }
function EXACT_MASK() -> v { v := 0x000000000007ffff000000000007ffff000000000007ffff000000000007ffff }
function exact(x) -> r {
    r := sub(x, mul(and(shr(45, mul(x, EXACT())), EXACT_MASK()), Q()))
}

// ---------------------------------------------------------------------------------------------------------------------
// Memory, as in the geas. PA is a multiple of SIZE: a loop over a polynomial ends when its address is one.

function BAD() -> a { a := 0x00 }                                   // the flags
function NORM() -> a { a := 0x20 }                                  // the sum of squares, in the lanes 0 and 2
function KECCAK_A() -> a { a := 0x40 }                              // the state of SHAKE256: 864 bytes with its working place
function KECCAK_RC() -> a { a := 0x3a0 }                            // the constants of the rounds: 736 bytes
function TW() -> a { a := 0x680 }                                   // the table of the transform: 2 bytes a factor
function SIZE() -> v { v := mul(8, N()) }                           // the bytes of a polynomial
function PA() -> a { a := 0x2000 }                                  // s2, its transform, then s2 h
function PC() -> a { a := add(PA(), SIZE()) }                       // the point c, and what the hashing writes after it
function RPK() -> a { a := add(PC(), add(SIZE(), 768)) }            // the public key,
function RSIG() -> a { a := add(add(RPK(), PK()), 64) }             // the signature after its first byte,
function RMSG() -> a { a := add(add(RSIG(), SIG()), 191) }          // and the message: their bytes in reverse order
function COMP() -> a { a := sub(add(RSIG(), SIG()), 42) }           // the first byte of the compressed s2, going down

// The end of the lanes of a block in the state, and the last of these lanes.
function RATE_END() -> a { a := add(KECCAK_A(), 544) }
function RATE_LAST() -> a { a := add(KECCAK_A(), 512) }

// ---------------------------------------------------------------------------------------------------------------------
// The input.

// The masks that reverse the bytes of a word: one byte in two, two in four, four in eight.
function EVERY_BYTE() -> v { v := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff }
function EVERY_PAIR() -> v { v := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff }
function EVERY_FOUR() -> v { v := 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff }

// The string of the input from src on, with its bytes in reverse order: the words are written from dst down to `end`
// or less, and the 32 bytes from `end`, which are below the copy, are zeroed.
function reverse(dst, src, end) {
    for { } 1 { } {
        let w := calldataload(src)
        // its bytes exchanged two by two, then its pairs, its fours, its eights, its halves
        w := or(shl(8, and(w, EVERY_BYTE())), and(shr(8, w), EVERY_BYTE()))
        w := or(shl(16, and(w, EVERY_PAIR())), and(shr(16, w), EVERY_PAIR()))
        w := or(shl(32, and(w, EVERY_FOUR())), and(shr(32, w), EVERY_FOUR()))
        w := or(shl(64, and(w, ODD())), and(shr(64, w), ODD()))
        mstore(dst, or(shl(128, w), shr(128, w)))
        dst := add(not(31), dst)
        src := add(32, src)
        if iszero(lt(end, dst)) { break }
    }
    mstore(end, 0)
}

// The tables to memory, the size and the first bytes of the input, the three strings in reverse.
function start() {
    datacopy(KECCAK_RC(), dataoffset("Keccak1x"), 736)
    datacopy(TW(), dataoffset("FNDSATableLow"), 1024)
    if lt(calldatasize(), add(PK(), SIG())) { reject() }
    if or(xor(shr(248, calldataload(0)), LOGN()), xor(shr(248, calldataload(PK())), add(0x30, LOGN()))) { reject() }
    reverse(sub(add(RPK(), PK()), 32), 0, sub(RPK(), 32))
    reverse(sub(add(RSIG(), SIG()), 33), add(PK(), 1), sub(RSIG(), 32))
    reverse(add(sub(RMSG(), 32), sub(calldatasize(), add(PK(), SIG()))), add(PK(), SIG()), sub(RMSG(), 32))
}

// ---------------------------------------------------------------------------------------------------------------------
// The point c, at PC: SHAKE256(nonce || mu), mu = SHAKE256(SHAKE256(pk) || 0 || 0 || msg).

// Absorbs `blocks` blocks of a reversed string, whose next lane is the low 64 bits of the word at ptr, going down, from
// the lane at st on; the state is permuted after each block, the last one with the end of the padding.
function absorb(ptr, st, blocks) {
    for { } 1 { } {
        for { } 1 { } {
            mstore(st, xor(mload(st), and(mload(ptr), LANE())))
            st := add(32, st)
            ptr := add(not(7), ptr)
            if eq(st, RATE_END()) { break }
        }
        blocks := add(not(0), blocks)
        pop(st)
        if iszero(blocks) { break }
        keccak1x()
        st := KECCAK_A()
    }
    mstore(RATE_LAST(), xor(mload(RATE_LAST()), LAST()))
    keccak1x()
}

function hash() {
    // the hash of the public key, in the lanes 0 to 7 of the state
    mstore8(sub(RPK(), 1), SUFFIX())
    absorb(sub(add(RPK(), PK()), 32), KECCAK_A(), div(add(PK(), RATE_BYTES()), RATE_BYTES()))
    // mu: these 64 bytes, then 0, 0 and the message; the rest of the state is zeroed
    calldatacopy(add(KECCAK_A(), 256), calldatasize(), 544)
    mstore8(sub(RMSG(), 1), SUFFIX())
    {
        let length := sub(calldatasize(), add(PK(), SIG()))
        absorb(add(length, sub(RMSG(), 30)), add(KECCAK_A(), 256), div(add(length, add(66, RATE_BYTES())), RATE_BYTES()))
    }
    // the point: the 5 lanes of the nonce, the 8 of mu, the suffix, and the end of the padding in the same block
    mcopy(add(KECCAK_A(), 160), KECCAK_A(), 256)
    calldatacopy(add(KECCAK_A(), 416), calldatasize(), 384)
    mstore(KECCAK_A(), and(mload(sub(add(RSIG(), SIG()), 33)), LANE()))
    mstore(add(KECCAK_A(), 32), and(mload(sub(add(RSIG(), SIG()), 41)), LANE()))
    mstore(add(KECCAK_A(), 64), and(mload(sub(add(RSIG(), SIG()), 49)), LANE()))
    mstore(add(KECCAK_A(), 96), and(mload(sub(add(RSIG(), SIG()), 57)), LANE()))
    mstore(add(KECCAK_A(), 128), and(mload(sub(add(RSIG(), SIG()), 65)), LANE()))
    mstore(add(KECCAK_A(), 416), SUFFIX())
    mstore(RATE_LAST(), LAST())
    // the output, a block at a time, until N coefficients are written: two bytes of a lane, w, give w mod Q, which is
    // written at c in any case; c moves on only if w is below 5 Q
    let c := PC()
    for { } 1 { } {
        keccak1x()
        let st := KECCAK_A()
        for { } 1 { } {
            let lane := mload(st)
            {
                let w := and(lane, 0xffff)
                mstore(c, shl(192, mod(w, Q())))
                c := add(c, shl(3, gt(mul(5, Q()), w)))
            }
            {
                let w := and(shr(16, lane), 0xffff)
                mstore(c, shl(192, mod(w, Q())))
                c := add(c, shl(3, gt(mul(5, Q()), w)))
            }
            {
                let w := and(shr(32, lane), 0xffff)
                mstore(c, shl(192, mod(w, Q())))
                c := add(c, shl(3, gt(mul(5, Q()), w)))
            }
            {
                let w := and(shr(48, lane), 0xffff)
                mstore(c, shl(192, mod(w, Q())))
                c := add(c, shl(3, gt(mul(5, Q()), w)))
            }
            st := add(32, st)
            if eq(st, RATE_END()) { break }
        }
        if iszero(lt(c, add(PC(), SIZE()))) { break }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The signature.

// s2 modulo Q at PA, the squares of its coefficients in NORM, its flags in BAD.
function decode() {
    let acc := 0
    let a := PA()
    let pos := 0
    let bad := 0
    for { } 1 { } {
        // four coefficients of the string of bits x: `low`, the 8 low bits (the sign, then 7 bits of the absolute value m),
        // tz zeros and a one, 9 + tz bits in all; u has low + 256 tz, which is 2 m + sign, one a lane
        let u := 0
        {
            let x := shr(and(pos, 7), mload(sub(sub(COMP(), 31), shr(3, pos))))
            {
                let y := and(shr(8, x), 0x7f)
                let tz := byte(mod(and(y, sub(0, y)), 11), ZEROS())
                u := or(shl(8, tz), and(x, 0xff))
                tz := add(tz, 9)
                pos := add(pos, tz)
                x := shr(tz, x)
            }
            {
                let y := and(shr(8, x), 0x7f)
                let tz := byte(mod(and(y, sub(0, y)), 11), ZEROS())
                u := or(or(shl(8, tz), and(x, 0xff)), shl(64, u))
                tz := add(tz, 9)
                pos := add(pos, tz)
                x := shr(tz, x)
            }
            {
                let y := and(shr(8, x), 0x7f)
                let tz := byte(mod(and(y, sub(0, y)), 11), ZEROS())
                u := or(or(shl(8, tz), and(x, 0xff)), shl(64, u))
                tz := add(tz, 9)
                pos := add(pos, tz)
                x := shr(tz, x)
            }
            {
                let y := and(shr(8, x), 0x7f)
                let tz := byte(mod(and(y, sub(0, y)), 11), ZEROS())
                u := or(or(shl(8, tz), and(x, 0xff)), shl(64, u))
                pos := add(pos, add(tz, 9))
            }
        }
        // their absolute values, and the squares, in the lanes 0 and 2 of two products
        let m := and(shr(1, u), mul(0x3ff, ONES()))
        {
            let l := and(m, LOW_HALF())
            let h := shr(128, m)
            acc := add(acc, add(mul(l, l), mul(h, h)))
        }
        // modulo Q: m, or Q - m if the sign is 1
        {
            let s := and(u, ONES())
            mstore(a, sub(add(m, mul(s, Q())), shl(1, and(m, mul(s, LANE())))))
        }
        // the flags of a zero with the sign 1 and of an absolute value above B_INF
        {
            let z := xor(u, ONES())
            bad := or(bad, or(not(add(z, mul(sub(FLAG(), 1), ONES()))), add(z, mul(sub(sub(FLAG(), mul(2, B_INF())), 2), ONES()))))
        }
        a := add(32, a)
        if iszero(and(sub(SIZE(), 1), a)) { break }
    }
    // every bit after the last coefficient is zero
    let at := sub(sub(COMP(), 31), shr(3, pos))
    let t := shr(and(pos, 7), mload(at))
    for { } 1 { } {
        at := add(not(31), at)
        t := or(t, mload(at))
        if iszero(gt(at, sub(RSIG(), 32))) { break }
    }
    mstore(BAD(), or(bad, shl(14, iszero(iszero(t)))))
    mstore(NORM(), acc)
}

// ---------------------------------------------------------------------------------------------------------------------
// The transforms.

// The two factors of a word in the blocks of two, from the table at tp: the first at the bit 64, the second at the bit 0.
function twoFactors(tp) -> f {
    f := and(mul(shr(224, mload(tp)), 0x1000000000001), 0xffff000000000000ffff)
}

// The NTT of the polynomial at PA, in place: x1, x2 become x1 + s x2, x1 - s x2.
function ntt() {
    let tp := add(TW(), 2)
    let a := PA()
    {
        // the layers whose half blocks are of hb bytes, one word or more
        let hb := mul(4, N())
        for { } 1 { } {
            let s := shr(240, mload(tp))
            for { } 1 { } {
                let a2 := add(a, hb)
                let t := mul(mload(a2), s)
                t := lazy(t)
                let x1 := mload(a)
                mstore(a, add(x1, t))
                mstore(a2, sub(add(x1, mul(mul(2, Q()), ONES())), t))
                a := add(32, a)
                if and(a, hb) { break }
            }
            a := add(hb, a)
            tp := add(2, tp)
            pop(s)
            if iszero(and(sub(SIZE(), 1), a)) {
                a := sub(a, SIZE())
                hb := shr(1, hb)
                if eq(hb, 16) { break }
            }
        }
    }
    // the blocks of four: x1 is the high half of a word
    for { } 1 { } {
        let x := mload(a)
        let t := mul(and(x, LOW_HALF()), shr(240, mload(tp)))
        t := lazy(t)
        x := shr(128, x)
        mstore(a, or(shl(128, add(t, x)), sub(add(x, mul(mul(2, Q()), LOW_ONES())), t)))
        a := add(32, a)
        tp := add(2, tp)
        if iszero(and(sub(SIZE(), 1), a)) { break }
    }
    a := sub(a, SIZE())
    // the blocks of two: x1 is the coefficients 4 k and 4 k + 2, and each pair has its factor
    for { } 1 { } {
        let x := mload(a)
        let f := twoFactors(tp)
        let t := mul(and(x, ODD()), f)
        t := lazy(t)
        t := or(shl(64, and(t, LANE())), and(t, shl(192, LANE())))
        x := and(x, EVEN())
        mstore(a, add(add(t, x), shr(64, sub(add(x, mul(mul(2, Q()), EVEN_ONES())), t))))
        a := add(32, a)
        tp := add(4, tp)
        if iszero(and(sub(SIZE(), 1), a)) { break }
    }
}

// The product by h / N, a coefficient at a time, and the flags of the values of h that are Q or more. y is the four
// values of h of a word, 14 bits each.
function product() {
    let bad := mload(BAD())
    let a := PA()
    let hp := sub(add(RPK(), PK()), 33)
    for { } 1 { } {
        let y := and(mload(hp), 0xffffffffffffff)
        bad := or(bad, add(and(mul(y, 0x40000000000010000000000004000000000001), mul(0x3fff, ONES())), mul(sub(FLAG(), Q()), ONES())))
        let s := mload(a)
        let out := shl(192, mulmod(shr(192, s), mul(NINV(), and(y, 0x3fff)), Q()))
        out := or(out, shl(128, mulmod(and(shr(128, s), LANE()), mul(NINV(), and(shr(14, y), 0x3fff)), Q())))
        out := or(out, shl(64, mulmod(and(shr(64, s), LANE()), mul(NINV(), and(shr(28, y), 0x3fff)), Q())))
        mstore(a, or(out, mulmod(and(s, LANE()), mul(NINV(), shr(42, y)), Q())))
        hp := add(not(6), hp)
        a := add(32, a)
        if iszero(and(sub(SIZE(), 1), a)) { break }
    }
    mstore(BAD(), bad)
}

// The inverse NTT, without its division by N: x1, x2 become x1 + x2, (x2 - x1) s, s going down the same table.
function inverse() {
    let tp := add(TW(), sub(mul(2, N()), 4))
    let a := PA()
    // the blocks of two
    for { } 1 { } {
        let x := mload(a)
        let x2 := and(x, ODD())
        x := and(x, EVEN())
        let f := twoFactors(tp)
        let t := mul(sub(add(x2, mul(Q(), ODD_ONES())), shr(64, x)), f)
        t := lazy(t)
        mstore(a, add(add(x, shl(64, x2)), add(and(t, shl(128, LANE())), shr(64, and(t, shl(64, LANE()))))))
        tp := add(not(3), tp)
        a := add(32, a)
        if iszero(and(sub(SIZE(), 1), a)) { break }
    }
    a := sub(a, SIZE())
    tp := add(2, tp)
    // the blocks of four
    for { } 1 { } {
        let x := mload(a)
        let x2 := and(x, LOW_HALF())
        x := shr(128, x)
        let t := mul(sub(add(x2, mul(mul(2, Q()), LOW_ONES())), x), shr(240, mload(tp)))
        t := lazy(t)
        mstore(a, or(shl(128, add(x2, x)), t))
        a := add(32, a)
        tp := add(not(1), tp)
        if iszero(and(sub(SIZE(), 1), a)) { break }
    }
    a := sub(a, SIZE())
    // the larger blocks: c is a multiple of Q above every coefficient of the layer
    let hb := 32
    let c := mul(mul(4, Q()), ONES())
    for { } 1 { } {
        let s := shr(240, mload(tp))
        for { } 1 { } {
            let a2 := add(a, hb)
            let x1 := mload(a)
            let x2 := mload(a2)
            mstore(a, add(x1, x2))
            let t := mul(sub(add(x2, c), x1), s)
            t := lazy(t)
            mstore(a2, t)
            a := add(32, a)
            if and(a, hb) { break }
        }
        tp := add(not(1), tp)
        a := add(hb, a)
        pop(s)
        if iszero(and(sub(SIZE(), 1), a)) {
            a := sub(a, SIZE())
            hb := shl(1, hb)
            c := shl(1, c)
            if eq(hb, SIZE()) { break }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The answer, which ends the call: r = s1 + B_INF modulo Q is at most 2 B_INF in every lane, no flag is set, and the
// squares of s1 and s2 sum to SQBETA at most. The sum of s1^2 is that of r^2 - 2 B_INF r + B_INF^2.
function answer() {
    let a := PA()
    let sums := 0
    let bad := mload(BAD())
    for { } 1 { } {
        let r := sub(add(mload(add(a, sub(PC(), PA()))), mul(add(B_INF(), mul(N(), Q())), ONES())), mload(a))
        r := exact(r)
        sums := add(sums, r)
        {
            let h := shr(128, r)
            let l := and(r, LOW_HALF())
            mstore(NORM(), add(mload(NORM()), add(mul(h, h), mul(l, l))))
        }
        bad := or(bad, add(r, mul(sub(sub(FLAG(), mul(2, B_INF())), 1), ONES())))
        a := add(32, a)
        if iszero(and(sub(SIZE(), 1), a)) { break }
    }
    let squares := mload(NORM())
    let sum := and(add(squares, shr(128, squares)), LANE())
    let norm := sub(add(sum, mul(N(), mul(B_INF(), B_INF()))), mul(mul(2, B_INF()), shr(192, mul(sums, ONES()))))
    mstore(0, and(iszero(and(bad, mul(FLAG(), ONES()))), lt(norm, add(SQBETA(), 1))))
    if mload(0) { return(0, 32) }
    revert(0, 32)
}
