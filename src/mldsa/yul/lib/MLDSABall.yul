// SPDX-License-Identifier: MIT OR Apache-2.0
// c = SampleInBall(c~) (FIPS 204, Algorithm 29), for src/mldsa/yul/lib/MLDSATwo.yul and MLDSAThree.yul, by the batches of
// src/mldsa/geas/lib/MLDSAKCore.eas's %BallFast, whose comments say why: the draws 0 to 31, then 32 to TAU - 1, each from a window of 32
// bytes of the first block of SHAKE256(c~), which is a lane of the four states at KECCAK_A. The including file defines
// ballLane(k, j), the word k of the states read where that lane is the lane j of a word, and KECCAK_B, which is 0: the
// two values that c[j] can take are at 0 and at 128, where no state is (geas has them over a part of the states).
function SQ() -> v { v := W1() }                                     // the output of SHAKE256
function STREAM() -> v { v := add(SQ(), 64) }                        // its bytes 8 to 103, last first, after zeros
function J_SAVE() -> v { v := add(KECCAK4_RC(), 768) }               // the four states, while ballSlow runs

function ballLanes(w, m0, m1, m2, m3) -> x {
    x := or(or(and(m1, ballLane(add(mul(4, w), 2), 1)),
         or(and(m2, ballLane(add(mul(4, w), 3), 2)), and(m3, ballLane(add(mul(4, w), 4), 3)))), and(m0, ballLane(add(mul(4, w), 1), 0)))
}
function ballStream(m0, m1, m2, m3) -> x {
    mstore(SQ(), 0)
    mstore(add(SQ(), 32), 0)
    mstore(STREAM(), ballLanes(2, m0, m1, m2, m3))
    mstore(add(STREAM(), 32), ballLanes(1, m0, m1, m2, m3))
    x := ballLanes(0, m0, m1, m2, m3)
    mstore(add(STREAM(), 64), x)
}
// The bytes of the window that are above their bound: `bounds` has 255 - i in the byte of the draw of i.
function above(x, bounds, high) -> v { v := and(high, and(x, not(add(bounds, x)))) }
// The signs of the draws 8 m to 8 m + 7, the byte m of h, each to the top bit of a byte.
function signs(m, h) -> s { s := mul(shl(mul(64, sub(3, and(m, 3))), 0x8040201008040201), byte(sub(31, m), h)) }
// Where c[j] is, for the draw of the slot k of a window (x is the window with its bytes exclusive-or 3); where c[i] is, for the
// draw t.
function drawn(k, x) -> p { p := add(shl(3, byte(sub(31, k), x)), C_POLY()) }
function moved(t) -> p { p := add(C_POLY(), mul(8, xor(3, add(sub(256, TAU()), t)))) }
function STAIRS() -> v { v := 0x1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100 }
function LOW() -> v { v := sub(shl(mul(8, sub(TAU(), 32)), 1), 1) }      // the bytes of the draws of the second window
function BALL_LIMIT() -> v { v := sub(SQ_BYTES(), mul(sub(SQ_BYTES(), 104), div(SQ_BYTES(), 105))) } // what the batches may read

function sampleInBall() {
    let h, q
    {
        let x := ballStream(M64(), shl(64, M64()), shl(128, M64()), shl(192, M64()))
        h := and(M64(), ballLane(0, 0))
        q := add(STREAM(), 64)
        // the two values that c[j] can take, 8 bytes each: 1 at the address 0, Q - 1 at 128
        mstore(0, shl(192, 1))
        mstore(128, shl(192, sub(Q(), 1)))
        // while a byte is above its bound, the lowest one is: it is removed, and those above it come down
        for { } 1 { } {
            let over := above(x, sub(each8(sub(TAU(), 1)), STAIRS()), each8(128))
            if iszero(over) { break }
            over := shr(8, xor(sub(over, 1), over))
            q := sub(q, 1)
            let y := mload(q)
            x := xor(and(over, xor(x, y)), y)
        }
        x := xor(x, each8(3))
        let s := signs(0, h)
        s := or(signs(1, h), s)
        s := or(signs(2, h), s)
        s := or(signs(3, h), s)
        s := and(each8(128), s)
        // the draws: c[i] = c[j], then c[j] = 1 or Q - 1
        let v, at
        v := byte(0, s)  at := drawn(0, x)  mcopy(moved(0), at, 8)  mcopy(at, v, 8)
        v := byte(1, s)  at := drawn(1, x)  mcopy(moved(1), at, 8)  mcopy(at, v, 8)
        v := byte(2, s)  at := drawn(2, x)  mcopy(moved(2), at, 8)  mcopy(at, v, 8)
        v := byte(3, s)  at := drawn(3, x)  mcopy(moved(3), at, 8)  mcopy(at, v, 8)
        v := byte(4, s)  at := drawn(4, x)  mcopy(moved(4), at, 8)  mcopy(at, v, 8)
        v := byte(5, s)  at := drawn(5, x)  mcopy(moved(5), at, 8)  mcopy(at, v, 8)
        v := byte(6, s)  at := drawn(6, x)  mcopy(moved(6), at, 8)  mcopy(at, v, 8)
        v := byte(7, s)  at := drawn(7, x)  mcopy(moved(7), at, 8)  mcopy(at, v, 8)
        v := byte(8, s)  at := drawn(8, x)  mcopy(moved(8), at, 8)  mcopy(at, v, 8)
        v := byte(9, s)  at := drawn(9, x)  mcopy(moved(9), at, 8)  mcopy(at, v, 8)
        v := byte(10, s) at := drawn(10, x) mcopy(moved(10), at, 8) mcopy(at, v, 8)
        v := byte(11, s) at := drawn(11, x) mcopy(moved(11), at, 8) mcopy(at, v, 8)
        v := byte(12, s) at := drawn(12, x) mcopy(moved(12), at, 8) mcopy(at, v, 8)
        v := byte(13, s) at := drawn(13, x) mcopy(moved(13), at, 8) mcopy(at, v, 8)
        v := byte(14, s) at := drawn(14, x) mcopy(moved(14), at, 8) mcopy(at, v, 8)
        v := byte(15, s) at := drawn(15, x) mcopy(moved(15), at, 8) mcopy(at, v, 8)
        v := byte(16, s) at := drawn(16, x) mcopy(moved(16), at, 8) mcopy(at, v, 8)
        v := byte(17, s) at := drawn(17, x) mcopy(moved(17), at, 8) mcopy(at, v, 8)
        v := byte(18, s) at := drawn(18, x) mcopy(moved(18), at, 8) mcopy(at, v, 8)
        v := byte(19, s) at := drawn(19, x) mcopy(moved(19), at, 8) mcopy(at, v, 8)
        v := byte(20, s) at := drawn(20, x) mcopy(moved(20), at, 8) mcopy(at, v, 8)
        v := byte(21, s) at := drawn(21, x) mcopy(moved(21), at, 8) mcopy(at, v, 8)
        v := byte(22, s) at := drawn(22, x) mcopy(moved(22), at, 8) mcopy(at, v, 8)
        v := byte(23, s) at := drawn(23, x) mcopy(moved(23), at, 8) mcopy(at, v, 8)
        v := byte(24, s) at := drawn(24, x) mcopy(moved(24), at, 8) mcopy(at, v, 8)
        v := byte(25, s) at := drawn(25, x) mcopy(moved(25), at, 8) mcopy(at, v, 8)
        v := byte(26, s) at := drawn(26, x) mcopy(moved(26), at, 8) mcopy(at, v, 8)
        v := byte(27, s) at := drawn(27, x) mcopy(moved(27), at, 8) mcopy(at, v, 8)
        v := byte(28, s) at := drawn(28, x) mcopy(moved(28), at, 8) mcopy(at, v, 8)
        v := byte(29, s) at := drawn(29, x) mcopy(moved(29), at, 8) mcopy(at, v, 8)
        v := byte(30, s) at := drawn(30, x) mcopy(moved(30), at, 8) mcopy(at, v, 8)
        v := byte(31, s) at := drawn(31, x) mcopy(moved(31), at, 8) mcopy(at, v, 8)
    }
    {
        q := sub(q, 32)
        let x := mload(q)
        for { } 1 { } {
            let over := above(x, sub(and(LOW(), each8(sub(TAU(), 33))), and(LOW(), STAIRS())), and(LOW(), each8(128)))
            if iszero(over) { break }
            over := shr(8, xor(sub(over, 1), over))
            q := sub(q, 1)
            let y := mload(q)
            x := xor(and(over, xor(x, y)), y)
        }
        x := xor(x, each8(3))
        let s := signs(4, h)
        if gt(TAU(), 39) {
            s := or(signs(5, h), s)
            s := or(signs(6, h), s)
        }
        if gt(TAU(), 49) { s := or(signs(7, h), s) }
        s := and(each8(128), s)
        let v, at
        v := byte(0, s)  at := drawn(0, x)  mcopy(moved(32), at, 8) mcopy(at, v, 8)
        v := byte(1, s)  at := drawn(1, x)  mcopy(moved(33), at, 8) mcopy(at, v, 8)
        v := byte(2, s)  at := drawn(2, x)  mcopy(moved(34), at, 8) mcopy(at, v, 8)
        v := byte(3, s)  at := drawn(3, x)  mcopy(moved(35), at, 8) mcopy(at, v, 8)
        v := byte(4, s)  at := drawn(4, x)  mcopy(moved(36), at, 8) mcopy(at, v, 8)
        v := byte(5, s)  at := drawn(5, x)  mcopy(moved(37), at, 8) mcopy(at, v, 8)
        v := byte(6, s)  at := drawn(6, x)  mcopy(moved(38), at, 8) mcopy(at, v, 8)
        if gt(TAU(), 39) {
            v := byte(7, s)  at := drawn(7, x)  mcopy(moved(39), at, 8) mcopy(at, v, 8)
            v := byte(8, s)  at := drawn(8, x)  mcopy(moved(40), at, 8) mcopy(at, v, 8)
            v := byte(9, s)  at := drawn(9, x)  mcopy(moved(41), at, 8) mcopy(at, v, 8)
            v := byte(10, s) at := drawn(10, x) mcopy(moved(42), at, 8) mcopy(at, v, 8)
            v := byte(11, s) at := drawn(11, x) mcopy(moved(43), at, 8) mcopy(at, v, 8)
            v := byte(12, s) at := drawn(12, x) mcopy(moved(44), at, 8) mcopy(at, v, 8)
            v := byte(13, s) at := drawn(13, x) mcopy(moved(45), at, 8) mcopy(at, v, 8)
            v := byte(14, s) at := drawn(14, x) mcopy(moved(46), at, 8) mcopy(at, v, 8)
            v := byte(15, s) at := drawn(15, x) mcopy(moved(47), at, 8) mcopy(at, v, 8)
            v := byte(16, s) at := drawn(16, x) mcopy(moved(48), at, 8) mcopy(at, v, 8)
        }
        if gt(TAU(), 49) {
            v := byte(17, s) at := drawn(17, x) mcopy(moved(49), at, 8) mcopy(at, v, 8)
            v := byte(18, s) at := drawn(18, x) mcopy(moved(50), at, 8) mcopy(at, v, 8)
            v := byte(19, s) at := drawn(19, x) mcopy(moved(51), at, 8) mcopy(at, v, 8)
            v := byte(20, s) at := drawn(20, x) mcopy(moved(52), at, 8) mcopy(at, v, 8)
            v := byte(21, s) at := drawn(21, x) mcopy(moved(53), at, 8) mcopy(at, v, 8)
            v := byte(22, s) at := drawn(22, x) mcopy(moved(54), at, 8) mcopy(at, v, 8)
            v := byte(23, s) at := drawn(23, x) mcopy(moved(55), at, 8) mcopy(at, v, 8)
            v := byte(24, s) at := drawn(24, x) mcopy(moved(56), at, 8) mcopy(at, v, 8)
            v := byte(25, s) at := drawn(25, x) mcopy(moved(57), at, 8) mcopy(at, v, 8)
            v := byte(26, s) at := drawn(26, x) mcopy(moved(58), at, 8) mcopy(at, v, 8)
            v := byte(27, s) at := drawn(27, x) mcopy(moved(59), at, 8) mcopy(at, v, 8)
        }
    }
    // q says how many bytes of the block were read: past its end, or past the bytes that are there, c is made again
    if gt(add(STREAM(), sub(add(40, TAU()), BALL_LIMIT())), q) { ballSlow() }
}

// SampleInBall a byte at a time, as many blocks of SHAKE256(c~) as it takes: the four states are permuted together, and
// then put back. (For ML-DSA-44 it runs if 58 of 96 bytes are refused. geas permutes the state alone.)
function ballSlow() {
    mcopy(J_SAVE(), KECCAK_A(), 800)
    calldatacopy(C_POLY(), calldatasize(), PLACE())
    let h := and(M64(), ballLane(0, 0))
    let q := add(SQ(), 8)
    squeeze()
    for { let i := sub(256, TAU()) } lt(i, 256) { } {
        if eq(q, add(SQ(), SQ_BYTES())) {
            keccak4y()
            squeeze()
            q := SQ()
        }
        let j := byte(0, mload(q))
        q := add(1, q)
        if gt(j, i) { continue }
        let cj := add(C_POLY(), shl(3, xor(3, j)))
        mcopy(add(C_POLY(), shl(3, xor(3, i))), cj, 8)
        mcopy(cj, add(BALL(), shl(3, and(1, h))), 8)
        h := shr(1, h)
        i := add(i, 1)
    }
    mcopy(KECCAK_A(), J_SAVE(), 800)
}

// The 136 bytes of output, the lanes 0 to 16, to SQ.
function squeeze() {
    for { let i := 0 } lt(i, 17) { i := add(i, 1) } {
        mstore(add(SQ(), shl(3, i)), shl(192, turned(mload(add(ballLaneAt(), shl(5, i))))))
    }
}
