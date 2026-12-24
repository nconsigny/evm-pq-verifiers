// SPDX-License-Identifier: MIT OR Apache-2.0
// The verification of ML-DSA-87 with junctions, in Yul: src/mldsa/geas/lib/MLDSAJThree.eas's plan, whose header says it. Three waves of
// four permutations, for the eleven: the last block of tr || M' (the lane 0), the junctions I_2 and I_5, and the block of c~
// (the lane 3); then, the rows being known, the blocks 1, 3 and 6 and the junction I_8; then the blocks 4, 7 and 9 (the lane 0
// is read no more). The answer is 1 only if each junction is the state before it with its block, on its 25 lanes, and c~ is
// the start of the last state. A program includes this file after its constants and src/mldsa/yul/lib/MLDSACore.yul.
function KECCAK_A() -> v { v := 0x380 }
function KECCAK_B() -> v { v := 0 }
function KECCAK4_RC() -> v { v := ROW() }                            // 768 bytes, copied there before the waves
function MSG() -> v { v := add(KECCAK4_RC(), 768) }
function a(i) -> p { p := add(KECCAK_A(), mul(32, i)) }              // the word i of the four states
function permuteAlone() { keccak4y() }                               // the lane 0; the others are zero, or of no use
function ballLane(k, j) -> v { v := mload(sub(a(k), sub(24, mul(8, j)))) }  // SampleInBall's is the lane 3
function ballLaneAt() -> p { p := sub(KECCAK_A(), 24) }
//@include keccak/yul/lib/Keccak4y.yul
//@include mldsa/yul/lib/MLDSAHash.yul
//@include mldsa/yul/lib/MLDSABall.yul

// The row i of the junctions, the lane i of I_8, I_5 and I_2, 8 bytes each: where it is, and read where the three are the
// lanes 2, 1 and 0 of a word.
function row(i) -> p { p := add(J_AT(), mul(24, i)) }
function given(i) -> w { w := calldataload(sub(row(i), 8)) }

// The lane i of two blocks of X, each read where it is the lane 1 or 2 of a word and masked (m1, m2).
function blocks36(i, m1, m2) -> g { g := or(and(m1, mload(add(add(XL(), 256), mul(8, i)))), and(m2, mload(add(add(XL(), 672), mul(8, i))))) }
function blocks47(i, m1, m2) -> g { g := or(and(m1, mload(add(add(XL(), 392), mul(8, i)))), and(m2, mload(add(add(XL(), 808), mul(8, i))))) }
function blocks58(i, m1, m2) -> g { g := or(and(m1, mload(add(add(XL(), 528), mul(8, i)))), and(m2, mload(add(add(XL(), 944), mul(8, i))))) }

// mu, the first 64 bytes of the state of the lane 0, to XL.
function storeMu(m0, m1, m2, m3) {
    mstore(XL(), or(and(m0, mload(a(3))), or(and(m1, mload(add(a(2), 8))), or(and(m2, mload(add(a(1), 16))), and(m3, mload(add(a(0), 24)))))))
    mstore(add(XL(), 32), or(and(m0, mload(a(7))), or(and(m1, mload(add(a(6), 8))), or(and(m2, mload(add(a(5), 16))), and(m3, mload(add(a(4), 24)))))))
}

// The words of the second wave: the lanes 1 and 2 with the blocks 3 and 6; in the lane 0 the block 1, the state before it being
// zero; in the lane 3 the junction I_8.
function wave2(m1, m2) {
    mstore(a(0), xor(blocks36(0, m1, m2), mload(a(0))))
    mstore(a(1), xor(blocks36(1, m1, m2), mload(a(1))))
    mstore(a(2), xor(blocks36(2, m1, m2), mload(a(2))))
    mstore(a(3), xor(blocks36(3, m1, m2), mload(a(3))))
    mstore(a(4), xor(blocks36(4, m1, m2), mload(a(4))))
    mstore(a(5), xor(blocks36(5, m1, m2), mload(a(5))))
    mstore(a(6), xor(blocks36(6, m1, m2), mload(a(6))))
    mstore(a(7), xor(blocks36(7, m1, m2), mload(a(7))))
    mstore(a(8), xor(blocks36(8, m1, m2), mload(a(8))))
    mstore(a(9), xor(blocks36(9, m1, m2), mload(a(9))))
    mstore(a(10), xor(blocks36(10, m1, m2), mload(a(10))))
    mstore(a(11), xor(blocks36(11, m1, m2), mload(a(11))))
    mstore(a(12), xor(blocks36(12, m1, m2), mload(a(12))))
    mstore(a(13), xor(blocks36(13, m1, m2), mload(a(13))))
    mstore(a(14), xor(blocks36(14, m1, m2), mload(a(14))))
    mstore(a(15), xor(blocks36(15, m1, m2), mload(a(15))))
    mstore(a(16), xor(blocks36(16, m1, m2), mload(a(16))))
    mcopy(add(a(0), 24), add(XL(), 0), 8)
    mcopy(add(a(1), 24), add(XL(), 8), 8)
    mcopy(add(a(2), 24), add(XL(), 16), 8)
    mcopy(add(a(3), 24), add(XL(), 24), 8)
    mcopy(add(a(4), 24), add(XL(), 32), 8)
    mcopy(add(a(5), 24), add(XL(), 40), 8)
    mcopy(add(a(6), 24), add(XL(), 48), 8)
    mcopy(add(a(7), 24), add(XL(), 56), 8)
    mcopy(add(a(8), 24), add(XL(), 64), 8)
    mcopy(add(a(9), 24), add(XL(), 72), 8)
    mcopy(add(a(10), 24), add(XL(), 80), 8)
    mcopy(add(a(11), 24), add(XL(), 88), 8)
    mcopy(add(a(12), 24), add(XL(), 96), 8)
    mcopy(add(a(13), 24), add(XL(), 104), 8)
    mcopy(add(a(14), 24), add(XL(), 112), 8)
    mcopy(add(a(15), 24), add(XL(), 120), 8)
    mcopy(add(a(16), 24), add(XL(), 128), 8)
    // where no block has a lane, the lane 0 is zero: the bytes past the end of the input are
    calldatacopy(add(a(17), 24), calldatasize(), 8)
    calldatacopy(add(a(18), 24), calldatasize(), 8)
    calldatacopy(add(a(19), 24), calldatasize(), 8)
    calldatacopy(add(a(20), 24), calldatasize(), 8)
    calldatacopy(add(a(21), 24), calldatasize(), 8)
    calldatacopy(add(a(22), 24), calldatasize(), 8)
    calldatacopy(add(a(23), 24), calldatasize(), 8)
    calldatacopy(add(a(24), 24), calldatasize(), 8)
    calldatacopy(a(0), row(0), 8)
    calldatacopy(a(1), row(1), 8)
    calldatacopy(a(2), row(2), 8)
    calldatacopy(a(3), row(3), 8)
    calldatacopy(a(4), row(4), 8)
    calldatacopy(a(5), row(5), 8)
    calldatacopy(a(6), row(6), 8)
    calldatacopy(a(7), row(7), 8)
    calldatacopy(a(8), row(8), 8)
    calldatacopy(a(9), row(9), 8)
    calldatacopy(a(10), row(10), 8)
    calldatacopy(a(11), row(11), 8)
    calldatacopy(a(12), row(12), 8)
    calldatacopy(a(13), row(13), 8)
    calldatacopy(a(14), row(14), 8)
    calldatacopy(a(15), row(15), 8)
    calldatacopy(a(16), row(16), 8)
    calldatacopy(a(17), row(17), 8)
    calldatacopy(a(18), row(18), 8)
    calldatacopy(a(19), row(19), 8)
    calldatacopy(a(20), row(20), 8)
    calldatacopy(a(21), row(21), 8)
    calldatacopy(a(22), row(22), 8)
    calldatacopy(a(23), row(23), 8)
    calldatacopy(a(24), row(24), 8)
}

// What I_2 differs by from the state after the block 1 with the block 2: the lane 0 of each word, the others leaving at the end.
function check2() -> differ {
    differ := xor(mload(a(0)), xor(given(0), mload(add(XL(), 112))))
    differ := or(differ, xor(mload(a(1)), xor(given(1), mload(add(XL(), 120)))))
    differ := or(differ, xor(mload(a(2)), xor(given(2), mload(add(XL(), 128)))))
    differ := or(differ, xor(mload(a(3)), xor(given(3), mload(add(XL(), 136)))))
    differ := or(differ, xor(mload(a(4)), xor(given(4), mload(add(XL(), 144)))))
    differ := or(differ, xor(mload(a(5)), xor(given(5), mload(add(XL(), 152)))))
    differ := or(differ, xor(mload(a(6)), xor(given(6), mload(add(XL(), 160)))))
    differ := or(differ, xor(mload(a(7)), xor(given(7), mload(add(XL(), 168)))))
    differ := or(differ, xor(mload(a(8)), xor(given(8), mload(add(XL(), 176)))))
    differ := or(differ, xor(mload(a(9)), xor(given(9), mload(add(XL(), 184)))))
    differ := or(differ, xor(mload(a(10)), xor(given(10), mload(add(XL(), 192)))))
    differ := or(differ, xor(mload(a(11)), xor(given(11), mload(add(XL(), 200)))))
    differ := or(differ, xor(mload(a(12)), xor(given(12), mload(add(XL(), 208)))))
    differ := or(differ, xor(mload(a(13)), xor(given(13), mload(add(XL(), 216)))))
    differ := or(differ, xor(mload(a(14)), xor(given(14), mload(add(XL(), 224)))))
    differ := or(differ, xor(mload(a(15)), xor(given(15), mload(add(XL(), 232)))))
    differ := or(differ, xor(mload(a(16)), xor(given(16), mload(add(XL(), 240)))))
    differ := or(differ, xor(mload(a(17)), given(17)))
    differ := or(differ, xor(mload(a(18)), given(18)))
    differ := or(differ, xor(mload(a(19)), given(19)))
    differ := or(differ, xor(mload(a(20)), given(20)))
    differ := or(differ, xor(mload(a(21)), given(21)))
    differ := or(differ, xor(mload(a(22)), given(22)))
    differ := or(differ, xor(mload(a(23)), given(23)))
    differ := or(differ, xor(mload(a(24)), given(24)))
    differ := shl(192, differ)
}

// The words of the third wave: the lanes 1, 2 and 3 with the blocks 4, 7 and 9, which is the padding alone.
function wave3(m1, m2) {
    mstore(a(0), xor(or(shl(192, 0x1f), blocks47(0, m1, m2)), mload(a(0))))
    mstore(a(1), xor(blocks47(1, m1, m2), mload(a(1))))
    mstore(a(2), xor(blocks47(2, m1, m2), mload(a(2))))
    mstore(a(3), xor(blocks47(3, m1, m2), mload(a(3))))
    mstore(a(4), xor(blocks47(4, m1, m2), mload(a(4))))
    mstore(a(5), xor(blocks47(5, m1, m2), mload(a(5))))
    mstore(a(6), xor(blocks47(6, m1, m2), mload(a(6))))
    mstore(a(7), xor(blocks47(7, m1, m2), mload(a(7))))
    mstore(a(8), xor(blocks47(8, m1, m2), mload(a(8))))
    mstore(a(9), xor(blocks47(9, m1, m2), mload(a(9))))
    mstore(a(10), xor(blocks47(10, m1, m2), mload(a(10))))
    mstore(a(11), xor(blocks47(11, m1, m2), mload(a(11))))
    mstore(a(12), xor(blocks47(12, m1, m2), mload(a(12))))
    mstore(a(13), xor(blocks47(13, m1, m2), mload(a(13))))
    mstore(a(14), xor(blocks47(14, m1, m2), mload(a(14))))
    mstore(a(15), xor(blocks47(15, m1, m2), mload(a(15))))
    mstore(a(16), xor(mload(a(16)), or(shl(255, 1), blocks47(16, m1, m2))))
}

// What I_5 and I_8 differ by from the states after the blocks 4 and 7 with the blocks 5 and 8, the lanes 1 and 2 of each word;
// and what c~ differs by from the start of the last state, the lane 3.
function check58(m0, m1, m2, m3) -> differ {
    differ := xor(mload(a(0)), xor(given(0), blocks58(0, m1, m2)))
    differ := or(differ, xor(mload(a(1)), xor(given(1), blocks58(1, m1, m2))))
    differ := or(differ, xor(mload(a(2)), xor(given(2), blocks58(2, m1, m2))))
    differ := or(differ, xor(mload(a(3)), xor(given(3), blocks58(3, m1, m2))))
    differ := or(differ, xor(mload(a(4)), xor(given(4), blocks58(4, m1, m2))))
    differ := or(differ, xor(mload(a(5)), xor(given(5), blocks58(5, m1, m2))))
    differ := or(differ, xor(mload(a(6)), xor(given(6), blocks58(6, m1, m2))))
    differ := or(differ, xor(mload(a(7)), xor(given(7), blocks58(7, m1, m2))))
    differ := or(differ, xor(mload(a(8)), xor(given(8), blocks58(8, m1, m2))))
    differ := or(differ, xor(mload(a(9)), xor(given(9), blocks58(9, m1, m2))))
    differ := or(differ, xor(mload(a(10)), xor(given(10), blocks58(10, m1, m2))))
    differ := or(differ, xor(mload(a(11)), xor(given(11), blocks58(11, m1, m2))))
    differ := or(differ, xor(mload(a(12)), xor(given(12), blocks58(12, m1, m2))))
    differ := or(differ, xor(mload(a(13)), xor(given(13), blocks58(13, m1, m2))))
    differ := or(differ, xor(mload(a(14)), xor(given(14), blocks58(14, m1, m2))))
    differ := or(differ, xor(mload(a(15)), xor(given(15), blocks58(15, m1, m2))))
    differ := or(differ, xor(mload(a(16)), xor(given(16), blocks58(16, m1, m2))))
    differ := or(differ, xor(mload(a(17)), given(17)))
    differ := or(differ, xor(mload(a(18)), given(18)))
    differ := or(differ, xor(mload(a(19)), given(19)))
    differ := or(differ, xor(mload(a(20)), given(20)))
    differ := or(differ, xor(mload(a(21)), given(21)))
    differ := or(differ, xor(mload(a(22)), given(22)))
    differ := or(differ, xor(mload(a(23)), given(23)))
    differ := or(differ, xor(mload(a(24)), given(24)))
    differ := and(or(m1, m2), differ)
    differ := or(differ, xor(mload(J_C()),
        or(and(m0, mload(sub(a(3), 24))), or(and(m1, mload(sub(a(2), 16))), or(and(m2, mload(sub(a(1), 8))), and(m3, mload(a(0))))))))
    differ := or(differ, xor(mload(add(J_C(), 32)),
        or(and(m0, mload(sub(a(7), 24))), or(and(m1, mload(sub(a(6), 16))), or(and(m2, mload(sub(a(5), 8))), and(m3, mload(a(4))))))))
}

if lt(calldatasize(), MESSAGE()) { answer(0) }
readHints()
// the word before ZS: the memory is used up to ZS, where readZ starts to write, and no further
mstore(BALL(), or(shl(192, 1), shl(128, sub(Q(), 1))))
{
    let bad := readZ(Z_POLY(0), 0)
    bad := readZ(Z_POLY(1), bad)
    bad := readZ(Z_POLY(2), bad)
    bad := readZ(Z_POLY(3), bad)
    bad := readZ(Z_POLY(4), bad)
    bad := readZ(Z_POLY(5), bad)
    bad := readZ(Z_POLY(6), bad)
    if and(Z_FLAGS(), bad) { answer(0) }
}

// the first wave: tr || M' in the lane 0, up to its last permutation, and the three others zero; the junctions I_2 and I_5; and
// in the lane 3 the block of c~: c~, 0x1f, and 0x80 in its last byte
datacopy(KECCAK4_RC(), dataoffset("Keccak4y"), 768)
hashMessage()
if gt(sub(calldatasize(), MESSAGE()), 69) {                          // more than one block: the lanes 1 to 3 are not zero
    for { let i := 0 } lt(i, 800) { i := add(32, i) } {
        let p := add(KECCAK_A(), i)
        mstore(p, and(M64(), mload(p)))
    }
}
calldatacopy(add(a(0), 8), add(row(0), 8), 16)
calldatacopy(add(a(1), 8), add(row(1), 8), 16)
calldatacopy(add(a(2), 8), add(row(2), 8), 16)
calldatacopy(add(a(3), 8), add(row(3), 8), 16)
calldatacopy(add(a(4), 8), add(row(4), 8), 16)
calldatacopy(add(a(5), 8), add(row(5), 8), 16)
calldatacopy(add(a(6), 8), add(row(6), 8), 16)
calldatacopy(add(a(7), 8), add(row(7), 8), 16)
calldatacopy(add(a(8), 8), add(row(8), 8), 16)
calldatacopy(add(a(9), 8), add(row(9), 8), 16)
calldatacopy(add(a(10), 8), add(row(10), 8), 16)
calldatacopy(add(a(11), 8), add(row(11), 8), 16)
calldatacopy(add(a(12), 8), add(row(12), 8), 16)
calldatacopy(add(a(13), 8), add(row(13), 8), 16)
calldatacopy(add(a(14), 8), add(row(14), 8), 16)
calldatacopy(add(a(15), 8), add(row(15), 8), 16)
calldatacopy(add(a(16), 8), add(row(16), 8), 16)
calldatacopy(add(a(17), 8), add(row(17), 8), 16)
calldatacopy(add(a(18), 8), add(row(18), 8), 16)
calldatacopy(add(a(19), 8), add(row(19), 8), 16)
calldatacopy(add(a(20), 8), add(row(20), 8), 16)
calldatacopy(add(a(21), 8), add(row(21), 8), 16)
calldatacopy(add(a(22), 8), add(row(22), 8), 16)
calldatacopy(add(a(23), 8), add(row(23), 8), 16)
calldatacopy(add(a(24), 8), add(row(24), 8), 16)
mcopy(a(0), add(J_C(), 0), 8)
mcopy(a(1), add(J_C(), 8), 8)
mcopy(a(2), add(J_C(), 16), 8)
mcopy(a(3), add(J_C(), 24), 8)
mcopy(a(4), add(J_C(), 32), 8)
mcopy(a(5), add(J_C(), 40), 8)
mcopy(a(6), add(J_C(), 48), 8)
mcopy(a(7), add(J_C(), 56), 8)
mstore8(add(a(8), 7), 0x1f)
mstore8(a(16), 0x80)
keccak4y()
storeMu(M64(), shl(64, M64()), shl(128, M64()), shl(192, M64()))

sampleInBall()
callKernels()

// the second and the third waves, and the comparisons
lanesOfW1(E8(), E16(), E32())
wave2(shl(64, M64()), shl(128, M64()))
datacopy(KECCAK4_RC(), dataoffset("Keccak4y"), 768)
keccak4y()
{
    let differ := check2()
    wave3(shl(64, M64()), shl(128, M64()))
    keccak4y()
    answer(iszero(or(check58(M64(), shl(64, M64()), shl(128, M64()), shl(192, M64())), differ)))
}
