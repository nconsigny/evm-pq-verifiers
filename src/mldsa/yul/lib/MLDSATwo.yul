// SPDX-License-Identifier: MIT OR Apache-2.0
// The verification of ML-DSA-44 and ML-DSA-65 with junctions, in Yul: src/mldsa/geas/lib/MLDSAJTwo.eas's plan, whose header says it.
// Two waves of four permutations and one alone, for the nine: alone, mu; first the block of c~ (the lane 0) and the
// junctions I_2, I_4, I_6; then, the rows being known, the blocks 1, 3, 5 and 7, the three last from the states after the
// blocks 2, 4 and 6. The answer is 1 only if each junction is the state before it with its block, on its 25 lanes, and c~
// is the start of the last state. A program includes this file after its constants and src/mldsa/yul/lib/MLDSACore.yul.
if lt(calldatasize(), MESSAGE()) { answer(0) }
readHints()
// the word before ZS: the memory is used up to ZS, where readZ starts to write, and no further
mstore(BALL(), or(shl(192, 1), shl(128, sub(Q(), 1))))
{
    let bad := readZ(Z_POLY(0), 0)
    bad := readZ(Z_POLY(1), bad)
    bad := readZ(Z_POLY(2), bad)
    bad := readZ(Z_POLY(3), bad)
    if gt(L(), 4) { bad := readZ(Z_POLY(4), bad) }
    if and(Z_FLAGS(), bad) { answer(0) }
}

// mu, to where the blocks are read: its state is alone, at 88, in memory that nothing uses after
{
    function KECCAK_A() -> v { v := 88 }
    function KECCAK1_RC() -> v { v := ROW() }                        // 1,408 bytes
    function MSG() -> v { v := add(KECCAK1_RC(), 1408) }
    function permuteAlone() { keccak1y() }
    function a(i) -> p { p := add(KECCAK_A(), mul(32, i)) }          // the word i of the state
    //@include keccak/yul/lib/Keccak1y.yul
    //@include mldsa/yul/lib/MLDSAHash.yul

    datacopy(KECCAK1_RC(), dataoffset("Keccak1y"), 1408)
    hashMessage()
    keccak1y()
    // four lanes in a word, the first the highest: each word is read where its lane goes, and is zero beside it
    mstore(XL(), or(mload(a(3)), or(mload(add(a(2), 8)), or(mload(add(a(1), 16)), mload(add(a(0), 24))))))
    mstore(add(XL(), 32), or(mload(a(7)), or(mload(add(a(6), 8)), or(mload(add(a(5), 16)), mload(add(a(4), 24))))))
}

{
    function KECCAK_A() -> v { v := 0x380 }
    function KECCAK_B() -> v { v := 0 }
    function KECCAK4_RC() -> v { v := ROW() }                        // 768 bytes, copied there before each wave
    function a(i) -> p { p := add(KECCAK_A(), mul(32, i)) }          // the word i of the four states
    function ballLane(k, j) -> v { v := mload(add(a(k), mul(8, j))) }// SampleInBall's is the lane 0
    function ballLaneAt() -> p { p := KECCAK_A() }                   // turned() leaves it the low lane
    //@include keccak/yul/lib/Keccak4y.yul
    //@include mldsa/yul/lib/MLDSABall.yul

    // The row i of the junctions, the lane i of I_6, I_4 and I_2, 8 bytes each: where it is, and read where the three are the
    // lanes 2, 1 and 0 of a word.
    function row(i) -> p { p := add(J_AT(), mul(24, i)) }
    function given(i) -> w { w := calldataload(sub(row(i), 8)) }

    // The lane i of two or three blocks of X, each read where it is the lane 0, 1 or 2 of a word and masked (m0, m1, m2).
    function blocks35(i, m1, m2) -> g { g := or(and(m2, mload(add(add(XL(), 536), mul(8, i)))), and(m1, mload(add(add(XL(), 256), mul(8, i))))) }
    function blocks246(i, m0, m1, m2) -> g {
        g := or(and(m2, mload(add(add(XL(), 672), mul(8, i)))),
             or(and(m1, mload(add(add(XL(), 392), mul(8, i)))),
                and(m0, mload(add(add(XL(), 112), mul(8, i))))))
    }

    // The words of the second wave: the lanes 1, 2 and 3 with the blocks 3, 5 and 7, of which the last has two lanes of X,
    // then 0x1f, and 0x80 in its last byte; and in the lane 0 the block 1, the state before it being zero.
    function wave2(m1, m2, m3) {
        mstore(a(0), xor(mload(a(0)), or(and(m3, mload(add(XL(), 816))), blocks35(0, m1, m2))))
        mstore(a(1), xor(mload(a(1)), or(and(m3, mload(add(XL(), 824))), blocks35(1, m1, m2))))
        mstore(a(2), xor(or(shl(192, 0x1f), blocks35(2, m1, m2)), mload(a(2))))
        mstore(a(3), xor(blocks35(3, m1, m2), mload(a(3))))
        mstore(a(4), xor(blocks35(4, m1, m2), mload(a(4))))
        mstore(a(5), xor(blocks35(5, m1, m2), mload(a(5))))
        mstore(a(6), xor(blocks35(6, m1, m2), mload(a(6))))
        mstore(a(7), xor(blocks35(7, m1, m2), mload(a(7))))
        mstore(a(8), xor(blocks35(8, m1, m2), mload(a(8))))
        mstore(a(9), xor(blocks35(9, m1, m2), mload(a(9))))
        mstore(a(10), xor(blocks35(10, m1, m2), mload(a(10))))
        mstore(a(11), xor(blocks35(11, m1, m2), mload(a(11))))
        mstore(a(12), xor(blocks35(12, m1, m2), mload(a(12))))
        mstore(a(13), xor(blocks35(13, m1, m2), mload(a(13))))
        mstore(a(14), xor(blocks35(14, m1, m2), mload(a(14))))
        mstore(a(15), xor(blocks35(15, m1, m2), mload(a(15))))
        mstore(a(16), xor(or(shl(255, 1), blocks35(16, m1, m2)), mload(a(16))))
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
    }

    // What the junctions differ by from the states after the blocks 1, 3 and 5 with the blocks 2, 4 and 6: the lanes 0, 1 and 2
    // of each word, the lane 3 leaving at the end; and what c~ differs by from the start of the last state, the lane 3.
    function check(m0, m1, m2, m3) -> differ {
        differ := xor(mload(a(0)), xor(given(0), blocks246(0, m0, m1, m2)))
        differ := or(differ, xor(mload(a(1)), xor(given(1), blocks246(1, m0, m1, m2))))
        differ := or(differ, xor(mload(a(2)), xor(given(2), blocks246(2, m0, m1, m2))))
        differ := or(differ, xor(mload(a(3)), xor(given(3), blocks246(3, m0, m1, m2))))
        differ := or(differ, xor(mload(a(4)), xor(given(4), blocks246(4, m0, m1, m2))))
        differ := or(differ, xor(mload(a(5)), xor(given(5), blocks246(5, m0, m1, m2))))
        differ := or(differ, xor(mload(a(6)), xor(given(6), blocks246(6, m0, m1, m2))))
        differ := or(differ, xor(mload(a(7)), xor(given(7), blocks246(7, m0, m1, m2))))
        differ := or(differ, xor(mload(a(8)), xor(given(8), blocks246(8, m0, m1, m2))))
        differ := or(differ, xor(mload(a(9)), xor(given(9), blocks246(9, m0, m1, m2))))
        differ := or(differ, xor(mload(a(10)), xor(given(10), blocks246(10, m0, m1, m2))))
        differ := or(differ, xor(mload(a(11)), xor(given(11), blocks246(11, m0, m1, m2))))
        differ := or(differ, xor(mload(a(12)), xor(given(12), blocks246(12, m0, m1, m2))))
        differ := or(differ, xor(mload(a(13)), xor(given(13), blocks246(13, m0, m1, m2))))
        differ := or(differ, xor(mload(a(14)), xor(given(14), blocks246(14, m0, m1, m2))))
        differ := or(differ, xor(mload(a(15)), xor(given(15), blocks246(15, m0, m1, m2))))
        differ := or(differ, xor(mload(a(16)), xor(given(16), blocks246(16, m0, m1, m2))))
        differ := or(differ, xor(mload(a(17)), given(17)))
        differ := or(differ, xor(mload(a(18)), given(18)))
        differ := or(differ, xor(mload(a(19)), given(19)))
        differ := or(differ, xor(mload(a(20)), given(20)))
        differ := or(differ, xor(mload(a(21)), given(21)))
        differ := or(differ, xor(mload(a(22)), given(22)))
        differ := or(differ, xor(mload(a(23)), given(23)))
        differ := or(differ, xor(mload(a(24)), given(24)))
        differ := shl(64, differ)
        differ := or(differ, xor(mload(J_C()),
            or(and(m0, mload(sub(a(3), 24))), or(and(m1, mload(sub(a(2), 16))), or(and(m2, mload(sub(a(1), 8))), and(m3, mload(a(0))))))))
        if gt(CT(), 32) {
            differ := or(differ, shr(128, xor(mload(add(J_C(), 32)), or(and(m2, mload(sub(a(5), 8))), and(m3, mload(a(4)))))))
        }
    }

    // the first wave: the junctions in the lanes 1, 2 and 3, and in the lane 0, which is zero, the block of c~: c~, 0x1f, and
    // 0x80 in its last byte
    calldatacopy(a(0), row(0), 24)
    calldatacopy(a(1), row(1), 24)
    calldatacopy(a(2), row(2), 24)
    calldatacopy(a(3), row(3), 24)
    calldatacopy(a(4), row(4), 24)
    calldatacopy(a(5), row(5), 24)
    calldatacopy(a(6), row(6), 24)
    calldatacopy(a(7), row(7), 24)
    calldatacopy(a(8), row(8), 24)
    calldatacopy(a(9), row(9), 24)
    calldatacopy(a(10), row(10), 24)
    calldatacopy(a(11), row(11), 24)
    calldatacopy(a(12), row(12), 24)
    calldatacopy(a(13), row(13), 24)
    calldatacopy(a(14), row(14), 24)
    calldatacopy(a(15), row(15), 24)
    calldatacopy(a(16), row(16), 24)
    calldatacopy(a(17), row(17), 24)
    calldatacopy(a(18), row(18), 24)
    calldatacopy(a(19), row(19), 24)
    calldatacopy(a(20), row(20), 24)
    calldatacopy(a(21), row(21), 24)
    calldatacopy(a(22), row(22), 24)
    calldatacopy(a(23), row(23), 24)
    calldatacopy(a(24), row(24), 24)
    mcopy(add(a(0), 24), J_C(), 8)
    mcopy(add(a(1), 24), add(J_C(), 8), 8)
    mcopy(add(a(2), 24), add(J_C(), 16), 8)
    mcopy(add(a(3), 24), add(J_C(), 24), 8)
    if gt(CT(), 32) {
        mcopy(add(a(4), 24), add(J_C(), 32), 8)
        mcopy(add(a(5), 24), add(J_C(), 40), 8)
    }
    mstore8(add(a(shr(3, CT())), 31), 0x1f)
    mstore8(add(a(16), 24), 0x80)
    datacopy(KECCAK4_RC(), dataoffset("Keccak4y"), 768)
    keccak4y()

    sampleInBall()
    callKernels()

    // the second wave, and the comparisons
    lanesOfW1(E8(), E16(), E32())
    wave2(shl(64, M64()), shl(128, M64()), shl(192, M64()))
    datacopy(KECCAK4_RC(), dataoffset("Keccak4y"), 768)
    keccak4y()
    answer(iszero(check(M64(), shl(64, M64()), shl(128, M64()), shl(192, M64()))))
}
