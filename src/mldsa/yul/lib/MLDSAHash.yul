// SPDX-License-Identifier: MIT OR Apache-2.0
// mu = SHAKE256(tr || M', 64 bytes) up to its last permutation, for src/mldsa/yul/lib/MLDSATwo.yul and MLDSAThree.yul: they define
// KECCAK_A, the state, a lane alone in the low 8 bytes of each word; permuteAlone, which permutes it; and MSG, where M' is
// written. tr is the last 64 bytes of the key, read there; M' is the two zero bytes of an empty context, then the message,
// the end of the input; then the padding. The state, and the memory after the message, are zero before: the first block
// is written, and those after it are added. The lanes of c~ are written to J_C, with the masks that are at hand.
function hashMessage() {
    let size := sub(calldatasize(), MESSAGE())
    calldatacopy(add(MSG(), 66), MESSAGE(), size)
    size := add(66, size)
    mstore8(add(MSG(), size), 0x1f)
    let end := add(add(MSG(), 104), mul(div(size, 136), 136))           // the last 32 bytes of the last block
    mstore(end, or(0x80, mload(end)))
    firstBlock(E8(), E16(), E32(), M64())
    for { let p := add(MSG(), 136) } lt(p, end) { p := add(136, p) } {
        permuteAlone()
        absorb(p)
    }
}

function firstBlock(e8, e16, e32, m) {
    let w := calldataload(SIG_AT())
    w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)
    mstore(J_C(), w)
    if gt(CT(), 32) {
        w := calldataload(add(SIG_AT(), 32))
        w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)
        mstore(add(J_C(), 32), w)
    }
    w := calldataload(sub(SIG_AT(), 64))
    w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)
    mstore(a(0), shr(192, w))
    mstore(a(1), and(m, shr(128, w)))
    mstore(a(2), and(m, shr(64, w)))
    mstore(a(3), and(m, w))
    w := calldataload(sub(SIG_AT(), 32))
    w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)
    mstore(a(4), shr(192, w))
    mstore(a(5), and(m, shr(128, w)))
    mstore(a(6), and(m, shr(64, w)))
    mstore(a(7), and(m, w))
    w := mload(add(MSG(), 64))
    w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)
    mstore(a(8), shr(192, w))
    mstore(a(9), and(m, shr(128, w)))
    mstore(a(10), and(m, shr(64, w)))
    mstore(a(11), and(m, w))
    w := mload(add(MSG(), 96))
    w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)
    mstore(a(12), shr(192, w))
    mstore(a(13), and(m, shr(128, w)))
    mstore(a(14), and(m, shr(64, w)))
    mstore(a(15), and(m, w))
    w := mload(add(MSG(), 104))
    w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)
    mstore(a(16), and(m, w))
}

function absorb(p) {
    for { let i := 0 } lt(i, 128) { i := add(i, 32) } {
        let w := turned(mload(add(p, i)))
        let at := add(KECCAK_A(), shl(2, i))
        mstore(at, xor(mload(at), shr(192, w)))
        at := add(32, at)
        mstore(at, xor(mload(at), and(M64(), shr(128, w))))
        at := add(32, at)
        mstore(at, xor(mload(at), and(M64(), shr(64, w))))
        at := add(32, at)
        mstore(at, xor(mload(at), and(w, M64())))
    }
    mstore(a(16), xor(mload(a(16)), and(M64(), turned(mload(add(p, 104))))))
}
