// SPDX-License-Identifier: MIT OR Apache-2.0
// ML-DSA on an expanded public key, with kernels and with junctions, in Yul: what src/mldsa/44/yul/MLDSA44J2.yul, MLDSA65J2.yul and
// MLDSA87J2.yul share. With MLDSAHash.yul and MLDSABall.yul it is the equivalent of src/mldsa/geas/lib/MLDSAKCore.eas and
// MLDSAJCore.eas (with MLDSAJMessage.eas, MLDSAKernels2.eas and MLDSAKeyCalldata.eas), whose headers say what is computed
// and why the answer is ML-DSA.Verify's: the same reading of the key, of z and of the hints, the same SampleInBall, the
// same calls of the kernels, the same junctions. The programs differ by constant functions, defined beside this file:
//
//     K L TAU OMEGA CT W1ROW ZBITS      the set (FIPS 204): rows, columns, coefficients of c, hints, bytes of c~, bytes
//                                       of w1Encode for a row, bits of a field of z
//     FORWARD MATRIX                    the addresses of the two kernels
//     Z_... zfields zlast               the reading of z: MLDSA44Z.yul, MLDSA65Z.yul
//     SQ_BYTES                          136, the block of SHAKE256's output (a test of `ballSlow` has less)
//
// A program includes this file, then the plan of its set, MLDSATwo.yul (44, 65) or MLDSAThree.yul (87), which is the
// verification from its first statement to its last. How it is written, for solc:
//
//   - a function that is one expression, whose arguments are numbers or variables, is put in place by the optimizer
//     (its step `e`), and its addresses are then numbers: it costs nothing, and the repeated lines are its uses;
//   - a mask that is used many times is an argument of a function that is called: it stays on the stack, a byte of code
//     for each use. A literal costs the same gas and 9 to 33 bytes;
//   - what geas has on the stack and solc could not keep there, the constants of the rounds, is in memory;
//   - z is written where the memory that was used ends, by mstore(msize(), ..): `msize` is 2 gas, an address that is
//     counted 9. For that the memory is used up to ZS, and no further, when the first word of z is written (the
//     hints and BALL are what is before), and z is written in order, each word once. (geas counts the address.)
//
// Memory, up to the end of w1:
//
//     0        the permutation of a state alone (896 bytes); then what the four-way one works in (640)
//     0x380    KECCAK_A of the four states, 800 bytes
//     0x6a0    HM, a word of hints for each row; J_C; BALL, up to ZS
//     0x800    ZS: a place of 2,048 bytes for each polynomial of z, and for c, which is zero before SampleInBall
//     ROW      the row of the key that the kernel is given; before and after the calls of the kernels, the constants of
//              the rounds, what is hashed for mu (geas has it after w1), and the four states while ballSlow runs
//     XL       mu || w1Encode(w1'); its first 160 bytes, before that, the draws of SampleInBall

function Q() -> v { v := 8380417 }
function PLACE() -> v { v := 2048 }                                  // the bytes of a polynomial: 64 words of four lanes
function ZPOLY() -> v { v := mul(32, ZBITS()) }                      // the bytes of a polynomial of z in the signature

// The input: key || c~ || z || hints || junctions || message.
function SIG_AT() -> v { v := add(mul(1056, mul(K(), add(L(), 1))), 96) }
function Z_AT() -> v { v := add(SIG_AT(), CT()) }
function HINTS() -> v { v := add(Z_AT(), mul(L(), ZPOLY())) }
function ENDS() -> v { v := add(HINTS(), OMEGA()) }                  // where the hints of each row end, a byte each
function J_AT() -> v { v := add(ENDS(), K()) }
function MESSAGE() -> v { v := add(J_AT(), 600) }

function HM() -> v { v := 0x6a0 }
function J_C() -> v { v := 0x7a0 }                                   // two words: the lanes of c~
function BALL() -> v { v := 0x7e0 }                                  // the word before ZS: 1 and Q - 1, for ballSlow
function ZS() -> v { v := 0x800 }
function C_POLY() -> v { v := add(ZS(), mul(PLACE(), L())) }
function ROW() -> v { v := add(C_POLY(), PLACE()) }
function XL() -> v { v := add(ROW(), mul(1056, add(L(), 1))) }       // a lane is 8 bytes there, a number from its highest byte
function W1() -> v { v := add(XL(), 64) }

function M64() -> v { v := 0xffffffffffffffff }
function each64(x) -> v { v := mul(x, 0x1000000000000000100000000000000010000000000000001) }
function each8(x) -> v { v := mul(x, 0x101010101010101010101010101010101010101010101010101010101010101) }

// The bytes of each lane of 8 reversed, by turn8, then turn16, then turn32; e is E8(), E16() or E32(). Where many words are
// turned the three masks are arguments of the function, words of the stack: as literals, which cost no more gas, they
// would be 184 bytes of code for each word.
function E8() -> v { v := 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff }
function E16() -> v { v := 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff }
function E32() -> v { v := 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff }
function turn8(w, e) -> v { v := or(shl(8, and(e, w)), and(e, shr(8, w))) }
function turn16(w, e) -> v { v := or(shl(16, and(e, w)), and(e, shr(16, w))) }
function turn32(w, e) -> v { v := or(shl(32, and(e, w)), and(e, shr(32, w))) }
function turned(w) -> v {
    v := turn8(w, E8())
    v := turn16(v, E16())
    v := turn32(v, E32())
}

function answer(valid) {
    mstore(0, valid)
    if mload(0) { return(0, 32) }
    revert(0, 32)
}

// ---------------------------------------------------------------------------------------------------------------------
// The hints (FIPS 204, Algorithm 21): each row becomes a word at HM, its bit j the hint of the coefficient j. Refused: a
// row that ends above OMEGA or before it starts, positions that do not increase, a byte that is not zero after them.
// geas reads the positions at most 32 at a time and enters a ladder of 32 steps by a computed jump, which Yul has not:
// here a row of n positions takes the steps by 16, then those of the bits of n, 8, 4, 2 and 1.
function hint(k, w) -> bit { bit := shl(byte(k, w), 1) }

// The row whose positions are the bytes at p, and end where `lim` says: its hints, and where the next row starts.
function readRow(p, lim, before) -> ok, next, bits {
    ok := before
    next := add(HINTS(), lim)
    let n := sub(next, p)
    if or(gt(lim, OMEGA()), slt(n, 0)) { answer(0) }
    let b
    let w := calldataload(p)
    for { } gt(n, 15) { n := sub(n, 16) } {
        b := hint(0, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(1, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(2, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(3, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(4, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(5, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(6, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(7, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(8, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(9, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(10, w)  ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(11, w)  ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(12, w)  ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(13, w)  ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(14, w)  ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(15, w)  ok := and(ok, gt(b, bits))  bits := or(b, bits)
        p := add(p, 16)
        w := calldataload(p)
    }
    if and(8, n) {
        b := hint(0, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(1, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(2, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(3, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(4, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(5, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(6, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(7, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        w := shl(64, w)
    }
    if and(4, n) {
        b := hint(0, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(1, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(2, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(3, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        w := shl(32, w)
    }
    if and(2, n) {
        b := hint(0, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        b := hint(1, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
        w := shl(16, w)
    }
    if and(1, n) {
        b := hint(0, w)   ok := and(ok, gt(b, bits))  bits := or(b, bits)
    }
}

function readHints() {
    let ends := calldataload(ENDS())
    let ok, p, bits := readRow(HINTS(), byte(0, ends), 1)
    mstore(HM(), bits)
    ok, p, bits := readRow(p, byte(1, ends), ok)
    mstore(add(HM(), 32), bits)
    ok, p, bits := readRow(p, byte(2, ends), ok)
    mstore(add(HM(), 64), bits)
    ok, p, bits := readRow(p, byte(3, ends), ok)
    mstore(add(HM(), 96), bits)
    if gt(K(), 4) {
        ok, p, bits := readRow(p, byte(4, ends), ok)
        mstore(add(HM(), 128), bits)
        ok, p, bits := readRow(p, byte(5, ends), ok)
        mstore(add(HM(), 160), bits)
    }
    if gt(K(), 6) {
        ok, p, bits := readRow(p, byte(6, ends), ok)
        mstore(add(HM(), 192), bits)
        ok, p, bits := readRow(p, byte(7, ends), ok)
        mstore(add(HM(), 224), bits)
    }
    if iszero(ok) { answer(0) }
    // the bytes from p to the ends of the rows are zero: at most 32 of them at a time
    for { } lt(p, ENDS()) { p := add(p, 32) } {
        let n := sub(ENDS(), p)
        if shr(mul(gt(32, n), shl(3, sub(32, n))), calldataload(p)) { answer(0) }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// z (Algorithm 27, BitUnpack): a polynomial is 256 fields of ZBITS bits, read twelve at a time, a window. zfields makes
// of the bytes of a window, each pair exchanged, a word with three fields in each lane; Q + 2^(ZBITS - 1) - f is written
// for each field f, a coefficient of z plus Q; `bad` keeps a bit of Z_FLAGS for a field that is not in range.
function window(src, at) -> w {
    w := add(and(shl(8, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff), calldataload(add(src, add(at, 2)))),
             and(0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff, calldataload(add(src, at))))
}
function coefficients(f) -> z {
    z := sub(each64(add(Q(), shl(sub(ZBITS(), 1), 1))), and(each64(sub(shl(ZBITS(), 1), 1)), f))
}

// The polynomial whose bytes are after the Z_SRC bytes at src, to the 64 words that follow the memory used so far.
function readZ(src, before) -> bad {
    bad := before
    let end := add(src, mul(21, Z_WINDOW()))
    for { } 1 { } {
        let w := window(src, 0)
        w := zfields(w)
        mstore(msize(), coefficients(w))
        mstore(msize(), coefficients(shr(Z_S1(), w)))
        mstore(msize(), coefficients(shr(Z_S2(), w)))
        bad := or(bad, xor(sub(Z_CB(), w), add(Z_CA(), w)))
        w := window(src, Z_WINDOW())
        w := zfields(w)
        mstore(msize(), coefficients(w))
        mstore(msize(), coefficients(shr(Z_S1(), w)))
        mstore(msize(), coefficients(shr(Z_S2(), w)))
        bad := or(bad, xor(sub(Z_CB(), w), add(Z_CA(), w)))
        w := window(src, mul(2, Z_WINDOW()))
        w := zfields(w)
        mstore(msize(), coefficients(w))
        mstore(msize(), coefficients(shr(Z_S1(), w)))
        mstore(msize(), coefficients(shr(Z_S2(), w)))
        bad := or(bad, xor(sub(Z_CB(), w), add(Z_CA(), w)))
        w := window(src, mul(3, Z_WINDOW()))
        w := zfields(w)
        mstore(msize(), coefficients(w))
        mstore(msize(), coefficients(shr(Z_S1(), w)))
        mstore(msize(), coefficients(shr(Z_S2(), w)))
        bad := or(bad, xor(sub(Z_CB(), w), add(Z_CA(), w)))
        w := window(src, mul(4, Z_WINDOW()))
        w := zfields(w)
        mstore(msize(), coefficients(w))
        mstore(msize(), coefficients(shr(Z_S1(), w)))
        mstore(msize(), coefficients(shr(Z_S2(), w)))
        bad := or(bad, xor(sub(Z_CB(), w), add(Z_CA(), w)))
        w := window(src, mul(5, Z_WINDOW()))
        w := zfields(w)
        mstore(msize(), coefficients(w))
        mstore(msize(), coefficients(shr(Z_S1(), w)))
        mstore(msize(), coefficients(shr(Z_S2(), w)))
        bad := or(bad, xor(sub(Z_CB(), w), add(Z_CA(), w)))
        w := window(src, mul(6, Z_WINDOW()))
        w := zfields(w)
        mstore(msize(), coefficients(w))
        mstore(msize(), coefficients(shr(Z_S1(), w)))
        mstore(msize(), coefficients(shr(Z_S2(), w)))
        bad := or(bad, xor(sub(Z_CB(), w), add(Z_CA(), w)))
        src := add(mul(7, Z_WINDOW()), src)
        if eq(src, end) { break }
    }
    // the coefficients 252 to 255: one word
    let w := window(src, Z_TAIL())
    w := zlast(w)
    mstore(msize(), sub(each64(add(Q(), shl(sub(ZBITS(), 1), 1))), w))
    bad := or(bad, xor(sub(Z_CB_TAIL(), w), add(Z_CA_TAIL(), w)))
}
function Z_POLY(n) -> v { v := sub(add(Z_AT(), mul(ZPOLY(), n)), Z_SRC()) }
function place(n) -> v { v := add(ZS(), mul(PLACE(), n)) }

// ---------------------------------------------------------------------------------------------------------------------
// The kernels: the transform of the polynomial n, in its place (the last is c); and the row r, its hints and its part of
// the key being written after the transforms: its bytes of w1Encode. Each call is 1 if the kernel ran to its end.
function forward(n) -> ok {
    ok := and(eq(returndatasize(), PLACE()), staticcall(gas(), FORWARD(), place(n), PLACE(), place(n), PLACE()))
}
function matrix(r) -> ok {
    ok := and(eq(returndatasize(), W1ROW()),
              staticcall(gas(), MATRIX(), ZS(), mul(add(PLACE(), 1056), add(L(), 1)), add(W1(), mul(W1ROW(), r)), W1ROW()))
}
function rowOfA(r) -> v { v := add(32, mul(mul(1056, L()), r)) }
function rowOfT(r) -> v { v := mul(1056, add(mul(K(), L()), r)) }

function callKernels() {
    let ok := forward(0)
    ok := and(forward(1), ok)
    ok := and(forward(2), ok)
    ok := and(forward(3), ok)
    ok := and(forward(4), ok)
    if gt(L(), 4) { ok := and(forward(5), ok) }
    if gt(L(), 5) {
        ok := and(forward(6), ok)
        ok := and(forward(7), ok)
    }
    mstore(ROW(), mload(add(HM(), 0)))
    calldatacopy(add(ROW(), 32), rowOfA(0), sub(mul(1056, L()), 32))
    calldatacopy(add(ROW(), mul(1056, L())), rowOfT(0), 1056)
    ok := and(matrix(0), ok)
    mstore(ROW(), mload(add(HM(), 32)))
    calldatacopy(add(ROW(), 32), rowOfA(1), sub(mul(1056, L()), 32))
    calldatacopy(add(ROW(), mul(1056, L())), rowOfT(1), 1056)
    ok := and(matrix(1), ok)
    mstore(ROW(), mload(add(HM(), 64)))
    calldatacopy(add(ROW(), 32), rowOfA(2), sub(mul(1056, L()), 32))
    calldatacopy(add(ROW(), mul(1056, L())), rowOfT(2), 1056)
    ok := and(matrix(2), ok)
    mstore(ROW(), mload(add(HM(), 96)))
    calldatacopy(add(ROW(), 32), rowOfA(3), sub(mul(1056, L()), 32))
    calldatacopy(add(ROW(), mul(1056, L())), rowOfT(3), 1056)
    ok := and(matrix(3), ok)
    if gt(K(), 4) {
        mstore(ROW(), mload(add(HM(), 128)))
        calldatacopy(add(ROW(), 32), rowOfA(4), sub(mul(1056, L()), 32))
        calldatacopy(add(ROW(), mul(1056, L())), rowOfT(4), 1056)
        ok := and(matrix(4), ok)
        mstore(ROW(), mload(add(HM(), 160)))
        calldatacopy(add(ROW(), 32), rowOfA(5), sub(mul(1056, L()), 32))
        calldatacopy(add(ROW(), mul(1056, L())), rowOfT(5), 1056)
        ok := and(matrix(5), ok)
    }
    if gt(K(), 6) {
        mstore(ROW(), mload(add(HM(), 192)))
        calldatacopy(add(ROW(), 32), rowOfA(6), sub(mul(1056, L()), 32))
        calldatacopy(add(ROW(), mul(1056, L())), rowOfT(6), 1056)
        ok := and(matrix(6), ok)
        mstore(ROW(), mload(add(HM(), 224)))
        calldatacopy(add(ROW(), 32), rowOfA(7), sub(mul(1056, L()), 32))
        calldatacopy(add(ROW(), mul(1056, L())), rowOfT(7), 1056)
        ok := and(matrix(7), ok)
    }
    if iszero(ok) { revert(0, 0) }                                   // a kernel is not there, or had too little gas
}

// w1Encode(w1') turned into its lanes, where it is.
function lanesOfW1(e8, e16, e32) {
    let w
    w := mload(add(W1(), 0))    w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 0), w)
    w := mload(add(W1(), 32))   w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 32), w)
    w := mload(add(W1(), 64))   w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 64), w)
    w := mload(add(W1(), 96))   w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 96), w)
    w := mload(add(W1(), 128))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 128), w)
    w := mload(add(W1(), 160))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 160), w)
    w := mload(add(W1(), 192))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 192), w)
    w := mload(add(W1(), 224))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 224), w)
    w := mload(add(W1(), 256))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 256), w)
    w := mload(add(W1(), 288))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 288), w)
    w := mload(add(W1(), 320))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 320), w)
    w := mload(add(W1(), 352))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 352), w)
    w := mload(add(W1(), 384))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 384), w)
    w := mload(add(W1(), 416))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 416), w)
    w := mload(add(W1(), 448))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 448), w)
    w := mload(add(W1(), 480))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 480), w)
    w := mload(add(W1(), 512))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 512), w)
    w := mload(add(W1(), 544))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 544), w)
    w := mload(add(W1(), 576))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 576), w)
    w := mload(add(W1(), 608))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 608), w)
    w := mload(add(W1(), 640))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 640), w)
    w := mload(add(W1(), 672))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 672), w)
    w := mload(add(W1(), 704))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 704), w)
    w := mload(add(W1(), 736))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 736), w)
    if gt(mul(K(), W1ROW()), 768) {
        w := mload(add(W1(), 768))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 768), w)
        w := mload(add(W1(), 800))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 800), w)
        w := mload(add(W1(), 832))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 832), w)
        w := mload(add(W1(), 864))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 864), w)
        w := mload(add(W1(), 896))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 896), w)
        w := mload(add(W1(), 928))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 928), w)
        w := mload(add(W1(), 960))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 960), w)
        w := mload(add(W1(), 992))  w := turn8(w, e8)  w := turn16(w, e16)  w := turn32(w, e32)  mstore(add(W1(), 992), w)
    }
}
