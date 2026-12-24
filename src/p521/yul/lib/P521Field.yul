// SPDX-License-Identifier: MIT OR Apache-2.0
// NIST P-521 in Yul: the field of p = 2^521 - 1 and the points of y^2 = x^3 - 3 x + b. The equivalent of
// src/p521/geas/lib/P521Field.eas, whose header gives the arithmetic and the reasons, and whose notices hold here. Included in
// the code of a runtime object, it defines the places of memory (constant functions), and the routines
//
//     p521Double, p521AddMixed, p521AddFull, p521IsZero, p521Multiply (and p521DoubleUnlessInf)
//
// functions without arguments, which work on those places of memory as the geas routines do: the same elements in
// and out, and the same limbs. The table of G is src/p521/yul/lib/P521Table.data.yul, which a program includes in its object.
//
// An element is five limbs of 105 bits, a word of memory each, the low limb first; 2^525 is 16 modulo p, so column k
// of a product is the sum of the a[i] b[j] with i + j = k plus 16 times that of those with i + j = k + 5; the columns
// are carried from 0 up, each keeping 105 bits (the last 101), the carry out of the last going to limb 0, whose carry
// goes to limb 1. A difference a - b is a + 2^k p - b, 2^k p written in limbs (M << k four times and M4 << k) that are
// above those of b. The point (X, Y, Z) is in Jacobian coordinates at RX, RY, RZ; the point at infinity is the word
// at INF.
//
// What is the same: every product, square, sum and difference of the geas, with the same operands, so that every
// element that a routine leaves at RX, RY, RZ, RES (and RZF), and the word of IsZero, are those of the geas, limb for
// limb (units/test_yul_p521_field.py checks it on the inputs of units/test_p521_field.py).
//
// The arrangement is the geas's (src/p521/geas/lib/P521Field.eas, which tools/p521_gen.py writes, and which took it from an
// earlier version of this file): the elements that go from one product to the next in variables (on the stack) and
// not through memory are, in the doubling, Y^2 (s), Z^2 (w) and 3 (X - Z^2)(X + Z^2) (t), and the limbs of Z between
// two products; in the addition, Z^3 (e), S2 (s), U2 (u), R and H from where they are computed to the end, H^2 (t)
// and H^3 (f). AddFull writes U1 and S1 in the places of X and Y, which AddCore reads; AddMixed copies Z to RZF. On
// the same x, AddCore writes R to RD for AddSameX, which brings ZF to RZ before it doubles (U1, S1, ZF is the point).
//
// What differs, and why:
// - The geas keeps X Y^2 on the stack until X' and Y' read it; this file writes it to T2 and reads it back. In
//   variables, solc's code of the doubling takes 45 gas more, at its best settings (tried on 2026-12-23).
// - The order of the terms in each column, and of the loads, is the one for which solc's code is the cheapest, found
//   by trying arrangements; it changes no value: the sums are of words, without
//   overflow, as in the geas.
// - AddMixed and AddFull call AddCore where the geas jumps to it (Yul has no jump that does not come back), and
//   AddSameX doubles through p521DoubleUnlessInf (below).
//
// Memory: the elements, 160 bytes each, as in the geas.
function M() -> m { m := 0x1ffffffffffffffffffffffffff }     // a limb: 2^105 - 1
function M4() -> m { m := 0x1fffffffffffffffffffffffff }     // the last limb of a carried element: 2^101 - 1
function INF() -> a { a := 0x20 }                            // 1 if the point is the point at infinity
function RX() -> a { a := 0xc40 }                            // the point: X, Y, Z
function RY() -> a { a := 0xce0 }
function RZ() -> a { a := 0xd80 }
function RU1() -> a { a := 0xe20 }                           // in an addition: X and Y of the point brought to the
function RS1() -> a { a := 0xec0 }                           // other's z, and the factor of the new Z; for a point
function RZF() -> a { a := 0xf60 }                           // with z = 1 these are X, Y and Z
function RX2() -> a { a := 0x1000 }                          // the other point of an addition: x, y, and for
function RY2() -> a { a := 0x10a0 }                          // AddFull z, z^2, z^3
function RZ2() -> a { a := 0x1140 }
function RZZ2() -> a { a := 0x11e0 }
function RZZZ2() -> a { a := 0x1280 }
function T0() -> a { a := 0x1320 }                           // what a routine computes on the way
function T1() -> a { a := 0x13c0 }
function T2() -> a { a := 0x1460 }
function T3() -> a { a := 0x1500 }
function T4() -> a { a := 0x15a0 }
function T5() -> a { a := 0x1640 }
function T6() -> a { a := 0x16e0 }
function RD() -> a { a := 0x1780 }                           // a difference, not carried: what IsZero tests
function RR() -> a { a := 0x1820 }
function OPA() -> a { a := 0x18c0 }                          // Multiply: RES = OPA OPB
function OPB() -> a { a := 0x1960 }
function RES() -> a { a := 0x1a00 }
function P521_END() -> a { a := 0x1aa0 }                     // the first byte after these

// The point becomes its double; it is not the point at infinity. With X, Y, Z carried:
//
//     T3 = 3 (X - Z^2) (X + Z^2)    X' = T3^2 - 8 X Y^2    Y' = T3 (4 X Y^2 - X') - 8 Y^4    Z' = 2 Y Z
//
// The same products as the geas, in another order: Y^2 first, kept in variables (s) for Y^4 and X Y^2; then Z' = 2 Y Z,
// whose loads of Z stay for Z^2 (w, in variables), and T3 (t, in variables); then X' and Y'. The names: a.c is the
// column of the block a on its way, a.l0 and a.l1 its limbs 0 and 1 until the carry of the last column comes back.
function p521Double() {
    // s = Y^2, in variables
    let y4 := mload(add(RY(), 128)) let y2 := mload(add(RY(), 64)) let y1 := mload(add(RY(), 32))
    let y3 := mload(add(RY(), 96)) let y0 := mload(RY())
    let s.c := add(shl(5, add(mul(y4, y1), mul(y3, y2))), mul(y0, y0))
    let s0 := and(s.c, M())
    s.c := shr(105, s.c)
    s.c := add(shl(4, mul(y3, y3)), add(s.c, shl(1, add(mul(y0, y1), shl(4, mul(y4, y2))))))
    let s1 := and(s.c, M())
    s.c := shr(105, s.c)
    s.c := add(add(shl(1, add(shl(4, mul(y3, y4)), mul(y0, y2))), mul(y1, y1)), s.c)
    let s2 := and(s.c, M())
    s.c := shr(105, s.c)
    s.c := add(shl(1, add(mul(y2, y1), mul(y0, y3))), add(s.c, shl(4, mul(y4, y4))))
    let s3 := and(s.c, M())
    s.c := shr(105, s.c)
    s.c := add(shl(1, add(mul(y3, y1), mul(y0, y4))), add(s.c, mul(y2, y2)))
    let s4 := and(s.c, M4())
    s.c := add(s0, shr(101, s.c))
    s0 := and(s.c, M())
    s1 := add(s1, shr(105, s.c))
    // T4 = s^2 = Y^4
    let t4.c := add(mul(s0, s0), shl(5, add(mul(s3, s2), mul(s1, s4))))
    let t4.l0 := and(t4.c, M())
    t4.c := shr(105, t4.c)
    t4.c := add(add(shl(4, mul(s3, s3)), shl(1, add(mul(s1, s0), shl(4, mul(s4, s2))))), t4.c)
    let t4.l1 := and(t4.c, M())
    t4.c := shr(105, t4.c)
    t4.c := add(shl(1, add(mul(s2, s0), shl(4, mul(s3, s4)))), add(t4.c, mul(s1, s1)))
    mstore(add(T4(), 64), and(t4.c, M()))
    t4.c := shr(105, t4.c)
    t4.c := add(t4.c, add(shl(1, add(mul(s0, s3), mul(s2, s1))), shl(4, mul(s4, s4))))
    mstore(add(T4(), 96), and(t4.c, M()))
    t4.c := shr(105, t4.c)
    t4.c := add(add(mul(s2, s2), shl(1, add(mul(s1, s3), mul(s0, s4)))), t4.c)
    mstore(add(T4(), 128), and(t4.c, M4()))
    t4.c := add(t4.l0, shr(101, t4.c))
    mstore(T4(), and(t4.c, M()))
    mstore(add(T4(), 32), add(t4.l1, shr(105, t4.c)))
    // T2 = X s = X Y^2
    let x2 := mload(add(RX(), 64)) let x3 := mload(add(RX(), 96)) let x0 := mload(RX())
    let x4 := mload(add(RX(), 128)) let x1 := mload(add(RX(), 32))
    let t2.c := add(shl(4, add(mul(x2, s3), add(mul(x4, s1), add(mul(s4, x1), mul(s2, x3))))), mul(x0, s0))
    let t2.l0 := and(t2.c, M())
    t2.c := shr(105, t2.c)
    t2.c := add(add(mul(s0, x1), mul(s1, x0)), add(t2.c, shl(4, add(add(mul(s3, x3), mul(x4, s2)), mul(s4, x2)))))
    let t2.l1 := and(t2.c, M())
    t2.c := shr(105, t2.c)
    t2.c := add(shl(4, add(mul(x4, s3), mul(x3, s4))), add(add(add(mul(s2, x0), mul(s0, x2)), mul(s1, x1)), t2.c))
    mstore(add(T2(), 64), and(t2.c, M()))
    t2.c := shr(105, t2.c)
    t2.c := add(add(add(add(mul(x2, s1), mul(s2, x1)), mul(s3, x0)), mul(x3, s0)), add(shl(4, mul(x4, s4)), t2.c))
    mstore(add(T2(), 96), and(t2.c, M()))
    t2.c := shr(105, t2.c)
    t2.c := add(t2.c, add(add(add(add(mul(x3, s1), mul(x2, s2)), mul(s3, x1)), mul(s4, x0)), mul(s0, x4)))
    mstore(add(T2(), 128), and(t2.c, M4()))
    t2.c := add(t2.l0, shr(101, t2.c))
    mstore(T2(), and(t2.c, M()))
    mstore(add(T2(), 32), add(t2.l1, shr(105, t2.c)))
    // Z = 2 Y Z (dy = 2 Y). The limbs of Z stay for Z^2
    let z0 := mload(RZ()) let z1 := mload(add(RZ(), 32)) let z4 := mload(add(RZ(), 128))
    let z3 := mload(add(RZ(), 96)) let z2 := mload(add(RZ(), 64)) let dy1 := shl(1, mload(add(RY(), 32)))
    let dy0 := shl(1, mload(RY())) let dy2 := shl(1, mload(add(RY(), 64))) let dy3 := shl(1, mload(add(RY(), 96)))
    let dy4 := shl(1, mload(add(RY(), 128)))
    let z.c := add(shl(4, add(mul(dy1, z4), add(mul(z3, dy2), add(mul(dy4, z1), mul(dy3, z2))))), mul(z0, dy0))
    let z.l0 := and(z.c, M())
    z.c := shr(105, z.c)
    z.c := add(shl(4, add(mul(dy2, z4), add(mul(dy3, z3), mul(z2, dy4)))), add(z.c, add(mul(dy0, z1), mul(z0, dy1))))
    let z.l1 := and(z.c, M())
    z.c := shr(105, z.c)
    z.c := add(add(shl(4, add(mul(dy4, z3), mul(dy3, z4))), add(add(mul(z2, dy0), mul(dy1, z1)), mul(dy2, z0))), z.c)
    mstore(add(RZ(), 64), and(z.c, M()))
    z.c := shr(105, z.c)
    z.c := add(z.c, add(shl(4, mul(z4, dy4)), add(mul(dy3, z0), add(mul(z3, dy0), add(mul(dy2, z1), mul(dy1, z2))))))
    mstore(add(RZ(), 96), and(z.c, M()))
    z.c := shr(105, z.c)
    z.c := add(add(add(add(add(mul(dy1, z3), mul(dy0, z4)), mul(dy4, z0)), mul(dy3, z1)), mul(dy2, z2)), z.c)
    mstore(add(RZ(), 128), and(z.c, M4()))
    z.c := add(z.l0, shr(101, z.c))
    mstore(RZ(), and(z.c, M()))
    mstore(add(RZ(), 32), add(z.l1, shr(105, z.c)))
    // w = Z^2, in variables
    let w.c := add(mul(z0, z0), shl(5, add(mul(z4, z1), mul(z2, z3))))
    let w0 := and(w.c, M())
    w.c := shr(105, w.c)
    w.c := add(add(shl(4, mul(z3, z3)), shl(1, add(shl(4, mul(z4, z2)), mul(z1, z0)))), w.c)
    let w1 := and(w.c, M())
    w.c := shr(105, w.c)
    w.c := add(add(shl(1, add(shl(4, mul(z4, z3)), mul(z0, z2))), mul(z1, z1)), w.c)
    let w2 := and(w.c, M())
    w.c := shr(105, w.c)
    w.c := add(add(shl(1, add(mul(z2, z1), mul(z0, z3))), shl(4, mul(z4, z4))), w.c)
    let w3 := and(w.c, M())
    w.c := shr(105, w.c)
    w.c := add(mul(z2, z2), add(shl(1, add(mul(z1, z3), mul(z4, z0))), w.c))
    let w4 := and(w.c, M4())
    w.c := add(w0, shr(101, w.c))
    w0 := and(w.c, M())
    w1 := add(w1, shr(105, w.c))
    // t = 3 (X - w) (X + w), in variables: the operands p = X + w and m = 3 (X - w)
    let m1 := mul(3, sub(add(mload(add(RX(), 32)), shl(1, M())), w1)) let p0 := add(mload(RX()), w0)
    let m0 := mul(3, sub(add(mload(RX()), shl(1, M())), w0)) let p2 := add(mload(add(RX(), 64)), w2)
    let m3 := mul(3, sub(add(mload(add(RX(), 96)), shl(1, M())), w3)) let p3 := add(mload(add(RX(), 96)), w3)
    let m4 := mul(3, sub(add(mload(add(RX(), 128)), shl(1, M4())), w4))
    let m2 := mul(3, sub(add(mload(add(RX(), 64)), shl(1, M())), w2)) let p4 := add(mload(add(RX(), 128)), w4)
    let p1 := add(mload(add(RX(), 32)), w1)
    let t.c := add(shl(4, add(mul(m3, p2), add(mul(p3, m2), add(mul(m1, p4), mul(m4, p1))))), mul(p0, m0))
    let t0 := and(t.c, M())
    t.c := shr(105, t.c)
    t.c := add(add(mul(p1, m0), mul(p0, m1)), add(shl(4, add(mul(p2, m4), add(mul(m2, p4), mul(p3, m3)))), t.c))
    let t1 := and(t.c, M())
    t.c := shr(105, t.c)
    t.c := add(add(add(mul(m1, p1), add(mul(m0, p2), mul(p0, m2))), shl(4, add(mul(p3, m4), mul(m3, p4)))), t.c)
    let t2 := and(t.c, M())
    t.c := shr(105, t.c)
    t.c := add(t.c, add(shl(4, mul(p4, m4)), add(add(add(mul(p2, m1), mul(m0, p3)), mul(m2, p1)), mul(m3, p0))))
    let t3 := and(t.c, M())
    t.c := shr(105, t.c)
    t.c := add(add(mul(m1, p3), add(mul(p4, m0), add(mul(p1, m3), add(mul(p0, m4), mul(p2, m2))))), t.c)
    let t4 := and(t.c, M4())
    t.c := add(t0, shr(101, t.c))
    t0 := and(t.c, M())
    t1 := add(t1, shr(105, t.c))
    // X = t^2 - 8 T2
    let x.c := sub(add(shl(4, M()), add(shl(5, add(mul(t4, t1), mul(t2, t3))), mul(t0, t0))), shl(3, mload(T2())))
    let x.l0 := and(x.c, M())
    x.c := shr(105, x.c)
    x.c := sub(add(shl(4, M()), add(x.c, add(shl(1, add(mul(t1, t0), shl(4, mul(t2, t4)))), shl(4, mul(t3, t3))))), shl(3, mload(add(T2(), 32))))
    let x.l1 := and(x.c, M())
    x.c := shr(105, x.c)
    x.c := sub(add(shl(4, M()), add(add(shl(1, add(mul(t2, t0), shl(4, mul(t4, t3)))), mul(t1, t1)), x.c)), shl(3, mload(add(T2(), 64))))
    mstore(add(RX(), 64), and(x.c, M()))
    x.c := shr(105, x.c)
    x.c := sub(add(shl(4, M()), add(add(shl(1, add(mul(t2, t1), mul(t3, t0))), shl(4, mul(t4, t4))), x.c)), shl(3, mload(add(T2(), 96))))
    mstore(add(RX(), 96), and(x.c, M()))
    x.c := shr(105, x.c)
    x.c := sub(add(shl(4, M4()), add(mul(t2, t2), add(shl(1, add(mul(t1, t3), mul(t4, t0))), x.c))), shl(3, mload(add(T2(), 128))))
    mstore(add(RX(), 128), and(x.c, M4()))
    x.c := add(x.l0, shr(101, x.c))
    mstore(RX(), and(x.c, M()))
    mstore(add(RX(), 32), add(x.l1, shr(105, x.c)))
    // Y = t (4 T2 - X) - 8 T4: the operand d = 4 T2 - X
    let d0 := sub(add(shl(2, mload(T2())), shl(1, M())), mload(RX()))
    let d2 := sub(add(shl(2, mload(add(T2(), 64))), shl(1, M())), mload(add(RX(), 64)))
    let d1 := sub(add(shl(2, mload(add(T2(), 32))), shl(1, M())), mload(add(RX(), 32)))
    let d3 := sub(add(shl(2, mload(add(T2(), 96))), shl(1, M())), mload(add(RX(), 96)))
    let d4 := sub(add(shl(2, mload(add(T2(), 128))), shl(1, M4())), mload(add(RX(), 128)))
    let y.c := sub(add(shl(4, M()), add(shl(4, add(mul(t2, d3), add(mul(d1, t4), add(mul(t3, d2), mul(d4, t1))))), mul(t0, d0))), shl(3, mload(T4())))
    let y.l0 := and(y.c, M())
    y.c := shr(105, y.c)
    y.c := sub(add(shl(4, M()), add(add(add(mul(d1, t0), mul(d0, t1)), shl(4, add(add(mul(d4, t2), mul(d3, t3)), mul(d2, t4)))), y.c)), shl(3, mload(add(T4(), 32))))
    let y.l1 := and(y.c, M())
    y.c := shr(105, y.c)
    y.c := sub(add(shl(4, M()), add(shl(4, add(mul(d3, t4), mul(d4, t3))), add(y.c, add(mul(d1, t1), add(mul(t2, d0), mul(t0, d2)))))), shl(3, mload(add(T4(), 64))))
    mstore(add(RY(), 64), and(y.c, M()))
    y.c := shr(105, y.c)
    y.c := sub(add(shl(4, M()), add(add(mul(t0, d3), add(mul(t1, d2), add(mul(d0, t3), mul(d1, t2)))), add(y.c, shl(4, mul(t4, d4))))), shl(3, mload(add(T4(), 96))))
    mstore(add(RY(), 96), and(y.c, M()))
    y.c := shr(105, y.c)
    y.c := sub(add(shl(4, M4()), add(y.c, add(mul(t4, d0), add(mul(t3, d1), add(mul(t0, d4), add(mul(d3, t1), mul(d2, t2))))))), shl(3, mload(add(T4(), 128))))
    mstore(add(RY(), 128), and(y.c, M4()))
    y.c := add(y.l0, shr(101, y.c))
    mstore(RY(), and(y.c, M()))
    mstore(add(RY(), 32), add(y.l1, shr(105, y.c)))
}

// The point becomes its sum with the point (x2, y2) at RX2, RY2, which is not the point at infinity and has z = 1.
// If the point is the point at infinity, it becomes (x2, y2, 1).
function p521AddMixed() {
    if mload(INF()) {
        mcopy(RX(), RX2(), 320)
        mstore(RZ(), 1)
        calldatacopy(add(RZ(), 32), calldatasize(), 128)
        mstore(INF(), 0)
        leave
    }
    // U1 = X and S1 = Y are where they are; ZF = Z
    mcopy(RZF(), RZ(), 160)
    p521AddCore()
}

// The point becomes its sum with the point (X2, Y2, Z2) at RX2, RY2, RZ2, which is not the point at infinity: RZZ2
// and RZZZ2 are the square and the cube of Z2. If the point is the point at infinity, it becomes that one. The point
// is brought to the other's z, U1 = X Z2^2 and S1 = Y Z2^3, and the rest is the addition of a point with z = 1, the
// new Z having the factor Z Z2 in place of Z.
function p521AddFull() {
    if mload(INF()) {
        mcopy(RX(), RX2(), 480)
        mstore(INF(), 0)
        leave
    }
    // U1 = X ZZ2, in the place of X
    let zz2 := mload(add(RZZ2(), 64)) let zz4 := mload(add(RZZ2(), 128)) let x2 := mload(add(RX(), 64))
    let zz1 := mload(add(RZZ2(), 32)) let x3 := mload(add(RX(), 96)) let zz0 := mload(RZZ2())
    let x4 := mload(add(RX(), 128)) let zz3 := mload(add(RZZ2(), 96)) let x1 := mload(add(RX(), 32))
    let x0 := mload(RX())
    let u1.c := add(mul(x0, zz0), shl(4, add(mul(zz4, x1), add(mul(zz1, x4), add(mul(zz3, x2), mul(zz2, x3))))))
    let u1.l0 := and(u1.c, M())
    u1.c := shr(105, u1.c)
    u1.c := add(add(add(mul(x1, zz0), mul(x0, zz1)), shl(4, add(add(mul(x2, zz4), mul(zz2, x4)), mul(zz3, x3)))), u1.c)
    let u1.l1 := and(u1.c, M())
    u1.c := shr(105, u1.c)
    u1.c := add(add(add(mul(zz0, x2), mul(zz1, x1)), mul(x0, zz2)), add(shl(4, add(mul(zz4, x3), mul(zz3, x4))), u1.c))
    mstore(add(RX(), 64), and(u1.c, M()))
    u1.c := shr(105, u1.c)
    u1.c := add(add(mul(x3, zz0), add(mul(zz3, x0), add(mul(x2, zz1), mul(zz2, x1)))), add(shl(4, mul(zz4, x4)), u1.c))
    mstore(add(RX(), 96), and(u1.c, M()))
    u1.c := shr(105, u1.c)
    u1.c := add(u1.c, add(mul(zz1, x3), add(mul(zz0, x4), add(mul(zz3, x1), add(mul(x0, zz4), mul(x2, zz2))))))
    mstore(add(RX(), 128), and(u1.c, M4()))
    u1.c := add(u1.l0, shr(101, u1.c))
    mstore(RX(), and(u1.c, M()))
    mstore(add(RX(), 32), add(u1.l1, shr(105, u1.c)))
    // S1 = Y ZZZ2, in the place of Y
    let y4 := mload(add(RY(), 128)) let zzz3 := mload(add(RZZZ2(), 96)) let zzz0 := mload(RZZZ2())
    let y1 := mload(add(RY(), 32)) let zzz2 := mload(add(RZZZ2(), 64)) let zzz4 := mload(add(RZZZ2(), 128))
    let zzz1 := mload(add(RZZZ2(), 32)) let y3 := mload(add(RY(), 96)) let y0 := mload(RY())
    let y2 := mload(add(RY(), 64))
    let s1.c := add(mul(y0, zzz0), shl(4, add(mul(zzz1, y4), add(mul(zzz2, y3), add(mul(zzz3, y2), mul(y1, zzz4))))))
    let s1.l0 := and(s1.c, M())
    s1.c := shr(105, s1.c)
    s1.c := add(add(add(mul(y1, zzz0), mul(y0, zzz1)), shl(4, add(mul(y3, zzz3), add(mul(y4, zzz2), mul(y2, zzz4))))), s1.c)
    let s1.l1 := and(s1.c, M())
    s1.c := shr(105, s1.c)
    s1.c := add(add(add(add(mul(zzz1, y1), mul(y2, zzz0)), mul(y0, zzz2)), shl(4, add(mul(y3, zzz4), mul(zzz3, y4)))), s1.c)
    mstore(add(RY(), 64), and(s1.c, M()))
    s1.c := shr(105, s1.c)
    s1.c := add(shl(4, mul(zzz4, y4)), add(add(mul(zzz3, y0), add(mul(y3, zzz0), add(mul(zzz2, y1), mul(zzz1, y2)))), s1.c))
    mstore(add(RY(), 96), and(s1.c, M()))
    s1.c := shr(105, s1.c)
    s1.c := add(s1.c, add(add(add(add(mul(zzz1, y3), mul(zzz4, y0)), mul(zzz2, y2)), mul(y1, zzz3)), mul(zzz0, y4)))
    mstore(add(RY(), 128), and(s1.c, M4()))
    s1.c := add(s1.l0, shr(101, s1.c))
    mstore(RY(), and(s1.c, M()))
    mstore(add(RY(), 32), add(s1.l1, shr(105, s1.c)))
    // ZF = Z Z2: v is Z2
    let z1 := mload(add(RZ(), 32)) let v0 := mload(RZ2()) let v3 := mload(add(RZ2(), 96))
    let z4 := mload(add(RZ(), 128)) let z3 := mload(add(RZ(), 96)) let v4 := mload(add(RZ2(), 128))
    let v2 := mload(add(RZ2(), 64)) let z2 := mload(add(RZ(), 64)) let z0 := mload(RZ())
    let v1 := mload(add(RZ2(), 32))
    let zf.c := add(mul(z0, v0), shl(4, add(add(add(mul(v1, z4), mul(v2, z3)), mul(z1, v4)), mul(z2, v3))))
    let zf.l0 := and(zf.c, M())
    zf.c := shr(105, zf.c)
    zf.c := add(add(mul(z0, v1), mul(v0, z1)), add(shl(4, add(mul(z2, v4), add(mul(v3, z3), mul(z4, v2)))), zf.c))
    let zf.l1 := and(zf.c, M())
    zf.c := shr(105, zf.c)
    zf.c := add(shl(4, add(mul(z3, v4), mul(v3, z4))), add(zf.c, add(add(mul(z2, v0), mul(v1, z1)), mul(v2, z0))))
    mstore(add(RZF(), 64), and(zf.c, M()))
    zf.c := shr(105, zf.c)
    zf.c := add(shl(4, mul(z4, v4)), add(add(mul(z3, v0), add(mul(z0, v3), add(mul(v1, z2), mul(v2, z1)))), zf.c))
    mstore(add(RZF(), 96), and(zf.c, M()))
    zf.c := shr(105, zf.c)
    zf.c := add(add(add(add(add(mul(v2, z2), mul(v4, z0)), mul(z3, v1)), mul(z4, v0)), mul(v3, z1)), zf.c)
    mstore(add(RZF(), 128), and(zf.c, M4()))
    zf.c := add(zf.l0, shr(101, zf.c))
    mstore(RZF(), and(zf.c, M()))
    mstore(add(RZF(), 32), add(zf.l1, shr(105, zf.c)))
    p521AddCore()
}

// The addition of the point (U1, S1) at RU1, RS1, with the factor ZF of its z at RZF, and of the point (X2, Y2) with
// z = 1: U2 = X2 Z^2, S2 = Y2 Z^3, H = U2 - U1, R = S2 - S1, and
//
//     X' = R^2 - H^3 - 2 U1 H^2    Y' = R (U1 H^2 - X') - S1 H^3    Z' = ZF H
function p521AddCore() {
    let r0, r1, r2, r3, r4, h0, h1, h2, h3, h4
    {
        // T0 = Z^2. The limbs of Z stay for Z^3
        let z1 := mload(add(RZ(), 32)) let z0 := mload(RZ()) let z4 := mload(add(RZ(), 128))
        let z3 := mload(add(RZ(), 96)) let z2 := mload(add(RZ(), 64))
        let zz.c := add(mul(z0, z0), shl(5, add(mul(z4, z1), mul(z2, z3))))
        let zz.l0 := and(zz.c, M())
        zz.c := shr(105, zz.c)
        zz.c := add(add(shl(4, mul(z3, z3)), shl(1, add(shl(4, mul(z2, z4)), mul(z0, z1)))), zz.c)
        let zz.l1 := and(zz.c, M())
        zz.c := shr(105, zz.c)
        zz.c := add(shl(1, add(shl(4, mul(z4, z3)), mul(z2, z0))), add(mul(z1, z1), zz.c))
        mstore(add(T0(), 64), and(zz.c, M()))
        zz.c := shr(105, zz.c)
        zz.c := add(shl(1, add(mul(z0, z3), mul(z1, z2))), add(zz.c, shl(4, mul(z4, z4))))
        mstore(add(T0(), 96), and(zz.c, M()))
        zz.c := shr(105, zz.c)
        zz.c := add(zz.c, add(shl(1, add(mul(z3, z1), mul(z0, z4))), mul(z2, z2)))
        mstore(add(T0(), 128), and(zz.c, M4()))
        zz.c := add(zz.l0, shr(101, zz.c))
        mstore(T0(), and(zz.c, M()))
        mstore(add(T0(), 32), add(zz.l1, shr(105, zz.c)))
        // e = Z^3 = Z T0, in variables
        let w0 := mload(T0()) let w1 := mload(add(T0(), 32)) let w3 := mload(add(T0(), 96))
        let w2 := mload(add(T0(), 64)) let w4 := mload(add(T0(), 128))
        let e.c := add(mul(w0, z0), shl(4, add(add(add(mul(z3, w2), mul(z1, w4)), mul(w3, z2)), mul(z4, w1))))
        let e0 := and(e.c, M())
        e.c := shr(105, e.c)
        e.c := add(add(mul(w0, z1), mul(z0, w1)), add(shl(4, add(add(mul(w4, z2), mul(z4, w2)), mul(z3, w3))), e.c))
        let e1 := and(e.c, M())
        e.c := shr(105, e.c)
        e.c := add(e.c, add(add(add(mul(z1, w1), mul(z2, w0)), mul(w2, z0)), shl(4, add(mul(z3, w4), mul(w3, z4)))))
        let e2 := and(e.c, M())
        e.c := shr(105, e.c)
        e.c := add(shl(4, mul(z4, w4)), add(add(add(add(mul(w3, z0), mul(w1, z2)), mul(w2, z1)), mul(w0, z3)), e.c))
        let e3 := and(e.c, M())
        e.c := shr(105, e.c)
        e.c := add(e.c, add(add(add(add(mul(z0, w4), mul(w3, z1)), mul(z2, w2)), mul(w0, z4)), mul(w1, z3)))
        let e4 := and(e.c, M4())
        e.c := add(e0, shr(101, e.c))
        e0 := and(e.c, M())
        e1 := add(e1, shr(105, e.c))
        // s = Y2 Z^3 = S2, in variables
        let y2 := mload(add(RY2(), 64)) let y1 := mload(add(RY2(), 32)) let y0 := mload(RY2())
        let y3 := mload(add(RY2(), 96)) let y4 := mload(add(RY2(), 128))
        let s.c := add(mul(y0, e0), shl(4, add(mul(e1, y4), add(mul(y2, e3), add(mul(y1, e4), mul(y3, e2))))))
        let s0 := and(s.c, M())
        s.c := shr(105, s.c)
        s.c := add(add(mul(y0, e1), mul(y1, e0)), add(s.c, shl(4, add(add(mul(e2, y4), mul(e3, y3)), mul(y2, e4)))))
        let s1 := and(s.c, M())
        s.c := shr(105, s.c)
        s.c := add(s.c, add(shl(4, add(mul(y4, e3), mul(e4, y3))), add(add(mul(e2, y0), mul(y1, e1)), mul(e0, y2))))
        let s2 := and(s.c, M())
        s.c := shr(105, s.c)
        s.c := add(s.c, add(shl(4, mul(y4, e4)), add(add(add(mul(y0, e3), mul(y2, e1)), mul(e2, y1)), mul(e0, y3))))
        let s3 := and(s.c, M())
        s.c := shr(105, s.c)
        s.c := add(add(add(add(add(mul(y3, e1), mul(y0, e4)), mul(y1, e3)), mul(y2, e2)), mul(y4, e0)), s.c)
        let s4 := and(s.c, M4())
        s.c := add(s0, shr(101, s.c))
        s0 := and(s.c, M())
        s1 := add(s1, shr(105, s.c))
        // R = s + 2 p - S1, in variables
        r0 := sub(add(s0, shl(1, M())), mload(RY()))
        r1 := sub(add(s1, shl(1, M())), mload(add(RY(), 32)))
        r2 := sub(add(s2, shl(1, M())), mload(add(RY(), 64)))
        r3 := sub(add(s3, shl(1, M())), mload(add(RY(), 96)))
        r4 := sub(add(s4, shl(1, M4())), mload(add(RY(), 128)))
        // u = X2 T0 = U2, in variables
        let v3 := mload(add(T0(), 96)) let x3 := mload(add(RX2(), 96)) let x4 := mload(add(RX2(), 128))
        let x0 := mload(RX2()) let v1 := mload(add(T0(), 32)) let x2 := mload(add(RX2(), 64))
        let v2 := mload(add(T0(), 64)) let v0 := mload(T0()) let v4 := mload(add(T0(), 128))
        let x1 := mload(add(RX2(), 32))
        let u.c := add(mul(v0, x0), shl(4, add(add(add(mul(v2, x3), mul(v3, x2)), mul(v1, x4)), mul(v4, x1))))
        let u0 := and(u.c, M())
        u.c := shr(105, u.c)
        u.c := add(add(add(mul(x1, v0), mul(x0, v1)), shl(4, add(mul(v4, x2), add(mul(x4, v2), mul(v3, x3))))), u.c)
        let u1 := and(u.c, M())
        u.c := shr(105, u.c)
        u.c := add(add(add(mul(x2, v0), mul(x0, v2)), mul(v1, x1)), add(shl(4, add(mul(x3, v4), mul(v3, x4))), u.c))
        let u2 := and(u.c, M())
        u.c := shr(105, u.c)
        u.c := add(u.c, add(shl(4, mul(v4, x4)), add(mul(v3, x0), add(mul(v2, x1), add(mul(v0, x3), mul(x2, v1))))))
        let u3 := and(u.c, M())
        u.c := shr(105, u.c)
        u.c := add(add(mul(x2, v2), add(mul(v0, x4), add(mul(x1, v3), add(mul(x0, v4), mul(v1, x3))))), u.c)
        let u4 := and(u.c, M4())
        u.c := add(u0, shr(101, u.c))
        u0 := and(u.c, M())
        u1 := add(u1, shr(105, u.c))
        // H = u + 2 p - U1, in variables
        h0 := sub(add(u0, shl(1, M())), mload(RX()))
        h1 := sub(add(u1, shl(1, M())), mload(add(RX(), 32)))
        h2 := sub(add(u2, shl(1, M())), mload(add(RX(), 64)))
        h3 := sub(add(u3, shl(1, M())), mload(add(RX(), 96)))
        h4 := sub(add(u4, shl(1, M4())), mload(add(RX(), 128)))
    }
    if p521IsZeroOf(h0, h1, h2, h3, h4) {
        mstore(RD(), r0) mstore(add(RD(), 32), r1) mstore(add(RD(), 64), r2) mstore(add(RD(), 96), r3) mstore(add(RD(), 128), r4)
        p521AddSameX()
        leave
    }
    {
        // t = H^2, in variables; the limbs of H stay
        let t.c := add(shl(5, add(mul(h3, h2), mul(h1, h4))), mul(h0, h0))
        let t0 := and(t.c, M())
        t.c := shr(105, t.c)
        t.c := add(add(shl(4, mul(h3, h3)), shl(1, add(mul(h1, h0), shl(4, mul(h2, h4))))), t.c)
        let t1 := and(t.c, M())
        t.c := shr(105, t.c)
        t.c := add(t.c, add(mul(h1, h1), shl(1, add(mul(h2, h0), shl(4, mul(h4, h3))))))
        let t2 := and(t.c, M())
        t.c := shr(105, t.c)
        t.c := add(shl(4, mul(h4, h4)), add(shl(1, add(mul(h2, h1), mul(h0, h3))), t.c))
        let t3 := and(t.c, M())
        t.c := shr(105, t.c)
        t.c := add(t.c, add(mul(h2, h2), shl(1, add(mul(h1, h3), mul(h4, h0)))))
        let t4 := and(t.c, M4())
        t.c := add(t0, shr(101, t.c))
        t0 := and(t.c, M())
        t1 := add(t1, shr(105, t.c))
        // T4 = t H = H^3, in variables (f) and in memory
        let t4.c := add(shl(4, add(add(add(mul(t1, h4), mul(h3, t2)), mul(t4, h1)), mul(t3, h2))), mul(t0, h0))
        let f0 := and(t4.c, M())
        t4.c := shr(105, t4.c)
        t4.c := add(add(mul(h1, t0), mul(t1, h0)), add(t4.c, shl(4, add(mul(h3, t3), add(mul(h2, t4), mul(h4, t2))))))
        let f1 := and(t4.c, M())
        t4.c := shr(105, t4.c)
        t4.c := add(add(mul(t2, h0), add(mul(h2, t0), mul(h1, t1))), add(shl(4, add(mul(h3, t4), mul(t3, h4))), t4.c))
        let f2 := and(t4.c, M())
        mstore(add(T4(), 64), f2)
        t4.c := shr(105, t4.c)
        t4.c := add(shl(4, mul(h4, t4)), add(t4.c, add(mul(t1, h2), add(mul(t0, h3), add(mul(t3, h0), mul(t2, h1))))))
        let f3 := and(t4.c, M())
        mstore(add(T4(), 96), f3)
        t4.c := shr(105, t4.c)
        t4.c := add(add(mul(h4, t0), add(mul(t4, h0), add(mul(h2, t2), add(mul(h1, t3), mul(t1, h3))))), t4.c)
        let f4 := and(t4.c, M4())
        mstore(add(T4(), 128), f4)
        t4.c := add(f0, shr(101, t4.c))
        f0 := and(t4.c, M())
        mstore(T4(), f0)
        f1 := add(f1, shr(105, t4.c))
        mstore(add(T4(), 32), f1)
        // T6 = S1 T4
        let s3 := mload(add(RY(), 96)) let s1 := mload(add(RY(), 32)) let s4 := mload(add(RY(), 128))
        let s2 := mload(add(RY(), 64)) let s0 := mload(RY())
        let t6.c := add(shl(4, add(mul(s4, f1), add(mul(f3, s2), add(mul(f2, s3), mul(f4, s1))))), mul(s0, f0))
        let t6.l0 := and(t6.c, M())
        t6.c := shr(105, t6.c)
        t6.c := add(add(mul(f1, s0), mul(f0, s1)), add(t6.c, shl(4, add(mul(f3, s3), add(mul(s4, f2), mul(f4, s2))))))
        let t6.l1 := and(t6.c, M())
        t6.c := shr(105, t6.c)
        t6.c := add(add(shl(4, add(mul(f3, s4), mul(s3, f4))), add(mul(s1, f1), add(mul(f0, s2), mul(f2, s0)))), t6.c)
        mstore(add(T6(), 64), and(t6.c, M()))
        t6.c := shr(105, t6.c)
        t6.c := add(add(add(mul(s3, f0), add(mul(s1, f2), add(mul(s2, f1), mul(s0, f3)))), shl(4, mul(s4, f4))), t6.c)
        mstore(add(T6(), 96), and(t6.c, M()))
        t6.c := shr(105, t6.c)
        t6.c := add(t6.c, add(mul(s3, f1), add(mul(f3, s1), add(mul(s4, f0), add(mul(s0, f4), mul(f2, s2))))))
        mstore(add(T6(), 128), and(t6.c, M4()))
        t6.c := add(t6.l0, shr(101, t6.c))
        mstore(T6(), and(t6.c, M()))
        mstore(add(T6(), 32), add(t6.l1, shr(105, t6.c)))
        // T5 = U1 t = U1 H^2, which is V
        let u1 := mload(add(RX(), 32)) let u2 := mload(add(RX(), 64)) let u4 := mload(add(RX(), 128))
        let u3 := mload(add(RX(), 96)) let u0 := mload(RX())
        let t5.c := add(mul(t0, u0), shl(4, add(add(add(mul(t4, u1), mul(t3, u2)), mul(t1, u4)), mul(t2, u3))))
        let t5.l0 := and(t5.c, M())
        t5.c := shr(105, t5.c)
        t5.c := add(add(mul(u0, t1), mul(t0, u1)), add(t5.c, shl(4, add(add(mul(u3, t3), mul(t2, u4)), mul(t4, u2)))))
        let t5.l1 := and(t5.c, M())
        t5.c := shr(105, t5.c)
        t5.c := add(t5.c, add(shl(4, add(mul(t3, u4), mul(t4, u3))), add(mul(t0, u2), add(mul(u1, t1), mul(u0, t2)))))
        mstore(add(T5(), 64), and(t5.c, M()))
        t5.c := shr(105, t5.c)
        t5.c := add(shl(4, mul(u4, t4)), add(add(add(add(mul(t1, u2), mul(t3, u0)), mul(u1, t2)), mul(t0, u3)), t5.c))
        mstore(add(T5(), 96), and(t5.c, M()))
        t5.c := shr(105, t5.c)
        t5.c := add(add(add(add(add(mul(u2, t2), mul(t1, u3)), mul(t4, u0)), mul(t3, u1)), mul(u4, t0)), t5.c)
        mstore(add(T5(), 128), and(t5.c, M4()))
        t5.c := add(t5.l0, shr(101, t5.c))
        mstore(T5(), and(t5.c, M()))
        mstore(add(T5(), 32), add(t5.l1, shr(105, t5.c)))
        // Z = ZF H, with other names for the limbs of H (hh), for which solc's code is cheaper
        let hh2 := h2 let hh3 := h3 let zf2 := mload(add(RZF(), 64))
        let zf1 := mload(add(RZF(), 32)) let zf4 := mload(add(RZF(), 128)) let hh0 := h0
        let zf3 := mload(add(RZF(), 96)) let zf0 := mload(RZF()) let hh4 := h4
        let hh1 := h1
        let z.c := add(mul(hh0, zf0), shl(4, add(add(add(mul(zf2, hh3), mul(hh4, zf1)), mul(zf3, hh2)), mul(zf4, hh1))))
        let z.l0 := and(z.c, M())
        z.c := shr(105, z.c)
        z.c := add(add(shl(4, add(add(mul(hh3, zf3), mul(zf2, hh4)), mul(hh2, zf4))), add(mul(zf0, hh1), mul(zf1, hh0))), z.c)
        let z.l1 := and(z.c, M())
        z.c := shr(105, z.c)
        z.c := add(z.c, add(add(mul(zf0, hh2), add(mul(hh1, zf1), mul(hh0, zf2))), shl(4, add(mul(hh3, zf4), mul(zf3, hh4)))))
        mstore(add(RZ(), 64), and(z.c, M()))
        z.c := shr(105, z.c)
        z.c := add(add(add(add(mul(zf1, hh2), mul(zf3, hh0)), mul(zf2, hh1)), mul(zf0, hh3)), add(shl(4, mul(hh4, zf4)), z.c))
        mstore(add(RZ(), 96), and(z.c, M()))
        z.c := shr(105, z.c)
        z.c := add(add(add(add(add(mul(hh4, zf0), mul(hh1, zf3)), mul(zf4, hh0)), mul(zf1, hh3)), mul(zf2, hh2)), z.c)
        mstore(add(RZ(), 128), and(z.c, M4()))
        z.c := add(z.l0, shr(101, z.c))
        mstore(RZ(), and(z.c, M()))
        mstore(add(RZ(), 32), add(z.l1, shr(105, z.c)))
        // X = R^2 - T4 - 2 T5
        let x.c := sub(sub(add(shl(2, M()), add(shl(5, add(mul(r2, r3), mul(r1, r4))), mul(r0, r0))), mload(T4())), shl(1, mload(T5())))
        let x.l0 := and(x.c, M())
        x.c := shr(105, x.c)
        x.c := sub(sub(add(shl(2, M()), add(shl(4, mul(r3, r3)), add(x.c, shl(1, add(mul(r1, r0), shl(4, mul(r2, r4))))))), mload(add(T4(), 32))), shl(1, mload(add(T5(), 32))))
        let x.l1 := and(x.c, M())
        x.c := shr(105, x.c)
        x.c := sub(sub(add(shl(2, M()), add(add(shl(1, add(shl(4, mul(r4, r3)), mul(r2, r0))), mul(r1, r1)), x.c)), mload(add(T4(), 64))), shl(1, mload(add(T5(), 64))))
        mstore(add(RX(), 64), and(x.c, M()))
        x.c := shr(105, x.c)
        x.c := sub(sub(add(shl(2, M()), add(x.c, add(shl(4, mul(r4, r4)), shl(1, add(mul(r3, r0), mul(r2, r1)))))), mload(add(T4(), 96))), shl(1, mload(add(T5(), 96))))
        mstore(add(RX(), 96), and(x.c, M()))
        x.c := shr(105, x.c)
        x.c := sub(sub(add(shl(2, M4()), add(x.c, add(shl(1, add(mul(r4, r0), mul(r3, r1))), mul(r2, r2)))), mload(add(T4(), 128))), shl(1, mload(add(T5(), 128))))
        mstore(add(RX(), 128), and(x.c, M4()))
        x.c := add(x.l0, shr(101, x.c))
        mstore(RX(), and(x.c, M()))
        mstore(add(RX(), 32), add(x.l1, shr(105, x.c)))
        // Y = R (T5 - X) - T6
        let d3 := sub(add(mload(add(T5(), 96)), shl(1, M())), mload(add(RX(), 96)))
        let d2 := sub(add(mload(add(T5(), 64)), shl(1, M())), mload(add(RX(), 64)))
        let d4 := sub(add(mload(add(T5(), 128)), shl(1, M4())), mload(add(RX(), 128)))
        let d1 := sub(add(mload(add(T5(), 32)), shl(1, M())), mload(add(RX(), 32)))
        let d0 := sub(add(mload(T5()), shl(1, M())), mload(RX()))
        let y.c := sub(add(shl(1, M()), add(mul(d0, r0), shl(4, add(mul(d2, r3), add(mul(d1, r4), add(mul(r1, d4), mul(d3, r2))))))), mload(T6()))
        let y.l0 := and(y.c, M())
        y.c := shr(105, y.c)
        y.c := sub(add(shl(1, M()), add(shl(4, add(add(mul(d3, r3), mul(r2, d4)), mul(d2, r4))), add(y.c, add(mul(d1, r0), mul(d0, r1))))), mload(add(T6(), 32)))
        let y.l1 := and(y.c, M())
        y.c := shr(105, y.c)
        y.c := sub(add(shl(1, M()), add(add(shl(4, add(mul(r3, d4), mul(d3, r4))), add(mul(r0, d2), add(mul(r2, d0), mul(r1, d1)))), y.c)), mload(add(T6(), 64)))
        mstore(add(RY(), 64), and(y.c, M()))
        y.c := shr(105, y.c)
        y.c := sub(add(shl(1, M()), add(add(mul(r3, d0), add(mul(d1, r2), add(mul(d3, r0), mul(r1, d2)))), add(shl(4, mul(d4, r4)), y.c))), mload(add(T6(), 96)))
        mstore(add(RY(), 96), and(y.c, M()))
        y.c := shr(105, y.c)
        y.c := sub(add(shl(1, M4()), add(add(mul(r1, d3), add(mul(d2, r2), add(mul(d1, r3), add(mul(d4, r0), mul(d0, r4))))), y.c)), mload(add(T6(), 128)))
        mstore(add(RY(), 128), and(y.c, M4()))
        y.c := add(y.l0, shr(101, y.c))
        mstore(RY(), and(y.c, M()))
        mstore(add(RY(), 32), add(y.l1, shr(105, y.c)))
    }
}

// The two points have the same x: they are the same point, and the sum is its double, or they are opposite, and the
// sum is the point at infinity. D = S2 - S1 is R, which AddCore has written at RD.
function p521AddSameX() {
    if p521IsZero() {
        // (U1, S1, ZF) is the point (X, Y, Z), brought to the other's z by AddFull
        mcopy(RZ(), RZF(), 160)
        p521DoubleUnlessInf()
        leave
    }
    mstore(INF(), 1)
}

// Double if the point is not the point at infinity: how the table of Q, and, INF being 0 there, AddSameX and a
// program's other doublings call Double. solc (its optimizer of assembly, at runs=1000000) copies the
// code of a function that has no branch into each place that calls it; Double is long, and this one place for all
// but the doubling of the sum keeps the code below the limit (see the header of src/p521/yul/P521.yul).
function p521DoubleUnlessInf() {
    if iszero(mload(INF())) { p521Double() }
}

// Whether the element at RD is zero modulo p: its limbs are below 2^200, not carried. One pass of carries, the last
// limb keeping 101 bits and its carry going to limb 0, gives limbs n1, n2, n3 below 2^105, n4 below 2^101 and n0 below
// 2^105 + 2^100, of a number that is D modulo p and below 2 p: it is 0 or p. It is 0 if the limbs are all zero. It is
// p if they are the limbs of p: p has no other limbs here, since n0 is below 2^106 - 1.
function p521IsZeroOf(d0, d1, d2, d3, d4) -> zero {
    let c := d0
    let n0 := and(c, M())
    c := add(d1, shr(105, c))
    let n1 := and(c, M())
    c := add(d2, shr(105, c))
    let n2 := and(c, M())
    c := add(d3, shr(105, c))
    let n3 := and(c, M())
    c := add(d4, shr(105, c))
    let n4 := and(c, M4())
    n0 := add(shr(101, c), n0)
    zero := or(eq(and(and(and(and(n1, n0), or(n4, xor(M(), M4()))), n3), n2), M()), iszero(or(or(or(or(n0, n4), n3), n2), n1)))
}

function p521IsZero() -> zero {
    let c := mload(RD())
    let n0 := and(c, M())
    c := add(mload(add(RD(), 32)), shr(105, c))
    let n1 := and(c, M())
    c := add(mload(add(RD(), 64)), shr(105, c))
    let n2 := and(c, M())
    c := add(mload(add(RD(), 96)), shr(105, c))
    let n3 := and(c, M())
    c := add(mload(add(RD(), 128)), shr(105, c))
    let n4 := and(c, M4())
    n0 := add(shr(101, c), n0)
    zero := or(eq(and(and(and(and(n1, n0), or(n4, xor(M(), M4()))), n3), n2), M()), iszero(or(or(or(or(n0, n4), n3), n2), n1)))
}

// RES = OPA OPB, for operands whose limbs are carried: what a program multiplies outside the routines of points.
function p521Multiply() {
    // RES = OPA OPB
    let b1 := mload(add(OPB(), 32)) let b0 := mload(OPB()) let a3 := mload(add(OPA(), 96))
    let b3 := mload(add(OPB(), 96)) let a1 := mload(add(OPA(), 32)) let b4 := mload(add(OPB(), 128))
    let a0 := mload(OPA()) let a2 := mload(add(OPA(), 64)) let b2 := mload(add(OPB(), 64))
    let a4 := mload(add(OPA(), 128))
    let m.c := add(shl(4, add(add(add(mul(a1, b4), mul(a3, b2)), mul(b1, a4)), mul(a2, b3))), mul(b0, a0))
    let m.l0 := and(m.c, M())
    m.c := shr(105, m.c)
    m.c := add(add(shl(4, add(mul(b3, a3), add(mul(b4, a2), mul(b2, a4)))), add(mul(b1, a0), mul(a1, b0))), m.c)
    let m.l1 := and(m.c, M())
    m.c := shr(105, m.c)
    m.c := add(add(add(mul(a0, b2), mul(b0, a2)), mul(a1, b1)), add(shl(4, add(mul(a3, b4), mul(a4, b3))), m.c))
    mstore(add(RES(), 64), and(m.c, M()))
    m.c := shr(105, m.c)
    m.c := add(add(add(mul(b1, a2), add(mul(a3, b0), add(mul(b3, a0), mul(b2, a1)))), shl(4, mul(a4, b4))), m.c)
    mstore(add(RES(), 96), and(m.c, M()))
    m.c := shr(105, m.c)
    m.c := add(m.c, add(mul(b3, a1), add(mul(b4, a0), add(mul(a2, b2), add(mul(a4, b0), mul(a3, b1))))))
    mstore(add(RES(), 128), and(m.c, M4()))
    m.c := add(m.l0, shr(101, m.c))
    mstore(RES(), and(m.c, M()))
    mstore(add(RES(), 32), add(m.l1, shr(105, m.c)))
}
