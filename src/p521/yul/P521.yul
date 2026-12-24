//@solc steps=es: runs=1000000 ssa=0
// SPDX-License-Identifier: MIT OR Apache-2.0
// ECDSA over NIST P-521, the verification of a signature on a digest (FIPS 186-5, 6.4.2), in Yul: the equivalent of
// src/p521/geas/P521.eas, whose header gives the algorithm and the reasons, and whose notices hold here. The input is 328 bytes,
//
//     Qx (66 bytes) || Qy (66) || r (66) || s (66) || digest (64)
//
// big-endian integers; the output is the word 1 if the signature is one of that digest for that key; if it is
// not, the call reverts with the word 0 (another size, Qx or Qy not below p, Q not on the curve, r or s not in 1 .. n - 1, a signature that does not
// verify, a call of MODEXP that fails).
//
// The same as the geas, step by step: the same memory map (below), the same MODEXP calls (one inverse, four
// squares), the same digits of u1 and u2 (sliding windows of 7 and 5 bits), the table of the odd multiples of G in
// the code and that of Q computed first, the sum from the top bit down from the point at infinity, and the same last
// test (X = r Z^2, then X = (r + n) Z^2 if r < p - n). The field and the points are src/p521/yul/lib/P521Field.yul's (its
// header says how its routines differ from the geas ones: the same limbs, fewer loads and stores); they are
// functions here, called where the geas jumps to them, and %Product is the same copies to OPA and OPB and the call
// of Multiply.
//
// What differs, and why:
// - solc (its optimizer of assembly, at runs=1000000) copies a function without branches into each place that calls
//   it. So the doubling of the sum has its own copy of Double, as the geas has (%P521DoubleInline), without the jump
//   there and back; the table of Q and AddSameX double through p521DoubleUnlessInf, a function with the test of INF
//   (which is 0 there), which holds the one other copy: three copies would be above the limit of 24,576 bytes. Multiply, IsZero and the small functions below are copied the same way.
// - The macros used more than once that are not on the hot path (the limbs of an integer, the comparisons and sums
//   of integers of three words, the squares modulo n, the scan of a scalar) are functions.
// - The scan takes the place of the scalar's last word (its start + 34) and counts down at the top of its loop:
//   solc's code of the geas form was 10% dearer than the geas, this one is 4% cheaper.
// - The success of a MODEXP call is tested in two statements: Yul evaluates the arguments of a function from the
//   right, so and(staticcall(..), eq(returndatasize(), 66)) would read the size before the call.
// - n - 2 and n are one data object: solc places data objects in an order of its own.
//
// Memory, as in the geas (the field's places, RX .. P521_END, are in src/p521/yul/lib/P521Field.yul):
//     0x00           the word returned
//     0x20           INF
//     MX             the input of MODEXP: three lengths, the base, the exponent, the modulus
//     SN .. SB       integers of 66 bytes, each the last 66 bytes of three words (the first 30 are zero)
//     GBUF           an entry of the table of G, as it is in the code
//     DG             the digits of u1 and of u2, together: the bytes 2 i and 2 i + 1 are for the bit i
//     QT             the table of Q: 16 entries of 800 bytes, X, Y, Z, Z^2, Z^3
object "P521" {
    code {
        datacopy(0, dataoffset("P521_deployed"), datasize("P521_deployed"))
        return(0, datasize("P521_deployed"))
    }
    object "P521_deployed" {
        code {
            //@include p521/yul/lib/P521Field.yul

            // The windows: the multiples 1, 3, .., 127 of G and 1, 3, .., 31 of Q.
            function WG() -> w { w := 7 }
            function WQ() -> w { w := 5 }
            function MX() -> a { a := 0x80 }                // 294 bytes
            function SN() -> a { a := 0x200 }               // n
            function SR() -> a { a := 0x260 }               // r
            function SS() -> a { a := 0x2c0 }               // s
            function SE() -> a { a := 0x320 }               // the digest
            function SW() -> a { a := 0x380 }               // w = 1 / (4 s)
            function SNW() -> a { a := 0x3e0 }              // n - w
            function ST() -> a { a := 0x440 }               // a sum, on its way to MODEXP or to a difference
            function SA1() -> a { a := 0x4a0 }              // (e + w)^2, (e - w)^2, (r + w)^2, (r - w)^2
            function SA2() -> a { a := 0x500 }
            function SA3() -> a { a := 0x560 }
            function SA4() -> a { a := 0x5c0 }
            function SU1() -> a { a := 0x620 }              // u1, u2
            function SU2() -> a { a := 0x680 }
            function SB() -> a { a := 0x6e0 }               // r + n
            function GBUF() -> a { a := 0x760 }             // 140 bytes; the word before a limb starts 18 bytes before it
            function DG() -> a { a := 0x800 }               // 2 * 522 bytes, and the word that the last byte starts
            function QT() -> a { a := P521_END() }          // 16 * 800 bytes; its first entry is Q: Qx, Qy, 1, 1, 1
            function QY() -> a { a := add(P521_END(), 160) }
            function LIMB112() -> m { m := 0xffffffffffffffffffffffffffff }   // a limb of the table, 14 bytes
            // The limbs of b, and p - n in two words.
            function B0() -> b { b := 0x1883d2c34f1ef451fd46b503f00 }
            function B1() -> b { b := 0x149bd8b29605e9dd8df839ab9ef }
            function B2() -> b { b := 0x2d226463bc427855864e547b1f }
            function B3() -> b { b := 0x16d0a81dd45b4e4b733662be77 }
            function B4() -> b { b := 0x51953eb9618e1c9a1f929a21a }
            function PN_HI() -> v { v := 0x5 }
            function PN_LO() -> v { v := 0xae79787c40d069948033feb708f65a2fc44a36477663b851449048e16ec79bf6 }

            // The answers.
            function reject() {
                mstore(0, 0)
                revert(0, 32)
            }
            function accept() {
                mstore(0, 1)
                return(0, 32)
            }

            // dst = a b, for carried elements: the copies and the call of %Product.
            function product(dst, a, b) {
                mcopy(OPA(), a, 160)
                mcopy(OPB(), b, 160)
                p521Multiply()
                mcopy(dst, RES(), 160)
            }

            // The integer of 66 bytes at o of the calldata, in limbs at dst: limb i is its bits 105 i to 105 i + 104,
            // read in a word that has them, and limb 4 is all its bits from 420 up, 108 of them (101 if it is below p).
            function limbsOfCalldata(o, dst) {
                mstore(dst, and(calldataload(add(o, 34)), M()))
                mstore(add(dst, 32), and(shr(1, calldataload(add(o, 21))), M()))
                mstore(add(dst, 64), and(shr(2, calldataload(add(o, 8))), M()))
                mstore(add(dst, 96), and(shr(43, calldataload(o)), M()))
                mstore(add(dst, 128), shr(148, calldataload(o)))
            }

            // The same for the integer of 66 bytes at o of memory.
            function limbsOfMemory(o, dst) {
                mstore(dst, and(mload(add(o, 34)), M()))
                mstore(add(dst, 32), and(shr(1, mload(add(o, 21))), M()))
                mstore(add(dst, 64), and(shr(2, mload(add(o, 8))), M()))
                mstore(add(dst, 96), and(shr(43, mload(o)), M()))
                mstore(add(dst, 128), shr(148, mload(o)))
            }

            // Whether the integer whose limbs limbsOfCalldata wrote at reg is not below p: it has a bit from 521 up,
            // or it is p, whose limbs are M four times and M4.
            function notCanonical(reg) -> bad {
                let l4 := mload(add(reg, 128))
                bad := or(shr(101, l4), and(eq(l4, M4()), eq(and(and(and(mload(reg), mload(add(reg, 32))), mload(add(reg, 64))), mload(add(reg, 96))), M())))
            }

            // Whether the integer at slot is above 0 and below n, which is at SN: three words each, compared from
            // the top.
            function inRange(slot) -> ok {
                let less := lt(mload(add(slot, 64)), mload(add(SN(), 64)))
                less := or(lt(mload(add(slot, 32)), mload(add(SN(), 32))), and(eq(mload(add(slot, 32)), mload(add(SN(), 32))), less))
                less := or(lt(mload(slot), mload(SN())), and(eq(mload(slot), mload(SN())), less))
                ok := and(iszero(iszero(or(or(mload(slot), mload(add(slot, 32))), mload(add(slot, 64))))), less)
            }

            // dst = a + b, integers of three words, the sum being below 2^768: the carries of the low word and of
            // the middle one (of its sum, or of the carry added to it: not both) go up.
            function add3(dst, a, b) {
                let al := mload(add(a, 64))
                let lo := add(mload(add(b, 64)), al)
                mstore(add(dst, 64), lo)
                let c0 := lt(lo, al)
                let am := mload(add(a, 32))
                let t := add(mload(add(b, 32)), am)
                let c1 := lt(t, am)
                let mid := add(t, c0)
                mstore(add(dst, 32), mid)
                mstore(dst, add(add(mload(a), mload(b)), add(lt(mid, t), c1)))
            }

            // dst = a - b, integers of three words, a not below b.
            function sub3(dst, a, b) {
                let al := mload(add(a, 64))
                let bl := mload(add(b, 64))
                mstore(add(dst, 64), sub(al, bl))
                let b0 := lt(al, bl)
                let am := mload(add(a, 32))
                let bm := mload(add(b, 32))
                let t := sub(am, bm)
                let b1 := lt(am, bm)
                mstore(add(dst, 32), sub(t, b0))
                mstore(dst, sub(sub(mload(a), mload(b)), add(lt(t, b0), b1)))
            }

            // dst = src^2 mod n, integers of 66 bytes: the lengths, the exponent 2 and n are at MX already, the base
            // goes there, and MODEXP writes the square. Whether the call succeeds and returns 66 bytes.
            function squareModN(dst, src) -> ok {
                mcopy(add(MX(), 96), add(src, 30), 66)
                ok := staticcall(gas(), 5, MX(), 229, add(dst, 30), 66)
                ok := and(eq(returndatasize(), 66), ok)
            }

            // The digits of a scalar of 522 bits, 66 bytes that end at top + 31, for windows of w bits: from the top bit
            // down, a bit that is 0 is passed; at a bit i that is 1, the window is the bits j = max(i - (w - 1), 0) to i,
            // an integer v whose top bit is 1; while v is even it loses its low bit and j goes up by one; then v is odd,
            // the byte j of `digits` is (v >> 1) + 1, the place of v among the odd numbers from 1, and the scan goes on
            // below j. The word read for a bit k ends with the byte of the scalar that has the bit: it starts at
            // top - (k >> 3), top being the start of the scalar + 34.
            // The additions of a bit, after its doubling: the multiple of G that the digit of u1 says, if any, then that
            // of Q. i is twice the bit plus two; the two digits of the bit are two bytes that one word gives.
            function addDigits(i) {
                let d := shr(240, mload(add(sub(DG(), 2), i)))
                if d {
                    // the digit of u1, the high byte: an entry of the table of G, 140 bytes of code, the limbs of x and
                    // of y in 14 bytes each
                    let g := shr(8, d)
                    if g {
                        datacopy(GBUF(), add(dataoffset("GTable"), mul(140, sub(g, 1))), 140)
                        mstore(RX2(), and(mload(sub(GBUF(), 18)), LIMB112()))
                        mstore(add(RX2(), 32), and(mload(sub(GBUF(), 4)), LIMB112()))
                        mstore(add(RX2(), 64), and(mload(add(GBUF(), 10)), LIMB112()))
                        mstore(add(RX2(), 96), and(mload(add(GBUF(), 24)), LIMB112()))
                        mstore(add(RX2(), 128), and(mload(add(GBUF(), 38)), LIMB112()))
                        mstore(RY2(), and(mload(add(GBUF(), 52)), LIMB112()))
                        mstore(add(RY2(), 32), and(mload(add(GBUF(), 66)), LIMB112()))
                        mstore(add(RY2(), 64), and(mload(add(GBUF(), 80)), LIMB112()))
                        mstore(add(RY2(), 96), and(mload(add(GBUF(), 94)), LIMB112()))
                        mstore(add(RY2(), 128), and(mload(add(GBUF(), 108)), LIMB112()))
                        p521AddMixed()
                    }
                    // the digit of u2, the low byte: an entry of the table of Q
                    d := and(d, 255)
                    if d {
                        mcopy(RX2(), add(QT(), mul(800, sub(d, 1))), 800)
                        p521AddFull()
                    }
                }
            }

            function scan(top, digits, w) {
                for { let i := 522 } i { } {
                    i := sub(i, 1)
                    if and(shr(and(i, 7), mload(sub(top, shr(3, i)))), 1) {
                        let j := mul(sub(i, sub(w, 1)), gt(i, sub(w, 2)))
                        let v := and(shr(and(j, 7), mload(sub(top, shr(3, j)))), sub(shl(sub(i, j), 2), 1))
                        for { } iszero(and(v, 1)) { } {
                            v := shr(1, v)
                            j := add(j, 1)
                        }
                        mstore8(add(digits, add(j, j)), add(shr(1, v), 1))
                        i := j
                    }
                }
            }

            // ---- the program. The input is 328 bytes.
            if xor(calldatasize(), 328) { reject() }

            // r, s, the digest and n, each as the last bytes of three words
            calldatacopy(add(SR(), 30), 132, 66)
            calldatacopy(add(SS(), 30), 198, 66)
            calldatacopy(add(SE(), 32), 264, 64)
            datacopy(add(SN(), 30), add(dataoffset("Order"), 66), 66)

            // 0 < r < n and 0 < s < n
            if iszero(and(inRange(SR()), inRange(SS()))) { reject() }

            // Q, in limbs, is the first entry of the table: Qx < p, Qy < p
            limbsOfCalldata(0, QT())
            limbsOfCalldata(66, QY())
            if or(notCanonical(QT()), notCanonical(QY())) { reject() }

            // Q is on the curve: Qy^2 + 3 Qx - Qx^3 - b is zero
            product(T0(), QY(), QY())
            product(T1(), QT(), QT())
            mcopy(OPB(), T1(), 160)
            p521Multiply()
            mstore(RD(), sub(sub(add(add(mload(T0()), mul(3, mload(QT()))), shl(2, M())), mload(RES())), B0()))
            mstore(add(RD(), 32), sub(sub(add(add(mload(add(T0(), 32)), mul(3, mload(add(QT(), 32)))), shl(2, M())), mload(add(RES(), 32))), B1()))
            mstore(add(RD(), 64), sub(sub(add(add(mload(add(T0(), 64)), mul(3, mload(add(QT(), 64)))), shl(2, M())), mload(add(RES(), 64))), B2()))
            mstore(add(RD(), 96), sub(sub(add(add(mload(add(T0(), 96)), mul(3, mload(add(QT(), 96)))), shl(2, M())), mload(add(RES(), 96))), B3()))
            mstore(add(RD(), 128), sub(sub(add(add(mload(add(T0(), 128)), mul(3, mload(add(QT(), 128)))), shl(2, M4())), mload(add(RES(), 128))), B4()))
            if iszero(p521IsZero()) { reject() }

            // Q has z = 1, whose square and cube are 1
            mstore(add(QT(), 320), 1)
            mstore(add(QT(), 480), 1)
            mstore(add(QT(), 640), 1)

            // ---- the scalars. w = (4 s)^(n - 2) mod n: MODEXP of 66, 66, 66, 4 s, n - 2, n
            mstore(MX(), 66)
            mstore(add(MX(), 32), 66)
            {
                let lo := mload(add(SS(), 64))
                let mid := mload(add(SS(), 32))
                mstore(add(MX(), 66), or(shl(2, mload(SS())), shr(254, mid)))
                mstore(add(MX(), 98), or(shl(2, mid), shr(254, lo)))
                mstore(add(MX(), 130), shl(2, lo))
            }
            mstore(add(MX(), 64), 66)
            datacopy(add(MX(), 162), dataoffset("Order"), 132)
            let ok := staticcall(gas(), 5, MX(), 294, add(SW(), 30), 66)
            ok := and(eq(returndatasize(), 66), ok)
            // then squares modulo n: MODEXP of 66, 1, 66, a base, 2, n
            mstore(add(MX(), 32), 1)
            mstore8(add(MX(), 162), 2)
            mcopy(add(MX(), 163), add(SN(), 30), 66)
            // 4 e w = (e + w)^2 - (e - w)^2 and 4 r w = (r + w)^2 - (r - w)^2, n - w being -w
            sub3(SNW(), SN(), SW())
            add3(ST(), SE(), SW())
            ok := and(squareModN(SA1(), ST()), ok)
            add3(ST(), SE(), SNW())
            ok := and(squareModN(SA2(), ST()), ok)
            add3(ST(), SR(), SW())
            ok := and(squareModN(SA3(), ST()), ok)
            add3(ST(), SR(), SNW())
            ok := and(squareModN(SA4(), ST()), ok)
            if iszero(ok) { reject() }
            // u1 = a1 + n - a2 and u2 = a3 + n - a4: e / s and r / s modulo n, above 0 and below 2 n
            add3(ST(), SA1(), SN())
            sub3(SU1(), ST(), SA2())
            add3(ST(), SA3(), SN())
            sub3(SU2(), ST(), SA4())
            // their digits
            scan(add(SU1(), 64), DG(), WG())
            scan(add(SU2(), 64), add(DG(), 1), WQ())

            // ---- the table of Q: 2 Q is the operand, with the square and the cube of its z
            mcopy(RX(), QT(), 480)
            p521DoubleUnlessInf()
            mcopy(RX2(), RX(), 480)
            product(RZZ2(), RZ(), RZ())
            product(RZZZ2(), RZ(), RZZ2())
            // from Q, each entry is the one before plus 2 Q
            mcopy(RX(), QT(), 480)
            for { let q := add(QT(), 800) } xor(q, add(QT(), 12800)) { q := add(800, q) } {
                p521AddFull()
                mcopy(q, RX(), 480)
                mcopy(OPA(), RZ(), 160)
                mcopy(OPB(), RZ(), 160)
                p521Multiply()
                mcopy(add(q, 480), RES(), 160)
                mcopy(OPA(), RES(), 160)
                p521Multiply()
                mcopy(add(q, 640), RES(), 160)
            }

            // ---- u1 G + u2 Q, from the point at infinity, from the top bit down: i is twice the bit plus two. While the
            // sum is the point at infinity it is not doubled; once it is a point, it is doubled at each bit. (If a sum of
            // opposite points makes it the point at infinity again, the doubling of the old point is of no use and does
            // no harm: the next addition starts from the other point, and the last test refuses INF.)
            mstore(INF(), 1)
            let i := 1044
            for { } i { } {
                addDigits(i)
                i := sub(i, 2)
                if iszero(mload(INF())) { break }
            }
            for { } i { i := sub(i, 2) } {
                p521Double()
                addDigits(i)
            }

            // ---- the point (X, Y, Z) has x = X / Z^2. It is not the point at infinity,
            if mload(INF()) { reject() }
            // and x is r: X - r Z^2 is zero,
            product(T0(), RZ(), RZ())
            limbsOfCalldata(132, OPA())
            mcopy(OPB(), T0(), 160)
            p521Multiply()
            differenceX()
            if p521IsZero() { accept() }
            // or x is r + n, which is below p if r < p - n: X - (r + n) Z^2 is zero
            if iszero(and(or(lt(mload(add(SR(), 32)), PN_HI()), and(eq(mload(add(SR(), 32)), PN_HI()), lt(mload(add(SR(), 64)), PN_LO()))), iszero(mload(SR())))) { reject() }
            add3(SB(), SR(), SN())
            limbsOfMemory(add(SB(), 30), OPA())
            p521Multiply()
            differenceX()
            if p521IsZero() { accept() }
            reject()

            // RD = X - RES: X + 2 p - RES, limb by limb.
            function differenceX() {
                mstore(RD(), sub(add(mload(RX()), shl(1, M())), mload(RES())))
                mstore(add(RD(), 32), sub(add(mload(add(RX(), 32)), shl(1, M())), mload(add(RES(), 32))))
                mstore(add(RD(), 64), sub(add(mload(add(RX(), 64)), shl(1, M())), mload(add(RES(), 64))))
                mstore(add(RD(), 96), sub(add(mload(add(RX(), 96)), shl(1, M())), mload(add(RES(), 96))))
                mstore(add(RD(), 128), sub(add(mload(add(RX(), 128)), shl(1, M4())), mload(add(RES(), 128))))
            }
        }
        // n - 2 and n, 66 bytes each: the exponent and the modulus of the inverse.
        data "Order" hex"01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138640701fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
        //@include p521/yul/lib/P521Table.data.yul
    }
}
