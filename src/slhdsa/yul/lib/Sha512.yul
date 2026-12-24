// SPDX-License-Identifier: MIT OR Apache-2.0
// SHA-512, which the EVM has no precompile for, in Yul: the compression function of FIPS 180-4, the equivalent of
// src/slhdsa/geas/lib/Sha512.eas, whose header says what is done otherwise than a plain reading of the standard, and why it is the
// same function: the rotations as shifts of a product, sums that are not masked, the schedule two words at once. The
// formulas and the memory are the same. What differs is what solc decides: the stack. The routine is the one place of
// these programs where solc keeps it better than the geas does, by 5 gas a round (it adds each round up on h itself,
// brought to the top by a swap, where the geas adds on a copy and drops h). It writes the masks and C as literals where
// the geas has them on the stack, for the same gas and 5.5 kB of code more.
//
//     sha512Init()      writes the initial hash value of SHA-512 as the state
//     sha512Block(p)    compresses the 128 bytes of memory at p into the state
//
// The program that includes this file defines two places of memory:
//
//     SHA_ST()    the state: 8 words, each holding one of the 8 words of 64 bits of the hash value, below 2^64
//     SHA_W()     1280 bytes that sha512Block writes, and the 16 bytes before them, which it reads and which may hold
//                 anything: the 80 words of the message schedule, 16 bytes each (8 zero bytes, then the word)
//
// The functions of one expression are inlined by solc (the step `e` of its optimizer); sha512Block is called.

function M() -> v { v := 0xffffffffffffffff }                                  // the low 64 bits
function MM() -> v { v := 0xffffffffffffffff0000000000000000ffffffffffffffff } // those of each half of a word
function C() -> v { v := 0x10000000000000001 }                                 // what doubles a word of 64 bits, or two

function state(i) -> at { at := add(SHA_ST(), mul(32, i)) }
// The words t and t + 1 of the schedule, each at the bottom of a half; and the word t in the low 64 bits, below others.
function pair(t) -> at { at := add(SHA_W(), mul(16, t)) }
function word(t) -> w { w := mload(sub(pair(t), 16)) }

// A word of 64 bits twice, of which the shifts are its rotations; the sums S0 and S1 of FIPS 180-4 of such an x; Ch and
// Maj; and its s0 and s1, for the two words of x, y being C x.
function twice(v) -> x { x := mul(and(v, M()), C()) }
function S0(x) -> s { s := shr(28, xor(shr(6, xor(shr(5, x), x)), x)) }
function S1(x) -> s { s := shr(14, xor(shr(4, xor(shr(23, x), x)), x)) }
function ch(e, f, g) -> v { v := xor(g, and(e, xor(f, g))) }
function maj(a, b, c) -> v { v := or(and(a, b), and(c, or(a, b))) }
function s0(x, y) -> s { s := and(xor(shr(7, x), shr(1, xor(shr(7, y), y))), MM()) }
function s1(x, y) -> s { s := and(xor(shr(6, x), shr(19, xor(shr(42, y), y))), MM()) }

function sha512Init() {
    mstore(state(0), 0x6a09e667f3bcc908)
    mstore(state(1), 0xbb67ae8584caa73b)
    mstore(state(2), 0x3c6ef372fe94f82b)
    mstore(state(3), 0xa54ff53a5f1d36f1)
    mstore(state(4), 0x510e527fade682d1)
    mstore(state(5), 0x9b05688c2b3e6c1f)
    mstore(state(6), 0x1f83d9abfb41bd6b)
    mstore(state(7), 0x5be0cd19137e2179)
}

function sha512Block(p) {
    // the 16 words of the block, two by two
    { let x := shr(128, mload(p))  mstore(pair(0), and(or(shl(64, x), x), MM())) }
    { let x := shr(128, mload(add(p, 16)))  mstore(pair(2), and(or(shl(64, x), x), MM())) }
    { let x := shr(128, mload(add(p, 32)))  mstore(pair(4), and(or(shl(64, x), x), MM())) }
    { let x := shr(128, mload(add(p, 48)))  mstore(pair(6), and(or(shl(64, x), x), MM())) }
    { let x := shr(128, mload(add(p, 64)))  mstore(pair(8), and(or(shl(64, x), x), MM())) }
    { let x := shr(128, mload(add(p, 80)))  mstore(pair(10), and(or(shl(64, x), x), MM())) }
    { let x := shr(128, mload(add(p, 96)))  mstore(pair(12), and(or(shl(64, x), x), MM())) }
    { let x := shr(128, mload(add(p, 112)))  mstore(pair(14), and(or(shl(64, x), x), MM())) }
    // the 64 others: the words t and t + 1 are s0(w[t - 15]) + s1(w[t - 2]) + w[t - 7] + w[t - 16], and one further
    {
        let x := mload(pair(1))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(14))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(16), and(add(mload(pair(0)), add(mload(pair(9)), s)), MM()))
    }
    {
        let x := mload(pair(3))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(16))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(18), and(add(mload(pair(2)), add(mload(pair(11)), s)), MM()))
    }
    {
        let x := mload(pair(5))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(18))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(20), and(add(mload(pair(4)), add(mload(pair(13)), s)), MM()))
    }
    {
        let x := mload(pair(7))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(20))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(22), and(add(mload(pair(6)), add(mload(pair(15)), s)), MM()))
    }
    {
        let x := mload(pair(9))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(22))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(24), and(add(mload(pair(8)), add(mload(pair(17)), s)), MM()))
    }
    {
        let x := mload(pair(11))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(24))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(26), and(add(mload(pair(10)), add(mload(pair(19)), s)), MM()))
    }
    {
        let x := mload(pair(13))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(26))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(28), and(add(mload(pair(12)), add(mload(pair(21)), s)), MM()))
    }
    {
        let x := mload(pair(15))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(28))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(30), and(add(mload(pair(14)), add(mload(pair(23)), s)), MM()))
    }
    {
        let x := mload(pair(17))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(30))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(32), and(add(mload(pair(16)), add(mload(pair(25)), s)), MM()))
    }
    {
        let x := mload(pair(19))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(32))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(34), and(add(mload(pair(18)), add(mload(pair(27)), s)), MM()))
    }
    {
        let x := mload(pair(21))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(34))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(36), and(add(mload(pair(20)), add(mload(pair(29)), s)), MM()))
    }
    {
        let x := mload(pair(23))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(36))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(38), and(add(mload(pair(22)), add(mload(pair(31)), s)), MM()))
    }
    {
        let x := mload(pair(25))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(38))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(40), and(add(mload(pair(24)), add(mload(pair(33)), s)), MM()))
    }
    {
        let x := mload(pair(27))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(40))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(42), and(add(mload(pair(26)), add(mload(pair(35)), s)), MM()))
    }
    {
        let x := mload(pair(29))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(42))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(44), and(add(mload(pair(28)), add(mload(pair(37)), s)), MM()))
    }
    {
        let x := mload(pair(31))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(44))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(46), and(add(mload(pair(30)), add(mload(pair(39)), s)), MM()))
    }
    {
        let x := mload(pair(33))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(46))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(48), and(add(mload(pair(32)), add(mload(pair(41)), s)), MM()))
    }
    {
        let x := mload(pair(35))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(48))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(50), and(add(mload(pair(34)), add(mload(pair(43)), s)), MM()))
    }
    {
        let x := mload(pair(37))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(50))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(52), and(add(mload(pair(36)), add(mload(pair(45)), s)), MM()))
    }
    {
        let x := mload(pair(39))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(52))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(54), and(add(mload(pair(38)), add(mload(pair(47)), s)), MM()))
    }
    {
        let x := mload(pair(41))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(54))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(56), and(add(mload(pair(40)), add(mload(pair(49)), s)), MM()))
    }
    {
        let x := mload(pair(43))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(56))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(58), and(add(mload(pair(42)), add(mload(pair(51)), s)), MM()))
    }
    {
        let x := mload(pair(45))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(58))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(60), and(add(mload(pair(44)), add(mload(pair(53)), s)), MM()))
    }
    {
        let x := mload(pair(47))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(60))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(62), and(add(mload(pair(46)), add(mload(pair(55)), s)), MM()))
    }
    {
        let x := mload(pair(49))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(62))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(64), and(add(mload(pair(48)), add(mload(pair(57)), s)), MM()))
    }
    {
        let x := mload(pair(51))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(64))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(66), and(add(mload(pair(50)), add(mload(pair(59)), s)), MM()))
    }
    {
        let x := mload(pair(53))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(66))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(68), and(add(mload(pair(52)), add(mload(pair(61)), s)), MM()))
    }
    {
        let x := mload(pair(55))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(68))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(70), and(add(mload(pair(54)), add(mload(pair(63)), s)), MM()))
    }
    {
        let x := mload(pair(57))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(70))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(72), and(add(mload(pair(56)), add(mload(pair(65)), s)), MM()))
    }
    {
        let x := mload(pair(59))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(72))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(74), and(add(mload(pair(58)), add(mload(pair(67)), s)), MM()))
    }
    {
        let x := mload(pair(61))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(74))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(76), and(add(mload(pair(60)), add(mload(pair(69)), s)), MM()))
    }
    {
        let x := mload(pair(63))  let y := mul(x, C())  let s := s0(x, y)
        x := mload(pair(76))  y := mul(x, C())  s := add(s1(x, y), s)
        mstore(pair(78), and(add(mload(pair(62)), add(mload(pair(71)), s)), MM()))
    }
    let a := mload(state(0))
    let b := mload(state(1))
    let c := mload(state(2))
    let d := mload(state(3))
    let e := mload(state(4))
    let f := mload(state(5))
    let g := mload(state(6))
    let h := mload(state(7))
    let x
    // The 80 rounds. Each adds h + w[t] + K[t] + Ch(e, f, g) + S1(e) on h, adds it to d, then Maj(a, b, c) + S0(a) to
    // it; and the next one reads the variables one place further.
    x := twice(e)  h := add(h, add(word(0), add(0x428a2f98d728ae22, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(1), add(0x7137449123ef65cd, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(2), add(0xb5c0fbcfec4d3b2f, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(3), add(0xe9b5dba58189dbbc, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(4), add(0x3956c25bf348b538, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(5), add(0x59f111f1b605d019, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(6), add(0x923f82a4af194f9b, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(7), add(0xab1c5ed5da6d8118, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(8), add(0xd807aa98a3030242, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(9), add(0x12835b0145706fbe, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(10), add(0x243185be4ee4b28c, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(11), add(0x550c7dc3d5ffb4e2, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(12), add(0x72be5d74f27b896f, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(13), add(0x80deb1fe3b1696b1, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(14), add(0x9bdc06a725c71235, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(15), add(0xc19bf174cf692694, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(16), add(0xe49b69c19ef14ad2, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(17), add(0xefbe4786384f25e3, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(18), add(0x0fc19dc68b8cd5b5, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(19), add(0x240ca1cc77ac9c65, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(20), add(0x2de92c6f592b0275, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(21), add(0x4a7484aa6ea6e483, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(22), add(0x5cb0a9dcbd41fbd4, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(23), add(0x76f988da831153b5, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(24), add(0x983e5152ee66dfab, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(25), add(0xa831c66d2db43210, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(26), add(0xb00327c898fb213f, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(27), add(0xbf597fc7beef0ee4, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(28), add(0xc6e00bf33da88fc2, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(29), add(0xd5a79147930aa725, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(30), add(0x06ca6351e003826f, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(31), add(0x142929670a0e6e70, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(32), add(0x27b70a8546d22ffc, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(33), add(0x2e1b21385c26c926, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(34), add(0x4d2c6dfc5ac42aed, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(35), add(0x53380d139d95b3df, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(36), add(0x650a73548baf63de, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(37), add(0x766a0abb3c77b2a8, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(38), add(0x81c2c92e47edaee6, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(39), add(0x92722c851482353b, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(40), add(0xa2bfe8a14cf10364, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(41), add(0xa81a664bbc423001, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(42), add(0xc24b8b70d0f89791, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(43), add(0xc76c51a30654be30, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(44), add(0xd192e819d6ef5218, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(45), add(0xd69906245565a910, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(46), add(0xf40e35855771202a, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(47), add(0x106aa07032bbd1b8, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(48), add(0x19a4c116b8d2d0c8, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(49), add(0x1e376c085141ab53, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(50), add(0x2748774cdf8eeb99, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(51), add(0x34b0bcb5e19b48a8, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(52), add(0x391c0cb3c5c95a63, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(53), add(0x4ed8aa4ae3418acb, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(54), add(0x5b9cca4f7763e373, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(55), add(0x682e6ff3d6b2b8a3, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(56), add(0x748f82ee5defb2fc, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(57), add(0x78a5636f43172f60, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(58), add(0x84c87814a1f0ab72, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(59), add(0x8cc702081a6439ec, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(60), add(0x90befffa23631e28, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(61), add(0xa4506cebde82bde9, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(62), add(0xbef9a3f7b2c67915, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(63), add(0xc67178f2e372532b, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(64), add(0xca273eceea26619c, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(65), add(0xd186b8c721c0c207, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(66), add(0xeada7dd6cde0eb1e, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(67), add(0xf57d4f7fee6ed178, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(68), add(0x06f067aa72176fba, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(69), add(0x0a637dc5a2c898a6, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(70), add(0x113f9804bef90dae, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(71), add(0x1b710b35131c471b, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    x := twice(e)  h := add(h, add(word(72), add(0x28db77f523047d84, add(ch(e, f, g), S1(x)))))  d := add(d, h)
    x := twice(a)  h := add(h, add(maj(a, b, c), S0(x)))
    x := twice(d)  g := add(g, add(word(73), add(0x32caab7b40c72493, add(ch(d, e, f), S1(x)))))  c := add(c, g)
    x := twice(h)  g := add(g, add(maj(h, a, b), S0(x)))
    x := twice(c)  f := add(f, add(word(74), add(0x3c9ebe0a15c9bebc, add(ch(c, d, e), S1(x)))))  b := add(b, f)
    x := twice(g)  f := add(f, add(maj(g, h, a), S0(x)))
    x := twice(b)  e := add(e, add(word(75), add(0x431d67c49c100d4c, add(ch(b, c, d), S1(x)))))  a := add(a, e)
    x := twice(f)  e := add(e, add(maj(f, g, h), S0(x)))
    x := twice(a)  d := add(d, add(word(76), add(0x4cc5d4becb3e42b6, add(ch(a, b, c), S1(x)))))  h := add(h, d)
    x := twice(e)  d := add(d, add(maj(e, f, g), S0(x)))
    x := twice(h)  c := add(c, add(word(77), add(0x597f299cfc657e2a, add(ch(h, a, b), S1(x)))))  g := add(g, c)
    x := twice(d)  c := add(c, add(maj(d, e, f), S0(x)))
    x := twice(g)  b := add(b, add(word(78), add(0x5fcb6fab3ad6faec, add(ch(g, h, a), S1(x)))))  f := add(f, b)
    x := twice(c)  b := add(b, add(maj(c, d, e), S0(x)))
    x := twice(f)  a := add(a, add(word(79), add(0x6c44198c4a475817, add(ch(f, g, h), S1(x)))))  e := add(e, a)
    x := twice(b)  a := add(a, add(maj(b, c, d), S0(x)))
    mstore(state(0), and(add(mload(state(0)), a), M()))
    mstore(state(1), and(add(mload(state(1)), b), M()))
    mstore(state(2), and(add(mload(state(2)), c), M()))
    mstore(state(3), and(add(mload(state(3)), d), M()))
    mstore(state(4), and(add(mload(state(4)), e), M()))
    mstore(state(5), and(add(mload(state(5)), f), M()))
    mstore(state(6), and(add(mload(state(6)), g), M()))
    mstore(state(7), and(add(mload(state(7)), h), M()))
}
