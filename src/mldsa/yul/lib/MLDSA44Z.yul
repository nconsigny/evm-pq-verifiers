// SPDX-License-Identifier: MIT
// The reading of z for src/mldsa/44/yul/MLDSA44J2.yul, in Yul: src/mldsa/geas/lib/MLDSA44KZ.eas's constants and products, whose header says what they
// are and why (zfields: the products of twelve fields; zlast: those of the four last fields of a polynomial).
//
// The constants and the method are ZKNoxHQ/ETHDILITHIUM's (branch perf/mldsa-evm-kernels, commit b530378:
// _unpackZRotCalldata44 of src/ZKNOX_dilithium_core_dot.sol), ported: its Solidity is not here, its numbers are.
//
// Copyright (C) 2026 - ZKNOX
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
// documentation files (the "Software"), to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and
// to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions
// of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
// THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
// CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
// IN THE SOFTWARE.
function Z_WINDOW() -> v { v := 27 }     // the bytes of twelve fields
function Z_SRC() -> v { v := 6 }         // a polynomial is read from that many bytes before it
function Z_TAIL() -> v { v := 4 }        // and its last word, after 21 windows, from there
function Z_S1() -> v { v := 36 }         // where the fields of the second word of a window are in a lane
function Z_S2() -> v { v := 18 }         // and those of the third
function Z_CA() -> v { v := 0x7ffb0ffec3ffb1007ffb0ffec3ffb1007ffb0ffec3ffb1007ffb0ffec3ffb1 }
function Z_CB() -> v { v := 0x3ffb1ffec7ffb1003ffb1ffec7ffb1003ffb1ffec7ffb1003ffb1ffec7ffb1 }
function Z_CA_TAIL() -> v { v := 0x8000100003ffb1008000100003ffb1008000100003ffb1008000100003ffb1 }
function Z_CB_TAIL() -> v { v := 0x3ffb1ffec7ffb1003ffb1ffec7ffb1003ffb1ffec7ffb1003ffb1ffec7ffb1 }
function Z_FLAGS() -> v { v := 0x40001000040000004000100004000000400010000400000040001000040000 }
function zfields(w) -> g {
    g := add(and(0x3fc000000000000000000ffffc00000000000fff0000000000000000000000, mul(0x40000000004000000040000000000100000000000000, and(0xff0000ffff3fff0000, w))),
         add(and(0x3ff000000003003f0000000000000000000000fc00000000000000000000, mul(0x400000000001000000000000000001040000, and(0xc0000000000000000000ffff0000fc00000000000000, w))),
         add(and(0xffffc0000000000000003ffff0000000000000000003ffff000000000, mulmod(and(0xf0003fff0000ffff000300000000000000000000c000ffff, w), 0x100000001000000010000000000000000000000000000000000000, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)),
         add(and(0x3fffc0000000000000000000000000003ffc00000000ffffc0000, mulmod(and(0xfff0000ffff0000000000000000ff0003ff000000000000, w), 0x40000000400000000000040000000000000004000000000000, 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffff)),
             and(0xfff000000000003ffff00000003f000000000003ffff, mulmod(and(0xff00ffff0000000000000000fffcffff000000000000000000000000, w), 0x100000000000000000000000000000010000000000040000, 0x3ffffffffffffffffffffffffffffffffffffffffffffffffff))))))
}
function zlast(w) -> g {
    g := add(and(0x3fffc000000000003fff0000000000003ffc0000000000003ff00, mulmod(and(0x3ff0fff3fffffff00000000000000000000000000000000000000000000, w), 0x10000000000000000000400000000000000000010000040000, not(0))),
             and(0x3000000000000000f000000000000003f00000000000000ff, mulmod(and(0xff00fc00f000c000000000000000000000000000000000000000000000000000, w), 0x4000000000000000000100000000000000000004000000000000000000100, not(0))))
}
