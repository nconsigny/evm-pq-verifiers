// SPDX-License-Identifier: MIT
// The reading of z for src/mldsa/65/yul/MLDSA65J2.yul and src/mldsa/87/yul/MLDSA87J2.yul, in Yul: the constants and products of
// src/mldsa/geas/lib/MLDSA65KZ.eas and MLDSA87KZ.eas, whose header says what they are and why (zfields: the products of twelve
// fields; zlast: those of the four last fields of a polynomial).
//
// The constants and the method are ZKNoxHQ/ETHDILITHIUM's (branch perf/mldsa-evm-kernels, commit b530378:
// _unpackZRotCalldata65 of src/ZKNOX_dilithium65_core_dot.sol), ported: its Solidity is not here, its numbers are.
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
function Z_WINDOW() -> v { v := 30 }     // the bytes of twelve fields
function Z_SRC() -> v { v := 3 }         // a polynomial is read from that many bytes before it
function Z_TAIL() -> v { v := 1 }        // and its last word, after 21 windows, from there
function Z_S1() -> v { v := 20 }         // where the fields of the second word of a window are in a lane
function Z_S2() -> v { v := 40 }         // and those of the third
function Z_FLAGS() -> v { v := 0x1000010000100000100001000010000010000100001000001000010000100000 }
function zfields(w) -> g {
    g := add(and(0xfffff00000000000ff00000fff00000000000fffff00000, mulmod(and(0xffffffff00000000000000000000ffff0fff0000, w), 0x1000000000010000000100000000001000000000000000000000, 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)),
         add(and(0xffff0ffff0ffff0000000000000000000000000000000000f00000000000000, mul(0x100000000000000000000000010000000000000000000000001000000100, and(0xffff0000000000000000ffff0000000f00000000ffff, w))),
         add(and(0xf0000f0000f000000fffff0000000000000000000000000000000000000, mul(0x1000000000000000000000000100000000001000000010000010, and(0xf000000000000000ff00ffff0000000000000000f0000000, w))),
         add(and(0xff000fffff00000fff00000000000f0000, mulmod(and(0xffffff00000000000000000000ff000000000000fff0000000000000, w), 0x1000000000000010000000000000000001000000000010000000000000, 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)),
             and(0xfff0000000000000ff00000ffff000000ffff, mulmod(and(0xffff000000ff0fff000000000000000000000000ffff0000000000000000, w), 0x10001000000000000000000100000000000000000000000000100000000, not(0)))))))
}
function zlast(w) -> g {
    g := add(and(0xfffff000000000000000000000000000fffff0000000000000000, mulmod(and(0xf000ffff0000fff000ff0000000000000000000000000000000000000000, w), 0x100000001000000000100000001000, not(0))),
             and(0xfffff000000000000000000000000000fffff, mulmod(and(0xff000fff0000ffff000f00000000000000000000000000000000000000000000, w), 0x100000001000000000000000000000000000000000000010000000100, not(0))))
}
