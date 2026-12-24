// SPDX-License-Identifier: MIT
// A chain of a one-time key of SLH-DSA with SHA-2 (chain of FIPS 205), in Yul, for the verifiers SLHDSA128s2, SLHDSA192s
// and SHRINCS. The program that includes this file defines N(), the bytes of a hash value.
//
// What a step does is from ParallaxProtocol/slh-dsa-sha2-128s-evm (src/SlhDsaSha2_128sVerifier.yul, MIT):
//
//     Copyright (c) 2026 The Parallax Protocol contributors
//
// and so in src/slhdsa/geas/lib/SLHDSA2Core.eas: the flag of a call, 1, is the place of the input of the next, or the position 1;
// returndatasize() is 32; the last step returns its value to the place of the chain's end.
//
// What is not as there: the geas enters the 15 steps, straight code, by a jump that it computes from the digit. Yul has
// no such jump (Parallax's program has it by `verbatim`, which is not used here). Here four comparisons find the digit,
// and each of the 16 cases has the steps that are left, written out: 120 steps, 2.2 kB, once for all the chains.
// With a loop over the steps SLHDSA128s2 takes 11% more gas, with cases that share the steps that follow them 9%.

// The region W, which a step hashes: PK.seed (16 or 24 bytes) and zeros, 64 bytes; an address, 22 bytes; a value, N().
// It is at 1, so that the flag of a call that succeeded is its place.
function W() -> v { v := 1 }
function W_ADRS() -> v { v := 55 }          // the word that the address is the low 22 bytes of
function CHAIN_BYTE() -> v { v := 82 }      // the low byte of the number of a chain,
function STEP_BYTE() -> v { v := 86 }       // and that of the position of a step
function PAYLOAD() -> v { v := 87 }
function STEP_BYTES() -> v { v := add(86, N()) }

// A step, on the region at `from`: F returns its 32 bytes, of which N() are the value, to where the value was, lastF its
// value to `to`.
function F(from) -> ok { ok := staticcall(gas(), 2, from, STEP_BYTES(), PAYLOAD(), returndatasize()) }
function lastF(from, to) -> ok { ok := staticcall(gas(), 2, from, STEP_BYTES(), to, N()) }

// The chain c, whose value is at `to`, from its digit to 15, the address of the one-time key being in W. The digit is the
// high 4 bits of the byte `lane` of `digits`; the low 4 may be anything, a comparison with a multiple of 16 does not see
// them. The end takes the place of the value; a chain whose digit is 15 has no step. The order of the parameters is
// the one that costs the least swaps.
function chain(c, lane, digits, to) {
    mstore8(CHAIN_BYTE(), c)
    let d := byte(lane, digits)
    mstore(PAYLOAD(), mload(to))
    if lt(d, 0x80) {
        if lt(d, 0x40) {
            if lt(d, 0x20) {
                if lt(d, 0x10) {
                    // digit 0
                    mstore8(STEP_BYTE(), 0)
                    let ok := F(1)
                    mstore8(STEP_BYTE(), ok)
                    ok := F(1)
                    mstore8(STEP_BYTE(), 2)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 3)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 4)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 5)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 6)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 7)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 8)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 9)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 10)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 11)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 12)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 13)
                    ok := F(ok)
                    mstore8(STEP_BYTE(), 14)
                    pop(lastF(ok, to))
                    leave
                }
                // digit 1
                mstore8(STEP_BYTE(), 1)
                let ok := F(1)
                mstore8(STEP_BYTE(), 2)
                ok := F(ok)
                mstore8(STEP_BYTE(), 3)
                ok := F(ok)
                mstore8(STEP_BYTE(), 4)
                ok := F(ok)
                mstore8(STEP_BYTE(), 5)
                ok := F(ok)
                mstore8(STEP_BYTE(), 6)
                ok := F(ok)
                mstore8(STEP_BYTE(), 7)
                ok := F(ok)
                mstore8(STEP_BYTE(), 8)
                ok := F(ok)
                mstore8(STEP_BYTE(), 9)
                ok := F(ok)
                mstore8(STEP_BYTE(), 10)
                ok := F(ok)
                mstore8(STEP_BYTE(), 11)
                ok := F(ok)
                mstore8(STEP_BYTE(), 12)
                ok := F(ok)
                mstore8(STEP_BYTE(), 13)
                ok := F(ok)
                mstore8(STEP_BYTE(), 14)
                pop(lastF(ok, to))
                leave
            }
            if lt(d, 0x30) {
                // digit 2
                mstore8(STEP_BYTE(), 2)
                let ok := F(1)
                mstore8(STEP_BYTE(), 3)
                ok := F(ok)
                mstore8(STEP_BYTE(), 4)
                ok := F(ok)
                mstore8(STEP_BYTE(), 5)
                ok := F(ok)
                mstore8(STEP_BYTE(), 6)
                ok := F(ok)
                mstore8(STEP_BYTE(), 7)
                ok := F(ok)
                mstore8(STEP_BYTE(), 8)
                ok := F(ok)
                mstore8(STEP_BYTE(), 9)
                ok := F(ok)
                mstore8(STEP_BYTE(), 10)
                ok := F(ok)
                mstore8(STEP_BYTE(), 11)
                ok := F(ok)
                mstore8(STEP_BYTE(), 12)
                ok := F(ok)
                mstore8(STEP_BYTE(), 13)
                ok := F(ok)
                mstore8(STEP_BYTE(), 14)
                pop(lastF(ok, to))
                leave
            }
            // digit 3
            mstore8(STEP_BYTE(), 3)
            let ok := F(1)
            mstore8(STEP_BYTE(), 4)
            ok := F(ok)
            mstore8(STEP_BYTE(), 5)
            ok := F(ok)
            mstore8(STEP_BYTE(), 6)
            ok := F(ok)
            mstore8(STEP_BYTE(), 7)
            ok := F(ok)
            mstore8(STEP_BYTE(), 8)
            ok := F(ok)
            mstore8(STEP_BYTE(), 9)
            ok := F(ok)
            mstore8(STEP_BYTE(), 10)
            ok := F(ok)
            mstore8(STEP_BYTE(), 11)
            ok := F(ok)
            mstore8(STEP_BYTE(), 12)
            ok := F(ok)
            mstore8(STEP_BYTE(), 13)
            ok := F(ok)
            mstore8(STEP_BYTE(), 14)
            pop(lastF(ok, to))
            leave
        }
        if lt(d, 0x60) {
            if lt(d, 0x50) {
                // digit 4
                mstore8(STEP_BYTE(), 4)
                let ok := F(1)
                mstore8(STEP_BYTE(), 5)
                ok := F(ok)
                mstore8(STEP_BYTE(), 6)
                ok := F(ok)
                mstore8(STEP_BYTE(), 7)
                ok := F(ok)
                mstore8(STEP_BYTE(), 8)
                ok := F(ok)
                mstore8(STEP_BYTE(), 9)
                ok := F(ok)
                mstore8(STEP_BYTE(), 10)
                ok := F(ok)
                mstore8(STEP_BYTE(), 11)
                ok := F(ok)
                mstore8(STEP_BYTE(), 12)
                ok := F(ok)
                mstore8(STEP_BYTE(), 13)
                ok := F(ok)
                mstore8(STEP_BYTE(), 14)
                pop(lastF(ok, to))
                leave
            }
            // digit 5
            mstore8(STEP_BYTE(), 5)
            let ok := F(1)
            mstore8(STEP_BYTE(), 6)
            ok := F(ok)
            mstore8(STEP_BYTE(), 7)
            ok := F(ok)
            mstore8(STEP_BYTE(), 8)
            ok := F(ok)
            mstore8(STEP_BYTE(), 9)
            ok := F(ok)
            mstore8(STEP_BYTE(), 10)
            ok := F(ok)
            mstore8(STEP_BYTE(), 11)
            ok := F(ok)
            mstore8(STEP_BYTE(), 12)
            ok := F(ok)
            mstore8(STEP_BYTE(), 13)
            ok := F(ok)
            mstore8(STEP_BYTE(), 14)
            pop(lastF(ok, to))
            leave
        }
        if lt(d, 0x70) {
            // digit 6
            mstore8(STEP_BYTE(), 6)
            let ok := F(1)
            mstore8(STEP_BYTE(), 7)
            ok := F(ok)
            mstore8(STEP_BYTE(), 8)
            ok := F(ok)
            mstore8(STEP_BYTE(), 9)
            ok := F(ok)
            mstore8(STEP_BYTE(), 10)
            ok := F(ok)
            mstore8(STEP_BYTE(), 11)
            ok := F(ok)
            mstore8(STEP_BYTE(), 12)
            ok := F(ok)
            mstore8(STEP_BYTE(), 13)
            ok := F(ok)
            mstore8(STEP_BYTE(), 14)
            pop(lastF(ok, to))
            leave
        }
        // digit 7
        mstore8(STEP_BYTE(), 7)
        let ok := F(1)
        mstore8(STEP_BYTE(), 8)
        ok := F(ok)
        mstore8(STEP_BYTE(), 9)
        ok := F(ok)
        mstore8(STEP_BYTE(), 10)
        ok := F(ok)
        mstore8(STEP_BYTE(), 11)
        ok := F(ok)
        mstore8(STEP_BYTE(), 12)
        ok := F(ok)
        mstore8(STEP_BYTE(), 13)
        ok := F(ok)
        mstore8(STEP_BYTE(), 14)
        pop(lastF(ok, to))
        leave
    }
    if lt(d, 0xc0) {
        if lt(d, 0xa0) {
            if lt(d, 0x90) {
                // digit 8
                mstore8(STEP_BYTE(), 8)
                let ok := F(1)
                mstore8(STEP_BYTE(), 9)
                ok := F(ok)
                mstore8(STEP_BYTE(), 10)
                ok := F(ok)
                mstore8(STEP_BYTE(), 11)
                ok := F(ok)
                mstore8(STEP_BYTE(), 12)
                ok := F(ok)
                mstore8(STEP_BYTE(), 13)
                ok := F(ok)
                mstore8(STEP_BYTE(), 14)
                pop(lastF(ok, to))
                leave
            }
            // digit 9
            mstore8(STEP_BYTE(), 9)
            let ok := F(1)
            mstore8(STEP_BYTE(), 10)
            ok := F(ok)
            mstore8(STEP_BYTE(), 11)
            ok := F(ok)
            mstore8(STEP_BYTE(), 12)
            ok := F(ok)
            mstore8(STEP_BYTE(), 13)
            ok := F(ok)
            mstore8(STEP_BYTE(), 14)
            pop(lastF(ok, to))
            leave
        }
        if lt(d, 0xb0) {
            // digit 10
            mstore8(STEP_BYTE(), 10)
            let ok := F(1)
            mstore8(STEP_BYTE(), 11)
            ok := F(ok)
            mstore8(STEP_BYTE(), 12)
            ok := F(ok)
            mstore8(STEP_BYTE(), 13)
            ok := F(ok)
            mstore8(STEP_BYTE(), 14)
            pop(lastF(ok, to))
            leave
        }
        // digit 11
        mstore8(STEP_BYTE(), 11)
        let ok := F(1)
        mstore8(STEP_BYTE(), 12)
        ok := F(ok)
        mstore8(STEP_BYTE(), 13)
        ok := F(ok)
        mstore8(STEP_BYTE(), 14)
        pop(lastF(ok, to))
        leave
    }
    if lt(d, 0xe0) {
        if lt(d, 0xd0) {
            // digit 12
            mstore8(STEP_BYTE(), 12)
            let ok := F(1)
            mstore8(STEP_BYTE(), 13)
            ok := F(ok)
            mstore8(STEP_BYTE(), 14)
            pop(lastF(ok, to))
            leave
        }
        // digit 13
        mstore8(STEP_BYTE(), 13)
        let ok := F(1)
        mstore8(STEP_BYTE(), 14)
        pop(lastF(ok, to))
        leave
    }
    if lt(d, 0xf0) {
        // digit 14
        mstore8(STEP_BYTE(), 14)
        pop(lastF(1, to))
        leave
    }
    // digit 15
}
