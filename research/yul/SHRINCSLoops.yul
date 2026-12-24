//@solc steps=eses:
// SPDX-License-Identifier: MIT
// SHRINCS in Yul with the loops of src/shrincs/geas/SHRINCS.eas: over the FORS trees, the levels, the layers, the chains. Only to measure.
object "SHRINCS" {
    code {
        datacopy(0, dataoffset("SHRINCS_deployed"), datasize("SHRINCS_deployed"))
        return(0, datasize("SHRINCS_deployed"))
    }
    object "SHRINCS_deployed" {
        code {
            function N() -> v { v := 16 }
            //@include slhdsa/yul/lib/SLHChain.yul
            function LEFT() -> v { v := 87 }
            function RIGHT() -> v { v := 103 }
            function TB() -> v { v := 160 }
            function TB_ADRS() -> v { v := 214 }
            function end(i) -> at { at := add(246, shl(4, i)) }
            function DIG() -> v { v := 832 }
            function MB() -> v { v := 896 }
            function HEAD() -> v { v := 5825 }
            function digitSum(m) -> s { s := add(mod(and(m, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f), 255), mod(and(shr(4, m), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f), 255)) }
            function reject() { mstore(0, 0) revert(0, 32) }
            function node(out) { pop(staticcall(gas(), 2, W(), 118, out, 32)) }

            {
                let seed := and(calldataload(0), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
                mstore(W(), seed)
                mstore(TB(), seed)
            }
            let height := and(calldataload(17), 0xff)
            if eq(height, 255) {
                if lt(calldatasize(), HEAD()) { reject() }
                let tree, leaf
                {
                    let md
                    {
                        let length := sub(calldatasize(), HEAD())
                        mstore(MB(), calldataload(49))
                        mstore(add(MB(), 16), calldataload(0))
                        mstore(add(MB(), 50), calldataload(32))
                        calldatacopy(add(MB(), 66), HEAD(), length)
                        let called := staticcall(gas(), 2, MB(), add(66, length), add(MB(), 32), 32)
                        mstore(add(MB(), 64), 0)
                        if iszero(and(staticcall(gas(), 2, MB(), 68, DIG(), 32), called)) { reject() }
                        md := mload(DIG())
                    }
                    tree := and(shr(80, md), 0xfffffffff)
                    leaf := and(shr(64, md), 0x1ff)
                    let base := or(or(shl(104, tree), shl(64, leaf)), 0x3000000000000000000000000)
                    let q := 65
                    for { let i := 0 } xor(i, 10) { i := add(1, i) } {
                        let u := or(shl(13, i), shr(243, md))
                        md := shl(13, md)
                        mstore(W_ADRS(), or(base, u))
                        mstore(PAYLOAD(), calldataload(q))
                        q := add(16, q)
                        let h := shl(4, and(u, 1))
                        pop(staticcall(gas(), 2, W(), STEP_BYTES(), add(LEFT(), h), 32))
                        let b := add(base, 0x100000000)
                        for { let top := add(q, 208) } 1 { } {
                            calldatacopy(sub(RIGHT(), h), q, 16)
                            u := shr(1, u)
                            h := shl(4, and(u, 1))
                            mstore(W_ADRS(), or(b, u))
                            node(add(LEFT(), h))
                            b := add(0x100000000, b)
                            q := add(16, q)
                            if eq(q, top) { break }
                        }
                        mstore(end(i), mload(add(LEFT(), h)))
                    }
                    mstore(TB_ADRS(), add(base, 0x1000000000000000000000000))
                }
                pop(staticcall(gas(), 2, TB(), 246, LEFT(), 32))
                let layer := 0
                for { let q := 2305 } xor(q, HEAD()) { } {
                    {
                        let dw
                        {
                            let m := shr(128, mload(LEFT()))
                            dw := or(shl(128, m), shl(116, sub(480, digitSum(m))))
                        }
                        let a := or(or(shl(104, tree), shl(64, leaf)), layer)
                        mstore(W_ADRS(), a)
                        mstore(TB_ADRS(), or(a, 0x1000000000000000000000000))
                        calldatacopy(end(0), q, 560)
                        for { let i := 0 } xor(i, 35) { i := add(1, i) } {
                            chain(i, 0, dw, end(i))
                            dw := shl(4, dw)
                        }
                    }
                    q := add(560, q)
                    let u := leaf
                    let h := shl(4, and(u, 1))
                    pop(staticcall(gas(), 2, TB(), 646, add(LEFT(), h), 32))
                    let b := or(add(shl(104, tree), 0x2000000000000000100000000), layer)
                    for { let top := add(q, 144) } 1 { } {
                        calldatacopy(sub(RIGHT(), h), q, 16)
                        u := shr(1, u)
                        h := shl(4, and(u, 1))
                        mstore(W_ADRS(), or(b, u))
                        node(add(LEFT(), h))
                        b := add(0x100000000, b)
                        q := add(16, q)
                        if eq(q, top) { break }
                    }
                    leaf := and(tree, 0x1ff)
                    tree := shr(9, tree)
                    layer := add(layer, 0x1000000000000000000000000000000000000000000)
                }
                mstore(0, and(iszero(shr(128, xor(mload(LEFT()), calldataload(16)))), staticcall(gas(), 2, 0, 0, 0, 0)))
                if mload(0) { return(0, 32) }
                revert(0, 32)
            }
            let depth := sub(255, height)
            let q, u
            {
                {
                    let bytes := shr(3, add(depth, 7))
                    bytes := xor(4, mul(xor(bytes, 4), lt(bytes, 4)))
                    u := shr(sub(256, shl(3, bytes)), calldataload(65))
                    q := add(65, bytes)
                }
                let at := add(add(q, 514), shl(4, depth))
                if lt(calldatasize(), at) { reject() }
                let id := or(shl(64, height), u)
                mstore(MB(), calldataload(49))
                mstore(add(MB(), 16), calldataload(0))
                mstore(add(MB(), 32), calldataload(32))
                mstore(add(MB(), 48), shl(184, id))
                mstore(add(MB(), 59), calldataload(16))
                let length := sub(calldatasize(), at)
                calldatacopy(add(MB(), 75), at, length)
                let called := staticcall(gas(), 2, MB(), add(75, length), add(MB(), 32), 32)
                mstore(add(MB(), 64), shl(184, id))
                mstore(add(TB(), 64), shl(176, or(shl(8, id), 22)))
                if iszero(and(staticcall(gas(), 2, MB(), 73, add(TB(), 74), 32), called)) { reject() }
                mstore(add(TB(), 106), shl(176, shr(240, calldataload(q))))
                pop(staticcall(gas(), 2, TB(), 116, DIG(), 32))
                let dw := mload(DIG())
                if xor(digitSum(shr(128, dw)), 240) { reject() }
                let a := shl(104, id)
                mstore(W_ADRS(), or(a, 0x10000000000000000000000000))
                mstore(TB_ADRS(), or(a, 0x11000000000000000000000000))
                q := add(2, q)
                calldatacopy(end(0), q, 512)
                q := add(512, q)
                for { let i := 0 } xor(i, 32) { i := add(1, i) } {
                    chain(i, 0, dw, end(i))
                    dw := shl(4, dw)
                }
            }
            let h := shl(4, and(u, 1))
            pop(staticcall(gas(), 2, TB(), 598, add(LEFT(), h), 32))
            for { let hw := or(shl(168, height), 0x12000000000000000000000000) } 1 { } {
                calldatacopy(sub(RIGHT(), h), q, 16)
                hw := add(0x1000000000000000000000000000000000000000000, hw)
                u := shr(1, u)
                mstore(W_ADRS(), or(hw, shl(104, u)))
                h := shl(4, and(u, 1))
                node(add(LEFT(), h))
                q := add(16, q)
                if eq(hw, 0xff000000000000000012000000000000000000000000) { break }
            }
            mstore(0, and(and(iszero(u), iszero(shr(128, xor(mload(LEFT()), calldataload(32))))), staticcall(gas(), 2, 0, 0, 0, 0)))
            if mload(0) { return(0, 32) }
            revert(0, 32)
        }
    }
}
