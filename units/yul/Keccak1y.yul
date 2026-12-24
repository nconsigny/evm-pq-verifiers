//@solc steps=dhfoDesicT:
// SPDX-License-Identifier: MIT OR Apache-2.0
// The permutation of src/keccak/yul/lib/Keccak1y.yul, run alone: the input and the output of units/Keccak1y.eas.
object "Keccak1yUnit" {
    code {
        datacopy(0, dataoffset("Keccak1yUnit_deployed"), datasize("Keccak1yUnit_deployed"))
        return(0, datasize("Keccak1yUnit_deployed"))
    }
    object "Keccak1yUnit_deployed" {
        code {
            function KECCAK_A() -> a { a := 0x298 }
            function KECCAK1_RC() -> a { a := 0x600 }
            //@include keccak/yul/lib/Keccak1y.yul
            calldatacopy(0x200, 832, 1024)
            calldatacopy(KECCAK_A(), 0, 800)
            datacopy(KECCAK1_RC(), dataoffset("Keccak1y"), 1408)
            let n := calldataload(800)
            for { } 1 { } {
                keccak1y()
                n := sub(n, 1)
                if iszero(n) { break }
            }
            return(0x200, 1024)
        }
        //@include keccak/yul/lib/Keccak1y.data.yul
    }
}
