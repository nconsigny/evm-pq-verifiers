//@solc steps=dhfoDesicT:
// SPDX-License-Identifier: MIT OR Apache-2.0
// The permutation of src/keccak/yul/lib/Keccak4y.yul, run alone: the input and the output of units/Keccak4y.eas.
object "Keccak4yUnit" {
    code {
        datacopy(0, dataoffset("Keccak4yUnit_deployed"), datasize("Keccak4yUnit_deployed"))
        return(0, datasize("Keccak4yUnit_deployed"))
    }
    object "Keccak4yUnit_deployed" {
        code {
            function KECCAK_A() -> a { a := 0x240 }
            function KECCAK_B() -> a { a := 0x5a0 }
            function KECCAK4_RC() -> a { a := 0x900 }
            //@include keccak/yul/lib/Keccak4y.yul
            calldatacopy(0x200, 832, 1792)
            calldatacopy(KECCAK_A(), 0, 800)
            datacopy(KECCAK4_RC(), dataoffset("Keccak4y"), 768)
            let n := calldataload(800)
            for { } 1 { } {
                keccak4y()
                n := sub(n, 1)
                if iszero(n) { break }
            }
            return(0x200, 1792)
        }
        //@include keccak/yul/lib/Keccak4y.data.yul
    }
}
