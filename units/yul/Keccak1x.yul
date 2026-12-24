//@solc steps=dhfoDesicT:
// SPDX-License-Identifier: MIT OR Apache-2.0
// The permutation of src/keccak/yul/lib/Keccak1x.yul, run alone: the input and the output of units/Keccak1x.eas.
object "Keccak1xUnit" {
    code {
        datacopy(0, dataoffset("Keccak1xUnit_deployed"), datasize("Keccak1xUnit_deployed"))
        return(0, datasize("Keccak1xUnit_deployed"))
    }
    object "Keccak1xUnit_deployed" {
        code {
            function KECCAK_A() -> a { a := 0x60 }
            function KECCAK_RC() -> a { a := 0x3c0 }
            //@include keccak/yul/lib/Keccak1x.yul
            calldatacopy(0x60, 832, 864)
            calldatacopy(KECCAK_A(), 0, 800)
            datacopy(KECCAK_RC(), dataoffset("Keccak1x"), 736)
            let n := calldataload(800)
            for { } 1 { } {
                keccak1x()
                n := sub(n, 1)
                if iszero(n) { break }
            }
            return(0x60, 800)
        }
        //@include keccak/yul/lib/Keccak1x.data.yul
    }
}
