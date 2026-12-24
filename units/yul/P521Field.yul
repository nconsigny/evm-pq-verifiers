//@solc steps=es: runs=1000000 ssa=0
// SPDX-License-Identifier: MIT OR Apache-2.0
// The routines of src/p521/yul/lib/P521Field.yul, run alone: the input and the output of units/P521Field.eas. The input is a
// word that says which routine (0 Double, 1 AddMixed, 2 AddFull, 3 Multiply, any other IsZero), the word of INF, and
// the elements, the bytes of memory from RX to P521_END. The output is the memory from 0 to P521_END: the word 0 is
// what IsZero answers, the word at INF says whether the point is the point at infinity, and the elements are where
// they are in memory (the temporaries T0 .. RR are scratch, which the Yul routines do not all write: see the header
// of the library).
object "P521FieldUnit" {
    code {
        datacopy(0, dataoffset("P521FieldUnit_deployed"), datasize("P521FieldUnit_deployed"))
        return(0, datasize("P521FieldUnit_deployed"))
    }
    object "P521FieldUnit_deployed" {
        code {
            //@include p521/yul/lib/P521Field.yul
            calldatacopy(INF(), 32, 32)
            calldatacopy(RX(), 64, sub(P521_END(), RX()))
            switch calldataload(0)
            case 0 { p521Double() }
            case 1 { p521AddMixed() }
            case 2 { p521AddFull() }
            case 3 { p521Multiply() }
            default { mstore(0, p521IsZero()) }
            return(0, P521_END())
        }
    }
}
