//@solc steps=dhfoDesicT: ssa=0
// SPDX-License-Identifier: MIT OR Apache-2.0
// A part of FN-DSA-512's verification (src/fndsa/yul/lib/FNDSACore.yul), run alone: the equivalent of units/FNDSA512Product.eas, with the
// same input, that of the verifier, and the same output: the memory from 0 to the end of the coefficients
// of s2 h: the flags, the squares, and at PA the coefficients, 8 bytes each. Nothing is returned for an input that is too
// short or not of the degree.
object "FNDSA512Product" {
    code {
        datacopy(0, dataoffset("FNDSA512Product_deployed"), datasize("FNDSA512Product_deployed"))
        return(0, datasize("FNDSA512Product_deployed"))
    }
    object "FNDSA512Product_deployed" {
        code {
            function LOGN() -> v { v := 9 }
            function N() -> v { v := 512 }
            function NINV() -> v { v := 12265 }                  // 512 NINV = 1 modulo Q
            function PK() -> v { v := 897 }                      // 1 + 14 N / 8
            function SIG() -> v { v := 666 }
            function SQBETA() -> v { v := 34034726 }
            function reject() { stop() }
            //@include keccak/yul/lib/Keccak1x.yul
            //@include fndsa/yul/lib/FNDSACore.yul

            start()
            decode()
            ntt()
            product()
            inverse()
            return(0, PC())
        }
        //@include keccak/yul/lib/Keccak1x.data.yul
        //@include fndsa/yul/lib/FNDSATableLow.data.yul
    }
}
