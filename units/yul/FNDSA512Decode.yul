//@solc steps=dhfoDesicT: ssa=0
// SPDX-License-Identifier: MIT OR Apache-2.0
// A part of FN-DSA-512's verification (src/fndsa/yul/lib/FNDSACore.yul), run alone: the equivalent of units/FNDSA512Decode.eas, with the
// same input, that of the verifier, and the same output: the memory from 0 to the end of the coefficients
// of s2 once the signature is decoded: the flags, the squares, and at PA the coefficients modulo Q, 8 bytes each. Nothing
// is returned for an input that is too short or not of the degree.
object "FNDSA512Decode" {
    code {
        datacopy(0, dataoffset("FNDSA512Decode_deployed"), datasize("FNDSA512Decode_deployed"))
        return(0, datasize("FNDSA512Decode_deployed"))
    }
    object "FNDSA512Decode_deployed" {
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
            return(0, PC())
        }
        //@include keccak/yul/lib/Keccak1x.data.yul
        //@include fndsa/yul/lib/FNDSATableLow.data.yul
    }
}
