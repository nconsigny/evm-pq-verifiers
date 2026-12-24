//@solc steps=dhfoDesicT: ssa=0
// SPDX-License-Identifier: MIT OR Apache-2.0
// A part of FN-DSA-512's verification (src/fndsa/yul/lib/FNDSACore.yul), run alone: the equivalent of units/FNDSA512Hash.eas, with the
// same input, that of the verifier, and the same output: the point that the nonce and the message are hashed
// to, 8 bytes a coefficient. Nothing is returned for an input that is too short or not of the degree.
object "FNDSA512Hash" {
    code {
        datacopy(0, dataoffset("FNDSA512Hash_deployed"), datasize("FNDSA512Hash_deployed"))
        return(0, datasize("FNDSA512Hash_deployed"))
    }
    object "FNDSA512Hash_deployed" {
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
            hash()
            return(PC(), SIZE())
        }
        //@include keccak/yul/lib/Keccak1x.data.yul
        //@include fndsa/yul/lib/FNDSATableLow.data.yul
    }
}
