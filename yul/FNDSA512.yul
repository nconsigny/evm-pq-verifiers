//@solc steps=dhfoDesicT: ssa=0
// SPDX-License-Identifier: MIT OR Apache-2.0
// FN-DSA-512: the EVM verifier, in Yul. The equivalent of src/FNDSA512.eas: the input is pk || sig || msg, a public key of
// 897 bytes, a signature of 666 bytes and the message; the output is one word, 1 if sig is a signature of msg for pk, with
// the empty context and no pre-hashing, and 0 if it is not, whatever the input is. The program does not revert.
//
// lib/FNDSACore.yul is the verification, and says what differs from the geas; lib/Keccak1x.yul is the permutation of
// SHAKE256. This file is the degree.
object "FNDSA512" {
    code {
        datacopy(0, dataoffset("FNDSA512_deployed"), datasize("FNDSA512_deployed"))
        return(0, datasize("FNDSA512_deployed"))
    }
    object "FNDSA512_deployed" {
        code {
            function LOGN() -> v { v := 9 }
            function N() -> v { v := 512 }
            function NINV() -> v { v := 12265 }                  // 512 NINV = 1 modulo Q
            function PK() -> v { v := 897 }                      // 1 + 14 N / 8
            function SIG() -> v { v := 666 }
            function SQBETA() -> v { v := 34034726 }
            // the answer to an input that is too short, or whose first bytes are not those of the degree
            function reject() {
                mstore(0, 0)
                return(0, 32)
            }
            //@include lib/Keccak1x.yul
            //@include lib/FNDSACore.yul

            start()
            hash()
            decode()
            ntt()
            product()
            inverse()
            answer()
        }
        //@include lib/Keccak1x.data.yul
        //@include lib/FNDSATableLow.data.yul
    }
}
