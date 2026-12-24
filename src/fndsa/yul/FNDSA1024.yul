//@solc steps=dhfoDesicT: ssa=0
// SPDX-License-Identifier: MIT OR Apache-2.0
// FN-DSA-1024: the EVM verifier, in Yul. The equivalent of src/fndsa/geas/FNDSA1024.eas: the input is pk || sig || msg, a public key of
// 1793 bytes, a signature of 1280 bytes and the message; the output is one word, 1 if sig is a signature of msg for pk, with
// the empty context and no pre-hashing, and a revert with the word 0 if it is not, whatever the input is.
//
// lib/FNDSACore.yul is the verification, and says what differs from the geas; src/keccak/yul/lib/Keccak1x.yul is the permutation of
// SHAKE256. This file is the degree.
// The table of the transform is two data objects, whose places solc chooses: it is copied in two parts.
object "FNDSA1024" {
    code {
        datacopy(0, dataoffset("FNDSA1024_deployed"), datasize("FNDSA1024_deployed"))
        return(0, datasize("FNDSA1024_deployed"))
    }
    object "FNDSA1024_deployed" {
        code {
            function LOGN() -> v { v := 10 }
            function N() -> v { v := 1024 }
            function NINV() -> v { v := 12277 }                  // 1024 NINV = 1 modulo Q
            function PK() -> v { v := 1793 }                     // 1 + 14 N / 8
            function SIG() -> v { v := 1280 }
            function SQBETA() -> v { v := 70265242 }
            // the answer to an input that is too short, or whose first bytes are not those of the degree
            function reject() {
                mstore(0, 0)
                revert(0, 32)
            }
            //@include keccak/yul/lib/Keccak1x.yul
            //@include fndsa/yul/lib/FNDSACore.yul

            datacopy(add(TW(), 1024), dataoffset("FNDSATableHigh"), 1024)
            start()
            hash()
            decode()
            ntt()
            product()
            inverse()
            answer()
        }
        //@include keccak/yul/lib/Keccak1x.data.yul
        //@include fndsa/yul/lib/FNDSATableLow.data.yul
        //@include fndsa/yul/lib/FNDSATableHigh.data.yul
    }
}
