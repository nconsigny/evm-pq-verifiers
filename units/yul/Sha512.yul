//@solc steps=dhfoDesicT:
// SPDX-License-Identifier: MIT OR Apache-2.0
// The compression function of src/slhdsa/yul/lib/Sha512.yul, run alone: the equivalent of units/Sha512.eas. The input is a hash
// value, 8 words of 32 bytes each holding a word of 64 bits, followed by blocks of 128 bytes; the output is the hash
// value after the blocks, as 8 words. With no input, the output is the initial hash value of SHA-512.
object "Sha512Unit" {
    code {
        datacopy(0, dataoffset("Sha512Unit_deployed"), datasize("Sha512Unit_deployed"))
        return(0, datasize("Sha512Unit_deployed"))
    }
    object "Sha512Unit_deployed" {
        code {
            function SHA_ST() -> v { v := 0 }
            function SHA_W() -> v { v := 272 }
            function BLOCKS() -> v { v := 2048 }
            //@include slhdsa/yul/lib/Sha512.yul

            if iszero(calldatasize()) {
                sha512Init()
                return(SHA_ST(), 256)
            }
            calldatacopy(SHA_ST(), 0, 256)
            calldatacopy(BLOCKS(), 256, sub(calldatasize(), 256))
            for { let p := BLOCKS() } xor(p, add(sub(BLOCKS(), 256), calldatasize())) { p := add(128, p) } {
                sha512Block(p)
            }
            return(SHA_ST(), 256)
        }
    }
}
