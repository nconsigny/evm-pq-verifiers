//@solc steps=dhfoDesesesestcmT:
// SPDX-License-Identifier: MIT OR Apache-2.0
// ML-DSA-87 on an expanded public key, with kernels and with junctions: the EVM verifier in Yul, the equivalent of
// src/mldsa/87/geas/MLDSA87J2.eas, whose header says what the input is (key || signature || 600 bytes of junctions || message) and what
// the answer means: the word 1 or 0, for every input. The call reverts only if a kernel is not at its address or runs
// out of gas. The kernels it calls, and their addresses, are the geas program's.
//
// This file is the parameters of the set. The verification is lib/MLDSACore.yul's and lib/MLDSAThree.yul's: the hashes, their
// batches of four, the reading of z and of the hints, SampleInBall and the calls are those of the geas program. What
// differs, because Yul is not assembly:
//
//   - The hints of a row are read by 16, 8, 4, 2 and 1: geas enters 32 steps in a row by a computed jump.
//   - The constants of the rounds of Keccak are in memory, not on the stack (src/keccak/yul/lib/Keccak4y.yul), and are copied there
//     before each wave: the kernels' input is written over them.
//   - The masks that turn the bytes of a lane, and those of the lanes, are arguments of the functions that use them: so
//     they are kept on the stack, and the code fits in 24,576 bytes.
//   - SampleInBall beyond one block of SHAKE256, which is all but never needed, permutes the four states and puts them
//     back, which needs no code of its own: geas permutes one state alone there.
//
// What differs, and geas could do too: the words of z are written at msize(); the first block of the message is stored,
// not added to zeros; the rows of the junctions are copied from the input to the lanes where they go; the comparisons are
// shifted once, at the end; the lanes of w1Encode are turned without a loop.
//
// The settings of solc, the first line: its steps keep the order of the statements (the default ones lose the stack).
object "MLDSA87J2" {
    code {
        datacopy(0, dataoffset("MLDSA87J2_deployed"), datasize("MLDSA87J2_deployed"))
        return(0, datasize("MLDSA87J2_deployed"))
    }
    object "MLDSA87J2_deployed" {
        code {
            function K() -> v { v := 8 }           // the rows of the matrix
            function L() -> v { v := 7 }           // its columns
            function TAU() -> v { v := 60 }        // the coefficients of c that are not zero
            function ZBITS() -> v { v := 20 }      // the bits of a field of z: GAMMA1 is 2^19
            function OMEGA() -> v { v := 75 }      // the most hints
            function CT() -> v { v := 64 }         // the bytes of c~
            function W1ROW() -> v { v := 128 }     // w1Encode for a row: 4 bits a coefficient
            function SQ_BYTES() -> v { v := 136 }  // the block of SHAKE256's output

            // The kernels, at the addresses that tools/kernels.py computes: src/mldsa/geas/MLDSAForward2.eas and src/mldsa/87/geas/MLDSA87Matrix3.eas
            function FORWARD() -> v { v := 0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3 }
            function MATRIX() -> v { v := 0x8ae255f80e2b5047dbb2c189d318247b96da3f47 }

            // The range of z: BETA is 120 (src/mldsa/yul/lib/MLDSA65Z.yul has the rest, which ML-DSA-65 and 87 share)
            function Z_CA() -> v { v := 0x1fff86fff86fff871fff86fff86fff871fff86fff86fff871fff86fff86fff87 }
            function Z_CB() -> v { v := 0xfff87fff87fff870fff87fff87fff870fff87fff87fff870fff87fff87fff87 }
            function Z_CA_TAIL() -> v { v := 0x20000100000fff8720000100000fff8720000100000fff8720000100000fff87 }
            function Z_CB_TAIL() -> v { v := 0xfff87fff87fff870fff87fff87fff870fff87fff87fff870fff87fff87fff87 }

            //@include mldsa/yul/lib/MLDSA65Z.yul
            //@include mldsa/yul/lib/MLDSACore.yul
            //@include mldsa/yul/lib/MLDSAThree.yul
        }
        //@include keccak/yul/lib/Keccak4y.data.yul
    }
}
