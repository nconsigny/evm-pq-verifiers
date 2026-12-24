"""The expanded key of the ML-DSA verifiers with kernels as the code of contracts: what src/mldsa/*/geas/MLDSA*KC.eas and
src/mldsa/*/geas/MLDSA*HC.eas read (src/mldsa/geas/lib/MLDSAKeyCode.eas), and what those programs answer; and the same for
src/mldsa/*/geas/MLDSA*KC2.eas and src/mldsa/*/geas/MLDSA*HC2.eas, whose kernels and key are others (ref/mldsa_k2pk.py: as many bytes,
placed the same way, so that the same cuts are of whole rows).

The key is the bytes of ref/mldsa_kpk.py's expanded key, cut into chunks: whole rows of the matrix, as many as
leave a chunk within LIMIT = 24,575 bytes, and in the last chunk the rows that are left, NTT(t1 2^13) of every
row and the 96 bytes that end the key. One chunk for ML-DSA-44 (21,216 bytes), two for ML-DSA-65 (21,120 and
16,992), three for ML-DSA-87 (22,176, 22,176 and 23,328). A chunk is the code of a contract after one byte, 0x00
(a call of the contract stops), so that the code is at most the 24,576 bytes of EIP-170.

The input of such a verifier is the addresses of the chunks, 20 bytes each, then what follows the key in the
input of the verifier whose key is in its input: sig || msg (MLDSA*KC), sig || hint || msg (MLDSA*HC). `verify_c`
is what it answers, given the code that is at each address. src/mldsa/*/geas/MLDSA*JC2.eas reads the key of ref/mldsa_k2pk.py
the same way, and its input is addresses || sig || junctions || msg (ref/mldsa_junctions.py)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa
import mldsa_hint
import mldsa_junctions
import mldsa_k2pk
import mldsa_kpk
from mldsa_hint import keccak256, kernels2

LIMIT = 24575                           # the most bytes of a chunk: the code of its contract has one more
PROGRAMS = {set_ + family + "C" + two: (set_, family == "H")     # the set, and whether a hint is taken; a name that ends with 2: the key of ref/mldsa_k2pk.py
            for set_ in ("MLDSA44", "MLDSA65", "MLDSA87") for family in "KH" for two in ("", "2")}
# those that take junctions (ref/mldsa_junctions.py): JC2, and JC2I and JC2M, whose last field is M' and mu
JUNCTIONS = {set_ + "JC2" + way for set_ in ("MLDSA44", "MLDSA65", "MLDSA87") for way in ("", "I", "M")}
PROGRAMS.update({program: (program[:7], False) for program in JUNCTIONS})


def sizes(name):
    """The bytes of each chunk of an expanded key of the set `name`."""
    k, l = mldsa.PARAMS[mldsa_kpk.base(name)][:2]
    rows = LIMIT // (1056 * l)          # the rows of a chunk that is not the last
    count = (k - 1) // rows + 1
    out = [1056 * l * rows] * (count - 1)
    out.append(mldsa_kpk.size(name) - sum(out))
    assert all(0 < size <= LIMIT for size in out) and out[-1] >= 1056 * k + 96 and (out[-1] - 1056 * k - 96) % (1056 * l) == 0
    return out


def chunks(name, xpk):
    """An expanded key cut into its chunks."""
    assert len(xpk) == mldsa_kpk.size(name)
    out, at = [], 0
    for size in sizes(name):
        out.append(xpk[at:at + size])
        at += size
    return out


def code(chunk):
    """The code of the contract that holds a chunk."""
    return b"\x00" + chunk


def codes(name, xpk):
    return [code(chunk) for chunk in chunks(name, xpk)]


def creation(runtime):
    """The creation code of a contract whose code is `runtime`: it copies the bytes that follow its own 10 and
    returns them."""
    assert len(runtime) <= 24576
    return bytes.fromhex("61%04x80600a5f395ff3" % len(runtime)) + runtime


def key_of(name, codes):
    """The expanded key that the codes of its chunks hold; None if a code is not as long as its chunk and one
    byte. The first byte of a code is not looked at."""
    if [len(c) for c in codes] != [size + 1 for size in sizes(name)]:
        return None
    return b"".join(c[1:] for c in codes)


def address(runtime):
    """Where the tests put a contract of that code: the last 20 bytes of its Keccak-256 hash. (A chunk can be
    anywhere: a verifier is given its address.)"""
    return keccak256(runtime)[12:]


def verify_c(program, data, state, prefix=b"\x00\x00", block=136):
    """What src/`program`.eas answers for the input `data`, the code at each address being state[address]
    (20 bytes; no code if it is not there), when the kernels are there and every cell of the key is below Q; for
    a program whose name ends with 2, whatever the key is."""
    name, hinted = PROGRAMS[program]
    count = len(sizes(name))
    least = 20 * count + mldsa.sizes(name)[1] + (mldsa_hint.size(name) if hinted else mldsa_junctions.BYTES if program in JUNCTIONS else 0)
    if len(data) < least:
        return False
    xpk = key_of(name, [state.get(data[20 * i:20 * i + 20], b"") for i in range(count)])
    if xpk is None:
        return False
    rest = data[20 * count:]
    if program in JUNCTIONS:
        return mldsa_junctions.verify_j(name, xpk + rest, b"" if program.endswith("I") else prefix, block, given=program.endswith("M"))
    if hinted:
        return mldsa_hint.verify_h(name + "H2" if kernels2(program) else name, xpk + rest, prefix, block)
    sigb = mldsa.sizes(name)[1]
    return (mldsa_k2pk.verify_k2 if kernels2(program) else mldsa_kpk.verify_k)(name, xpk, rest[:sigb], rest[sigb:], prefix)


if __name__ == "__main__":
    import random
    rng = random.Random(3)
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        xpk = rng.randbytes(mldsa_kpk.size(name))
        made = codes(name, xpk)
        assert key_of(name, made) == xpk and all(len(c) <= 24576 for c in made)
        assert key_of(name, made[:-1] + [made[-1][:-1]]) is None and key_of(name, [bytes([0xfe]) + made[0][1:]] + made[1:]) == xpk
        print(name, sizes(name), [address(c).hex() for c in made])
