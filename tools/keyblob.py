#!/usr/bin/env python3
"""An expanded ML-DSA key as the code of contracts, for the verifiers that read their key there (src/mldsa/*/geas/MLDSA*KC.eas,
src/mldsa/*/geas/MLDSA*HC.eas, and src/mldsa/*/geas/MLDSA*KC2.eas, src/mldsa/*/geas/MLDSA*HC2.eas, whose key is another: ref/mldsa_k2pk.py's, of the
same sizes and cut the same way; src/mldsa/geas/lib/MLDSAKeyCode.eas says how they read it, and ref/mldsa_ckey.py is the
reference).

    python3 tools/keyblob.py MLDSA44 KEY           the chunks of the expanded key in the file KEY (hexadecimal): for
                                                   each, its length, the creation code of its contract (to KEY.0,
                                                   KEY.1, .. in hexadecimal) and that code's Keccak-256 hash
    python3 tools/keyblob.py MLDSA44 --key CODE..  the reverse: the expanded key that the codes of the files CODE..
                                                   hold (hexadecimal, in order: the code of each contract, or its
                                                   creation code as this tool writes it)

An expanded key (ref/mldsa_kpk.py: 21,216, 38,112 or 67,680 bytes) is cut into one, two or three chunks, of whole
rows of the matrix: 21,216 bytes; 21,120 and 16,992; 22,176, 22,176 and 23,328. The contract of a chunk has the
code 0x00 || chunk: at most 24,576 bytes, and a call of it stops. Its creation code is 10 bytes that return what
follows them. A verifier is given the addresses of the contracts, in order, before the signature; it tests the
length of each code, and does not read its first byte.

For the tests, tools/pq.py and test/Verifiers.t.sol put the contract of a chunk at the address that is the last
20 bytes of the Keccak-256 hash of its code (`address`; no contract, for a code that is empty). A vector of such a
verifier has the expanded key as its "pk" (or "key"), which is cut here; and it can have "codes", what is at each
address of its input, in order, in the place of the chunks of that key: a code in hexadecimal (none, if it is
empty), or "#i", the contract of the chunk i of the key (`placed`). A vector that gives its "input" has it as it
is; the contracts of its key, or of its "codes", are there all the same. When a verifier of one family of
kernels runs a vector that is written for the other (tools/pq.py), the key that `placed` is given is already
the verifier's, and a code of the vector that is as long as a chunk and one byte is made a chunk of that
family's key too (ref/mldsa_rekey.py); a code of another length is no chunk for a verifier, and is as it is.

    python3 tools/keyblob.py MLDSA44 --registered PK   where the contracts of the standard public key in the file PK
                                                   (hexadecimal) are when src/mldsa/44/geas/MLDSA44Register.eas has created them

On a chain a contract of a chunk is where the registration program of its set creates it (src/mldsa/*/geas/MLDSA*Register.eas,
ref/mldsa_register.py): by CREATE2 with the salt 0 and the creation code above, from the program's own address,
which is the one at which the deterministic deployer creates the program (tools/kernels.py). `registered` is that
address for a code, and `register_address` the program's: both are functions of codes alone. Those contracts hold
the key of ref/mldsa_k2pk.py, the one of the verifiers whose names end with C2."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
import kernels
import mldsa_ckey
import mldsa_rekey
from mldsa_ckey import PROGRAMS, address, codes, creation, key_of, sizes
from mldsa_register import registered   # where the program at an address creates the contract of a code

REGISTERS = {set_ + "Register": set_ for set_ in ("MLDSA44", "MLDSA65", "MLDSA87")}      # the registration programs, and their sets

_addresses = {}


def at(code):
    """`address`, kept: the tests ask for the same codes many times."""
    if code not in _addresses:
        _addresses[code] = address(code)
    return _addresses[code]


def placed(program, v, pk=None, other=False):
    """For a vector of the verifier `program`: its input, and the contracts of its key, their codes (hexadecimal) by
    address (hexadecimal, with 0x). `pk` is the expanded key of the vector, if it has one, in the layout of the
    program's family; `other`: the vector is written for the other family, and its codes are made this one's."""
    name, hinted = PROGRAMS[program]
    whole = codes(name, pk) if pk is not None else []
    held = whole
    if "codes" in v:
        held = [whole[int(c[1:])] if c.startswith("#") else bytes.fromhex(c) for c in v["codes"]]
        if other:
            held = [c if item.startswith("#") else mldsa_rekey.code(name, i, c) for i, (item, c) in enumerate(zip(v["codes"], held))]
    accounts = {"0x" + at(c).hex(): c.hex() for c in held if c}
    if "input" in v:
        return bytes.fromhex(v["input"]), accounts
    data = b"".join(at(c) for c in held) + bytes.fromhex(v["sig"]) + bytes.fromhex(v.get("hint", "")) + bytes.fromhex(v["msg"])
    return data, accounts


def register_address(name):
    """Where the registration program of the set `name` is: the address at which the deterministic deployer creates
    src/`name`Register.hex, 20 bytes."""
    return kernels.address(name + "Register")


def registered_key(name, pk):
    """The addresses of the contracts of the standard public key `pk`, in the order of its chunks, as the
    registration program of its set returns them."""
    import mldsa_register
    return mldsa_register.addresses(name, register_address(name), pk)


def main(argv):
    if len(argv) == 3 and argv[1] == "--registered":
        pk = bytes.fromhex(open(argv[2]).read().strip().removeprefix("0x"))
        if len(pk) != mldsa_ckey.mldsa.sizes(argv[0])[0]:
            sys.exit("not a public key of %s: %d bytes" % (argv[0], len(pk)))
        print("%sRegister at 0x%s" % (argv[0], register_address(argv[0]).hex()))
        for i, a in enumerate(registered_key(argv[0], pk)):
            print("chunk %d: 0x%s" % (i, a.hex()))
        return
    if len(argv) >= 3 and argv[1] == "--key":
        given = [bytes.fromhex(open(path).read().strip().removeprefix("0x")) for path in argv[2:]]
        given = [c[10:] if c[:10] == creation(c[10:])[:10] else c for c in given]      # a creation code: the code follows its 10 bytes
        xpk = key_of(argv[0], given)
        if xpk is None:
            sys.exit("not the codes of the chunks of a key of " + argv[0])
        print(xpk.hex())
    elif len(argv) == 2:
        xpk = bytes.fromhex(open(argv[1]).read().strip().removeprefix("0x"))
        if len(xpk) != sum(sizes(argv[0])):
            sys.exit("not an expanded key of %s: %d bytes" % (argv[0], len(xpk)))
        made = codes(argv[0], xpk)
        assert key_of(argv[0], made) == xpk
        for i, runtime in enumerate(made):
            open("%s.%d" % (argv[1], i), "w").write(creation(runtime).hex() + "\n")
            print("chunk %d: %d bytes of the key, %d of code; creation code in %s.%d, its hash 0x%s" % (
                i, len(runtime) - 1, len(runtime), argv[1], i, mldsa_ckey.keccak256(creation(runtime)).hex()))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
