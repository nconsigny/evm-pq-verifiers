"""The expansion of a standard ML-DSA public key on chain, and the registration of the contracts that hold it:
what src/mldsa/44/geas/MLDSA44Expand.eas, MLDSA65Expand.eas and MLDSA87Expand.eas answer, what src/mldsa/*/geas/MLDSA*ExpandP.eas answer,
and what src/mldsa/44/geas/MLDSA44Register.eas, MLDSA65Register.eas and MLDSA87Register.eas answer and create, for any input.

A verifier that takes an expanded key (ref/mldsa_k2pk.py: MLDSA*K2, J2; ref/mldsa_ckey.py: MLDSA*KC2, JC2, whose
key is in the code of contracts; ref/mldsa_pkey.py: MLDSA*KP) trusts the bytes that it is given. These programs
compute those bytes from a public key of FIPS 204, pk = rho || t1 (1,312, 1,952 or 2,592 bytes), so that an
account can bind itself to the standard's expansion of pk without anyone's word.

The input of the three kinds of program is pk || c, one byte after the key.

    MLDSA*Expand     c below the number n of chunks (1, 2, 3 for the three sets): the chunk c of `mldsa_k2pk.expand`
                     of pk, as `mldsa_ckey.chunks` cuts it; c = n: the whole expanded key (`expanded`)
    MLDSA*ExpandP    c = 0: the packed key `mldsa_pkey.from_pk` of pk (`packed`)
    MLDSA*Register   c below n: the address, 20 bytes, of the contract whose code is 0x00 || the chunk c, which the
                     program creates if it is not there (`register`)

Any other input has no bytes for its answer: another length, another c. Every string of the length of a key is a
key: FIPS 204 has no condition on rho nor on the 10 bits of a coefficient of t1.

The contract of a chunk is `mldsa_ckey.code`, its creation code `mldsa_ckey.creation`, and a registration program
creates it by CREATE2 with the salt 0, so that its address is `registered`: a function of the bytes of the chunk
and of the address of the program, which is itself a function of the program's code (tools/kernels.py: where the
deterministic deployer creates it). `addresses` are the ones of a key.

What this gives (`holds`). Let R be the address of MLDSA44Register. An account that calls R with pk || c for each
chunk c, takes an answer only if it is 20 bytes, and keeps those addresses in the order of the chunks, then gives
them to MLDSA44KC2 or MLDSA44JC2 before a signature and a message, gets ML-DSA.Verify of FIPS 204 for pk: the
code at those addresses is the expansion of pk because the program computed it, and the code of a contract does
not change (this one starts with 0x00, STOP, and runs nothing). The account must keep what R returned to it and
nothing else: an address of a key contract that comes from anywhere else is a key that somebody chose.
For the verifiers whose key is in their input, the same holds by a hash: the account keeps the Keccak-256 hash of
what MLDSA44Expand returns for pk || n (MLDSA44ExpandP for pk || 0), and gives MLDSA44K2 or MLDSA44J2 (MLDSA44KP)
only a key that has that hash."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa
import mldsa_ckey
import mldsa_k2pk
import mldsa_pkey
from mldsa_ckey import keccak256

SALT = bytes(32)                        # of the CREATE2 of a registration program


def count(name):
    """The chunks of an expanded key of the set `name`."""
    return len(mldsa_ckey.sizes(name))


def expanded(name, data):
    """What src/`name`Expand.eas returns for the input `data`, whatever its bytes are."""
    pkb = mldsa.sizes(name)[0]
    if len(data) != pkb + 1 or data[-1] > count(name):
        return b""
    xpk = mldsa_k2pk.expand(name, data[:pkb])
    return xpk if data[-1] == count(name) else mldsa_ckey.chunks(name, xpk)[data[-1]]


def packed(name, data):
    """What src/`name`ExpandP.eas returns for the input `data`, whatever its bytes are."""
    pkb = mldsa.sizes(name)[0]
    if len(data) != pkb + 1 or data[-1] != 0:
        return b""
    return mldsa_pkey.from_pk(name, data[:pkb])


def registered(register, runtime):
    """Where the program that is at the address `register` (20 bytes) creates the contract whose code is `runtime`:
    CREATE2 with the salt 0 and the creation code `mldsa_ckey.creation(runtime)`."""
    assert len(register) == 20
    return keccak256(b"\xff" + register + SALT + keccak256(mldsa_ckey.creation(runtime)))[12:]


def addresses(name, register, pk):
    """The addresses of the contracts of the chunks of the key pk, in order, as the program at `register` returns
    them."""
    return [registered(register, code) for code in mldsa_ckey.codes(name, mldsa_k2pk.expand(name, pk))]


def register(name, at, data, state):
    """What src/`name`Register.eas does at the address `at` for the input `data`, with the gas that it needs:
    (its answer, the state after it). `state` is the code at each address that has one (20 bytes: bytes). The
    answer is the address of the contract of the chunk, which is created if it is not there; no bytes, and the
    same state, for an input that is refused."""
    pkb = mldsa.sizes(name)[0]
    if len(data) != pkb + 1 or data[-1] >= count(name):
        return b"", state
    runtime = mldsa_ckey.code(mldsa_ckey.chunks(name, mldsa_k2pk.expand(name, data[:pkb]))[data[-1]])
    a = registered(at, runtime)
    if state.get(a) == runtime:
        return a, state
    assert a not in state, "another code at the address of a chunk: a collision of Keccak-256"
    return a, {**state, a: runtime}


def holds(name, at, pk, sig, msg):
    """ML-DSA.Verify(pk, msg, sig) as an account gets it through the registration of pk at `at` and MLDSA*KC2:
    the model of the whole path, which must be `mldsa.verify`."""
    state, given = {}, b""
    for c in range(count(name)):
        a, state = register(name, at, pk + bytes([c]), state)
        given += a
    return mldsa_ckey.verify_c(name + "KC2", given + sig + msg, state)


if __name__ == "__main__":
    import random
    import mldsa_vectors as v
    rng = random.Random(1)
    at = rng.randbytes(20)
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
        n = count(name)
        whole = expanded(name, pk + bytes([n]))
        assert whole == b"".join(expanded(name, pk + bytes([c])) for c in range(n)) == mldsa_k2pk.expand(name, pk)
        assert expanded(name, pk) == expanded(name, pk + bytes([n + 1])) == expanded(name, pk + bytes(2)) == b""
        assert packed(name, pk + b"\0") == mldsa_pkey.from_pk(name, pk) and packed(name, pk + b"\1") == b""
        state = {}
        for c in range(n):
            a, state = register(name, at, pk + bytes([c]), state)
            assert a == addresses(name, at, pk)[c] and register(name, at, pk + bytes([c]), state) == (a, state)
        assert mldsa_ckey.key_of(name, [state[a] for a in addresses(name, at, pk)]) == whole
        assert register(name, at, pk + bytes([n]), state) == (b"", state)
        msg = rng.randbytes(32)
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        assert holds(name, at, pk, sig, msg) and mldsa.verify(name, pk, msg, sig)
        assert not holds(name, at, pk, sig, msg + b"x") and not holds(name, at, bytes([pk[0] ^ 1]) + pk[1:], sig, msg)
        print("%s: %d chunk(s), the contracts at %s" % (name, n, ", ".join("0x" + a.hex() for a in addresses(name, at, pk))))
