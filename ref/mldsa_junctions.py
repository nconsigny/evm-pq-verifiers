"""The junctions of the ML-DSA verifiers src/mldsa/44/geas/MLDSA44J2.eas, MLDSA65J2.eas and MLDSA87J2.eas, and of
MLDSA*JC2.eas, whose key is in the code of contracts: what they are, how a caller computes them from the key,
the signature and the message, and what those programs answer for any bytes in their place.

The last hash of a verification is c~' = SHAKE256(mu || w1Encode(w1'), lambda / 4): X = mu || w1Encode(w1') is
832 bytes (ML-DSA-44 and 65) or 1,088 (ML-DSA-87), which SHAKE256 absorbs in n = 7 or 9 blocks of 136 bytes,
B_1 to B_n, the last with the padding (0x1f after X, 0x80 in the last byte). With S_0 the state of 1,600 zero
bits and f Keccak-f[1600],

    S_i = f(S_{i-1} xor B_i),    c~' = the first lambda / 4 bytes of S_n.

The input of f for the block i, S_{i-1} xor B_i, is the junction I_i. A caller gives three of them: I_2, I_4, I_6
(ML-DSA-44 and 65) or I_2, I_5, I_8 (ML-DSA-87). The verifier computes f(I_i) for those i without waiting for
S_{i-1}, four permutations at a time, and then compares each I_i that it was given, on its 1,600 bits, with
S_{i-1} xor B_i as it computed them: it answers 1 only if the three are equal, so that every state that it
computed is the standard's (`verify_j` is that computation, and src/mldsa/geas/lib/MLDSAJCore.eas has the proof). The
junctions are not a secret nor a choice: they are a function of the key, the signature and the message
(`junctions`), and no other bytes in their place are accepted.

The bytes. A state is 25 lanes, the lane x + 5 y of FIPS 202: a number below 2^64, whose 8 bytes in the state
are its bytes from the lowest. The three junctions are given as 25 rows of 24 bytes, 600 bytes: the row i is the
lane i of the third, of the second and of the first, each as 8 bytes from the HIGHEST (a number as the EVM reads
it):

    row i = I_c[i] || I_b[i] || I_a[i],    (a, b, c) = (2, 4, 6) or (2, 5, 8),    i = 0 to 24.

The input of a verifier is key || sig || junctions || msg (MLDSA*J2: the key of ref/mldsa_k2pk.py) or
addresses || sig || junctions || msg (MLDSA*JC2: ref/mldsa_ckey.py)."""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import keccak
import mldsa
import mldsa_k2pk
from mldsa import PARAMS, Q

RATE = 136
BYTES = 600                                                             # of the junctions
GIVEN = {"MLDSA44": (2, 4, 6), "MLDSA65": (2, 4, 6), "MLDSA87": (2, 5, 8)}  # the blocks whose junction is given


def size(name):
    """The bytes of key || sig || junctions."""
    return mldsa_k2pk.size(name) + mldsa.sizes(name)[1] + BYTES


def blocks(x):
    """The blocks that SHAKE256 absorbs for x, each as the 25 lanes that are added to the state (the last 8 zero)."""
    padded = bytearray(x) + b"\x1f" + bytes(-(len(x) + 1) % RATE)
    padded[-1] |= 0x80
    return [[int.from_bytes(padded[at + 8 * i:at + 8 * i + 8], "little") for i in range(RATE // 8)] + [0] * 8 for at in range(0, len(padded), RATE)]


def added(state, block):
    return [a ^ b for a, b in zip(state, block)]


def pack(three):
    """Three junctions (I_a, I_b, I_c), 25 lanes each, as the 600 bytes of an input."""
    first, second, third = three
    return b"".join(third[i].to_bytes(8, "big") + second[i].to_bytes(8, "big") + first[i].to_bytes(8, "big") for i in range(25))


def unpack(data):
    """The three junctions (I_a, I_b, I_c) that 600 bytes are."""
    assert len(data) == BYTES
    lane = lambda at: int.from_bytes(data[at:at + 8], "big")
    return [[lane(24 * i + 16) for i in range(25)], [lane(24 * i + 8) for i in range(25)], [lane(24 * i) for i in range(25)]]


def ball(ct, tau, block=136):
    """Algorithm 29 on the first `block` bytes of each 136 of SHAKE256(ct): `block` = 136 is SampleInBall, and
    less is what a verifier built with SQ_BYTES = block computes (a test: more than one block is read)."""
    out = hashlib.shake_256(ct).digest(136 * 60)
    stream = b"".join(out[136 * n:136 * n + block] for n in range(60))
    signs, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
    for i in range(256 - tau, 256):
        while stream[at] > i:
            at += 1
        j = stream[at]
        at += 1
        c[i], c[j] = c[j], Q - 1 if signs & 1 else 1
        signs >>= 1
    return c


def computed(name, xpk, sig, msg, prefix=b"\x00\x00", block=136, mu=None):
    """What a verifier has computed when it comes to the last hash, for a key of ref/mldsa_k2pk.py: (whether z is
    in range, c~, mu, w1Encode(w1')); None if the key or the signature is short, or the hints are refused, which
    is before any hash. `mu`: the 64 bytes given for it, in the place of the hash of tr and the message (the
    verifiers MLDSA*J2M), which is then not computed."""
    k, l, tau, g1bits, g2, omega, ctb = PARAMS[name]
    beta, g1 = tau * mldsa.ETA[name], 1 << g1bits
    sigb = mldsa.sizes(name)[1]
    if len(xpk) != mldsa_k2pk.size(name) or len(sig) != sigb:
        return None
    A, t, tr = mldsa_k2pk.unpack(name, xpk)
    ct, zb = sig[:ctb], 32 * (g1bits + 1)
    z = [[(g1 - v) % Q for v in mldsa.bits_le(sig[ctb + zb * j:ctb + zb * (j + 1)], g1bits + 1, 256)] for j in range(l)]
    h = mldsa.hint_unpack(sig[ctb + zb * l:], k, omega)
    if h is None:
        return None
    if mu is None:
        mu = hashlib.shake_256(tr + prefix + msg).digest(64)
    transforms = [mldsa_k2pk.six(p) for p in z] + [mldsa_k2pk.six(ball(ct, tau, block))]
    enc = b"".join(mldsa_k2pk.row(name, transforms, A[r] + [t[r]], h[r]) for r in range(k))
    zmax = max(min(x, Q - x) for p in z for x in p)
    return zmax < g1 - beta, ct, mu, enc


def junctions(name, xpk, sig, msg, prefix=b"\x00\x00", block=136, mu=None):
    """The junctions of (xpk, sig, msg): the 600 bytes that a caller gives, computed as the standard's SHAKE256
    absorbs mu || w1Encode(w1'). They are defined whenever w1' is, whether the signature holds or not; None if
    it is not (a short key or signature, hints that are refused)."""
    known = computed(name, xpk, sig, msg, prefix, block, mu)
    if known is None:
        return None
    in_range, ct, mu, enc = known
    state, inputs = [0] * 25, {}
    for i, b in enumerate(blocks(mu + enc), 1):
        inputs[i] = added(state, b)
        state = keccak.f1600(inputs[i])
    assert b"".join(v.to_bytes(8, "little") for v in state[:8]) == hashlib.shake_256(mu + enc).digest(64)
    return pack([inputs[i] for i in GIVEN[name]])


def verify_j(name, data, prefix=b"\x00\x00", block=136, given=False):
    """What src/mldsa/*/geas/MLDSA*J2.eas answers on data = xpk || sig || junctions || msg, whatever the bytes are: the
    computation of the program. A junction that is given is the input of its permutation; the other permutations
    take the state before them and their block; and every junction given must be the state before it, as it was
    computed, with its block, on the 25 lanes. `given`: the last field is mu, 64 bytes exactly, and not a message
    (src/mldsa/*/geas/MLDSA*J2M.eas); for src/mldsa/*/geas/MLDSA*J2I.eas, whose last field is M', `prefix` is empty."""
    k, l, tau, g1bits, g2, omega, ctb = PARAMS[name]
    keyb, sigb = mldsa_k2pk.size(name), mldsa.sizes(name)[1]
    if len(data) < keyb + sigb + BYTES:
        return False
    xpk, sig, junctions_given, msg = data[:keyb], data[keyb:keyb + sigb], data[keyb + sigb:keyb + sigb + BYTES], data[keyb + sigb + BYTES:]
    if given and len(msg) != 64:
        return False
    known = computed(name, xpk, sig, msg, prefix, block, msg if given else None)
    if known is None:
        return False
    in_range, ct, mu, enc = known
    given = dict(zip(GIVEN[name], unpack(junctions_given)))
    state, equal = [0] * 25, True
    for i, b in enumerate(blocks(mu + enc), 1):
        expected = added(state, b)                  # the state before the block i, as computed, with the block
        if i in given:
            equal = equal and given[i] == expected
            state = keccak.f1600(given[i])
        else:
            state = keccak.f1600(expected)
    challenge = b"".join(v.to_bytes(8, "little") for v in state[:8])[:ctb]
    return in_range and equal and challenge == ct


def verify(name, xpk, sig, given, msg, prefix=b"\x00\x00", block=136):
    """The same answer, by what the program is proved to be: ML-DSA.Verify on the key, with the junctions that are
    the ones of (xpk, sig, msg) and no others. `verify_j` must agree with it on every input."""
    honest = junctions(name, xpk, sig, msg, prefix, block)
    if block == 136:
        accepted = mldsa_k2pk.verify_k2(name, xpk, sig, msg, prefix)
    else:
        known = computed(name, xpk, sig, msg, prefix, block)
        accepted = known is not None and known[0] and hashlib.shake_256(known[2] + known[3]).digest(PARAMS[name][6]) == known[1]
    return bool(accepted) and honest is not None and given == honest


if __name__ == "__main__":
    import random
    rng = random.Random(1)
    import mldsa_vectors as v
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
        xpk = mldsa_k2pk.expand(name, pk)
        for n in range(4):
            msg = rng.randbytes(rng.choice([0, 32, 200]))
            sig = v.SCHEMES[name]._sign_internal(sk, b"\x00\x00" + msg, rng.randbytes(32))
            given = junctions(name, xpk, sig, msg)
            assert verify_j(name, xpk + sig + given + msg) and verify(name, xpk, sig, given, msg)
            for _ in range(40):
                bad = bytearray(given)
                bad[rng.randrange(BYTES)] ^= 1 << rng.randrange(8)
                assert not verify_j(name, xpk + sig + bytes(bad) + msg) and not verify(name, xpk, sig, bytes(bad), msg)
        print("%s: the junctions of 4 signatures accepted, and 160 of them with one bit changed refused" % name)
