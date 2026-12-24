"""The hint of src/mldsa/44/geas/MLDSA44H.eas, MLDSA65H.eas and MLDSA87H.eas, and what those programs answer; and the same for
src/mldsa/44/geas/MLDSA44H2.eas, MLDSA65H2.eas and MLDSA87H2.eas, whose kernels and key are others.

The input of a hinted verifier is xpk || sig || hint || msg: the expanded key and the signature of the verifiers
with kernels (ref/mldsa_kpk.py; ref/mldsa_k2pk.py for a program whose name ends with 2: `kernels2`), then

    R*     200 - CT bytes    the state S that SHAKE256(mu || w1Encode(w1')) squeezes from (the sponge state after
                             its padded blocks are absorbed), without its first CT bytes, which are c~ when the
                             signature holds; the 8 bytes of each lane reversed
    mu*    64 bytes          mu = SHAKE256(tr || M', 64), as FIPS 204 has it
    O*     136 bytes         the first block of SHAKE256(c~), the 8 bytes of each of its 17 lanes reversed

(a lane with its bytes reversed is the number that Keccak makes of it, written as the EVM reads numbers), 368,
352 and 336 bytes for the three sets. `hint` computes it from the input; `verify_h` is what the program answers
for any bytes in its place: research/HINTED-SPONGE.md says why that is ML-DSA.Verify's answer for the hint that
`hint` gives, and what is assumed of other hints. The hint is the same for the two families of kernels: it is
made of mu, of c~ and of w1Encode(w1'), which the two compute alike for a key of the same matrix, t1 and tr.

In every function, `name` is a set (MLDSA44: the key is ref/mldsa_kpk.py's) or a program (MLDSA44H, MLDSA44H2,
MLDSA44HC2..): the key is ref/mldsa_k2pk.py's if and only if the name ends with 2."""

import hashlib
import re
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import keccak
import mldsa
import mldsa_k2pk
import mldsa_kpk
from mldsa import PARAMS, Q

try:                                    # the Keccak-256 of the EVM: pycryptodome's if it is there (faster)
    from Crypto.Hash import keccak as _fast

    def keccak256(data):
        return _fast.new(digest_bits=256, data=data).digest()
except ImportError:
    def keccak256(data):
        return keccak.sponge(136, 0x01, data, 32)

TAILS = (b"", b"\x00")                  # what follows the padded blocks in the two fingerprints


def kernels2(name):
    """Whether `name` is of a program on the kernels MLDSAForward2 and MLDSA*Matrix2: its key is then
    ref/mldsa_k2pk.py's, and its answer is defined for every key."""
    return bool(re.search(r"2[IM]?$", name))


def size(name):
    """The bytes of a hint."""
    return 400 - PARAMS[mldsa_kpk.base(name)][6]


def reversed_lanes(data):
    """Each 8 bytes of `data` reversed."""
    assert len(data) % 8 == 0
    return b"".join(data[at:at + 8][::-1] for at in range(0, len(data), 8))


def pad_shake(x):
    """The blocks that SHAKE256 absorbs for the input x."""
    p = bytearray(x) + b"\x1f" + bytes(-(len(x) + 1) % 136)
    p[-1] |= 0x80
    return bytes(p)


def lanes(state):
    return [int.from_bytes(state[8 * i:8 * i + 8], "little") for i in range(25)]


def unlanes(a):
    return b"".join(v.to_bytes(8, "little") for v in a)


def permuted(state):
    """Keccak-f[1600] of a state of 200 bytes."""
    return unlanes(keccak.f1600(lanes(state)))


def absorbed(blocks):
    """The sponge state after full 136-byte blocks: 200 bytes."""
    state = bytes(200)
    for at in range(0, len(blocks), 136):
        block = blocks[at:at + 136] + bytes(64)
        state = permuted(bytes(a ^ b for a, b in zip(state, block)))
    return state


def last_block(tail):
    """What Keccak-256 absorbs last, after full blocks and the bytes `tail`: a state."""
    block = bytearray(tail) + b"\x01" + bytes(135 - len(tail)) + bytes(64)
    block[135] |= 0x80
    return bytes(block)


def fingerprint(state, tail):
    """trunc_256(f(state xor last_block(tail))): keccak256(blocks || tail) if `state` is the state after the blocks."""
    return permuted(bytes(a ^ b for a, b in zip(state, last_block(tail))))[:32]


def parts(name, data):
    """The input of a hinted verifier cut: (xpk, sig, hint, msg), or None if it is shorter than the first three."""
    std = mldsa_kpk.base(name)
    xb, sb, hb = mldsa_kpk.size(name), mldsa.sizes(std)[1], size(name)
    if len(data) < xb + sb + hb:
        return None
    return data[:xb], data[xb:xb + sb], data[xb + sb:xb + sb + hb], data[xb + sb + hb:]


def cut_hint(name, given):
    """(R*, mu*, O*) of a hint, the lanes of R* and of O* with their bytes in the order of Keccak's."""
    r = 200 - PARAMS[mldsa_kpk.base(name)][6]
    return reversed_lanes(given[:r]), given[r:r + 64], reversed_lanes(given[r + 64:])


def ball(ct, tau, first, block=136):
    """SampleInBall (Algorithm 29) on a stream whose first block is `first` (136 bytes, of which `block` are
    read) and whose others are those of SHAKE256(ct): c, and the number of blocks read."""
    more = hashlib.shake_256(ct).digest(136 * 64)
    stream = first[:block] + b"".join(more[136 * n:136 * n + block] for n in range(1, 64))
    h, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
    for i in range(256 - tau, 256):
        while stream[at] > i:
            at += 1
        j = stream[at]
        at += 1
        c[i] = c[j]
        c[j] = Q - 1 if (h >> (i + tau - 256)) & 1 else 1
    return c, (at + block - 1) // block


def commitment(name, xpk, sig, c):
    """(in range, w1Encode(w1')) for the signature and the challenge polynomial c, as Algorithm 8 computes them
    with the matrix and NTT(t1 2^13) of xpk; None if the hints of the signature are refused (Algorithm 21). For
    a key of ref/mldsa_k2pk.py: with its elements, every field modulo Q, whatever the key is."""
    std = mldsa_kpk.base(name)
    k, l, tau, g1bits, g2, omega, ctb = PARAMS[std]
    beta, g1 = tau * mldsa.ETA[std], 1 << g1bits
    zb = 32 * (g1bits + 1)
    z = [[(g1 - v) % Q for v in mldsa.bits_le(sig[ctb + zb * j:ctb + zb * (j + 1)], g1bits + 1, 256)] for j in range(l)]
    h = mldsa.hint_unpack(sig[ctb + zb * l:], k, omega)
    if h is None:
        return None
    if kernels2(name):
        A, t, tr = mldsa_k2pk.unpack(name, xpk)
        transforms = [mldsa_k2pk.six(p) for p in z] + [mldsa_k2pk.six(c)]
        enc = b"".join(mldsa_k2pk.row(name, transforms, A[r] + [t[r]], h[r]) for r in range(k))
        return max(min(x, Q - x) for p in z for x in p) < g1 - beta, enc
    A, t, tr = mldsa_kpk.unpack(name, xpk)
    assert all(x < Q for row in A for p in row for x in p) and all(x < Q for p in t for x in p), "a cell that is not below Q"
    zh, ch = [mldsa.ntt(p) for p in z], mldsa.ntt(c)
    w = [mldsa.intt([(sum(A[r][s][n] * zh[s][n] for s in range(l)) - ch[n] * t[r][n]) % Q for n in range(256)]) for r in range(k)]
    w1 = [[mldsa.use_hint(h[r][n], w[r][n], g2) for n in range(256)] for r in range(k)]
    width = 6 if g2 == (Q - 1) // 88 else 4
    enc = b"".join(sum(v << (width * n) for n, v in enumerate(p)).to_bytes(32 * width, "little") for p in w1)
    return max(min(x, Q - x) for p in z for x in p) < g1 - beta, enc


def hint(name, xpk, sig, msg, prefix=b"\x00\x00", block=136):
    """The hint of the input xpk || sig || msg, as ML-DSA.Verify's own computation gives it: the one with which
    the program answers as ML-DSA.Verify does. If the hints of the signature are refused there is no w1', and R*
    is zeros (the program then answers 0 whatever the hint is). (`block`: see `verify_h`.)"""
    std = mldsa_kpk.base(name)
    tau, ctb = PARAMS[std][2], PARAMS[std][6]
    ct = sig[:ctb]
    mu = hashlib.shake_256(xpk[-64:] + prefix + msg).digest(64)
    first = hashlib.shake_256(ct).digest(136)
    c = ball(ct, tau, first, block)[0]
    assert block != 136 or c == mldsa.sample_in_ball(ct, tau)
    made = commitment(name, xpk, sig, c)
    rest = bytes(200 - ctb) if made is None else absorbed(pad_shake(mu + made[1]))[ctb:]
    return reversed_lanes(rest) + mu + reversed_lanes(first)


def hint_of_key(name, pk, sig, msg, prefix=b"\x00\x00"):
    """The same, for a standard public key."""
    return hint(name, (mldsa_k2pk if kernels2(name) else mldsa_kpk).expand(name, pk), sig, msg, prefix)


def verify_h(name, data, prefix=b"\x00\x00", block=136):
    """What src/mldsa/*/geas/MLDSA*H.eas answers for the input `data`, when the kernels are there and every cell of the key is
    below Q; and what src/mldsa/*/geas/MLDSA*H2.eas answers, whatever the key is. `block` is the bytes of a block that
    SampleInBall reads (136; a test reads fewer)."""
    cut = parts(name, data)
    if cut is None:
        return False
    xpk, sig, given, msg = cut
    std = mldsa_kpk.base(name)
    tau, ctb = PARAMS[std][2], PARAMS[std][6]
    ct, (rest, mu, first) = sig[:ctb], cut_hint(name, given)
    c, blocks = ball(ct, tau, first, block)
    made = commitment(name, xpk, sig, c)
    if made is None or not made[0]:
        return False
    if mu != hashlib.shake_256(xpk[-64:] + prefix + msg).digest(64) or first != hashlib.shake_256(ct).digest(136):
        return False
    x, state = pad_shake(mu + made[1]), ct + rest
    return all(fingerprint(state, tail) == keccak256(x + tail) for tail in TAILS)


def states(name, data, prefix=b"\x00\x00"):
    """The four states that the program permutes at once, each 200 bytes, in the order of the lanes 3, 2, 1, 0 of
    its words: that of mu (the last block of tr || M' added to the state after the blocks before it), that of
    SampleInBall, and S* with the last block of each fingerprint."""
    xpk, sig, given, msg = parts(name, data)
    ctb = PARAMS[mldsa_kpk.base(name)][6]
    blocks = pad_shake(xpk[-64:] + prefix + msg)
    before = absorbed(blocks[:-136])
    first = bytes(a ^ b for a, b in zip(before, blocks[-136:] + bytes(64)))
    state = sig[:ctb] + cut_hint(name, given)[0]
    return [first, pad_shake(sig[:ctb]) + bytes(64)] + [bytes(a ^ b for a, b in zip(state, last_block(tail))) for tail in TAILS]


def packed(four):
    """Four states as the four-way permutation has them: 25 words, the lane i of the state j (of the order of
    `states`) in the bits from 64 (3 - j) of the word i."""
    return b"".join(sum(int.from_bytes(s[8 * i:8 * i + 8], "little") << (64 * (3 - j)) for j, s in enumerate(four)).to_bytes(32, "big") for i in range(25))


if __name__ == "__main__":
    import random
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    rng = random.Random(1)
    for name, scheme in (("MLDSA44", ML_DSA_44), ("MLDSA65", ML_DSA_65), ("MLDSA87", ML_DSA_87)):
        pk, sk = scheme._keygen_internal(rng.randbytes(32))
        xpk = mldsa_kpk.expand(name, pk)
        for length in (0, 32, 69, 70, 300):
            msg = rng.randbytes(length)
            sig = scheme._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
            given = hint(name, xpk, sig, msg)
            assert len(given) == size(name) and verify_h(name, xpk + sig + given + msg)
            for at in (0, len(given) - 201, len(given) - 200, len(given) - 137, len(given) - 136, len(given) - 1):      # R*, mu*, O*: first and last bytes
                other = given[:at] + bytes([given[at] ^ 1]) + given[at + 1:]
                assert not verify_h(name, xpk + sig + other + msg)
            assert not verify_h(name, xpk + sig + given + msg + b"x")
            bad = sig[:40] + bytes([sig[40] ^ 4]) + sig[41:]
            assert not verify_h(name, xpk + bad + hint(name, xpk, bad, msg) + msg) and not verify_h(name, xpk + bad + given + msg)
    print("ok")
