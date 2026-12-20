"""The identity that research/HINTED-SPONGE.md rests on, checked on random inputs:

    keccak256(pad_shake(X) || tail) = trunc_256(f(S_n xor pad_keccak(tail)))

where S_n is the state SHAKE256(X) squeezes from (the sponge state after its padded blocks are absorbed), f is
Keccak-f[1600], and pad_keccak(tail) = tail || 0x01 || 0.. || 0x80 is the last block of Keccak-256, for a tail
shorter than 135 bytes. Run with .venv/bin/python (pycryptodome is the Keccak-256 of the EVM)."""
import hashlib
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref"))
import keccak
from Crypto.Hash import keccak as K


def keccak256(b):
    return K.new(digest_bits=256, data=b).digest()


def absorb(blocks):
    """The sponge state after full 136-byte blocks, as 25 lanes."""
    a = [0] * 25
    for at in range(0, len(blocks), 136):
        for i in range(17):
            a[i] ^= int.from_bytes(blocks[at + 8 * i:at + 8 * i + 8], "little")
        a = keccak.f1600(a)
    return a


def state_bytes(a):
    return b"".join(v.to_bytes(8, "little") for v in a)


def pad_shake(x):
    p = bytearray(x) + b"\x1f" + bytes(-(len(x) + 1) % 136)
    p[-1] |= 0x80
    return bytes(p)


def fingerprint(state, tail):
    block = bytearray(tail) + b"\x01" + bytes(135 - len(tail))
    block[135] |= 0x80
    a = list(state)
    for i in range(17):
        a[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
    return state_bytes(keccak.f1600(a))[:32]


if __name__ == "__main__":
    random.seed(7)
    for n in (0, 1, 15, 16, 135, 136, 137, 832, 1088, 1223, 1224):
        x = bytes(random.getrandbits(8) for _ in range(n))
        p = pad_shake(x)
        s = absorb(p)
        assert state_bytes(s)[:136] == hashlib.shake_256(x).digest(136), n
        for tail in (b"", b"\x00", b"\xff", b"ab", bytes(134), bytes(range(134))):
            assert keccak256(p + tail) == fingerprint(s, tail), (n, tail)
    print("ok")
