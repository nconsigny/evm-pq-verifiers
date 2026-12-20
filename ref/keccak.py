"""Keccak-f[1600] and the sponge, for the tests: FIPS 202, written plainly."""

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
      0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
      0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
M = 2**64 - 1


def rot(v, r):
    return ((v << r) | (v >> (64 - r))) & M if r else v


def offsets():
    r, (x, y) = {(0, 0): 0}, (1, 0)
    for t in range(24):
        r[(x, y)] = (t + 1) * (t + 2) // 2 % 64
        x, y = y, (2 * x + 3 * y) % 5
    return r


R = offsets()


def f1600(a):
    """The permutation of 25 lanes, a[x + 5 y]."""
    a = list(a)
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rot(a[x + 5 * y] ^ d[x], R[(x, y)])
        a = [b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & M & b[(x + 2) % 5 + 5 * y]) for y in range(5) for x in range(5)]
        a[0] ^= rc
    return a


def sponge(rate, suffix, data, size):
    """Keccak[1600 - 8 rate] of `data` with the padding byte `suffix` (0x1f for SHAKE, 0x06 for SHA-3): `size` bytes."""
    block = bytearray(data) + bytes([suffix]) + bytes(-(len(data) + 1) % rate)
    block[-1] |= 0x80
    a, out = [0] * 25, b""
    for at in range(0, len(block), rate):
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(block[at + 8 * i:at + 8 * i + 8], "little")
        a = f1600(a)
    while len(out) < size:
        out += b"".join(v.to_bytes(8, "little") for v in a[:rate // 8])
        if len(out) < size:
            a = f1600(a)
    return out[:size]


if __name__ == "__main__":
    import hashlib
    for n in (0, 1, 135, 136, 137, 500):
        data = bytes(range(256)) * 2
        assert sponge(136, 0x1f, data[:n], 300) == hashlib.shake_256(data[:n]).digest(300)
        assert sponge(168, 0x1f, data[:n], 400) == hashlib.shake_128(data[:n]).digest(400)
        assert sponge(136, 0x06, data[:n], 32) == hashlib.sha3_256(data[:n]).digest()
    print("ok")
