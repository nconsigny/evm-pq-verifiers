"""The routine of src/slhdsa/geas/lib/Sha512.eas against a plain compression function, which is checked against hashlib:
on random hash values and blocks, on edge ones, and on whole messages padded here."""
import hashlib, os, random, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools")]
import pq

M = 2**64 - 1
IV = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
      0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]


def primes(n):
    out, c = [], 2
    while len(out) < n:
        if all(c % p for p in out):
            out.append(c)
        c += 1
    return out


def root3(n):
    """The integer cube root of n."""
    x = int(round(n ** (1 / 3)))
    while x ** 3 > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


K = [root3(p << 192) & M for p in primes(80)]       # the 64 first bits of the fractional part of the cube root


def rotr(x, r):
    return ((x >> r) | (x << (64 - r))) & M


def compress(state, block):
    w = [int.from_bytes(block[8 * i:8 * i + 8], "big") for i in range(16)]
    for t in range(16, 80):
        s0 = rotr(w[t - 15], 1) ^ rotr(w[t - 15], 8) ^ (w[t - 15] >> 7)
        s1 = rotr(w[t - 2], 19) ^ rotr(w[t - 2], 61) ^ (w[t - 2] >> 6)
        w.append((s1 + w[t - 7] + s0 + w[t - 16]) & M)
    a, b, c, d, e, f, g, h = state
    for t in range(80):
        t1 = (h + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ (~e & M & g)) + K[t] + w[t]) & M
        t2 = ((rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & M
        a, b, c, d, e, f, g, h = (t1 + t2) & M, a, b, c, (d + t1) & M, e, f, g
    return [(x + y) & M for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def padded(message):
    return message + b"\x80" + bytes(-(len(message) + 17) % 128) + (8 * len(message)).to_bytes(16, "big")


def sha512(message):
    state = IV
    data = padded(message)
    for at in range(0, len(data), 128):
        state = compress(state, data[at:at + 128])
    return b"".join(x.to_bytes(8, "big") for x in state)


def words(state):
    return b"".join(x.to_bytes(32, "big") for x in state)


if __name__ == "__main__":
    for n in (0, 1, 111, 112, 127, 128, 129, 1000):
        data = (bytes(range(256)) * 4)[:n]
        assert sha512(data) == hashlib.sha512(data).digest(), n
    code = pq.code_of("units/Sha512")
    out, gas = pq.run(code, b"")
    assert out == "0x" + words(IV).hex(), "the initial hash value"
    random.seed(2)
    cases = [([0] * 8, bytes(128)), ([M] * 8, b"\xff" * 128), ([M] * 8, bytes(128)), ([0] * 8, b"\xff" * 128),
             ([1 << 63] * 8, b"\x80" + bytes(127)), (IV, b"\x00" * 127 + b"\x01")]
    cases += [([random.getrandbits(64) for _ in range(8)], random.randbytes(128)) for _ in range(200)]
    gases = set()
    for state, block in cases:
        out, gas = pq.run(code, words(state) + block)
        assert out == "0x" + words(compress(state, block)).hex(), (state, block.hex())
        gases.add(gas)
    lengths = [0, 1, 55, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 1000]
    for n in lengths:
        data = random.randbytes(n)
        out, gas = pq.run(code, words(IV) + padded(data))
        assert bytes.fromhex(out[2:]) == words([int.from_bytes(hashlib.sha512(data).digest()[8 * i:8 * i + 8], "big") for i in range(8)]), n
    one, _ = pq.run(code, words(IV) + bytes(128))
    two = pq.run(code, words(IV) + bytes(256))[1]
    print("ok: %d blocks, %d messages; gas of one block in the unit program: %s; of each further block: %d" % (
        len(cases), len(lengths), sorted(gases), two - pq.run(code, words(IV) + bytes(128))[1]))
