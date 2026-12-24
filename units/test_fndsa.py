"""The parts of the FN-DSA verifiers, each run alone (units/FNDSA*.eas) and compared with ref/fndsa.py: the decoding
of a signature, the hashing to a point, the product s2 h, the answer. The inputs are made here, and are not
signatures: each part is given what the whole verifier only meets in signatures that it rejects for another
reason. `python3 units/test_fndsa.py [cases]`."""
import os, random, sys
from concurrent.futures import ThreadPoolExecutor
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import fndsa, pq

Q, B = fndsa.Q, fndsa.B_INF
LANE = 2**64 - 1
FLAGS = sum(1 << (14 + 64 * j) for j in range(4))
PA = 0x2000
CASES = int(sys.argv[1]) if len(sys.argv) > 1 else 300
rnd = random.Random(2026)


def code(name):
    return open(os.path.join(ROOT, "units", name + ".hex")).read().strip()


def lanes(data):
    return [int.from_bytes(data[i:i + 8], "big") for i in range(0, len(data), 8)]


def compress(s, size, signs=None):
    """The encoding of the coefficients s in `size` bytes, cut or padded with zeros; `signs` gives the sign bits."""
    v, at = 0, 0
    for i, x in enumerate(s):
        m = abs(x)
        sign = signs[i] if signs else int(x < 0)
        v |= (sign | ((m & 0x7f) << 1) | (1 << (8 + (m >> 7)))) << at
        at += 9 + (m >> 7)
    return (v & ((1 << (8 * size)) - 1)).to_bytes(size, "little"), at


def some_s2(n, size):
    """Bytes for the compressed part of a signature, of many kinds, most of them near a valid encoding."""
    kind = rnd.randrange(12)
    spread = rnd.choice([2, 20, 100, 165, 165, 165, 300, 400, 840])
    s = [max(-B, min(B, int(rnd.gauss(0, spread)))) for _ in range(n)]
    if kind == 0:
        return rnd.randbytes(size)
    if kind == 1:                       # values at the bound and past it
        for _ in range(rnd.randrange(1, 4)):
            s[rnd.randrange(n)] = rnd.choice([B, -B, B + 1, -B - 1, 895, 896, 1023, -1023, 767, 768, -768])
    signs = None
    if kind == 2:                       # a zero with the sign 1
        signs = [int(x < 0) for x in s]
        i = rnd.randrange(n)
        s[i], signs[i] = 0, 1
    data, bits = compress(s, size, signs)
    data = bytearray(data)
    if kind == 3:                       # a bit after the last coefficient
        at = rnd.randrange(bits, 8 * size) if bits < 8 * size else 8 * size - 1
        data[at // 8] |= 1 << (at % 8)
    if kind == 4:                       # the last bit of the signature
        data[-1] |= 0x80
    if kind == 5:                       # any bit
        at = rnd.randrange(8 * size)
        data[at // 8] ^= 1 << (at % 8)
    if kind == 6:                       # a run of zeros: a unary part that does not end
        at = rnd.randrange(size - 2)
        data[at] = data[at + 1] = 0
    if kind == 7:                       # an encoding that ends exactly with the signature, or just past it
        s = [0] * n
        left = 8 * size - 9 * n + rnd.choice([0, 0, 1, 2, 7, 8, 9])
        for i in rnd.sample(range(n), n):
            take = min(6, left)
            s[i] = (128 * take + rnd.randrange(128 if take < 6 else 73)) * rnd.choice([1, -1])
            left -= take
        data = bytearray(compress(s, size)[0])
    return bytes(data)


def inputs(logn, comp=None, msg=b"", h=None):
    n = 1 << logn
    pk = bytes([logn]) + (sum(x << (14 * i) for i, x in enumerate(h)).to_bytes(14 * n // 8, "little") if h else rnd.randbytes(14 * n // 8))
    size = fndsa.SIG_BYTES[logn] - 41
    sig = bytes([0x30 + logn]) + rnd.randbytes(40) + (comp if comp is not None else some_s2(n, size))
    return pk, sig, msg


def run_all(program, datas):
    with ThreadPoolExecutor(max_workers=16) as pool:
        return list(pool.map(lambda d: pq.run(program, d)[0], datas))


def test_decode(logn):
    n, program = 1 << logn, code("FNDSA%dDecode" % (1 << logn))
    cases = [inputs(logn) for _ in range(CASES)]
    valid = 0
    for (pk, sig, msg), out in zip(cases, run_all(program, [pk + sig + msg for pk, sig, msg in cases])):
        memory = bytes.fromhex(out[2:])
        want = fndsa.decode_s2(sig[41:], logn)
        flagged = int.from_bytes(memory[:32], "big") & FLAGS != 0
        assert flagged == (want is None), "decode: the flag"
        if want is not None:
            valid += 1
            assert lanes(memory[PA:PA + 8 * n]) == [x % Q for x in want], "decode: the coefficients"
            squares = int.from_bytes(memory[32:64], "big")
            assert (squares & LANE) + ((squares >> 128) & LANE) == sum(x * x for x in want), "decode: the squares"
    return valid


def test_hash(logn):
    n, program = 1 << logn, code("FNDSA%dHash" % (1 << logn))
    sizes = [0, 1, 5, 6, 7, 61, 62, 68, 69, 70, 71, 77, 78, 135, 136, 137, 204, 205, 206, 207, 341, 342, 1000] + [rnd.randrange(600) for _ in range(CASES // 10)]
    cases = [inputs(logn, comp=b"", msg=rnd.randbytes(size)) for size in sizes]
    cases = [(pk, sig + bytes(fndsa.SIG_BYTES[logn] - len(sig)), msg) for pk, sig, msg in cases]
    for (pk, sig, msg), out in zip(cases, run_all(program, [pk + sig + msg for pk, sig, msg in cases])):
        assert lanes(bytes.fromhex(out[2:])) == fndsa.hash_to_point(sig[1:41], fndsa.message_representative(pk, msg), logn), "hash: the point"
    return len(cases)


def test_product(logn):
    n, program = 1 << logn, code("FNDSA%dProduct" % (1 << logn))
    cases = []
    for i in range(max(CASES // 10, 8)):
        kind = i % 4
        h = [rnd.randrange(Q) for _ in range(n)]
        s = [rnd.randrange(-B, B + 1) for _ in range(n)]
        if kind == 1:                   # the largest values everywhere
            h, s = [Q - 1] * n, [rnd.choice([B, -B, -1, 1]) for _ in range(n)]
        if kind == 2:                   # a coefficient of h that is Q or more
            h[rnd.randrange(n)] = rnd.choice([Q, Q + 1, 2**14 - 1, rnd.randrange(Q, 2**14)])
        if kind == 3:                   # small coefficients, as those of a signature
            s = [int(rnd.gauss(0, 165)) for _ in range(n)]
        comp, bits = compress(s, 4 * n)
        size = fndsa.SIG_BYTES[logn] - 41
        if bits > 8 * size:             # too long for a signature: fewer large values
            s = [x % 128 for x in s]
            comp, bits = compress(s, 4 * n)
        cases.append((h, s, inputs(logn, comp=comp[:size], h=h)))
    for (h, s, (pk, sig, msg)), out in zip(cases, run_all(program, [pk + sig + msg for h, s, (pk, sig, msg) in cases])):
        memory = bytes.fromhex(out[2:])
        assert (int.from_bytes(memory[:32], "big") & FLAGS != 0) == (max(h) >= Q), "product: the flag"
        want = fndsa.intt([a * (b % Q) % Q for a, b in zip(fndsa.ntt([x % Q for x in s], logn), h)], logn)
        got = lanes(memory[PA:PA + 8 * n])
        assert [x % Q for x in got] == want and max(got) < Q << logn, "product: the coefficients"
    return len(cases)


def test_answer(logn):
    n, program = 1 << logn, code("FNDSA%dAnswer" % (1 << logn))
    beta = fndsa.SQ_BETA[logn]
    cases = []
    for i in range(CASES):
        kind = i % 8
        s1 = [max(-B, min(B, int(rnd.gauss(0, 165)))) for _ in range(n)]
        norm2, bad = rnd.randrange(beta // 2), 0
        if kind == 1:                   # a coefficient at the bound, or past it
            s1[rnd.randrange(n)] = rnd.choice([B, -B, B + 1, -B - 1, Q // 2, -(Q // 2), 2000, -2000])
        if kind == 2:                   # the squared norm at the bound, or past it by one
            norm2 = beta - sum(x * x for x in s1) + rnd.choice([0, 0, 1, -1])
        if kind == 3:                   # a flag, in one lane
            bad = 1 << (14 + 64 * rnd.randrange(4))
        if kind == 4:                   # bits that are not flags
            bad = rnd.getrandbits(256) & ~FLAGS
        if kind == 5:                   # every coefficient at the bound: the norm is past its own
            s1 = [rnd.choice([B, -B]) for _ in range(n)]
        c = [rnd.randrange(Q) for _ in range(n)]
        # s2 h, each coefficient any number below N Q of its class
        w = [(a - b) % Q + Q * rnd.randrange(n) for a, b in zip(c, s1)]
        if kind == 6:
            w = [(a - b) % Q + Q * (n - 1) for a, b in zip(c, s1)]
        half = rnd.randrange(norm2 + 1) if norm2 >= 0 else 0
        squares = (half << 128) | (rnd.getrandbits(40) << 64) | (norm2 - half) if norm2 >= 0 else 0
        ok = bad & FLAGS == 0 and max(abs(x) for x in s1) <= B and sum(x * x for x in s1) + max(norm2, 0) <= beta
        data = bad.to_bytes(32, "big") + squares.to_bytes(32, "big") + b"".join(x.to_bytes(8, "big") for x in w + c)
        cases.append((data, ok))
    accepted = 0
    for (data, ok), out in zip(cases, run_all(program, [data for data, ok in cases])):
        assert out == (pq.ONE if ok else pq.REFUSED), "answer"
        accepted += ok
    assert run_all(program, [cases[0][0][:-1], cases[0][0] + b"\0", b""]) == [pq.REFUSED] * 3
    return accepted, len(cases)


if __name__ == "__main__":
    for logn in (9, 10):
        print("FN-DSA-%d: decode %d cases (%d valid encodings), hash %d, product %d, answer %s" % (
            1 << logn, CASES, test_decode(logn), test_hash(logn), test_product(logn), "%d accepted of %d" % test_answer(logn)))
