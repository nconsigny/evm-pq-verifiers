"""src/P521.eas against ref/p521.py on random inputs: what the code returns must be what `verify` says.

    python3 units/fuzz_p521.py [cases] [seed]

The inputs are signatures and what is made of one by changing it (a bit, a number, the key, the size), random
bytes, and inputs made for the cases of the additions: a public key k G for a small k or its inverse, and scalars
u1, u2 with few bits set, from which r, s and the digest are taken (any r; such inputs are rarely signatures). It
prints how many inputs went through each case (ref/p521.py: `trace`).
"""
import collections, hashlib, multiprocessing, os, random, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq, p521 as c

P, N, G = c.P, c.N, c.G
ONE, ZERO = "0x" + "00" * 31 + "01", "0x" + "00" * 32


def b66(v):
    return (v % 2**528).to_bytes(66, "big")


def sparse(rng):
    """A scalar with few windows: a few small numbers at random places."""
    return sum(rng.randrange(1, 256) << rng.randrange(0, 512) for _ in range(rng.randrange(1, 4))) % N or 1


def case(seed):
    rng = random.Random(seed)
    kind = rng.randrange(12)
    d = rng.randrange(1, N)
    q = c.mul(d, G)
    digest = hashlib.sha512(b"fuzz %d" % seed).digest()
    r, s = c.sign(d, int.from_bytes(digest, "big"), rng.randrange(1, N))
    data = None
    if kind == 1:
        s = N - s
    elif kind == 2:
        which, bit = rng.randrange(5), rng.randrange(528)
        if which == 0: r ^= 1 << bit
        if which == 1: s ^= 1 << bit
        if which == 2: q = (q[0] ^ (1 << bit), q[1])
        if which == 3: q = (q[0], q[1] ^ (1 << bit))
        if which == 4: digest = (int.from_bytes(digest, "big") ^ (1 << (bit % 512))).to_bytes(64, "big")
    elif kind == 3:
        r, s = rng.choice([(rng.randrange(N), s), (r, rng.randrange(N)), (r + N, s), (r, s + N), (0, s), (r, 0), (N, s), (r, N), (rng.getrandbits(528), s), (r, rng.getrandbits(528))])
    elif kind == 4:
        q = rng.choice([c.mul(rng.randrange(1, N), G), c.neg(q), (q[0] + P, q[1]), (q[0], q[1] + P), (q[1], q[0]), (rng.getrandbits(521), q[1]), (q[0], rng.getrandbits(521)), (0, 0), (P, P)])
    elif kind == 5:
        good = b66(q[0]) + b66(q[1]) + b66(r) + b66(s) + digest
        size = rng.choice([0, 1, 64, 132, 264, 327, 329, 330, 392, 656, rng.randrange(700)])
        data = rng.choice([good[:size] + bytes(max(0, size - 328)), rng.randbytes(size), rng.randbytes(328)])
    elif kind >= 6:
        # u1 = a and u2 = b with few bits, for Q = k G: any r, s = r / b, e = a s, until e is a digest
        k = rng.choice([1, N - 1, 2, N - 2, 3, pow(2, -1, N), N - pow(2, -1, N), pow(3, -1, N), 5, 127, 31])
        q = c.mul(k, G)
        a, b = sparse(rng), sparse(rng)
        if kind >= 9:
            b = (a * pow(k, -1, N) * rng.choice([1, 1, 2, 4, pow(2, -1, N)])) % N or 1      # u2 Q near u1 G
        if kind == 11:
            b = (N - b) % N or 1
        while True:
            r = rng.randrange(1, N) if kind != 8 else rng.randrange(1, 1 << rng.choice([8, 64, 255, 259, 260]))
            s = r * pow(b, -1, N) % N
            e = a * s % N
            if e < 1 << 512 and s:
                break
        digest = e.to_bytes(64, "big")
    if data is None:
        data = b66(q[0]) + b66(q[1]) + b66(r) + b66(s) + digest
        want = c.verify(q, r % 2**528, s % 2**528, int.from_bytes(digest, "big")) if max(q[0], q[1], r, s) < 2**528 else False
        seen = c.trace(q, r, s, int.from_bytes(digest, "big"))[1] if c.on_curve(q) and q[0] < P and q[1] < P and 0 < r < N and 0 < s < N else {"refused before the sum"}
    else:
        want, seen = False, {"not 328 bytes"} if len(data) != 328 else {"random bytes"}
        if len(data) == 328:
            v = [int.from_bytes(data[66 * i:66 * i + 66], "big") for i in range(4)]
            want = c.verify((v[0], v[1]), v[2], v[3], int.from_bytes(data[264:], "big"))
    out, gas = pq.run(pq.code_of("P521"), data)
    return seed, kind, out == (ONE if want else ZERO), want, sorted(seen), gas


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 500
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    seen, bad, valid, gases = collections.Counter(), [], 0, []
    with multiprocessing.Pool(min(16, os.cpu_count())) as pool:
        for s, kind, ok, want, events, gas in pool.imap_unordered(case, range(seed * 10**6, seed * 10**6 + cases), chunksize=4):
            seen.update(events)
            valid += want
            if want:
                gases.append(gas)
            if not ok:
                bad.append((s, kind))
    print("%d inputs, %d of them signatures (gas %s to %s), %d answered wrongly %s" % (cases, valid, min(gases, default="-"), max(gases, default="-"), len(bad), bad[:10]))
    for name, count in sorted(seen.items()):
        print("    %-28s %d" % (name, count))
    sys.exit(1 if bad else 0)
