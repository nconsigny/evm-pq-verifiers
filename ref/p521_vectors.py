"""Writes vectors/P521.json, the vectors of src/p521/geas/P521.eas: pk = Qx || Qy, sig = r || s, msg = the SHA-512 digest.

    .venv/bin/python ref/p521_vectors.py

They are Wycheproof's ecdsa_secp521r1_sha512_p1363 (ref/data/, from github.com/C2SP/wycheproof, testvectors_v1),
those of its tests whose signature is 132 bytes; signatures made here for the cases of the verifier (ref/p521.py,
`trace`); and inputs that are not signatures, one for each test the verifier makes. What a vector must be answered
is what ref/p521.py's `verify` says, which is Wycheproof's result where there is one, and what the `cryptography`
package says where it can be asked (a public key on the curve, r and s in range).
"""
import hashlib, json, os, random, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
import p521 as c

P, N, G = c.P, c.N, c.G
rng = random.Random(0x521)
vectors = []


def b66(v):
    return v.to_bytes(66, "big")


def library(q, r, s, digest):
    """What the `cryptography` package says, or None if it is not there."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
    except ImportError:
        return None
    key = ec.EllipticCurvePublicNumbers(q[0], q[1], ec.SECP521R1()).public_key()
    try:
        key.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA512())))
        return True
    except InvalidSignature:
        return False


def put(name, q, r, s, digest, expect=None, cases=None):
    """A vector of well-formed numbers: its answer is `verify`'s, which must be `expect` if that is given. `cases`
    are cases of the additions that the verifier must go through for it."""
    e = int.from_bytes(digest, "big")
    valid = c.verify(q, r, s, e)
    assert expect is None or valid == expect, name
    if c.on_curve(q) and q[0] < P and q[1] < P and 0 < r < N and 0 < s < N and len(digest) == 64:
        answer, seen = c.trace(q, r, s, e)
        assert answer == valid and set(cases or ()) <= seen, (name, seen)
        assert library(q, r, s, digest) in (None, valid), name
    else:
        assert not cases
    vectors.append({"name": name, "pk": (b66(q[0]) + b66(q[1])).hex(), "sig": (b66(r) + b66(s)).hex(), "msg": digest.hex(), "valid": valid})


def raw(name, data):
    """An input that is not 328 bytes: not a signature."""
    vectors.append({"name": name, "input": data.hex(), "valid": False})


def signed(d, digest, k=None):
    e = int.from_bytes(digest, "big")
    return c.sign(d, e, k or rng.randrange(1, N))


def forged(q, a_of, b):
    """A signature (r, s, e) for the public key q, of which no private key is needed: with u1 = a and u2 = b, the
    point is R = a G + b Q, r is its x, s = r / b and e = a s. e must be a digest, below 2^512: a_of(t) is tried
    for t = 0, 1, .. until it is (one a in 512 is)."""
    bq = c.mul(b, q)
    for t in range(1 << 20):
        a = a_of(t) % N
        point = c.add(c.mul(a, G), bq)
        if point is c.O or point[0] % N == 0:
            continue
        r = point[0] % N
        s = r * pow(b, -1, N) % N
        e = a * s % N
        if e < 1 << 512 and s:
            return r, s, e.to_bytes(64, "big")


def sqrt(v):
    y = pow(v, (P + 1) // 4, P)
    return y if y * y % P == v % P else None


# ---------------------------------------------------------------- Wycheproof
suite = json.load(open(os.path.join(ROOT, "ref", "data", "ecdsa_secp521r1_sha512_p1363_test.json")))
kept = dropped = 0
for group in suite["testGroups"]:
    q = (int(group["publicKey"]["wx"], 16), int(group["publicKey"]["wy"], 16))
    for t in group["tests"]:
        sig = bytes.fromhex(t["sig"])
        if len(sig) != 132:
            dropped += 1                    # not r || s of 66 bytes each: no input of this verifier
            continue
        assert t["result"] in ("valid", "invalid")
        kept += 1
        put("wycheproof %d: %s" % (t["tcId"], t["comment"]), q, int.from_bytes(sig[:66], "big"), int.from_bytes(sig[66:], "big"),
            hashlib.sha512(bytes.fromhex(t["msg"])).digest(), expect=t["result"] == "valid")
assert (kept, dropped) == (304, 14)

# ---------------------------------------------------------------- signatures
d0 = rng.randrange(1, N)
q0 = c.mul(d0, G)
m0 = hashlib.sha512(b"PQverifiers P-521").digest()
r0, s0 = signed(d0, m0)
put("valid", q0, r0, s0, m0, True)
put("valid, s replaced by n - s", q0, r0, N - s0, m0, True)
for i in range(8):
    d = rng.randrange(1, N)
    digest = hashlib.sha512(b"message %d" % i).digest()
    put("valid, random key %d" % i, c.mul(d, G), *signed(d, digest), digest, True)
put("valid, digest 0: u1 is n", q0, *signed(d0, bytes(64)), bytes(64), True)
put("valid, digest 2^512 - 1", q0, *signed(d0, b"\xff" * 64), b"\xff" * 64, True)
put("valid, Q = G", G, *signed(1, m0), m0, True)
put("valid, Q = -G", c.neg(G), *signed(N - 1, m0), m0, True)
put("valid, Q = 2 G", c.mul(2, G), *signed(2, m0), m0, True)
put("valid, the nonce is the private key", q0, *signed(d0, m0, d0), m0, True)
put("valid, the nonce is 1: r is Gx", q0, *signed(d0, m0, 1), m0, True)
put("valid, the nonce is n - 1", q0, *signed(d0, m0, N - 1), m0, True)

# A public key with x = 0, if the curve has one, and one with a large x: signed without a private key.
y = sqrt(c.B)
if y is not None:
    r, s, digest = forged((0, y), lambda t: 1000 + t, 7)
    put("valid, Qx = 0", (0, y), r, s, digest, True)
    put("Qx = p, for the point with x = 0", (P, y), r, s, digest, False)
x = next(x for x in range(P - 1, 0, -1) if sqrt(x**3 - 3 * x + c.B) is not None)
r, s, digest = forged((x, sqrt(x**3 - 3 * x + c.B)), lambda t: 2000 + t, 11)
put("valid, Qx = p - %d" % (P - x), (x, sqrt(x**3 - 3 * x + c.B)), r, s, digest, True)

# The cases of the additions. For Q = k G, every sum on the way is a known multiple of G, and r, s and the digest
# are taken from the scalars that are wanted, u1 = a and u2 = b. The verifier's scalars are a and b, or a + n and
# b + n (ref/p521.py: `scalars`): mostly the second for a small scalar, whose top bit is then the bit 521.
def staged(name, k, top_a, top_b, cases):
    """A signature for the public key k G with u1 = top_a + t and u2 = top_b + t', t and t' below 2^200, that goes
    through `cases`."""
    q = c.mul(k, G)
    while True:
        a, b = top_a + rng.randrange(1 << 200), top_b + rng.randrange(1 << 200)
        point = c.mul(a + k * b, G)
        if point is c.O or point[0] % N == 0:
            continue
        r = point[0] % N
        s = r * pow(b, -1, N) % N
        e = a * s % N
        if e < 1 << 512 and set(cases) <= c.trace(q, r, s, e)[1]:
            return put(name, q, r, s, e.to_bytes(64, "big"), True, cases)

half = pow(2, -1, N)
staged("valid, Q = G: G then Q add 31 G, a doubling", 1, 31 << 516, 31 << 516, ["G first", "Q same"])
staged("valid, Q = -G: G adds 31 G and Q its opposite, the point at infinity on the way", N - 1, 31 << 516, 31 << 516, ["G first", "Q opposite"])
staged("valid, Q = 2 G: Q adds 31 Q to 62 G, a doubling", 2, 31 << 516, 31 << 515, ["G first", "Q same"])
staged("valid, Q = G / 2: G adds G to 2 Q, a doubling", half, 1 << 520, 1 << 450, ["Q first", "G same"])
staged("valid, Q = -G / 2: G adds G to -G, the point at infinity on the way", N - half, 1 << 520, 1 << 450, ["Q first", "G opposite"])
staged("valid, Q = 127 G / 128: G adds 127 G to 128 Q, a doubling", 127 * pow(128, -1, N) % N, 127 << 514, 1 << 450, ["Q first", "G same"])

# The same sums for inputs that are not signatures: any r, s = r / b and e = a s give the scalars a and b.
def staged_not(name, k, top_a, top_b, cases):
    q = c.mul(k, G)
    while True:
        a, b, r = top_a + rng.randrange(1 << 200), top_b + rng.randrange(1 << 200), rng.randrange(1, N)
        s = r * pow(b, -1, N) % N
        e = a * s % N
        if e < 1 << 512 and set(cases) <= c.trace(q, r, s, e)[1]:
            return put(name, q, r, s, e.to_bytes(64, "big"), False, cases)

staged_not("not a signature, Q = G: G then Q add 31 G, a doubling", 1, 31 << 516, 31 << 516, ["G first", "Q same"])
staged_not("not a signature, Q = -G: G adds 31 G and Q its opposite", N - 1, 31 << 516, 31 << 516, ["G first", "Q opposite"])
staged_not("not a signature, Q = G / 2: G adds G to 2 Q, a doubling", half, 1 << 520, 1 << 450, ["Q first", "G same"])
staged_not("not a signature, Q = -G / 2: G adds G to -G", N - half, 1 << 520, 1 << 450, ["Q first", "G opposite"])

# u1 G + u2 Q is the point at infinity, and r is the x of the last point that the verifier adds, T: the sum was
# -T before, and X = r Z^2 holds for it. Only that the sum is the point at infinity says that this is no signature.
def last_added(q, u1, u2):
    dg, dq = c.digits(u1, c.WG), c.digits(u2, c.WQ)
    j = min(min(dg), min(dq))
    return c.mul(dq[j], q) if j in dq else c.mul(dg[j], G)

# Here T = 3 G: r is its x, e is any digest, the public key is k G with k = -e / r, and u2 = b is any scalar for
# which the last addition is that of 3 G (u1 = -k b then ends with the window 3, below the last window of u2).
r = c.mul(3, G)[0] % N
e = rng.getrandbits(512)
q = c.mul(-e * pow(r, -1, N) % N, G)
found = None
while not found:
    b = rng.randrange(1, N)
    s = r * pow(b, -1, N) % N
    if last_added(q, *c.scalars(r, s, e)) == c.mul(3, G) and min(c.digits(c.scalars(r, s, e)[0], c.WG)) < min(c.digits(c.scalars(r, s, e)[1], c.WQ)):
        found = (r, s, e)
put("u1 G + u2 Q is the point at infinity, and r is the x of the last point added", q, *found[:2], found[2].to_bytes(64, "big"), False, ["ends at infinity"])

# u1 G + u2 Q is the point at infinity: e = -k r for Q = k G.
for i in range(2):
    k = rng.randrange(1, N)
    e, r, s = rng.getrandbits(512), None, rng.randrange(1, N)
    r = rng.randrange(1, N)
    k = -e * pow(r, -1, N) % N
    put("u1 G + u2 Q is the point at infinity (%d)" % i, c.mul(k, G), r, s, e.to_bytes(64, "big"), False, ["ends at infinity"])

# x = r + n: a point whose x is n or more, r = x - n.
x = next(x for x in range(N + 2, N + 1000) if sqrt(x**3 - 3 * x + c.B) is not None)
big = (x, sqrt(x**3 - 3 * x + c.B))
b = rng.randrange(1, N)
for t in range(1 << 20):
    a = rng.randrange(1, N)
    r, s = x - N, (x - N) * pow(b, -1, N) % N
    e = a * s % N
    if e < 1 << 512:
        q = c.add(c.mul(pow(b, -1, N), big), c.neg(c.mul(a * pow(b, -1, N), G)))       # Q = (R - a G) / b
        digest = e.to_bytes(64, "big")
        break
put("valid, x = r + n: the x of the point is not below n", q, r, s, digest, True, ["x = r + n"])
put("r is one less than x - n", q, r - 1, s, digest, False)
put("r = x, which is not below n, for x = r + n", q, x, s, digest, False)
dq = rng.randrange(1, N)
qq = c.mul(dq, G)
r, s = signed(dq, m0)
put("r below p - n, and x is neither r nor r + n", qq, 5, s, m0, False, ["r < p - n"])

# ---------------------------------------------------------------- what is not a signature
# A public key that is not on the curve, and r, s, e that the rest of the verification accepts for it: the formulas
# of the sums do not have b in them, and `trace` computes for this point what the verifier would, were the point
# not tested. Only that test says that this is no signature. (The point is on y^2 = x^3 - 3 x + b + 1.)
x = next(x for x in range(2, 1000) if sqrt(x**3 - 3 * x + c.B + 1) is not None)
off = (x, sqrt(x**3 - 3 * x + c.B + 1))
assert not c.on_curve(off)
while True:
    a, b = rng.randrange(1, N), rng.randrange(1, N)
    # with u1 = a and u2 = b, the scalars of the verifier, r is the x of what the sums give: then s = r / b and e = a s
    dg, dq = c.digits(a, c.WG), c.digits(b, c.WQ)
    acc = c.O
    for i in range(521, -1, -1):
        acc = c.add(acc, acc)
        if i in dg:
            acc = c.add(acc, c.mul(dg[i], G))
        if i in dq:
            acc = c.add(acc, c.mul(dq[i], off))
    r = acc[0] % N
    s = r * pow(b, -1, N) % N
    e = a % N * s % N
    if r and s and e < 1 << 512 and c.scalars(r, s, e) == (a, b):
        assert c.trace(off, r, s, e)[0]
        break
put("a public key off the curve, for which the rest of the verification holds", off, r, s, e.to_bytes(64, "big"), False)

flip = lambda v, bit: v ^ (1 << bit)
for bit in (0, 1, 104, 105, 255, 256, 419, 420, 511, 512, 520):
    put("bit %d of r flipped" % bit, q0, flip(r0, bit), s0, m0, False)
    put("bit %d of s flipped" % bit, q0, r0, flip(s0, bit), m0, False)
    put("bit %d of Qx flipped" % bit, (flip(q0[0], bit), q0[1]), r0, s0, m0, False)
    put("bit %d of Qy flipped" % bit, (q0[0], flip(q0[1], bit)), r0, s0, m0, False)
    if bit < 512:
        put("bit %d of the digest flipped" % bit, q0, r0, s0, flip(int.from_bytes(m0, "big"), bit).to_bytes(64, "big"), False)
for bit in (521, 527):
    put("bit %d of r set" % bit, q0, flip(r0, bit), s0, m0, False)
    put("bit %d of s set" % bit, q0, r0, flip(s0, bit), m0, False)
    put("bit %d of Qx set" % bit, (flip(q0[0], bit), q0[1]), r0, s0, m0, False)
    put("bit %d of Qy set" % bit, (q0[0], flip(q0[1], bit)), r0, s0, m0, False)
put("r = 0", q0, 0, s0, m0, False)
put("s = 0", q0, r0, 0, m0, False)
put("r = n", q0, N, s0, m0, False)
put("s = n", q0, r0, N, m0, False)
put("r + n in place of r", q0, r0 + N, s0, m0, False)
put("s + n in place of s", q0, r0, s0 + N, m0, False)
put("r = n - 1", q0, N - 1, s0, m0, False)
put("s = n - 1", q0, r0, N - 1, m0, False)
put("r = 1", q0, 1, s0, m0, False)
put("s = 1", q0, r0, 1, m0, False)
put("r and s swapped", q0, s0, r0, m0, False)
put("another public key", c.mul(d0 + 1, G), r0, s0, m0, False)
put("the opposite public key", c.neg(q0), r0, s0, m0, False)
put("Qx + p in place of Qx", (q0[0] + P, q0[1]), r0, s0, m0, False)
put("Qy + p in place of Qy", (q0[0], q0[1] + P), r0, s0, m0, False)
put("Qy = p", (q0[0], P), r0, s0, m0, False)
put("Q = (0, 0)", (0, 0), r0, s0, m0, False)
put("Q = (Qx, Qy + 1), off the curve", (q0[0], q0[1] + 1), r0, s0, m0, False)
put("Q = (Qx + 1, Qy), off the curve", (q0[0] + 1, q0[1]), r0, s0, m0, False)
put("Q = (Qy, Qx)", (q0[1], q0[0]), r0, s0, m0, False)
put("the digest of another message", q0, r0, s0, hashlib.sha512(b"PQverifiers P-522").digest(), False)

good = b66(q0[0]) + b66(q0[1]) + b66(r0) + b66(s0) + m0
raw("empty", b"")
raw("one byte", b"\x00")
raw("without its last byte", good[:-1])
raw("without its first byte", good[1:])
raw("with a zero byte after", good + b"\x00")
raw("with a zero byte before", b"\x00" + good)
raw("twice", good + good)
raw("without the digest", good[:264])
raw("with a digest of 66 bytes", good[:264] + b"\x00\x00" + m0)
vectors.append({"name": "328 zero bytes", "input": bytes(328).hex(), "valid": False})
vectors.append({"name": "328 bytes 0xff", "input": (b"\xff" * 328).hex(), "valid": False})

names = [v["name"] for v in vectors]
assert len(set(names)) == len(names)
json.dump(vectors, open(os.path.join(ROOT, "vectors", "P521.json"), "w"), indent=0)
print("%d vectors: %d valid, %d not; Wycheproof %d of %d (the others have a signature of another size)" % (
    len(vectors), sum(v["valid"] for v in vectors), sum(not v["valid"] for v in vectors), kept, kept + dropped))
