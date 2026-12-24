"""Writes vectors/P521H.json, the vectors of src/p521/geas/P521H.eas: {"name", "input", "valid"}, the input being the 328
bytes of src/p521/geas/P521.eas (Qx, Qy, r, s, digest) and the hints after them (ref/p521h.py).

    python3 ref/p521h_vectors.py

What a vector must be answered is what ref/p521h.py's `run` says; for the inputs made here from a vector of
vectors/P521.json and the hints of `hints`, that must be what ref/p521.py's `verify` says of the signature. The
vectors are

  - vectors of vectors/P521.json with their hints: every one that is not valid (one in eight with every slope, the
    others with a tail that takes the whole sum), and one valid one in eight (the whole list is run by
    units/test_p521h.py, which makes the hints itself: the inputs are 27 kB each);
  - valid ones with a tail: part of the doublings, or all of them, left to projective points;
  - signatures made for the cases of the sum: an addition of a point to itself, of opposite points in the middle
    of the sum, a sum that starts again from the point at infinity, the doubling and addition that cannot be
    merged, each also in a tail; x = r + n; each sign of v1, k1 and k2;
  - hints that are not the smallest ones: y + p, a slope + p, g + n, another short pair (v1, v2);
  - a valid signature with each hint changed, a slope changed, taken away or added, the tail changed: refused;
  - v1 = v2 = g = 0, for which the sum is the point at infinity whatever the signature is: refused.
"""
import hashlib, json, os, random, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
import p521 as c
import p521h as h

P, N, G = c.P, c.N, c.G
rng = random.Random(0x521521)
vectors, seen_cases = [], set()


def put(name, data, expect=None, cases=()):
    count = h.Count()
    valid = h.run(data, count)
    assert expect is None or valid == expect, (name, getattr(count, "why", None))
    assert set(cases) <= set(count.n), (name, count.n)
    if valid:
        seen_cases.update(count.n)
    vectors.append({"name": name, "input": data.hex(), "valid": valid})
    return count


def numbers(v):
    pk, sig, digest = bytes.fromhex(v["pk"]), bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])
    q = (int.from_bytes(pk[:66], "big"), int.from_bytes(pk[66:], "big"))
    return q, int.from_bytes(sig[:66], "big"), int.from_bytes(sig[66:], "big"), digest


def made(q, r, s, digest, **how):
    e = int.from_bytes(digest, "big")
    return h.base(q, r, s, digest) + h.hints(q, r, s, e, **how)


# ---- the vectors of P521.json
listed = json.load(open(os.path.join(ROOT, "vectors", "P521.json")))
valid_ones = []
for i, v in enumerate(listed):
    if "input" in v:
        put("P521: " + v["name"], bytes.fromhex(v["input"]), False)
        continue
    q, r, s, digest = numbers(v)
    if not (q[0] < P and q[1] < P):
        put("P521: " + v["name"], h.base(q, r, s, digest) + bytes(h.FIXED), False)
        continue
    if v["valid"]:
        valid_ones.append((v["name"], q, r, s, digest))
        if len(valid_ones) % 8 != 1 and not v["name"].startswith("valid, Q") and "x = r + n" not in v["name"]:
            continue
        put("P521: " + v["name"], made(q, r, s, digest), True)
    else:                                          # one in eight with every slope, the others with those of the tables only
        tail = 0 if i % 8 == 0 else 65535
        put("P521, tail %d: %s" % (tail, v["name"]), made(q, r, s, digest, tail=tail), False)

# ---- tails
for k, tail in enumerate((1, 2, 37, 130, 131, 200, 255, 262, 300, 65535)):
    name, q, r, s, digest = valid_ones[(7 * k + 3) % len(valid_ones)]
    count = put("tail %d: %s" % (tail, name), made(q, r, s, digest, tail=tail), True, ["projective doubling"])

# ---- signatures for the cases of the sum: g G + v1 Q - v2 R = O with small g, v1, v2, Q = d G and R = k G
SMALL = 1 << 14
multiples = [c.O, G]
while len(multiples) < SMALL:
    multiples.append(c.add(multiples[-1], G))


def small(k, v1, v2, d):
    """A signature with the public key d G and R = k G for which (v1, v2) and g = k v2 - v1 d are hints, or None:
    s and e are fixed by them, and e must be a digest (one in 512 is)."""
    g = k * v2 - v1 * d
    if g < 0 or not v1:
        return None
    r = multiples[k][0] % N
    e = g * r * pow(v1, -1, N) % N
    s = v2 * r * pow(v1, -1, N) % N
    if e >> 512 or not r or not s:
        return None
    q = multiples[d] if d > 0 else c.neg(multiples[-d])
    assert c.verify(q, r, s, e)
    return q, r, s, e.to_bytes(64, "big"), g


WANTED = ["same", "opposite", "first", "a and t of the same x", "a + t and a of the same x", "double and add", "add", "double"]
found = {}                                     # (case, the tail) -> the name of a vector
tries, kept = 0, 0
needed = set(WANTED) | {"flag 2", "flag 4", "flag 8", "5 cases"}
while tries < 6000000 and not needed <= set(found):
    tries += 1
    hunt = "flag 8" not in found and tries % 2              # k2 is negative when g is small and v2 is not
    k = rng.choice([rng.randrange(1, 40), rng.randrange(1, 1 << 9), rng.randrange(1, SMALL)])
    v1 = rng.choice([1, -1, 2, 3, -3, 5, 7, -7, 15, 17, 31, 33, -33, rng.randrange(1, 1 << 10), -rng.randrange(1, 1 << 10)])
    v2 = rng.choice([1, 1, 2, 3, 5, 7, 15, 16, 17, 31, 33, rng.randrange(1, 1 << 10)])
    d = rng.choice([1, 2, 3, 5, 7, -1, -2, -3, 4, 6, 9, 15, 17, 31, 33, -31, 127, 129, -127])
    if hunt:
        v2, d = rng.randrange(300, 1 << 10), 1
        v1 = k * v2 - rng.randrange(1, 4)
    sig = small(k, v1, v2, d)
    if sig is None:
        continue
    q, r, s, digest, g = sig
    e = int.from_bytes(digest, "big")
    how = dict(pair=(v1, v2), g_plus=g - (v2 * e * pow(s, -1, N) % N))
    count = h.Count()
    data = h.base(q, r, s, digest) + h.hints(q, r, s, e, **how)
    if not h.run(data, count):
        continue
    marks = [case for case in count.n if case in WANTED] + ["flag %d" % f for f in (2, 4, 8) if data[h.HEAD] & f]
    # the cases that are rare: an addition that is not the last one of the sum and meets the same x
    special = sum(count.n.get(case, 0) for case in ("same", "opposite", "first", "a and t of the same x", "a + t and a of the same x"))
    if special > 3:
        marks.append("%d cases" % min(special, 5))
    new = [m for m in marks if m not in found]
    if new:
        name = "R = %d G, g = %d, v1 = %d, v2 = %d, Q = %d G: %s" % (k, g, v1, v2, d, ", ".join("%d %s" % (count.n[case], case) for case in sorted(count.n)))
        put(name, data, True)
        for tail in (1, 3, 65535):                 # the same sum with its end, or all of it, on projective points
            put("tail %d, %s" % (tail, name), h.base(q, r, s, digest) + h.hints(q, r, s, e, tail=tail, **how), True)
        kept += 1
        for m in new:
            found[m] = name
print("%d signatures tried for the cases, %d kept; found: %s" % (tries, kept, sorted(found)))
assert needed <= set(found), sorted(needed - set(found))

# ---- x = r + n, and hints that are not the smallest
for name, q, r, s, digest in valid_ones:
    if "x = r + n" in name:
        data = made(q, r, s, digest)
        assert data[h.HEAD] & h.F_XN, name
        put("x = r + n, with the flag: " + name, data, True)
        put("x = r + n, without the flag: " + name, data[:h.HEAD] + bytes([data[h.HEAD] & ~h.F_XN]) + data[h.HEAD + 1:], False)
        break
else:
    raise SystemExit("no vector with x = r + n")
name, q, r, s, digest = valid_ones[5]
e = int.from_bytes(digest, "big")
good = made(q, r, s, digest)
put("the flag of r + n on a signature whose x is r", good[:h.HEAD] + bytes([good[h.HEAD] | h.F_XN]) + good[h.HEAD + 1:], False)
Y, GG, V1, V2, K1, K2, SLOPES = h.HEAD + 3, h.HEAD + 69, h.HEAD + 135, h.HEAD + 168, h.HEAD + 201, h.HEAD + 234, h.HEAD + h.FIXED


def with_number(data, at, size, f):
    return data[:at] + f(int.from_bytes(data[at:at + size], "big")).to_bytes(size, "big") + data[at + size:]


put("y + p", with_number(good, Y, 66, lambda y: y + P), True)
put("a slope + p", with_number(good, SLOPES + 66 * 40, 66, lambda l: l + P if l + P < 1 << 528 else l), True)
put("every slope of the tables + p", b"".join([good[:SLOPES]] + [with_number(good[SLOPES + 66 * i:SLOPES + 66 * i + 66], 0, 66, lambda l: l + P) for i in range(16)]
                                             + [good[SLOPES + 66 * 16:]]), True)
put("g + n", made(q, r, s, digest, g_plus=N), True)
put("g + 100 n", made(q, r, s, digest, g_plus=100 * N), True)
pairs = 0
for pick in (-3, -2, -1, 1, 2, 3):                # the pairs before and after the one in the middle, while they fit 33 bytes
    for tail in (0, 100, 65535):
        try:
            data = made(q, r, s, digest, pick=pick, tail=tail)
        except OverflowError:
            continue
        put("the pair %+d of the Euclidean algorithm, tail %d" % (pick, tail), data, True)
        pairs += 1
assert pairs >= 6, pairs

# ---- a valid signature whose hints are changed
put("flags + 16", good[:h.HEAD] + bytes([good[h.HEAD] | 16]) + good[h.HEAD + 1:], False)
put("flags 255", good[:h.HEAD] + bytes([255]) + good[h.HEAD + 1:], False)
for bit, what in ((h.F_V1, "v1"), (h.F_K1, "k1"), (h.F_K2, "k2")):
    put("the sign of %s changed" % what, good[:h.HEAD] + bytes([good[h.HEAD] ^ bit]) + good[h.HEAD + 1:], False)
put("p - y for y", with_number(good, Y, 66, lambda y: P - y), False)
put("y + 1", with_number(good, Y, 66, lambda y: y + 1), False)
put("y = 0", with_number(good, Y, 66, lambda y: 0), False)
for at, size, what in ((GG, 66, "g"), (V1, 33, "v1"), (V2, 33, "v2"), (K1, 33, "k1"), (K2, 66, "k2")):
    put("%s + 1" % what, with_number(good, at, size, lambda v: v + 1), False)
    put("%s - 1" % what, with_number(good, at, size, lambda v: v - 1), False)
    put("%s with its top bit changed" % what, with_number(good, at, size, lambda v: v ^ (1 << (8 * size - 1))), False)
    put("%s = 0" % what, with_number(good, at, size, lambda v: 0), False)
put("v1 and v2 doubled, k1 too", with_number(with_number(with_number(good, V1, 33, lambda v: 2 * v), V2, 33, lambda v: 2 * v), K1, 33, lambda v: 2 * v), False)
count = (len(good) - SLOPES) // 66
for i in sorted(set([0, 1, 7, 8, 9, 15, 16, 17, 18, count // 2, count - 2, count - 1] + [rng.randrange(count) for _ in range(12)])):
    put("the slope %d of %d + 1" % (i, count), with_number(good, SLOPES + 66 * i, 66, lambda l: (l + 1) % (1 << 528)), False)
    put("the slope %d of %d with a bit changed" % (i, count), with_number(good, SLOPES + 66 * i, 66, lambda l: l ^ (1 << rng.randrange(521))), False)
put("the slope 20 = 0", with_number(good, SLOPES + 66 * 20, 66, lambda l: 0), False)
put("two slopes exchanged", good[:SLOPES + 66 * 30] + good[SLOPES + 66 * 31:SLOPES + 66 * 32] + good[SLOPES + 66 * 30:SLOPES + 66 * 31] + good[SLOPES + 66 * 32:], False)
put("without the last slope", good[:-66], False)
put("without the last byte", good[:-1], False)
put("one byte more", good + b"\0", False)
put("one slope more", good + good[-66:], False)
put("no slope", good[:SLOPES], False)
put("the fixed hints cut short", good[:SLOPES - 1], False)
put("only the 328 bytes", good[:h.HEAD], False)
for tail in (1, 2, 100, 65535):
    put("hints made for no tail, tail %d" % tail, good[:h.HEAD + 1] + tail.to_bytes(2, "big") + good[h.HEAD + 3:], False)
tailed = made(q, r, s, digest, tail=120)
put("hints made for the tail 120, tail 0", tailed[:h.HEAD + 1] + bytes(2) + tailed[h.HEAD + 3:], False)
put("hints made for the tail 120, tail 119", tailed[:h.HEAD + 1] + (119).to_bytes(2, "big") + tailed[h.HEAD + 3:], False)
put("hints made for the tail 120, tail 121", tailed[:h.HEAD + 1] + (121).to_bytes(2, "big") + tailed[h.HEAD + 3:], False)
whole = made(q, r, s, digest, tail=65535)
put("all in the tail, the slope 3 of the tables + 1", with_number(whole, SLOPES + 66 * 3, 66, lambda l: l + 1), False)
put("all in the tail, the slope 12 of the tables + 1", with_number(whole, SLOPES + 66 * 12, 66, lambda l: l + 1), False)
put("all in the tail, one slope more", whole + whole[-66:], False)

# ---- the same hints for another signature, and the hints that make the sum empty
other = valid_ones[9]
put("the hints of another signature", h.base(*other[1:]) + good[h.HEAD:], False)
for name2, q2, r2, s2, digest2 in (valid_ones[5], valid_ones[11]):
    e2 = int.from_bytes(digest2, "big")
    bad_s = s2 + 1 if s2 + 1 < N else s2 - 1
    assert not c.verify(q2, r2, bad_s, e2)
    for tail in (0, 65535):
        fixed = bytearray(made(q2, r2, bad_s, digest2, tail=tail)[:SLOPES])
        fixed[GG:SLOPES] = bytes(SLOPES - GG)                          # g = v1 = v2 = k1 = k2 = 0
        fixed[h.HEAD] &= h.F_XN
        # y is a root for x = r: the tables can be made, and the sum of nothing is the point at infinity
        x = r2
        y = int.from_bytes(fixed[Y:Y + 66], "big")
        if (y * y - (x ** 3 - 3 * x + c.B)) % P:
            continue
        stream = h.Stream()
        h.table(q2, stream, h.Count()), h.table((x, -y % P), stream, h.Count())
        put("not a signature, g = v1 = v2 = 0, tail %d" % tail, bytes(fixed) + bytes(stream.data), False)

json.dump(vectors, open(os.path.join(ROOT, "vectors", "P521H.json"), "w"), indent=0)
print("%d vectors, %d valid; cases of the valid ones: %s" % (len(vectors), sum(v["valid"] for v in vectors), sorted(seen_cases)))
print("%.1f MB" % (os.path.getsize(os.path.join(ROOT, "vectors", "P521H.json")) / 1e6))
