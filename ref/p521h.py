"""ECDSA over P-521 verified with hints: the computation of src/p521/geas/P521H.eas, step by step, and what makes its hints.

The verifier is given a public key Q, a signature (r, s), a digest e, and hints that anyone can compute from them.
It answers 1 only if (r, s) is a signature of e for Q as FIPS 186-5 says (`p521.verify`), whatever the hints are;
and for every such signature `hints` makes hints with which it answers 1.

What is verified. With u1 = e / s and u2 = r / s modulo n, the standard asks that R = u1 G + u2 Q is not the point
at infinity and that its x, modulo n, is r. Here the caller gives R itself, as its y (x is r, or r + n when that is
below p), and three integers g, v1, v2 with v2 not zero, and the verifier checks

    (1)  R is on the curve
    (2)  v1 s = v2 r  and  g s = v2 e  modulo n         (as equalities of integers, with the quotients k1, k2)
    (3)  g G + v1 Q - v2 R is the point at infinity

Multiplied by s, (3) is v2 (e G + r Q - s R) = O by (2): the points are on the curve, whose order n is prime, and
v2 is not zero modulo n (0 < v2 < 2^264 < n), so s R = e G + r Q, which is R = u1 G + u2 Q. Conversely, for a valid
signature any v2 gives v1 and g. The point of it: v1 and v2 can be taken of half the size of n (the extended
Euclidean algorithm on n and u2 stopped half way), and g is cut in two halves, the multiples of 2^261 G being in
the code as those of G are: (3) is then a sum of four multiples by scalars of 261 bits, 261 doublings in place of
521. Both, the short pair and the base point's second table, are Antipa, Brown, Gallant, Lambert, Struik and
Vanstone's, "Accelerated verification of ECDSA signatures", SAC 2005 (LNCS 3897, pages 307 to 318).

The hints are not unique: y, g, k2 and the slopes are taken modulo p or n from 66 bytes, and other pairs (v1, v2)
do as well. The bytes of an input are not a name for a signature.

The sum is computed on points (x, y), not on projective ones: a doubling and an addition each need a division, and
the caller gives its result, the slope, which the verifier checks with one multiplication (slope times the
denominator is the numerator). The verifier tests that the denominator of an addition is not zero: the two points
then have the same x, they are the same point (the sum is a doubling) or opposite ones (the sum is the point at
infinity), and both cases are computed, as the point at infinity is, so that no valid signature is refused.

A doubling that is followed by an addition is not computed alone: 2 A + T is (A + T) + A, whose first sum needs
only its x (Eisentraeger, Lauter, Montgomery, ePrint 2002/112, and CT-RSA 2003, section 3.1, whose appendix A has
the cases that the fallback here takes). Two slopes, as for a doubling and an addition, but
three multiplications and two squares in place of four and three. It needs A and T of different x, and A + T and A
too: if not, the doubling and the addition are done one after the other.

The tail. The caller chooses how many of the last doublings are done on projective points, by the routines of
src/p521/geas/P521.eas, which need no slope: none (every slope is given: the least execution), all of them (no slope but
those of the two tables), or what makes the transaction cheapest where a byte of calldata has a floor price.

The scalars are recoded in signed windows (width-w non-adjacent forms): digits odd, below 2^(w-1) in absolute
value, w = 8 for the two halves of g (the multiples 1, 3, .., 127 of G and of 2^261 G, in the code) and w = 5 for
v1 and v2 (the multiples 1, 3, .., 15 of Q and of R, which the verifier computes first, with hinted slopes too).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p521 as c

P, N, G, B = c.P, c.N, c.G, c.B
SPLIT = 261                                  # g = g0 + 2^261 g1
G2 = c.mul(1 << SPLIT, G)
WG, WP = 8, 5                                # the widths of the windows: of g0 and g1, of v1 and v2
HEAD = 328                                   # Qx, Qy, r, s (66 bytes each), the digest (64)
FIXED = 1 + 2 + 66 + 66 + 33 + 33 + 33 + 66  # flags, the tail, y of R, g, |v1|, v2, |k1|, |k2|
F_XN, F_V1, F_K1, F_K2 = 1, 2, 4, 8          # flags: x of R is r + n; v1, k1, k2 are negative


def wnaf(k, w):
    """The digits of k >= 0, low first: zero, or odd and below 2^(w-1) in absolute value; no two of w
    consecutive ones are not zero."""
    out = []
    while k:
        d = 0
        if k & 1:
            d = k & ((1 << w) - 1)
            if d >> (w - 1):
                d -= 1 << w
            k -= d
        out.append(d)
        k >>= 1
    return out


def short(u2, pick=0):
    """(v1, v2) with v1 = v2 u2 modulo n, v2 > 0, both of about half the size of n: remainders and cofactors of
    the extended Euclidean algorithm on n and u2. The pair taken is the first whose remainder is below 2^261: then
    |v1| < 2^261 and v2 < 2^260 (the cofactor is at most n over the remainder before), which fit their 33 bytes.
    `pick` chooses another pair near that one, which may not fit."""
    r0, r1, t0, t1 = N, u2 % N, 0, 1
    pairs = []
    while r1:
        q = r0 // r1
        r0, r1, t0, t1 = r1, r0 - q * r1, t1, t0 - q * t1
        pairs.append((r0, t0))
    middle = next(i for i, (rem, t) in enumerate(pairs) if rem < 1 << SPLIT)
    v1, v2 = pairs[min(max(middle + pick, 0), len(pairs) - 1)]
    if v2 < 0:
        v1, v2 = -v1, -v2
    assert v2 > 0 and (v1 - v2 * u2) % N == 0
    return v1, v2


class Stream:
    """The slopes, 66 bytes each, as the caller writes them and as the verifier reads them."""

    def __init__(self, data=None):
        self.data, self.at, self.writing = bytearray(data or b""), 0, data is None

    def slope(self, num, den):
        """The slope num / den: written if this is the caller, read if it is the verifier."""
        if self.writing:
            self.data += (num * pow(den, -1, P) % P).to_bytes(66, "big")
        value = int.from_bytes(self.data[self.at:self.at + 66].ljust(66, b"\0"), "big")
        self.at += 66
        return value


class Refused(Exception):
    pass


def need(what, why):
    if not what:
        raise Refused(why)


class Count:
    def __init__(self):
        self.n = {}

    def __call__(self, what, k=1):
        self.n[what] = self.n.get(what, 0) + k


def double(a, hints, count):
    """2 a, for a point of the curve that is not the point at infinity: the slope is checked. Its denominator,
    2 y, is not zero: the curve has n points, n is odd, so no point has order 2."""
    x, y = a
    l = hints.slope(3 * x * x - 3, 2 * y)
    need((l * 2 * y - (3 * x * x - 3)) % P == 0, "the slope of a doubling")
    count("double")
    x3 = (l * l - 2 * x) % P
    return x3, (l * (x - x3) - y) % P


def plus(a, t, hints, count):
    """a + t for points of the curve, t not the point at infinity; a may be (None)."""
    if a is c.O:
        count("first")
        return t
    if (t[0] - a[0]) % P == 0:
        if (t[1] - a[1]) % P == 0:
            count("same")
            return double(a, hints, count)
        count("opposite")
        return c.O
    l = hints.slope(t[1] - a[1], t[0] - a[0])
    need((l * (t[0] - a[0]) - (t[1] - a[1])) % P == 0, "the slope of an addition")
    count("add")
    x3 = (l * l - a[0] - t[0]) % P
    return x3, (l * (a[0] - x3) - a[1]) % P


def table(a, hints, count):
    """a, 3 a, .., 15 a: a doubling and seven additions, none of which meets two points of the same x: that would
    be (2 k - 1) a = 2 a or - 2 a for a k from 1 to 7, a multiple of a by 1 to 15 that is the point at infinity,
    and a, a point of the curve other than that one, has the prime order n."""
    twice = double(a, hints, count)
    out = [a]
    for _ in range(7):
        l = hints.slope(twice[1] - out[-1][1], twice[0] - out[-1][0])
        need((l * (twice[0] - out[-1][0]) - (twice[1] - out[-1][1])) % P == 0, "the slope of an addition of the table")
        count("table")
        x3 = (l * l - out[-1][0] - twice[0]) % P
        out.append((x3, (l * (out[-1][0] - x3) - out[-1][1]) % P))
    return out


G_ODD = None


def g_tables():
    global G_ODD
    if G_ODD is None:
        G_ODD = [[c.mul(2 * i + 1, base) for i in range(64)] for base in (G, G2)]
    return G_ODD


def double_add(a, t, hints, count):
    """2 a + t for points of the curve, neither the point at infinity."""
    if (t[0] - a[0]) % P:
        l1 = hints.slope(t[1] - a[1], t[0] - a[0])
        need((l1 * (t[0] - a[0]) - (t[1] - a[1])) % P == 0, "the first slope of a doubling and addition")
        x1 = (l1 * l1 - a[0] - t[0]) % P                       # the x of a + t
        if (a[0] - x1) % P:
            l2 = hints.slope(2 * a[1] - l1 * (a[0] - x1), a[0] - x1)
            need(((l2 + l1) * (a[0] - x1) - 2 * a[1]) % P == 0, "the second slope of a doubling and addition")
            count("double and add")
            x3 = (l2 * l2 - a[0] - x1) % P
            return x3, (l2 * (a[0] - x3) - a[1]) % P
        count("a + t and a of the same x")
    else:
        count("a and t of the same x")
    return plus(double(a, hints, count), t, hints, count)


def total(scalars, tables, tail, hints, count):
    """The sum of the scalars times the bases of the tables, from the top digit down: with slopes above the bit
    `tail`, and below it as src/p521/geas/P521.eas's routines do, on projective points and with no slope."""
    digits = [wnaf(k, w) for k, w in zip(scalars, (WG, WG, WP, WP))]
    acc = c.O
    for i in range(max(len(d) for d in digits) - 1, -1, -1):
        points = [t[abs(d[i]) >> 1] if d[i] > 0 else c.neg(t[abs(d[i]) >> 1]) for d, t in zip(digits, tables) if i < len(d) and d[i]]
        if i < tail:
            count("projective doubling", acc is not c.O)
            acc = c.add(acc, acc)
            for point in points:
                count("projective addition")
                acc = c.add(acc, point)
            continue
        if acc is not c.O:
            if points:
                acc = double_add(acc, points.pop(0), hints, count)
            else:
                acc = double(acc, hints, count)
        for point in points:
            acc = plus(acc, point, hints, count)
    return acc


def run(data, count=None):
    """What the verifier answers on the input `data` (bytes): True or False. `count` counts what it does."""
    count = count or Count()
    try:
        need(len(data) >= HEAD + FIXED, "too short")
        take = lambda at, size: int.from_bytes(data[at:at + size], "big")
        qx, qy, r, s, e = take(0, 66), take(66, 66), take(132, 66), take(198, 66), take(264, 64)
        q = (qx, qy)
        need(qx < P and qy < P and c.on_curve(q), "the public key")
        need(0 < r < N and 0 < s < N, "r or s")
        at = HEAD
        flags, tail = take(at, 1), take(at + 1, 2)
        y, g, v1, v2, k1, k2 = take(at + 3, 66), take(at + 69, 66), take(at + 135, 33), take(at + 168, 33), take(at + 201, 33), take(at + 234, 66)
        need(flags < 16, "flags")
        x = r
        if flags & F_XN:
            need(r < P - N, "r + n is not below p")
            x = r + N
        need((y * y - (x * x * x - 3 * x + B)) % P == 0, "R is not on the curve")
        need(v2 != 0, "v2 is zero")
        if flags & F_V1:
            v1 = -v1
        if flags & F_K1:
            k1 = -k1
        if flags & F_K2:
            k2 = -k2
        need(v1 * s - v2 * r == k1 * N, "v1 s = v2 r modulo n")
        need(g * s - v2 * e == k2 * N, "g s = v2 e modulo n")

        hints = Stream(data[HEAD + FIXED:])
        qq = q if v1 >= 0 else c.neg(q)
        tables = g_tables() + [table(qq, hints, count), table((x, -y % P), hints, count)]
        acc = total([g & ((1 << SPLIT) - 1), g >> SPLIT, abs(v1), v2], tables, tail, hints, count)
        need(acc is c.O, "the sum is not the point at infinity")
        need(hints.at == len(hints.data), "slopes that were not read")
        return True
    except Refused as why:
        count.why = str(why)
        return False


def hints(q, r, s, e, tail=0, pick=0, y=None, pair=None, g_plus=0):
    """The hints for the public key q, the signature (r, s) and the digest e (an integer): bytes, to be put after
    the 328 bytes of the input. `tail` is how many of the last doublings are left to projective points. For a
    signature that is not valid they are what can be made, and are refused. `pair` is (v1, v2) if it is not to be
    the one of `short`, and `g_plus` is added to g (a multiple of n leaves it what it must be)."""
    if not (0 < r < N and 0 < s < N and c.on_curve(q)):
        return bytes(FIXED)
    w = pow(s, -1, N)
    u1, u2 = e * w % N, r * w % N
    point = c.add(c.mul(u1, G), c.mul(u2, q))
    flags, x = 0, r
    if point is not c.O and point[0] != r and r < P - N:
        flags, x = F_XN, r + N
    if y is None:
        if point is not c.O and point[0] == x:
            y = point[1]
        else:                                        # not a signature: a y of the curve at x, if there is one
            y = pow(x * x * x - 3 * x + B, (P + 1) // 4, P)
    v1, v2 = pair or short(u2, pick)
    g = v2 * u1 % N + g_plus
    k1, k2 = (v1 * s - v2 * r) // N, (g * s - v2 * e) // N
    assert v1 * s - v2 * r == k1 * N and g * s - v2 * e == k2 * N
    flags |= (F_V1 if v1 < 0 else 0) | (F_K1 if k1 < 0 else 0) | (F_K2 if k2 < 0 else 0)
    fixed = (bytes([flags]) + tail.to_bytes(2, "big") + y.to_bytes(66, "big") + g.to_bytes(66, "big") + abs(v1).to_bytes(33, "big")
             + v2.to_bytes(33, "big") + abs(k1).to_bytes(33, "big") + abs(k2).to_bytes(66, "big"))
    # the slopes: the verifier's own computation, writing each slope where it would read one
    stream = Stream()
    try:
        if (y * y - (x * x * x - 3 * x + B)) % P == 0:
            qq = q if v1 >= 0 else c.neg(q)
            tables = g_tables() + [table(qq, stream, Count()), table((x, -y % P), stream, Count())]
            total([g & ((1 << SPLIT) - 1), g >> SPLIT, abs(v1), v2], tables, tail, stream, Count())
    except Refused:
        pass
    return fixed + bytes(stream.data)


def base(q, r, s, digest):
    return q[0].to_bytes(66, "big") + q[1].to_bytes(66, "big") + r.to_bytes(66, "big") + s.to_bytes(66, "big") + digest


if __name__ == "__main__":
    import json
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    vectors = json.load(open(os.path.join(ROOT, "vectors", "P521.json")))
    stats, sizes, seen = [], [], Count()
    for v in vectors:
        if "input" in v:
            continue
        pk, sig, digest = bytes.fromhex(v["pk"]), bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])
        if len(pk) != 132 or len(sig) != 132 or len(digest) != 64:
            continue
        q = (int.from_bytes(pk[:66], "big"), int.from_bytes(pk[66:], "big"))
        r, s, e = int.from_bytes(sig[:66], "big"), int.from_bytes(sig[66:], "big"), int.from_bytes(digest, "big")
        data = pk + sig + digest
        data += hints(q, r, s, e) if q[0] < P and q[1] < P else bytes(FIXED)
        count = Count()
        answer = run(data, count)
        assert answer == v["valid"], (v["name"], getattr(count, "why", None))
        if answer:
            stats.append(count.n)
            sizes.append(len(data))
            for k in count.n:
                seen(k)
    mean = lambda k: sum(n.get(k, 0) for n in stats) / len(stats)
    print("%d vectors answered as ref/p521.py does; %d valid" % (len(vectors), len(stats)))
    print("a valid one, on average: input %.0f bytes (%d to %d);" % (sum(sizes) / len(sizes), min(sizes), max(sizes)),
          ", ".join("%.1f %s" % (mean(k), k) for k in sorted(seen.n)))
    print("cases seen, in how many of the valid ones:", dict(sorted(seen.n.items())))
