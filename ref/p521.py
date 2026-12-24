"""NIST P-521 (FIPS 186-5, SP 800-186) on Python integers, for the tests: the curve, its points, ECDSA."""

P = 2**521 - 1
N = 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
B = 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
GX = 0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66
GY = 0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650
G = (GX, GY)
O = None                                    # the point at infinity


def on_curve(q):
    return q is O or (0 <= q[0] < P and 0 <= q[1] < P and (q[1] * q[1] - (q[0] ** 3 - 3 * q[0] + B)) % P == 0)


def add(a, b):
    if a is O:
        return b
    if b is O:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return O
        l = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return x, (l * (a[0] - x) - a[1]) % P


def neg(a):
    return a if a is O else (a[0], -a[1] % P)


def mul(k, a):
    """k a, by doublings and additions in Jacobian coordinates (one inversion at the end)."""
    k %= N
    if a is O or k == 0:
        return O
    x, y = a
    X, Y, Z = x, y, 1
    for bit in bin(k)[3:]:
        # the double of (X, Y, Z): no point here has order 2
        zz, yy = Z * Z % P, Y * Y % P
        m, t = 3 * (X - zz) * (X + zz) % P, 4 * X * yy % P
        X, Y, Z = (m * m - 2 * t) % P, (m * (t - m * m + 2 * t) - 8 * yy * yy) % P, 2 * Y * Z % P
        if bit == "1":
            # plus (x, y): the sum of the bits so far is not a multiple of n, and neither is one more
            zz = Z * Z % P
            h, r = (x * zz - X) % P, (y * zz * Z - Y) % P
            if h == 0:
                X, Y, Z = None, None, None
                break
            hh = h * h % P
            v = X * hh % P
            X3 = (r * r - h * hh - 2 * v) % P
            X, Y, Z = X3, (r * (v - X3) - Y * h * hh) % P, Z * h % P
    if X is None:
        return slow_mul(k, a)
    zi = pow(Z, -1, P)
    return X * zi * zi % P, Y * zi * zi * zi % P


def slow_mul(k, a):
    out = O
    for bit in bin(k % N)[2:] if k % N else "":
        out = add(out, out)
        if bit == "1":
            out = add(out, a)
    return out


def verify(q, r, s, e):
    """ECDSA: the public key q (a pair of integers), the signature (r, s), the digest e as an integer."""
    if not (0 <= q[0] < P and 0 <= q[1] < P and on_curve(q)) or not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    point = add(mul(e * w % N, G), mul(r * w % N, q))
    return point is not O and point[0] % N == r


def sign(d, e, k):
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (e + r * d) % N
    assert r and s
    return r, s


assert all(mul(k, G) == slow_mul(k, G) for k in (1, 2, 3, 5, 2**520 + 12345, N - 2, N - 1, N, N + 1))
assert on_curve(G) and mul(N - 1, G) == neg(G) and add(mul(N - 1, G), G) is O and N.bit_length() == 521


# ---------------------------------------------------------------- the computation of src/p521/geas/P521.eas, step by step

WG, WQ = 7, 5                               # the windows of u1 and of u2


def scalars(r, s, e):
    """u1 and u2 as src/p521/geas/P521.eas has them: e / s and r / s modulo n, each above 0 and below 2 n."""
    w = pow(4 * s, N - 2, N)
    a = [pow(x, 2, N) for x in (e + w, e + N - w, r + w, r + N - w)]
    return a[0] + N - a[1], a[2] + N - a[3]


def digits(u, w):
    """The windows of u: {the bit where a window ends: its odd value}."""
    out, n = {}, 522
    while n:
        i = n - 1
        if not (u >> i) & 1:
            n = i
            continue
        j = max(i - (w - 1), 0)
        v = (u >> j) & ((2 << (i - j)) - 1)
        while not v & 1:
            v, j = v >> 1, j + 1
        out[j] = v
        n = j
    assert sum(v << j for j, v in out.items()) == u and all(v & 1 and v < 1 << w for v in out.values())
    return out


def trace(q, r, s, e):
    """What src/p521/geas/P521.eas answers for a public key on the curve and r, s in range, and the cases its additions go
    through: for the table of G and for that of Q, 'first' (the sum was the point at infinity), 'same' (the two
    points are the same: a doubling), 'opposite' (the sum is the point at infinity); and how it ends."""
    u1, u2 = scalars(r, s, e)
    assert 0 < u1 < 2 * N and 0 < u2 < 2 * N and (u1 * s - e) % N == 0 and (u2 * s - r) % N == 0
    dg, dq = digits(u1, WG), digits(u2, WQ)
    multiples = {}
    seen, acc = set(), O
    for i in range(521, -1, -1):
        acc = add(acc, acc)
        for name, d, base in (("G", dg, G), ("Q", dq, q)):
            if i in d:
                if (name, d[i]) not in multiples:
                    multiples[(name, d[i])] = mul(d[i], base)
                t = multiples[(name, d[i])]
                seen.add(name + (" first" if acc is O else " same" if acc == t else " opposite" if acc == neg(t) else ""))
                acc = add(acc, t)
    if acc is O:
        return False, seen | {"ends at infinity"}
    if acc[0] == r:
        return True, seen | {"x = r"}
    if r < P - N:
        return acc[0] == r + N, seen | {"x = r + n" if acc[0] == r + N else "r < p - n"}
    return False, seen
