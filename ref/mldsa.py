"""ML-DSA.Verify of FIPS 204, written plainly from the standard, for the tests of the EVM verifiers: it is the
second reference (the first is dilithium-py) and gives the intermediate values of a verification."""

import hashlib

Q = 8380417
D = 13
ZETA = 1753
PARAMS = {   # k, l, tau, gamma1 bits, gamma2, omega, bytes of c~
    "MLDSA44": (4, 4, 39, 17, (Q - 1) // 88, 80, 32),
    "MLDSA65": (6, 5, 49, 19, (Q - 1) // 32, 55, 48),
    "MLDSA87": (8, 7, 60, 19, (Q - 1) // 32, 75, 64),
}
ETA = {"MLDSA44": 2, "MLDSA65": 4, "MLDSA87": 2}


def brv(m):
    return int("{:08b}".format(m)[::-1], 2)


ZETAS = [pow(ZETA, brv(m), Q) for m in range(256)]
A_BELOW = Q          # RejNTTPoly takes a candidate that is below this: a test changes it


def sizes(name):
    k, l, tau, g1, g2, omega, ct = PARAMS[name]
    return 32 + 320 * k, ct + l * 32 * (g1 + 1) + omega + k


def ntt(w):
    w, m, n = list(w), 0, 128
    while n >= 1:
        for start in range(0, 256, 2 * n):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + n):
                t = z * w[j + n] % Q
                w[j + n] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        n //= 2
    return w


def intt(w):
    w, m, n = list(w), 256, 1
    while n < 256:
        for start in range(0, 256, 2 * n):
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + n):
                t = w[j]
                w[j] = (t + w[j + n]) % Q
                w[j + n] = z * (t - w[j + n]) % Q
        n *= 2
    f = pow(256, -1, Q)
    return [f * x % Q for x in w]


def bits_le(data, width, count):
    v = int.from_bytes(data, "little")
    return [(v >> (width * i)) & ((1 << width) - 1) for i in range(count)]


def rej_ntt_poly(seed, used=None):
    out, stream, at = [], hashlib.shake_128(seed).digest(168 * 40), 0
    while len(out) < 256:
        v = stream[at] | stream[at + 1] << 8 | (stream[at + 2] & 127) << 16
        at += 3
        if v < A_BELOW:
            out.append(v)
    if used is not None:
        used.append(at)
    return out


def blocks_of(seed):
    """The blocks of SHAKE128 that RejNTTPoly reads for this seed."""
    used = []
    rej_ntt_poly(seed, used)
    return -(-used[0] // 168)


def sample_in_ball(ct, tau):
    stream = hashlib.shake_256(ct).digest(136 * 8)
    h, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
    for i in range(256 - tau, 256):
        while stream[at] > i:
            at += 1
        j = stream[at]
        at += 1
        c[i] = c[j]
        c[j] = Q - 1 if (h >> (i + tau - 256)) & 1 else 1
    return c


def hint_unpack(y, k, omega):
    h, index = [[0] * 256 for _ in range(k)], 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[index:omega]):
        return None
    return h


def decompose(r, g2):
    r0 = r % (2 * g2)
    if r0 > g2:
        r0 -= 2 * g2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * g2), r0


def use_hint(h, r, g2):
    m = (Q - 1) // (2 * g2)
    r1, r0 = decompose(r, g2)
    if h and r0 > 0:
        return (r1 + 1) % m
    if h:
        return (r1 - 1) % m
    return r1


def verify_internal(name, pk, mp, sig, trace=None):
    """Algorithm 8, with pkDecode and sigDecode; `mp` is the formatted message M'."""
    k, l, tau, g1bits, g2, omega, ctb = PARAMS[name]
    beta, g1 = tau * ETA[name], 1 << g1bits
    pkb, sigb = sizes(name)
    if len(pk) != pkb or len(sig) != sigb:
        return False
    rho = pk[:32]
    t1 = [bits_le(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(k)]
    ct, zb = sig[:ctb], 32 * (g1bits + 1)
    z = [[(g1 - v) % Q for v in bits_le(sig[ctb + zb * j:ctb + zb * (j + 1)], g1bits + 1, 256)] for j in range(l)]
    h = hint_unpack(sig[ctb + zb * l:], k, omega)
    if h is None:
        return False
    A = [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + mp).digest(64)
    c = sample_in_ball(ct, tau)
    zh, ch = [ntt(p) for p in z], ntt(c)
    th = [ntt([x << D for x in p]) for p in t1]
    w = [intt([(sum(A[r][s][n] * zh[s][n] for s in range(l)) - ch[n] * th[r][n]) % Q for n in range(256)]) for r in range(k)]
    w1 = [[use_hint(h[r][n], w[r][n], g2) for n in range(256)] for r in range(k)]
    width = 6 if g2 == (Q - 1) // 88 else 4
    enc = b"".join(sum(v << (width * n) for n, v in enumerate(p)).to_bytes(32 * width, "little") for p in w1)
    if trace is not None:
        trace.update(z=z, zh=zh, c=c, ch=ch, th=th, A=A, tr=tr, mu=mu, w=w, w1=w1, enc=enc, h=h)
    zmax = max(min(x, Q - x) for p in z for x in p)
    return zmax < g1 - beta and hashlib.shake_256(mu + enc).digest(ctb) == ct


def verify(name, pk, msg, sig, ctx=b""):
    return verify_internal(name, pk, bytes([0, len(ctx)]) + ctx + msg, sig)


if __name__ == "__main__":
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    import os
    for name, scheme in (("MLDSA44", ML_DSA_44), ("MLDSA65", ML_DSA_65), ("MLDSA87", ML_DSA_87)):
        pk, sk = scheme.keygen()
        assert (len(pk), scheme._sig_size()) == sizes(name) if hasattr(scheme, "_sig_size") else True
        for i in range(3):
            msg = os.urandom(i * 40)
            sig = scheme.sign(sk, msg)
            assert len(sig) == sizes(name)[1]
            assert verify(name, pk, msg, sig) and scheme.verify(pk, msg, sig)
            bad = bytearray(sig); bad[len(sig) // 2] ^= 4
            assert verify(name, pk, msg, bytes(bad)) == scheme.verify(pk, msg, bytes(bad)) == False
            assert not verify(name, pk, msg + b"x", sig)
    print("ok")
