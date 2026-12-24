"""FN-DSA verification, written plainly, for the tests of src/fndsa/geas/FNDSA512.eas and src/fndsa/geas/FNDSA1024.eas.

FIPS 206 is not published (December 2026). This is the scheme of Thomas Pornin's fn-dsa, the Rust crate
(github.com/pornin/rust-fn-dsa, commit 0629bb1, version 0.4.0) and the C code (github.com/pornin/c-fn-dsa, commit
1b85888), which its author adjusted on 2026-07-22 to his "best guess" of what the draft will contain, from what
NIST announced. ref/fndsa_vectors.py compares this file with the crate.

    verify(pk, sig, msg)    the raw message, the empty context

A public key is the byte logn (9 or 10) and the n = 2^logn coefficients of h, in NTT representation, 14 bits each,
packed little-endian: 897 or 1793 bytes. A signature is the byte 0x30 + logn, a nonce of 40 bytes and the
compressed s2, padded with zeros: 666 or 1280 bytes.
"""

import hashlib

Q = 12289
B_INF = 840                             # the largest absolute value of a coefficient of s1 or of s2
SQ_BETA = {9: 34034726, 10: 70265242}   # the largest squared norm of (s1, s2)
PK_BYTES = {9: 897, 10: 1793}
SIG_BYTES = {9: 666, 10: 1280}
NONCE = 40
ROOT = 7                                # a primitive 2048-th root of 1 modulo Q: fn-dsa's GM[i] is ROOT^rev10(i)


def rev10(i):
    return int(format(i, "010b")[::-1], 2)


GM = [pow(ROOT, rev10(i), Q) for i in range(1024)]


def ntt(d, logn):
    """fn-dsa's mqpoly_int_to_ntt."""
    d, t = list(d), 1 << logn
    for lm in range(logn):
        m, ht = 1 << lm, t >> 1
        for i in range(m):
            s = GM[i + m]
            for j in range(i * t, i * t + ht):
                x1, x2 = d[j], d[j + ht] * s % Q
                d[j], d[j + ht] = (x1 + x2) % Q, (x1 - x2) % Q
        t = ht
    return d


def intt(d, logn):
    """The inverse of `ntt`."""
    d, t = list(d), 1
    for lm in range(logn):
        hm = 1 << (logn - 1 - lm)
        for i in range(hm):
            s = pow(GM[i + hm], Q - 2, Q)
            for j in range(2 * i * t, 2 * i * t + t):
                x1, x2 = d[j], d[j + t]
                d[j], d[j + t] = (x1 + x2) % Q, (x1 - x2) * s % Q
        t *= 2
    return [x * pow(1 << logn, Q - 2, Q) % Q for x in d]


def decode_h(data, logn):
    """The n coefficients of 14 bits, little-endian, each below Q; None if one is not."""
    v = int.from_bytes(data, "little")
    h = [(v >> (14 * i)) & 0x3fff for i in range(1 << logn)]
    return h if max(h) < Q else None


def decode_s2(data, logn):
    """The n coefficients of the compressed s2; None if the encoding is not the one of a polynomial. The bytes are
    a string of bits, the low bit of each byte first. A coefficient is its sign, the 7 low bits of its absolute
    value (low bit first), then as many zeros as its absolute value has multiples of 128 and a one. The absolute
    value is at most B_INF, zero has the sign 0, and every bit after the last coefficient is zero."""
    v, size, at, s = int.from_bytes(data, "little"), 8 * len(data), 0, []
    for _ in range(1 << logn):
        if at + 8 > size:
            return None
        sign, m = (v >> at) & 1, (v >> (at + 1)) & 0x7f
        at += 8
        high = 0
        while (v >> at) & 1 == 0:
            high, at = high + 1, at + 1
            if high > B_INF >> 7:
                return None
        at += 1                         # the one is within the data: past it, all bits are zero
        m += high << 7
        if m > B_INF or (m == 0 and sign):
            return None
        s.append(-m if sign else m)
    return s if v >> at == 0 else None


def hash_to_point(nonce, mu, logn):
    """SHAKE256(nonce || mu), two bytes at a time, little-endian: a value below 61445 = 5 Q gives a coefficient."""
    c, at, size = [], 0, 4096
    while True:
        out = hashlib.shake_256(nonce + mu).digest(size)
        while at + 2 <= size:
            w = out[at] | (out[at + 1] << 8)
            at += 2
            if w < 61445:
                c.append(w % Q)
                if len(c) == 1 << logn:
                    return c
        size *= 2


def message_representative(pk, msg, context=b""):
    hpk = hashlib.shake_256(pk).digest(64)
    return hashlib.shake_256(hpk + bytes([0, len(context)]) + context + msg).digest(64)


def verify(pk, sig, msg, logn=None):
    """Whether sig is a signature of msg (raw, empty context) for pk. With `logn`, only for that degree."""
    if not pk or pk[0] not in (9, 10) or (logn is not None and pk[0] != logn):
        return False
    logn = pk[0]
    if len(pk) != PK_BYTES[logn] or len(sig) != SIG_BYTES[logn] or sig[0] != 0x30 + logn:
        return False
    h = decode_h(pk[1:], logn)
    s2 = decode_s2(sig[1 + NONCE:], logn)
    if h is None or s2 is None:
        return False
    c = hash_to_point(sig[1:1 + NONCE], message_representative(pk, msg), logn)
    product = intt([a * b % Q for a, b in zip(ntt([x % Q for x in s2], logn), h)], logn)
    s1 = [(a - b + Q // 2) % Q - Q // 2 for a, b in zip(c, product)]
    if max(abs(x) for x in s1) > B_INF:
        return False
    return sum(x * x for x in s1) + sum(x * x for x in s2) <= SQ_BETA[logn]
