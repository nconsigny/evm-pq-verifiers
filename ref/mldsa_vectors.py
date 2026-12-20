#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers: vectors/MLDSA44.json, MLDSA65.json, MLDSA87.json, and those of the
unit programs units/MLDSA*Internal.eas and units/MLDSA*Rejections.eas. Run with .venv/bin/python; it is
deterministic, and needs dilithium-py and, the first time, the network (NIST's vectors, at a fixed commit, kept
under .scratch/mldsa/dl and checked by their hash).

Every vector is given its answer by two implementations, which must agree: dilithium-py, which also makes the keys
and the signatures, and ref/mldsa.py, written from FIPS 204. What a vector is for is in its name:

- signatures of messages of several lengths, among them those where the padding of mu's hash falls on a block's
  end, and NIST's ACVP vectors of the external interface with an empty context;
- signatures whose largest |z| is exactly GAMMA1 - BETA (refused) and GAMMA1 - BETA - 1 (accepted), with either
  sign: they are made as a signer makes them, the bound on z aside, so that nothing else refuses them;
- hints that are badly encoded and would give the same hints if they were read without the checks of
  Algorithm 21 (two positions exchanged, a position repeated, a byte after the last position), and others that
  would not (a count below the one before, a count above OMEGA);
- one bit flipped in each part of the key, of the signature and of the message, and inputs of other lengths.

units/MLDSA*Internal: NIST's ACVP vectors of the internal interface and of the external one with any context,
on the formatted message M'. units/MLDSA*Rejections: keys and signatures of the scheme changed as those units
change it (RejNTTPoly takes a candidate only below 2^22).
"""

import hashlib
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mldsa
from mldsa import Q
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

SCHEMES = {"MLDSA44": ML_DSA_44, "MLDSA65": ML_DSA_65, "MLDSA87": ML_DSA_87}
ACVP = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/"
ACVP_FILES = {"prompt.json": "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
              "expectedResults.json": "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013"}
CACHE = os.path.join(ROOT, ".scratch", "mldsa", "dl")


def seed(*what):
    return hashlib.sha256(repr(what).encode()).digest()


def both(name, pk, msg, sig, internal=False):
    """The answer of the two references, which agree."""
    scheme = SCHEMES[name]
    mp = msg if internal else b"\0\0" + msg
    mine = mldsa.verify_internal(name, pk, mp, sig)
    try:
        theirs = len(pk) == mldsa.sizes(name)[0] and len(sig) == mldsa.sizes(name)[1] and scheme._verify_internal(pk, mp, sig)
    except (ValueError, IndexError):
        theirs = False
    assert mine == theirs, "the references differ"
    return mine


def attempts(name, sk, mp, rnd):
    """The signatures that Algorithm 7 tries for M' = mp, one for each of its loops, whether it would keep them or
    not: (signature, whether the checks other than that of z keep it). dilithium-py's loop, with its objects."""
    s = SCHEMES[name]
    rho, k, tr, s1, s2, t0 = s._unpack_sk(sk)
    s1_hat, s2_hat, t0_hat = s1.to_ntt(), s2.to_ntt(), t0.to_ntt()
    A_hat = s._expand_matrix_from_seed(rho)
    mu = s._h(tr + mp, 64)
    rho_prime = s._h(k + rnd + mu, 64)
    kappa, alpha = 0, s.gamma_2 << 1
    while True:
        y = s._expand_mask_vector(rho_prime, kappa)
        w = (A_hat @ y.to_ntt()).from_ntt()
        kappa += s.l
        c_tilde = s._h(mu + w.high_bits(alpha).bit_pack_w(s.gamma_2), s.c_tilde_bytes)
        c_hat = s.R.sample_in_ball(c_tilde, s.tau).to_ntt()
        z = y + s1_hat.scale(c_hat).from_ntt()
        c_s2 = s2_hat.scale(c_hat).from_ntt()
        c_t0 = t0_hat.scale(c_hat).from_ntt()
        h = (-c_t0).make_hint(w - c_s2 + c_t0, alpha)
        kept = not (w - c_s2).low_bits(alpha).check_norm_bound(s.gamma_2 - s.beta) and not c_t0.check_norm_bound(s.gamma_2) \
            and h.sum_hint() <= s.omega
        try:
            yield s._pack_sig(c_tilde, z, h), kept
        except (OverflowError, ValueError, IndexError):     # a z that its bits do not hold, or more hints than OMEGA
            yield None, False


def z_values(name, sig):
    """The coefficients of z, centered."""
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    zb = 32 * (g1bits + 1)
    return [(1 << g1bits) - v for j in range(l) for v in mldsa.bits_le(sig[ctb + zb * j:ctb + zb * (j + 1)], g1bits + 1, 256)]


def boundaries(name, sk):
    """Four signatures whose largest |z| is at the bound, on each side of it and with each sign: by name."""
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    bound = (1 << g1bits) - tau * mldsa.ETA[name]
    want = {"z is GAMMA1 - BETA": bound, "z is -(GAMMA1 - BETA)": -bound, "z is GAMMA1 - BETA - 1": bound - 1, "z is -(GAMMA1 - BETA - 1)": 1 - bound}
    found, i = {}, 0
    while len(found) < len(want):
        msg = b"boundary %d" % i
        for count, (sig, kept) in enumerate(attempts(name, sk, b"\0\0" + msg, seed(name, "boundary", i))):
            if count == 40:
                break
            if not kept:
                continue
            z = z_values(name, sig)
            top = max(z, key=abs)
            for label, value in want.items():
                if label not in found and abs(top) == abs(value) and (value in z) and (-value not in z):
                    found[label] = (msg, sig)
        i += 1
    return found


def hints_of(name, sig):
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    y = sig[len(sig) - omega - k:]
    lists, index = [], 0
    for i in range(k):
        lists.append(list(y[index:y[omega + i]]))
        index = y[omega + i]
    return lists


def with_hints(name, sig, positions, counts=None, tail=b""):
    """`sig` with other hint bytes: the positions, one after the other, then `tail` and zeros, then the counts."""
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    flat = bytes(p for ps in positions for p in ps) + tail
    if counts is None:
        counts, total = [], 0
        for ps in positions:
            total += len(ps)
            counts.append(total)
    assert len(flat) <= omega
    return sig[:len(sig) - omega - k] + flat + bytes(omega - len(flat)) + bytes(counts)


def flip(data, byte, bit=0):
    out = bytearray(data)
    out[byte] ^= 1 << bit
    return bytes(out)


def acvp():
    os.makedirs(CACHE, exist_ok=True)
    out = {}
    for file, digest in ACVP_FILES.items():
        path = os.path.join(CACHE, "acvp_" + file)
        if not os.path.exists(path):
            urllib.request.urlretrieve(ACVP + file, path)
        data = open(path, "rb").read()
        assert hashlib.sha256(data).hexdigest() == digest, "not NIST's file: " + path
        out[file] = json.loads(data)
    expected = {t["tcId"]: t["testPassed"] for g in out["expectedResults.json"]["testGroups"] for t in g["tests"]}
    return out["prompt.json"]["testGroups"], expected


def vectors(name):
    scheme, out = SCHEMES[name], []
    pkb, sigb = mldsa.sizes(name)
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]

    def add(label, pk, sig, msg, valid=None):
        answer = both(name, pk, msg, sig)
        assert valid is None or valid == answer, label
        out.append({"name": label, "pk": pk.hex(), "sig": sig.hex(), "msg": msg.hex(), "valid": answer})
        return answer

    def raw(label, data):
        pk, sig, msg = data[:pkb], data[pkb:pkb + sigb], data[pkb + sigb:]
        assert not both(name, pk, msg, sig)
        out.append({"name": label, "input": data.hex(), "valid": False})

    pk, sk = scheme._keygen_internal(seed(name, "key", 0))
    pk2, sk2 = scheme._keygen_internal(seed(name, "key", 1))
    assert (len(pk), len(scheme._sign_internal(sk, b"\0\0", bytes(32)))) == (pkb, sigb)
    sign = lambda sk, msg, i=0: scheme._sign_internal(sk, b"\0\0" + msg, seed(name, "rnd", i))

    # messages: mu's hash absorbs 66 + len bytes, in blocks of 136
    stream = hashlib.shake_256(b"messages " + name.encode()).digest(700)
    for n in (0, 1, 32, 69, 70, 71, 205, 206, 500):
        add("a message of %d bytes" % n, pk, sign(sk, stream[:n], n), stream[:n], True)
    msg = stream[:32]
    sig = sign(sk, msg, 32)
    sig2 = sign(sk2, msg, 1000)
    add("another key", pk2, sig2, msg, True)
    add("the signature of another key", pk, sig2, msg, False)
    add("the key of another signature", pk2, sig, msg, False)

    # NIST: the external interface, pure, with an empty context
    groups, expected = acvp()
    for g in groups:
        if g["parameterSet"].replace("-", "") == name and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            for t in g["tests"]:
                if t["context"] == "":
                    add("ACVP %d" % t["tcId"], bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["message"]), expected[t["tcId"]])

    # the range of z
    for label, (m, s) in sorted(boundaries(name, sk).items()):
        add(label, pk, s, m, label.endswith("- 1") or label.endswith("- 1)"))

    # the hints
    hs = hints_of(name, sig)
    assert with_hints(name, sig, hs) == sig and sum(map(len, hs)) < omega - 1
    i = max(range(k), key=lambda i: len(hs[i]))
    assert len(hs[i]) >= 2
    swapped = [list(ps) for ps in hs]
    swapped[i][0], swapped[i][1] = swapped[i][1], swapped[i][0]
    add("hints: two positions exchanged", pk, with_hints(name, sig, swapped), msg, False)
    doubled = [list(ps) for ps in hs]
    doubled[i].insert(1, doubled[i][0])
    add("hints: a position twice", pk, with_hints(name, sig, doubled), msg, False)
    add("hints: a byte after the last position", pk, with_hints(name, sig, hs, tail=b"\x01"), msg, False)
    total = sum(map(len, hs))
    add("hints: a byte in the last place", pk, sig[:sigb - k - 1] + b"\x07" + sig[sigb - k:], msg, False)
    counts = [sum(map(len, hs[:j + 1])) for j in range(k)]
    j = next(j for j in range(1, k) if counts[j - 1] > 0)
    lower = list(counts)
    lower[j] = counts[j - 1] - 1
    add("hints: a count below the one before", pk, with_hints(name, sig, hs, lower), msg, False)
    add("hints: the last count above OMEGA", pk, with_hints(name, sig, hs, counts[:-1] + [omega + 1]), msg, False)
    add("hints: the last count 255", pk, with_hints(name, sig, hs, counts[:-1] + [255]), msg, False)
    add("hints: the last count one more", pk, with_hints(name, sig, hs, counts[:-1] + [counts[-1] + 1]), msg, False)
    add("hints: one position less", pk, with_hints(name, sig, [ps[:-1] if n == i else ps for n, ps in enumerate(hs)]), msg, False)
    moved = [list(ps) for ps in hs]
    moved[i][-1] = moved[i][-1] + 1 if moved[i][-1] < 255 else moved[i][-1] - 1
    add("hints: a position moved", pk, with_hints(name, sig, moved), msg, False)
    # OMEGA hints, which is allowed: a signature that has them, if one is found among the first attempts
    for n in range(200):
        s = sign(sk, b"hints %d" % n, n)
        if sum(map(len, hints_of(name, s))) >= omega - 2:
            add("%d hints" % sum(map(len, hints_of(name, s))), pk, s, b"hints %d" % n, True)
            break

    # one bit of each part
    zb = 32 * (g1bits + 1)
    add("pk: a bit of rho", flip(pk, 0), sig, msg, False)
    add("pk: the last bit of rho", flip(pk, 31, 7), sig, msg, False)
    add("pk: a bit of t1[0]", flip(pk, 32), sig, msg, False)
    add("pk: a bit of t1[%d]" % (k // 2), flip(pk, 32 + 320 * (k // 2) + 111, 3), sig, msg, False)
    add("pk: its last bit", flip(pk, pkb - 1, 7), sig, msg, False)
    add("sig: the first bit of c~", pk, flip(sig, 0, 7), msg, False)
    add("sig: a bit of c~", pk, flip(sig, ctb // 2), msg, False)
    add("sig: the last bit of c~", pk, flip(sig, ctb - 1), msg, False)
    for j in range(l):
        add("sig: a bit of z[%d]" % j, pk, flip(sig, ctb + zb * j + (37 * j + 5) % zb, j % 8), msg, False)
    add("sig: the last bit of z", pk, flip(sig, ctb + zb * l - 1, 7), msg, False)
    add("sig: a bit of a hint position", pk, flip(sig, ctb + zb * l), msg, False)
    add("sig: a bit of a hint count", pk, flip(sig, sigb - k), msg, False)
    add("msg: its first bit", pk, sig, flip(msg, 0, 7), False)
    add("msg: its last bit", pk, sig, flip(msg, 31), False)
    add("msg: one byte more", pk, sig, msg + b"\0", False)
    add("msg: one byte less", pk, sig, msg[:-1], False)

    # other lengths
    empty = stream[:0]
    whole = pk + sign(sk, empty, 0)
    raw("the empty input", b"")
    raw("one byte", b"\0")
    raw("a key and no signature", pk)
    raw("a key and a signature of the empty message, one byte short", whole[:-1])
    raw("zeros, as long as a key and a signature", bytes(pkb + sigb))
    return out


def internal(name):
    """NIST's vectors on Verify_internal: the input is pk || sig || M'."""
    groups, expected = acvp()
    out = []
    for g in groups:
        if g["parameterSet"].replace("-", "") != name or g.get("preHash") == "preHash" or g.get("externalMu"):
            continue
        for t in g["tests"]:
            pk, sig, msg = bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["message"])
            if g["signatureInterface"] == "external":
                ctx = bytes.fromhex(t["context"])
                msg = bytes([0, len(ctx)]) + ctx + msg
            assert both(name, pk, msg, sig, internal=True) == expected[t["tcId"]], "NIST's answer is another"
            out.append({"name": "ACVP %d (%s)" % (t["tcId"], g["signatureInterface"]), "pk": pk.hex(), "sig": sig.hex(), "msg": msg.hex(), "valid": expected[t["tcId"]]})
    return out


def rejections(name, below=1 << 22):
    """Keys and signatures of the scheme whose RejNTTPoly takes a candidate only if it is below `below`."""
    scheme = SCHEMES[name]
    ring = type(scheme.R)
    standard, bound = ring.rejection_sample_ntt_poly, mldsa.A_BELOW

    def sample(self, rho, i, j):
        return self(mldsa.rej_ntt_poly(rho + bytes([j, i])), is_ntt=True)

    out = []
    try:
        ring.rejection_sample_ntt_poly, mldsa.A_BELOW = sample, below
        blocks = max(mldsa.blocks_of(bytes(32) + bytes([s, r])) for r in range(2) for s in range(2))
        assert blocks > 5
        for i in range(2):
            pk, sk = scheme._keygen_internal(seed(name, "rejections", i))
            msg = b"rejections %d" % i
            sig = scheme._sign_internal(sk, b"\0\0" + msg, bytes(32))
            for label, s, m in (("valid", sig, msg), ("a bit of z", flip(sig, 100), msg), ("another message", sig, msg + b"!")):
                out.append({"name": "key %d: %s" % (i, label), "pk": pk.hex(), "sig": s.hex(), "msg": m.hex(), "valid": both(name, pk, m, s)})
            assert out[-3]["valid"] and not out[-2]["valid"] and not out[-1]["valid"]
    finally:
        ring.rejection_sample_ntt_poly, mldsa.A_BELOW = standard, bound
    return out


def write(file, data):
    json.dump(data, open(os.path.join(ROOT, "vectors", file + ".json"), "w"), indent=0)
    print("%-24s %3d vectors, %d valid" % (file, len(data), sum(v["valid"] for v in data)))


if __name__ == "__main__":
    for name in SCHEMES:
        write(name, vectors(name))
        write(name + "Internal", internal(name))
    for name in ("MLDSA44", "MLDSA65"):
        write(name + "Rejections", rejections(name))
