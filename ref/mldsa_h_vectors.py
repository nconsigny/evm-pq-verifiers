#!/usr/bin/env python3
"""Writes the vectors of the hinted ML-DSA verifiers: vectors/MLDSA44H.json, MLDSA65H.json and MLDSA87H.json. Run
with .venv/bin/python, after ref/mldsa_k_vectors.py; it is deterministic.

A vector is xpk || sig || hint || msg with its answer, which is ref/mldsa_hint.py's `verify_h`. The file has:

- every vector of the verifiers with kernels (vectors/MLDSA*K.json) with the hint that ML-DSA.Verify's own
  computation gives for it (`hint`): the answer must be the K program's, which is ML-DSA.Verify's. For a signature
  that does not hold, that hint is the one "as if it held": mu and SampleInBall's block are right, and the
  state is that of the w1' that the signature gives, so that the input is refused by the fingerprints, or by the
  norm of z or the hints of the signature if those are what is wrong;
- every such vector that does not hold, with the hint of a signature that does (the first of the file for 32 bytes);
- on that signature, hints that are wrong: one bit of R*; one bit of mu*; one bit of O*: a sign that SampleInBall
  reads, one that it does not, a position, and a bit of each lane that SampleInBall does not read (c, w1' and the
  fingerprints are then what they were: nothing but the comparison of that lane of the block refuses); zeros; a
  block O* that SampleInBall uses up, after which the program computes the blocks that follow; the hint of another
  signature of the key; the hint of the same signature for another message, whole, its state alone (S* is then
  the state of a message that is not this one) and its mu alone;
- inputs cut short: no hint, a hint one byte short; and a hint that ends with a zero byte, for the empty message,
  cut by that byte: the bytes that the program would read are the same, and its test of the length refuses it.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mldsa
import mldsa_hint
import mldsa_kpk
import mldsa_vectors as standard

BASE = "a message of 32 bytes"          # the signature that holds whose hint the others are given, and are changed


def vectors(name):
    std = mldsa_kpk.base(name)
    tau, ctb = mldsa.PARAMS[std][2], mldsa.PARAMS[std][6]
    source = json.load(open(os.path.join(ROOT, "vectors", name + "K.json")))
    out, keys = [], {}

    def add(label, xpk, sig, given, msg, want=None):
        valid = mldsa_hint.verify_h(name, xpk + sig + given + msg)
        assert want is None or valid == want, label
        key = {"key": keys[xpk]} if xpk in keys else {"pk": xpk.hex()}
        keys.setdefault(xpk, len(out))
        out.append({"name": label, **key, "sig": sig.hex(), "hint": given.hex(), "msg": msg.hex(), "valid": valid})
        return valid

    def fields(v):
        return bytes.fromhex(v["pk"] if "pk" in v else source[v["key"]]["pk"]), bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])

    base = next(v for v in source if v["name"] == BASE)
    xpk, sig, msg = fields(base)
    honest = mldsa_hint.hint(name, xpk, sig, msg)
    assert len(honest) == mldsa_hint.size(name)
    for v in source:
        if "input" in v:
            continue
        key, s, m = fields(v)
        add(v["name"], key, s, mldsa_hint.hint(name, key, s, m), m, v["valid"])
        if not v["valid"]:
            add(v["name"] + ", with the hint of a signature that holds", key, s, honest, m, False)

    def flipped(at, bit=0):
        return honest[:at] + bytes([honest[at] ^ (1 << bit)]) + honest[at + 1:]

    # the hint is R*, mu*, O*; the byte t of SampleInBall's block is at o + (t ^ 7), and the bits of its first 8
    # bytes are the signs, of which SampleInBall reads the first TAU
    r = 200 - ctb
    o = r + 64
    rest, mu, first = mldsa_hint.cut_hint(name, honest)
    c, blocks = mldsa_hint.ball(sig[:ctb], tau, first)
    assert blocks == 1 and tau < 64 and len(honest) == o + 136
    for label, other in (
            ("hint: the first bit of R*", flipped(0, 7)),
            ("hint: a bit of R*", flipped(r // 2, 4)),
            ("hint: the last bit of R*", flipped(r - 1)),
            ("hint: the first bit of mu*", flipped(r, 7)),
            ("hint: the last bit of mu*", flipped(r + 63)),
            ("hint: a sign of O* that SampleInBall reads", flipped(o + (0 ^ 7))),
            ("hint: the last sign of O*, which SampleInBall does not read", flipped(o + (7 ^ 7), 7)),
            ("hint: the first position of O*", flipped(o + (8 ^ 7))),
            ("hint: the last byte of O*, which SampleInBall does not read", flipped(o + (135 ^ 7), 3)),
            ("hint: zeros", bytes(len(honest)))):
        add(label, xpk, sig, other, msg, False)
    # the lanes of O* that SampleInBall does not read (it stops in the lane `read`): with one bit of one of them
    # changed, c, w1' and the fingerprints are what they were, and the comparison of that lane alone refuses
    stream, at = first, 8
    for i in range(256 - tau, 256):
        while stream[at] > i:
            at += 1
        at += 1
    read = (at - 1) // 8
    assert 0 < read < 15
    for lane in range(read + 1, 17):
        add("hint: a bit of the lane %d of O*, which SampleInBall does not read" % lane, xpk, sig, flipped(o + 8 * lane + lane % 8, (3 * lane) % 8), msg, False)
    # a block in which SampleInBall finds no position (255 is above every index but the last): the program computes
    # the blocks of SHAKE256(c~) that follow it, and goes on to refuse the hint, whose O* is not the first block
    used_up = honest[:o + 8] + bytes([255]) * 128
    assert mldsa_hint.ball(sig[:ctb], tau, mldsa_hint.cut_hint(name, used_up)[2])[1] > 1
    add("hint: no position in O*, so that SampleInBall reads further blocks, which are computed", xpk, sig, used_up, msg, False)
    other = next(v for v in source if v["name"] == "a message of 1 bytes")
    key, s, m = fields(other)
    assert key == xpk
    add("hint: that of another signature of the key", xpk, sig, mldsa_hint.hint(name, key, s, m), msg, False)
    elsewhere = mldsa_hint.hint(name, xpk, sig, msg[:-1] + bytes([msg[-1] ^ 1]))
    assert elsewhere[o:] == honest[o:] and elsewhere[r:o] != honest[r:o] and elsewhere[:r] != honest[:r]
    add("hint: that of the signature for another message", xpk, sig, elsewhere, msg, False)
    add("hint: the state of the signature for another message", xpk, sig, elsewhere[:r] + honest[r:], msg, False)
    add("hint: mu of another message", xpk, sig, honest[:r] + elsewhere[r:], msg, False)
    # a signature of the empty message whose hint ends with a zero byte: without that byte the input reads the same
    # (what is read past the input is zeros), and only its length says that it is not an input
    pk, sk = standard.SCHEMES[name]._keygen_internal(standard.seed(name, "key", 0))
    assert mldsa_kpk.expand(name, pk) == xpk
    for n in range(10000):
        zero_sig = standard.SCHEMES[name]._sign_internal(sk, b"\0\0", standard.seed(name, "a hint that ends with zero", n))
        zero_hint = mldsa_hint.hint(name, xpk, zero_sig, b"")
        if zero_hint[-1] == 0:
            break
    assert zero_hint[-1] == 0
    add("the empty message, a hint that ends with a zero byte", xpk, zero_sig, zero_hint, b"", True)
    for label, data in (("a key and a signature, no hint", xpk + sig), ("a key, a signature and a hint one byte short", xpk + sig + honest[:-1]),
                        ("the empty message, a hint that ends with a zero byte, cut by that byte", xpk + zero_sig + zero_hint[:-1]),
                        ("zeros, as long as a key, a signature and a hint", bytes(len(xpk) + len(sig) + len(honest)))):
        assert not mldsa_hint.verify_h(name, data)
        out.append({"name": label, "input": data.hex(), "valid": False})
    return out


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        data = vectors(name)
        with open(os.path.join(ROOT, "vectors", name + "H.json"), "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(v) for v in data) + "\n]\n")
        print(name + "H", len(data), "vectors,", sum(v["valid"] for v in data), "valid")
