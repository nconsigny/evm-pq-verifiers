#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers with kernels: vectors/MLDSA44K.json, MLDSA65K.json and MLDSA87K.json.
Run with .venv/bin/python, after ref/mldsa_vectors.py; it is deterministic.

A vector is xpk || sig || msg with its answer, which is ref/mldsa_kpk.py's `verify_k`, and, where xpk is the
expansion of a public key, that of ML-DSA.Verify on that key (ref/mldsa.py), which must be the same. The file
has the vectors of the verifiers on a standard key (vectors/MLDSA*.json), their key expanded, but a few whose key
is that of no other vector (an expanded key is 21 to 68 thousand bytes; a vector that has the key of another one
names it by its index, "key"). units/test_mldsa_k.py runs all of them, and those of the internal interface. It
has besides, on the expanded key itself:

- one coefficient changed, staying below Q, in a cell of A and in a cell of NTT(t1 2^13), and one bit of tr;
- the words that the verifier does not read, all changed: the signature holds;
- inputs of other lengths.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mldsa
import mldsa_kpk
from mldsa import Q

LEFT = ("pk: the last bit of rho", "pk: a bit of t1[2]", "pk: its last bit", "ACVP")     # keys that would be expanded for one vector each


def cell_at(name, polynomial, n):
    """Where the cell of the coefficient n of a polynomial of an expanded key is: its 4 bytes start there."""
    return 1056 * polynomial + 32 + 32 * (n // 8) + 4 * (7 - n % 8)


def vectors(name):
    k, l = mldsa.PARAMS[name][:2]
    standard = json.load(open(os.path.join(ROOT, "vectors", name + ".json")))
    out, keys = [], {}

    def add(label, xpk, sig, msg, pk=None):
        valid = mldsa_kpk.verify_k(name, xpk, sig, msg)
        assert pk is None or valid == mldsa.verify(name, pk, msg, sig), label
        key = {"key": keys[xpk]} if xpk in keys else {"pk": xpk.hex()}
        keys.setdefault(xpk, len(out))
        out.append({"name": label, **key, "sig": sig.hex(), "msg": msg.hex(), "valid": valid})
        return valid

    for v in standard:
        if "input" not in v and not v["name"].startswith(LEFT):
            pk, sig, msg = (bytes.fromhex(v[x]) for x in ("pk", "sig", "msg"))
            assert add(v["name"], mldsa_kpk.expand(name, pk), sig, msg, pk) == v["valid"]
    first = next(v for v in standard if v["name"] == "a message of 32 bytes")
    pk, sig, msg = (bytes.fromhex(first[x]) for x in ("pk", "sig", "msg"))
    xpk = mldsa_kpk.expand(name, pk)
    cell = lambda at: int.from_bytes(xpk[at:at + 4], "big")
    for label, polynomial, n in (("xpk: a coefficient of A[0][0]", 0, 0), ("xpk: a coefficient of A[%d][%d]" % (k - 1, l - 1), k * l - 1, 201),
                                 ("xpk: the last coefficient of NTT(t1 2^13) of the first row", k * l, 255),
                                 ("xpk: a coefficient of NTT(t1 2^13) of the last row", k * l + k - 1, 7)):
        at = cell_at(name, polynomial, n)
        other = xpk[:at] + ((cell(at) + 1) % Q).to_bytes(4, "big") + xpk[at + 4:]
        assert not add(label + ", plus one", other, sig, msg)
    for label, at in (("xpk: the first bit of tr", len(xpk) - 64), ("xpk: the last bit of tr", len(xpk) - 1)):
        assert not add(label, xpk[:at] + bytes([xpk[at] ^ 1]) + xpk[at + 1:], sig, msg)
    other = bytearray(xpk)
    for polynomial in range(k * l + k):
        other[1056 * polynomial:1056 * polynomial + 32] = bytes([255 - polynomial]) * 32
    other[-96:-64] = bytes([0x5a]) * 32
    assert add("xpk: the words that are not read, all changed", bytes(other), sig, msg)
    for label, data in (("the empty input", b""), ("one byte", b"\x01"), ("a key and no signature", xpk), ("a key and a signature of the empty message, one byte short", (xpk + sig)[:-1]),
                        ("zeros, as long as a key and a signature", bytes(len(xpk) + len(sig)))):
        assert not mldsa_kpk.verify_k(name, data[:len(xpk)], data[len(xpk):], b"")
        out.append({"name": label, "input": data.hex(), "valid": False})
    return out


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        data = vectors(name)
        with open(os.path.join(ROOT, "vectors", name + "K.json"), "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(v) for v in data) + "\n]\n")
        print(name + "K", len(data), "vectors,", sum(v["valid"] for v in data), "valid")
