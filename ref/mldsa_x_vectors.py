#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers on an expanded key: vectors/MLDSA44X.json, MLDSA65X.json and
MLDSA87X.json. Run with .venv/bin/python, after ref/mldsa_vectors.py; it is deterministic.

A vector is xpk || sig || msg with its answer, which is ref/mldsa_xpk.py's `verify_x`, and, where xpk is the
expansion of a public key, that of ML-DSA.Verify on that key (ref/mldsa.py), which must be the same. The file
has the vectors of the verifiers on a standard key (vectors/MLDSA*.json), their key expanded, but a few whose key
is that of no other vector (an expanded key is 20 to 66 thousand bytes; a vector that has the key of another one
names it by its index, "key"). units/test_mldsa_x.py runs all of them, and those of the internal interface. It
has besides, on the expanded key itself:

- a cell that holds a number that is not below Q: Q added to a coefficient (the same key, the signature holds),
  the bits 23 to 31 of a cell set (the verifier does not read them: it holds), a coefficient replaced by Q and
  by 2^23 - 1 (another key);
- one bit flipped in a cell of A, in a cell of NTT(t1 2^d), and in tr;
- inputs of other lengths.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mldsa
import mldsa_xpk
from mldsa import Q

LEFT = ("pk: the last bit of rho", "pk: a bit of t1[2]", "pk: its last bit", "ACVP")     # keys that would be expanded for one vector each


def cell_at(name, row, column, n):
    """Where the cell of the coefficient n of (row, column) is in an expanded key: its 4 bytes start there."""
    at = 0
    for batch in mldsa_xpk.layout(name):
        for word in batch:
            for lane, cell in zip((3, 2, 1, 0), word):
                if cell == (row, column):
                    return at + 32 * len(batch) * (n // 2) + 32 * batch.index(word) + 8 * (3 - lane) + (0 if n % 2 else 4)
        at += 32 * 128 * len(batch)
    raise KeyError((row, column))


def with_cell(xpk, at, value):
    return xpk[:at] + value.to_bytes(4, "big") + xpk[at + 4:]


def vectors(name):
    k, l = mldsa.PARAMS[name][:2]
    standard = json.load(open(os.path.join(ROOT, "vectors", name + ".json")))
    out = []

    keys = {}

    def add(label, xpk, sig, msg, pk=None):
        valid = mldsa_xpk.verify_x(name, xpk, sig, msg)
        assert pk is None or valid == mldsa.verify(name, pk, msg, sig), label
        key = {"key": keys[xpk]} if xpk in keys else {"pk": xpk.hex()}
        keys.setdefault(xpk, len(out))
        out.append({"name": label, **key, "sig": sig.hex(), "msg": msg.hex(), "valid": valid})
        return valid

    for v in standard:
        if "input" not in v and not v["name"].startswith(LEFT):
            pk, sig, msg = (bytes.fromhex(v[x]) for x in ("pk", "sig", "msg"))
            assert add(v["name"], mldsa_xpk.expand(name, pk), sig, msg, pk) == v["valid"]
    first = next(v for v in standard if v["name"] == "a message of 32 bytes")
    pk, sig, msg = (bytes.fromhex(first[x]) for x in ("pk", "sig", "msg"))
    xpk = mldsa_xpk.expand(name, pk)
    columns, tr = mldsa_xpk.unpack(name, xpk)
    cell = lambda at: int.from_bytes(xpk[at:at + 4], "big")
    # a coefficient that is small enough for Q more to fit in 23 bits: in A, and in NTT(t1 2^d)
    for cols, what in ((range(l), "A"), ((l,), "NTT(t1 2^d)")):
        found = [(r, c, n) for r in range(k) for c in cols for n in range(256) if columns[r][c][n] < (1 << 23) - Q]
        if not found:           # none is that small in this key
            continue
        row, column, n = found[-1]
        at = cell_at(name, row, column, n)
        assert cell(at) == columns[row][column][n]
        assert add("xpk: a coefficient of %s plus Q" % what, with_cell(xpk, at, cell(at) + Q), sig, msg)
    other = xpk
    for row, column, n in ((k - 1, 0, 255), (0, l, 0), (k // 2, l - 1, 128)):
        at = cell_at(name, row, column, n)
        other = with_cell(other, at, cell(at) | 0xff800000)
    assert add("xpk: the bits 23 to 31 of two cells of A and of one of NTT(t1 2^d) set", other, sig, msg)
    at = cell_at(name, 1, 2, 100)
    assert cell(at) % Q and not add("xpk: a coefficient of A replaced by Q", with_cell(xpk, at, Q), sig, msg)
    assert not add("xpk: a coefficient of A replaced by 2^23 - 1", with_cell(xpk, at, (1 << 23) - 1), sig, msg)
    for label, at in (("xpk: a bit of A[0][0]", cell_at(name, 0, 0, 0) + 3), ("xpk: a bit of A[%d][%d]" % (k - 1, l - 1), cell_at(name, k - 1, l - 1, 201) + 1),
                      ("xpk: a bit of NTT(t1 2^d) of the last row", cell_at(name, k - 1, l, 255) + 3),
                      ("xpk: the first bit of tr", len(xpk) - 64), ("xpk: the last bit of tr", len(xpk) - 1)):
        other = xpk[:at] + bytes([xpk[at] ^ 1]) + xpk[at + 1:]
        assert not add(label, other, sig, msg)
    for label, data in (("the empty input", b""), ("one byte", b"\x01"), ("a key and no signature", xpk), ("a key and a signature of the empty message, one byte short", (xpk + sig)[:-1]),
                        ("zeros, as long as a key and a signature", bytes(len(xpk) + len(sig)))):
        assert not mldsa_xpk.verify_x(name, data[:len(xpk)], data[len(xpk):], b"")
        out.append({"name": label, "input": data.hex(), "valid": False})
    return out


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        data = vectors(name)
        with open(os.path.join(ROOT, "vectors", name + "X.json"), "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(v) for v in data) + "\n]\n")
        print(name + "X", len(data), "vectors,", sum(v["valid"] for v in data), "valid")
