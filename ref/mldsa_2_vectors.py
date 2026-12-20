#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers on the kernels MLDSAForward2 and MLDSA*Matrix2: for each of the
three sets, vectors/MLDSA44K2.json, MLDSA44H2.json, MLDSA44KC2.json and MLDSA44HC2.json. Run with
.venv/bin/python, after ref/mldsa_k_vectors.py, ref/mldsa_h_vectors.py and ref/mldsa_c_vectors.py; it is
deterministic.

Those verifiers take another expanded key than the verifiers on the ported kernels: ref/mldsa_k2pk.py's, of the
same sizes. No key is written here: a file is

- first, an entry that stands for every vector of the verifier of the same kind on the ported kernels
  (vectors/MLDSA44K.json for MLDSA44K2, and so on, with what those files stand for themselves). The tools make
  the key of each the key of this family when they run it (ref/mldsa_rekey.py: the same matrix, t1 and tr), and
  the codes of its contracts that are as long as a chunk; the answer must be the one that the vector has, and
  this script checks that it is the model's on that input (`verify_k2`, `verify_h`, `verify_c`);
- then, on the signature of a message of 32 bytes, vectors whose key is taken in the K file ("keyfile", "key")
  and changed once it is in this layout ("patch"), for what is of this key. A field is any 32 bits and acts as
  its residue modulo Q: a field of A plus Q, a field at the largest number that 32 bits hold of its residue, a
  field of the last polynomial of a row plus Q, every field of two polynomials so: the same key, the signature
  holds. A field plus one, in A and in the last polynomial of a row; one bit of a field, of tr: another key. One
  bit of a word that is not read, and all those words changed: the signature holds. For a hinted verifier the
  hint is the one that the references compute for the key as it is changed. For a key in code, the same, in its
  contracts.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, os.path.join(ROOT, "tools")]
import mldsa
import mldsa_ckey
import mldsa_hint
import mldsa_k2pk
import pq
from mldsa import Q

BASE = "a message of 32 bytes"
KINDS = ("K", "H", "KC", "HC")
TOP = (1 << 32) - 1


def model(program, data, accounts):
    """What the references say that `program` answers for the input `data`, the contracts of `accounts` (codes
    by address, in hexadecimal, as tools/pq.py has them) being there."""
    name = program[:7]
    if program in mldsa_ckey.PROGRAMS:
        return mldsa_ckey.verify_c(program, data, {bytes.fromhex(a[2:]): bytes.fromhex(c) for a, c in accounts.items()})
    if program[7] == "H":
        return mldsa_hint.verify_h(program, data)
    size, sigb = mldsa_k2pk.size(name), mldsa.sizes(name)[1]
    return mldsa_k2pk.verify_k2(name, data[:size], data[size:size + sigb], data[size + sigb:])


def field_at(polynomial, element, coefficient):
    """Where the field of a coefficient of an element of a polynomial of the key is: its 4 bytes start there."""
    return 1056 * polynomial + 32 + 32 * (element // 2) + 4 * (7 - (2 * coefficient + element % 2))


def vectors(name, kind):
    program, source = name + kind + "2", name + kind
    k, l = mldsa.PARAMS[name][:2]
    kernels = set(pq.kernels.kernels(program))
    # every vector of the verifier on the ported kernels, its key made this family's: the same answer
    count = 0
    for v in pq.vectors_of(source):
        data, accounts = pq.prepared(program, v)
        assert model(program, data, {a: c for a, c in accounts.items() if a not in kernels}) == v["valid"], "%s, %s" % (program, v["name"])
        count += 1
    out = [{"name": "the %d vectors of %s, the key of each made the key of ref/mldsa_k2pk.py" % (count, source), "vectors": source}]

    keyfile = name + "K"
    listed = pq.listed(keyfile)
    at = next(i for i, v in enumerate(listed) if v["name"] == BASE)
    at = listed[at].get("key", at)
    base = next(v for v in pq.vectors_of(name + ("H" if "H" in kind else "K")) if v["name"] == BASE)
    assert base["pk"] == listed[at]["pk"]
    sig, msg = bytes.fromhex(base["sig"]), bytes.fromhex(base["msg"])
    xpk = pq.key_of(program, {"pk": base["pk"], "of": keyfile})
    assert xpk == mldsa_k2pk.from_k(name, bytes.fromhex(base["pk"]))
    A, t, tr = mldsa_k2pk.unpack(name, xpk)
    polys = [p for row in A for p in row] + t

    def field(polynomial, element, coefficient, value):
        """A patch that sets a field: `value` is a function of what the field holds."""
        held = polys[polynomial][4 * element + coefficient]
        where = field_at(polynomial, element, coefficient)
        assert int.from_bytes(xpk[where:where + 4], "big") == held
        return [where, value(held).to_bytes(4, "big")]

    def whole(polynomial, value):
        """A patch of the 32 words of a polynomial, every field changed."""
        cells = [value(x) for x in polys[polynomial]]
        return [1056 * polynomial + 32, mldsa_k2pk.poly(cells)[32:]]

    def bit(where, which):
        return [where, bytes([xpk[where] ^ (0x80 >> which)])]

    def add(label, patch, want, **more):
        v = {"name": label, "keyfile": keyfile, "key": at, "patch": [{"at": where, "bytes": data.hex()} for where, data in patch], "sig": sig.hex()}
        changed = pq.key_of(program, {**v, "pk": base["pk"], "of": program})
        if "H" in kind:
            v["hint"] = mldsa_hint.hint(program, changed, sig, msg).hex()
        v = {**v, "msg": msg.hex(), **more}
        data, accounts = pq.prepared(program, {**v, "pk": base["pk"], "of": program})
        valid = model(program, data, {a: c for a, c in accounts.items() if a not in kernels})
        assert valid == want, label
        assert not want or mldsa_k2pk.unpack(name, changed)[2] == tr and [[x % Q for x in p] for p in sum(mldsa_k2pk.unpack(name, changed)[0], []) + mldsa_k2pk.unpack(name, changed)[1]] == polys
        out.append({**v, "valid": valid})

    plus = lambda x: x + Q
    most = lambda x: x + Q * ((TOP - x) // Q)
    last = k * l + k - 1
    add("x2pk: a field of A[0][0] plus Q: the same key", [field(0, 0, 0, plus)], True)
    add("x2pk: a field of A[%d][%d] at the largest number of its residue that 32 bits hold" % (k - 1, l - 1), [field(k * l - 1, 37, 2, most)], True)
    add("x2pk: a field of the last polynomial of the first row, the opposite of t1 2^13, plus Q", [field(k * l, 63, 3, plus)], True)
    add("x2pk: every field of A[0][1] plus Q, and every field of the last polynomial of the last row at its largest", [whole(1, plus), whole(last, most)], True)
    if "C" not in kind:
        add("x2pk: a field of A[0][0] plus one", [field(0, 0, 0, lambda x: (x + 1) % Q)], False)
        add("x2pk: a field of A[%d][%d] plus one" % (k - 1, l - 1), [field(k * l - 1, 50, 1, lambda x: (x + 1) % Q)], False)
        add("x2pk: a field of the last polynomial of the last row plus one", [field(last, 3, 3, lambda x: (x + 1) % Q)], False)
        add("x2pk: a bit of a field of A[1][0]", [bit(field_at(l, 20, 1) + 2, 5)], False)
        add("x2pk: the last bit of the last polynomial", [bit(1056 * (last + 1) - 1, 7)], False)
        add("x2pk: the last bit of tr", [bit(len(xpk) - 1, 7)], False)
    else:
        add("x2pk: a field of A[%d][%d] plus one, in the last contract" % (k - 1, l - 1), [field(k * l - 1, 50, 1, lambda x: (x + 1) % Q)], False)
        add("x2pk: a field of A[0][0] plus Q, the contracts named one by one", [field(0, 0, 0, plus)], True, codes=["#%d" % i for i in range(len(mldsa_ckey.sizes(name)))])
    add("x2pk: the first bit of tr", [bit(len(xpk) - 64, 0)], False)
    add("x2pk: the first bit of the key, in a word that is not read", [bit(0, 0)], True)
    add("x2pk: a bit of the word before tr, which is not read", [bit(len(xpk) - 70, 3)], True)
    unread = [[1056 * p, bytes([255 - p]) * 32] for p in range(k * l + k)] + [[len(xpk) - 96, bytes([0x5a]) * 32]]
    add("x2pk: the words that are not read, all changed", unread, True)
    return out


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        for kind in KINDS:
            data = vectors(name, kind)
            with open(os.path.join(ROOT, "vectors", name + kind + "2.json"), "w") as f:
                f.write("[\n" + ",\n".join(json.dumps(v) for v in data) + "\n]\n")
            print(name + kind + "2", len(data) - 1, "vectors of its own,", sum(v.get("valid", False) for v in data), "valid; and", data[0]["name"])
