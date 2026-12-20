#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers that read their key in the code of contracts: vectors/MLDSA44KC.json,
MLDSA65KC.json, MLDSA87KC.json (the key of the verifiers with kernels) and MLDSA44HC.json, MLDSA65HC.json,
MLDSA87HC.json (with a hint). Run with .venv/bin/python, after ref/mldsa_k_vectors.py and ref/mldsa_h_vectors.py;
it is deterministic.

The input of such a verifier is the addresses of the contracts of its key, then sig || msg, or sig || hint ||
msg. A file has, first, an entry that stands for every vector of the verifier whose key is in its input
(vectors/MLDSA*K.json, vectors/MLDSA*H.json): the key of each is cut into its chunks, which are put in contracts
(tools/keyblob.py), and the answer must be the same; a vector of those files that is an input as it is (the empty
one, a key alone..) is an input of this verifier too, which it refuses. Then, on the signature of a message of 32
bytes of those files, what is new here:

- the first byte of each contract's code another byte than 0x00: the signature holds (that byte is not read);
- no code at the address of a chunk; the code of a chunk one byte short, and one byte long;
- a key of zeros, in contracts of the right lengths;
- for a key of more than one chunk: two chunks exchanged, and the same chunk at two addresses;
- a chunk of another key in the place of each chunk, and the whole of another key;
- inputs cut short: inside the addresses, after them, one byte before the end of the signature (and of the hint),
  the contracts being there.

The answer of each is ref/mldsa_ckey.py's `verify_c`."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mldsa_ckey
import mldsa_hint
import mldsa_kpk

BASE = "a message of 32 bytes"
OTHER = "another key"


def listed(file):
    """The vectors of a file, each with its key."""
    out = json.load(open(os.path.join(ROOT, "vectors", file + ".json")))
    return [{**v, "pk": out[v["key"]]["pk"]} if "key" in v else v for v in out]


def given(name, v, key=None):
    """(input, state) of a vector, as tools/keyblob.py's `placed` has them."""
    whole = mldsa_ckey.codes(name, key) if key is not None else []
    held = [whole[int(c[1:])] if c.startswith("#") else bytes.fromhex(c) for c in v["codes"]] if "codes" in v else whole
    state = {mldsa_ckey.address(c): c for c in held if c}
    if "input" in v:
        return bytes.fromhex(v["input"]), state
    return b"".join(mldsa_ckey.address(c) for c in held) + bytes.fromhex(v["sig"]) + bytes.fromhex(v.get("hint", "")) + bytes.fromhex(v["msg"]), state


def vectors(program):
    name, hinted = mldsa_ckey.PROGRAMS[program]
    source = name + ("H" if hinted else "K")
    # every vector of the verifier whose key is in its input: the answer is the same
    count = 0
    for v in listed(source):
        data, state = given(name, v, bytes.fromhex(v["pk"]) if "pk" in v else None)
        assert mldsa_ckey.verify_c(program, data, state) == v["valid"], v["name"]
        count += 1
    out = [{"name": "the %d vectors of %s, the key of each in the code of contracts" % (count, source), "vectors": source}]
    base = next(v for v in listed(source) if v["name"] == BASE)
    other = next(v for v in listed(source) if v["name"] == OTHER)
    xpk, xpk2 = bytes.fromhex(base["pk"]), bytes.fromhex(other["pk"])
    rest = {x: base[x] for x in ("sig", "hint", "msg") if x in base}
    codes, codes2 = mldsa_ckey.codes(name, xpk), mldsa_ckey.codes(name, xpk2)
    n = len(codes)
    here = ["#%d" % i for i in range(n)]
    keyed = {}

    def add(label, want, **fields):
        v = {"name": label, **({"key": keyed["at"]} if "at" in keyed else {"pk": xpk.hex()}), **fields}
        keyed.setdefault("at", len(out))
        data, state = given(name, v, xpk)
        valid = mldsa_ckey.verify_c(program, data, state)
        assert valid == want, label
        out.append({**v, "valid": valid})

    add("the key in code, the contracts named one by one", True, codes=here, **rest)
    add("the first byte of each code is not 0x00: it is not read", True, codes=[(bytes([0xfe - i]) + c[1:]).hex() for i, c in enumerate(codes)], **rest)
    for i in range(n):
        which = "the contract" if n == 1 else "the contract %d" % i
        add("no code at the address of " + which, False, codes=here[:i] + [""] + here[i + 1:], **rest)
        add("the code of %s one byte short" % which, False, codes=here[:i] + [codes[i][:-1].hex()] + here[i + 1:], **rest)
        add("the code of %s one byte long" % which, False, codes=here[:i] + [(codes[i] + b"\x00").hex()] + here[i + 1:], **rest)
        add("the code of %s without its first byte" % which, False, codes=here[:i] + [codes[i][1:].hex()] + here[i + 1:], **rest)
    add("a key of zeros", False, codes=[bytes(len(c)).hex() for c in codes], **rest)
    for i in range(n):
        for j in range(i + 1, n):
            swapped = list(here)
            swapped[i], swapped[j] = swapped[j], swapped[i]
            add("the contracts %d and %d exchanged" % (i, j), False, codes=swapped, **rest)
            add("the contract %d at the address %d too" % (i, j), False, codes=here[:j] + [here[i]] + here[j + 1:], **rest)
    for i in range(n):
        which = "the contract" if n == 1 else "the contract %d" % i
        add("%s of another key" % which, False, codes=here[:i] + [codes2[i].hex()] + here[i + 1:], **rest)
    if n > 1:
        add("the contracts of another key", False, codes=[c.hex() for c in codes2], **rest)
    whole, state = given(name, {"codes": here, **rest}, xpk)
    least = 20 * n + len(bytes.fromhex(rest["sig"])) + len(bytes.fromhex(rest.get("hint", "")))
    for label, size in (("the input cut inside the first address", 19), ("the input cut inside the last address", 20 * n - 1), ("the addresses and nothing after them", 20 * n),
                        ("the addresses and a signature%s, one byte short" % (" and a hint" if hinted else ""), least - 1)):
        add(label, False, codes=here, input=whole[:size].hex())
    assert mldsa_ckey.verify_c(program, whole, state) and len(whole) == least + 32
    return out


if __name__ == "__main__":
    for program in sorted(p for p in mldsa_ckey.PROGRAMS if not mldsa_ckey.kernels2(p)):       # the others: ref/mldsa_2_vectors.py
        data = vectors(program)
        with open(os.path.join(ROOT, "vectors", program + ".json"), "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(v) for v in data) + "\n]\n")
        print(program, len(data) - 1, "vectors of its own,", sum(v.get("valid", False) for v in data), "valid; and", data[0]["name"])
