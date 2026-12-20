#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers with junctions: for each of the three sets, vectors/MLDSA44J2.json
(the key in the input) and vectors/MLDSA44JC2.json (the key in the code of contracts). Run with .venv/bin/python,
after ref/mldsa_k_vectors.py and ref/mldsa_2_vectors.py; it is deterministic.

No key is written here: a vector takes its key in the file of the verifier without junctions on the ported
kernels ("keyfile", "key"; the tools make it the key of ref/mldsa_k2pk.py, and apply its "patch" then), and has
its junctions as its "hint", which the tools place after the signature. A file is

- every vector of the verifier without junctions on the same kernels (vectors/MLDSA44K2.json, with the vectors of
  MLDSA44K.json that it stands for) that has a signature and a message, with junctions: those of its key,
  signature and message (ref/mldsa_junctions.py's `junctions`, which are defined whether the signature holds or
  not, as long as its hints are read), and the answer that the vector has; zeros, where no junction is defined.
  And each vector that is refused, once more with the junctions of a signature that holds;
- on the signature of a message of 32 bytes, what is of the junctions: a bit of each changed, in its first 136
  bytes and after them; the junctions of another message, of another signature of the same message; the three in
  another order; zeros, ones; in the place of the first, the junction of the next block, the state before the
  block, the state after it; a junction right in its first 136 bytes and zero after, and the reverse; the
  junctions one byte late; and another signature of the same message, with its own junctions and with those of
  the first;
- inputs that end before the message: inside the junctions, right after the signature, and right after the
  junctions, which is the signature of the empty message if it is one. And a signature of the empty message whose
  junctions end with a zero byte, whole and without that byte: a byte that is not there is not read as zero.

For a key in code the same vectors have their key in contracts, and three more name the contracts one by one,
in order, exchanged, and one of them twice (the last two where a key has several). The answer of each is the
model's: `verify_j`, or ref/mldsa_ckey.py's `verify_c`."""

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, os.path.join(ROOT, "tools")]
import keccak
import mldsa
import mldsa_ckey
import mldsa_junctions as mj
import mldsa_k2pk
import mldsa_vectors
import pq

BASE = "a message of 32 bytes"
ENDED = {}      # by set: a signature of the empty message whose junctions end with a zero byte


def model(program, data, accounts):
    """What the references say that `program` answers for the input `data`, the contracts of `accounts` being
    there (codes by address, in hexadecimal, as tools/pq.py has them)."""
    if program in mldsa_ckey.PROGRAMS:
        return mldsa_ckey.verify_c(program, data, {bytes.fromhex(a[2:]): bytes.fromhex(c) for a, c in accounts.items()})
    return mj.verify_j(program[:7], data)


def key_fields(v):
    """How a vector of this list names the key of the vector v of another list (one of pq.vectors_of)."""
    if "key" in v:
        fields = {"keyfile": v.get("keyfile", v["of"]), "key": v["key"]}
    else:
        fields = {"keyfile": v["of"], "key": next(i for i, w in enumerate(pq.listed(v["of"])) if w["name"] == v["name"])}
    if "patch" in v:
        fields["patch"] = v["patch"]
    return fields


def vectors(name, kind):
    program, source = name + kind + "2", name + "K2"
    sigb, n = mldsa.sizes(name)[1], len(mj.blocks(bytes(64 + mldsa.PARAMS[name][0] * (192 if name == "MLDSA44" else 128))))
    kernels = set(pq.kernels.kernels(program))
    out = []

    def add(label, v, given, want, **more):
        """A vector named `label` with the key, the signature and the message of v, and `given` as its junctions."""
        entry = {"name": label, **key_fields(v), "sig": v["sig"], "hint": given.hex(), "msg": v["msg"], **more}
        data, accounts = pq.prepared(program, {**entry, "pk": v["pk"], "of": program})
        valid = model(program, data, {a: c for a, c in accounts.items() if a not in kernels})
        assert want is None or valid == want, "%s: %s" % (program, label)
        out.append({**entry, "valid": valid})
        return valid

    def honest(v):
        return mj.junctions(name, pq.key_of(source, v), bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"]))

    listed = [v for v in pq.vectors_of(source) if "input" not in v]
    assert all(len(v["sig"]) == 2 * sigb for v in listed)
    base = next(v for v in listed if v["name"] == BASE)
    good = honest(base)
    held = 0
    for v in listed:
        given = honest(v)
        valid = add(v["name"], v, given if given is not None else bytes(mj.BYTES), v["valid"])
        held += valid
        if not valid:
            add(v["name"] + ", with the junctions of a signature that holds", v, good, False)
    assert held == sum(v["valid"] for v in listed) and held > 10

    # what is of the junctions, on the signature of a message of 32 bytes
    xpk, sig, msg = pq.key_of(source, base), bytes.fromhex(base["sig"]), bytes.fromhex(base["msg"])
    three = mj.unpack(good)
    at = mj.GIVEN[name]
    known = mj.computed(name, xpk, sig, msg)
    blocks = mj.blocks(known[2] + known[3])
    assert len(blocks) == n
    states, inputs, state = {0: [0] * 25}, {}, [0] * 25
    for i, b in enumerate(blocks, 1):
        inputs[i] = mj.added(state, b)
        state = states[i] = keccak.f1600(inputs[i])
    assert mj.pack([inputs[i] for i in at]) == good

    def changed(which, lane, bit):
        lanes = [list(s) for s in three]
        lanes[which][lane] ^= 1 << bit
        return mj.pack(lanes)

    add("junctions: those of the signature, the first bit of the first lane of I_%d changed" % at[0], base, changed(0, 0, 0), False)
    for which, (lane, bit) in enumerate(((5, 17), (11, 63), (16, 0))):
        add("junctions: a bit of I_%d changed, in its first 136 bytes (the lane %d)" % (at[which], lane), base, changed(which, lane, bit), False)
    for which, (lane, bit) in enumerate(((17, 0), (20, 40), (24, 63))):
        add("junctions: a bit of I_%d changed, after its first 136 bytes (the lane %d)" % (at[which], lane), base, changed(which, lane, bit), False)
    rng = random.Random("junctions of " + name)
    pk, sk = mldsa_vectors.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    other_key = mldsa_k2pk.expand(name, pk)
    other_msg = rng.randbytes(32)
    other = mj.junctions(name, other_key, mldsa_vectors.SCHEMES[name]._sign_internal(sk, b"\x00\x00" + other_msg, rng.randbytes(32)), other_msg)
    add("junctions: those of another key, signature and message", base, other, False)
    twin = next(v for v in listed if v["valid"] and v["name"] != BASE and pq.key_of(source, v) == xpk)
    add("junctions: those of another signature under the same key (%s)" % twin["name"], base, honest(twin), False)
    add("junctions: I_%d and I_%d exchanged" % at[:2], base, mj.pack([three[1], three[0], three[2]]), False)
    add("junctions: I_%d and I_%d exchanged" % at[1:], base, mj.pack([three[0], three[2], three[1]]), False)
    add("junctions: I_%d and I_%d exchanged" % (at[0], at[2]), base, mj.pack([three[2], three[1], three[0]]), False)
    add("junctions: each in the place of the next", base, mj.pack([three[2], three[0], three[1]]), False)
    add("junctions: zeros", base, bytes(mj.BYTES), False)
    add("junctions: ones", base, b"\xff" * mj.BYTES, False)
    add("junctions: in the place of I_%d, the junction of the next block" % at[0], base, mj.pack([inputs[at[0] + 1], three[1], three[2]]), False)
    add("junctions: in the place of I_%d, the state before its block, without the block" % at[0], base, mj.pack([states[at[0] - 1], three[1], three[2]]), False)
    add("junctions: in the place of I_%d, the state after its block" % at[1], base, mj.pack([three[0], states[at[1]], three[2]]), False)
    add("junctions: I_%d right in its first 136 bytes, zero after them" % at[2], base, mj.pack([three[0], three[1], three[2][:17] + [0] * 8]), False)
    add("junctions: I_%d right after its first 136 bytes, zero in them" % at[1], base, mj.pack([three[0], [0] * 17 + three[1][17:], three[2]]), False)
    add("junctions: the first row twice, the others one row late", base, good[:24] + good[:-24], False)
    add("junctions: one byte late, a zero byte before them", base, b"\x00" + good[:-1], False, msg=(good[-1:] + msg).hex())
    add("junctions: the bytes of each lane in the order of the standard, the lowest first", base,
        b"".join(lane.to_bytes(8, "little") for i in range(25) for lane in (three[2][i], three[1][i], three[0][i])), False)

    # another signature of the same message, under the key of the vectors
    pk, sk = mldsa_vectors.SCHEMES[name]._keygen_internal(mldsa_vectors.seed(name, "key", 0))
    assert mldsa_k2pk.expand(name, pk) == xpk, "not the key of the vectors"
    sign = lambda m, i: mldsa_vectors.SCHEMES[name]._sign_internal(sk, b"\x00\x00" + m, mldsa_vectors.seed(name, "junctions", i))
    again = sign(msg, 0)
    assert again != sig
    add("another signature of the same message, with its junctions", {**base, "sig": again.hex()}, mj.junctions(name, xpk, again, msg), True)
    add("junctions: those of another signature of the same message", base, mj.junctions(name, xpk, again, msg), False)

    # inputs that end before the message
    empty = next(v for v in listed if v["valid"] and v["msg"] == "")
    whole, accounts = pq.prepared(program, {**key_fields(empty), "pk": empty["pk"], "of": program, "sig": empty["sig"], "hint": honest(empty).hex(), "msg": ""})
    start = len(whole) - sigb - mj.BYTES

    def cut(label, size, want):
        entry = {"name": label, **key_fields(empty), "input": whole[:size].hex()}
        valid = model(program, whole[:size], {a: c for a, c in accounts.items() if a not in kernels})
        assert valid == want, label
        out.append({**entry, "valid": valid})

    cut("the input ends with the signature: no junctions", start + sigb, False)
    cut("the input ends inside the first row of the junctions", start + sigb + 7, False)
    cut("the input ends in the middle of the junctions", start + sigb + 300, False)
    cut("the input ends one byte before the end of the junctions", start + sigb + mj.BYTES - 1, False)
    cut("the input ends with the junctions: the signature of the empty message", start + sigb + mj.BYTES, True)
    if name not in ENDED:
        i = 1
        while mj.junctions(name, xpk, sign(b"", i), b"")[-1]:
            i += 1
        ENDED[name] = sign(b"", i)
    ended = {**base, "sig": ENDED[name].hex(), "msg": ""}
    add("a signature of the empty message whose junctions end with a zero byte", ended, mj.junctions(name, xpk, ENDED[name], b""), True)
    whole, accounts = pq.prepared(program, {**key_fields(ended), "pk": ended["pk"], "of": program, "sig": ended["sig"], "hint": mj.junctions(name, xpk, ENDED[name], b"").hex(), "msg": ""})
    assert whole[-1] == 0
    cut("the same input without its last byte, the zero byte that ends the junctions", len(whole) - 1, False)

    if kind == "JC":
        count = len(mldsa_ckey.sizes(name))
        add("the key in code, the contracts named one by one", base, good, True, codes=["#%d" % i for i in range(count)])
        if count > 1:
            add("the contracts 0 and 1 exchanged", base, good, False, codes=["#1", "#0"] + ["#%d" % i for i in range(2, count)])
            add("the contract 0 at the address 1 too", base, good, False, codes=["#0", "#0"] + ["#%d" % i for i in range(2, count)])
    return out


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        for kind in ("J", "JC"):
            data = vectors(name, kind)
            path = os.path.join(ROOT, "vectors", "%s%s2.json" % (name, kind))
            with open(path, "w") as f:
                json.dump(data, f, indent=1)
                f.write("\n")
            print("%s: %d vectors, %d that hold" % (os.path.relpath(path, ROOT), len(data), sum(v["valid"] for v in data)))
