#!/usr/bin/env python3
"""Writes the vectors of the registration programs src/mldsa/44/geas/MLDSA44Register.eas, MLDSA65Register.eas and
MLDSA87Register.eas: vectors/MLDSA44Register.json, MLDSA65Register.json and MLDSA87Register.json. Run with
.venv/bin/python; it is deterministic.

A vector is {"name", "vector", "hint"}: the vector "vector" of the list of the set (vectors/MLDSA44.json: the
signatures of this repository's tests and NIST's ACVP cases, each with a standard public key), and "hint", the
junctions of its key, its signature and its message, which MLDSA*JC2 takes after the signature
(ref/mldsa_junctions.py; 600 zero bytes where there are none, the hints of the signature being refused before
anything is hashed). Every vector of the set that has a whole key is there. What is done with one is in
tools/pq.py and in test/Verifiers.t.sol: its key is registered, and the two verifiers that read their key in the
contracts that the registration returned, MLDSA*KC2 and MLDSA*JC2, must answer as the vector says, which is what
ML-DSA.Verify answers for that public key (ref/mldsa.py and dilithium-py, when the list was written).

Before a vector is written, the answer of the whole path is computed here, by ref/mldsa_register.py's `holds`
and by ref/mldsa_ckey.py's `verify_c` on the junctions: it must be the vector's."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mldsa
import mldsa_ckey
import mldsa_junctions
import mldsa_k2pk
import mldsa_register

AT = bytes.fromhex("00" * 19 + "01")       # the answers do not depend on where the program is


def vectors(name):
    pkb, sigb = mldsa.sizes(name)
    out, expanded = [], {}
    for i, v in enumerate(json.load(open(os.path.join(ROOT, "vectors", name + ".json")))):
        if "pk" not in v:
            continue
        pk, sig, msg = (bytes.fromhex(v[x]) for x in ("pk", "sig", "msg"))
        assert len(pk) == pkb and len(sig) == sigb
        xpk = expanded.setdefault(pk, mldsa_k2pk.expand(name, pk))
        given = mldsa_junctions.junctions(name, xpk, sig, msg)
        hint = given if given is not None else bytes(mldsa_junctions.BYTES)
        assert mldsa.verify(name, pk, msg, sig) == v["valid"] == mldsa_register.holds(name, AT, pk, sig, msg)
        state = dict(zip(mldsa_register.addresses(name, AT, pk), mldsa_ckey.codes(name, xpk)))
        assert mldsa_ckey.verify_c(name + "JC2", b"".join(state) + sig + hint + msg, state) == v["valid"]
        out.append({"name": v["name"], "vector": i, "hint": hint.hex()})
    return out


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        made = vectors(name)
        path = os.path.join(ROOT, "vectors", name + "Register.json")
        json.dump(made, open(path, "w"), indent=1)
        open(path, "a").write("\n")
        print("%s: %d vectors" % (path, len(made)))
