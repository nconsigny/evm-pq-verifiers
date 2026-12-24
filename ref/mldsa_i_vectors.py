#!/usr/bin/env python3
"""Writes the vectors of the ML-DSA verifiers with junctions whose last field is M' (src/mldsa/44/geas/MLDSA44J2I.eas, 65, 87)
or mu (src/mldsa/44/geas/MLDSA44J2M.eas, 65, 87), and of those with the key in code (MLDSA*JC2I, MLDSA*JC2M), whose lists
stand for the same vectors. Run with .venv/bin/python; it is deterministic.

A vector has a standard public key ("spk"), which the tools expand for the verifier (tools/pq.py, by
ref/mldsa_k2pk.py; the forge test by the programs MLDSA*Expand and MLDSA*Register), its junctions as its "hint",
and M' or mu as its "msg". A file is

- NIST's ACVP cases of signature verification (ref/mldsa_acvp.py): the 45 of a set that have a message, each with
  its M', for the verifiers that take M'; the 15 that give mu, for those that take mu. The junctions are those of
  the case, whether its signature holds or not, and the answer is NIST's testPassed, which the model gives too;
- on cases that pass, what is of M': a byte of the context changed, the identifier of the hash function changed,
  M' of the message itself where the hash of it was signed and the reverse, each with the junctions of the M'
  that is given; the junctions of the pure M' given with the M' of the hash, which holds;
- and what is of mu: 63 bytes, 65 bytes, a bit changed with the junctions of what it has become, and mu with
  the junctions of another mu.
The answer of each is ref/mldsa_junctions.py's `verify_j`."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, os.path.join(ROOT, "tools")]
import mldsa
import mldsa_acvp
import mldsa_junctions as mj
import mldsa_k2pk


def vectors(name):
    sigb = mldsa.sizes(name)[1]
    lists = {False: [], True: []}

    def add(label, case, field, given=None, want=None):
        """A vector with the key and the signature of an ACVP case, `field` as its last field and `given` as its
        junctions: those of the key, the signature and the field if none are given."""
        xpk, sig, is_mu = mldsa_k2pk.expand(name, case["pk"]), case["sig"], case["mu"]
        if given is None:
            given = (mj.junctions(name, xpk, sig, field, b"", mu=field) if is_mu and len(field) == 64 else None if is_mu else mj.junctions(name, xpk, sig, field, b"")) or bytes(mj.BYTES)
        valid = mj.verify_j(name, xpk + sig + given + field, b"", given=is_mu)
        assert want is None or valid == want, "%s: %s" % (name, label)
        lists[is_mu].append({"name": label, "spk": case["pk"].hex(), "sig": sig.hex(), "hint": given.hex(), "msg": field.hex(), "valid": valid})
        return given

    cases = mldsa_acvp.cases(name)
    for c in cases:
        add("ACVP %d (%s%s)" % (c["tc"], c["group"], ", " + c["alg"] if c["alg"] else ""), c, c["field"], want=c["passed"])
    good = lambda group, more=lambda c: True: next(c for c in cases if c["group"] == group and c["passed"] and len(c["sig"]) == sigb and more(c))
    pure = good(mldsa_acvp.GROUPS[0], lambda c: len(c["context"]) > 0)
    field = bytearray(pure["field"])
    field[2] ^= 1
    add("M': a byte of the context changed (ACVP %d), with its junctions" % pure["tc"], pure, bytes(field), want=False)
    field = bytearray(pure["field"])
    field[1] ^= 1
    add("M': the length of the context changed (ACVP %d), with its junctions" % pure["tc"], pure, bytes(field), want=False)
    add("M': that of HashML-DSA for a message that was signed as it is (ACVP %d), with its junctions" % pure["tc"], pure,
        mldsa_acvp.formatted(pure["message"], pure["context"], "SHA2-256"), want=False)
    hashed = good(mldsa_acvp.GROUPS[1])
    field = bytearray(hashed["field"])
    field[2 + len(hashed["context"]) + 10] ^= 3
    add("M': the identifier of the hash function changed (ACVP %d, %s), with its junctions" % (hashed["tc"], hashed["alg"]), hashed, bytes(field), want=False)
    field = bytearray(hashed["field"])
    field[-1] ^= 1
    add("M': a bit of the hash of the message changed (ACVP %d), with its junctions" % hashed["tc"], hashed, bytes(field), want=False)
    plain = mldsa_acvp.formatted(hashed["message"], hashed["context"])
    add("M': that of the message itself where its hash was signed (ACVP %d), with its junctions" % hashed["tc"], hashed, plain, want=False)
    xpk = mldsa_k2pk.expand(name, hashed["pk"])
    add("junctions: those of M' of the message itself, given with M' of its hash (ACVP %d)" % hashed["tc"], hashed, hashed["field"],
        given=mj.junctions(name, xpk, hashed["sig"], plain, b""), want=False)

    given = good(mldsa_acvp.GROUPS[3])
    mu = given["field"]
    xpk = mldsa_k2pk.expand(name, given["pk"])
    honest = mj.junctions(name, xpk, given["sig"], b"", b"", mu=mu)
    add("mu: 63 bytes (ACVP %d without its last byte)" % given["tc"], given, mu[:63], given=honest, want=False)
    add("mu: 65 bytes (ACVP %d and a zero byte)" % given["tc"], given, mu + b"\x00", given=honest, want=False)
    add("mu: no bytes", given, b"", given=honest, want=False)
    other = bytes([mu[0] ^ 1]) + mu[1:]
    add("mu: a bit changed (ACVP %d), with its junctions" % given["tc"], given, other, want=False)
    add("junctions: those of another mu, given with mu (ACVP %d)" % given["tc"], given, mu, given=mj.junctions(name, xpk, given["sig"], b"", b"", mu=other), want=False)
    return lists


if __name__ == "__main__":
    for name in ("MLDSA44", "MLDSA65", "MLDSA87"):
        lists = vectors(name)
        for is_mu, way in ((False, "I"), (True, "M")):
            files = {"J2" + way: lists[is_mu],
                     "JC2" + way: [{"name": "the %d vectors of %sJ2%s, the key of each in the code of contracts" % (len(lists[is_mu]), name, way), "vectors": name + "J2" + way}]}
            for kind, data in files.items():
                with open(os.path.join(ROOT, "vectors", name + kind + ".json"), "w") as f:
                    json.dump(data, f, indent=1)
                    f.write("\n")
            print("vectors/%sJ2%s.json: %d vectors, %d that hold; vectors/%sJC2%s.json stands for them" % (name, way, len(lists[is_mu]), sum(v["valid"] for v in lists[is_mu]), name, way))
