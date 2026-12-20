#!/usr/bin/env python3
"""Writes vectors/SLHDSA128s2.json and vectors/SLHDSA128s2I.json, from vectors/SLHDSA128s.json (ref/slhdsa_vectors.py).

SLHDSA128s2 takes the call of SLHDSA128s and must answer as it does: its vectors are those of SLHDSA128s, all 50.

SLHDSA128s2I is given M', the message as slh_verify_internal takes it. Its vectors are made of some of the same:
the valid ones, with M' = 0 || 0 || msg (valid) and with M' = msg (not valid); the signature that was made of a
message alone (valid for M' = msg, not for 0 || 0 || msg); some of the tampered ones; and inputs with no
signature. `valid` is what ref/slhdsa_ref.py's slh_verify_internal says, and must be what the file it is made of
says where that file says it. units/test_slhdsa_acvp.py and units/test_slhdsa2.py run NIST's cases on both.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
import slhdsa_ref as ref

P = ref.P128S


def main():
    source = json.load(open(os.path.join(ROOT, "vectors", "SLHDSA128s.json")))
    out = []

    def add(name, pk, sig, m, expect=None):
        valid = ref.verify_internal(P, pk, m, sig)
        assert expect is None or valid == expect, name
        out.append({"name": name, "pk": pk.hex(), "sig": sig.hex(), "msg": m.hex(), "valid": valid})

    tampered = 0
    for v in source:
        if "input" in v:
            data = bytes.fromhex(v["input"])
            valid = len(data) >= 2 * P.n + P.sig and ref.verify_internal(P, data[:2 * P.n], data[2 * P.n + P.sig:], data[2 * P.n:2 * P.n + P.sig])
            out.append({"name": v["name"], "input": v["input"], "valid": valid})
            continue
        pk, sig, msg = (bytes.fromhex(v[k]) for k in ("pk", "sig", "msg"))
        if v["valid"] and "1000 bytes" not in v["name"]:
            add(v["name"] + ": M' = 0 || 0 || msg", pk, sig, b"\x00\x00" + msg, True)
            add(v["name"] + ": M' = msg", pk, sig, msg, False)
        elif "without the two bytes" in v["name"]:
            add(v["name"] + ": M' = msg", pk, sig, msg, True)
            add(v["name"] + ": M' = 0 || 0 || msg", pk, sig, b"\x00\x00" + msg, False)
        elif v["name"].startswith("tampered") and tampered < 6 and ("layer 6" in v["name"] or "FORS path of the last" in v["name"] or "PK.root, last" in v["name"] or "R, last" in v["name"]):
            tampered += 1
            add(v["name"] + ": M' = 0 || 0 || msg", pk, sig, b"\x00\x00" + msg, False)
    with open(os.path.join(ROOT, "vectors", "SLHDSA128s2I.json"), "w") as f:
        f.write("[\n" + ",\n".join(json.dumps(v) for v in out) + "\n]\n")
    with open(os.path.join(ROOT, "vectors", "SLHDSA128s2.json"), "w") as f:
        f.write('[\n{"vectors": "SLHDSA128s"}\n]\n')
    print("SLHDSA128s2I: %d vectors, %d valid; SLHDSA128s2: the %d of SLHDSA128s" % (len(out), sum(v["valid"] for v in out), len(source)))


if __name__ == "__main__":
    main()
