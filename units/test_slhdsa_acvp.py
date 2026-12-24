"""NIST's ACVP vectors for the verification of SLH-DSA (SLH-DSA-sigVer-FIPS205), on the two verifiers: all the
cases of SLH-DSA-SHA2-128s and SLH-DSA-SHA2-192s, with the internal interface, the external pure one and the
external pre-hash one.

SLHDSA128s2I, which is given M', is run on every case of its set as it is, and SLHDSA128s2 on those of an empty
context: 42 of 42, and the ones with an empty context.

The verifiers take the external pure call with an empty context only: they hash M' = 0 || 0 || msg. A case with
another M' (a context, a pre-hash, or the internal interface, where M' is the message itself) is run on the
verifier assembled from the same sources with PREFIX = 0 in place of PREFIX = 2: the program that hashes its
message as it is, which is slh_verify_internal. Its input is pk || signature || M'. A case whose signature has
not the length of one must be refused, and it is: the program then reads another signature and another message.

Each case is also given to ref/slhdsa_ref.py, which must say what ACVP says.

    .venv/bin/python units/test_slhdsa_acvp.py        (ref/slhdsa_vectors.py, which has the ACVP file, needs the package slh-dsa)
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import slhdsa_ref as ref

import slhdsa_vectors

SETS = {"SLHDSA128s": ref.P128S, "SLHDSA192s": ref.P192S}

# the pre-hash functions: the last byte of the OID 2.16.840.1.101.3.4.2.x, and the hash
PREHASH = {
    "SHA2-224": (4, lambda m: hashlib.sha224(m).digest()), "SHA2-256": (1, lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (2, lambda m: hashlib.sha384(m).digest()), "SHA2-512": (3, lambda m: hashlib.sha512(m).digest()),
    "SHA2-512/224": (5, lambda m: hashlib.new("sha512_224", m).digest()), "SHA2-512/256": (6, lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": (7, lambda m: hashlib.sha3_224(m).digest()), "SHA3-256": (8, lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (9, lambda m: hashlib.sha3_384(m).digest()), "SHA3-512": (10, lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (11, lambda m: hashlib.shake_128(m).digest(32)), "SHAKE-256": (12, lambda m: hashlib.shake_256(m).digest(64)),
}


def internal(name):
    """The code of src/`name`.eas with PREFIX = 0."""
    with tempfile.TemporaryDirectory() as copy:
        shutil.copytree(os.path.join(ROOT, "src", "lib"), os.path.join(copy, "lib"))
        text, changed = re.subn(r"^#define PREFIX = 2 ", "#define PREFIX = 0 ", open(os.path.join(ROOT, "src", name + ".eas")).read(), flags=re.M)
        assert changed == 1
        open(os.path.join(copy, name + ".eas"), "w").write(text)
        run = subprocess.run([pq.GEAS, "-a", name + ".eas"], capture_output=True, text=True, cwd=copy)
        assert run.returncode == 0 and not run.stderr, run.stderr
        return run.stdout.strip()


def encoded(group, t):
    """M' of a case: what slh_verify_internal is given as the message."""
    message, context = bytes.fromhex(t["message"]), bytes.fromhex(t.get("context") or "")
    if group["signatureInterface"] == "internal":
        return message
    if group["preHash"] == "pure":
        return bytes([0, len(context)]) + context + message
    last, hashed = PREHASH[t["hashAlg"]]
    return bytes([1, len(context)]) + context + bytes.fromhex("0609608648016503040200")[:-1] + bytes([last]) + hashed(message)


def main():
    groups = slhdsa_vectors.acvp()
    for name, par in SETS.items():
        code, shipped = internal(name), pq.code_of(name)
        # the programs of lib/SLHDSA2Core.eas: the one that is given M', and the one of a message
        second = (pq.code_of(name + "2I"), pq.code_of(name + "2")) if os.path.exists(os.path.join(ROOT, "src", name + "2I.eas")) else None
        kinds, passed, direct = {}, 0, 0
        for group in groups:
            if group["parameterSet"] != par.name:
                continue
            for t in group["tests"]:
                pk, sig, m = bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"]), encoded(group, t)
                assert (len(sig) == par.sig and ref.verify_internal(par, pk, m, sig)) == t["testPassed"], "ref/slhdsa_ref.py and ACVP differ"
                out, gas = pq.run(code, pk + sig + m)
                assert out == (pq.ONE if t["testPassed"] else pq.REFUSED), "%s, tgId %d tcId %d" % (name, group["tgId"], t["tcId"])
                if second:
                    assert pq.run(second[0], pk + sig + m)[0] == out, "%s2I, tgId %d tcId %d" % (name, group["tgId"], t["tcId"])
                    if m[:2] == b"\x00\x00":
                        assert pq.run(second[1], pk + sig + m[2:])[0] == out, "%s2, tgId %d tcId %d" % (name, group["tgId"], t["tcId"])
                if m[:2] == b"\x00\x00":            # an empty context: the verifier itself, on the message
                    out, gas = pq.run(shipped, pk + sig + m[2:])
                    assert out == (pq.ONE if t["testPassed"] else pq.REFUSED), "%s as it is, tgId %d tcId %d" % (name, group["tgId"], t["tcId"])
                    direct += 1
                kind = "%s %s" % (group["signatureInterface"], group["preHash"])
                kinds[kind] = kinds.get(kind, 0) + 1
                passed += t["testPassed"]
        print("%s: %d ACVP cases (%s), %d of them valid; %d also on the verifier as it is" % (
            name, sum(kinds.values()), ", ".join("%d %s" % (n, k) for k, n in sorted(kinds.items())), passed, direct))
        if second:
            print("%s2I: %d of %d ACVP cases; %s2: the %d of an empty context" % (name, sum(kinds.values()), sum(kinds.values()), name, direct))


if __name__ == "__main__":
    main()
