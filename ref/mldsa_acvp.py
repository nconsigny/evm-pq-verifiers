"""NIST's ACVP cases of ML-DSA signature verification (ML-DSA-sigVer-FIPS204: the file that ref/mldsa_vectors.py
downloads at a pinned commit and checks by its hash) as the verifiers of this repository that take M' or mu are
given them: 12 groups of 15 cases, four groups a set, each case with a public key of its own.

    external, pure        a message and a context: ML-DSA.Verify (Algorithm 3), M' = 0x00 || |ctx| || ctx || M
    external, preHash     a message, a context and a hash function: HashML-DSA.Verify (Algorithm 5),
                          M' = 0x01 || |ctx| || ctx || OID || PH(M)
    internal, M' given    ML-DSA.Verify_internal (Algorithm 8) on the message as it is given
    internal, mu given    the same from its line 8, mu being given in the place of H(tr || M', 64)

Every one is Algorithm 8 on an M' that `formatted` makes, or on mu. The verifiers on the EVM do not make M': a
caller does, as this file does for the tests. The identifiers and the output lengths are those of Algorithm 5's
cases: SHA2-224, 256, 384, 512, SHA2-512/224, SHA2-512/256, SHA3-224, 256, 384, 512 with their own lengths,
SHAKE128 with 256 bits of output and SHAKE256 with 512; the identifier is the DER encoding of the object
identifier 2.16.840.1.101.3.4.2.n, 11 bytes. units/test_mldsa_acvp.py checks the formatting on the cases
themselves: with it, dilithium-py and ref/mldsa.py accept exactly the cases that NIST says pass."""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_vectors

GROUPS = ("external, pure", "external, preHash", "internal, M' given", "internal, mu given")
HASHES = {      # the last byte of the identifier, and PH
    "SHA2-256": (1, lambda m: hashlib.sha256(m).digest()), "SHA2-384": (2, lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (3, lambda m: hashlib.sha512(m).digest()), "SHA2-224": (4, lambda m: hashlib.sha224(m).digest()),
    "SHA2-512/224": (5, lambda m: hashlib.new("sha512_224", m).digest()), "SHA2-512/256": (6, lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": (7, lambda m: hashlib.sha3_224(m).digest()), "SHA3-256": (8, lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (9, lambda m: hashlib.sha3_384(m).digest()), "SHA3-512": (10, lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (11, lambda m: hashlib.shake_128(m).digest(32)), "SHAKE-256": (12, lambda m: hashlib.shake_256(m).digest(64)),
}


def identifier(alg):
    """The 11 bytes that Algorithm 5 puts before PH(M): the DER encoding of the identifier of the hash function."""
    return bytes.fromhex("06096086480165030402") + bytes([HASHES[alg][0]])


def formatted(msg, ctx, alg=None):
    """M' of ML-DSA.Verify (no hash function) or of HashML-DSA.Verify; None for a context of more than 255 bytes,
    which both refuse before anything."""
    if len(ctx) > 255:
        return None
    if alg is None:
        return bytes([0, len(ctx)]) + ctx + msg
    return bytes([1, len(ctx)]) + ctx + identifier(alg) + HASHES[alg][1](msg)


def cases(name):
    """The 60 cases of a set: for each, its number, its group, the public key, the signature, the last field of an
    input (M', or mu), whether that field is mu, what NIST says (testPassed), and what M' was made of."""
    groups, expected = mldsa_vectors.acvp()
    out = []
    for g in groups:
        if g["parameterSet"].replace("-", "") != name:
            continue
        for t in g["tests"]:
            made = {"message": bytes.fromhex(t.get("message", "")), "context": bytes.fromhex(t.get("context", "")), "alg": t.get("hashAlg")}
            if g["signatureInterface"] == "internal":
                group, field = (GROUPS[3], bytes.fromhex(t["mu"])) if g["externalMu"] else (GROUPS[2], made["message"])
            else:
                group, field = (GROUPS[1] if g["preHash"] == "preHash" else GROUPS[0]), formatted(made["message"], made["context"], made["alg"])
                assert field is not None, "a context of more than 255 bytes: no M'"
            out.append({"tc": t["tcId"], "group": group, "pk": bytes.fromhex(t["pk"]), "sig": bytes.fromhex(t["signature"]), "field": field, "mu": group == GROUPS[3],
                        "passed": expected[t["tcId"]], **made})
    assert len(out) == 60 and all(sum(c["group"] == g for c in out) == 15 for g in GROUPS)
    return out
