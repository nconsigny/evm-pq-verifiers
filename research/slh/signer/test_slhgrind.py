#!/usr/bin/env python3
"""signer/slhgrind.c, the signer of SLH-DSA-SHA2-128s that looks for a signature which is cheap to verify.

What is checked:

  1. Key generation: NIST's ACVP cases (SLH-DSA-keyGen-FIPS205, the 10 of this parameter set).
  2. Signing without a search is slh_sign of FIPS 205: NIST's ACVP cases (SLH-DSA-sigGen-FIPS205), the 52 of this
     parameter set: deterministic and hedged (with ACVP's addrnd), the internal interface, the external one with a
     context, and the pre-hash one, whose M' is made here. The signature must be ACVP's, byte for byte.
  3. A signature found by a search is slh_sign_internal on the addrnd that the search kept: the signer says which
     (--show-addrnd), and research/slh/scheme/signer.py, a Python signer written apart, must make the same
     signature of it. The index of the signature has the ladder's prefix, and the steps are the ones announced.
  4. Such signatures are standard ones: ref/slhdsa_ref.py, the package slh-dsa and OpenSSL each accept them, with
     and without a context, and SLHDSA128s2 answers 1 for the gas of its cost law at the steps announced. Each of
     the three rejects the signature with one bit changed.
  5. What is refused: a search with --deterministic or --addrnd, a key whose root is not its own.

    .venv/bin/python research/slh/signer/test_slhgrind.py           (the package slh-dsa; the ACVP files are downloaded once)
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
for d in ("ref", "tools", "research/slh/scheme"):
    sys.path.insert(0, os.path.join(ROOT, d))
import pq
import slhdsa
import slhdsa_ref as ref
import slhdsa_vectors
import signer as pysigner

PAR = ref.P128S
SET = "SLH-DSA-SHA2-128s"
BIN = os.path.join(ROOT, ".scratch", "slhgrind", "slhgrind")
FILES = {"sigGen": "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347",
         "keyGen": "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592"}
LAW = (83744, 233.863, 40)         # SLHDSA128s2: gas = 83,744 + 233.863 x steps, within 40 (units/slhdsa2_gas.py)

# FIPS 205, 10.2.2: the object identifiers of the pre-hash functions, and the functions.
OID = bytes.fromhex("0609608648016503040200")
PREHASH = {"SHA2-256": (1, lambda m: hashlib.sha256(m).digest()), "SHA2-384": (2, lambda m: hashlib.sha384(m).digest()),
           "SHA2-512": (3, lambda m: hashlib.sha512(m).digest()), "SHA2-224": (4, lambda m: hashlib.sha224(m).digest()),
           "SHA2-512/224": (5, lambda m: hashlib.new("sha512_224", m).digest()), "SHA2-512/256": (6, lambda m: hashlib.new("sha512_256", m).digest()),
           "SHA3-224": (7, lambda m: hashlib.sha3_224(m).digest()), "SHA3-256": (8, lambda m: hashlib.sha3_256(m).digest()),
           "SHA3-384": (9, lambda m: hashlib.sha3_384(m).digest()), "SHA3-512": (10, lambda m: hashlib.sha3_512(m).digest()),
           "SHAKE-128": (11, lambda m: hashlib.shake_128(m).digest(32)), "SHAKE-256": (12, lambda m: hashlib.shake_256(m).digest(64))}


def build():
    os.makedirs(os.path.dirname(BIN), exist_ok=True)
    subprocess.run(["cc", "-O3", "-march=native", "-pthread", "-Wall", "-Wextra", "-Werror", "-o", BIN,
                    os.path.join(ROOT, "research", "slh", "signer", "slhgrind.c")], check=True)


def acvp(kind):
    path = os.path.join(ROOT, ".scratch", "slhdsa", "dl", kind + "-internalProjection.json")
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        url = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files/SLH-DSA-%s-FIPS205/internalProjection.json"
        with urllib.request.urlopen(url % (slhdsa_vectors.ACVP_COMMIT, kind)) as page:
            open(path, "wb").write(page.read())
    data = open(path, "rb").read()
    assert hashlib.sha256(data).hexdigest() == FILES[kind], "not the pinned ACVP file"
    return [g for g in json.loads(data)["testGroups"] if g["parameterSet"] == SET]


class Dir:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="slhgrind-")
        self.n = 0

    def file(self, data, mode="wb"):
        self.n += 1
        path = os.path.join(self.tmp.name, "f%d" % self.n)
        with open(path, mode) as f:
            f.write(data)
        return path


TMP = Dir()


def sign(sk, msg, *options, fails=False):
    got = subprocess.run([BIN, "sign", "--key", TMP.file(sk.hex(), "w"), "--msg", TMP.file(msg)] + [str(o) for o in options],
                         capture_output=True, text=True)
    if fails:
        assert got.returncode != 0, "the signer should have refused %s" % (options,)
        return got.stderr
    assert got.returncode == 0, got.stderr
    out = json.loads(got.stdout)
    out["sig"] = bytes.fromhex(out["sig"])
    return out


def openssl_accepts(pk, msg, sig, ctx=b""):
    der = bytes.fromhex("3030300b0609608648016503040314032100") + pk           # id-slh-dsa-sha2-128s
    pem = "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % base64.b64encode(der).decode()
    cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", TMP.file(pem, "w"), "-in", TMP.file(msg), "-sigfile", TMP.file(sig)]
    if ctx:
        cmd += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    got = subprocess.run(cmd, capture_output=True, text=True)
    assert got.returncode in (0, 1) and ("Signature Verified Successfully" in got.stdout) == (got.returncode == 0), got.stdout + got.stderr
    return got.returncode == 0


def steps_of(pk, mprime, sig):
    """The chain steps of the seven WOTS+ signatures, counted from what the reference verifier signs with them,
    and the tree index."""
    trace = []
    assert ref.verify_internal(PAR, pk, mprime, sig, trace)
    signed = [trace[1][1]] + [node for _, node in trace[2:8]]
    tree = int.from_bytes(trace[0][1][21:28], "big") % 2**54
    return [pysigner.layer_cost(v) for v in signed], tree


def keygen_cases():
    n = 0
    for g in acvp("keyGen"):
        for t in g["tests"]:
            got = json.loads(subprocess.run([BIN, "keygen", t["skSeed"], t["skPrf"], t["pkSeed"]], capture_output=True, text=True, check=True).stdout)
            assert got["sk"] == t["sk"].lower() and got["pk"] == t["pk"].lower(), "keyGen case %d" % t["tcId"]
            n += 1
    got = json.loads(subprocess.run([BIN, "keygen"], capture_output=True, text=True, check=True).stdout)
    sk = bytes.fromhex(got["sk"])
    assert pysigner.Key(sk[:16], sk[16:32], sk[32:48]).pk.hex() == got["pk"], "a random key"
    print("key generation: %d of %d ACVP cases; a random key is the one the Python signer makes of its seeds" % (n, n))


def siggen_cases():
    kinds = {}
    for g in acvp("sigGen"):
        for t in g["tests"]:
            sk, msg, ctx = bytes.fromhex(t["sk"]), bytes.fromhex(t["message"]), bytes.fromhex(t.get("context", ""))
            rnd = ["--deterministic"] if g["deterministic"] else ["--addrnd", t["additionalRandomness"]]
            if g["signatureInterface"] == "internal":
                got = sign(sk, msg, "--internal", *rnd)
            elif g["preHash"] == "pure":
                got = sign(sk, msg, *((["--ctx", ctx.hex()] if ctx else []) + rnd))
            else:                                # Algorithm 23: M' = 1 || |ctx| || ctx || OID || PH(M)
                last, ph = PREHASH[t["hashAlg"]]
                got = sign(sk, bytes([1, len(ctx)]) + ctx + OID[:-1] + bytes([last]) + ph(msg), "--internal", *rnd)
            assert got["sig"] == bytes.fromhex(t["signature"]), "sigGen case %d" % t["tcId"]
            assert got["pk"] == t["pk"].lower()
            kind = "%s, %s" % ("deterministic" if g["deterministic"] else "hedged",
                               "internal" if g["signatureInterface"] == "internal" else g["preHash"])
            kinds[kind] = kinds.get(kind, 0) + 1
    total = sum(kinds.values())
    assert total == 52
    print("signing without a search: %d of %d ACVP cases, byte for byte (%s)" % (total, total, "; ".join("%d %s" % (n, k) for k, n in sorted(kinds.items()))))


def searches():
    code = pq.code_of("SLHDSA128s2")
    package = slhdsa.sha2_128s
    runs = [(0, 1), (0, 8), (1, 1), (1, 8), (2, 2)]
    for key_no in range(2):
        seeds = [hashlib.sha256(b"slhgrind test key %d part %d" % (key_no, i)).digest()[:16] for i in range(3)]
        py = pysigner.Key(*seeds)
        sk, pk = b"".join(seeds) + py.pk_root, py.pk
        public = slhdsa.PublicKey((pk[:16], pk[16:]), package)
        ladder = os.path.join(TMP.tmp.name, "ladder%d" % key_no)
        prefix = {}
        for levels, candidates in runs:
            msg = hashlib.sha256(b"message %d %d %d" % (key_no, levels, candidates)).digest()
            ctx = b"" if candidates != 8 else bytes(range(levels + 3))
            got = sign(sk, msg, "--levels", levels, "--candidates", candidates, "--ladder", ladder, "--show-addrnd",
                       *(["--ctx", ctx.hex()] if ctx else []))
            sig, mprime = got["sig"], bytes([0, len(ctx)]) + ctx + msg
            assert len(sig) == PAR.sig and got["pk"] == pk.hex()

            # the signature is Algorithm 19 on the addrnd kept
            assert py.sign(msg, bytes.fromhex(got["addrnd"]), ctx) == sig, "not the signature of the addrnd announced"
            # its steps and its index
            layers, tree = steps_of(pk, mprime, sig)
            assert layers == got["layers"] and sum(layers) == got["steps"], "the steps announced"
            assert tree >> (54 - 9 * levels) == got["prefix"], "the index is not under the ladder's prefix"
            for lv in range(1, levels + 1):
                assert prefix.setdefault(lv, got["prefix"] >> (9 * (levels - lv))) == got["prefix"] >> (9 * (levels - lv)), "the ladder changed"
            assert got["draws"] == candidates if not levels else got["draws"] >= candidates

            # three verifiers that share no code accept it, and reject it with one bit changed
            bad = bytearray(sig)
            bad[(len(sig) * (levels + 1)) // 7 - 1] ^= 4
            bad = bytes(bad)
            assert ref.verify(PAR, pk, msg, sig, ctx) and not ref.verify(PAR, pk, msg, bad, ctx)
            assert public.verify_pure(msg, sig, ctx) and not public.verify_pure(msg, bad, ctx)
            assert openssl_accepts(pk, msg, sig, ctx) and not openssl_accepts(pk, msg, bad, ctx)

            # the verifier in the EVM, which takes an empty context: the gas of its cost law
            if not ctx:
                out, gas = pq.run(code, pk + sig + msg)
                assert out == pq.ONE, "SLHDSA128s2 does not accept"
                assert abs(gas - (LAW[0] + LAW[1] * got["steps"])) <= LAW[2], "gas %d for %d steps" % (gas, got["steps"])
                out, _ = pq.run(code, pk + bad + msg)
                assert out == pq.ZERO
                where = "SLHDSA128s2: %d gas" % gas
            else:
                out, gas = pq.run(pq.code_of("SLHDSA128s2I"), pk + sig + mprime)
                assert out == pq.ONE and abs(gas - (LAW[0] + LAW[1] * got["steps"])) <= 2 * LAW[2]
                where = "SLHDSA128s2I: %d gas" % gas
            print("key %d, %d levels, %d candidates, %s context: %d steps %s, %d draws; ref, slh-dsa and OpenSSL accept; %s"
                  % (key_no, levels, candidates, "a" if ctx else "no", got["steps"], got["layers"], got["draws"], where))


def refusals():
    seeds = [bytes([i]) * 16 for i in range(3)]
    py = pysigner.Key(*seeds)
    sk = b"".join(seeds) + py.pk_root
    for options in (("--deterministic", "--levels", 1), ("--addrnd", "00" * 16, "--candidates", 2), ("--levels", 7),
                    ("--internal", "--ctx", "00"), ("--addrnd", "00" * 15)):
        sign(sk, b"m", *options, fails=True)
    wrong = sk[:48] + bytes(16)
    sign(wrong, b"m", "--deterministic", fails=True)
    sign(sk[:63], b"m", "--deterministic", fails=True)
    print("refused: a search with a given or a deterministic randomizer, 7 levels, a context with M', a short addrnd, a key whose root is not its own, a short key")


if __name__ == "__main__":
    build()
    keygen_cases()
    siggen_cases()
    searches()
    refusals()
