#!/usr/bin/env python3
"""Writes vectors/SLHDSA128s.json and vectors/SLHDSA192s.json. Run with .venv/bin/python: it needs the package
slh-dsa, which signs. Nothing here is random: the keys are made from fixed seeds and the signatures are the
deterministic ones.

Three sources, which do not share code:

  - NIST's ACVP vectors (SLH-DSA-sigVer-FIPS205, github.com/usnistgov/ACVP-Server at ACVP_COMMIT): the cases of the
    two parameter sets with the external pure interface and an empty context string, which is the only call that
    the verifiers take. There is one for each set. units/test_slhdsa_acvp.py runs the others, on the verifiers
    assembled without the two bytes that an empty context puts before the message.
  - signatures made by the package slh-dsa (`sign_pure`), under keys made here from seeds (`keygen`; the package
    refuses a secret key whose root is not the one it computes);
  - ref/slhdsa_ref.py, this repository's own reading of FIPS 205: every vector's `valid` is what it says, and for
    the vectors of the two other sources it must say what they say.

The vectors that are not valid each change one thing of a valid one: see `tampered`.
"""

import hashlib
import json
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
import slhdsa
import slhdsa_ref as ref

ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_URL = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json" % ACVP_COMMIT
ACVP_SHA256 = "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0"
ACVP_FILE = os.path.join(ROOT, ".scratch", "slhdsa", "dl", "sigver-internalProjection.json")

SETS = {"SLHDSA128s": (ref.P128S, slhdsa.sha2_128s), "SLHDSA192s": (ref.P192S, slhdsa.sha2_192s)}


def acvp():
    """The test groups of ACVP's SLH-DSA sigVer file, which is downloaded once and must be the pinned one."""
    if not os.path.exists(ACVP_FILE):
        os.makedirs(os.path.dirname(ACVP_FILE), exist_ok=True)
        with urllib.request.urlopen(ACVP_URL) as page:
            open(ACVP_FILE, "wb").write(page.read())
    data = open(ACVP_FILE, "rb").read()
    assert hashlib.sha256(data).hexdigest() == ACVP_SHA256, "not the pinned ACVP file"
    return json.loads(data)["testGroups"]


def keygen(par, seed):
    """A key pair from `seed`, as slh_keygen_internal of FIPS 205 makes it of SK.seed, SK.prf and PK.seed: the
    public key, and the secret key as the package takes it."""
    n = par.n
    sk_seed, sk_prf, pk_seed = (hashlib.sha256(seed + bytes([i])).digest()[:n] for i in range(3))
    top = par.d - 1
    nodes = []
    for leaf in range(2**par.hp):
        ends = b""
        for chain in range(par.len):
            v = ref.F(par, pk_seed, ref.adrs(top, 0, 5, leaf, chain, 0), sk_seed)       # PRF, the type WOTS_PRF
            for j in range(15):
                v = ref.F(par, pk_seed, ref.adrs(top, 0, ref.WOTS_HASH, leaf, chain, j), v)
            ends += v
        nodes.append(ref.H(par, pk_seed, ref.adrs(top, 0, ref.WOTS_PK, leaf), ends))
    for z in range(1, par.hp + 1):
        nodes = [ref.H(par, pk_seed, ref.adrs(top, 0, ref.TREE, 0, z, i), nodes[2 * i] + nodes[2 * i + 1]) for i in range(len(nodes) // 2)]
    return pk_seed + nodes[0], (sk_seed, sk_prf, pk_seed, nodes[0])


def flipped(data, at, bit=0):
    out = bytearray(data)
    out[at] ^= 1 << bit
    return bytes(out)


def tampered(par, pk, sig, msg):
    """What is made of a valid (pk, sig, msg): (name, pk, sig, msg), each with one change. A bit is flipped in each
    part of the signature that the verification reads differently."""
    n, k, a, ln, hp = par.n, par.k, par.a, par.len, par.hp
    fors, ht, xmss = n, n * (1 + k * (a + 1)), n * (ln + hp)
    out = [
        ("R, first bit", pk, flipped(sig, 0, 7), msg),
        ("R, last bit", pk, flipped(sig, n - 1), msg),
        ("FORS secret of tree 0", pk, flipped(sig, fors + 3, 2), msg),
        ("FORS secret of the last tree", pk, flipped(sig, fors + (k - 1) * (a + 1) * n + n - 1), msg),
        ("FORS path of tree 0, level 0", pk, flipped(sig, fors + n, 7), msg),
        ("FORS path of tree 5, level 7", pk, flipped(sig, fors + 5 * (a + 1) * n + 8 * n + 5, 4), msg),
        ("FORS path of the last tree, last level", pk, flipped(sig, ht - 1), msg),
    ]
    for layer in (0, 3, par.d - 1):
        at = ht + layer * xmss
        out += [
            ("layer %d, value of chain 0" % layer, pk, flipped(sig, at, 7), msg),
            ("layer %d, value of chain %d" % (layer, ln // 2), pk, flipped(sig, at + n * (ln // 2) + n - 1), msg),
            ("layer %d, value of the last chain" % layer, pk, flipped(sig, at + n * (ln - 1) + 1, 3), msg),
            ("layer %d, path, level 0" % layer, pk, flipped(sig, at + n * ln, 6), msg),
            ("layer %d, path, last level" % layer, pk, flipped(sig, at + xmss - 1), msg),
        ]
    out += [
        ("PK.seed, first bit", flipped(pk, 0, 7), sig, msg),
        ("PK.seed, last bit", flipped(pk, n - 1), sig, msg),
        ("PK.root, first bit", flipped(pk, n, 7), sig, msg),
        ("PK.root, last bit", flipped(pk, 2 * n - 1), sig, msg),
        ("message, first bit", pk, sig, flipped(msg, 0, 7)),
        ("message, last bit", pk, sig, flipped(msg, len(msg) - 1)),
        ("message, one byte more", pk, sig, msg + b"\x00"),
        ("message, one byte less", pk, sig, msg[:-1]),
        ("message, two zero bytes before", pk, sig, b"\x00\x00" + msg),
        ("no message", pk, sig, b""),
    ]
    return out


def vectors(name):
    par, package = SETS[name]
    out = []

    def add(label, pk, sig, msg, valid=None, expect=None):
        says = ref.answer(par, pk + sig + msg)
        assert expect is None or says == expect, label
        assert valid is None or says == valid, label
        out.append({"name": label, "pk": pk.hex(), "sig": sig.hex(), "msg": msg.hex(), "valid": says})

    # ACVP: external, pure, empty context
    for group in acvp():
        if group["parameterSet"] == par.name and group["signatureInterface"] == "external" and group["preHash"] == "pure":
            for t in group["tests"]:
                if not t["context"]:
                    add("ACVP tgId %d tcId %d: %s" % (group["tgId"], t["tcId"], t["reason"]),
                        bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["message"]), valid=t["testPassed"])

    # the package's signatures, under two keys
    keys = [keygen(par, b"PQverifiers %s key %d" % (name.encode(), i)) for i in range(2)]
    secret = [slhdsa.SecretKey(sk, package) for pk, sk in keys]
    public = [slhdsa.PublicKey((pk[:par.n], pk[par.n:]), package) for pk, sk in keys]

    def message(size):
        return hashlib.shake_256(b"message %d" % size).digest(size)

    # lengths at the ends of the blocks of H_msg's first hash, which is of 3 N + 2 bytes and the message
    head = 3 * par.n + 2
    block, tail = (64, 9) if par.n == 16 else (128, 17)
    sizes = [0, 1, 32, block - tail - head, block - tail - head + 1, block - head, 2 * block - tail - head + 1, 1000]
    signed = []
    for i, size in enumerate(sizes):
        key = i % 2
        msg = message(size)
        sig = secret[key].sign_pure(msg)
        assert public[key].verify_pure(msg, sig)
        add("key %d, a message of %d bytes" % (key, size), keys[key][0], sig, msg, valid=True)
        signed.append((keys[key][0], sig, msg))

    # one change in a valid vector
    pk, sig, msg = signed[2]
    for label, *changed in tampered(par, pk, sig, msg):
        add("tampered: " + label, *changed, expect=False)
    # the signature of another message, of another key, of another context, and one of the message alone
    add("the signature of another message", signed[2][0], signed[0][1], signed[2][2], expect=False)
    add("the signature of another key", keys[1][0], sig, msg, expect=False)
    add("signed with the context 'a'", pk, secret[0].sign_pure(msg, ctx=b"a"), msg, expect=False)
    add("signed without the two bytes of an empty context", pk, secret[0].sign(msg), msg, expect=False)
    add("the same, the two bytes in the message", pk, secret[0].sign(b"\x00\x00" + msg), b"\x00\x00" + msg, expect=False)
    assert ref.verify_internal(par, pk, msg, secret[0].sign(msg))
    out.append({"name": "an empty input", "input": "", "valid": False})
    whole = pk + signed[0][1]       # the public key and the signature of the empty message
    assert ref.answer(par, whole)
    out.append({"name": "one byte short of a public key and a signature", "input": whole[:-1].hex(), "valid": False})
    out.append({"name": "a public key alone", "input": pk.hex(), "valid": False})
    out.append({"name": "zeros, the size of a public key and a signature", "input": bytes(len(whole)).hex(), "valid": ref.answer(par, bytes(len(whole)))})
    return out


def main():
    for name in SETS:
        out = vectors(name)
        with open(os.path.join(ROOT, "vectors", name + ".json"), "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(v) for v in out) + "\n]\n")
        print("%s: %d vectors, %d valid" % (name, len(out), sum(v["valid"] for v in out)))


if __name__ == "__main__":
    main()
