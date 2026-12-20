"""ParallaxProtocol/slh-dsa-sha2-128s-evm, the best public EVM verifier of SLH-DSA-SHA2-128s that this repository
knows (Yul, MIT), as the tests and the gas figures of SLHDSA128s2 use it: its runtime code, its calls, its test
data. It is not in the repository: a checkout, built with Foundry, is expected at PARALLAX (default
.scratch/parallax/dl; commit 779016237669f373d9aa8976cd2062149b381b73 is the one measured). Nothing of it is run
here but its runtime code, on go-ethereum's `evm`; its test data is read as JSON.

    verify(bytes key, bytes32 hash, bytes signature) returns (bytes4)     0x024ad318 if valid; key = pk || context
    verifyInternal(bytes32 pk, bytes mPrime, bytes signature) returns (bool)
"""

import gzip
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "ref")]
import slhdsa_ref as ref

PARALLAX = os.environ.get("PARALLAX", os.path.join(ROOT, ".scratch", "parallax", "dl"))
P = ref.P128S
HEAD = 2 * P.n + P.sig
ACCEPTED = "0x024ad318" + "00" * 28


def code():
    """The runtime code of their verifier, in hexadecimal."""
    built = json.load(open(os.path.join(PARALLAX, "out", "SlhDsaSha2_128sVerifier.yul", "SlhDsaSha2_128sVerifier.json")))
    return built["deployedBytecode"]["object"].removeprefix("0x")


def word(x):
    return x.to_bytes(32, "big")


def padded(b):
    return b + bytes(-len(b) % 32)


def verify(pk, digest, sig, context=b""):
    """The call verify(pk || context, digest, sig)."""
    key = pk + context
    return bytes.fromhex("024ad318") + word(0x60) + digest + word(0x80 + len(padded(key))) + word(len(key)) + padded(key) + word(len(sig)) + padded(sig)


def verify_internal(pk, m, sig):
    """The call verifyInternal(pk, m, sig), m being M'."""
    return bytes.fromhex("cc085617") + pk + word(0x60) + word(0x80 + len(padded(m))) + word(len(m)) + padded(m) + word(len(sig)) + padded(sig)


def answer_internal(data):
    """What slh_verify_internal says of the input pk || sig || M', as SLHDSA128s2I reads it."""
    return len(data) >= HEAD and ref.verify_internal(P, data[:2 * P.n], data[HEAD:], data[2 * P.n:HEAD])


def steps(pk, sig, m):
    """How many steps the chains of the seven one-time signatures run in slh_verify_internal(m, sig, pk): what the
    gas of a verification depends on."""
    count, plain = [0], ref.F

    def counted(par, seed, ad, value):
        count[0] += ad[9] == ref.WOTS_HASH
        return plain(par, seed, ad, value)

    ref.F = counted
    try:
        ref.verify_internal(P, pk, m, sig)
    finally:
        ref.F = plain
    return count[0]


def openssl():
    """Their 21 signatures by OpenSSL: (pk, digest of 32 bytes, signature, whether it is one for CONTEXT, note)."""
    data = json.load(open(os.path.join(PARALLAX, "testdata", "openssl-sha2-128s.json")))
    return [(bytes.fromhex(v["pk"][2:]), bytes.fromhex(v["digest"][2:]), bytes.fromhex(v["signature"][2:]), v["valid"], v["note"]) for v in data["vectors"]]


CONTEXT = b"parallax/account/v1"


def cases(name):
    """The cases of testdata/`name`.json.gz (acvp-sha2-128s: NIST's ACVP sample vectors, 399; sphincs-sha2-128s:
    the SPHINCS+ reference implementation's, 150): (id, pk, M', signature, whether it must be accepted)."""
    data = json.load(gzip.open(os.path.join(PARALLAX, "testdata", name + ".json.gz")))
    return [(c["id"], bytes.fromhex(c["pk"]), bytes.fromhex(c["mPrime"]), bytes.fromhex(c["signature"]), c["valid"] in (True, "True")) for c in data["cases"]]
