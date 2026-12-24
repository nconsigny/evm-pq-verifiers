"""SLHDSA128s2 and SLHDSA128s2I: what is tested of them besides their vectors, NIST's ACVP file
(units/test_slhdsa_acvp.py) and the fuzz (units/fuzz_slhdsa2.py).

1. The ladders. Each of the 34 ladders that a computed jump enters has a JUMPDEST at FIRST_RUNG + 16 d after its
   PC for every digit d, 0 to 15, and the step d there writes the position d.
2. ParallaxProtocol/slh-dsa-sha2-128s-evm's test data (ref/slhdsa_parallax.py), a second source of cases: NIST's
   ACVP sample vectors of several releases (399 cases: internal, pure with contexts, pre-hash, signatures of
   7,855 to 7,857 bytes), the SPHINCS+ reference implementation's (150), OpenSSL's (21, signed with a context).
   Each is run on SLHDSA128s2I as pk || signature || M', and when M' starts with 0 || 0 and the signature has
   its length, on SLHDSA128s2 and on SLHDSA128s as pk || signature || message. The answer must be the file's,
   and ref/slhdsa_ref.py's. Parallax's own runtime is run on the same cases (verifyInternal).
3. Gas limits. A valid input and an invalid one, each at limits below what it takes: the run must fail. No
   limit gives an answer, so none gives a wrong one: a call of the precompile that fails for want of gas leaves
   too little for the program to end.
4. No precompile. The program assembled with another address than 2 for SHA-256, where there is no code (every
   call succeeds and returns nothing), or code that reverts, or that returns 31 bytes, or none: the answer is 0
   on valid inputs and on inputs made so that what the hashes do not write is what is compared (every 16 bytes
   of the signature are PK.root). On this `evm` the precompile itself cannot be taken away.

    python3 units/test_slhdsa2.py [limits for each input, default 150]
"""

import concurrent.futures
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import slhdsa_parallax as parallax
import slhdsa_ref as ref

P = ref.P128S
HEAD = 2 * P.n + P.sig
POOL = concurrent.futures.ThreadPoolExecutor(max_workers=8)


def said(out, expected, what):
    assert out == (pq.ONE if expected else pq.REFUSED), "%s: %s, expected %d" % (what, out, expected)


def ladders(name):
    code = bytes.fromhex(pq.code_of(name))
    found, at = 0, 0
    while True:
        at = code.find(bytes.fromhex("580156"), at)         # PC ADD JUMP
        if at < 0:
            break
        for d in range(16):
            rung = at + 3 + 16 * d
            assert code[rung] == 0x5b, "%s: no JUMPDEST at the rung %d of the ladder at %d" % (name, d, at)
            if 2 <= d <= 14:
                assert code[rung + 1:rung + 5] == bytes([0x60, d, 0x60, 0x56]), "%s: the rung %d of the ladder at %d writes another position" % (name, d, at)
        assert code[at + 4:at + 9] == bytes.fromhex("5f61005653") and code[at + 20:at + 24] == bytes.fromhex("61005653"), "steps 0 and 1 of the ladder at %d" % at
        found, at = found + 1, at + 3
    assert found == 34, "%s: %d ladders" % (name, found)
    return found


def second_source():
    new, internal, old, theirs = (pq.code_of(n) for n in ("SLHDSA128s2", "SLHDSA128s2I", "SLHDSA128s")), None, None, None
    new, internal, old = new
    theirs = parallax.code()
    sets = {"acvp-sha2-128s": parallax.cases("acvp-sha2-128s"), "sphincs-sha2-128s": parallax.cases("sphincs-sha2-128s"),
            "openssl-sha2-128s": [(note, pk, bytes([0, len(parallax.CONTEXT)]) + parallax.CONTEXT + digest, sig, valid) for pk, digest, sig, valid, note in parallax.openssl()]
                               + [(note + ", no context", pk, b"\x00\x00" + digest, sig, None) for pk, digest, sig, valid, note in parallax.openssl()]}
    for name, cases in sets.items():
        def one(case):
            what, pk, m, sig, valid = case
            data = pk + sig + m
            expected = parallax.answer_internal(data)
            assert valid is None or expected == valid, "%s: ref/slhdsa_ref.py and the file differ" % what
            assert len(sig) == P.sig or not expected
            said(pq.run(internal, data)[0], expected, "SLHDSA128s2I, " + what)
            direct = 0
            if m[:2] == b"\x00\x00" and len(sig) == P.sig:
                said(pq.run(new, pk + sig + m[2:])[0], expected, "SLHDSA128s2, " + what)
                said(pq.run(old, pk + sig + m[2:])[0], expected, "SLHDSA128s, " + what)
                direct = 1
            out = pq.run(theirs, parallax.verify_internal(pk, m, sig))[0]
            return expected, direct, out == (pq.ONE if expected else pq.REFUSED)
        results = list(POOL.map(one, cases))
        print("%s: %d cases, %d valid, every answer of SLHDSA128s2I the file's and the reference's; %d also on SLHDSA128s2 and SLHDSA128s; Parallax's runtime differs on %d" % (
            name, len(results), sum(r[0] for r in results), sum(r[1] for r in results), sum(not r[2] for r in results)))


def inputs():
    vectors = json.load(open(os.path.join(ROOT, "vectors", "SLHDSA128s.json")))
    valid = next(v for v in vectors if v["valid"] and "32 bytes" in v["name"])
    invalid = next(v for v in vectors if "PK.root, last bit" in v["name"])
    return [bytes.fromhex(v["pk"] + v["sig"] + v["msg"]) for v in (valid, invalid)]


def limits(count):
    rng = random.Random("limits")
    for name in ("SLHDSA128s2", "SLHDSA128s2I"):
        code = pq.code_of(name)
        for data in inputs():
            data = data if name.endswith("2") else data[:HEAD] + b"\x00\x00" + data[HEAD:]         # M' for the one that is given it
            out, full = pq.run(code, data)
            assert out in (pq.ONE, pq.REFUSED)
            tried = sorted(set(list(range(full - 60, full)) + [rng.randrange(full) for _ in range(count)] + [1, 20, 100, 400, 1000]))
            answers = list(POOL.map(lambda limit: pq.run(code, data, gas=limit)[0], tried))
            assert all(a is None for a in answers), "%s gives an answer with less gas than it takes: %s" % (name, [(l, a) for l, a in zip(tried, answers) if a is not None][:5])
            assert pq.run(code, data, gas=full)[0] == out
            print("%s: an input answered %s with %d gas fails at each of %d limits below it" % (name, out[-1], full, len(tried)))


def elsewhere(name, address):
    """The code of src/`name`.eas with SHA256 = `address`."""
    with tempfile.TemporaryDirectory() as copy:
        shutil.copytree(os.path.join(ROOT, "src", "lib"), os.path.join(copy, "lib"))
        core = os.path.join(copy, "lib", "SLHDSA2Core.eas")
        text, changed = re.subn(r"^#define SHA256 = 2 ", "#define SHA256 = %d " % address, open(core).read(), flags=re.M)
        assert changed == 1
        open(core, "w").write(text)
        shutil.copy(os.path.join(ROOT, "src", name + ".eas"), copy)
        run = subprocess.run([pq.GEAS, "-a", name + ".eas"], capture_output=True, text=True, cwd=copy)
        assert run.returncode == 0 and not run.stderr, run.stderr
        return run.stdout.strip()


def no_precompile():
    address = 0xc8
    callees = {"no code": None, "code that reverts": "5f5ffd", "code that returns 31 bytes": "601f5ff3", "code that returns nothing": "5f5ff3"}
    valid, invalid = inputs()
    root = valid[P.n:2 * P.n]
    made = valid[:2 * P.n] + root * (P.sig // P.n) + valid[HEAD:]       # every hash value of the signature is PK.root
    zeros = bytes(HEAD + 32)
    for name in ("SLHDSA128s2", "SLHDSA128s2I"):
        code = elsewhere(name, address)
        assert len(code) == len(pq.code_of(name))
        for what, callee in callees.items():
            accounts = {"0x%040x" % address: callee} if callee is not None else {"0x%040x" % (address + 1): "00"}
            for data in (valid, invalid, made, zeros):
                out, gas = pq.run(code, data, accounts=accounts)
                assert out == pq.REFUSED, "%s with %s at the address of SHA-256: %s" % (name, what, out)
        print("%s: with no SHA-256 at the address it calls (%s), 4 inputs refused each" % (name, ", ".join(callees)))


def main(argv):
    for name in ("SLHDSA128s2", "SLHDSA128s2I"):
        print("%s: %d ladders, a JUMPDEST at each of their 16 entries" % (name, ladders(name)))
    second_source()
    limits(int(argv[0]) if argv else 150)
    no_precompile()


if __name__ == "__main__":
    main(sys.argv[1:])
