#!/usr/bin/env python3
"""The SLH-DSA programs, and SHRINCS which shares their core, in two conditions that the vectors do not reach: the
SHA-256 precompile is not there, and the caller chooses the gas. Two findings of the audit of 2026-12-23
(research/CLAIMS.md, C28) are tested here, on SLHDSA128s, SLHDSA192s, SHRINCS, SLHDSA128s2 and SLHDSA128s2I:

  1. With no precompile at address 2 (an account with no code), every call of it succeeds and computes nothing.
     The answer must then never be 1: each program requires that its last call returned the 32 bytes of a hash.
     Before that test was added, SLHDSA128s accepted a signature of zeros whose one chain value was PK.root, and
     SLHDSA192s a forgery made from one valid signature (units/data/*_forged_without_precompile.hex, found by the
     audit). SHRINCS's stateless path had the same fault, and its forgery is the same kind (the byte 255, zeros, and
     sl_root as the last chain value of the top layer; added by the audit of 2026-12-24, which found that this test
     passed on a SHRINCS without the fix). Each program is run in a copy of its bytes in which every PUSH1 2 that names the precompile names
     0x42 instead, with 0x42 an empty account, then an account that reverts.

  2. The calls that hash the message are priced by its length. When one fails for want of gas, the program must
     fail, not answer 0: otherwise a caller who chooses the gas limit has a valid signature answered 0. Before,
     SLHDSA128s answered 0 to a valid signature of a 65,536-byte message at gas limits from 37,250 to 46,075, and
     SHRINCS to a stateful one at limits from 37,525 to 46,300. A valid signature of such a message is run on
     SLHDSA128s, SLHDSA128s2, SLHDSA128s2I and SHRINCS, a stateful signature and a stateless one, at every limit from
     25,000 to 60,000 by steps of 25. (SLHDSA192s hashes the message in its own code, with no call.)

    .venv/bin/python units/test_slhdsa_env.py        (needs the package slh-dsa, as ref/slhdsa_vectors.py)
"""

import concurrent.futures
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq
import slhdsa
import slhdsa_ref as ref
import slhdsa_vectors

PROGRAMS = ["SLHDSA128s", "SLHDSA192s", "SHRINCS", "SLHDSA128s2", "SLHDSA128s2I"]
EMPTY, REVERTS = "", "5f5ffd"                       # the account at 0x42: no code; PUSH0 PUSH0 REVERT
HERE = "0x" + "00" * 19 + "aa"
AT42 = "0x" + "00" * 19 + "42"
PUSHES = {0x5f: 0, **{0x60 + i: i + 1 for i in range(32)}}


def instructions(code):
    out, i = [], 0
    while i < len(code):
        size = PUSHES.get(code[i], 0)
        out.append((i, code[i], code[i + 1:i + 1 + size]))
        i += 1 + size
    return out


def redirected(name):
    """The program's bytes with every PUSH1 2 that names the precompile changed to PUSH1 0x42: one followed by
    GAS STATICCALL, or, in the "2" programs, the one that pushes K2 (followed by PUSH1 16, K16)."""
    code = bytearray(bytes.fromhex(pq.code_of(name)))
    ins = instructions(bytes(code))
    places = []
    for k, (i, op, arg) in enumerate(ins):
        if op == 0x60 and arg == b"\x02" and k + 2 < len(ins):
            calls = [ins[k + 1][1], ins[k + 2][1]] == [0x5a, 0xfa]
            k2 = name.startswith("SLHDSA128s2") and ins[k + 1][1] == 0x60 and ins[k + 1][2] == b"\x10"
            if calls or k2:
                code[i + 1] = 0x42
                places.append(i)
    assert places, name
    return code.hex(), places


def run(code, data, at42, gas=10**8):
    accounts = {HERE: code}
    if at42 is not None:
        accounts[AT42] = at42
    return pq.run_at(HERE, data, accounts, gas=gas)[0]


def without_precompile():
    count = 0
    for name in PROGRAMS:
        code, places = redirected(name)
        valid = [v for v in pq.vectors_of(name) if v.get("valid")]
        for v in valid:
            data, _ = pq.prepared(name, v)
            assert pq.run(pq.code_of(name), data)[0] == pq.ONE, (name, v["name"])
            for at42, what in ((EMPTY, "no code"), (REVERTS, "a revert")):
                out = run(code, data, at42)
                assert out != pq.ONE, "%s answers 1 with %s at the precompile's address: %s" % (name, what, v["name"])
                count += 1
        print("%-14s %2d places of the precompile; %3d valid vectors, with no code there and with a revert: never 1"
              % (name, len(places), len(valid)))
    forged = [("SLHDSA128s", "slhdsa128s_forged_without_precompile.hex"), ("SLHDSA128s2", "slhdsa128s_forged_without_precompile.hex"),
              ("SLHDSA192s", "slhdsa192s_forged_without_precompile.hex"), ("SHRINCS", "shrincs_forged_without_precompile.hex")]
    for name, file in forged:
        data = bytes.fromhex(open(os.path.join(ROOT, "units", "data", file)).read().strip())
        assert pq.run(pq.code_of(name), data)[0] == pq.REFUSED, "not a signature with the precompile"
        code, _ = redirected(name)
        for at42 in (EMPTY, REVERTS):
            assert run(code, data, at42) != pq.ONE, "%s accepts %s without the precompile" % (name, file)
            count += 1
    print("the forgeries of the audit (%s): refused without the precompile" % ", ".join(sorted(set(f for _, f in forged))))
    return count


def long_inputs():
    """A valid signature of a 65,536-byte message for SLHDSA128s (and SLHDSA128s2, and SLHDSA128s2I with the two bytes
    of M' before the message), and for SHRINCS a stateful one and a stateless one (by the BIP's implementation)."""
    import shrincs
    import shrincs_vectors
    par, package = slhdsa_vectors.SETS["SLHDSA128s"]
    pk, sk = slhdsa_vectors.keygen(par, b"units/test_slhdsa_env.py")
    msg = hashlib.shake_256(b"a long message").digest(65536)
    sig = slhdsa.SecretKey(sk, package).sign_pure(msg)
    assert ref.verify(par, pk, msg, sig)
    spk, key = shrincs_vectors.path_key("units/test_slhdsa_env.py", shrincs.HEIGHT - 1, 0)
    ssig = shrincs_vectors.path_sign(key, msg)
    assert shrincs.verify(spk, ssig, msg)
    impl = shrincs_vectors.bip()
    sk, lpk = impl.shrincs_keygen(hashlib.shake_256(b"units/test_slhdsa_env.py").digest(48), bytes([0, 3]))
    lsig = impl.shrincs_sign(msg, b"", sk, None, None)
    assert lsig[0] == 255 and shrincs.verify(lpk, lsig, msg)
    return [("SLHDSA128s", pk + sig + msg), ("SLHDSA128s2", pk + sig + msg), ("SLHDSA128s2I", pk + sig + b"\x00\x00" + msg),
            ("SHRINCS", spk + ssig + msg), ("SHRINCS", lpk + lsig + msg)]


def gas_limits():
    for name, data in long_inputs():
        code = pq.code_of(name)
        out, need = pq.run(code, data)
        assert out == pq.ONE, name
        limits = range(25000, 60001, 25)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outs = list(pool.map(lambda gas: pq.run_at(HERE, data, {HERE: code}, gas=gas)[0], limits))
        for gas, out in zip(limits, outs):
            assert out is None, "%s answers %s to a valid signature at a gas limit of %d" % (name, out, gas)
        print("%-14s a valid %s of 65,536 bytes: no answer at the 1,401 limits from 25,000 to 60,000 (it takes %d)"
              % (name, "stateless signature" if name == "SHRINCS" and data[48] == 255 else "stateful signature" if name == "SHRINCS" else "signature", need))


if __name__ == "__main__":
    without_precompile()
    gas_limits()
    print("units/test_slhdsa_env.py: every test passes")
