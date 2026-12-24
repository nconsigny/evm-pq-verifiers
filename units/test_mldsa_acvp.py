#!/usr/bin/env python3
"""Every case of NIST's ACVP file for ML-DSA signature verification (ML-DSA-sigVer-FIPS204, the pinned file that
ref/mldsa_vectors.py downloads and checks), on the exact verifiers of this repository: 60 cases a set, 180 in
all, each run and its answer compared with NIST's testPassed.

    .venv/bin/python units/test_mldsa_acvp.py

The four groups of a set (ref/mldsa_acvp.py): external and pure, a message and a context; external with a
pre-hash (HashML-DSA), a message, a context and a hash function; internal, M' given; internal, mu given. The
verifiers do not format M' and compute no pre-hash: this test does, as FIPS 204 says (Algorithms 3 and 5), and
gives M' to the verifiers that take M' (ML-DSA.Verify_internal), or mu to those that take mu. That the
formatting is the standard's is checked on the cases: with it, dilithium-py's and ref/mldsa.py's
Verify_internal accept exactly the cases that NIST says pass, for every hash function of the file.

Each case goes through four paths, and each must give NIST's answer:

  a. the verifier without junctions on the key that the reference expands (ref/mldsa_k2pk.py):
     units/MLDSA*K2Internal for M', units/MLDSA*K2Mu for mu;
  b. the verifier with junctions on the same key, with the junctions of the case (ref/mldsa_junctions.py):
     src/MLDSA*J2I for M', src/MLDSA*J2M for mu;
  c. the verifier with junctions whose key is in the code of contracts, the contracts being created by the
     program src/MLDSA*Register from the standard public key of the case, each registration run from the state
     that the one before left (tools/pq.py, `run_at`): src/MLDSA*JC2I, src/MLDSA*JC2M;
  d. the verifier of b on the key that the program src/MLDSA*Expand returns for the standard public key.

The table is, for each set and each path, the cases that are answered as NIST says, of 15 a group: the test
fails unless every entry is 15 of 15."""

import concurrent.futures
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import kernels
import mldsa
import mldsa_acvp
import mldsa_ckey
import mldsa_junctions as mj
import mldsa_k2pk
import mldsa_register
import mldsa_vectors as v
import pq
import test_mldsa_expand as te

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
PATHS = ("a. K2Internal / K2Mu, the reference's key", "b. J2I / J2M, the reference's key", "c. JC2I / JC2M, contracts of MLDSA*Register", "d. J2I / J2M, the key of MLDSA*Expand")


def one(args):
    """The 15 cases of a group of a set through the four paths: for each path, how many are answered as NIST says;
    and the hash functions of the group."""
    name, group = args
    sigb = mldsa.sizes(name)[1]
    passed, algs, state = [0, 0, 0, 0], set(), te.world(name)
    said = {True: pq.ONE, False: pq.REFUSED}
    for c in (c for c in mldsa_acvp.cases(name) if c["group"] == group):
        pk, sig, field, mu, want = c["pk"], c["sig"], c["field"], c["mu"], c["passed"]
        way = "M" if mu else "I"
        xpk = mldsa_k2pk.expand(name, pk)

        def given(key):
            if len(sig) != sigb:
                return bytes(mj.BYTES)
            return (mj.junctions(name, key, sig, b"", b"", mu=field) if mu else mj.junctions(name, key, sig, field, b"")) or bytes(mj.BYTES)

        # the references on the same M': what NIST says, for the formatting that this test makes
        if not mu:
            assert v.both(name, pk, field, sig, internal=True) == want, "%s, ACVP %d: dilithium-py and ref/mldsa.py do not answer as NIST on the M' made here" % (name, c["tc"])
            algs.add(c["alg"])
        junctions = given(xpk)
        assert mj.verify_j(name, xpk + sig + junctions + field, b"", given=mu) == want, "%s, ACVP %d: the model of the verifiers does not answer as NIST" % (name, c["tc"])
        # a: the verifier without junctions
        unit = pq.code_of("units/%sK2%s" % (name, "Mu" if mu else "Internal"))
        passed[0] += pq.run(unit, xpk + sig + field, accounts=kernels.kernels(name + "K2"))[0] == said[want]
        # b: with junctions
        program = name + "J2" + way
        passed[1] += pq.run(pq.code_of(program), xpk + sig + junctions + field, accounts=kernels.kernels(program))[0] == said[want]
        # c: the key registered on the chain, from the standard public key
        addresses, state, gas = te.register_key(name, pk, state)
        contracts = {a: held["code"] for a, held in state.items() if a != te.at_of(name)}
        held = mldsa_ckey.key_of(name, [bytes.fromhex(contracts["0x" + addresses[20 * i:20 * i + 20].hex()]) for i in range(len(addresses) // 20)])
        program = name + "JC2" + way
        passed[2] += pq.run(pq.code_of(program), addresses + sig + (junctions if held == xpk else given(held)) + field, accounts={**kernels.kernels(program), **contracts})[0] == said[want]
        # d: the key expanded on the chain
        whole = te.answer(name + "Expand", pk + bytes([mldsa_register.count(name)]), te.FORWARD)[0]
        program = name + "J2" + way
        passed[3] += whole is not None and pq.run(pq.code_of(program), whole + sig + (junctions if whole == xpk else given(whole)) + field, accounts=kernels.kernels(program))[0] == said[want]
    return name, group, passed, sorted(a for a in algs if a)


if __name__ == "__main__":
    table, algs = {}, set()
    with concurrent.futures.ProcessPoolExecutor(max_workers=12) as pool:
        for name, group, passed, used in pool.map(one, [(name, group) for name in NAMES for group in mldsa_acvp.GROUPS]):
            table[(name, group)] = passed
            algs |= set(used)
    print("NIST's ACVP cases of ML-DSA signature verification: answered as testPassed says, of 15 a group")
    print("%-9s %-46s %s" % ("", "", "   ".join("%-18s" % g for g in mldsa_acvp.GROUPS)))
    whole = True
    for name in NAMES:
        for p, path in enumerate(PATHS):
            row = [table[(name, g)][p] for g in mldsa_acvp.GROUPS]
            whole = whole and all(n == 15 for n in row)
            print("%-9s %-46s %s   %d of 60" % (name, path, "   ".join("%-18s" % ("%d of 15" % n) for n in row), sum(row)))
    print("the hash functions of the pre-hash cases: " + ", ".join(sorted(algs)))
    assert whole, "a case of NIST's file is not answered as NIST says"
    print("180 cases, each through four paths: all answered as NIST says")
