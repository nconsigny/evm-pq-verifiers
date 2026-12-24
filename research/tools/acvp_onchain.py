#!/usr/bin/env python3
"""NIST's ACVP cases of ML-DSA signature verification, on a network, through programs that are deployed there.

    acvp_onchain.py NETWORK deploy LEVELS     creates MLDSA*Expand, MLDSA*J2I and MLDSA*J2M (the kernels must be there)
    acvp_onchain.py NETWORK run LEVELS        the 60 cases of each level, by eth_call, nothing sent

For each case: the standard public key is given to MLDSA*Expand, which returns the expanded key (compared with
the reference's); that key, the signature, the junctions and the case's M' (or mu) are given to MLDSA*J2I (or
MLDSA*J2M); the answer is compared with NIST's testPassed. M' is formatted here as FIPS 204 says
(ref/mldsa_acvp.py): the programs do not format it and compute no pre-hash. LEVELS is e.g. 44,65,87.
"""

import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import deploy_jc2 as d
import kernels
import mldsa_acvp
import mldsa_junctions as mj
import mldsa_k2pk
import mldsa_register

ONE, REFUSED = d.ONE, d.REFUSED
SENDER = "0x00000000000000000000000000000000000000aa"


def programs(levels):
    return [level + kind for level in levels for kind in ("Expand", "J2I", "J2M")]


def rpc(url, method, params):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, f)
        path = f.name
    try:
        for attempt in range(6):
            out = subprocess.run(["curl", "-s", "-m", "120", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@" + path, url],
                                 capture_output=True, text=True).stdout
            try:
                answer = json.loads(out)
            except Exception:
                continue
            if "result" in answer or "error" in answer:
                return answer
        return {"error": "no answer"}
    finally:
        os.unlink(path)


def call(url, to, data):
    answer = rpc(url, "eth_call", [{"from": SENDER, "to": to, "data": "0x" + data.hex(), "gas": hex(60_000_000)}, "latest"])
    return (d.said(answer) if isinstance(answer.get("error") or {}, dict) else None), answer.get("error")


def deploy(net, levels):
    for name in ["MLDSAForward2"] + [kernels.KERNELS[level + "J2I"]["MATRIX"] for level in levels]:
        assert net.code(d.address(name)) == "0x" + d.runtime(name).hex(), name + " is not there: deploy the JC2 set first"
    for name in programs(levels):
        want = "0x" + d.runtime(name).hex()
        if net.code(d.address(name)) == want:
            print(name, "is there")
            continue
        data = "0x" + (kernels.SALT + kernels.creation(d.runtime(name))).hex()
        net.send(d.DEPLOYER, data, "create " + name + " at " + d.address(name))
        assert net.code(d.address(name), want) == want, name + ": the code is not there"
        print(name, "created, code checked")


def one(args):
    url, level, c = args
    sigb = mj.mldsa.sizes(level)[1]
    pk, sig, field, mu, want = c["pk"], c["sig"], c["field"], c["mu"], c["passed"]
    whole, error = call(url, d.address(level + "Expand"), pk + bytes([mldsa_register.count(level)]))
    if whole is None:
        return c, "expansion: %s" % (error,), False
    whole = bytes.fromhex(whole[2:])
    same = whole == mldsa_k2pk.expand(level, pk)
    if len(sig) != sigb:
        junctions = bytes(mj.BYTES)
    else:
        junctions = (mj.junctions(level, whole, sig, b"", b"", mu=field) if mu else mj.junctions(level, whole, sig, field, b"")) or bytes(mj.BYTES)
    said, error = call(url, d.address(level + "J2" + ("M" if mu else "I")), whole + sig + junctions + field)
    return c, said if said is not None else "verification: %s" % (error,), same


def run(net, levels):
    for level in levels:
        for name in (level + "Expand", level + "J2I", level + "J2M"):
            assert net.code(d.address(name)) == "0x" + d.runtime(name).hex(), name + " is not there"
        cases = mldsa_acvp.cases(level)
        table, wrong, keys = {}, [], 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for c, said, same in pool.map(one, [(net.rpc, level, c) for c in cases]):
                keys += same
                ok = said == (ONE if c["passed"] else REFUSED)
                got = table.setdefault(c["group"], [0, 0, 0])
                got[0] += ok
                got[1] += 1
                got[2] += c["passed"]
                if not ok:
                    wrong.append((c["tc"], c["group"], str(said)[:120]))
        entry = {"what": "ACVP sigVer cases of %s by eth_call: %sExpand at %s, %sJ2I at %s, %sJ2M at %s" % (
                     level, level, d.address(level + "Expand"), level, d.address(level + "J2I"), level, d.address(level + "J2M")),
                 "cases": len(cases), "expandedKeysEqualToReference": keys,
                 "byGroup": {g: "%d of %d as NIST says (%d that hold)" % (a, b, h) for g, (a, b, h) in table.items()}, "wrong": wrong}
        net.record(entry)
        assert not wrong and keys == len(cases), (wrong, keys)


if __name__ == "__main__":
    network, action = sys.argv[1], sys.argv[2]
    levels = ["MLDSA" + n for n in sys.argv[3].split(",")]
    {"deploy": deploy, "run": run}[action](d.Net(network), levels)
