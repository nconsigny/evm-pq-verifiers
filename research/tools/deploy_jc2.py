#!/usr/bin/env python3
"""Deploys and tests MLDSA44JC2 and MLDSA65JC2 on a network: their kernels, the two verifiers and the two
registration programs through the deterministic deployer (their addresses are functions of their codes), then
the registration of one standard public key a level by the registration program itself, then the standard
vectors of that key through the verifiers.

    deploy_jc2.py NETWORK plan        what is there and what is not (reads only)
    deploy_jc2.py NETWORK deploy      creates what is not there
    deploy_jc2.py NETWORK register    registers the test key of each level
    deploy_jc2.py NETWORK test        eth_call of every standard vector of that key, and of a few other inputs
    deploy_jc2.py NETWORK send        one verification of each level as a transaction: its receipt

A third argument names the levels (44,65 if none): deploy_jc2.py hegota deploy 87

NETWORK is `sepolia` (RPC in SEPOLIA_RPC_URL) or `hegota`. The key that signs is PRIVATE_KEY of the environment;
it is never written. What is done is appended to research/deployments/NETWORK.json.
"""

import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import kernels
import mldsa_ckey
import mldsa_junctions
import mldsa_k2pk
import mldsa_register

NETWORKS = {
    "sepolia": {"rpc": os.environ.get("SEPOLIA_RPC_URL"), "fees": ["--gas-price", "3000", "--priority-gas-price", "1500"]},
    "hegota": {"rpc": "https://rpc.hegota-devnet-0.ethpandaops.io/", "fees": ["--gas-price", "2gwei", "--priority-gas-price", "1gwei"]},
}
DEPLOYER = "0x" + kernels.DEPLOYER.hex()
LEVELS = ["MLDSA" + n for n in (sys.argv[3].split(",") if len(sys.argv) > 3 else ["44", "65"])]      # deploy_jc2.py NETWORK ACTION [44,65,87]
PROGRAMS = ["MLDSAForward2"] + [kernels.KERNELS[level + "JC2"]["MATRIX"] for level in LEVELS] + [level + "JC2" for level in LEVELS] + [level + "Register" for level in LEVELS]
ONE = "0x" + "00" * 31 + "01"
REFUSED = "revert 0x" + "00" * 32          # as tools/pq.py: the call reverts, with the word 0


def said(reply):
    """What a node's reply to an eth_call says, as tools/pq.py's `run` says it: the output, "revert 0x.." for a call
    that reverts with data (the data is in the error), or None."""
    if reply.get("result") is not None:
        return reply["result"]
    data = (reply.get("error") or {}).get("data")
    return "revert " + data if isinstance(data, str) and len(data) > 2 else None


def sh(args, check=True, quiet=False):
    out = subprocess.run(args, capture_output=True, text=True)
    if check and out.returncode != 0:
        raise SystemExit("failed: %s\n%s" % (" ".join(a if len(a) < 80 else a[:40] + "..." for a in args[:6]), (out.stdout + out.stderr)[-1500:]))
    return out.stdout.strip() if out.returncode == 0 else None


class Net:
    def __init__(self, name):
        self.name, self.rpc, self.fees = name, NETWORKS[name]["rpc"], NETWORKS[name]["fees"]
        assert self.rpc, "no RPC for " + name
        self.key = os.environ.get("PRIVATE_KEY")
        self.sender = sh(["cast", "wallet", "address", "--private-key", self.key]) if self.key else None
        self.path = os.path.join(ROOT, "research", "deployments", name + ".json")
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.log = json.load(open(self.path)) if os.path.exists(self.path) else {"network": name, "chain": int(self.cast("chain-id")), "done": []}

    def cast(self, *args, check=True):
        return sh(["cast", *args, "--rpc-url", self.rpc], check=check)

    def code(self, address, want=None):
        """The code at an address; asked again while it is not `want` (a node that is a block behind)."""
        for attempt in range(12 if want is not None else 1):
            got = self.cast("code", address)
            if want is None or got == want:
                return got
            time.sleep(3)
        return got

    def record(self, entry):
        self.log["done"].append(entry)
        json.dump(self.log, open(self.path, "w"), indent=1)
        print("   ", json.dumps(entry)[:300])

    def call(self, to, data):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as body:            # too long for a command line
            json.dump({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": to, "data": data}, "latest"]}, body)
            body.flush()
            return said(json.loads(sh(["curl", "-s", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@" + body.name, self.rpc])))

    def send(self, to, data, what, margin=1.03, more=60000):
        estimate = int(self.cast("estimate", "--from", self.sender, to, data))
        limit = int(estimate * margin) + more
        out = sh(["cast", "send", to, data, "--rpc-url", self.rpc, "--private-key", self.key, "--gas-limit", str(limit), *self.fees, "--json", "--timeout", "600"])
        receipt = json.loads(out)
        entry = {"what": what, "to": to, "tx": receipt["transactionHash"], "status": receipt["status"], "gasUsed": int(receipt["gasUsed"], 16),
                 "estimate": estimate, "limit": limit, "block": int(receipt["blockNumber"], 16), "calldataBytes": (len(data) - 2) // 2}
        self.record(entry)
        assert receipt["status"] in ("0x1", "1"), what + ": the transaction failed"
        return entry


def runtime(name):
    return kernels.code(name)


def address(name):
    return "0x" + kernels.address(name).hex()


def test_key(level):
    """The standard public key of vectors/LEVEL.json that most vectors use, and those vectors."""
    vectors = json.load(open(os.path.join(ROOT, "vectors", level + ".json")))
    by = {}
    for v in vectors:
        if len(v.get("pk", "")) == 2 * mldsa_ckey.mldsa.sizes(level)[0] and "sig" in v:
            by.setdefault(v["pk"], []).append(v)
    pk = max(by, key=lambda k: len(by[k]))
    return bytes.fromhex(pk), by[pk]


def key_addresses(level, pk):
    register = kernels.address(level + "Register")
    return [a for a in mldsa_register.addresses(level, register, pk)]


def plan(net):
    for name in PROGRAMS:
        there = net.code(address(name))
        print("%-16s %s  %6d bytes  %s" % (name, address(name), len(runtime(name)), "there" if there == "0x" + runtime(name).hex() else "NOT there" if there == "0x" else "OTHER CODE"))
    for level in LEVELS:
        pk, vectors = test_key(level)
        codes = mldsa_ckey.codes(level, mldsa_k2pk.expand(level, pk))
        for i, (a, c) in enumerate(zip(key_addresses(level, pk), codes)):
            there = net.code("0x" + a.hex())
            print("%s key chunk %d  0x%s  %6d bytes  %s; %d vectors use this key" % (level, i, a.hex(), len(c), "there" if there == "0x" + c.hex() else "NOT there" if there == "0x" else "OTHER CODE", len(vectors)))


def deploy(net):
    for name in PROGRAMS:
        want = "0x" + runtime(name).hex()
        if net.code(address(name)) == want:
            print(name, "is there")
            continue
        data = "0x" + (kernels.SALT + kernels.creation(runtime(name))).hex()
        net.send(DEPLOYER, data, "create " + name + " at " + address(name))
        assert net.code(address(name), want) == want, name + ": the code is not there"
        print(name, "created, code checked")


def register(net):
    for level in LEVELS:
        pk, _ = test_key(level)
        program = address(level + "Register")
        codes = mldsa_ckey.codes(level, mldsa_k2pk.expand(level, pk))
        for i, (a, c) in enumerate(zip(key_addresses(level, pk), codes)):
            want, at = "0x" + c.hex(), "0x" + a.hex()
            data = "0x" + (pk + bytes([i])).hex()
            said = net.call(program, data)
            assert said == at, "%s chunk %d: the program would return %s, the rule says %s" % (level, i, said, at)
            if net.code(at) == want:
                print(level, "chunk", i, "is there")
                continue
            net.send(program, data, "register %s chunk %d at %s" % (level, i, at), margin=1.02, more=120000)
            assert net.code(at, want) == want, "%s chunk %d: the code is not the chunk" % (level, i)
            assert net.call(program, data) == at, "a second registration does not return the address"
            print(level, "chunk", i, "registered by the program, code checked, and found again by a second call")


def inputs(level):
    """The inputs of the test: every standard vector of the test key with its junctions, and a few of other kinds."""
    pk, vectors = test_key(level)
    xpk = mldsa_k2pk.expand(level, pk)
    addresses = b"".join(key_addresses(level, pk))
    out = []
    first = next(v for v in vectors if v["valid"])
    fallback = mldsa_junctions.junctions(level, xpk, bytes.fromhex(first["sig"]), bytes.fromhex(first["msg"]))
    for v in vectors:
        sig, msg = bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])
        if len(sig) != mldsa_ckey.mldsa.sizes(level)[1]:
            continue
        # the junctions as the standard's hash would have them for this signature; where it has none (hints that
        # are refused before any hash), those of a signature that holds: the verifier must refuse whatever they are
        given = mldsa_junctions.junctions(level, xpk, sig, msg) or fallback
        out.append((v["name"], addresses + sig + given + msg, v["valid"]))
    name, data, valid = next(x for x in out if x[2] and len(x[1]) == len(addresses) + mldsa_ckey.mldsa.sizes(level)[1] + 600 + 32)
    at = len(addresses) + mldsa_ckey.mldsa.sizes(level)[1]
    for bit, where in ((0, "first"), (8 * 17 * 3 * 8 // 8 + 5, "in the capacity"), (4799, "last")):
        changed = bytearray(data)
        changed[at + bit // 8] ^= 1 << (bit % 8)
        out.append(("a valid signature, one bit of its junctions changed (%s)" % where, bytes(changed), False))
    out.append(("a valid signature, the address of an account without code as its key", bytes([0x11]) * 20 + data[20:], False))
    out.append(("a valid signature, cut by one byte", data[:-1], False))
    out.append(("an empty input", b"", False))
    return out, (name, data)


def test(net):
    for level in LEVELS:
        verifier = address(level + "JC2")
        cases, _ = inputs(level)
        right, wrong = 0, []
        for name, data, valid in cases:
            got = net.call(verifier, "0x" + data.hex())
            if got == (ONE if valid else REFUSED):
                right += 1
            else:
                wrong.append((name, got))
        net.record({"what": "eth_call of %s at %s" % (level + "JC2", verifier), "inputs": len(cases), "valid": sum(1 for c in cases if c[2]), "right": right, "wrong": wrong})
        assert not wrong, wrong


def send(net):
    for level in LEVELS:
        verifier = address(level + "JC2")
        _, (name, data) = inputs(level)
        assert net.call(verifier, "0x" + data.hex()) == ONE
        z = data.count(0)
        entry = net.send(verifier, "0x" + data.hex(), "verification by %s of the vector '%s'" % (level + "JC2", name), margin=1.05, more=30000)
        entry["rule"] = "15000 + 16 x %d + 4 x %d + execution" % (len(data) - z, z)


if __name__ == "__main__":
    network, action = sys.argv[1], sys.argv[2]
    {"plan": plan, "deploy": deploy, "register": register, "test": test, "send": send}[action](Net(network))
