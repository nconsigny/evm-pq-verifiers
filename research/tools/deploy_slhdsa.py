#!/usr/bin/env python3
"""Deploys and tests SLHDSA128s, or SHRINCS, on a network, through the deterministic deployer (the address is a
function of the code, the same on every network that has that deployer), as research/tools/deploy_jc2.py does for
ML-DSA. A third argument names the program: SLHDSA128s (if none) or SHRINCS.

    deploy_slhdsa.py NETWORK plan        what is there (reads only)
    deploy_slhdsa.py NETWORK deploy      creates it if it is not there, and checks the code
    deploy_slhdsa.py NETWORK test        eth_call of the vectors of vectors/PROGRAM.json; and a valid signature
                                         of a 65,536-byte message, given by a contract (a state override) that calls
                                         with 37,250, 46,075 and 2,000,000 gas, where the code of commit 9e48b4e
                                         answered 0 to the first two: on the new address and on the old one
    deploy_slhdsa.py NETWORK send        one verification as a transaction: its receipt

NETWORK is `sepolia` (RPC in SEPOLIA_RPC_URL) or `hegota`. The key that signs is PRIVATE_KEY of the environment;
it is never written. What is done is appended to research/deployments/NETWORK.json.
"""

import hashlib
import json
import os
import sys

NAME = sys.argv[3] if len(sys.argv) > 3 else "SLHDSA128s"
del sys.argv[3:]                    # deploy_jc2, imported below, reads a third argument of its own
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import kernels
import pq
from deploy_jc2 import DEPLOYER, ONE, REFUSED, Net, said, sh

OLD = {"SLHDSA128s": {"sepolia": "0xffca9ce037938dc3081285ac5ec83120f2bdd823", "hegota": "0x6594157f1d690cbebaa93dd13579feb14e81f5c9"},
       "SHRINCS": {"sepolia": "0xc9bcda853252232da2f52669665d1625274264e5"}}[NAME]


def runtime():
    return bytes.fromhex(pq.code_of(NAME))


def address():
    creation = kernels.creation(runtime())
    return "0x" + kernels.keccak256(b"\xff" + kernels.DEPLOYER + kernels.SALT + kernels.keccak256(creation))[12:].hex()


def plan(net):
    there = net.code(address())
    print(NAME, address(), "there, its code" if there == "0x" + runtime().hex() else "not there" if there == "0x" else "OTHER CODE")
    print("sender", net.sender, "balance", net.cast("balance", net.sender, "--ether") if net.sender else "-")


def deploy(net):
    want = "0x" + runtime().hex()
    if net.code(address()) == want:
        print(NAME, "is there")
        return
    data = "0x" + (kernels.SALT + kernels.creation(runtime())).hex()
    net.send(DEPLOYER, data, "create %s at %s (fixes of 2026-12-23, commit 4f7460c)" % (NAME, address()))
    assert net.code(address(), want) == want, "the code is not there"
    print(NAME, "created at", address(), "code checked")


def long_signature():
    """The valid signature of a 65,536-byte message of units/test_slhdsa_env.py, for NAME."""
    sys.path.insert(0, os.path.join(ROOT, "units"))
    import test_slhdsa_env
    return test_slhdsa_env.long_inputs()[NAME]


CALLER = "0x" + "00" * 18 + "ca11"


def caller_code(target, gas):
    """A contract that calls `target` with its own input and `gas` gas, and returns the word it got and whether the
    call succeeded: CALLDATACOPY, CALL, MSTORE the flag at 0x20, RETURN 64 bytes. Given by a state override."""
    return ("365f5f37" + "60205f365f5f73" + target[2:] + "62" + gas.to_bytes(3, "big").hex() + "f1" + "602052" + "60405ff3")


def call(net, to, data, gas=None, override=None):
    """eth_call through a body file: the input is too long for a command line."""
    params = [{"to": to, "data": "0x" + data.hex(), **({"gas": hex(gas)} if gas else {})}, "latest"]
    if override:
        params.append(override)
    body = {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": params}
    path = os.path.join(ROOT, "research", "tools", "rpc_body.json")         # in .gitignore
    json.dump(body, open(path, "w"))
    out = sh(["curl", "-s", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@" + path, net.rpc])
    os.remove(path)
    reply = json.loads(out)
    return said(reply), reply.get("error", {}).get("message")


def test(net):
    at = address()
    assert net.code(at) == "0x" + runtime().hex(), "not deployed"
    vectors = pq.vectors_of(NAME)
    wrong = []
    for v in vectors:
        data, _ = pq.prepared(NAME, v)
        for attempt in range(3):                       # hegota's RPC rotates backends; one may lag
            got, error = call(net, at, data)
            if got in (ONE, REFUSED):
                break
        if got != (ONE if v["valid"] else REFUSED):
            wrong.append((v["name"], got, error))
    entry = {"what": "eth_call of the %d vectors of vectors/%s.json at %s" % (len(vectors), NAME, at), "wrong": len(wrong)}
    # a contract that calls the verifier with a gas it chooses: the code of commit 9e48b4e answered 0 there
    data = long_signature()
    for name, to in (("new", at), ("old", OLD.get(net.name))):
        if to is None:
            continue
        for gas in (37250, 46075, 2_000_000):
            for attempt in range(4):                   # a backend that ignores the override returns 0x
                got, error = call(net, CALLER, data, 10_000_000, {CALLER: {"code": "0x" + caller_code(to, gas)}})
                if got and len(got) == 130:
                    break
            word, flag = (got[2:66], got[66:]) if got and len(got) == 130 else (None, None)
            entry["%s called with %d gas" % (name, gas)] = ("failed" if flag and int(flag, 16) == 0 else "answered " + str(int(word, 16))) if flag else "no reply: %s %s" % (got, error)
    net.record(entry)
    for line in wrong[:10]:
        print("   wrong:", line)
    assert not wrong


def send(net):
    v = next(v for v in pq.vectors_of(NAME) if v["valid"])
    data, _ = pq.prepared(NAME, v)
    net.send(address(), "0x" + data.hex(), "verify %s at %s: %s" % (NAME, address(), v["name"]), margin=1.05, more=20000)


if __name__ == "__main__":
    net = Net(sys.argv[1])
    {"plan": plan, "deploy": deploy, "test": test, "send": send}[sys.argv[2]](net)
