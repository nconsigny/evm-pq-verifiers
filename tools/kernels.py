#!/usr/bin/env python3
"""The kernels of the verifiers that have some: where each is, and what names it.

    python3 tools/kernels.py            prints the address and the creation code's hash of each kernel
    python3 tools/kernels.py --check    fails if a verifier's source names a kernel by another address

A kernel is a program of src/ that a verifier calls. Its address is the one at which the deterministic deployer
0x4e59b44847b379578588920cA78FbF26c0B4956C creates it by CREATE2 with the salt 0: the last 20 bytes of

    keccak256(0xff || deployer || salt || keccak256(creation code))

the creation code being 10 bytes that return the runtime code, Name.hex, which follows them (`creation`).
So the address is a function of the kernel's code. To deploy a kernel, send the deployer a transaction whose
data is the salt (32 zero bytes) followed by the creation code. A verifier names its kernels by constants of
its source, FORWARD and MATRIX: build a kernel, then set the constant, then build the verifier.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layout
sys.path.insert(0, os.path.join(ROOT, "ref"))
import keccak

DEPLOYER = bytes.fromhex("4e59b44847b379578588920cA78FbF26c0B4956C")
SALT = bytes(32)
KERNELS = {             # for each verifier, the constant of its source that names each of its kernels
    "MLDSA44K": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA44Matrix"},
    "MLDSA65K": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA65Matrix"},
    "MLDSA87K": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA87Matrix"},
    "MLDSA44H": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA44Matrix"},
    "MLDSA65H": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA65Matrix"},
    "MLDSA87H": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA87Matrix"},
    "MLDSA44KC": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA44Matrix"},
    "MLDSA65KC": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA65Matrix"},
    "MLDSA87KC": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA87Matrix"},
    "MLDSA44HC": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA44Matrix"},
    "MLDSA65HC": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA65Matrix"},
    "MLDSA87HC": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA87Matrix"},
    "MLDSA44KP": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA44Matrix"},
    "MLDSA65KP": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA65Matrix"},
    "MLDSA87KP": {"FORWARD": "MLDSAForward", "MATRIX": "MLDSA87Matrix"},
    "MLDSA44K2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65K2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87K2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44H2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65H2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87H2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44KC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65KC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87KC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44HC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65HC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87HC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44J2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65J2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87J2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44JC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65JC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87JC2": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44J2I": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65J2I": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87J2I": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44J2M": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65J2M": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87J2M": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44JC2I": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65JC2I": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87JC2I": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    "MLDSA44JC2M": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA44Matrix3"},
    "MLDSA65JC2M": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA65Matrix2"},
    "MLDSA87JC2M": {"FORWARD": "MLDSAForward2", "MATRIX": "MLDSA87Matrix3"},
    # the programs that expand a standard key, and register it (ref/mldsa_register.py): the transform of t1
    "MLDSA44Expand": {"FORWARD": "MLDSAForward2"},
    "MLDSA65Expand": {"FORWARD": "MLDSAForward2"},
    "MLDSA87Expand": {"FORWARD": "MLDSAForward2"},
    "MLDSA44Register": {"FORWARD": "MLDSAForward2"},
    "MLDSA65Register": {"FORWARD": "MLDSAForward2"},
    "MLDSA87Register": {"FORWARD": "MLDSAForward2"},
}


def keccak256(data):
    return keccak.sponge(136, 0x01, data, 32)


def code(name):
    return bytes.fromhex(open(os.path.join(ROOT, layout.geas(name) + ".hex")).read().strip())


def creation(runtime):
    """The creation code of a contract whose code is `runtime`: it copies the bytes that follow its own 10 and
    returns them."""
    return bytes.fromhex("61%04x80600a5f395ff3" % len(runtime)) + runtime


def address(name):
    """Where the kernel src/`name`.hex is."""
    return keccak256(b"\xff" + DEPLOYER + SALT + keccak256(creation(code(name))))[12:]


def kernels(verifier):
    """The kernels of a verifier, by address (hexadecimal, with 0x): their runtime codes, in hexadecimal."""
    return {"0x" + address(name).hex(): code(name).hex() for name in KERNELS.get(verifier, {}).values()}


def named(verifier, constant):
    source = open(os.path.join(ROOT, layout.geas(verifier) + ".eas")).read()
    found = re.search(r"^#define %s = (0x[0-9a-fA-F]{40})\b" % constant, source, re.M)
    return found and found.group(1).lower()


def main(argv):
    if argv == ["--check"]:
        wrong = [verifier + "." + constant for verifier, names in KERNELS.items() for constant, kernel in names.items()
                 if os.path.exists(os.path.join(ROOT, layout.geas(verifier) + ".eas")) and named(verifier, constant) != "0x" + address(kernel).hex()]
        if wrong:
            sys.exit("not the address of its kernel: " + ", ".join(wrong))
        return
    for name in sorted({kernel for names in KERNELS.values() for kernel in names.values()}):
        print("%-16s 0x%s  %6d bytes  creation code hash 0x%s" % (name, address(name).hex(), len(code(name)), keccak256(creation(code(name))).hex()))


if __name__ == "__main__":
    main(sys.argv[1:])
