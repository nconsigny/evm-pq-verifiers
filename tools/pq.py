#!/usr/bin/env python3
"""The verifiers of this repository: their codes, their runs, their vectors.

    python3 tools/pq.py build [Name ...]     assembles Name.eas into Name.hex (every program, if none is named)
    python3 tools/pq.py check                fails if a code is not what geas assembles from its source
    python3 tools/pq.py run Name HEX|@file   runs Name.hex on an input: prints what it returns and the gas
    python3 tools/pq.py test [Name ...]      runs each program on its vectors, vectors/Name.json, and prints its gas

A program is a file src/SCHEME/geas/Name.eas (tools/layout.py; the files of a lib/ are included by programs and emit
nothing alone). Its vectors are a JSON list of {"name", "pk", "sig", "msg", "valid"}, in hexadecimal: the input is
pk || sig || msg, and the program must return the word 1 if `valid` and revert with the word 0 if not. A vector may
give "input" in place of the three,
or, in place of "pk", "key": the index in the list of a vector that has the same "pk" (the keys of some schemes are long).
A vector of a program that takes a hint has it as "hint": the input is then pk || sig || hint || msg.
An entry {"vectors": "Other"} of a list stands for the vectors of vectors/Other.json, run on this program. And a
program that reads its key in the code of contracts (tools/keyblob.py) has, in the place of "pk" in its input,
the addresses of those contracts, which are put there for the run with the kernels: the contracts of the chunks
of the vector's "pk", or those whose codes are its "codes".

The verifiers on the kernels MLDSAForward2 and MLDSA*Matrix2 (their names end with 2) take another expanded key
than those on the ported kernels (ref/mldsa_k2pk.py, ref/mldsa_kpk.py). A vector's key is in the layout of the
family of the file where it is written; when a program of the first family runs a vector of a file of the
other, the key is made its own first (ref/mldsa_rekey.py: the same matrix, t1 and tr), and so is each of the
vector's "codes" that is as long as a chunk and one byte; the answer must be the same. A vector can take its key
in another file: "keyfile", with "key" the index there. And it can change bytes of its key, once the key is in
the program's layout: "patch", a list of {"at": offset, "bytes": hexadecimal}.

A registration program (src/mldsa/*/geas/MLDSA*Register.eas, ref/mldsa_register.py) has other vectors: {"name", "vector", "hint"},
for the vector "vector" of the list of its set (vectors/MLDSA44.json), which has a standard public key. That key is
registered: the program runs at its own address (tools/keyblob.py) for each chunk, each run from the state that
the one before left, and must return 20 bytes, the address of a contract that it has left there and that
`keyblob.registered` gives for its code; and the code must be 0x00 and what src/mldsa/*/geas/MLDSA*Expand.eas returns for the
same input, the chunks together being what it returns for the whole key. Then the vector's signature and message
are given to the verifiers that take an expanded key, each with what the programs made of the vector's key and
nothing else: MLDSA*KC2 and MLDSA*JC2 after those addresses ("hint": the junctions that JC2 and J2 take),
MLDSA*K2 and MLDSA*J2 after the whole key, MLDSA*KP after what src/mldsa/*/geas/MLDSA*ExpandP.eas returns. Each must answer
as the vector says. The gas printed is that of the registration of the vector's key, all its chunks.

GEAS is the assembler (geas v0.3.3) and EVM go-ethereum's `evm`; the defaults are the ones of this sandbox. The
gas printed is that of the execution alone, as `evm run` counts it: not the 21,000 of a transaction, nor its
calldata, nor the call that reaches the verifier.
"""

import concurrent.futures
import functools
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kernels
import keyblob
import layout
import mldsa_k2pk
import mldsa_rekey              # of ref/, which keyblob puts on the path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEAS = os.environ.get("GEAS", "/projects/.t-ls5/geas-bin/geas")
EVM = os.environ.get("EVM", "/projects/.t-ls5/geas-bin/evm")
GEAS_VERSION = "v0.3.3"
CODE_LIMIT = 24576                      # EIP-170
CODE_LIMITS = {"P521H": 65536, "P521HField": 65536}     # where a code may be 65,536 bytes (Sepolia, hegota-devnet-0): two tables of 8,960 bytes are in it

CHAIN = {"chainId": 1, **{fork: 0 for fork in (             # the rules of a run that has other accounts: Cancun's
    "homesteadBlock", "eip150Block", "eip155Block", "eip158Block", "byzantiumBlock", "constantinopleBlock", "petersburgBlock",
    "istanbulBlock", "berlinBlock", "londonBlock", "mergeNetsplitBlock", "terminalTotalDifficulty", "shanghaiTime", "cancunTime")},
         "blobSchedule": {"cancun": {"target": 3, "max": 6, "baseFeeUpdateFraction": 3338477}}}

ONE = "0x" + "00" * 31 + "01"
ZERO = "0x" + "00" * 32
REFUSED = "revert " + ZERO              # what a verifier says of what is not a signature: the call reverts, with the word 0


def programs(names=()):
    found = layout.geas_programs()
    for name in names:
        assert os.path.exists(os.path.join(ROOT, path_of(name) + ".eas")), "no program %s.eas" % path_of(name)
    return list(names) or found


def assemble(name):
    """The runtime code of src/`name`.eas, in hexadecimal. geas must have nothing to say: its stack checker reads
    the stack comments of the source as far as it follows the stack."""
    usage = subprocess.run([GEAS], capture_output=True, text=True)
    version = re.search(r"Version: (\S+)", usage.stdout + usage.stderr)
    assert version and version.group(1) == GEAS_VERSION, "GEAS is not geas %s" % GEAS_VERSION
    run = subprocess.run([GEAS, "-a", path_of(name) + ".eas"], capture_output=True, text=True, cwd=ROOT)
    assert run.returncode == 0 and not run.stderr, "%s:\n%s" % (name, run.stdout + run.stderr)
    code = run.stdout.strip()
    assert len(bytes.fromhex(code)) <= CODE_LIMITS.get(os.path.basename(name), CODE_LIMIT), "%s: %d bytes of code, above the limit" % (name, len(code) // 2)
    return code


def path_of(name):
    """A program is named by its file without `.eas` (tools/layout.py finds its folder, src/SCHEME/geas/), or by its
    path from the root (`units/Keccak4x`)."""
    return name if "/" in name else layout.geas(name)


def code_of(name):
    return open(os.path.join(ROOT, path_of(name) + ".hex")).read().strip()


def answered(failed, answer):
    """What a run says, from the error that `evm run` prints (a match, or None) and its output (the same): the output
    in hexadecimal; "revert 0x.." if the call reverts with data (REFUSED is that of a verifier); None if it fails with
    nothing, by a revert, for want of gas or by INVALID: no answer."""
    answer = answer.group(0) if answer else "0x"
    if not failed:
        return answer
    return "revert " + answer if failed.group(1).strip() == "execution reverted" and answer != "0x" else None


def run(code, data, gas=10**9, accounts=None):
    """What the code `code` (hexadecimal) returns on the input `data` (bytes), and the gas it takes:
    (what `answered` says of the call, gas). `accounts` are the other contracts
    that are there, the kernels of a verifier that has some: their codes (hexadecimal) by address. `gas` is the
    limit of the call: with `accounts`, go-ethereum's `evm run` takes it from the genesis' gasLimit, not --gas."""
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "code"), "w").write(code)
        open(os.path.join(tmp, "input"), "w").write("0x" + data.hex())
        state = []
        if accounts:
            json.dump({"config": CHAIN, "gasLimit": hex(gas), "difficulty": "0x0", "alloc": {address: {"code": "0x" + other, "balance": "0x0"} for address, other in accounts.items()}},
                      open(os.path.join(tmp, "state"), "w"))
            state = ["--prestate", os.path.join(tmp, "state")]
        out = subprocess.run([EVM, "run", "--codefile", os.path.join(tmp, "code"), "--inputfile", os.path.join(tmp, "input"),
                              "--gas", str(gas), "--statdump", *state], capture_output=True, text=True)
    used = re.search(r"EVM gas used:\s+(\d+)", out.stdout + out.stderr)
    assert used, out.stdout + out.stderr
    failed = re.search(r"error: (.*)", out.stdout + out.stderr)
    answer = re.search(r"^0x[0-9a-f]*$", out.stdout, re.M)
    return answered(failed, answer), int(used.group(1))


def run_at(address, data, accounts, gas=10**9):
    """What the code that is at `address` returns on the input `data`, the gas it takes, and the accounts that are
    there after the run, which can be those of the next: (what `answered` says of the call; gas;
    accounts). `accounts` is, by address (hexadecimal, with 0x, in lower case), a code in hexadecimal or
    {"code", "nonce", "balance"}; those returned are of the second kind. `gas` is the limit of the call."""
    alloc = {}
    for a, held in accounts.items():
        held = held if isinstance(held, dict) else {"code": held}
        alloc[a] = {"code": "0x" + held.get("code", ""), "balance": hex(held.get("balance", 0)), "nonce": hex(held.get("nonce", 0))}
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "input"), "w").write("0x" + data.hex())
        json.dump({"config": CHAIN, "gasLimit": hex(gas), "difficulty": "0x0", "alloc": alloc}, open(os.path.join(tmp, "state"), "w"))
        out = subprocess.run([EVM, "run", "--receiver", address, "--inputfile", os.path.join(tmp, "input"), "--statdump", "--dump",
                              "--prestate", os.path.join(tmp, "state")], capture_output=True, text=True)
    used = re.search(r"EVM gas used:\s+(\d+)", out.stdout + out.stderr)
    assert used and "{" in out.stdout, out.stdout[-2000:] + out.stderr[-2000:]
    failed = re.search(r"error: (.*)", out.stdout + out.stderr)
    dump, end = json.JSONDecoder().raw_decode(out.stdout[out.stdout.index("{"):])
    answer = re.search(r"^0x[0-9a-f]*$", out.stdout[out.stdout.index("{") + end:], re.M)
    after = {a.lower(): {"code": held.get("code", "0x")[2:], "nonce": held["nonce"], "balance": int(held["balance"])} for a, held in dump["accounts"].items()}
    return answered(failed, answer), int(used.group(1)), after


@functools.lru_cache(maxsize=None)
def listed(name):
    """The list of vectors/`name`.json, as it is written."""
    return json.load(open(os.path.join(ROOT, "vectors", name + ".json")))


def vectors_of(name):
    """The vectors of vectors/`name`.json, and those of the files that the list takes others from, in their
    place: each with its key as it is written ("pk": its own, that of the vector "key" of its list, or of the
    list "keyfile") and with the file where it is written ("of")."""
    out = []
    for v in listed(name):
        if "vectors" in v:
            out.extend(vectors_of(v["vectors"]))
            continue
        v = {**v, "of": name}
        if "key" in v:
            others = listed(v.get("keyfile", name))
            held = others[v["key"]]
            v["pk"] = held["pk"] if "pk" in held else others[held["key"]]["pk"]
        out.append(v)
    return out


TWO = re.compile(r"MLDSA\d\d(K|H|KC|HC|J|JC)2[IM]?$")     # the verifiers on the kernels MLDSAForward2 and MLDSA*Matrix2


def other_family(name, file):
    """Whether the program `name` takes another expanded key than the one that the vectors of `file` are written
    with: it is on the kernels MLDSAForward2 and MLDSA*Matrix2, and the file is not of such a program."""
    return bool(TWO.match(name)) and not TWO.match(file)


@functools.lru_cache(maxsize=256)
def expanded(set_, spk):
    return mldsa_k2pk.expand(set_, bytes.fromhex(spk))


def key_of(name, v):
    """The key of a vector as the program `name` is given it: its "pk", in the layout of the program's family,
    its "patch" applied, or the expansion of its "spk", a standard public key; None if it has no key."""
    if "spk" in v:      # a standard public key: the key that the program's family takes for it
        assert TWO.match(name), name
        return expanded(name[:7], v["spk"])
    if "pk" not in v:
        return None
    pk = bytes.fromhex(v["pk"])
    if other_family(name, v.get("keyfile", v["of"])) and len(pk) == mldsa_rekey.mldsa_kpk.size(name):
        pk = mldsa_rekey.key(name, pk)
    for patch in v.get("patch", ()):
        at, data = patch["at"], bytes.fromhex(patch["bytes"])
        assert at + len(data) <= len(pk), "a patch past the end of the key"
        pk = pk[:at] + data + pk[at + len(data):]
    return pk


def prepared(name, v):
    """The input of the program `name` for the vector v (one of `vectors_of`), and the contracts that are there
    for the run: its kernels, and the contracts of its key if it reads its key in their code."""
    accounts = kernels.kernels(name)
    pk = key_of(name, v)
    if name in keyblob.PROGRAMS:
        data, held = keyblob.placed(name, v, pk, other_family(name, v["of"]))
        return data, {**accounts, **held}
    if "input" in v:
        return bytes.fromhex(v["input"]), accounts
    return pk + bytes.fromhex(v["sig"]) + bytes.fromhex(v.get("hint", "")) + bytes.fromhex(v["msg"]), accounts


def test_registered(name):
    """The vectors of a registration program, vectors/`name`.json: the key of each is registered, each chunk a run
    from the state that the one before left, and its signature is given to the verifiers that take what the
    programs made of the key. Returns (failures, gas of the registration of the keys of the valid ones, gas of
    the others)."""
    std = keyblob.REGISTERS[name]
    count = len(keyblob.sizes(std))
    at = "0x" + keyblob.register_address(std).hex()
    state = {**kernels.kernels(name), at: code_of(name)}
    expand = lambda data: run(code_of(std + "Expand"), data, accounts=kernels.kernels(std + "Expand"))[0] or "0x"
    keys, failures, valid, others = {}, [], [], []
    for v in listed(name):
        base = listed(std)[v["vector"]]
        pk = bytes.fromhex(base["pk"])
        if pk not in keys:              # the key is registered once: its addresses, the gas, the whole key and the packed key
            given, spent, chunks = b"", 0, ""
            for c in range(count):
                out, gas, after = run_at(at, pk + bytes([c]), state)
                held = after.get("0x" + (out or "0x")[2:], {}).get("code", "")
                made = expand(pk + bytes([c]))[2:]
                if out is None or len(out) != 42 or not held or keyblob.registered(bytes.fromhex(at[2:]), bytes.fromhex(held)).hex() != out[2:] or "00" + made != held:
                    failures.append("%s: the chunk %d is not registered: %s" % (v["name"], c, out))
                    break
                again = run_at(at, pk + bytes([c]), after)
                if again[0] != out or again[2] != after:
                    failures.append("%s: the chunk %d registered again: %s" % (v["name"], c, again[0]))
                given, spent, chunks, state = given + bytes.fromhex(out[2:]), spent + gas, chunks + made, after
            whole = expand(pk + bytes([count]))[2:]
            if whole != chunks:
                failures.append("%s: the whole key is not its chunks" % v["name"])
            keys[pk] = (given, spent, bytes.fromhex(whole), bytes.fromhex((run(code_of(std + "ExpandP"), pk + b"\0")[0] or "0x")[2:]))
        given, spent, whole, packed = keys[pk]
        (valid if base["valid"] else others).append(spent)
        if len(given) != 20 * count:
            continue
        contracts = {a: held["code"] for a, held in state.items() if a != at}
        sig, hint, msg = bytes.fromhex(base["sig"]), bytes.fromhex(v["hint"]), bytes.fromhex(base["msg"])
        for verifier, data in ((std + "KC2", given + sig + msg), (std + "JC2", given + sig + hint + msg), (std + "K2", whole + sig + msg),
                               (std + "J2", whole + sig + hint + msg), (std + "KP", packed + sig + msg)):
            out, gas = run(code_of(verifier), data, accounts={**kernels.kernels(verifier), **(contracts if verifier.endswith("C2") else {})})
            if out != (ONE if base["valid"] else REFUSED):
                failures.append("%s, %s: %s, expected %s" % (v["name"], verifier, out, "1" if base["valid"] else "0"))
    return failures, valid, others


def test(name):
    """Runs src/`name`.hex on vectors/`name`.json. Returns (failures, gas of the valid ones, gas of the others)."""
    if os.path.basename(name) in keyblob.REGISTERS:
        return test_registered(os.path.basename(name))
    code = code_of(name)
    vectors = vectors_of(os.path.basename(name))
    inputs = [prepared(os.path.basename(name), v) for v in vectors]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(lambda given: run(code, given[0], accounts=given[1]), inputs))
    failures, valid, others = [], [], []
    for v, (out, gas) in zip(vectors, answers):
        if out != (ONE if v["valid"] else REFUSED):
            failures.append("%s: %s, expected %s" % (v["name"], out, "1" if v["valid"] else "a revert with 0"))
        (valid if v["valid"] else others).append(gas)
    return failures, valid, others


def main(argv):
    command, names = argv[0], argv[1:]
    if command == "build":
        for name in programs(names):
            code = assemble(name)
            open(os.path.join(ROOT, path_of(name) + ".hex"), "w").write(code + "\n")
            print("%-24s %6d bytes" % (name, len(code) // 2))
    elif command == "check":
        stale = [name for name in programs() if not os.path.exists(os.path.join(ROOT, path_of(name) + ".hex")) or assemble(name) != code_of(name)]
        if stale:
            sys.exit("not the code of its source: " + ", ".join(stale))
        kernels.main(["--check"])        # and the verifiers that call kernels name them by their addresses
    elif command == "run":
        data = open(names[1][1:]).read().strip() if names[1].startswith("@") else names[1]
        out, gas = run(code_of(names[0]), bytes.fromhex(data.removeprefix("0x")), accounts=kernels.kernels(os.path.basename(names[0])))
        print(out, gas)
    elif command == "test":
        bad = False
        for name in programs(names):
            if not os.path.exists(os.path.join(ROOT, "vectors", os.path.basename(name) + ".json")):
                print("%-24s no vectors" % name)
                continue
            failures, valid, others = test(name)
            bad = bad or bool(failures)
            print("%-24s %4d valid (gas %s to %s), %4d not (gas up to %s), %d failures" % (
                name, len(valid), min(valid, default="-"), max(valid, default="-"), len(others), max(others, default="-"), len(failures)))
            for line in failures[:10]:
                print("    " + line)
        if bad:
            sys.exit(1)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:] or ["help"])
