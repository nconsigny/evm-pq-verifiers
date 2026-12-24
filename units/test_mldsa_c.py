#!/usr/bin/env python3
"""The ML-DSA verifiers that read their key in the code of contracts (src/mldsa/44/geas/MLDSA44KC.eas, MLDSA65KC.eas,
MLDSA87KC.eas, and with a hint MLDSA44HC.eas, MLDSA65HC.eas, MLDSA87HC.eas) against the references.

    .venv/bin/python units/test_mldsa_c.py [cases for each set, default 300] [seed, default 1]

They are the verifiers whose key is in their input (MLDSA*K, MLDSA*H: units/test_mldsa_k.py, units/test_mldsa_h.py)
but for the reading of the key (src/mldsa/geas/lib/MLDSAKeyCode.eas), which is what is tested here, on both families:

1. Every vector of the verifiers on a standard key (vectors/MLDSA*.json) whose key is whole, its key expanded and
   cut into the contracts of tools/keyblob.py (and with its hint, for MLDSA*HC): the answer must be the vector's,
   which is ML-DSA.Verify's.
2. Inputs changed at random, each run on the two verifiers of the set, which must answer as ref/mldsa_ckey.py's
   `verify_c` does (the answer of `verify_k`, or of `verify_h`, on the key that the contracts hold, if each is as
   long as its chunk and one byte; 0 if not):
   - a case of units/mldsa_fuzz.py (a valid key, signature and message, then bits of the key or of the signature,
     the hints, bytes of z, the message or the length changed), the key in contracts: the answer must also be that of
     dilithium-py and ref/mldsa.py;
   - an expanded key changed (units/test_mldsa_k.py's `changed`), in contracts; if its cells are not all below
     Q, the answer must be 0 or 1;
   - a valid input whose contracts are changed: a code cut short or made longer, by one byte or by many; no code
     at an address; another first byte (the signature still holds); the addresses in another order, or one of them
     twice; a contract of another key; a bit of an address changed; the code of a kernel at an address;
   - an input cut short, inside the addresses or after them;
   - and for MLDSA*HC, a valid input whose hint is changed (units/test_mldsa_h.py's `hint_changed`).
3. Without the contracts of its key, a verifier answers 0 (that is not a key); without its kernels it has no
   answer, and with less gas than it takes, on a signature that holds, the call fails or answers 1.
"""

import concurrent.futures
import hashlib
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import kernels
import mldsa
import mldsa_ckey
import mldsa_fuzz
import mldsa_hint
import mldsa_kpk
import mldsa_vectors as v
import pq
import test_mldsa_h as th
import test_mldsa_k as tk

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
FAMILIES = ("K", "H")


def rest_of(name, family, xpk, rest):
    """What follows the key in the input of the verifier of that family: sig || msg, with the hint computed for
    them if the family takes one (as th.hinted has it); `rest` as it is if it is shorter than a signature."""
    return th.hinted(name, xpk, rest)[len(xpk):] if family == "H" else rest


def run(program, data, state, want, what):
    """The program on `data`, the contracts of `state` (codes by address, both bytes) being there with the kernels:
    it must answer `want`, or 0 or 1 if `want` is None; the answer."""
    accounts = {**kernels.kernels(program), **{"0x" + a.hex(): c.hex() for a, c in state.items() if c}}
    out, gas = pq.run(pq.code_of(program), data, accounts=accounts)
    if want is None:
        assert out in (pq.ONE, pq.REFUSED), "%s: %s" % (what, out)
        return out == pq.ONE
    assert out == (pq.ONE if want else pq.REFUSED), "%s: %s, expected %s" % (what, out, want)
    return want


def in_code(name, codes):
    """(the addresses, the state) of contracts of those codes, each where the tests put it."""
    return b"".join(mldsa_ckey.address(c) for c in codes), {mldsa_ckey.address(c): c for c in codes if c}


def standard(name):
    pkb = mldsa.sizes(name)[0]
    count, expanded = 0, {}
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "input" in vec or len(vec["pk"]) != 2 * pkb:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        xpk = expanded.setdefault(pk, mldsa_kpk.expand(name, pk))
        addresses, state = in_code(name, mldsa_ckey.codes(name, xpk))
        for family in FAMILIES:
            program = name + family + "C"
            data = addresses + rest_of(name, family, xpk, sig + msg)
            assert mldsa_ckey.verify_c(program, data, state) == vec["valid"], program + ", " + vec["name"]
            run(program, data, state, vec["valid"], program + ", " + vec["name"])
        count += 1
    return name, count


def contracts_changed(name, rng, codes, others):
    """The codes of the contracts of a key changed, what was done, and whether the model says what the answer is
    (it does not when cells of the key may be above Q)."""
    n = len(codes)
    codes = list(codes)
    i = rng.randrange(n)
    kind = rng.randrange(11)
    if kind == 0:
        codes[i] = codes[i][:-rng.choice([1, 1, 2, 31, 32, 64, 1056, len(codes[i]) - 1])]
        return "a code cut short", codes, True
    if kind == 1:
        codes[i] = codes[i] + rng.randbytes(rng.choice([1, 1, 2, 32, 1056]))
        return "a code made longer", codes, True
    if kind == 2:
        codes[i] = b""
        return "no code at an address", codes, True
    if kind == 3:
        for j in rng.sample(range(n), rng.randrange(1, n + 1)):
            codes[j] = bytes([rng.randrange(1, 256)]) + codes[j][1:]
        return "another first byte", codes, True
    if kind == 4 and n > 1:
        order = list(range(n))
        while order == list(range(n)):
            rng.shuffle(order)
        return "the addresses in another order", [codes[j] for j in order], True
    if kind == 5 and n > 1:
        j = rng.choice([x for x in range(n) if x != i])
        codes[j] = codes[i]
        return "a contract at two addresses", codes, True
    if kind == 6:
        codes[i] = others[i]
        return "a contract of another key", codes, True
    if kind == 7:
        codes[i] = codes[i][1:]
        return "a code without its first byte", codes, True
    if kind == 8:
        codes[i] = bytes.fromhex(pq.code_of(rng.choice(["MLDSAForward", name + "Matrix"])))
        return "the code of a kernel at an address", codes, True
    if kind == 9:
        codes[i] = b"\x00" + rng.randbytes(len(codes[i]) - 1)
        return "a contract of random bytes", codes, False
    at = rng.randrange(1, len(codes[i]))
    codes[i] = codes[i][:at] + bytes([codes[i][at] ^ (1 << rng.randrange(8))]) + codes[i][at + 1:]
    return "a bit of the key in a contract", codes, False


def fuzz(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "c")).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    pkb, sigb = mldsa.sizes(name)
    n = len(mldsa_ckey.sizes(name))
    expanded, tally, hints = {}, {}, []

    def key_of(pk):
        return expanded.setdefault(pk, mldsa_kpk.expand(name, pk))

    def both(what, cases, sure=True):
        """The case on each family: cases[family] = (data, state); the tally of what was answered."""
        for family in FAMILIES:
            program = name + family + "C"
            data, state = cases[family]
            want = None
            if sure or tk.below(name, mldsa_ckey.key_of(name, [state.get(data[20 * i:20 * i + 20], b"") for i in range(n)]) or bytes(mldsa_kpk.size(name))):
                want = mldsa_ckey.verify_c(program, data, state)
            got = run(program, data, state, want, "%s, seed %r (%s)" % (program, seed, what))
            label = what if want is not None else what + ", cells not below Q"
            tally[(family, label, got)] = tally.get((family, label, got), 0) + 1
        return cases

    for case in range(count):
        kind = rng.randrange(10)
        if kind < 3:
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) != pkb:          # no key to put in contracts: an input that is cut short
                xpk = key_of(keys[0][0])
                addresses, state = in_code(name, mldsa_ckey.codes(name, xpk))
                whole = {f: addresses + rest_of(name, f, xpk, v.SCHEMES[name]._sign_internal(keys[0][1], b"\0\0", bytes(32))) for f in FAMILIES}
                size = rng.choice([0, 1, 19, 20, 20 * n - 1, 20 * n, 20 * n + sigb - 1, rng.randrange(20 * n + sigb)])
                both("the length", {f: (whole[f][:size], state) for f in FAMILIES})
                continue
            xpk = key_of(pk)
            addresses, state = in_code(name, mldsa_ckey.codes(name, xpk))
            want = v.both(name, pk, msg, sig)
            cases = both(what, {f: (addresses + rest_of(name, f, xpk, sig + msg), state) for f in FAMILIES})
            assert all(mldsa_ckey.verify_c(name + f + "C", *cases[f]) == want for f in FAMILIES), "verify_c differs from the references"
            continue
        pk, sk = keys[rng.randrange(len(keys))]
        msg = rng.randbytes(rng.choice([0, 32, 32, 32, 69, 70, 100]))
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        xpk = key_of(pk)
        if kind < 5:
            what, other, sure = tk.changed(name, rng, xpk)
            addresses, state = in_code(name, mldsa_ckey.codes(name, other))
            if sure or tk.below(name, other):
                both(what, {f: (addresses + rest_of(name, f, other, sig + msg), state) for f in FAMILIES})
            else:                       # the hint cannot be computed for cells above Q: any hint
                both(what, {"K": (addresses + sig + msg, state), "H": (addresses + sig + rng.randbytes(mldsa_hint.size(name)) + msg, state)}, sure=False)
        elif kind < 9:
            codes = mldsa_ckey.codes(name, xpk)
            others = mldsa_ckey.codes(name, key_of(keys[1][0] if pk == keys[0][0] else keys[0][0]))
            what, held, sure = contracts_changed(name, rng, codes, others)
            addresses, state = in_code(name, held)
            if rng.randrange(8) == 0:   # and an address that is no contract's: one bit of it changed
                at = rng.randrange(20 * n)
                addresses = addresses[:at] + bytes([addresses[at] ^ (1 << rng.randrange(8))]) + addresses[at + 1:]
                what, sure = "a bit of an address", True
            # the rest of the input is that of the key as it was: the signature, and its hint
            both(what, {f: (addresses + rest_of(name, f, xpk, sig + msg), state) for f in FAMILIES}, sure=sure)
        else:
            addresses, state = in_code(name, mldsa_ckey.codes(name, xpk))
            hint = mldsa_hint.hint(name, xpk, sig, msg)
            what, other = th.hint_changed(name, rng, xpk, sig, hint, msg, hints)
            hints.append(hint)
            program, data = name + "HC", addresses + sig + other + msg
            want = mldsa_ckey.verify_c(program, data, state)
            assert not want or other == hint
            run(program, data, state, want, "%s, seed %r (%s)" % (program, seed, what))
            tally[("H", what, want)] = tally.get(("H", what, want), 0) + 1
    return name, tally


def lacking(name):
    """Without the contracts of its key a verifier answers 0; without a kernel the call fails; with too little
    gas it fails or answers 1."""
    vec = next(x for x in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))) if x["name"] == "a message of 32 bytes")
    xpk = mldsa_kpk.expand(name, bytes.fromhex(vec["pk"]))
    codes = mldsa_ckey.codes(name, xpk)
    addresses, state = in_code(name, codes)
    held = {"0x" + a.hex(): c.hex() for a, c in state.items()}
    out = []
    for family in FAMILIES:
        program = name + family + "C"
        data = addresses + rest_of(name, family, xpk, bytes.fromhex(vec["sig"]) + bytes.fromhex(vec["msg"]))
        code, accounts = pq.code_of(program), kernels.kernels(program)
        answer, full = pq.run(code, data, accounts={**accounts, **held})
        assert answer == pq.ONE
        assert pq.run(code, data, accounts=accounts)[0] == pq.REFUSED, "an answer other than 0 without the contracts of the key"
        for i in range(len(codes)):
            some = {a: c for a, c in held.items() if a != "0x" + mldsa_ckey.address(codes[i]).hex()}
            assert pq.run(code, data, accounts={**accounts, **some})[0] == pq.REFUSED, "an answer other than 0 without a contract of the key"
        assert pq.run(code, data, accounts=held)[0] is None, "an answer without the kernels"
        for address in accounts:
            assert pq.run(code, data, accounts={**held, address: accounts[address]})[0] is None, "an answer with one kernel"
        limits = sorted({full * i // 40 for i in range(1, 40)} | {full - d for d in (1, 2, 100, 1000, 3000, 10000, 20000, 50000, 60000)})
        for gas in limits:
            answer, used = pq.run(code, data, gas=gas, accounts={**accounts, **held})
            assert answer in (None, pq.ONE), "%s: with %d gas of %d, the answer %s" % (program, gas, full, answer)
        out.append((program, full, len(limits)))
    return out


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    for program in sorted(mldsa_ckey.PROGRAMS):
        for constant, kernel in kernels.KERNELS[program].items():
            assert kernels.named(program, constant) == "0x" + kernels.address(kernel).hex(), program + " names another " + constant
    print("the verifiers whose key is in code name the kernels of the verifiers with kernels by their addresses")
    workers = 10
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, count in pool.map(standard, NAMES):
            print("%sKC, %sHC: %d vectors of the standard key, the key in contracts, all answered as they say" % (name, name, count))
        for done in pool.map(lacking, NAMES):
            for program, full, limits in done:
                print("%s: 0 without the contracts of its key, no answer without a kernel, and none but 1 at %d gas limits below the %d it takes" % (program, limits, full))
        total = {}
        for name, tally in pool.map(fuzz, [(name, (seed, w), cases // workers) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
    for name in NAMES:
        for family in FAMILIES:
            said = ", ".join("%s: %d%s" % (what, n, " accepted" if got else "") for (nm, f, what, got), n in sorted(total.items()) if nm == name and f == family)
            print("%s%sC: %d cases, all answered as the references do (%s)" % (name, family, sum(n for (nm, f, _, _), n in total.items() if nm == name and f == family), said))
