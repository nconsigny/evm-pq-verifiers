#!/usr/bin/env python3
"""The ML-DSA verifiers with junctions against the references: for each set, src/mldsa/44/geas/MLDSA44J2.eas (the key in the
input) and src/mldsa/44/geas/MLDSA44JC2.eas (the key in the code of contracts).

    .venv/bin/python units/test_mldsa_j.py [cases for each set and worker, default 300] [seed, default 1]

They are the verifiers K2 and KC2 (units/test_mldsa_2.py) but for the last hash, whose seven or nine permutations
are done four at a time from three states that the caller gives, the junctions, each compared on its 1,600 bits
with what the verifier computes (ref/mldsa_junctions.py). The answer is defined for every input: `verify_j`, the
computation of the program, and ref/mldsa_ckey.py's `verify_c` for a key in code. And it is ML-DSA.Verify's
with the junctions of the signature and no others: `verify`, which is compared with `verify_j` on every case.

1. The six verifiers name their two kernels by the addresses that tools/kernels.py computes; and none of the
   sources that they are made of has a KECCAK256 instruction, nor is lib/MLDSAHCore.eas among them.
2. Every vector of the two lists of a set (vectors/MLDSA*J2.json, MLDSA*JC2.json), and the vectors of the
   internal interface (vectors/MLDSA*Internal.json: NIST's ACVP cases) on units/MLDSA*J2Internal, which has
   PREFIX = 0, with the junctions of each.
3. The comparisons alone (units/MLDSA*J2Checks): one bit of the input changed at a time. Every bit of the three
   junctions, 4,800; every bit of the states that the verifier computed; every bit of the lanes of mu and of
   w1Encode; every bit of the lanes of c~; and bits of what is before the junctions. Each is found, or is not,
   as it must be: a bit of a junction always is.
4. The whole verifier with blocks of 24 bytes for SampleInBall (units/MLDSA*J2Forced), on signatures of the
   scheme changed that way: the four states are kept aside while SampleInBall's is permuted alone.
5. Inputs changed at random, on the two programs of a set, each answered as its model says:
   - a case of units/mldsa_fuzz.py (a valid key, signature and message, then bits of the key or of the signature,
     the hints, bytes of z, the message or the length changed), its key expanded, with the junctions of what it
     has become: the answer must also be that of dilithium-py and of ref/mldsa.py on the standard key;
   - a signature that holds with junctions that are changed: a bit, bits, a lane, a junction, all of them at
     random, those of another signature, two exchanged, zeros, the first 136 bytes or the rest of one made zero,
     the rows moved: none is accepted but the signature's own;
   - a key changed (units/test_mldsa_2.py's changes: fields plus multiples of Q, bits, words that are not read)
     with the junctions of the key as it is changed; the contracts of a key changed; messages of up to 700 bytes.
6. Without a kernel there is no answer, and with too little gas no answer but 1.
"""

import concurrent.futures
import functools
import hashlib
import json
import os
import random
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import keccak
import kernels
import mldsa
import mldsa_ckey
import mldsa_fuzz
import mldsa_junctions as mj
import mldsa_k2pk
import mldsa_kpk
import mldsa_vectors as v
import pq
import layout
import test_mldsa_2 as t2
import test_mldsa_c as tc
from mldsa import Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
KINDS = ("J2", "JC2")
mj.computed = functools.lru_cache(maxsize=64)(mj.computed)      # the same key, signature and message are asked several times


def inputs(name, xpk, sig, msg, given=None, held=None, prefix=b"\x00\x00", block=136):
    """For each of the two programs of a set, (input, contracts): the key xpk, or the codes `held` in the place of
    its contracts; the junctions computed for the key, or `given` (zeros, where none are defined)."""
    if given is None:
        given = mj.junctions(name, xpk, sig, msg, prefix, block) or bytes(mj.BYTES)
    addresses, state = tc.in_code(name, held if held is not None else mldsa_ckey.codes(name, xpk))
    return {"J2": (xpk + sig + given + msg, {}), "JC2": (addresses + sig + given + msg, state)}


def model(name, kind, data, state, prefix=b"\x00\x00", block=136):
    """What the references say that the program answers."""
    if kind == "JC2":
        return mldsa_ckey.verify_c(name + kind, data, state, prefix, block)
    return mj.verify_j(name, data, prefix, block)


def answer(name, kind, data, state, want, what, code=None):
    accounts = {**kernels.kernels(name + kind), **{"0x" + a.hex(): c.hex() for a, c in state.items() if c}}
    out, gas = pq.run(code or pq.code_of(name + kind), data, accounts=accounts)
    assert out == (pq.ONE if want else pq.REFUSED), "%s%s, %s: %s, expected %s" % (name, kind, what, out, want)


def named():
    for name in NAMES:
        for kind in KINDS:
            assert sorted(kernels.KERNELS[name + kind].values()) == sorted(["MLDSAForward2", t2.MATRIX[name]])
            for constant, kernel in kernels.KERNELS[name + kind].items():
                assert kernels.named(name + kind, constant) == "0x" + kernels.address(kernel).hex(), name + kind + " names another " + constant
            # nothing of the hinted verifiers: no file of theirs is included, and no instruction is KECCAK256
            seen, todo = set(), [os.path.join(ROOT, layout.geas(name + kind) + ".eas")]
            while todo:
                path = os.path.normpath(todo.pop())
                if path not in seen:
                    seen.add(path)
                    source = open(path).read()
                    assert not re.search(r"^\s*(keccak256|sha3)\b", source, re.M), "%s%s has a KECCAK256, in %s" % (name, kind, path)
                    todo += [os.path.join(os.path.dirname(path), include) for include in re.findall(r'^#include "([^"]+)"', source, re.M)]
            assert not any(path.endswith("MLDSAHCore.eas") for path in seen) and len(seen) >= 8
        for unit in ("Internal", "Forced"):     # the units that call the kernels
            source = open(os.path.join(ROOT, "units", "%sJ2%s.eas" % (name, unit))).read()
            assert all("#define %s = 0x%s" % (constant, kernels.address(kernel).hex()) in source for constant, kernel in kernels.KERNELS[name + "J2"].items())


def standard(name):
    """The vectors of the two lists, and those of the internal interface with their junctions."""
    counts = []
    for kind in KINDS:
        failures, valid, others = pq.test(name + kind)
        assert not failures, "%s%s: %s" % (name, kind, failures[:3])
        counts.append((len(valid), len(others)))
    pkb, inner, expanded = mldsa.sizes(name)[0], 0, {}
    code = pq.code_of("units/%sJ2Internal" % name)
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + "Internal.json"))):
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        if len(pk) == pkb and len(sig) == mldsa.sizes(name)[1]:
            xpk = expanded.setdefault(pk, mldsa_k2pk.expand(name, pk))
            data = inputs(name, xpk, sig, msg, prefix=b"")["J2"][0]
            assert model(name, "J2", data, {}, prefix=b"") == vec["valid"], "%sJ2 internal, %s: the model" % (name, vec["name"])
            answer(name, "J2", data, {}, vec["valid"], "internal, " + vec["name"], code)
            inner += 1
    return name, counts, inner


# ---------------------------------------------------------------- the comparisons alone

def reversed_lanes(data):
    """Each lane of 8 bytes as the 8 bytes of its number from the highest."""
    return b"".join(data[at:at + 8][::-1] for at in range(0, len(data), 8))


def words(*lanes):
    """25 words of four states: `lanes` are the states of the lanes 0, 1, 2 and 3 of a word."""
    return b"".join(b"".join(lanes[j][i].to_bytes(8, "big") for j in (3, 2, 1, 0)) for i in range(25))


def checks_case(name, rng):
    """An input of units/MLDSA*J2Checks that is what the verifier has for a signature that holds, and for each of
    its bytes whether a bit of it changed must be found."""
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    sigb = mldsa.sizes(name)[1]
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    xpk, msg = mldsa_k2pk.expand(name, pk), rng.randbytes(32)
    sig = v.SCHEMES[name]._sign_internal(sk, b"\x00\x00" + msg, rng.randbytes(32))
    in_range, ct, mu, enc = mj.computed(name, xpk, sig, msg)
    x = mu + enc
    s, state = {0: [0] * 25}, [0] * 25
    for i, b in enumerate(mj.blocks(x), 1):
        state = s[i] = keccak.f1600(mj.added(state, b))
    block = bytearray(ct + b"\x1f" + bytes(135 - ctb))
    block[135] |= 0x80
    lanes_c = reversed_lanes(bytes(block[:64]))
    filler = rng.randbytes(sigb)
    given = mj.junctions(name, xpk, sig, msg)
    any_ = [rng.getrandbits(64) for _ in range(25)]
    if name != "MLDSA87":
        snapshots = words(s[1], s[3], s[5], s[7])
        # the lanes 0 to 2 of every word are compared with the junctions, the lane 3 of the first words with c~
        found_words = [j < 3 or i < ctb // 8 for i in range(25) for j in (3, 2, 1, 0) for _ in range(8)]
        compared_blocks = (2, 4, 6)
    else:
        snapshots = words(s[1], s[3], s[6], s[8]) + words(any_, s[4], s[7], s[9])
        found_words = [j == 0 for i in range(25) for j in (3, 2, 1, 0) for _ in range(8)] + \
                      [j in (1, 2) or (j == 3 and i < ctb // 8) for i in range(25) for j in (3, 2, 1, 0) for _ in range(8)]
        compared_blocks = (2, 5, 8)
    found_x = [at // 136 + 1 in compared_blocks for at in range(len(x))]
    found_c = [at < ctb for at in range(64)]
    data = filler + given + snapshots + reversed_lanes(x) + lanes_c
    found = [False] * sigb + [True] * mj.BYTES + found_words + found_x + found_c
    assert len(found) == len(data)
    return data, found


def compared(args):
    """One bit of the input of the comparisons at a time: every bit of what is compared or could be, and some of
    what is before the junctions."""
    name, seed, worker, workers = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "compared")).encode()).digest())      # the same case for every worker
    code = pq.code_of("units/%sJ2Checks" % name)
    data, found = checks_case(name, rng)
    sigb = mldsa.sizes(name)[1]
    assert pq.run(code, data)[0] == pq.ZERO, name + ": the comparisons do not hold on what the verifier has for a signature that holds"
    places = [(at, bit) for at in list(range(sigb - 16, sigb)) + rng.sample(range(sigb - 16), 40) for bit in range(8)]
    places += [(at, bit) for at in range(sigb, len(data)) for bit in range(8)]
    tally = {}
    for at, bit in places[worker::workers]:
        other = bytearray(data)
        other[at] ^= 1 << bit
        out, gas = pq.run(code, bytes(other))
        assert out is not None and (int(out, 16) != 0) == found[at], "%s: the bit %d of the byte %d of the input of the comparisons is %s" % (
            name, bit, at, "not found" if found[at] else "found, and is not compared")
        key = ("before the junctions" if at < sigb else "the junctions" if at < sigb + mj.BYTES else "what was computed", found[at])
        tally[key] = tally.get(key, 0) + 1
    # Two bits at a time, the same bit of the same lane in two rows of the junctions: the differences of the words are
    # gathered into one, and where they were gathered by `xor` and not by `or` these two would cancel (a program so
    # changed passed the single bits: audit of 2026-12-24).
    for _ in range(60 if worker == 0 else 0):
        i, j = rng.sample(range(25), 2)
        k, bit = rng.randrange(24), rng.randrange(8)
        other = bytearray(data)
        other[sigb + 24 * i + k] ^= 1 << bit
        other[sigb + 24 * j + k] ^= 1 << bit
        out, gas = pq.run(code, bytes(other))
        assert out is not None and int(out, 16) != 0, "%s: the bit %d of the byte %d of the rows %d and %d of the junctions, changed together, is not found" % (name, bit, k, i, j)
        tally[("two rows of the junctions, the same bit", True)] = tally.get(("two rows of the junctions, the same bit", True), 0) + 1
    return name, tally


# ---------------------------------------------------------------- SampleInBall on more than one block

def forced(args):
    """The whole verifier with blocks of 24 bytes for SampleInBall, on signatures of the scheme changed that way."""
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "forced")).encode()).digest())
    scheme = v.SCHEMES[name]
    code, accounts = pq.code_of("units/%sJ2Forced" % name), kernels.kernels(name + "J2")
    xb, sb = mldsa_k2pk.size(name), mldsa.sizes(name)[1]
    pk, sk = scheme._keygen_internal(rng.randbytes(32))
    xpk = mldsa_k2pk.expand(name, pk)
    standard = scheme.R.sample_in_ball

    def sample(ct, t):
        return scheme.R([x - Q if x > 1 else x for x in mj.ball(ct, t, 24)])

    accepted = refused = 0
    for n in range(count):
        msg = rng.randbytes(rng.choice([0, 32, 32, 69, 70, 300]))
        scheme.R.sample_in_ball = sample
        try:
            sig = scheme._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        finally:
            scheme.R.sample_in_ball = standard
        data = inputs(name, xpk, sig, msg, block=24)["J2"][0]
        assert mj.verify_j(name, data, block=24), "the changed scheme does not verify its own signature"
        assert not mj.verify_j(name, data), "a signature of the changed scheme holds in the standard one"
        t2.tk.answer(code, data, True, "%s with blocks of 24 bytes, seed %r, case %d" % (name, seed, n), accounts)
        accepted += 1
        for _ in range(3):
            other = bytearray(data)
            at = rng.choice([xb + rng.randrange(sb), xb + sb + rng.randrange(mj.BYTES), xb + sb + mj.BYTES + rng.randrange(len(msg)) if msg else xb + sb])
            other[at] ^= 1 << rng.randrange(8)
            want = mj.verify_j(name, bytes(other), block=24)
            t2.tk.answer(code, bytes(other), want, "%s with blocks of 24 bytes, seed %r, case %d, the byte %d changed" % (name, seed, n, at), accounts)
            refused += not want
    return name, accepted, refused


# ---------------------------------------------------------------- inputs changed at random

def junctions_changed(rng, given, others):
    """Junctions that are not the signature's, made of them: (what was done, the bytes)."""
    three = mj.unpack(given)
    kind = rng.randrange(11)
    if kind == 0:
        other = bytearray(given)
        other[rng.randrange(mj.BYTES)] ^= 1 << rng.randrange(8)
        return "a bit of the junctions", bytes(other)
    if kind == 1:
        other = bytearray(given)
        for _ in range(rng.randrange(2, 6)):
            other[rng.randrange(mj.BYTES)] ^= 1 << rng.randrange(8)
        return "bits of the junctions", bytes(other)
    if kind == 2:
        three[rng.randrange(3)][rng.randrange(25)] = rng.getrandbits(64)
        return "a lane of a junction", mj.pack(three)
    if kind == 3:
        three[rng.randrange(3)] = [rng.getrandbits(64) for _ in range(25)]
        return "a junction at random", mj.pack(three)
    if kind == 4:
        return "junctions at random", rng.randbytes(mj.BYTES)
    if kind == 5 and others:
        return "the junctions of another signature", rng.choice(others)
    if kind == 6:
        a, b = rng.sample(range(3), 2)
        three[a], three[b] = three[b], three[a]
        return "two junctions exchanged", mj.pack(three)
    if kind == 7:
        return "junctions that are zero", bytes(mj.BYTES)
    if kind == 8:
        which = rng.randrange(3)
        three[which] = three[which][:17] + [0] * 8 if rng.randrange(2) else [0] * 17 + three[which][17:]
        return "the first 136 bytes of a junction, or the rest of it, made zero", mj.pack(three)
    if kind == 9:
        rows = rng.randrange(1, 25)
        return "the rows of the junctions moved", given[24 * rows:] + given[:24 * rows]
    return "the junctions of the signature", given


def fuzz(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "j")).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    pkb, sigb = mldsa.sizes(name)
    xb, n_codes = mldsa_k2pk.size(name), len(mldsa_ckey.sizes(name))
    expanded, tally, seen = {}, {}, []
    ported = {pk: mldsa_kpk.expand(name, pk) for pk, sk in keys}

    def key_of(pk):
        return expanded.setdefault(pk, mldsa_k2pk.expand(name, pk))

    def run(what, made, want=None, only=KINDS):
        """The case on the programs `only`: made[kind] = (input, contracts). Each must answer as its model, and as
        `want` if it is given. What the models say, by program."""
        said = {}
        for kind in only:
            data, state = made[kind]
            said[kind] = model(name, kind, data, state)
            assert want is None or said[kind] == want, "%s%s, seed %r (%s): the model says %s" % (name, kind, seed, what, said[kind])
            answer(name, kind, data, state, said[kind], "seed %r (%s)" % (seed, what))
            tally[(kind, what, said[kind])] = tally.get((kind, what, said[kind]), 0) + 1
        return said

    def proved(xpk, sig, given, msg, said):
        """`verify_j`, the computation, is ML-DSA.Verify with the junctions of the signature and no others."""
        assert said == mj.verify(name, xpk, sig, given, msg), "%s, seed %r: the computation of the program is not Verify with the signature's junctions" % (name, seed)

    for case in range(count):
        kind = rng.randrange(12)
        if kind < 4:
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) != pkb or len(sig) != sigb:      # no key to expand, or no whole signature: inputs that are cut short
                xpk = key_of(keys[0][0])
                whole = inputs(name, xpk, v.SCHEMES[name]._sign_internal(keys[0][1], b"\0\0", bytes(32)), b"")
                cut = {}
                for program, (data, state) in whole.items():
                    start = 20 * n_codes if program == "JC2" else xb
                    least = start + sigb + mj.BYTES
                    cut[program] = (data[:rng.choice([0, 1, 19, start - 1, start, start + sigb - 1, start + sigb, start + sigb + 23, least - 1, rng.randrange(least)])], state)
                run("the length", cut, False)
                continue
            xpk = key_of(pk)
            said = run(what, inputs(name, xpk, sig, msg), v.both(name, pk, msg, sig))
            proved(xpk, sig, mj.junctions(name, xpk, sig, msg) or bytes(mj.BYTES), msg, said["J2"])
            continue
        pk, sk = keys[rng.randrange(len(keys))]
        msg = rng.randbytes(rng.choice([0, 32, 32, 32, 69, 70, 100, rng.randrange(700)]))
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        xpk = key_of(pk)
        given = mj.junctions(name, xpk, sig, msg)
        if kind < 8:
            what, other = junctions_changed(rng, given, seen)
            seen.append(given)
            said = run(what, inputs(name, xpk, sig, msg, given=other), other == given)
            proved(xpk, sig, other, msg, said["J2"])
        elif kind < 10:
            what, changed = t2.changed(name, rng, xpk, ported[pk])
            same = what in ("a multiple of Q added to every field", "every field at the largest number of its residue", "a multiple of Q added to fields", "words that are not read")
            said = run(what, inputs(name, changed, sig, msg), True if same else None)
            assert len(set(said.values())) == 1, "the models of the two programs differ on a key (%s)" % what
            assert said["J2"] == mldsa_k2pk.verify_k2(name, changed, sig, msg), "with the junctions of the key as it is, not the answer of the verifier without junctions"
        elif kind < 11:
            codes = mldsa_ckey.codes(name, xpk)
            others = mldsa_ckey.codes(name, key_of(keys[1][0] if pk == keys[0][0] else keys[0][0]))
            what, held, sure = tc.contracts_changed(name, rng, codes, others)
            made = inputs(name, xpk, sig, msg, held=held)
            if rng.randrange(8) == 0:   # and an address that is no contract's: one bit of it changed
                at = rng.randrange(20 * n_codes)
                made = {program: (data[:at] + bytes([data[at] ^ (1 << rng.randrange(8))]) + data[at + 1:], state) for program, (data, state) in made.items()}
                what = "a bit of an address"
            run(what, made, only=("JC2",))
        else:
            run("a signature that holds, a message of %s" % ("one block with tr" if len(msg) < 70 else "more than one block with tr"), inputs(name, xpk, sig, msg, given=given), True)
    return name, tally


def lacking(name):
    """Without a kernel the call fails; without the contracts of its key a verifier answers 0; with too little gas
    it fails or answers 1."""
    vec = next(x for x in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))) if x["name"] == "a message of 32 bytes")
    xpk = mldsa_k2pk.expand(name, bytes.fromhex(vec["pk"]))
    made = inputs(name, xpk, bytes.fromhex(vec["sig"]), bytes.fromhex(vec["msg"]))
    out = []
    for kind in KINDS:
        data, state = made[kind]
        held = {"0x" + a.hex(): c.hex() for a, c in state.items()}
        code, accounts = pq.code_of(name + kind), kernels.kernels(name + kind)
        answered, full = pq.run(code, data, accounts={**accounts, **held})
        assert answered == pq.ONE
        assert pq.run(code, data, accounts=held)[0] is None, "an answer without the kernels"
        for kernel in kernels.KERNELS[name + kind].values():
            address = "0x" + kernels.address(kernel).hex()
            for other in (None, "5f5ff3", "5f5ffd", "6103205ff3"):      # in its place: nothing, a program that returns nothing, one that reverts, 800 bytes of zeros
                there = {a: c for a, c in {**accounts, **held, address: other}.items() if c is not None}
                assert pq.run(code, data, accounts=there)[0] is None, "%s%s: an answer with %s in the place of %s" % (name, kind, other, kernel)
        if held:
            assert pq.run(code, data, accounts=accounts)[0] == pq.REFUSED, "an answer other than 0 without the contracts of the key"
            for address in held:
                assert pq.run(code, data, accounts={**accounts, **{a: c for a, c in held.items() if a != address}})[0] == pq.REFUSED, "an answer other than 0 without a contract of the key"
        limits = sorted({full * i // 40 for i in range(1, 40)} | {full - d for d in (1, 2, 100, 1000, 3000, 10000, 20000, 50000, 60000)})
        for gas in limits:
            answered, used = pq.run(code, data, gas=gas, accounts={**accounts, **held})
            assert answered in (None, pq.ONE), "%s%s: with %d gas of %d, the answer %s" % (name, kind, gas, full, answered)
        out.append((name + kind, full, len(limits)))
    return out


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    named()
    print("the six verifiers name MLDSAForward2 and %s by their addresses; no KECCAK256 in their sources" % ", ".join(t2.MATRIX.values()))
    workers = 10
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, counts, inner in pool.map(standard, NAMES):
            print("%s: %d vectors of J2 (%d that hold) and %d of JC2 (%d), and %d of the internal interface on J2, all answered as they say" % (
                name, sum(counts[0]), counts[0][0], sum(counts[1]), counts[1][0], inner))
        total = {}
        for name, tally in pool.map(compared, [(name, seed, w, 16) for name in NAMES for w in range(16)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
        for name in NAMES:
            mine = {key[1:]: n for key, n in total.items() if key[0] == name}
            print("%sJ2: the comparisons alone, one bit changed at a time: %d bits of the junctions, all found; %d of what was computed found and %d that are not compared; %d before the junctions, none read" % (
                name, mine[("the junctions", True)], mine[("what was computed", True)], mine[("what was computed", False)], mine[("before the junctions", False)]))
            assert ("the junctions", False) not in mine and ("before the junctions", True) not in mine and mine[("the junctions", True)] == 8 * mj.BYTES
        done = {}
        for name, accepted, refused in pool.map(forced, [(name, (seed, w), max(cases // 30, 5)) for name in NAMES for w in range(4)]):
            done[name] = tuple(a + b for a, b in zip(done.get(name, (0, 0)), (accepted, refused)))
        for name in NAMES:
            print("%sJ2 with blocks of 24 bytes: %d signatures of the scheme changed that way accepted, %d changed inputs refused" % ((name,) + done[name]))
        total = {}
        for name, tally in pool.map(fuzz, [(name, (seed, w), cases) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
        for name in NAMES:
            for kind in KINDS:
                mine = {key[2:]: n for key, n in total.items() if key[:2] == (name, kind)}
                said = ", ".join("%s: %d%s" % (what, n, " accepted" if good else "") for (what, good), n in sorted(mine.items()))
                print("%s%s: %d cases, all answered as the references do (%s)" % (name, kind, sum(mine.values()), said))
        for out in pool.map(lacking, NAMES):
            for program, full, limits in out:
                print("%s: no answer without a kernel; none but 1 at %d gas limits below the %d it takes" % (program, limits, full))
