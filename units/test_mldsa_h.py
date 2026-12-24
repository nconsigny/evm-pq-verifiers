#!/usr/bin/env python3
"""The hinted ML-DSA verifiers (src/mldsa/44/geas/MLDSA44H.eas, MLDSA65H.eas, MLDSA87H.eas) against the references.

    .venv/bin/python units/test_mldsa_h.py [cases for each set, default 300] [seed, default 1]

The kernels are those of the verifiers with kernels, which units/test_mldsa_k.py tests alone; and the reading of
the signature (the hints, z) is lib/MLDSAKCore.eas's, which it tests too. Here:

1. Every vector of the verifiers on a standard key (vectors/MLDSA*.json) whose key is whole, its key expanded,
   with the hint that ref/mldsa_hint.py computes for it: the answer must be the vector's, which is ML-DSA.Verify's.
   And the vectors of the internal interface (vectors/MLDSA*Internal.json: NIST's ACVP cases of that interface
   and of the external one with any context), on units/MLDSA*HInternal.
2. The parts of the hashing alone (units/MLDSA*HParts), against ref/mldsa_hint.py and Keccak-256:
   - the two fingerprints, of random mu* and bytes of w1 written over random bytes: keccak256 of the blocks that
     SHAKE256 absorbs, and of those blocks and a zero byte;
   - the four states before the permutation, for random tr, c~, R* and messages of every length around the ends
     of the blocks of tr || M' (one block up to 69 bytes, and the blocks absorbed one after the other above);
   - the comparison: a state that starts, in its four lanes, with mu*, O*, g1 and g2 is found to; with one bit
     flipped in mu* (512 of them), in O* (1,088), in g1 or in g2 (256 each), it is not, for every one of these
     bits; nor with a bit flipped in a lane of the state that is compared; and it is, whatever the other lanes of
     the state hold.
3. SampleInBall read in the hint, alone (units/MLDSA*HBall), against ref/mldsa_hint.py's `ball`: on the true
   first block of SHAKE256(c~) (c is then SampleInBall(c~) of ref/mldsa.py), on a random block, and on blocks
   that are used up before c is whole (every position refused from some coefficient on): the program must go on
   with the blocks of SHAKE256(c~) that follow, which it computes, whatever follows the block in the input (the
   message, here zeros and small bytes, which SampleInBall would take as positions). And the same with blocks of
   24 bytes in the place of 136 (units/MLDSA*HRefill), where every case goes on with computed blocks.
4. The whole verifier with blocks of 24 bytes (units/MLDSA*HForced), on signatures of the scheme changed that
   way (made by dilithium-py with its SampleInBall changed likewise) and their hints: accepted; and refused with
   a bit changed in the signature, the hint or the message, as ref/mldsa_hint.py's `verify_h` says.
5. Inputs changed at random. A case of units/mldsa_fuzz.py (a valid key, signature and message, then bits of the
   key or of the signature, the hints, bytes of z, the message or the length changed), its key expanded, with the
   hint computed for what it has become: the program must answer as dilithium-py and ref/mldsa.py do. An expanded
   key changed (units/test_mldsa_k.py's `changed`), likewise: as `verify_k`, or 0 or 1 if its cells are not all
   below Q. And a valid input whose hint is changed (bits anywhere, a part replaced by random bytes or by that of
   another message or signature, two parts exchanged): the program must answer as `verify_h`, which is 0.
6. Without its kernels, or with one of the two, a verifier has no answer: the call fails. And with less gas than
   it takes, on a signature that holds: the call fails, or answers 1; it never answers 0.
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
import mldsa_fuzz
import mldsa_hint
import mldsa_k2pk
import mldsa_kpk
import mldsa_vectors as v
import pq
import test_mldsa_k as tk
from mldsa import Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")


def sizes(name):
    return mldsa_kpk.size(name), mldsa.sizes(name)[1], mldsa_hint.size(name)


def family_of(args, at):
    """The family of the units that a test runs: the element `at` of its arguments if they have one, H if not.
    H2 is that of the verifiers on the kernels MLDSAForward2 and MLDSA*Matrix2 (units/test_mldsa_2.py), whose
    units are units/MLDSA*H2Parts and so on, and whose key is ref/mldsa_k2pk.py's."""
    return args[at] if len(args) > at else "H"


def hinted(name, xpk, rest, prefix=b"\x00\x00", block=136, program=None):
    """The input of a hinted verifier for xpk and what follows it (a signature and a message, or less), with the
    hint computed for it; `rest` alone after the key if it is shorter than a signature. `program`: the verifier,
    if its key is not ref/mldsa_kpk.py's (ref/mldsa_hint.py)."""
    sb = mldsa.sizes(name)[1]
    if len(rest) < sb:
        return xpk + rest
    sig, msg = rest[:sb], rest[sb:]
    return xpk + sig + mldsa_hint.hint(program or name, xpk, sig, msg, prefix, block) + msg


def standard(name):
    pkb = mldsa.sizes(name)[0]
    accounts = kernels.kernels(name + "H")
    code, count, expanded = pq.code_of(name + "H"), 0, {}
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "input" in vec or len(vec["pk"]) != 2 * pkb:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        xpk = expanded.setdefault(pk, mldsa_kpk.expand(name, pk))
        data = hinted(name, xpk, sig + msg)
        assert mldsa_hint.verify_h(name, data) == vec["valid"], name + ", " + vec["name"]
        tk.answer(code, data, vec["valid"], name + "H, " + vec["name"], accounts)
        count += 1
    code, inner = pq.code_of("units/%sHInternal" % name), 0
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + "Internal.json"))):
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        if len(pk) == pkb:
            xpk = expanded.setdefault(pk, mldsa_kpk.expand(name, pk))
            data = hinted(name, xpk, sig + msg, prefix=b"")
            assert mldsa_hint.verify_h(name, data, prefix=b"") == vec["valid"], name + " internal, " + vec["name"]
            tk.answer(code, data, vec["valid"], name + "H internal, " + vec["name"], accounts)
            inner += 1
    return name, count, inner


# ---------------------------------------------------------------- the parts of the hashing

def parts_input(name, rng, length, w1=None, junk=None, given=None, g=(bytes(32), bytes(32)), hint=None, sig=None, tr=None):
    """An input of units/MLDSA*HParts: see that file."""
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    xb, sb, hb = sizes(name)
    rowb = 192 if g2 == (Q - 1) // 88 else 128
    padded = 136 * ((64 + k * rowb) // 136 + 1)
    key = bytearray(rng.randbytes(xb))
    key[0:k * rowb] = w1 if w1 is not None else rng.randbytes(k * rowb)
    key[2048:2048 + padded + 64] = junk if junk is not None else rng.randbytes(padded + 64)
    key[4096:4896] = given if given is not None else rng.randbytes(800)
    key[4896:4960] = g[0] + g[1]
    if tr is not None:
        key[-64:] = tr
    return bytes(key) + (sig if sig is not None else rng.randbytes(sb)) + (hint if hint is not None else rng.randbytes(hb)) + rng.randbytes(length)


def parts_output(out):
    out = bytes.fromhex(out[2:])
    assert len(out) == 896
    return out[:800], out[800:832], out[832:864], int.from_bytes(out[864:], "big")


def hashing(args):
    """The fingerprints and the four states of random inputs."""
    name, seed, count = args[:3]
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    rng = random.Random(hashlib.sha256(repr((name, seed, "hashing")).encode()).digest())
    code = pq.code_of("units/%s%sParts" % (name, family_of(args, 3)))
    xb, sb, hb = sizes(name)
    rowb = 192 if g2 == (Q - 1) // 88 else 128
    lengths = [0, 1, 2, 31, 32, 33, 67, 68, 69, 70, 71, 72, 133, 134, 135, 136, 137, 203, 204, 205, 206, 207, 341, 342, 500, 1000]
    long = 0
    for n in range(count):
        length = lengths[n] if n < len(lengths) else rng.choice(lengths + [rng.randrange(400)] * 8)
        data = parts_input(name, rng, length)
        if n % 5 == 4:              # tr, c~ and R* of one kind of byte, to see every lane at its place
            data = parts_input(name, rng, length, tr=bytes([0xff]) * 64, sig=bytes(sb), hint=bytes([0xff]) * hb)
        out, gas = pq.run(code, data)
        states, g1, g2_, equal = parts_output(out)
        x = mldsa_hint.pad_shake(data[xb + sb + 200 - ctb:xb + sb + 264 - ctb] + data[:k * rowb])
        assert (g1, g2_) == (mldsa_hint.keccak256(x), mldsa_hint.keccak256(x + b"\0")), "%s: the fingerprints, seed %r, case %d" % (name, seed, n)
        assert states == mldsa_hint.packed(mldsa_hint.states(name, data)), "%s: the four states, seed %r, case %d (a message of %d bytes)" % (name, seed, n, length)
        long += length > 69
    return name, count, long


def compared(args):
    """The comparison: one bit of what is compared, at a time."""
    name, seed, part = args[:3]
    ctb = mldsa.PARAMS[name][6]
    rng = random.Random(hashlib.sha256(repr((name, seed, "compared")).encode()).digest())      # the same case for every part
    code = pq.code_of("units/%s%sParts" % (name, family_of(args, 3)))
    xb, sb, hb = sizes(name)
    four = [rng.randbytes(200) for _ in range(4)]
    hint = bytearray(rng.randbytes(hb))
    hint[200 - ctb:264 - ctb] = four[0][:64]
    hint[264 - ctb:] = mldsa_hint.reversed_lanes(four[1][:136])
    g = (four[2][:32], four[3][:32])
    state = mldsa_hint.packed(four)
    base = parts_input(name, rng, 32, given=state, g=g, hint=bytes(hint))

    def equal(data):
        return parts_output(pq.run(code, data)[0])[3]

    def flip(at, bit):
        other = bytearray(base)
        other[at] ^= 1 << bit
        return bytes(other)

    if part == "expected":
        assert equal(base) == 1, name + ": a state that starts with what is expected is not found to"
        where = [(xb + sb + 200 - ctb + i, "mu*") for i in range(64)] + [(xb + sb + 264 - ctb + i, "O*") for i in range(136)] + \
                [(4896 + i, "g1") for i in range(32)] + [(4928 + i, "g2") for i in range(32)]
        for at, what in where:
            for bit in range(8):
                assert equal(flip(at, bit)) == 0, "%s: a bit of %s does not count (byte %d, bit %d)" % (name, what, at, bit)
        return name, part, 8 * len(where)
    # the state: the lane j (3: mu, 2: SampleInBall, 1 and 0: the fingerprints) of the word i is the 8 bytes at 32 i + 8 (3 - j)
    counted = {3: 8, 2: 17, 1: 4, 0: 4}
    done = 0
    for i in range(25):
        for j in range(4):
            for byte in range(8):
                bits = range(8) if i < 5 or (i + byte) % 4 == 0 else (rng.randrange(8),)
                for bit in bits:
                    got = equal(flip(4096 + 32 * i + 8 * (3 - j) + byte, bit))
                    assert got == (0 if i < counted[j] else 1), "%s: the lane %d of the word %d of the state (byte %d, bit %d)" % (name, j, i, byte, bit)
                    done += 1
    return name, part, done


# ---------------------------------------------------------------- SampleInBall

def balls(args):
    name, seed, count = args[:3]
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    rng = random.Random(hashlib.sha256(repr((name, seed, "balls")).encode()).digest())
    codes = {136: pq.code_of("units/%s%sBall" % (name, family_of(args, 3))), 24: pq.code_of("units/%s%sRefill" % (name, family_of(args, 3)))}
    xb, sb, hb = sizes(name)
    tally = {}
    for n in range(count):
        block = 24 if n % 4 == 3 else 136
        ct = rng.randbytes(ctb)
        true = hashlib.shake_256(ct).digest(136)
        kind = n % 8
        if kind in (0, 1, 3, 7):
            what, first = "the block of SHAKE256(c~)", true
        elif kind in (2, 5):
            what, first = "a random block", rng.randbytes(136)
        else:                       # positions that are taken up to some coefficient, and then none: 255 is above every i but the last
            taken = rng.choice([0, 0, 1, tau // 2, tau - 2, tau - 1])
            first = bytearray(true)
            at = 8
            for i in range(256 - tau, 256 - tau + taken):
                first[at] = rng.randrange(i + 1)
                at += 1
            first[at:] = bytes([255]) * (136 - at)
            what, first = "a block that is used up", bytes(first)
        c, blocks = mldsa_hint.ball(ct, tau, first, block)
        assert kind in (0, 1, 2, 5) and block == 136 and blocks == 1 or blocks > 1 or block == 136, "a case that is not what it is meant to be"
        if first == true and block == 136:
            assert c == mldsa.sample_in_ball(ct, tau)
        # after the hint, what an unbounded read would take as positions: zeros, or small bytes
        after = rng.choice([bytes(300), bytes(rng.randrange(8) for _ in range(300)), rng.randbytes(40)])
        hint = rng.randbytes(hb - 136) + mldsa_hint.reversed_lanes(first)
        out, gas = pq.run(codes[block], rng.randbytes(xb) + ct + rng.randbytes(sb - ctb) + hint + after)
        assert out == "0x" + tk.packed(c).hex(), "%s: SampleInBall differs from ref/mldsa_hint.py, seed %r, case %d (%s, blocks of %d)" % (name, seed, n, what, block)
        key = (what, block, min(blocks, 2))
        tally[key] = tally.get(key, 0) + 1
    return name, tally


def forced(args):
    """The whole verifier with blocks of 24 bytes for SampleInBall, on signatures of the scheme changed that way."""
    name, seed, count = args[:3]
    family = family_of(args, 3)
    program = name + family if family != "H" else name      # what ref/mldsa_hint.py is told, for the key
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    rng = random.Random(hashlib.sha256(repr((name, seed, "forced")).encode()).digest())
    scheme = v.SCHEMES[name]
    code, accounts = pq.code_of("units/%s%sForced" % (name, family)), kernels.kernels(name + family)
    xb, sb, hb = sizes(name)
    pk, sk = scheme._keygen_internal(rng.randbytes(32))
    xpk = (mldsa_k2pk if mldsa_hint.kernels2(program) else mldsa_kpk).expand(name, pk)
    standard = scheme.R.sample_in_ball

    def sample(ct, t):
        c, blocks = mldsa_hint.ball(ct, t, hashlib.shake_256(ct).digest(136), 24)
        assert blocks > 1
        return scheme.R([x - Q if x > 1 else x for x in c])

    accepted = refused = 0
    for n in range(count):
        msg = rng.randbytes(rng.choice([0, 32, 32, 69, 70, 300]))
        scheme.R.sample_in_ball = sample
        try:
            sig = scheme._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        finally:
            scheme.R.sample_in_ball = standard
        data = hinted(name, xpk, sig + msg, block=24, program=program)
        assert mldsa_hint.verify_h(program, data, block=24), "the changed scheme does not verify its own signature"
        tk.answer(code, data, True, "%s with blocks of 24 bytes, seed %r, case %d" % (name, seed, n), accounts)
        accepted += 1
        for _ in range(3):
            other = bytearray(data)
            at = rng.choice([xb + rng.randrange(sb), xb + sb + rng.randrange(hb), xb + sb + hb + rng.randrange(len(msg)) if msg else xb])
            other[at] ^= 1 << rng.randrange(8)
            want = mldsa_hint.verify_h(program, bytes(other), block=24)
            tk.answer(code, bytes(other), want, "%s with blocks of 24 bytes, seed %r, case %d, the byte %d changed" % (name, seed, n, at), accounts)
            refused += not want
    return name, accepted, refused


# ---------------------------------------------------------------- inputs changed at random

def hint_changed(name, rng, xpk, sig, hint, msg, others, program=None):
    """A hint that is not the one of the input, and what was done. `program`: as for `hinted`."""
    ctb = mldsa.PARAMS[name][6]
    r, hb = 200 - ctb, len(hint)
    cuts = {"R*": (0, r), "mu*": (r, r + 64), "O*": (r + 64, hb)}
    kind = rng.randrange(8)
    b = bytearray(hint)
    if kind < 3:
        for _ in range(rng.choice([1, 1, 1, 2, 5])):
            b[rng.randrange(hb)] ^= 1 << rng.randrange(8)
        return "bits of the hint", bytes(b)
    if kind == 3:
        part = rng.choice(sorted(cuts))
        a, z = cuts[part]
        b[a:z] = rng.randbytes(z - a)
        return "a part of the hint random", bytes(b)
    if kind == 4:
        part = rng.choice(sorted(cuts))
        a, z = cuts[part]
        b[a:z] = bytes(z - a) if rng.randrange(2) else bytes([255]) * (z - a)
        return "a part of the hint zeros or ones", bytes(b)
    if kind == 5:
        part = rng.choice(sorted(cuts))
        a, z = cuts[part]
        other = mldsa_hint.hint(program or name, xpk, sig, rng.choice([msg + b"\0", msg[:-1], b"another message"]))
        b[a:z] = other[a:z]
        return "a part of the hint that of another message", bytes(b)
    if kind == 6 and others:
        part = rng.choice(sorted(cuts) + ["all"])
        a, z = cuts.get(part, (0, hb))
        b[a:z] = rng.choice(others)[a:z]
        return "a part of the hint that of another signature", bytes(b)
    b[r:r + 64], b[r + 64:r + 128] = b[r + 64:r + 128], b[r:r + 64]
    return "mu* and the start of O* exchanged", bytes(b)


def fuzz(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "h")).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    pkb, sigb = mldsa.sizes(name)
    xb, sb, hb = sizes(name)
    code, accounts, expanded, tally, hints = pq.code_of(name + "H"), kernels.kernels(name + "H"), {}, {}, []
    for n in range(count):
        kind = rng.randrange(6)
        if kind < 3:
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) != pkb:          # no key to expand: an input that is cut short
                what, want = "the length", False
                data = rng.randbytes(rng.choice([0, 1, xb - 1, xb, xb + sigb - 1, xb + sigb, xb + sigb + hb - 1]))
            else:
                xpk = expanded.setdefault(pk, mldsa_kpk.expand(name, pk))
                want = v.both(name, pk, msg, sig)
                data = hinted(name, xpk, sig + msg)
                assert want == mldsa_hint.verify_h(name, data), "verify_h differs from the references"
        elif kind < 4:
            pk, sk = keys[rng.randrange(len(keys))]
            msg = rng.randbytes(rng.choice([0, 32, 32, 100]))
            sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
            what, xpk, sure = tk.changed(name, rng, expanded.setdefault(pk, mldsa_kpk.expand(name, pk)))
            if sure or tk.below(name, xpk):
                data = hinted(name, xpk, sig + msg)
                want = mldsa_kpk.verify_k(name, xpk, sig, msg)
                assert want == mldsa_hint.verify_h(name, data), "verify_h differs from verify_k"
            else:                       # the kernels' arithmetic on cells that are not below Q is not modeled: any hint, and 0 or 1
                data = xpk + sig + rng.randbytes(hb) + msg
                out, gas = pq.run(code, data, accounts=accounts)
                assert out in (pq.ONE, pq.REFUSED), "%s, seed %r, case %d (%s): %s" % (name, seed, n, what, out)
                what, want = what + ", cells not below Q", out == pq.ONE
        else:
            pk, sk = keys[rng.randrange(len(keys))]
            msg = rng.randbytes(rng.choice([0, 32, 32, 32, 69, 70, 150]))
            sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
            xpk = expanded.setdefault(pk, mldsa_kpk.expand(name, pk))
            hint = mldsa_hint.hint(name, xpk, sig, msg)
            what, other = hint_changed(name, rng, xpk, sig, hint, msg, hints)
            hints.append(hint)
            data = xpk + sig + other + msg
            want = mldsa_hint.verify_h(name, data)
            assert not want or other == hint, "a hint that is not the signature's is accepted by the model"
        tk.answer(code, data, want, "%s, seed %r, case %d (%s)" % (name, seed, n, what), accounts)
        tally[(what, want)] = tally.get((what, want), 0) + 1
    return name, tally


def lacking(name):
    """Without a kernel the call fails; with too little gas it fails or answers 1."""
    vec = next(x for x in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))) if x["name"] == "a message of 32 bytes")
    data = hinted(name, mldsa_kpk.expand(name, bytes.fromhex(vec["pk"])), bytes.fromhex(vec["sig"]) + bytes.fromhex(vec["msg"]))
    code, accounts = pq.code_of(name + "H"), kernels.kernels(name + "H")
    out, full = pq.run(code, data, accounts=accounts)
    assert out == pq.ONE
    assert pq.run(code, data)[0] is None, "an answer without the kernels"
    for address in accounts:
        assert pq.run(code, data, accounts={address: accounts[address]})[0] is None, "an answer with one kernel"
        other = {a: (c if a != address else "5f5ff3") for a, c in accounts.items()}       # in its place, a program that returns nothing
        assert pq.run(code, data, accounts=other)[0] is None, "an answer with another program in the place of a kernel"
        other = {a: (c if a != address else "5f5ffd") for a, c in accounts.items()}       # or that reverts
        assert pq.run(code, data, accounts=other)[0] is None, "an answer with a kernel that reverts"
    limits = sorted({full * i // 40 for i in range(1, 40)} | {full - d for d in (1, 2, 100, 1000, 3000, 10000, 20000, 50000, 60000)})
    for gas in limits:
        out, used = pq.run(code, data, gas=gas, accounts=accounts)
        assert out in (None, pq.ONE), "%s: with %d gas of %d, the answer %s" % (name, gas, full, out)
    assert pq.run(code, data, gas=full, accounts=accounts)[0] == pq.ONE
    return name, full, len(limits)


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    for verifier in ("MLDSA44H", "MLDSA65H", "MLDSA87H"):
        for constant, kernel in kernels.KERNELS[verifier].items():
            assert kernels.named(verifier, constant) == "0x" + kernels.address(kernel).hex(), verifier + " names another " + constant
    print("the hinted verifiers name the kernels of the verifiers with kernels by their addresses")
    workers = 10
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, count, inner in pool.map(standard, NAMES):
            print("%sH: %d vectors of the standard key and %d of the internal interface, with their hints, all answered as they say" % (name, count, inner))
        done = {}
        for name, count, long in pool.map(hashing, [(name, (seed, w), max(cases // 4, 30)) for name in NAMES for w in range(4)]):
            done[name] = tuple(a + b for a, b in zip(done.get(name, (0, 0)), (count, long)))
        for name in NAMES:
            print("%sH: the fingerprints and the four states alone, %d cases (%d with a message of more than one block), all as ref/mldsa_hint.py" % ((name,) + done[name]))
        for name, part, count in pool.map(compared, [(name, seed, part) for name in NAMES for part in ("expected", "state")]):
            print("%sH: the comparison alone, %d bits of %s flipped one at a time, each found or not as it must be" % (
                name, count, "mu*, O*, g1 and g2" if part == "expected" else "the state"))
        total = {}
        for name, tally in pool.map(balls, [(name, (seed, w), max(cases, 100)) for name in NAMES for w in range(4)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
        for name in NAMES:
            said = ", ".join("%s, blocks of %d, %s: %d" % (what, block, "one block" if blocks == 1 else "more blocks", n)
                             for (nm, what, block, blocks), n in sorted(total.items()) if nm == name)
            print("%sH: SampleInBall alone, %d cases, all as ref/mldsa_hint.py (%s)" % (name, sum(n for key, n in total.items() if key[0] == name), said))
        for name, accepted, refused in pool.map(forced, [(name, seed, max(cases // 15, 6)) for name in NAMES]):
            print("%sH with blocks of 24 bytes: %d signatures of the scheme changed that way accepted, %d changed inputs refused" % (name, accepted, refused))
        for name, full, limits in pool.map(lacking, NAMES):
            print("%sH: no answer without a kernel, and none but 1 at %d gas limits below the %d it takes" % (name, limits, full))
        total = {}
        for name, tally in pool.map(fuzz, [(name, (seed, w), cases // workers) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
    for name in NAMES:
        said = ", ".join("%s: %d%s" % (what, n, " accepted" if want else "") for (nm, what, want), n in sorted(total.items()) if nm == name)
        print("%sH: %d cases, all answered as the references do (%s)" % (name, sum(n for (nm, _, _), n in total.items() if nm == name), said))
