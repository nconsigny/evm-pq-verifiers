#!/usr/bin/env python3
"""The ML-DSA verifiers on the kernels MLDSAForward2 and MLDSA*Matrix2 (MLDSA44Matrix3 and MLDSA87Matrix3 for the
rows of those sets) against the references: for each set,
src/mldsa/44/geas/MLDSA44K2.eas (the key in the input), MLDSA44H2.eas (the same, with a hint), MLDSA44KC2.eas and
MLDSA44HC2.eas (the key in the code of contracts).

    .venv/bin/python units/test_mldsa_2.py [cases for each set, default 300] [seed, default 1]

They are the verifiers K, H, KC and HC (units/test_mldsa_k.py, test_mldsa_h.py, test_mldsa_c.py) but for the
kernels, which units/test_mldsa_k2.py tests alone, for the key that those take (ref/mldsa_k2pk.py) and for the
places of memory that lib/MLDSAKernels2.eas names. The answer is defined for every key: the models
(`verify_k2`, ref/mldsa_hint.py's `verify_h` and ref/mldsa_ckey.py's `verify_c` for these programs) are compared
on all of them.

1. The verifiers name their kernels by the addresses that tools/kernels.py computes.
2. The key of the other family made this one's (ref/mldsa_rekey.py), which the vectors go through: it is
   ref/mldsa_k2pk.py's `from_k`, polynomial by polynomial, chunk by chunk, with the words that are not read kept.
3. Every vector of the verifiers on a standard key (vectors/MLDSA*.json) whose key is whole, its key expanded,
   on the four programs (with the hint that ref/mldsa_hint.py computes, and with the key in contracts): the
   answer must be the vector's, which is ML-DSA.Verify's. And the vectors of the internal interface
   (vectors/MLDSA*Internal.json: NIST's ACVP cases of that interface and of the external one with any context),
   on units/MLDSA*K2Internal and units/MLDSA*H2Internal, which have PREFIX = 0.
4. Parts alone, where the places are these kernels': the hints and SampleInBall (units/MLDSA*K2Parts, and
   K2Refill with blocks of 24 bytes), as units/test_mldsa_k.py's; the reading of z (units/MLDSA*K2ZDecode), each
   polynomial at the start of its place; the hashing of the hinted verifier (units/MLDSA*H2Parts: the two
   fingerprints, the four states, the comparison bit by bit), its SampleInBall read in the hint
   (units/MLDSA*H2Ball, H2Refill) and the whole of it with blocks of 24 bytes (units/MLDSA*H2Forced): the tests
   of units/test_mldsa_h.py, run on these units.
5. Inputs changed at random, each run on the four programs of its set and answered as the models say:
   - a case of units/mldsa_fuzz.py (a valid key, signature and message, then bits of the key or of the signature,
     the hints, bytes of z, the message or the length changed), its key expanded: the answer must also be that
     of dilithium-py and ref/mldsa.py;
   - a valid input whose expanded key is changed: multiples of Q added to fields, to every field (the same key:
     the signature holds); fields set to any 32 bits; a coefficient plus one; bits flipped; a bit of tr; the
     words that are not read at random (the signature holds); a key of random bytes; random polynomials before
     the t1 and the tr of the key; the key of the other layout as it is (ref/mldsa_kpk.py's: not a key of this
     one);
   - for the hinted programs, a valid input whose hint is changed (units/test_mldsa_h.py's `hint_changed`);
   - for the programs whose key is in code, the contracts changed (units/test_mldsa_c.py's `contracts_changed`:
     a code cut or made longer, none, another first byte, another order, a contract of another key, of random
     bytes, a bit of the key) or an address changed;
   - a key whose t0 is zero (ref/mldsa_p_vectors.py's `key_without_t0`), whose signatures have no hint and end
     with zero bytes: whole, and cut in those bytes, where only the test of the length makes the answer 0;
   - an input cut short.
6. Without its kernels, or with one of the two, or with a program in the place of one that returns nothing,
   that reverts, or that is the ported kernel of the transforms (whose answer is 4,096 bytes), a verifier has no
   answer: the call fails; a verifier whose key is in code answers 0 without the contracts of its key. And with
   less gas than it takes, on a signature that holds: the call fails, or answers 1; it never answers 0. What it
   takes for a message of 32 bytes is, exactly, 35,978, 43,369 and 55,286 gas less than the verifier on the
   ported kernels for the same signature: the kernels' gas, which does not depend on what they are given, and
   the memory of shorter places (which is that to a gas or two for a message of another length).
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
import mldsa_k2pk
import mldsa_kpk
import mldsa_p_vectors
import mldsa_rekey
import mldsa_vectors as v
import pq
import test_mldsa_c as tc
import test_mldsa_h as th
import test_mldsa_k as tk
from mldsa import Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
KINDS = ("K2", "H2", "KC2", "HC2")
TOP = (1 << 32) - 1
# The kernel of the rows of each set: MLDSA44Matrix3 and MLDSA87Matrix3 are the Matrix2 of their sets for whoever
# calls them, with a last stage that takes less (units/test_mldsa_k2.py)
MATRIX = {"MLDSA44": "MLDSA44Matrix3", "MLDSA65": "MLDSA65Matrix2", "MLDSA87": "MLDSA87Matrix3"}
# What a verification of a message of 32 bytes takes less than on the ported kernels, whatever the signature is:
# L + 1 transforms of 10,758 gas for 16,805, K rows of 39,279, 40,405 and 47,625 for 43,335, 41,175 and 48,778,
# and the memory of L + 1 places of 2,048 bytes less (1,895, 2,467 and 3,822)
SAVED = {"MLDSA44": 5 * 6047 + 4 * 4056 + 1895, "MLDSA65": 6 * 6047 + 6 * 770 + 2467, "MLDSA87": 8 * 6047 + 8 * 1153 + 3822}


def inputs(name, xpk, sig, msg, hint=None, held=None, prefix=b"\x00\x00"):
    """For each of the four programs of a set, (input, contracts): the key xpk, or the codes `held` in the place
    of its contracts; the hint computed for the key, or `hint` (none, after what is shorter than a signature)."""
    if hint is None:
        hint = mldsa_hint.hint(name + "H2", xpk, sig, msg, prefix) if len(sig) >= mldsa.sizes(name)[1] else b""
    addresses, state = tc.in_code(name, held if held is not None else mldsa_ckey.codes(name, xpk))
    return {"K2": (xpk + sig + msg, {}), "H2": (xpk + sig + hint + msg, {}), "KC2": (addresses + sig + msg, state), "HC2": (addresses + sig + hint + msg, state)}


def model(name, kind, data, state, prefix=b"\x00\x00", block=136):
    """What the references say that the program answers."""
    if kind.endswith("C2"):
        return mldsa_ckey.verify_c(name + kind, data, state, prefix, block)
    if kind == "H2":
        return mldsa_hint.verify_h(name + kind, data, prefix, block)
    size, sigb = mldsa_k2pk.size(name), mldsa.sizes(name)[1]
    return mldsa_k2pk.verify_k2(name, data[:size], data[size:size + sigb], data[size + sigb:], prefix)


def answer(name, kind, data, state, want, what, code=None):
    accounts = {**kernels.kernels(name + kind), **{"0x" + a.hex(): c.hex() for a, c in state.items() if c}}
    out, gas = pq.run(code or pq.code_of(name + kind), data, accounts=accounts)
    assert out == (pq.ONE if want else pq.REFUSED), "%s%s, %s: %s, expected %s" % (name, kind, what, out, want)


def named():
    for name in NAMES:
        for kind in KINDS:
            for constant, kernel in kernels.KERNELS[name + kind].items():
                assert kernel in ("MLDSAForward2", MATRIX[name])
                assert kernels.named(name + kind, constant) == "0x" + kernels.address(kernel).hex(), name + kind + " names another " + constant
            for unit in {"K2": ("Internal",), "H2": ("Internal", "Forced")}.get(kind, ()):     # the units that call the kernels
                source = open(os.path.join(ROOT, "units", "%s%s%s.eas" % (name, kind, unit))).read()
                assert all("#define %s = 0x%s" % (constant, kernels.address(kernel).hex()) in source for constant, kernel in kernels.KERNELS[name + kind].items())


def rekeyed(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "rekeyed")).encode()).digest())
    k, l = mldsa.PARAMS[name][:2]
    for n in range(count):
        cells = [rng.randrange(Q) for _ in range(256)] if n % 4 else [rng.choice([0, 1, Q - 1]) for _ in range(256)]
        assert mldsa_rekey.elements(cells) == mldsa_k2pk.six(mldsa.intt(cells)), "the two layers and the quarter are not six(intt(..))"
    pk, sk = v.SCHEMES[name]._keygen_internal(rng.randbytes(32))
    xpk = mldsa_kpk.expand(name, pk)
    made = mldsa_rekey.key(name, xpk)
    assert made == mldsa_k2pk.from_k(name, xpk) == mldsa_k2pk.expand(name, pk)
    other = bytearray(xpk)
    for i in range(k * l + k):
        other[1056 * i:1056 * i + 32] = rng.randbytes(32)
    other[-96:-64] = rng.randbytes(32)
    again = mldsa_rekey.key(name, bytes(other))
    assert mldsa_k2pk.unpack(name, again) == mldsa_k2pk.unpack(name, made) and again != made
    assert all(again[1056 * i:1056 * i + 32] == other[1056 * i:1056 * i + 32] for i in range(k * l + k)) and again[-96:] == bytes(other[-96:])
    codes = mldsa_ckey.codes(name, xpk)
    assert [mldsa_rekey.code(name, i, c) for i, c in enumerate(codes)] == mldsa_ckey.codes(name, made)
    assert [mldsa_rekey.code(name, i, c[:-1]) for i, c in enumerate(codes)] == [c[:-1] for c in codes]
    return name, count


def standard(name):
    pkb = mldsa.sizes(name)[0]
    count, inner, expanded = 0, 0, {}
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "input" in vec or len(vec["pk"]) != 2 * pkb:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        xpk = expanded.setdefault(pk, mldsa_k2pk.expand(name, pk))
        for kind, (data, state) in inputs(name, xpk, sig, msg).items():
            assert model(name, kind, data, state) == vec["valid"], "%s%s, %s: the model" % (name, kind, vec["name"])
            answer(name, kind, data, state, vec["valid"], vec["name"])
        count += 1
    codes = {kind: pq.code_of("units/%s%sInternal" % (name, kind)) for kind in ("K2", "H2")}
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + "Internal.json"))):
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        if len(pk) == pkb:
            xpk = expanded.setdefault(pk, mldsa_k2pk.expand(name, pk))
            made = inputs(name, xpk, sig, msg, prefix=b"")
            for kind in ("K2", "H2"):
                assert model(name, kind, made[kind][0], {}, prefix=b"") == vec["valid"], "%s%s internal, %s: the model" % (name, kind, vec["name"])
                answer(name, kind, made[kind][0], {}, vec["valid"], "internal, " + vec["name"], codes[kind])
            inner += 1
    return name, count, inner


def parts(args):
    """The hints and SampleInBall alone: units/test_mldsa_k.py's `parts`, on the units of this family."""
    name, seed, count = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    rng = random.Random(hashlib.sha256(repr((name, seed, "parts")).encode()).digest())
    codes = {136: pq.code_of("units/%sK2Parts" % name), 24: pq.code_of("units/%sK2Refill" % name)}
    xpk, zb = mldsa_k2pk.size(name), 32 * (g1bits + 1) * l
    tally = {}
    for n in range(count):
        block = 24 if n % 4 == 3 else 136
        what, y = tk.hints_case(rng, k, omega)
        ct = rng.randbytes(ctb)
        out, gas = pq.run(codes[block], rng.randbytes(xpk) + ct + rng.randbytes(zb) + y)
        h = mldsa.hint_unpack(y, k, omega)
        if h is None:
            want = "0x"
        else:
            c = tk.ball(ct, tau, block)
            assert block != 136 or c == mldsa.sample_in_ball(ct, tau)
            want = "0x" + tk.packed(c).hex() + b"".join(sum(bit << j for j, bit in enumerate(row)).to_bytes(32, "big") for row in h).hex()
        assert out == want, "%sK2: the hints or SampleInBall differ from ref/mldsa.py, seed %r, case %d (%s, blocks of %d)" % (name, seed, n, what, block)
        key = (what, h is not None)
        tally[key] = tally.get(key, 0) + 1
    return name, tally


def zdecode(args):
    """The reading of z alone: units/test_mldsa_k.py's `zdecode`, each polynomial at the start of its place of 2,048 bytes."""
    name, seed, count = args
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    beta, g1, zb = tau * mldsa.ETA[name], 1 << g1bits, g1bits + 1
    rng = random.Random(hashlib.sha256(repr((name, seed, "z")).encode()).digest())
    code, xpk = pq.code_of("units/%sK2ZDecode" % name), mldsa_k2pk.size(name)
    low, high = beta + 1, 2 * g1 - beta - 1
    refused = 0
    for n in range(count):
        mode = n % 6
        fields = [[rng.randrange(low, high + 1) if mode else rng.randrange(1 << zb) for _ in range(256)] for _ in range(l)]
        if mode in (3, 4):
            fields = [[rng.choice([low, high]) for _ in range(256)] for _ in range(l)]
        if mode in (2, 4):
            fields[rng.randrange(l)][rng.choice([0, 3, 4, 11, 12, 251, 252, 255, rng.randrange(256)])] = rng.choice([low - 1, high + 1, 0, (1 << zb) - 1])
        if mode == 5:
            fields[rng.randrange(l)][rng.randrange(256)] = rng.randrange(1 << zb)
        raw = b"".join(sum(f << (zb * i) for i, f in enumerate(p)).to_bytes(32 * zb, "little") for p in fields)
        out, gas = pq.run(code, rng.randbytes(xpk + ctb) + raw + rng.randbytes(omega + k + 40))
        out = bytes.fromhex(out[2:])
        assert len(out) == 2048 * l + 32
        for j, p in enumerate(fields):
            assert out[2048 * j:2048 * j + 2048] == tk.packed([Q + g1 - f for f in p]), "%sK2: z is not read as BitUnpack reads it, seed %r, case %d" % (name, seed, n)
            assert all(x < 2 * Q for x in [Q + g1 - f for f in p]), "a lane that the kernel of the transforms is not to be given"
        good = all(low <= f <= high for p in fields for f in p)
        assert (int.from_bytes(out[-32:], "big") == 0) == good, "%sK2: the range of z, seed %r, case %d" % (name, seed, n)
        refused += not good
    return name, count, refused


def changed(name, rng, xpk, other):
    """An expanded key of this family changed, and what was changed. `other`: the key of the other layout for
    the same public key."""
    k, l = mldsa.PARAMS[name][:2]
    A, t, tr = mldsa_k2pk.unpack(name, xpk)
    polys = [p for row in A for p in row] + t
    where = lambda: (rng.randrange(k * l + k), rng.randrange(256))
    pack = lambda: mldsa_k2pk.pack(name, [polys[l * i:l * (i + 1)] for i in range(k)], polys[k * l:], tr)
    kind = rng.randrange(13)
    if kind < 3:
        if kind == 0:
            polys = [[x + Q * rng.randrange((TOP - x) // Q + 1) for x in p] for p in polys]
            return "a multiple of Q added to every field", pack()
        if kind == 1:
            polys = [[x + Q * ((TOP - x) // Q) for x in p] for p in polys]
            return "every field at the largest number of its residue", pack()
        for _ in range(rng.choice([1, 3, 40])):
            p, n = where()
            polys[p][n] += Q * rng.randrange(1, (TOP - polys[p][n]) // Q + 1)
        return "a multiple of Q added to fields", pack()
    if kind < 5:
        for _ in range(rng.choice([1, 1, 3, 40])):
            p, n = where()
            polys[p][n] = rng.choice([(polys[p][n] + 1) % Q, rng.randrange(1 << 32), TOP, Q, 0, polys[p][n] + Q + 1])
        return "fields set", pack()
    b = bytearray(xpk)
    if kind < 7:
        for _ in range(rng.choice([1, 1, 2, 6])):
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        return "bits of the expanded key", bytes(b)
    if kind < 8:
        b[len(b) - 64 + rng.randrange(64)] ^= 1 << rng.randrange(8)
        return "tr", bytes(b)
    if kind < 9:
        for p in rng.sample(range(k * l + k + 1), rng.choice([1, 3, k * l + k + 1])):
            b[1056 * p:1056 * p + 32] = rng.randbytes(32)
        return "words that are not read", bytes(b)
    if kind < 10:
        return "a key of random bytes", rng.randbytes(len(xpk))
    if kind < 11:
        return "random polynomials, the tr of the key", rng.randbytes(len(xpk) - 64) + xpk[-64:]
    if kind < 12:
        size = 1056 * k * l
        return "a random matrix, the last polynomials and the tr of the key", rng.randbytes(size) + xpk[size:]
    return "the key of the other layout, as it is", other


def fuzz(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "2")).encode()).digest())
    keys = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    k, l, tau, g1bits, g2, omega, ctb = mldsa.PARAMS[name]
    pkb, sigb = mldsa.sizes(name)
    xb, hb, n_codes = mldsa_k2pk.size(name), mldsa_hint.size(name), len(mldsa_ckey.sizes(name))
    expanded, tally, hints = {}, {}, []
    # a key whose t0 is zero, its matrix chosen for that (it is not ExpandA of its rho): as an expanded key of
    # the other family, with NTT(t1 2^13) and H(pk), made this family's
    bare, pk0, sk0, A0 = mldsa_p_vectors.key_without_t0(name, repr(seed).encode())
    t0 = [mldsa.ntt([x << mldsa.D for x in mldsa.bits_le(pk0[32 + 320 * i:32 + 320 * (i + 1)], 10, 256)]) for i in range(k)]
    key0 = mldsa_rekey.key(name, mldsa_kpk.pack(name, A0, t0, hashlib.shake_256(pk0).digest(64)))
    ported = {pk: mldsa_kpk.expand(name, pk) for pk, sk in keys}

    def key_of(pk):
        return expanded.setdefault(pk, mldsa_k2pk.expand(name, pk))

    def run(what, made, want=None, only=KINDS):
        """The case on the programs `only`: made[kind] = (input, contracts). Each must answer as its model, and
        as `want` if it is given. What the models say, by program."""
        said = {}
        for kind in only:
            data, state = made[kind]
            said[kind] = model(name, kind, data, state)
            assert want is None or said[kind] == want, "%s%s, seed %r (%s): the model says %s" % (name, kind, seed, what, said[kind])
            answer(name, kind, data, state, said[kind], "seed %r (%s)" % (seed, what))
            tally[(kind, what, said[kind])] = tally.get((kind, what, said[kind]), 0) + 1
        return said

    for case in range(count):
        kind = rng.randrange(12)
        if kind < 3:
            what, pk, sig, msg = mldsa_fuzz.case(name, rng, keys)
            if len(pk) != pkb:          # no key to expand: inputs that are cut short
                xpk = key_of(keys[0][0])
                whole = inputs(name, xpk, v.SCHEMES[name]._sign_internal(keys[0][1], b"\0\0", bytes(32)), b"")
                cut = {}
                for program, (data, state) in whole.items():
                    start = 20 * n_codes if program.endswith("C2") else xb
                    least = start + sigb + (hb if program.startswith("H") else 0)
                    cut[program] = (data[:rng.choice([0, 1, 19, start - 1, start, start + sigb - 1, least - 1, rng.randrange(least)])], state)
                run("the length", cut, False)
                continue
            run(what, inputs(name, key_of(pk), sig, msg), v.both(name, pk, msg, sig))
            continue
        pk, sk = keys[rng.randrange(len(keys))]
        msg = rng.randbytes(rng.choice([0, 32, 32, 32, 69, 70, 100]))
        sig = v.SCHEMES[name]._sign_internal(sk, b"\0\0" + msg, rng.randbytes(32))
        xpk = key_of(pk)
        if kind < 7:
            what, other = changed(name, rng, xpk, ported[pk])
            same = what in ("a multiple of Q added to every field", "every field at the largest number of its residue", "a multiple of Q added to fields", "words that are not read")
            said = run(what, inputs(name, other, sig, msg), True if same else None)
            assert len(set(said.values())) == 1, "the models of the four programs differ on a key (%s)" % what
        elif kind < 9:
            hint = mldsa_hint.hint(name + "H2", xpk, sig, msg)
            what, other = th.hint_changed(name, rng, xpk, sig, hint, msg, hints, program=name + "H2")
            hints.append(hint)
            made = inputs(name, xpk, sig, msg, hint=other)
            assert other == hint or not model(name, "H2", *made["H2"]), "a hint that is not the signature's is accepted by the model"
            run(what, made, only=("H2", "HC2"))
        elif kind < 11:
            codes = mldsa_ckey.codes(name, xpk)
            others = mldsa_ckey.codes(name, key_of(keys[1][0] if pk == keys[0][0] else keys[0][0]))
            what, held, sure = tc.contracts_changed(name, rng, codes, others)
            made = inputs(name, xpk, sig, msg, held=held)
            if rng.randrange(8) == 0:   # and an address that is no contract's: one bit of it changed
                at = rng.randrange(20 * n_codes)
                made = {program: (data[:at] + bytes([data[at] ^ (1 << rng.randrange(8))]) + data[at + 1:], state) for program, (data, state) in made.items()}
                what = "a bit of an address"
            run(what, made, only=("KC2", "HC2"))
        else:
            # a key whose signatures have no hint, and end with zero bytes: whole, or cut in those bytes
            msg = rng.randbytes(rng.choice([0, 0, 0, 32]))
            sig = bare._sign_internal(sk0, b"\0\0" + msg, rng.randbytes(32))
            assert sig[-omega - k:] == bytes(omega + k) and bare._verify_internal(pk0, b"\0\0" + msg, sig)
            less = 0 if msg else rng.choice([0, 1, 1, 1, 2, rng.randrange(1, omega + k)])
            made = inputs(name, key0, sig, msg)
            if less:
                made = {program: (data[:len(data) - less], state) for program, (data, state) in made.items() if program in ("K2", "KC2")}
            run("a key whose t0 is zero, a signature without hints" + (", the input cut in its zero bytes" if less else ""), made, not less, only=tuple(made))
    return name, tally


def lacking(name):
    """Without a kernel the call fails, and with the kernels of the other family in their place; without the
    contracts of its key a verifier answers 0; with too little gas it fails or answers 1."""
    vec = next(x for x in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))) if x["name"] == "a message of 32 bytes")
    xpk = mldsa_k2pk.expand(name, bytes.fromhex(vec["pk"]))
    made = inputs(name, xpk, bytes.fromhex(vec["sig"]), bytes.fromhex(vec["msg"]))
    forward = pq.code_of("MLDSAForward")    # the ported kernel of the transforms: it returns 4,096 bytes
    # the same input for the verifiers on the ported kernels: their key for the same public key
    other = mldsa_kpk.expand(name, bytes.fromhex(vec["pk"]))
    addresses, state = tc.in_code(name, mldsa_ckey.codes(name, other))
    ported = {"K2": (other + made["K2"][0][len(xpk):], {}), "H2": (other + made["H2"][0][len(xpk):], {}),
              "KC2": (addresses + made["KC2"][0][len(addresses):], state), "HC2": (addresses + made["HC2"][0][len(addresses):], state)}
    out = []
    for kind in KINDS:
        data, state = made[kind]
        held = {"0x" + a.hex(): c.hex() for a, c in state.items()}
        code, accounts = pq.code_of(name + kind), kernels.kernels(name + kind)
        answered, full = pq.run(code, data, accounts={**accounts, **held})
        assert answered == pq.ONE
        before = pq.run(pq.code_of(name + kind[:-1]), ported[kind][0], accounts={**kernels.kernels(name + kind[:-1]), **{"0x" + a.hex(): c.hex() for a, c in ported[kind][1].items()}})
        assert before[0] == pq.ONE and before[1] - full == SAVED[name], "%s%s takes %d gas less than %s%s, not %d" % (name, kind, before[1] - full, name, kind[:-1], SAVED[name])
        assert pq.run(code, data, accounts=held)[0] is None, "an answer without the kernels"
        for kernel in kernels.KERNELS[name + kind].values():
            address = "0x" + kernels.address(kernel).hex()
            assert pq.run(code, data, accounts={**held, address: accounts[address]})[0] is None, "an answer with one kernel"
            for other in ("5f5ff3", "5f5ffd") + ((forward,) if kernel == "MLDSAForward2" else ()):      # in its place: a program that returns nothing, one that reverts, the ported kernel
                assert pq.run(code, data, accounts={**accounts, **held, address: other})[0] is None, "an answer with another program in the place of a kernel"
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
    print("the twelve verifiers name MLDSAForward2 and %s by their addresses" % ", ".join(MATRIX.values()))
    workers = 10
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        for name, count in pool.map(rekeyed, [(name, seed, max(cases // 10, 20)) for name in NAMES]):
            print("%s: the key of the other family made this one's: %d polynomials as six(intt(..)), a key as from_k, its chunks, the words that are not read kept" % (name, count))
        for name, count, inner in pool.map(standard, NAMES):
            print("%s: %d vectors of the standard key on K2, H2, KC2 and HC2, and %d of the internal interface on K2 and H2, all answered as they say" % (name, count, inner))
        total = {}
        for name, tally in pool.map(parts, [(name, (seed, w), max(cases, 100)) for name in NAMES for w in range(4)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
        for name in NAMES:
            print("%sK2: the hints and SampleInBall alone, %d cases, a quarter with blocks of 24 bytes, all as ref/mldsa.py (%d refused)" % (
                name, sum(n for key, n in total.items() if key[0] == name), sum(n for key, n in total.items() if key[0] == name and not key[2])))
        done = {}
        for name, count, refused in pool.map(zdecode, [(name, (seed, w), max(cases // 2, 60)) for name in NAMES for w in range(4)]):
            done[name] = tuple(a + b for a, b in zip(done.get(name, (0, 0)), (count, refused)))
        for name in NAMES:
            print("%sK2: z alone on %d signatures' worth of polynomials, read as BitUnpack reads them, every lane below 2 Q, %d with a field out of range and found so" % ((name,) + done[name]))
        done = {}
        for name, count, long in pool.map(th.hashing, [(name, (seed, w), max(cases // 4, 30), "H2") for name in NAMES for w in range(4)]):
            done[name] = tuple(a + b for a, b in zip(done.get(name, (0, 0)), (count, long)))
        for name in NAMES:
            print("%sH2: the fingerprints and the four states alone, %d cases (%d with a message of more than one block), all as ref/mldsa_hint.py" % ((name,) + done[name]))
        for name, part, count in pool.map(th.compared, [(name, seed, part, "H2") for name in NAMES for part in ("expected", "state")]):
            print("%sH2: the comparison alone, %d bits of %s flipped one at a time, each found or not as it must be" % (
                name, count, "mu*, O*, g1 and g2" if part == "expected" else "the state"))
        total = {}
        for name, tally in pool.map(th.balls, [(name, (seed, w), max(cases, 100), "H2") for name in NAMES for w in range(4)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
        for name in NAMES:
            print("%sH2: SampleInBall alone, %d cases, all as ref/mldsa_hint.py (%d that go on with computed blocks)" % (
                name, sum(n for key, n in total.items() if key[0] == name), sum(n for key, n in total.items() if key[0] == name and key[3] > 1)))
        for name, accepted, refused in pool.map(th.forced, [(name, seed, max(cases // 15, 6), "H2") for name in NAMES]):
            print("%sH2 with blocks of 24 bytes: %d signatures of the scheme changed that way accepted, %d changed inputs refused" % (name, accepted, refused))
        for done in pool.map(lacking, NAMES):
            for program, full, limits in done:
                print("%s: no answer without a kernel%s, and none but 1 at %d gas limits below the %d it takes, which is %d less than %s" % (
                    program, "; 0 without the contracts of its key" if program.endswith("C2") else "", limits, full, SAVED[program[:7]], program[:-1]))
        total = {}
        for name, tally in pool.map(fuzz, [(name, (seed, w), cases // workers) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
    for name in NAMES:
        for kind in KINDS:
            mine = {key[2:]: n for key, n in total.items() if key[:2] == (name, kind)}
            said = ", ".join("%s: %d%s" % (what, n, " accepted" if want else "") for (what, want), n in sorted(mine.items()))
            print("%s%s: %d cases, all answered as the references do (%s)" % (name, kind, sum(mine.values()), said))
