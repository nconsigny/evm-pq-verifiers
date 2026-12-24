#!/usr/bin/env python3
"""The expansion of a standard ML-DSA public key on the EVM and the registration of its key contracts
(src/MLDSA44Expand.eas, MLDSA65Expand.eas, MLDSA87Expand.eas; src/MLDSA*ExpandP.eas; src/MLDSA44Register.eas,
MLDSA65Register.eas, MLDSA87Register.eas) against the references: ref/mldsa_register.py says what they answer,
with ref/mldsa_k2pk.py, ref/mldsa_ckey.py and ref/mldsa_pkey.py for the keys and ref/mldsa.py for FIPS 204.

    .venv/bin/python units/test_mldsa_expand.py [public keys for each set, default 300] [seed, default 1]

1. What the programs are made of. The constants of the conversion of a polynomial of ExpandA to its 64 elements
   (src/lib/MLDSAExpandKey2.eas) are computed again here from the zetas of FIPS 204 and the two layers that they
   undo, and are the pushes of units/MLDSAExpandSix.eas, in their order; their four digits are below Q. No
   program has an instruction that writes storage, sends value, calls a contract that is not its kernel or
   destroys itself: MLDSA*Expand call MLDSAForward2 and nothing else, MLDSA*ExpandP call nothing, MLDSA*Register
   call MLDSAForward2, read one code hash and create one contract.
2. The conversion alone (units/MLDSAExpandSix.eas) against ref/mldsa_k2pk.py's `six` of ref/mldsa.py's `intt`:
   coefficients below Q at random, all Q - 1, all 0, one alone, and lanes up to 2^23 - 1, which a stream cannot
   give: the fields are the residues, below Q.
3. The expansion, byte for byte: for each public key, every chunk and the whole key from MLDSA*Expand, and the
   packed key from MLDSA*ExpandP, are the references'; the last 64 bytes of the last chunk, of the whole key and
   of the packed key are hashlib's SHAKE256 of the key. The keys: random bytes (every string is a key); keys of
   a key generation; all bytes zero, all bytes 0xff, all bytes 0x01; t1 all zero and all 1023 under a random rho,
   and each field of t1 0 or 1023 at random; rho zero or 0xff under a random t1. The same kinds of keys are those
   of 6.
4. Keys that are searched for (no bound is lowered): a stream that has a candidate equal to Q, the first that is
   dropped, and one equal to Q - 1, the last that is taken, among those that are read; a dropped candidate that
   is the last of a block, and one that is the first of a block; a stream with three dropped candidates or more.
5. Inputs that are refused: every other value of the last byte, and other lengths. No bytes, and no failure.
6. Other bounds. units/MLDSA*ExpandRejections.eas, whose RejNTTPoly takes a candidate only below 2^22, against
   the references changed the same way (ref/mldsa.py: A_BELOW): streams of 8 to 11 blocks, every group read one
   candidate at a time, the states starting their streams at rounds that differ. And the same programs built
   here with 2^21 (16 to 22 blocks a stream), with 2^23 - 2^17 (one candidate in 64 dropped: 5 blocks, and the
   last coefficients of a polynomial anywhere in a group of 8) and with 2^23 (nothing dropped).
7. The registration, the program at its own address and each run from the state that the one before left
   (tools/pq.py: `run_at`): the answer is the address of ref/mldsa_register.py's rule, the code there is 0x00
   and the chunk, as tools/keyblob.py makes it; a second registration returns the same address and leaves the
   state as it was; two keys of the same rho have the same first chunks; inputs that are refused, and the
   whole key, return nothing and create nothing; the least limit of gas that registers a chunk is found (it is
   above what the registration uses, CREATE2 being given all but a 64th of what is left), and at limits below
   it the call fails or returns nothing, and nothing is created; with an account that has a nonce at the
   address, nothing is returned; without the kernel there is no answer.
8. End to end: the public key of every vector of vectors/MLDSA44.json (65, 87) that has one, registered, and the
   vector's signature and message given to MLDSA*KC2 and MLDSA*JC2 with the addresses that the registration
   returned (the junctions of ref/mldsa_junctions.py), to MLDSA*K2 and MLDSA*J2 with the whole key that
   MLDSA*Expand returned, and to MLDSA*KP with the key that MLDSA*ExpandP returned: the answer of each is the
   vector's, that of the program on the standard key (src/MLDSA44.eas) and that of ref/mldsa.py. And the same
   for signatures made here, valid and changed (units/mldsa_fuzz.py), against dilithium-py and ref/mldsa.py.
9. Faults: 16 changes of the sources, one at a time (FAULTS), each built here and found by the check that is
   named for it: the keys of 3, the conversion alone, tr alone, a key of 4, or the bound 2^23 - 2^17 of 6. The
   two changes of the bound by one are found by the keys of 4 and by none of the others.
10. The gas of the execution of each program.
"""

import concurrent.futures
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import kernels
import keyblob
import mldsa
import mldsa_ckey
import mldsa_fuzz
import mldsa_junctions
import mldsa_k2pk
import mldsa_pkey
import mldsa_register
import mldsa_vectors as v
import pq
from mldsa import Q, ZETAS

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
W = 1 << 256
M23 = (1 << 23) - 1
FORWARD = {"0x" + kernels.address("MLDSAForward2").hex(): kernels.code("MLDSAForward2").hex()}
LIBS = ("Keccak4y", "MLDSAExpand", "MLDSAExpandKey2", "MLDSAExpandKeyPacked", "MLDSARegister")


# ---------------------------------------------------------------------------------------------------------------
# 1. The constants.

def weights(n):
    """The element n of a polynomial from its coefficients 4 n to 4 n + 3 of the NTT domain: w[k][i] is what the
    coefficient 4 n + i weighs in the coefficient k of the element. The two last layers of Algorithm 41 make of
    (e0, e1, e2, e3), with z = zetas[64 + n]: u0 = e0 + z e2, u1 = e1 + z e3, u2 = e0 - z e2, u3 = e1 - z e3; then,
    with z1 = zetas[128 + 2 n] and z2 = zetas[129 + 2 n]: a0 = u0 + z1 u1, a1 = u0 - z1 u1, a2 = u2 + z2 u3, a3 =
    u2 - z2 u3. This is that, inverted."""
    inv = lambda x: pow(x, -1, Q)
    z, z1, z2, q4 = ZETAS[64 + n], ZETAS[128 + 2 * n], ZETAS[129 + 2 * n], inv(4)
    return [[q4, q4, q4, q4],
            [q4 * inv(z1) % Q, -q4 * inv(z1) % Q, q4 * inv(z2) % Q, -q4 * inv(z2) % Q],
            [q4 * inv(z) % Q, q4 * inv(z) % Q, -q4 * inv(z) % Q, -q4 * inv(z) % Q],
            [q4 * inv(z * z1) % Q, -q4 * inv(z * z1) % Q, -q4 * inv(z * z2) % Q, q4 * inv(z * z2) % Q]]


def constant(w):
    """k = k0 + k1 2^64 + k2 2^128 + k3 2^192, the k_j below Q, such that (V k mod 2^256) mod Q is the sum of the
    a_i w[i] for every V = a0 + a1 2^64 + a2 2^128 + a3 2^192 with the a_i below 2^23."""
    r = pow(2, -192, Q)
    k0 = w[3] * r % Q
    k1 = (w[2] - k0 * pow(2, 128, Q)) * r % Q
    k2 = (w[1] - k0 * pow(2, 64, Q) - k1 * pow(2, 128, Q)) * r % Q
    k3 = (w[0] - k0 - k1 * pow(2, 64, Q) - k2 * pow(2, 128, Q)) * r % Q
    return k0 | k1 << 64 | k2 << 128 | k3 << 192


def instructions(code):
    """The instructions of a code: (opcode, the number that it pushes or None)."""
    out, i = [], 0
    while i < len(code):
        op = code[i]
        n = op - 0x5f if 0x60 <= op <= 0x7f else 0
        out.append((op, int.from_bytes(code[i + 1:i + 1 + n], "big") if n else None))
        i += 1 + n
    return out


def made():
    ks = [[constant(weights(n)[k]) for k in range(4)] for n in range(64)]
    assert all(d < Q for row in ks for k in row for d in [(k >> (64 * j)) & ((1 << 64) - 1) for j in range(4)])
    # the weights are those of the reference: six(intt()) of each coefficient alone
    for n in range(64):
        for i in range(4):
            got = mldsa_k2pk.six(mldsa.intt([int(x == 4 * n + i) for x in range(256)]))
            assert got == [weights(n)[k][i] if m == n else 0 for m in range(64) for k in range(4)]
    pushed = [x for op, x in instructions(bytes.fromhex(pq.code_of("units/MLDSAExpandSix"))) if 0x60 + 19 <= op <= 0x7f]
    want = [ks[0][0]] + [ks[2 * m + (f & 1)][f >> 1] for m in range(31, -1, -1) for f in range(2, 8)]
    assert all(ks[n][0] == ks[0][0] for n in range(64)) and pushed == want and len(set(want)) == 193
    seen = {}
    for name in NAMES:
        for kind in ("Expand", "ExpandP", "Register"):
            code = bytes.fromhex(pq.code_of(name + kind))
            ops = [op for op, x in instructions(code)]
            assert not {0x54, 0x55, 0x5c, 0x5d, 0xf0, 0xf1, 0xf2, 0xf4, 0xff} & set(ops), name + kind      # sload, sstore, tload, tstore, create, call, callcode, delegatecall, selfdestruct
            calls, creates, hashes = ops.count(0xfa), ops.count(0xf5), ops.count(0x3f)
            assert (calls, creates, hashes) == {"Expand": (1, 0, 0), "ExpandP": (0, 0, 0), "Register": (1, 1, 2)}[kind], name + kind
            assert len(code) <= pq.CODE_LIMIT
            seen[name + kind] = len(code)
    return len(want), seen


# ---------------------------------------------------------------------------------------------------------------
# 2. The conversion alone.

def six_input(a):
    """256 coefficients as %ExpandSix reads them: the word at 2016 - 32 n has the coefficients 4 n to 4 n + 3."""
    return b"".join(sum(a[4 * n + i] << (64 * i) for i in range(4)).to_bytes(32, "big") for n in range(63, -1, -1))


def six_alone(args):
    seed, count = args
    rng = random.Random(hashlib.sha256(repr((seed, "six")).encode()).digest())
    code, tally, gas = pq.code_of("units/MLDSAExpandSix"), {}, set()
    for case in range(count):
        kind = case % 8
        if kind == 0:
            what, a = "below Q", [rng.randrange(Q) for _ in range(256)]
        elif kind == 1:
            what, a = "23 bits", [rng.randrange(1 << 23) for _ in range(256)]
        elif kind == 2:
            what, a = "all 2^23 - 1", [M23] * 256
        elif kind == 3:
            what, a = "all Q - 1", [Q - 1] * 256
        elif kind == 4:
            what, a = "the ends", [rng.choice([0, 1, Q - 1, Q, M23]) for _ in range(256)]
        elif kind == 5:
            what, a = "one coefficient", [0] * 256
            a[rng.randrange(256)] = rng.choice([1, Q - 1, M23])
        elif kind == 6:
            what, a = "one element at 2^23 - 1", [0] * 256
            n = rng.randrange(64)
            a[4 * n:4 * n + 4] = [M23] * 4
        else:
            what, a = "zero", [0] * 256
        out, used = pq.run(code, six_input(a))
        want = mldsa_k2pk.poly(mldsa_k2pk.six(mldsa.intt([x % Q for x in a])))[32:]
        assert out == "0x" + want.hex(), "the conversion alone, seed %r, case %d (%s)" % (seed, case, what)
        tally[what] = tally.get(what, 0) + 1
        gas.add(used)
    return tally, gas


# ---------------------------------------------------------------------------------------------------------------
# 3. The expansion.

LIMIT = 200 * 10**6                     # of gas, for a program that is changed and may not end
SOMEWHERE = "0x00000000000000000000000000000000000000e0"


def answer(program, data, accounts=None, limit=None):
    """(the bytes that a program returns, None if the call fails; the gas). `program`: its name, or its code in a
    tuple; `limit`: a limit of gas, which tools/pq.py's `run` does not apply when there are other accounts."""
    code = pq.code_of(program) if isinstance(program, str) else program[0]
    if limit is None:
        out, gas = pq.run(code, data, accounts=accounts)
    else:
        out, gas, left = pq.run_at(SOMEWHERE, data, {**(accounts or {}), SOMEWHERE: code}, gas=limit)
    return (None if out is None else bytes.fromhex(out[2:])), gas


def keys_of(name, rng, count, fixed=True):
    """`count` public keys, (what it is, its bytes): one in two is of random bytes or of a key generation, and the
    others are, as long as there are some left, the keys that are the same at every call if `fixed` (all bytes
    zero, 0xff, 0x01), then keys with a part at an end and the other at random."""
    pkb = mldsa.sizes(name)[0]
    t1 = pkb - 32
    special = [("zero", bytes(pkb)), ("0xff", b"\xff" * pkb), ("0x01", b"\x01" * pkb)] if fixed else []
    special += [("t1 zero", rng.randbytes(32) + bytes(t1)), ("t1 all 1023", rng.randbytes(32) + b"\xff" * t1),
                ("t1 of 0 and 1023", rng.randbytes(32) + sum((1023 * rng.randrange(2)) << (10 * i) for i in range(t1 * 8 // 10)).to_bytes(t1, "little")),
                ("rho zero", bytes(32) + rng.randbytes(t1)), ("rho 0xff", b"\xff" * 32 + rng.randbytes(t1))]
    out = []
    while len(out) < count:
        if len(out) % 2 and special:
            out.append(special.pop(0))
        elif len(out) % 8 == 4:
            out.append(("generated", v.SCHEMES[name]._keygen_internal(rng.randbytes(32))[0]))
        else:
            out.append(("random", rng.randbytes(pkb)))
    return out


def check_key(name, pk, programs=None, limit=None):
    """The answers of the programs for the key pk, each chunk and the whole key, and the packed key, against the
    references: (what differs, None if nothing does; the gas of each answer). What differs is "tr" if it is the
    last 64 bytes alone, which must be hashlib's SHAKE256 of the key. `programs`: (the code of the expansion, that
    of the packed key), those of src/ if not given."""
    n = mldsa_register.count(name)
    expand, pack = programs or (pq.code_of(name + "Expand"), pq.code_of(name + "ExpandP"))
    tr = hashlib.shake_256(pk).digest(64)
    gas, parts = [], []
    for c in range(n + 2):
        data = pk + (bytes([c]) if c <= n else b"\0")
        want = mldsa_register.expanded(name, data) if c <= n else mldsa_register.packed(name, data)
        what = "the chunk %d" % c if c < n else "the whole key" if c == n else "the packed key"
        assert c < n - 1 or want[-64:] == tr
        out, used = answer((expand if c <= n else pack,), data, FORWARD if c <= n else None, limit)
        gas.append(used)
        if out != want:
            only_tr = c >= n - 1 and out is not None and len(out) == len(want) and out[:-64] == want[:-64]
            return "tr" if only_tr else what, gas
        if c < n:
            parts.append(out)
    if b"".join(parts) != mldsa_k2pk.expand(name, pk):
        return "the chunks together", gas
    return None, gas


def expansion(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "expand")).encode()).digest())
    n = mldsa_register.count(name)
    tally, gas, most, dropped = {}, [[] for _ in range(n + 2)], 0, 0
    k, l = mldsa.PARAMS[name][:2]
    for what, pk in keys_of(name, rng, count, fixed=seed[1] == 0):
        differs, used = check_key(name, pk)
        assert differs is None, "%s, seed %r, a key that is %s: %s" % (name, seed, what, differs)
        for c, g in enumerate(used):
            gas[c].append(g)
        tally[what] = tally.get(what, 0) + 1
        for i in range(k):
            for j in range(l):
                took = []
                mldsa.rej_ntt_poly(pk[:32] + bytes([j, i]), took)
                most, dropped = max(most, -(-took[0] // 168)), dropped + took[0] // 3 - 256
    return name, tally, gas, most, dropped


# ---------------------------------------------------------------------------------------------------------------
# 4. Keys that are searched for.

EVERY = sum(1 << (24 * i) for i in range(280))      # the 280 candidates of 5 blocks, as one number


def candidates(seed, blocks=5):
    stream = hashlib.shake_128(seed).digest(168 * blocks)
    return [int.from_bytes(stream[i:i + 3], "little") & M23 for i in range(0, len(stream), 3)]


def has(stream, value, among):
    """Whether one of the first `among` candidates of a stream is `value`."""
    for pattern in (value.to_bytes(3, "little"), (value | 1 << 23).to_bytes(3, "little")):
        at = stream.find(pattern)
        while at != -1 and at < 3 * among:
            if at % 3 == 0:
                return True
            at = stream.find(pattern, at + 1)
    return False


SEARCHED = ("a candidate equal to Q", "a candidate equal to Q - 1", "a dropped candidate that ends a block",
            "a dropped candidate that starts a block", "three dropped candidates in a stream")


def searched(name):
    """For each property, a rho (the first found from a counter) one of whose streams has it, and the check of a key
    of that rho: {what: (the rho, the polynomial)}, and the values of rho that were tried."""
    k, l = mldsa.PARAMS[name][:2]
    pkb = mldsa.sizes(name)[0]
    found, counter = {}, 0
    while set(SEARCHED) - set(found):
        rho = hashlib.sha256(b"%s searched %d" % (name.encode(), counter)).digest()
        counter += 1
        for i in range(k):
            for j in range(l):
                stream = hashlib.shake_128(rho + bytes([j, i])).digest(840)
                for what, value in (("a candidate equal to Q", Q), ("a candidate equal to Q - 1", Q - 1)):
                    if what not in found and has(stream, value, 250):
                        found[what] = (rho, (i, j))
                number = int.from_bytes(stream, "little")
                if not ((number & (M23 * EVERY)) + ((1 << 23) - Q) * EVERY) & ((1 << 23) * EVERY):
                    continue        # no candidate at or above Q
                cs = [(number >> (24 * at)) & M23 for at in range(280)]
                took = read = 0
                while took < 256:
                    took += cs[read] < Q
                    read += 1
                drops = [at for at in range(read) if cs[at] >= Q]
                for what, test in (("a dropped candidate that ends a block", any(at % 56 == 55 for at in drops)),
                                   ("a dropped candidate that starts a block", any(at % 56 == 0 for at in drops if at)),
                                   ("three dropped candidates in a stream", len(drops) >= 3)):
                    if test and what not in found:
                        found[what] = (rho, (i, j))
    rng = random.Random(hashlib.sha256(repr((name, "searched")).encode()).digest())
    for what, (rho, (i, j)) in found.items():
        cs = candidates(rho + bytes([j, i]))
        if what.startswith("a candidate equal"):
            assert (Q if what.endswith("to Q") else Q - 1) in cs[:250]
        differs, gas = check_key(name, rho + rng.randbytes(pkb - 32))
        assert differs is None, "%s, a key with %s: %s" % (name, what, differs)
    return name, found, counter


def special_keys(name, found):
    """A key for each rho that `searched` found: the ones that it checked."""
    rng = random.Random(hashlib.sha256(repr((name, "searched")).encode()).digest())
    return {what: rho + rng.randbytes(mldsa.sizes(name)[0] - 32) for what, (rho, at) in found.items()}


# ---------------------------------------------------------------------------------------------------------------
# 5. Inputs that are refused.

def refused(name):
    pkb = mldsa.sizes(name)[0]
    n = mldsa_register.count(name)
    rng = random.Random(hashlib.sha256(repr((name, "refused")).encode()).digest())
    pk = rng.randbytes(pkb)
    count = 0
    cases = [pk + bytes([c]) for c in range(256)] + [b"", b"\0", pk[:-1], pk, pk[1:] + b"\0", pk + b"\0\0", pk + bytes(32), pk + pk + b"\0", bytes(pkb + 2)]
    for data in cases:
        for kind, accepted in (("Expand", len(data) == pkb + 1 and data[-1] <= n), ("ExpandP", len(data) == pkb + 1 and data[-1] == 0),
                               ("Register", len(data) == pkb + 1 and data[-1] < n)):
            if accepted:
                continue
            out, gas = answer(name + kind, data, FORWARD)
            assert out == b"" and gas < 200, "%s%s: an input that is refused has the answer %r" % (name, kind, out)
            assert {"Expand": mldsa_register.expanded, "ExpandP": mldsa_register.packed}.get(kind, lambda nm, d: b"")(name, data) == b""
            count += 1
    return name, count


# ---------------------------------------------------------------------------------------------------------------
# 6. and 9. Programs built here: another bound, a fault.

def built(name, kind, changes=(), below=None):
    """The code of src/`name``kind`.eas with changes of its sources: (file of src/lib or "program", pattern,
    replacement), each pattern being there once; `below`: another A_BELOW."""
    changes = list(changes) + ([("program", r"#define A_BELOW = Q\b", "#define A_BELOW = %s" % below)] if below else [])
    with tempfile.TemporaryDirectory() as tmp:
        os.mkdir(os.path.join(tmp, "lib"))
        texts = {"program": open(os.path.join(ROOT, "src", name + kind + ".eas")).read()}
        texts.update({lib: open(os.path.join(ROOT, "src", "lib", lib + ".eas")).read() for lib in LIBS})
        for file, pattern, to in changes:
            texts[file], count = re.subn(pattern, to, texts[file])
            assert count == 1, "%s: %r is there %d times" % (file, pattern, count)
        for file, text in texts.items():
            open(os.path.join(tmp, "program.eas" if file == "program" else os.path.join("lib", file + ".eas")), "w").write(text)
        run = subprocess.run([pq.GEAS, "-a", "program.eas"], capture_output=True, text=True, cwd=tmp)
        assert run.returncode == 0 and not run.stderr, run.stdout + run.stderr
        return run.stdout.strip()


BOUNDS = {1 << 22: "below 2^22", 1 << 21: "below 2^21", 1 << 23: "below 2^23, all of them", (1 << 23) - (1 << 17): "below 2^23 - 2^17, 63 in 64"}


def forced_keys(name, below, keys, programs, limit=None):
    """The keys on programs whose RejNTTPoly takes a candidate only below `below`, against the references changed
    the same way: (what differs for each, the blocks of each stream)."""
    k, l = mldsa.PARAMS[name][:2]
    differ, blocks = [], []
    was = mldsa.A_BELOW
    mldsa.A_BELOW = below
    try:
        for pk in keys:
            differ.append(check_key(name, pk, programs, limit)[0])
            blocks += [mldsa.blocks_of(pk[:32] + bytes([j, i])) for i in range(k) for j in range(l)]
    finally:
        mldsa.A_BELOW = was
    return differ, blocks


def forced(args):
    """units/MLDSA*ExpandRejections for 2^22, and a program built here for another bound."""
    name, seed, count, below = args
    rng = random.Random(hashlib.sha256(repr((name, seed, below, "forced")).encode()).digest())
    expand = pq.code_of("units/%sExpandRejections" % name) if below == 1 << 22 else built(name, "Expand", below=str(below))
    keys = keys_of(name, rng, count, fixed=seed[1] == 0)
    differ, blocks = forced_keys(name, below, [pk for what, pk in keys], (expand, built(name, "ExpandP", below=str(below))))
    for (what, pk), differs in zip(keys, differ):
        assert differs is None, "%s, candidates %s, seed %r, a key that is %s: %s" % (name, BOUNDS[below], seed, what, differs)
    return name, below, count, min(blocks), max(blocks)


# ---------------------------------------------------------------------------------------------------------------
# 7. The registration.

def at_of(name):
    return "0x" + keyblob.register_address(name).hex()


def world(name):
    """The accounts before any registration: the kernel, and the program at its address."""
    return {**FORWARD, at_of(name): pq.code_of(name + "Register")}


def codes_of(state):
    """The codes of a state, by address (bytes), as ref/mldsa_register.py has them, but for the programs."""
    return {bytes.fromhex(a[2:]): bytes.fromhex(held["code"] if isinstance(held, dict) else held) for a, held in state.items()}


def register_key(name, pk, state):
    """The key pk registered from `state`: (the addresses, the state after, the gas of each chunk)."""
    given, gas = b"", []
    for c in range(mldsa_register.count(name)):
        out, used, state = pq.run_at(at_of(name), pk + bytes([c]), state)
        assert out is not None and len(out) == 42, "%s: the chunk %d of a key is not registered: %s" % (name, c, out)
        given += bytes.fromhex(out[2:])
        gas.append(used)
    return given, state, gas


def registration(args):
    name, seed, count = args
    rng = random.Random(hashlib.sha256(repr((name, seed, "register")).encode()).digest())
    pkb = mldsa.sizes(name)[0]
    n = mldsa_register.count(name)
    at = at_of(name)
    here = bytes.fromhex(at[2:])
    state, model = world(name), {}
    first, second, limits, shared, least = [[] for _ in range(n)], [[] for _ in range(n)], 0, 0, [None] * n
    keys = [rng.randbytes(pkb) for _ in range(max(count, 2))]
    keys.append(keys[0][:32] + rng.randbytes(pkb - 32))            # the rho of the first, another t1
    for index, pk in enumerate(keys):
        chunks = mldsa_ckey.chunks(name, mldsa_k2pk.expand(name, pk))
        for c in range(n):
            data, runtime = pk + bytes([c]), mldsa_ckey.code(chunks[c])
            want, after = mldsa_register.register(name, here, data, model)
            there = want in model
            assert want == mldsa_register.registered(here, runtime) == keyblob.registered(here, runtime) == mldsa_register.addresses(name, here, pk)[c]
            if not there and index == 0:
                # the least gas with which the chunk is registered: more than what is used, CREATE2 being given all
                # but a 64th of what is left; with less, no address, and nothing created
                full = pq.run_at(at, data, state)[1]
                low, high = full - 1, full + full // 32
                assert pq.run_at(at, data, state, gas=high)[0] == "0x" + want.hex()
                while high - low > 1:
                    mid = (low + high) // 2
                    low, high = (low, mid) if pq.run_at(at, data, state, gas=mid)[0] == "0x" + want.hex() else (mid, high)
                least[c] = (full, high)
                tried = sorted({high * i // 12 for i in range(1, 12)} | {high - d for d in (1, 2, 100, 5000, 30000, 33000, 70000, 200 * len(runtime), 200 * len(runtime) + 40000)} | {full, full - 1})
                for gas in tried:
                    out, used, left = pq.run_at(at, data, state, gas=gas)
                    assert out in (None, "0x") and len(left) == len(state), "%s: with %d gas of %d, %s" % (name, gas, high, out)
                limits += len(tried)
                # an account with a nonce at the address: CREATE2 is refused
                out, used, left = pq.run_at(at, data, {**state, "0x" + want.hex(): {"code": "", "nonce": 1}})
                assert out == "0x" and not left["0x" + want.hex()]["code"]
            out, gas, left = pq.run_at(at, data, state)
            assert out == "0x" + want.hex(), "%s: the address of a chunk is %s" % (name, out)
            assert left["0x" + want.hex()]["code"] == runtime.hex() and codes_of({a: h for a, h in left.items() if a not in world(name)}) == after
            assert len(left) == len(state) + (not there)
            (second if there else first)[c].append(gas)
            shared += there
            again = pq.run_at(at, data, left)
            assert again[0] == out and again[2] == left, "%s: a second registration" % name
            second[c].append(again[1])
            state, model = left, after
        # what is refused creates nothing
        for data in (pk + bytes([n]), pk + b"\xff", pk, pk + b"\0\0", b""):
            out, gas, left = pq.run_at(at, data, state)
            assert out == "0x" and left == state and mldsa_register.register(name, here, data, model) == (b"", model)
        assert mldsa_ckey.key_of(name, [model[a] for a in mldsa_register.addresses(name, here, pk)]) == mldsa_k2pk.expand(name, pk)
    assert shared == n - 1, "the chunks that two keys of the same rho share"
    # without the kernel there is no answer
    assert pq.run_at(at, keys[0] + bytes([n - 1]), {at: pq.code_of(name + "Register")})[0] is None
    return name, len(keys), first, second, limits, shared, least


# ---------------------------------------------------------------------------------------------------------------
# 8. End to end.

def paths(name, pk, sig, msg, keys, state):
    """The answers of the five verifiers that take what the programs made of pk, and of the verifier on the
    standard key: {program: the word answered}. `keys` keeps, by public key, (the addresses that the registration
    returned, the whole key that the expansion returned, the packed key), `state` the accounts, in a list."""
    if pk not in keys:
        given, state[0], gas = register_key(name, pk, state[0])
        whole = answer(name + "Expand", pk + bytes([mldsa_register.count(name)]), FORWARD)[0]
        keys[pk] = (given, whole, answer(name + "ExpandP", pk + b"\0")[0])
    given, whole, packed = keys[pk]
    xpk = mldsa_ckey.key_of(name, [bytes.fromhex(state[0]["0x" + given[20 * c:20 * c + 20].hex()]["code"]) for c in range(len(given) // 20)])
    assert xpk == whole
    junctions = mldsa_junctions.junctions(name, xpk, sig, msg) or bytes(mldsa_junctions.BYTES)
    contracts = {a: held["code"] for a, held in state[0].items() if a != at_of(name)}
    out = {}
    for program, data in ((name + "KC2", given + sig + msg), (name + "JC2", given + sig + junctions + msg), (name + "K2", whole + sig + msg),
                          (name + "J2", whole + sig + junctions + msg), (name + "KP", packed + sig + msg), (name, pk + sig + msg)):
        out[program] = pq.run(pq.code_of(program), data, accounts={**kernels.kernels(program), **(contracts if program.endswith("C2") else {})})[0]
    return out


def end_to_end(args):
    name, seed, count = args
    pkb, sigb = mldsa.sizes(name)
    keys, state, held, not_held = {}, [world(name)], 0, 0
    for vec in json.load(open(os.path.join(ROOT, "vectors", name + ".json"))):
        if "pk" not in vec:
            continue
        pk, sig, msg = (bytes.fromhex(vec[x]) for x in ("pk", "sig", "msg"))
        assert len(pk) == pkb and len(sig) == sigb
        want = pq.ONE if vec["valid"] else pq.REFUSED
        assert mldsa.verify(name, pk, msg, sig) == vec["valid"]
        got = paths(name, pk, sig, msg, keys, state)
        assert all(x == want for x in got.values()), "%s, %s: %r" % (name, vec["name"], got)
        held, not_held = held + vec["valid"], not_held + (not vec["valid"])
    standard = len(keys)
    rng = random.Random(hashlib.sha256(repr((name, seed, "end")).encode()).digest())
    made = [v.SCHEMES[name]._keygen_internal(rng.randbytes(32)) for _ in range(2)]
    tally = {}
    for case in range(count):
        what, pk, sig, msg = mldsa_fuzz.case(name, rng, made)
        if len(pk) != pkb or len(sig) != sigb:      # another length: no key to register, or an input that the paths lay out otherwise
            continue
        valid = v.both(name, pk, msg, sig)
        got = paths(name, pk, sig, msg, keys, state)
        assert all(x == (pq.ONE if valid else pq.REFUSED) for x in got.values()), "%s, seed %r, %s: %r" % (name, seed, what, got)
        tally[(what, valid)] = tally.get((what, valid), 0) + 1
    return name, held, not_held, standard, len(keys) - standard, tally


# ---------------------------------------------------------------------------------------------------------------
# 9. Faults.

SIX = "units/MLDSAExpandSix"
FAULTS = {      # what is changed: (the file, the pattern, what takes its place), and the checks that must find it
    "a root: one constant of the conversion": (("MLDSAExpandKey2", r"push 0x266ffb000000000063ba2800000000006483a6000000000024a2d0\b", "push 0x266ffb000000000063ba2800000000006483a6000000000024a2d1"), ("keys", "six")),
    "the quarter of the conversion": (("MLDSAExpandKey2", r"#define SIX_QUARTER = 0x8163100000000000816310000000000081631000000000077046b\b", "#define SIX_QUARTER = 0x8163100000000000816310000000000081631000000000077046c"), ("keys", "six")),
    "the rejection bound: Q + 1": (("program", r"#define A_BELOW = Q\b", "#define A_BELOW = Q + 1"), ("a candidate equal to Q",)),
    "the rejection bound: Q - 1": (("program", r"#define A_BELOW = Q\b", "#define A_BELOW = Q - 1"), ("a candidate equal to Q - 1",)),
    "8 candidates taken at once without the test of the bound": (("MLDSAExpand", r"push \(M23 \+ 1\) \* EVERY24(\s*;\s*\[)\(M23 \+ 1\) \* EVERY24", r"push 0 * EVERY24\g<1>0 * EVERY24"), ("keys",)),
    "8 taken at once when 7 are left to take": (("MLDSAExpand", r"push 128(\s*;\s*\[)128(,[^\n]*\n\s*add\s*;[^\n]*zlow \+ 64)", r"push 120\g<1>120\2"), ("63 in 64",)),
    "a block of 6 groups": (("MLDSAExpand", r"push KECCAK_A \+ 672(\s*;\s*\[)KECCAK_A \+ 672", r"push KECCAK_A + 576\g<1>KECCAK_A + 576"), ("keys",)),
    "an index byte: the row and the column exchanged": (("MLDSAExpand", r"\n    mod(\s*;[^\n]*\n[^\n]*\n[^\n]*\n[^\n]*\n    )div\b", r"\n    div\1mod"), ("keys",)),
    "SHAKE128's padding": (("MLDSAExpand", r"push 0x1f0000(\s*;\s*\[)0x1f0000", r"push 0x060000\g<1>0x060000"), ("keys",)),
    "the interleaving: two elements of the matrix exchanged": (("MLDSAExpandKey2", r"push CIN \+ 2016(\s*;[^\n]*\n\s*mload\s*;[^\n]*\n\s*)push CIN \+ 1984\b", r"push CIN + 1984\1push CIN + 2016"), ("keys", "six")),
    "the interleaving: the odd elements of t1 from the even ones": (("MLDSAExpandKey2", r"push CIN \+ 32(\s*;\s*\[)CIN \+ 32(,[^\n]*\n\s*add\b)", r"push CIN\g<1>CIN\2"), ("keys",)),
    "the sign of t1": (("MLDSAExpandKey2", r"(push Lanes\(Q\)\s*;[^\n]*\n\s*)sub\b", r"\1add"), ("keys",)),
    "t1 not reduced": (("MLDSAExpandKey2", r"#define BARRETT = \(1 << 56\)/Q \+ 1", "#define BARRETT = 0"), ("keys",)),
    "a byte of tr: SHAKE256's padding": (("MLDSAExpand", r"push 0x1f(\s*;\s*\[)0x1f(\]\s*\n\s*push RB - 1\s*;\s*\[RB - 1, )0x1f\b", r"push 0x06\g<1>0x06\g<2>0x06"), ("tr",)),
    "8 bytes of tr: its lane 7 from the lane 6": (("MLDSAExpand", r"push KECCAK_A \+ 32\*7(\s*;[^\n]*\n\s*mload\s*;[^\n]*\n\s*push 192\b)", r"push KECCAK_A + 32*6\1"), ("tr",)),
    "one block of the key less for tr, and its padding in the key": (("MLDSAExpand", r"#define TR_BLOCKS = PKB/136 \+ 1", "#define TR_BLOCKS = PKB/136"), ("keys",)),
}


def faults(name):
    rng = random.Random(hashlib.sha256(repr((name, "faults")).encode()).digest())
    some = [pk for what, pk in keys_of(name, rng, 12)]
    special = special_keys(name, searched(name)[1])
    polys = [[rng.randrange(Q) for _ in range(256)] for _ in range(4)]
    rare = (1 << 23) - (1 << 17)
    found = {}
    for what, ((file, pattern, to), by) in FAULTS.items():
        programs = (built(name, "Expand", [(file, pattern, to)]), pq.code_of(name + "ExpandP"))
        seen = {}
        for check in by:
            if check == "six":              # the conversion alone, with the same change
                with tempfile.TemporaryDirectory() as tmp:
                    os.mkdir(os.path.join(tmp, "lib"))
                    for lib in LIBS:
                        text = open(os.path.join(ROOT, "src", "lib", lib + ".eas")).read()
                        open(os.path.join(tmp, "lib", lib + ".eas"), "w").write(re.sub(pattern, to, text) if lib == file else text)
                    open(os.path.join(tmp, "six.eas"), "w").write(open(os.path.join(ROOT, "units", "MLDSAExpandSix.eas")).read().replace("../src/lib/", "lib/"))
                    run = subprocess.run([pq.GEAS, "-a", "six.eas"], capture_output=True, text=True, cwd=tmp)
                    assert run.returncode == 0 and not run.stderr, run.stdout + run.stderr
                seen[check] = sum(pq.run(run.stdout.strip(), six_input(a))[0] != "0x" + mldsa_k2pk.poly(mldsa_k2pk.six(mldsa.intt(a)))[32:].hex() for a in polys)
            elif check in ("keys", "tr"):
                differ = [check_key(name, pk, programs, LIMIT)[0] for pk in some]
                assert check == "keys" or all(d in (None, "tr") for d in differ), "a fault of tr that changes more: " + what
                seen[check] = sum(d is not None for d in differ)
            elif check == "63 in 64":       # the same change in a program that drops one candidate in 64
                changed = (built(name, "Expand", [(file, pattern, to)], below=str(rare)), built(name, "ExpandP", below=str(rare)))
                seen[check] = sum(d is not None for d in forced_keys(name, rare, some[:8], changed, LIMIT)[0])
            else:
                seen[check] = int(check_key(name, special[check], programs, LIMIT)[0] is not None)
        assert all(seen.values()), "%s: a fault that is not found, %s: %r" % (name, what, seen)
        if what.startswith("the rejection bound"):      # which the other keys do not find
            assert not any(check_key(name, pk, programs, LIMIT)[0] for pk in some[:6])
        found[what] = seen
    return name, len(some), found


# ---------------------------------------------------------------------------------------------------------------

def mean(values):
    return sum(values) / len(values)


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    for program in sorted(p for p in kernels.KERNELS if p.endswith(("Expand", "Register"))):
        assert kernels.named(program, "FORWARD") == "0x" + kernels.address("MLDSAForward2").hex(), program + " names another FORWARD"
    count, sizes = made()
    print("the %d constants of the conversion are those of the zetas, in the code of units/MLDSAExpandSix; no program writes storage or calls but its kernel; bytes of code: %s" % (
        count, ", ".join("%s %d" % kv for kv in sorted(sizes.items()))))
    workers = 16
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
        tally, gas = {}, set()
        for t, g in pool.map(six_alone, [((seed, w), max(cases, 64) // 4) for w in range(workers)]):
            gas |= g
            for what, n in t.items():
                tally[what] = tally.get(what, 0) + n
        assert len(gas) == 1
        print("the conversion alone: %d polynomials, all as six(intt()) of ref/, %d gas each (%s)" % (sum(tally.values()), min(gas), ", ".join("%s: %d" % kv for kv in sorted(tally.items()))))
        done = list(pool.map(expansion, [(name, (seed, w), cases // workers + 1) for name in NAMES for w in range(workers)]))
        figures = {}
        for name in NAMES:
            mine = [d for d in done if d[0] == name]
            n = mldsa_register.count(name)
            tally = {}
            for d in mine:
                for what, k in d[1].items():
                    tally[what] = tally.get(what, 0) + k
            gas = [[g for d in mine for g in d[2][c]] for c in range(n + 2)]
            figures[name] = gas
            assert max(d[3] for d in mine) == 5
            print("%s: %d public keys, every chunk, the whole key and the packed key byte for byte the references', tr hashlib's (%s); %d candidates dropped, no stream of more than 5 blocks" % (
                name, sum(tally.values()), ", ".join("%s: %d" % kv for kv in sorted(tally.items())), sum(d[4] for d in mine)))
        for name, found, tried in pool.map(searched, NAMES):
            print("%s: keys searched for among %d values of rho, all expanded as the references do (%s)" % (name, tried, ", ".join("%s: A[%d][%d]" % (what, *at) for what, (rho, at) in sorted(found.items()))))
        for name, count in pool.map(refused, NAMES):
            print("%s: %d inputs that are refused, every other last byte and other lengths: no bytes, no failure, for the three programs" % (name, count))
        jobs = [(name, (seed, w), max(cases // 3, 16) // 8 + 1, 1 << 22) for name in NAMES for w in range(8)]
        jobs += [(name, (seed, w), max(cases // 12, 8) // 4 + 1, below) for name in NAMES for below in BOUNDS if below != 1 << 22 for w in range(4)]
        done = list(pool.map(forced, jobs))
        for name in NAMES:
            for below in BOUNDS:
                mine = [d for d in done if d[:2] == (name, below)]
                print("%s with the candidates taken %s%s: %d public keys, every chunk, the whole key and the packed key the references', streams of %d to %d blocks" % (
                    name, BOUNDS[below], " (units/%sExpandRejections)" % name if below == 1 << 22 else "", sum(d[2] for d in mine), min(d[3] for d in mine), max(d[4] for d in mine)))
        registered = {}
        for name, keys, first, second, limits, shared, least in pool.map(registration, [(name, seed, max(cases // 60, 2)) for name in NAMES]):
            registered[name] = (first, second, least)
            print("%s: %d public keys registered, each chunk at the address of the rule with the code of tools/keyblob.py; registered again, the same address and the same state; %d chunk(s) shared by two keys of the same rho; nothing returned nor created for the inputs that are refused, at %d gas limits below what a registration takes, and at an address that has a nonce; no answer without the kernel" % (
                name, keys, shared, limits))
        for name, held, not_held, standard, others, tally in pool.map(end_to_end, [(name, seed, max(cases // 5, 20)) for name in NAMES]):
            said = ", ".join("%s: %d%s" % (what, k, " accepted" if valid else "") for (what, valid), k in sorted(tally.items()))
            print("%s, end to end: %d vectors of vectors/%s.json (%d that hold, %d that do not, %d public keys registered) and %d signatures made here (%d more keys): %sKC2 and %sJC2 on the addresses returned, %sK2 and %sJ2 on the whole key returned, %sKP on the packed key returned and %s on the public key all answer as ref/mldsa.py (%s)" % (
                name, held + not_held, name, held, not_held, standard, sum(tally.values()), others, name, name, name, name, name, name, said))
        for name, keys, found in pool.map(faults, NAMES):
            print("%s, faults: %d found, each by the check named (%s)" % (name, len(found), "; ".join("%s: %s" % (what, ", ".join("%s %d" % kv for kv in seen.items())) for what, seen in found.items())))
    print()
    for name in NAMES:
        n = mldsa_register.count(name)
        gas = figures[name]
        first, second, least = registered[name]
        sizes = mldsa_ckey.sizes(name)
        print("%s, gas of the execution (mean, least to most):" % name)
        for c in range(n):
            print("    MLDSA%sExpand, the chunk %d (%d bytes): %.0f (%d to %d); registered: %.0f (%d to %d), of which %d for the %d bytes of its code at 200 a byte; again: %.0f; a registration that uses %d needs a limit of %d, CREATE2 being given all but a 64th" % (
                name[5:], c, sizes[c], mean(gas[c]), min(gas[c]), max(gas[c]), mean(first[c]), min(first[c]), max(first[c]), 200 * (sizes[c] + 1), sizes[c] + 1, mean(second[c]), least[c][0], least[c][1]))
        print("    MLDSA%sExpand, the whole key (%d bytes): %.0f (%d to %d); the chunks one by one: %.0f; a key registered: %.0f" % (
            name[5:], sum(sizes), mean(gas[n]), min(gas[n]), max(gas[n]), sum(mean(gas[c]) for c in range(n)), sum(mean(first[c]) for c in range(n))))
        print("    MLDSA%sExpandP (%d bytes): %.0f (%d to %d)" % (name[5:], mldsa_pkey.size(name), mean(gas[n + 1]), min(gas[n + 1]), max(gas[n + 1])))
