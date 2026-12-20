#!/usr/bin/env python3
"""Writes vectors/SHRINCS.json. Nothing here is random: the keys are made from fixed seeds, the signatures are the
deterministic ones, and what is drawn is drawn from SHAKE-256.

Three sources:

  - the reference implementation of the specification, impl/shrincs.py of github.com/SHRINCS/shrincs-bip at
    BIP_COMMIT (BIP 363, draft 0.2.0), which is downloaded once and must be the pinned file. It makes the keys
    and signs. Its own valid signatures (tools/gen_test_vectors.py there) are made again here, from the same
    inputs, and are the official ones: the file that they make has the fingerprint that the repository
    publishes, vectors/signatures_valid.csv.fp. They all have an empty context, the only one that the verifier
    takes.
  - `path_key` and `path_sign` below, which make a stateful key whose tree is a single one-time key and the
    siblings of its ancestors, at any height and any index: the reference implementation makes two shapes of
    trees only, in which an index of more than a byte takes a tree of more than 2^8 one-time keys. Its
    verification does not know of shapes, and must accept these signatures.
  - ref/shrincs.py, this repository's own reading of the specification: every vector's `valid` is what the
    reference implementation's shrincs_verify says of the signature that the first byte announces, and
    ref/shrincs.py must say the same.

The vectors that are not valid each change one thing of a valid one: see `tampered`.
"""

import csv
import hashlib
import importlib.util
import io
import json
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref"))
import shrincs as ref

BIP_COMMIT = "72c56c18557e030ac49fe7ade8ba054685540d03"
BIP_URL = "https://raw.githubusercontent.com/SHRINCS/shrincs-bip/%s/impl/shrincs.py" % BIP_COMMIT
BIP_SHA256 = "cd481acc116bab3ada824498389e76735ca4a8f0beccfa7ee0fb8ab22228778a"
BIP_FILE = os.path.join(ROOT, ".scratch", "shrincs", "dl", "shrincs_bip.py")
BIP_VALID_FP = "7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279"    # vectors/signatures_valid.csv.fp

N = ref.N

# the inputs of the reference's valid signatures: (what it is, secret key, state counter), all of b"hello"
UXMSS6 = "9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a96000608aaad9493ab2c607c3c3addfa746b6b"
BXMSS5 = "659f1db58b8e2d879fc3915ba778c93b62262cbc144bf4707d0705780ba2e2e8fd88bc133af444b91aa77bcd01bd27dda8750154f486a3e00a563d51d96729ad0105d5dab9e1d2e67006791e40f0a8e5f1a9"
UXMSS255 = "da5224d25101b32ec768fe5d206ec439c1fd6eedad5b4f07ead77a8a36b1158b18c9d2e2458f0582e6c6b00c8730d32e4f1e1570c8dba6513f40863fb1182bd000ff3f9abe47a311611b9c19528571e21f23"
OFFICIAL = [
    ("unbalanced tree of depth 6, first leaf", UXMSS6, 0),
    ("unbalanced tree of depth 6, third leaf", UXMSS6, 2),
    ("balanced tree of depth 5, 23rd leaf", BXMSS5, 22),
    ("stateless", UXMSS6, None),
    ("unbalanced tree of depth 255, 65th leaf", UXMSS255, 64),
    ("unbalanced tree of depth 255, 255th leaf", UXMSS255, 254),
]


def bip():
    """The reference implementation, as a module."""
    if not os.path.exists(BIP_FILE):
        os.makedirs(os.path.dirname(BIP_FILE), exist_ok=True)
        with urllib.request.urlopen(BIP_URL) as page:
            open(BIP_FILE, "wb").write(page.read())
    assert hashlib.sha256(open(BIP_FILE, "rb").read()).hexdigest() == BIP_SHA256, "not the pinned impl/shrincs.py"
    spec = importlib.util.spec_from_file_location("shrincs_bip", BIP_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def drawn(label, size):
    return hashlib.shake_256(label if isinstance(label, bytes) else label.encode()).digest(size)


def official(impl):
    """The reference's valid signatures, (what, pk, sig, msg), and the fingerprint of the file they are published in."""
    out, rows = [], []
    for what, seckey, counter in OFFICIAL:
        sk = bytes.fromhex(seckey)
        pk = impl.shrincs_pubkey_from_seckey(sk)
        sig = impl.shrincs_sign(b"hello", b"", sk, counter, None)
        rows.append([seckey, pk.hex(), b"hello".hex(), "", "", "" if counter is None else counter, sig.hex()])
        out.append((what, pk, sig, b"hello"))
    text = io.StringIO(newline="")
    w = csv.writer(text)
    w.writerow(["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"])
    w.writerows(rows)
    return out, hashlib.sha256(text.getvalue().encode()).hexdigest()


def chain(seed, height, index, number, v, start, stop):
    for step in range(start, stop):
        v = ref.T(seed, ref.adrs(height, index, ref.C_HASH, 0, number, step), v)
    return v


def path_key(label, height, index):
    """A key whose stateful tree has a one-time key at `height` and `index`, and drawn siblings above it: the public
    key, and what path_sign takes. `index` is not held below 2^(255 - height): what is made of one that is not is
    what a verifier that does not look at it accepts."""
    seed, sl_root = drawn(label + " seed", N), drawn(label + " sl_root", N)
    secrets = [drawn("%s secret %d" % (label, i), N) for i in range(ref.CHAINS)]
    siblings = drawn(label + " siblings", N * (ref.HEIGHT - height))
    ends = b"".join(chain(seed, height, index, i, secrets[i], 0, 15) for i in range(ref.CHAINS))
    node = ref.T(seed, ref.adrs(height, index, ref.C_PK), ends)
    sf_root = ref.climb(seed, node, index, siblings, lambda level, at: ref.adrs(height + level, at, ref.C_TREE))
    return seed + sl_root + sf_root, (seed, sl_root, sf_root, height, index, secrets, siblings, label)


def path_sign(key, msg, first=0):
    """The signature of `msg` by the one-time key of a `path_key`, with the first counter from `first` that gives
    digits of the sum that is asked."""
    seed, sl_root, sf_root, height, index, secrets, siblings, label = key
    R = drawn(label.encode() + b" R " + msg, N)
    leaf = bytes([height]) + index.to_bytes(8, "big")
    digest = ref.sha(R + seed + ref.sha(R + seed + sf_root + leaf + bytes(2) + sl_root + msg) + leaf)
    for counter in range(first, 2**16):
        d = ref.digits(ref.sha(seed + bytes(48) + ref.adrs(height, index, ref.C_GRIND)[:10] + digest + bytes(8) + counter.to_bytes(2, "big"))[:N], ref.CHAINS)
        if sum(d) == ref.SUM:
            break
    values = b"".join(chain(seed, height, index, i, secrets[i], 0, d[i]) for i in range(ref.CHAINS))
    return bytes([height]) + R + index.to_bytes(ref.sf_index_bytes(height), "big") + counter.to_bytes(2, "big") + values + siblings


def flipped(data, at, bit=0):
    out = bytearray(data)
    out[at] ^= 1 << bit
    return bytes(out)


def tampered(pk, sig, msg):
    """What is made of a valid (pk, sig, msg): (name, pk, sig, msg), each with one change. A bit is flipped in each
    part of the signature that the verification reads differently."""
    out = [("R, first bit", pk, flipped(sig, 1, 7), msg), ("R, last bit", pk, flipped(sig, N), msg)]
    if sig[0] == ref.HEIGHT:
        fors, ht, xmss = 1 + N, 1 + N * (1 + ref.K * (ref.A + 1)), N * (ref.LEN + ref.HP)
        out += [
            ("FORS secret of tree 0", pk, flipped(sig, fors + 3, 2), msg),
            ("FORS secret of the last tree", pk, flipped(sig, fors + (ref.K - 1) * (ref.A + 1) * N + N - 1), msg),
            ("FORS path of tree 0, level 0", pk, flipped(sig, fors + N, 7), msg),
            ("FORS path of tree 5, level 7", pk, flipped(sig, fors + 5 * (ref.A + 1) * N + 8 * N + 5, 4), msg),
            ("FORS path of the last tree, last level", pk, flipped(sig, ht - 1), msg),
        ]
        for layer in (0, 2, ref.LAYERS - 1):
            at = ht + layer * xmss
            out += [
                ("layer %d, value of chain 0" % layer, pk, flipped(sig, at, 7), msg),
                ("layer %d, value of chain 17" % layer, pk, flipped(sig, at + N * 17 + N - 1), msg),
                ("layer %d, value of the last chain" % layer, pk, flipped(sig, at + N * (ref.LEN - 1) + 1, 3), msg),
                ("layer %d, path, level 0" % layer, pk, flipped(sig, at + N * ref.LEN, 6), msg),
                ("layer %d, path, last level" % layer, pk, flipped(sig, at + xmss - 1), msg),
            ]
        out.append(("the first byte one less: a stateful signature of depth 1, and a message", pk, flipped(sig, 0), msg))
    else:
        size = ref.sf_index_bytes(sig[0])
        counter, chains, path = 1 + N + size, 1 + N + size + 2, 1 + N + size + 2 + N * ref.CHAINS
        out += [
            ("index, last bit", pk, flipped(sig, counter - 1), msg),
            ("index, first bit", pk, flipped(sig, 1 + N, 7), msg),
            ("counter, last bit", pk, flipped(sig, counter + 1), msg),
            ("counter, first bit", pk, flipped(sig, counter, 7), msg),
            ("value of chain 0", pk, flipped(sig, chains, 7), msg),
            ("value of chain 15", pk, flipped(sig, chains + N * 15 + N - 1), msg),
            ("value of the last chain", pk, flipped(sig, chains + N * (ref.CHAINS - 1) + 1, 3), msg),
            ("path, level 0", pk, flipped(sig, path, 6), msg),
            ("path, last level", pk, flipped(sig, len(sig) - 1), msg),
            ("the first byte one more: the last sibling is in the message", pk, bytes([sig[0] + 1]) + sig[1:], msg),
            ("the first byte one less: a sibling is taken from the message", pk, bytes([sig[0] - 1]) + sig[1:], msg + bytes(N)),
            ("the first byte 255: stateless", pk, b"\xff" + sig[1:], msg + bytes(ref.SL_SIG)),
        ]
    out += [
        ("PK.seed, first bit", flipped(pk, 0, 7), sig, msg),
        ("PK.seed, last bit", flipped(pk, N - 1), sig, msg),
        ("sl_root, first bit", flipped(pk, N, 7), sig, msg),
        ("sl_root, last bit", flipped(pk, 2 * N - 1), sig, msg),
        ("sf_root, first bit", flipped(pk, 2 * N, 7), sig, msg),
        ("sf_root, last bit", flipped(pk, 3 * N - 1), sig, msg),
        ("sl_root and sf_root exchanged", pk[:N] + pk[2 * N:] + pk[N:2 * N], sig, msg),
        ("message, first bit", pk, sig, flipped(msg, 0, 7)),
        ("message, last bit", pk, sig, flipped(msg, len(msg) - 1)),
        ("message, one byte more", pk, sig, msg + b"\x00"),
        ("message, one byte less", pk, sig, msg[:-1]),
        ("message, two zero bytes before", pk, sig, b"\x00\x00" + msg),
        ("no message", pk, sig, b""),
    ]
    return out


def vectors():
    impl = bip()
    out = []

    def says(data):
        """The reference implementation's answer on pk || sig || msg, the signature being the one that its first
        byte announces."""
        size = ref.split(data[3 * N:])
        return size is not None and impl.shrincs_verify(data[3 * N + size:], data[3 * N:][:size], b"", data[:3 * N])

    def add(label, pk, sig, msg, valid=None):
        answer = says(pk + sig + msg)
        assert answer == ref.verify_input(pk + sig + msg), label
        assert valid is None or answer == valid, label
        out.append({"name": label, "pk": pk.hex(), "sig": sig.hex(), "msg": msg.hex(), "valid": answer})

    def whole(label, data, valid=None):
        answer = says(data)
        assert answer == ref.verify_input(data), label
        assert valid is None or answer == valid, label
        out.append({"name": label, "input": data.hex(), "valid": answer})

    signatures, fingerprint = official(impl)
    assert fingerprint == BIP_VALID_FP, "not the valid signatures that the specification publishes"
    for what, pk, sig, msg in signatures:
        add("BIP 363: " + what, pk, sig, msg, valid=True)

    # the reference's keys and signatures: two shapes of trees, and messages whose lengths are at the ends of the
    # blocks of the first hash of the digest, which is of 75 bytes and the message (stateful), or 66 (stateless)
    keys = {}
    for shape, depth in ((0, 12), (1, 3), (1, 10)):
        sk, pk = impl.shrincs_keygen(drawn("PQverifiers SHRINCS key %d %d" % (shape, depth), 48), bytes([shape, depth]))
        keys[shape, depth] = (sk, pk)

    def sign(key, counter, size, ctx=b""):
        sk, pk = keys[key]
        msg = drawn("message %d" % size, size)
        sig = impl.shrincs_sign(msg, ctx, sk, counter, None)
        assert impl.shrincs_verify(msg, sig, ctx, pk)
        return pk, sig, msg

    stateful = []
    for key, counter, size in (((0, 12), 0, 0), ((0, 12), 1, 1), ((0, 12), 7, 32), ((0, 12), 8, 64 - 9 - 75 % 64), ((0, 12), 11, 64 - 9 - 75 % 64 + 1),
                               ((0, 12), 12, 64 - 75 % 64), ((1, 3), 0, 2 * 64 - 9 - 75 + 1), ((1, 3), 7, 1000), ((1, 10), 0, 32), ((1, 10), 255, 32),
                               ((1, 10), 256, 32), ((1, 10), 1023, 32)):
        pk, sig, msg = sign(key, counter, size)
        add("%s tree of depth %d, leaf %d, a message of %d bytes" % (("unbalanced", "balanced")[key[0]], key[1], counter, size), pk, sig, msg, valid=True)
        stateful.append((pk, sig, msg))
    stateless = []
    for key, size in (((0, 12), 0), ((1, 3), 32), ((1, 10), 64 - 9 - 66 % 64), ((0, 12), 64 - 9 - 66 % 64 + 1), ((1, 3), 1000)):
        pk, sig, msg = sign(key, None, size)
        add("stateless, key %d %d, a message of %d bytes" % (key + (size,)), pk, sig, msg, valid=True)
        stateless.append((pk, sig, msg))

    # one-time keys at heights where the bytes of an index change, with the least index, the greatest, and one drawn
    for depth in (1, 8, 9, 16, 17, 24, 25, 31, 32, 33, 100, 255):
        top = 2**min(depth, 32) - 1
        for index in sorted({0, top, int.from_bytes(drawn("index %d" % depth, 4), "big") & top}):
            pk, key = path_key("path %d %d" % (depth, index), ref.HEIGHT - depth, index)
            msg = drawn("path message %d %d" % (depth, index), 32)
            add("a one-time key at depth %d, index %d" % (depth, index), pk, path_sign(key, msg), msg, valid=True)
    # an index that the depth does not allow, in a signature that is otherwise what a signer who allowed it would make
    for depth, index in ((1, 2), (1, 255), (5, 32), (9, 2**9), (12, 2**15 + 5), (20, 2**20), (31, 2**31), (31, 2**32 - 1)):
        pk, key = path_key("path %d %d" % (depth, index), ref.HEIGHT - depth, index)
        msg = drawn("path message %d %d" % (depth, index), 32)
        add("an index too large for its depth: depth %d, index %d" % (depth, index), pk, path_sign(key, msg), msg, valid=False)
    # the counter: any that gives the sum is accepted, not the least only; one that does not is refused, and so is
    # the signature made with another counter
    pk, key = path_key("path counter", ref.HEIGHT - 3, 5)
    msg = drawn("path counter message", 32)
    first = path_sign(key, msg)
    at = 1 + N + 1
    second = path_sign(key, msg, int.from_bytes(first[at:at + 2], "big") + 1)
    assert first[at:at + 2] != second[at:at + 2]
    add("a counter that is not the least that gives the sum", pk, second, msg, valid=True)
    add("the counter of another signature of the same message", pk, first[:at] + second[at:at + 2] + first[at + 2:], msg, valid=False)

    # one change in a valid vector
    for what, (pk, sig, msg) in (("stateful", stateful[2]), ("stateful, 2 bytes of index", stateful[10]), ("stateless", stateless[1])):
        for label, *changed in tampered(pk, sig, msg):
            add("tampered, %s: %s" % (what, label), *changed, valid=False)
    # the signature of another message, of another key, of another context
    add("stateful: the signature of another message", stateful[2][0], stateful[1][1], stateful[2][2], valid=False)
    add("stateless: the signature of another message", stateless[1][0], stateless[4][1], stateless[1][2], valid=False)
    add("stateful: the signature of another key", keys[1, 3][1], stateful[2][1], stateful[2][2], valid=False)
    add("stateless: the signature of another key", keys[0, 12][1], stateless[1][1], stateless[1][2], valid=False)
    for counter in (3, None):
        pk, sig, msg = sign((0, 12), counter, 32, ctx=b"a")
        add("%s: signed with the context 'a'" % ("stateful" if counter is not None else "stateless"), pk, sig, msg, valid=False)

    # inputs that are not a public key and a signature
    whole("an empty input", b"", valid=False)
    whole("a public key alone", stateful[0][0], valid=False)
    whole("a public key and the first byte of a stateful signature", stateful[0][0] + stateful[0][1][:1], valid=False)
    whole("a public key and the first byte of a stateless signature", stateless[0][0] + stateless[0][1][:1], valid=False)
    for what, (pk, sig, msg) in (("stateful", stateful[0]), ("stateless", stateless[0])):       # of the empty message
        assert says(pk + sig)
        whole("%s: one byte short of a public key and a signature" % what, (pk + sig)[:-1], valid=False)
    whole("stateful: no sibling", stateful[0][0] + stateful[0][1][:-N], valid=False)
    for size in (48, 49, 3 * N + 532 + 4 + N * 255, 3 * N + ref.SL_SIG):
        whole("%d zero bytes" % size, bytes(size), valid=False)
    whole("the first byte 255, then zeros: the size of a public key and a stateless signature", bytes(3 * N) + b"\xff" + bytes(ref.SL_SIG - 1), valid=False)
    return out


def main():
    out = vectors()
    with open(os.path.join(ROOT, "vectors", "SHRINCS.json"), "w") as f:
        f.write("[\n" + ",\n".join(json.dumps(v) for v in out) + "\n]\n")
    print("SHRINCS: %d vectors, %d valid" % (len(out), sum(v["valid"] for v in out)))


if __name__ == "__main__":
    main()
