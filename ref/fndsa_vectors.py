#!/usr/bin/env python3
"""The vectors of src/fndsa/geas/FNDSA512.eas and src/fndsa/geas/FNDSA1024.eas, and their fuzzing.

    .venv/bin/python ref/fndsa_vectors.py              writes vectors/FNDSA512.json and vectors/FNDSA1024.json
    .venv/bin/python ref/fndsa_vectors.py --fuzz N     N random cases a degree, on the codes of src/ (needs EVM)

The signatures are made by Thomas Pornin's fn-dsa crate (ref/fndsa_tool pins its commit; cargo builds it on the
first run, under .scratch/). Nothing here is random: every seed is written below. Each vector is answered by the
crate, and ref/fndsa.py must answer as the crate does, or this script fails.

The key pairs of the first vectors are those of the crate's own test (`test_kat`): this script makes that test's
vectors as the test does (the context "domain"), checks their hashes against the test's table, copied below, and
then signs with these keys under the empty context, which is the verifiers'.
"""

import hashlib
import json
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "ref"), os.path.join(ROOT, "tools")]
import fndsa

TOOL = os.path.join(ROOT, ".scratch", "fndsa", "target", "release", "fndsa-tool")
Q = fndsa.Q

# fn-dsa/src/lib.rs, KAT[logn - 2][j]: SHA3-256(sk || vk || sig) of the test vector j of degree 2^logn
KAT = {
    9: ["71009cd3bc68f5061608ab541e9ae27ba0263c42fad97c112825075176d539d0", "70d8e2492da097f5407459eb9e3d58697855984e305032973a49709d208ddf1d",
        "91807eec4fc11be204e0bb48d6cc5968dd4dd4e1e886370ddb0c95458d9b68f0", "ded7d5c6392f0e16926a8e535b3bdb8b0fb4dc6dfd108ce8229c8ce6a378e965",
        "7c6a265c4b6732dccbb2fcc872be4546709285f8ed13902d7adfef2fb006d513", "c4afc6d00b2560fe567a1fab088d8b5e35774d4154a638fc5e4a10cc587aa798",
        "e3a0d6f8aba1c5658e053234fa0526f0d6c05f33fece73965871376a1f9039fc", "56d822207747b7c8bd47914482d63609e303bfa380b795b9f0f74cc0728ed040",
        "4021a79b26e2b5ad8603b1ec203a0de7177bbb2c4f7e046be5438842dcef30ad", "2ecca13d10dc658e0915bc42a8687d2aa7605c8670a2ca5c67e480487eaa0281"],
    10: ["51bec3b8ca2565a94b2f1ad7bdc5f3844170495f235b8ea87fdae7e6d3b9dcb6", "abed632dec978f230f17e1c9059e36a7f0edfbaac2969ee75100421ea3346446",
         "83868908f2f89ee85a4e869b3d040de1f040e0dfa2e8cdabff00f0a2a2e8c120", "66f11c38b7f787bd66cd00ec62f3f2af622b81274a4dbe9462025b8d757710e1",
         "65602b1692abe97e845e41589d21927732f71c36ef1c888d155a15708b7b60e4", "95539caec65ac9a9ce23175168af914b905165b8f72c4d700f61b0b746683b11",
         "3a9632ee72a09704519eadea4b3688289c644f17105d29997d3555d21a428c7b", "b32a4019b5e5f802d4b61c751b99c58ffdee5adbf8cb97dc59c480756aa0a4f7",
         "439a026581a9472bf11b9f62389a066291b9a4ca789877ee2a44c9c6b5ca9852", "37b7f34cd910edc8b53b5302af4e2ff60192a396fe6c44fe8140a0ce0be04888"],
}


class Crate:
    """The tool of ref/fndsa_tool: a command a line, an answer a line."""

    def __init__(self):
        if not os.path.exists(TOOL):
            subprocess.run(["cargo", "build", "--release", "--target-dir", os.path.join(ROOT, ".scratch", "fndsa", "target")],
                           cwd=os.path.join(ROOT, "ref", "fndsa_tool"), check=True)
        self.tool = subprocess.Popen([TOOL], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, *words):
        self.tool.stdin.write(" ".join(w if isinstance(w, str) else (w.hex() or "-") for w in words) + "\n")
        self.tool.stdin.flush()
        return [bytes.fromhex(x) for x in self.tool.stdout.readline().split()]

    def kat(self, logn, j):
        sk, vk, sig = self.ask("kat", str(logn), str(j))
        assert hashlib.sha3_256(sk + vk + sig).hexdigest() == KAT[logn][j], "not the crate's test vector"
        return sk, vk

    def keygen(self, logn, seed):
        return self.ask("keygen", str(logn), seed)

    def sign(self, sk, seed, msg):
        return self.ask("sign", sk, seed, msg)[0]

    def verify(self, vk, sig, msg):
        self.tool.stdin.write("verify %s %s %s\n" % (vk.hex() or "-", sig.hex() or "-", msg.hex() or "-"))
        self.tool.stdin.flush()
        return self.tool.stdout.readline().strip() == "1"


def compress(s, size, signs=None):
    """The encoding of the coefficients s, in `size` bytes; None if it is longer. `signs` gives other sign bits."""
    v, at = 0, 0
    for i, x in enumerate(s):
        m = abs(x)
        v |= ((signs[i] if signs else int(x < 0)) | ((m & 0x7f) << 1) | (1 << (8 + (m >> 7)))) << at
        at += 9 + (m >> 7)
    return v.to_bytes(size, "little") if at <= 8 * size else None


def flip(data, bit):
    out = bytearray(data)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


def with_h(pk, i, value):
    """The public key with the coefficient i of h set to `value`."""
    v = int.from_bytes(pk[1:], "little")
    v = (v & ~(0x3fff << (14 * i))) | (value << (14 * i))
    return pk[:1] + v.to_bytes(len(pk) - 1, "little")


def vectors(crate, logn):
    n, out = 1 << logn, []
    size = fndsa.SIG_BYTES[logn] - 41

    def add(name, pk, sig, msg, valid=None):
        answer = crate.verify(pk, sig, msg)
        assert answer == fndsa.verify(pk, sig, msg, logn), name + ": ref/fndsa.py and the crate differ"
        assert valid is None or answer == valid, name
        out.append({"name": name, "pk": pk.hex(), "sig": sig.hex(), "msg": msg.hex(), "valid": answer})

    # the keys of the crate's test, and messages of the lengths at which the hashing of the message changes: 69 bytes
    # fill the first block of mu with the suffix, 70 need a second, 205 fill it, 206 need a third
    keys = [crate.kat(logn, j) for j in range(4)]
    for j, (sk, pk) in enumerate(keys):
        add("the key of the crate's test vector %d, the message \"message\"" % j, pk, crate.sign(sk, b"kat%d" % j, b"message"), b"message", True)
    sk, pk = keys[0]
    for length in (0, 1, 5, 6, 7, 32, 61, 62, 69, 70, 71, 136, 205, 206, 207, 1000):
        msg = hashlib.shake_256(b"message %d %d" % (logn, length)).digest(length)
        add("a message of %d bytes" % length, pk, crate.sign(sk, b"length%d" % length, msg), msg, True)
    for j in range(8):
        sk2, pk2 = crate.keygen(logn, b"key %d %d" % (logn, j))
        msg = hashlib.sha256(b"m%d" % j).digest()
        add("another key (%d), a message of 32 bytes" % j, pk2, crate.sign(sk2, b"s%d" % j, msg), msg, True)

    # a signature to tamper with: one that has a coefficient 0 and a coefficient of 128 or more, the first such
    msg = hashlib.sha256(b"tampered").digest()
    for j in range(1000):
        sig = crate.sign(sk, b"tamper%d" % j, msg)
        s2 = fndsa.decode_s2(sig[41:], logn)
        if 0 in s2 and max(abs(x) for x in s2) >= 128 and any(x < 4095 for x in fndsa.decode_h(pk[1:], logn)):
            break
    add("the signature that the next ones are made of", pk, sig, msg, True)
    bits = sum(9 + (abs(x) >> 7) for x in s2)
    assert compress(s2, size) == sig[41:] and bits < 8 * size - 8

    # the first bytes
    for byte in (0x30 + (logn ^ 3), 0x20 + logn, logn, 0x00, 0x31 + logn, 0xb0 + logn):
        add("the first byte of the signature is 0x%02x" % byte, pk, bytes([byte]) + sig[1:], msg, False)
    for byte in (logn ^ 3, 0x00, 0x10 + logn, 0x80 + logn, logn + 1):
        add("the first byte of the public key is 0x%02x" % byte, bytes([byte]) + pk[1:], sig, msg, False)
    # the padding of the signature: only its test rejects these
    add("the first bit after the last coefficient is 1", pk, sig[:41] + flip(sig[41:], bits), msg, False)
    add("a bit of the padding is 1", pk, sig[:41] + flip(sig[41:], (bits + 8 * size) // 2), msg, False)
    add("the last bit of the signature is 1", pk, flip(sig, 8 * len(sig) - 1), msg, False)
    add("the first bit of the last byte of the signature is 1", pk, flip(sig, 8 * len(sig) - 8), msg, False)
    # a zero with the sign 1: only its test rejects it
    signs = [int(x < 0) for x in s2]
    signs[s2.index(0)] = 1
    add("a coefficient 0 of s2 has the sign 1", pk, sig[:41] + compress(s2, size, signs), msg, False)
    signs = [int(x < 0) for x in s2]
    signs[n - 1 - s2[::-1].index(0)] = 1
    add("the last coefficient 0 of s2 has the sign 1", pk, sig[:41] + compress(s2, size, signs), msg, False)
    # other coefficients
    i = next(i for i, x in enumerate(s2) if abs(x) >= 128)
    for name, change in (("coefficient 0 of s2 plus 1", (0, s2[0] + 1)), ("the last coefficient of s2 minus 1", (n - 1, s2[-1] - 1)),
                         ("a coefficient of s2 with the other sign", (i, -s2[i])), ("a coefficient of s2 is 840", (1, 840)),
                         ("a coefficient of s2 is 841", (1, 841)), ("a coefficient of s2 is -841", (2, -841)), ("a coefficient of s2 is 1023", (3, 1023))):
        other = list(s2)
        other[change[0]] = change[1]
        add(name, pk, sig[:41] + compress(other, size), msg, False)
    # a unary part of 7 zeros or more, in place of the coefficient i (which is 128 or more): the bits after it are those of the signature
    at = sum(9 + (abs(x) >> 7) for x in s2[:i])
    v = int.from_bytes(sig[41:], "little") & ~(0xff << (at + 8))
    add("the unary part of a coefficient of s2 has 8 zeros", pk, sig[:41] + v.to_bytes(size, "little"), msg, False)
    # s2 = 0: decodes, and the norm of s1 = c rejects it; an encoding that is longer than the signature
    add("s2 is zero", pk, sig[:41] + compress([0] * n, size), msg, False)
    long = [700] * n
    cut = (sum((int(x < 0) | ((abs(x) & 0x7f) << 1) | (1 << (8 + (abs(x) >> 7)))) << (14 * i) for i, x in enumerate(long)) & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
    add("the encoding of s2 does not end in the signature", pk, sig[:41] + cut, msg, False)
    add("the signature is zeros after its first byte", pk, sig[:1] + bytes(len(sig) - 1), msg, False)
    add("the signature is ones after its first byte", pk, sig[:1] + b"\xff" * (len(sig) - 1), msg, False)
    # one bit of each part
    for bit in (0, 7, 8 * 20 + 3, 8 * 39 + 7):
        add("bit %d of the nonce flipped" % bit, pk, flip(sig, 8 + bit), msg, False)
    for bit in (0, 1, 8, 9, bits // 2, bits - 1):
        add("bit %d of the compressed s2 flipped" % bit, pk, flip(sig, 8 * 41 + bit), msg)
    for bit in (8, 8 + 13, 8 + 14, 8 * 448 % (8 * len(pk)), 8 * len(pk) - 14, 8 * len(pk) - 1):
        add("bit %d of the public key flipped" % bit, flip(pk, bit), sig, msg, False)
    for bit in (0, 7, 128, 255):
        add("bit %d of the message flipped" % bit, pk, sig, flip(msg, bit), False)
    # the same h, with a coefficient that is not below Q: the first that is below 2^14 - Q, plus Q
    h = fndsa.decode_h(pk[1:], logn)
    i = next(i for i, x in enumerate(h) if x < 2**14 - Q)
    add("a coefficient of h plus Q", with_h(pk, i, h[i] + Q), sig, msg, False)
    add("coefficient 0 of h is Q", with_h(pk, 0, Q), sig, msg, False)
    add("the last coefficient of h is 16383", with_h(pk, n - 1, 2**14 - 1), sig, msg, False)
    # the message, and the size of the input
    add("the message without its last byte", pk, sig, msg[:-1], False)
    add("the message followed by a zero byte", pk, sig, msg + b"\0", False)
    add("the message followed by the suffix of SHAKE", pk, sig, msg + b"\x1f", False)
    add("no message", pk, sig, b"", False)
    add("the message with two zero bytes before it", pk, sig, b"\0\0" + msg, False)
    add("another message of the same key", pk, sig, hashlib.sha256(b"other").digest(), False)
    add("the public key of another key pair", keys[1][1], sig, msg, False)
    out.append({"name": "an empty input", "input": "", "valid": False})
    out.append({"name": "the public key alone", "input": pk.hex(), "valid": False})
    out.append({"name": "the public key and the signature without its last byte", "input": (pk + sig[:-1]).hex(), "valid": False})
    out.append({"name": "the signature and the message, without the public key", "input": (sig + msg).hex(), "valid": False})
    out.append({"name": "zeros, of the size of a public key and a signature", "input": bytes(len(pk) + len(sig)).hex(), "valid": False})
    # a signature of an empty message without its last byte: one byte short, and that byte is zero
    empty = crate.sign(sk, b"empty", b"")
    assert empty[-1] == 0 and crate.verify(pk, empty, b"")
    out.append({"name": "a signature of the empty message without its last byte, which is zero", "input": (pk + empty[:-1]).hex(), "valid": False})
    # the other degree
    other = crate.keygen(19 - logn, b"other degree")
    other_sig = crate.sign(other[0], b"other degree", msg)
    assert crate.verify(other[1], other_sig, msg)
    out.append({"name": "a key and a signature of the other degree", "input": (other[1] + other_sig + msg).hex(), "valid": False})
    return out


def fuzz(crate, logn, cases):
    """Random inputs on the code of src/: signatures, which it must accept, and what a random change makes of them,
    which it must answer as the crate and ref/fndsa.py do."""
    import pq
    from concurrent.futures import ThreadPoolExecutor
    code, n, rnd = pq.code_of("FNDSA%d" % (1 << logn)), 1 << logn, random.Random(logn)
    size = fndsa.SIG_BYTES[logn] - 41
    made = []
    keys = [crate.keygen(logn, b"fuzz %d" % j) for j in range(8)]
    for case in range(cases):
        sk, pk = keys[case % len(keys)]
        msg = rnd.randbytes(rnd.choice([0, 1, 32, 32, 32, 69, 70, rnd.randrange(300), rnd.randrange(2000)]))
        sig = crate.sign(sk, b"fuzz %d" % case, msg)
        kind = case % 5
        if kind == 1:                   # one bit, anywhere
            which = rnd.choice(["pk", "sig", "sig", "msg"] if msg else ["pk", "sig"])
            if which == "pk":
                pk = flip(pk, rnd.randrange(8 * len(pk)))
            elif which == "sig":
                sig = flip(sig, rnd.randrange(8 * len(sig)))
            else:
                msg = flip(msg, rnd.randrange(8 * len(msg)))
        if kind == 2:                   # another encoding or another s2
            s2 = fndsa.decode_s2(sig[41:], logn)
            signs, i = [int(x < 0) for x in s2], rnd.randrange(n)
            choice = rnd.randrange(4)
            if choice == 0 and 0 in s2:
                signs[s2.index(0)] = 1
            elif choice == 1:
                s2[i] = rnd.choice([840, -840, 841, s2[i] + 1, s2[i] - 1, -s2[i], 0])
            elif choice == 2:
                s2 = [0] * n
            data = compress(s2, size, signs) or sig[41:]
            if choice == 3:
                bits = sum(9 + (abs(x) >> 7) for x in s2)
                data = flip(data, rnd.randrange(bits, 8 * size))
            sig = sig[:41] + data
        if kind == 3:                   # sizes and first bytes
            choice = rnd.randrange(5)
            if choice == 0:
                msg = msg[:-1] if msg else b"\0"
            elif choice == 1:
                msg += bytes([rnd.choice([0, 0x1f, 0x80, rnd.randrange(256)])])
            elif choice == 2:
                sig = bytes([rnd.randrange(256)]) + sig[1:]
            elif choice == 3:
                pk = bytes([rnd.randrange(256)]) + pk[1:]
            else:
                h = fndsa.decode_h(pk[1:], logn)
                i = rnd.randrange(n)
                pk = with_h(pk, i, h[i] + Q if h[i] < 2**14 - Q else Q)
        if kind == 4:                   # no signature: bytes, with or without the first bytes of the degree, of any size
            pk = (pk[:1] if rnd.randrange(4) else b"") + rnd.randbytes(len(pk) - 1)
            sig = (sig[:1] if rnd.randrange(4) else b"") + rnd.randbytes(rnd.choice([len(sig) - 1, len(sig) - 1, rnd.randrange(len(sig))]))
            if rnd.randrange(3) == 0:   # an encoding of small numbers, which decodes
                sig = sig[:41] + (compress([rnd.randrange(-300, 301) for _ in range(n)], size) or b"")
        made.append((kind, pk, sig, msg))
    with ThreadPoolExecutor(max_workers=16) as pool:
        answers = list(pool.map(lambda v: pq.run(code, v[1] + v[2] + v[3]), made))
    accepted, gas = 0, []
    for (kind, pk, sig, msg), (answer, used) in zip(made, answers):
        want = crate.verify(pk, sig, msg)
        assert want == fndsa.verify(pk, sig, msg, logn), "ref/fndsa.py and the crate differ"
        assert answer == (pq.ONE if want else pq.REFUSED), "the code and the crate differ"
        assert want or kind, "a signature of the crate is rejected"
        accepted += want
        if want:
            gas.append(used)
    return accepted, min(gas), max(gas)


if __name__ == "__main__":
    crate = Crate()
    if sys.argv[1:2] == ["--fuzz"]:
        for logn in (9, 10):
            accepted, low, high = fuzz(crate, logn, int(sys.argv[2]))
            print("FN-DSA-%d: %s cases, %d accepted (gas %d to %d), the code answers as the crate and ref/fndsa.py" % (1 << logn, sys.argv[2], accepted, low, high))
    else:
        for logn in (9, 10):
            found = vectors(crate, logn)
            path = os.path.join(ROOT, "vectors", "FNDSA%d.json" % (1 << logn))
            json.dump(found, open(path, "w"), indent=0)
            print("%s: %d vectors, %d valid" % (path, len(found), sum(v["valid"] for v in found)))
