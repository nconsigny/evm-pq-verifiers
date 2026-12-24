"""The SHRINCS verifier against the reference implementation of the specification and against ref/shrincs.py, on
signatures made by the first and by ref/shrincs_vectors.py's `path_sign`, and on inputs made from them: the two
references must agree, every answer must be theirs, and the signatures as they are made must be accepted.

Keys of the reference are made from seeds, with a tree drawn among small ones; a key of `path_sign` has its
one-time key at a depth and an index that are drawn. Messages are of 0 to 300 bytes, and each (pk, sig, msg) is
then changed in ways drawn at random: a bit flipped anywhere, or in the public key, or in the message, or in the
first 24 bytes of the signature; bytes cut off the end or added; a hash value of the signature replaced by
zeros, by another of the same signature, or by its own image by F with a likely address; the first byte
replaced; the signature of another message of the same key. Nothing is random but by the seed, so a run can be
made again.

    .venv/bin/python units/fuzz_shrincs.py [keys] [changes of each signature]     (default 12 25)
"""

import concurrent.futures
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import shrincs as ref
import shrincs_vectors

N = ref.N


def changed(rng, pk, sig, msg, other):
    """One change of (pk, sig, msg): the input it gives. `other` is another signature by the same key."""
    whole = bytearray(pk + sig + msg)
    values = 3 * N + (1 + N if sig[0] == ref.HEIGHT else 1 + N + ref.sf_index_bytes(sig[0]) + 2)    # where hash values start
    count = (3 * N + len(sig) - values) // N
    kind = rng.randrange(12)
    if kind == 0:
        at = rng.randrange(len(whole))
        whole[at] ^= 1 << rng.randrange(8)
    elif kind == 1:
        at = rng.randrange(3 * N)
        whole[at] ^= 1 << rng.randrange(8)
    elif kind == 2 and msg:
        at = 3 * N + len(sig) + rng.randrange(len(msg))
        whole[at] ^= 1 << rng.randrange(8)
    elif kind == 3:
        whole = whole[:len(whole) - rng.randrange(1, 40)]
    elif kind == 4:
        whole += rng.randbytes(rng.randrange(1, 40))
    elif kind == 5:
        at = values + N * rng.randrange(count)
        whole[at:at + N] = bytes(N)
    elif kind == 6:
        at, source = (values + N * rng.randrange(count) for _ in range(2))
        whole[at:at + N] = whole[source:source + N]
    elif kind == 7 and sig[0] != ref.HEIGHT:
        # a value of a chain, one step further: the address is right if the digit is `digit`
        index = int.from_bytes(sig[1 + N:][:ref.sf_index_bytes(sig[0])], "big")
        chain, digit = rng.randrange(ref.CHAINS), rng.randrange(15)
        at = values + N * chain
        whole[at:at + N] = ref.T(pk[:N], ref.adrs(sig[0], index, ref.C_HASH, 0, chain, digit), bytes(whole[at:at + N]))
    elif kind == 8:
        whole = bytearray(pk + other + msg)
    elif kind == 9:
        at = 3 * N + rng.randrange(24)
        whole[at] ^= 1 << rng.randrange(8)
    elif kind == 10:
        whole[3 * N] = rng.choice([0, 1, 222, 223, 224, 246, 247, 253, 254, 255, rng.randrange(256)])
        whole += bytes(rng.choice([0, 0, N, 6000]))
    else:
        at = rng.randrange(len(whole) - 8)
        whole[at:at + 8] = rng.randbytes(8)
    return bytes(whole)


def main(argv):
    keys = int(argv[0]) if argv else 12
    changes = int(argv[1]) if len(argv) > 1 else 25
    impl = shrincs_vectors.bip()
    rng = random.Random("fuzz SHRINCS")
    code = pq.code_of("SHRINCS")
    inputs = []

    def take(pk, sig, msg, other):
        inputs.append((pk + sig + msg, True))
        for _ in range(changes):
            inputs.append((changed(rng, pk, sig, msg, other), None))

    stateless = 0
    for i in range(keys):
        # a key of the reference: three stateful signatures, and for one key in four a stateless one
        shape, depth = rng.choice([(0, 3), (0, 9), (0, 20), (1, 1), (1, 2), (1, 4), (1, 6)])
        sk, pk = impl.shrincs_keygen(rng.randbytes(48), bytes([shape, depth]))
        leaves = depth + 1 if shape == 0 else 2**depth
        for counter in rng.sample(range(leaves), min(3, leaves)) + ([None] if i % 4 == 0 else []):
            msg, msg2 = rng.randbytes(rng.randrange(301)), rng.randbytes(rng.randrange(1, 301))
            sig, other = (impl.shrincs_sign(m, b"", sk, counter, None) for m in (msg, msg2))
            take(pk, sig, msg, other)
            stateless += counter is None
        # keys that are a path: any depth, any index
        for _ in range(3):
            depth = rng.choice([rng.randrange(1, 256), rng.randrange(1, 40)])
            index = rng.randrange(2**min(depth, 32))
            pk, key = shrincs_vectors.path_key("fuzz %d %d %d" % (i, depth, index), ref.HEIGHT - depth, index)
            msg, msg2 = rng.randbytes(rng.randrange(301)), rng.randbytes(rng.randrange(1, 301))
            take(pk, shrincs_vectors.path_sign(key, msg), msg, shrincs_vectors.path_sign(key, msg2))

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(lambda item: pq.run(code, item[0]), inputs))
    accepted = made = 0
    for (data, must), (out, gas) in zip(inputs, answers):
        says = ref.verify_input(data)
        size = ref.split(data[3 * N:])
        theirs = size is not None and impl.shrincs_verify(data[3 * N + size:], data[3 * N:][:size], b"", data[:3 * N])
        assert says == theirs, "ref/shrincs.py differs from the reference implementation on %s" % data.hex()
        assert must is None or says == must, "the references refuse a signature as it was made"
        assert out == (pq.ONE if says else pq.REFUSED), "SHRINCS differs from the references on %s" % data.hex()
        accepted += says
        made += must is True
    print("SHRINCS: %d inputs, %d accepted (%d signatures as they were made, %d of them stateless), every answer the references'" % (
        len(inputs), accepted, made, stateless))


if __name__ == "__main__":
    main(sys.argv[1:])
