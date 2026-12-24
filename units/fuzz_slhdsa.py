"""The two SLH-DSA verifiers against ref/slhdsa_ref.py, on signatures made by the package slh-dsa and on inputs
made from them: every answer must be the reference's, and the signatures as they are made must be accepted.

Keys are made from seeds (ref/slhdsa_vectors.py: `keygen`), messages are of 0 to 300 bytes, and each (pk, sig,
msg) is then changed in ways drawn at random: a bit flipped anywhere, or in the public key, or in the message;
bytes cut off the end or added; a hash value of the signature replaced by zeros, by another of the same
signature, or by its own image by F with a likely address; the signature of another message of the same key.
Nothing is random but by the seed, so a run can be made again.

    .venv/bin/python units/fuzz_slhdsa.py [signatures of 128s] [of 192s] [changes of each]     (default 40 20 25)
"""

import concurrent.futures
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq
import slhdsa
import slhdsa_ref as ref
import slhdsa_vectors


def changed(rng, par, pk, sig, msg, other):
    """One change of (pk, sig, msg): the input it gives. `other` is another signature by the same key."""
    n = par.n
    whole = bytearray(pk + sig + msg)
    kind = rng.randrange(10)
    if kind == 0:
        at = rng.randrange(len(whole))
        whole[at] ^= 1 << rng.randrange(8)
    elif kind == 1:
        at = rng.randrange(2 * n)
        whole[at] ^= 1 << rng.randrange(8)
    elif kind == 2 and msg:
        at = 2 * n + len(sig) + rng.randrange(len(msg))
        whole[at] ^= 1 << rng.randrange(8)
    elif kind == 3:
        whole = whole[:len(whole) - rng.randrange(1, 40)]
    elif kind == 4:
        whole += rng.randbytes(rng.randrange(1, 40))
    elif kind == 5:
        at = 2 * n + n * rng.randrange(len(sig) // n)
        whole[at:at + n] = bytes(n)
    elif kind == 6:
        at, source = (2 * n + n * rng.randrange(len(sig) // n) for _ in range(2))
        whole[at:at + n] = whole[source:source + n]
    elif kind == 7:
        # a value of a chain, one step further: the address is right if the layer is 0 and the digit is `digit`
        ht = 2 * n + n * (1 + par.k * (par.a + 1))
        chain, digit = rng.randrange(par.len), rng.randrange(15)
        at = ht + n * chain
        whole[at:at + n] = ref.F(par, pk[:n], ref.adrs(0, 0, ref.WOTS_HASH, 0, chain, digit), bytes(whole[at:at + n]))
    elif kind == 8:
        whole = bytearray(pk + other + msg)
    else:
        at = rng.randrange(len(whole) - 8)
        whole[at:at + 8] = rng.randbytes(8)
    return bytes(whole)


def main(argv):
    counts = {"SLHDSA128s": int(argv[0]) if argv else 40, "SLHDSA192s": int(argv[1]) if len(argv) > 1 else 20}
    changes = int(argv[2]) if len(argv) > 2 else 25
    for name, (par, package) in slhdsa_vectors.SETS.items():
        rng = random.Random("fuzz " + name)
        code = pq.code_of(name)
        inputs = []
        for i in range(counts[name]):
            pk, sk = slhdsa_vectors.keygen(par, rng.randbytes(16))
            secret = slhdsa.SecretKey(sk, package)
            msg, msg2 = rng.randbytes(rng.randrange(301)), rng.randbytes(rng.randrange(1, 301))
            sig, other = secret.sign_pure(msg), secret.sign_pure(msg2)
            inputs.append((pk + sig + msg, True))
            inputs.append((pk + other + msg2, True))
            for _ in range(changes):
                data = changed(rng, par, pk, sig, msg, other)
                inputs.append((data, None))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            answers = list(pool.map(lambda item: pq.run(code, item[0]), inputs))
        accepted = 0
        for (data, must), (out, gas) in zip(inputs, answers):
            says = ref.answer(par, data)
            assert must is None or says == must, "the reference refuses a signature of the package"
            assert out == (pq.ONE if says else pq.REFUSED), "%s differs from the reference on %s" % (name, data.hex())
            accepted += says
        print("%s: %d inputs, %d accepted (%d signatures as they were made), every answer the reference's" % (
            name, len(inputs), accepted, 2 * counts[name]))


if __name__ == "__main__":
    main(sys.argv[1:])
