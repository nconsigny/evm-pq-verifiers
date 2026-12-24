"""SLHDSA128s2 against three others, on signatures made by the package slh-dsa and on inputs made from them:
ref/slhdsa_ref.py, this repository's reading of FIPS 205; SLHDSA128s, its first verifier, which is deployed; and
ParallaxProtocol/slh-dsa-sha2-128s-evm's runtime (ref/slhdsa_parallax.py). Every answer must be the reference's,
for all three programs, and the signatures as they are made must be accepted. SLHDSA128s2I is run on the same
inputs with the two bytes of an empty context before the message, and must answer the same.

Keys are made from seeds (ref/slhdsa_vectors.py: `keygen`), messages are of 0 to 300 bytes or of 32, and each
(pk, sig, msg) is changed in ways drawn at random: those of units/fuzz_slhdsa.py (a bit anywhere, in the key, in
the message; bytes cut off the end or added; a hash value zeroed, copied, moved one step along its chain; the
signature of another message; 8 random bytes), and a bit flipped in one part of the signature, each part being
drawn as often: R, a FORS secret, a FORS sibling, the value of a chain of a layer, a sibling of a layer's path.
Parallax's verifier takes a signature of 7,856 bytes and an M' below 65,536: an input that is shorter than a key
and a signature is not given to it. It is called by verifyInternal, and by verify too when the message is 32
bytes. Nothing is random but by the seed.

    .venv/bin/python units/fuzz_slhdsa2.py [signatures, default 60] [changes of each, default 40]
"""

import concurrent.futures
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import pq
import slhdsa
import slhdsa_parallax as parallax
import slhdsa_ref as ref
import slhdsa_vectors
import fuzz_slhdsa

P = ref.P128S
HEAD = parallax.HEAD


def part(rng, pk, sig, msg):
    """One bit flipped in a part of the signature."""
    n, k, a, ln, hp = P.n, P.k, P.a, P.len, P.hp
    kind = rng.randrange(5)
    if kind == 0:
        at = rng.randrange(n)
    elif kind == 1:
        at = n + rng.randrange(k) * (a + 1) * n + rng.randrange(n)
    elif kind == 2:
        at = n + rng.randrange(k) * (a + 1) * n + n * (1 + rng.randrange(a)) + rng.randrange(n)
    elif kind == 3:
        at = n * (1 + k * (a + 1)) + rng.randrange(P.d) * n * (ln + hp) + n * rng.randrange(ln) + rng.randrange(n)
    else:
        at = n * (1 + k * (a + 1)) + rng.randrange(P.d) * n * (ln + hp) + n * (ln + rng.randrange(hp)) + rng.randrange(n)
    out = bytearray(sig)
    out[at] ^= 1 << rng.randrange(8)
    return pk + bytes(out) + msg


def main(argv):
    count, changes = (int(argv[0]) if argv else 60), (int(argv[1]) if len(argv) > 1 else 40)
    par, package = slhdsa_vectors.SETS["SLHDSA128s"]
    new, internal, old, theirs = pq.code_of("SLHDSA128s2"), pq.code_of("SLHDSA128s2I"), pq.code_of("SLHDSA128s"), parallax.code()
    rng = random.Random("fuzz SLHDSA128s2")
    inputs = []
    for i in range(count):
        pk, sk = slhdsa_vectors.keygen(par, rng.randbytes(16))
        secret = slhdsa.SecretKey(sk, package)
        msg = rng.randbytes(32) if i % 2 else rng.randbytes(rng.randrange(301))
        msg2 = rng.randbytes(len(msg) or 1)
        sig, other = secret.sign_pure(msg), secret.sign_pure(msg2)
        inputs += [(pk + sig + msg, True), (pk + other + msg2, True)]
        for j in range(changes):
            inputs.append((part(rng, pk, sig, msg) if j % 2 else fuzz_slhdsa.changed(rng, par, pk, sig, msg, other), None))

    def answers(item):
        data, must = item
        says = ref.answer(par, data)
        assert must is None or says == must, "the reference refuses a signature of the package"
        want = pq.ONE if says else pq.REFUSED
        a, gas = pq.run(new, data)
        assert a == want, "SLHDSA128s2 differs from the reference on %s" % data.hex()
        assert pq.run(old, data)[0] == want, "SLHDSA128s differs from the reference on %s" % data.hex()
        assert pq.run(internal, data[:HEAD] + b"\x00\x00" + data[HEAD:])[0] == (want if len(data) >= HEAD else pq.REFUSED), "SLHDSA128s2I differs on %s" % data.hex()
        differs = given = 0
        if len(data) >= HEAD and len(data) - HEAD + 2 < 65536:
            pk, sig, msg = data[:2 * par.n], data[2 * par.n:HEAD], data[HEAD:]
            given = 1
            differs += pq.run(theirs, parallax.verify_internal(pk, b"\x00\x00" + msg, sig))[0] != (pq.ONE if says else pq.ZERO)
            if len(msg) == 32:
                differs += (pq.run(theirs, parallax.verify(pk, msg, sig))[0] == parallax.ACCEPTED) != says
        return says, given, differs

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(answers, inputs))
    print("%d inputs, %d accepted (%d signatures as they were made): SLHDSA128s2, SLHDSA128s2I and SLHDSA128s answer every one as the reference does; "
          "Parallax's runtime, given %d of them, differs from the reference on %d" % (
              len(inputs), sum(r[0] for r in results), 2 * count, sum(r[1] for r in results), sum(r[2] for r in results)))


if __name__ == "__main__":
    main(sys.argv[1:])
