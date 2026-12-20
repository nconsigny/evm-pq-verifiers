#!/usr/bin/env python3
"""SampleInBall of the exact ML-DSA verifiers with kernels (lib/MLDSAKCore.eas: %BallFast, which draws 32 at a
time from the first block of SHAKE256(c~), and BallSlow, which draws a byte at a time from as many blocks as it
takes) against Algorithm 29 of FIPS 204.

    .venv/bin/python units/test_mldsa_ball.py [cases for each set, default 300] [seed, default 1]

units/test_mldsa_k.py and units/test_mldsa_2.py run the sampler on SHAKE256(c~), whose first block is, but for a
chance that is none, enough for the batches and without the cases that their method has to get right. Here the
block is any bytes:

1. The method, in Python (`batches`: the words that %BallFast computes, instruction for instruction), against
   Algorithm 29 on streams of bytes: at random; with as many bytes above their bound as can be (all 255, or all
   above 196); with a byte that is at its bound right after one that is above its own (by one, half of the
   time), which is the byte that shows as refused and is not; with bytes above their bound at the ends of the
   two windows; and with exactly as many refused bytes as the limit of the batches allows, and one more.
   `batches` must give the c of Algorithm 29 whenever that algorithm reads no further than the limit, and must
   give up otherwise: never another c.
2. The same streams as the first block of a state that the program is given (units/MLDSA*KBall, and
   units/MLDSA*KBallShort, whose blocks are TAU + 14 bytes: the limit is then reached with 6 refused bytes),
   the blocks that follow being those of the state permuted (ref/keccak.py): the output must be the c of
   Algorithm 29 on those blocks, by the batches or by BallSlow. Which of the two made it is seen in the gas:
   the batches must be what makes c whenever the limit allows it, for the same gas whatever the block is but a
   fixed step for each byte that is refused.
"""

import concurrent.futures
import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import keccak
import mldsa
import pq
import test_mldsa_k as tk
from mldsa import Q

NAMES = ("MLDSA44", "MLDSA65", "MLDSA87")
WORD = (1 << 256) - 1
ONES = WORD // 255
STAIRS = sum(k << (8 * k) for k in range(32))
SIGN_PLACES = 0x8040201008040201


def reference(stream, tau):
    """Algorithm 29 on a stream of bytes (8 of signs, then the draws): c, and how many bytes it read."""
    signs, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
    for i in range(256 - tau, 256):
        while stream[at] > i:
            at += 1
        j = stream[at]
        at += 1
        c[i], c[j] = c[j], Q - 1 if signs & 1 else 1
        signs >>= 1
    return c, at


def batches(block, tau, limit):
    """%BallFast on the first block of a stream (136 bytes of it are given): c, or None where the program goes to
    BallSlow. Every value is the word that the program has: X, the window, the byte k of which is the draw of
    first + k; q is here the place in the block of its byte 0."""
    limit = min(limit, 104)
    kept = block[8:104] + bytes(64)                 # the bytes 8 to 103, and the zeros after them

    def window(q):
        return int.from_bytes(kept[q - 8:q + 24], "little")

    def sift(x, q, bounds, high):
        while True:
            above = x & ~((x + bounds) & WORD) & high
            if not above:
                return x, q
            below = ((above - 1) ^ above) >> 8
            q += 1
            y = window(q)
            x = y ^ ((y ^ x) & below)

    h = int.from_bytes(block[:8], "little")
    c = [0] * 256

    def draws(x, signs, first, count):
        x ^= 3 * ONES
        for k in range(count):
            i = 256 - tau + first + k
            j = ((x >> (8 * k)) & 255) ^ 3
            value = (signs >> (8 * (31 - k))) & 255
            assert value in (0, 128)
            c[i] = c[j]
            c[j] = Q - 1 if value else 1

    def signs_of(chunks):
        s = 0
        for m in chunks:
            s |= (((h >> (8 * m)) & 255) * (SIGN_PLACES << (64 * (3 - m % 4)))) & WORD
        return s & (128 * ONES)

    x, q = sift(window(8), 8, (tau - 1) * ONES - STAIRS, 128 * ONES)
    draws(x, signs_of(range(4)), 0, 32)
    low = (1 << (8 * (tau - 32))) - 1
    q += 32
    x, q = sift(window(q), q, ((tau - 33) * ONES & low) - (STAIRS & low), 128 * ONES & low)
    draws(x, signs_of(range(4, 4 + (tau - 25) // 8)), 32, tau - 32)
    return c if q + tau - 32 <= limit else None


def streams(rng, tau, limit, count):
    """First blocks of every kind, 136 bytes each, and what they are."""
    first = 256 - tau
    for n in range(count):
        kind = n % 10
        if kind < 3:
            yield "at random", rng.randbytes(136)
        elif kind == 3:
            yield "every byte 255, or above 196", rng.randbytes(8) + (bytes([255]) * 128 if rng.randrange(2) else bytes(rng.randrange(197, 256) for _ in range(128)))
        elif kind == 4:
            yield "bytes near their bounds", rng.randbytes(8) + bytes(min(255, max(0, first + rng.randrange(-3, 70))) for _ in range(128))
        elif kind in (5, 6):
            # a byte above its bound, by one or by more, then one that is at its bound: the second shows as refused
            # when the first is
            out, i = [], first
            while i < 256 and len(out) < 126:
                roll = rng.randrange(6)
                if roll < 2 and i < 255:
                    out.append(rng.choice([i + 1, rng.randrange(i + 1, 256)]))
                    if roll == 0:
                        out.append(i)
                        i += 1
                else:
                    out.append(rng.choice([i, i, rng.randrange(i + 1)]))
                    i += 1
            yield "a byte at its bound after one above its own", rng.randbytes(8) + bytes(out[:128]) + rng.randbytes(max(0, 128 - len(out)))
        elif kind == 7:
            # bytes above their bound where the windows end and begin: around the draws 31 and 32
            out = [rng.randrange(first + 1) for _ in range(128)]
            for at in rng.sample(range(26, 40), rng.randrange(1, 8)):
                out[at] = 255
            yield "refused bytes where the windows meet", rng.randbytes(8) + bytes(out)
        else:
            # as many refused bytes as the limit allows, or one more, or one fewer
            wanted = max(0, min(limit, 104) - 8 - tau + rng.choice([0, 0, 1, 1, -1]))
            out = [rng.randrange(first + 1) for _ in range(128)]
            for at in rng.sample(range(tau + wanted - 1), min(wanted, tau + wanted - 1)):
                out[at] = rng.choice([255, rng.randrange(min(255, first + at + 1), 256)])
            yield "refused bytes up to the limit", rng.randbytes(8) + bytes(out)


def method(args):
    name, seed, count = args
    tau = mldsa.PARAMS[name][2]
    rng = random.Random(hashlib.sha256(repr((name, seed, "method")).encode()).digest())
    tally = {}
    for limit in (136, tau + 14, 24, 80):
        for what, block in streams(rng, tau, limit, count):
            stream = block[:limit] + rng.randbytes(600) if limit < 136 else block + rng.randbytes(600)
            want, read = reference(block + bytes(600), tau)        # what the batches read is in the block: see below
            got = batches(block, tau, limit)
            fits = read <= min(limit, 104)
            assert (got is not None) == fits, "%s: the batches %s, and Algorithm 29 reads %d bytes of a limit of %d (%s)" % (
                name, "give a c" if got is not None else "give up", read, min(limit, 104), what)
            assert got is None or got == want, "%s: the batches give another c than Algorithm 29 (%s)" % (name, what)
            assert not fits or reference(stream, tau)[0] == want
            key = (what, fits)
            tally[key] = tally.get(key, 0) + 1
    return name, tally


def blocks_of(lanes, size, count):
    """The stream of a state, `size` bytes of each of `count` blocks: its lanes 0 to 16, then those of the state
    permuted."""
    out = b""
    for _ in range(count):
        out += b"".join(lane.to_bytes(8, "little") for lane in lanes[:17])[:size]
        lanes = keccak.f1600(lanes)
    return out


def sampled(lanes, size, tau):
    """Algorithm 29 on the stream of a state: c, and the bytes read."""
    count = 3
    while True:
        try:
            return reference(blocks_of(lanes, size, count), tau)
        except IndexError:
            count *= 2


def states(args):
    name, seed, count = args
    tau = mldsa.PARAMS[name][2]
    rng = random.Random(hashlib.sha256(repr((name, seed, "states")).encode()).digest())
    tally, steps = {}, {}
    for unit, size in (("KBall", 136), ("KBallShort", tau + 14)):
        code = pq.code_of("units/%s%s" % (name, unit))
        fast, slow = {}, []
        for what, block in streams(rng, tau, size, count):
            lanes = [int.from_bytes(block[8 * n:8 * n + 8], "little") for n in range(17)] + [rng.getrandbits(64) for _ in range(8)]
            want, read = sampled(lanes, size, tau)
            out, gas = pq.run(code, b"".join(lane.to_bytes(32, "big") for lane in lanes))
            assert out == "0x" + tk.packed(want).hex(), "%s, units/%s%s: not the c of Algorithm 29, seed %r (%s, %d bytes read)" % (name, name, unit, seed, what, read)
            fits = read <= min(size, 104)
            assert (batches(block, tau, size) is not None) == fits
            if fits:
                fast.setdefault(read - 8 - tau, set()).add(gas)
            else:
                slow.append(gas)
            key = (unit, what, fits)
            tally[key] = tally.get(key, 0) + 1
        # which of the two made c is seen in the gas: the batches take the same whatever the block is, and a fixed
        # step more for each byte that is refused; BallSlow, which comes after them, takes more than they ever do
        refused = sorted(fast)
        assert len(refused) > 1 and all(len(fast[r]) == 1 for r in refused), "%s, units/%s%s: the gas of the batches, seed %r" % (name, name, unit, seed)
        step = (min(fast[refused[-1]]) - min(fast[refused[0]])) // (refused[-1] - refused[0])
        base = min(fast[refused[0]]) - step * refused[0]
        assert all(fast[r] == {base + step * r} for r in refused), "%s, units/%s%s: the batches were not what made c where they could, seed %r" % (name, name, unit, seed)
        assert min(slow) > base + step * (min(size, 104) - 8 - tau), "%s, units/%s%s: BallSlow for less gas than the batches, seed %r" % (name, name, unit, seed)
        steps[unit] = (base, step, refused[-1])
    return name, tally, steps


if __name__ == "__main__":
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    workers = 8
    with concurrent.futures.ProcessPoolExecutor(max_workers=24) as pool:
        total = {}
        for name, tally in pool.map(method, [(name, (seed, w), 10 * cases) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
        for name in NAMES:
            mine = {key[1:]: n for key, n in total.items() if key[0] == name}
            print("%s: the method of the batches on %d blocks, at four limits: the c of Algorithm 29 on the %d that fit, and none on the %d that do not (%s)" % (
                name, sum(mine.values()), sum(n for (what, fits), n in mine.items() if fits), sum(n for (what, fits), n in mine.items() if not fits),
                ", ".join("%s: %d" % (what, sum(n for (w, fits), n in mine.items() if w == what)) for what in sorted({w for w, fits in mine}))))
        total, gas = {}, {}
        for name, tally, steps in pool.map(states, [(name, (seed, w), max(cases // 2, 20)) for name in NAMES for w in range(workers)]):
            for key, n in tally.items():
                total[(name,) + key] = total.get((name,) + key, 0) + n
            for unit, (base, step, most) in steps.items():
                assert gas.setdefault((name, unit), (base, step))[:2] == (base, step)
                gas[(name, unit)] = (base, step, max(most, gas[(name, unit)][2] if len(gas[(name, unit)]) > 2 else 0))
        for name in NAMES:
            for unit in ("KBall", "KBallShort"):
                mine = {key[2:]: n for key, n in total.items() if key[:2] == (name, unit)}
                print("units/%s%s: %d states, all the c of Algorithm 29: %d by the batches (%d gas, and %d for each refused byte, up to %d of them), %d by BallSlow" % (
                    name, unit, sum(mine.values()), sum(n for (what, fits), n in mine.items() if fits), *gas[(name, unit)], sum(n for (what, fits), n in mine.items() if not fits)))
