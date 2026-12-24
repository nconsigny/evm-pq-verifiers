"""Why src/keccak/geas/lib/Keccak1x.eas no longer writes zeros at 88 and 504 (2026-12-23; corrected by the audit of 2026-12-24).

The helper that the routine is ported from zeroed two ranges of its working memory in the first round, the state being
at 0. Here they were written at the addresses 88 and 504 wherever KECCAK_A is. This builds units/Keccak1x.eas as it was
(commit 5de9986) with the state at 0x60, at 0x40 (where FN-DSA has it) and at 0 (where the ML-DSA X programs have it),
the two writes copying bytes of the input in the place of the zeros, and runs it on random states against ref/keccak.py:

  - random bytes in the places of the lanes (the low 8 bytes of a word of the state) of those ranges, zeros above
    them: every word of the result is right, at the three places. No lane of the ranges is read after the writes
    before a store covers it.
  - random bytes in all of the ranges. With the state at 0x60 or 0x40 the 25 lanes are still right: no byte of the
    ranges is read before it is written again, and what differs is only that the random bytes are left above some
    lanes of the words returned, which the routine never writes (words 3, 5, 8, 16, 18, parts of 20 and 23). With
    the state at 0 the lanes are wrong: the 24 bytes above the lane 24 are read.

So what the writes gave is zeros in the 24 bytes above some lanes, at the exit and, with the state at 0, at one read:
bytes that the routine's contract already makes zero (a word of the state is its lane and zeros, before the routine
and after), and that the routine never writes. Without the writes the routine is right for every state that keeps the
contract, and a caller that breaks it (a byte left above a lane) gets wrong permutations from then on, where the old
routine cleared some of those bytes at each call. The callers were checked on that in the audit of 2026-12-24: FN-DSA
(43,863 inputs through a routine that fails if a word reaches 2^64: never) and the ML-DSA X programs (2,731 calls).

    python3 research/yul/keccak1x_zeros.py"""
import os, random, re, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import keccak, pq

# the routine as it was before the change (at 5de9986), with its two writes
OLD = subprocess.run(["git", "-C", ROOT, "show", "5de9986:src/lib/Keccak1x.eas"], capture_output=True, text=True, check=True).stdout
WRITES = r"    push (192|288) [^\n]*\n    calldatasize[^\n]*\n    push (88|504) [^\n]*\n    calldatacopy[^\n]*\n"
SOURCE = 32 * 25 + 32 + 864                     # the state, n, the bytes over the working memory, then the two images


def build(at):
    """units/Keccak1x.eas, the state at `at`, the two writes copying from the input at SOURCE and SOURCE + 192."""
    src = OLD
    for k, (size, dst, frm) in enumerate(((192, 88, SOURCE), (288, 504, SOURCE + 192))):
        src, n = re.subn(r"    push %d ([^\n]*)\n    calldatasize[^\n]*\n" % size, "    push %d\\1\n    push %d\n" % (size, frm), src, count=1)
        assert n == 1
    unit = open(os.path.join(ROOT, "units", "Keccak1x.eas")).read().replace("#define KECCAK_A = 0x60", "#define KECCAK_A = %d" % at)
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "src", "keccak", "geas", "lib"))
        os.makedirs(os.path.join(tmp, "units"))
        open(os.path.join(tmp, "src", "keccak", "geas", "lib", "Keccak1x.eas"), "w").write(src)
        open(os.path.join(tmp, "units", "Keccak1x.eas"), "w").write(unit)
        run = subprocess.run([pq.GEAS, "-a", "units/Keccak1x.eas"], capture_output=True, text=True, cwd=tmp)
        assert re.fullmatch("[0-9a-f]+", run.stdout.strip()), run.stderr[-500:]
        return run.stdout.strip()


def image(at, rng, lanes_only):
    """The bytes that the two writes put at 88 .. 280 and 504 .. 792: random in the lanes of the state, and above
    them zero (lanes_only) or random."""
    out = bytearray()
    for a in list(range(88, 280)) + list(range(504, 792)):
        lane = 0 <= a - at < 800 and (a - at) % 32 >= 24
        out.append(rng.randrange(256) if lane or not lanes_only else 0)
    return bytes(out)


if __name__ == "__main__":
    rng = random.Random(1223)
    seen = {}
    for at in (0x60, 0x40, 0):
        code = build(at)
        for lanes_only in (True, False):
            words = lanes = 0
            for _ in range(40):
                state = [rng.getrandbits(64) for _ in range(25)]
                data = b"".join(v.to_bytes(32, "big") for v in state) + (1).to_bytes(32, "big") + rng.randbytes(864) + image(at, rng, lanes_only)
                out, _ = pq.run(code, data)
                want = keccak.f1600(state)
                got = [int(out[2 + 64 * i:66 + 64 * i], 16) for i in range(25)]
                words += got == want
                lanes += [g & (2**64 - 1) for g in got] == want
            seen[at, lanes_only] = (words, lanes)
            print("state at %#5x, random bytes %-34s the 25 lanes right in %2d of 40, the 25 words whole in %2d" % (
                at, "in the lanes of the ranges only:" if lanes_only else "in all of the ranges:", lanes, words))
    assert all(seen[at, True] == (40, 40) for at in (0x60, 0x40, 0)), "a lane of the ranges is read before it is written"
    assert seen[0x60, False][1] == seen[0x40, False][1] == 40 and seen[0, False][1] < 40
