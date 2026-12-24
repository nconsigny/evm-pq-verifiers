"""Why src/lib/Keccak1x.eas no longer writes zeros at 88 and 504 (2026-12-23).

The helper that the routine is ported from zeroed two ranges of its working memory in the first round, the state being
at 0. Here they were written at the addresses 88 and 504 wherever KECCAK_A is. This builds units/Keccak1x.eas with the
state at 0x60 and at 0, the writes copying bytes of the input in the place of the zeros, and runs it on random states
against ref/keccak.py:

  - random bytes in the places of the lanes (the low 8 bytes of a word of the state) of those ranges, zeros above them:
    the permutation is right. So no lane of those ranges is read after the writes before a store covers it.
  - random bytes in all of those ranges: it is wrong. What is read there is the 24 bytes above a lane, which the
    routine's contract already makes zero (a word of the state is its lane and zeros, before the routine and after).

So the writes give nothing that the contract does not, wherever the state is, and the routine without them is right
for every state that keeps the contract (units/test_keccak1x.py, with any bytes in the 64 bytes above the state).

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
        os.makedirs(os.path.join(tmp, "src", "lib"))
        os.makedirs(os.path.join(tmp, "units"))
        open(os.path.join(tmp, "src", "lib", "Keccak1x.eas"), "w").write(src)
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
    for at in (0x60, 0):
        code = build(at)
        for lanes_only in (True, False):
            right = 0
            for _ in range(40):
                state = [rng.getrandbits(64) for _ in range(25)]
                data = b"".join(v.to_bytes(32, "big") for v in state) + (1).to_bytes(32, "big") + rng.randbytes(864) + image(at, rng, lanes_only)
                out, _ = pq.run(code, data)
                right += out == "0x" + b"".join(v.to_bytes(32, "big") for v in keccak.f1600(state)).hex()
            print("state at %#5x, random bytes %-36s %2d of 40 permutations right" % (at, "in the lanes of the ranges only:" if lanes_only else "in all of the ranges:", right))
