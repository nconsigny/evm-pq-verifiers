"""The routines of src/keccak/geas/lib/Keccak4y.eas against ref/keccak.py: units/Keccak4y.eas (two rounds in a loop) and
units/Keccak4yUnrolled.eas (the 24 rounds), which this script assembles itself, its code being above the limit
that tools/pq.py holds a program to.

A case is four states, a number n of permutations and what the memory holds before the first: zeros, ones or
random bytes at KECCAK_B and in the 64 bytes around KECCAK_A and KECCAK_B. Each of the four states is of one of
these kinds, drawn apart from the three others: lanes of equal bits (zeros, ones, one bit at an end, alternate
bits), one lane of ones, one bit, random lanes. n is 1, or 2 to 20 for one case in 16: the routine then runs
again on the memory that it left. The answer must be, in each of the four lanes of each word, the state that
ref/keccak.py gives after n permutations; the 64 bytes around KECCAK_A and KECCAK_B must be unchanged, and so
must the last 160 bytes of KECCAK_B, which the routine does not use. The gas of a run does not depend on the
states: the routine has one path.

    python3 units/test_keccak4y.py [calls]     2,000 calls of four states a program if no number is given"""
import concurrent.futures, os, random, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import keccak, pq

CALLS = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
SIZE = 1792             # of the region: 64 bytes, KECCAK_A, 64 bytes, KECCAK_B, 64 bytes
A, B = 64, 64 + 864
LOOP = 26               # the gas of the program's own loop for one more permutation: push, swap, sub, dup, push, jumpi, jumpdest
EDGES = [0, 2**64 - 1, 2**63, 1, 0x5555555555555555, 0xaaaaaaaaaaaaaaaa]


def words(states):
    return b"".join(sum(states[j][i] << (64 * j) for j in range(4)).to_bytes(32, "big") for i in range(25))


def state_of(rng, kind):
    if kind == 0:
        return [rng.choice(EDGES)] * 25
    if kind == 1:
        return [rng.choice(EDGES) for _ in range(25)]
    if kind == 2:
        at = rng.randrange(25)
        return [(2**64 - 1) * (j == at) for j in range(25)]
    if kind == 3:
        bit = rng.randrange(1600)
        return [(1 << (bit % 64)) * (j == bit // 64) for j in range(25)]
    return [rng.getrandbits(64) for _ in range(25)]


def case(name, code, i):
    rng = random.Random("%s %d" % (name, i))
    if i < len(EDGES):
        states = [[EDGES[(i + j) % len(EDGES)]] * 25 for j in range(4)]         # four different lanes of equal bits
    elif i < 2 * len(EDGES):
        states = [[EDGES[i - len(EDGES)]] * 25] * 4                             # the same in the four
    else:
        states = [state_of(rng, rng.randrange(6)) for _ in range(4)]
    n = 1 if i % 16 else rng.randrange(2, 21)
    dirt = [bytes(SIZE), b"\xff" * SIZE, rng.randbytes(SIZE)][i % 3]
    want = states
    for _ in range(n):
        want = [keccak.f1600(s) for s in want]
    out, gas = pq.run(code, words(states) + n.to_bytes(32, "big") + dirt)
    assert out is not None and len(out) == 2 + 2 * SIZE, (name, i)
    out = bytes.fromhex(out[2:])
    assert out[A:A + 800] == words(want), "%s: the states of the case %d" % (name, i)
    for at, size in ((0, 64), (A + 800, 64), (B + 640, 160), (B + 800, 64)):
        assert out[at:at + size] == dirt[at:at + size], "%s: memory that is not the routine's, at %d, case %d" % (name, at, i)
    return n, gas


def run(name, code):
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        done = list(pool.map(lambda i: case(name, code, i), range(CALLS)))
    by = {}
    for n, gas in done:
        by.setdefault(n, set()).add(gas)
    assert all(len(v) == 1 for v in by.values()), "%s: the gas depends on the states" % name
    one, two = (pq.run(code, bytes(800) + n.to_bytes(32, "big") + bytes(SIZE))[1] for n in (1, 2))
    return len(done), sum(n for n, _ in done), two - one - LOOP, len(code) // 2


def assembled(path):
    """The code of a program that tools/pq.py does not build, its code being above 24,576 bytes."""
    out = subprocess.run([pq.GEAS, "-a", path], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0 and not out.stderr, out.stdout + out.stderr
    return out.stdout.strip()


if __name__ == "__main__":
    programs = {"Keccak4y": open(os.path.join(ROOT, "units", "Keccak4y.hex")).read().strip(),
                "Keccak4yUnrolled": assembled("units/Keccak4yUnrolled.eas")}
    for name, code in programs.items():
        calls, permutations, gas, size = run(name, code)
        print("%-17s ok: %5d calls of four states, %6d permutations of four; a call, with the jump to the routine and back: %d gas; the program: %d bytes"
              % (name, calls, permutations, gas, size))
