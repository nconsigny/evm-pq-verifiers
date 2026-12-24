"""The permutation of src/keccak/geas/lib/Keccak1x.eas against ref/keccak.py: on states of equal bits and on random states,
one permutation each, the working memory of the routine being filled with zeros, with ones or with random bytes
before it; and on chains of permutations, the routine being run again on the state and the memory it left.

    python3 units/test_keccak1x.py [states]     2,000 states if no number is given"""
import concurrent.futures, os, random, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import keccak, pq

code = open(os.path.join(ROOT, "units", "Keccak1x.hex")).read().strip()
STATES = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
random.seed(2)
words = lambda state: b"".join(v.to_bytes(32, "big") for v in state)


def case(i):
    rng = random.Random(i)
    edges = [0, 2**64 - 1, 2**63, 1, 0x5555555555555555, 0xaaaaaaaaaaaaaaaa]
    if i < len(edges):
        state = [edges[i]] * 25
    elif i < 64:
        state = [rng.choice(edges) for _ in range(25)]            # lanes of equal bits, mixed
    elif i < 64 + 25:
        state = [(2**64 - 1) * (j == i - 64) for j in range(25)]  # one lane of ones
    else:
        state = [rng.getrandbits(64) for _ in range(25)]
    n = 1 if i % 16 else rng.randrange(2, 40)
    dirt = [bytes(864), b"\xff" * 864, rng.randbytes(864)][i % 3]
    want = state
    for _ in range(n):
        want = keccak.f1600(want)
    out, gas = pq.run(code, words(state) + n.to_bytes(32, "big") + dirt)
    assert out == "0x" + words(want).hex(), i
    return n, gas


with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    done = list(pool.map(case, range(STATES)))
singles = sorted({gas for n, gas in done if n == 1})
print("ok: %d states, %d permutations; gas of the unit program on one permutation: %s" % (len(done), sum(n for n, _ in done), singles))
