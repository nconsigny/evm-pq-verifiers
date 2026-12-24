"""src/p521/yul/P521.hex against src/p521/geas/P521.hex (geas) on the inputs of units/fuzz_p521.py: signatures and what is made of one by
changing it (a bit, a number, the key, the size), random bytes of any size (empty and short ones), and inputs made
for the special cases of the additions (keys k G for small k, scalars with few bits, u2 Q near u1 G). Both answers
must be equal, byte for byte (and the run must not fail), and equal to what ref/p521.py says.

    python3 units/fuzz_yul_p521.py [cases] [seed]
"""
import collections, os, sys
from concurrent.futures import ThreadPoolExecutor
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, 'tools'), os.path.join(ROOT, 'ref'), os.path.join(ROOT, 'units')]
import pq, yul
import fuzz_p521 as fz

GEAS, YUL = pq.code_of('P521'), yul.code_of('P521')


class Both:
    """In place of tools/pq.py for units/fuzz_p521.py: its run of the geas also runs the Yul, on the same input."""
    code_of, ONE, REFUSED = staticmethod(pq.code_of), pq.ONE, pq.REFUSED
    seen = {}

    @staticmethod
    def run(code, data):
        assert code == GEAS
        (o1, g1), (o2, g2) = pq.run(GEAS, data), pq.run(YUL, data)
        Both.seen[data] = (o1, g1, o2, g2)
        return o1, g1


fz.pq = Both


def one(seed):
    s, kind, ok, want, seen, gas = fz.case(seed)
    return s, kind, ok, want, seen


if __name__ == '__main__':
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    base = int(sys.argv[2]) if len(sys.argv) > 2 else 7000
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(one, range(base, base + cases)))
    bad = [r for r in results if not r[2]]
    differ = [(d, v) for d, v in Both.seen.items() if v[0] is None or v[0] != v[2]]
    kinds, paths, sizes = collections.Counter(r[1] for r in results), collections.Counter(), collections.Counter()
    for r in results:
        paths.update(r[4])
    for d in Both.seen:
        sizes['328 bytes' if len(d) == 328 else 'empty' if not d else 'other size'] += 1
    valid = sum(1 for r in results if r[3])
    gas = [(v[1], v[3]) for d, v in Both.seen.items() if v[0] == pq.ONE]
    print('%d inputs (%d distinct; %s), %d signatures; geas wrong against ref/p521.py: %d; Yul different from geas: %d' % (
        len(results), len(Both.seen), dict(sizes), valid, len(bad), len(differ)))
    print('kinds of input:', dict(sorted(kinds.items())))
    print('cases of the sum:', dict(paths.most_common()))
    if gas:
        print('mean gas of the signatures: geas %d, Yul %d' % (sum(g[0] for g in gas) / len(gas), sum(g[1] for g in gas) / len(gas)))
    for d, v in differ[:5]:
        print('DIFFERENT', d.hex()[:80], v)
    sys.exit(1 if differ else 0)
