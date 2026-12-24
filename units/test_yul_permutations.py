"""The permutations of src/keccak/yul/lib at other addresses than those of units/yul: each is a function of the places that the
program gives it (KECCAK_A, KECCAK_B, the table of its constants), and must not have kept one of the unit's. Each is
compiled at several places and run on random states, with other bytes in the rest of the memory, against ref/keccak.py.

    python3 units/test_yul_permutations.py"""
import concurrent.futures, os, random, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import keccak, pq, yul

SIZE = 0x3000
# name: (the table's function, its bytes, has KECCAK_B, the lanes of a word, [(KECCAK_A, KECCAK_B, table)])
PROGRAMS = {
    "Keccak1x": ("KECCAK_RC", 736, False, 1, [(0x60, 0, 0x3c0), (0x60, 0, 0x3a0 + 0x40), (0, 0, 0x360), (0x40, 0, 0x3a0), (0x1200, 0, 0x20), (0x2008, 0, 0x101)]),
    "Keccak1y": ("KECCAK1_RC", 1408, False, 1, [(88, 0, 0x1000), (0x298, 0, 0x600), (0x1200, 0, 0), (0x1f05, 0, 0x807)]),
    "Keccak4y": ("KECCAK4_RC", 768, True, 4, [(0x240, 0x5a0, 0x900), (0, 0x360, 0x1000), (0x2000, 0x1000, 0), (0x1001, 0x2003, 0x305)]),
}


def program(name, places):
    table, size, second, _, _ = PROGRAMS[name]
    a, b, rc = places
    settings = yul.source("units/" + name)[1]
    lib = lambda f: open(os.path.join(ROOT, "src", "keccak", "yul", "lib", f)).read()
    text = 'object "T" { code { } object "T_deployed" { code {\n'
    text += "function KECCAK_A() -> a { a := %d }\nfunction %s() -> a { a := %d }\n" % (a, table, rc)
    text += "function KECCAK_B() -> a { a := %d }\n" % b if second else ""
    text += lib(name + ".yul") + 'calldatacopy(0, 800, %d)\n' % SIZE
    text += ('datacopy(%s(), dataoffset("%s"), %d)\ncalldatacopy(KECCAK_A(), 0, 800)\n%s()\n%s()\nreturn(KECCAK_A(), 800)\n}\n'
             % (table, name, size, name.lower(), name.lower()))
    return yul.compile_(text + lib(name + ".data.yul") + "} }", settings)


def case(name, places, code, i):
    rng, lanes = random.Random("%s %s %d" % (name, places, i)), PROGRAMS[name][3]
    states = [[rng.getrandbits(64) for _ in range(25)] for _ in range(lanes)]
    word = lambda ss: b"".join(sum(s[l] << 64 * j for j, s in enumerate(ss)).to_bytes(32, "big") for l in range(25))
    want = [keccak.f1600(keccak.f1600(s)) for s in states]
    rest = [bytes(SIZE), b"\xff" * SIZE, rng.randbytes(SIZE)][i % 3]
    return pq.run(code, word(states) + rest, gas=10**7)[0] == "0x" + word(want).hex()


if __name__ == "__main__":
    jobs = [(name, places) for name in PROGRAMS for places in PROGRAMS[name][4]]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda job: program(*job), jobs))
        runs = [(job, pool.submit(case, *job, code, i)) for job, code in zip(jobs, codes) for i in range(30)]
        bad = sorted({"%s at %s" % (job[0], tuple(map(hex, job[1]))) for job, run in runs if not run.result()})
    print("%d places, %d runs of two permutations: %s" % (len(jobs), len(runs), "all right" if not bad else "WRONG: " + "; ".join(bad)))
    sys.exit(1 if bad else 0)
