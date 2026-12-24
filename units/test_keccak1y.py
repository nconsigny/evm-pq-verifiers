"""The routines of src/keccak/geas/lib/Keccak1y.eas against ref/keccak.py, each run alone by a program of units/ (Keccak1y:
the round placed twice; Keccak1yCompact: once; Keccak1yUnrolled: the 24 rounds; Keccak1yLow and
Keccak1yLowUnrolled: the first and the last with the state at 88 of memory).

A case is a state, a number n of permutations and what the memory around the state holds before the first:
zeros, ones or random bytes, in the 88 bytes below the state and the 8 above it, which the routine writes, and in
64 bytes on each side of those, which it must leave as they are. The states: lanes of equal bits, one lane of
ones, one bit, random ones; n is 1, or 2 to 40 for one case in 16 (the routine then runs on the memory it left).
The answer must be the state after n permutations, each lane alone in its word, and the bytes that are not the
routine's unchanged. The gas of a run does not depend on the state: the routine has one path.

And first, without running anything: the routine of units/Keccak1yLowUnrolled.hex, the 24 rounds with the state
at 88, is the code of src/keccak/geas/KeccakF2.hex instruction for instruction, the helper of pq-ratchets PR #943 whose
bytes that pull request's record has proofs of, but for what `same_as_helper` lists: the lanes read in memory,
the word of the lane 19 written to zero, the numbers pushed, the jump back. (At 88 the routine's memory starts
at 0, as the helper's: the addresses are the same numbers.) The two loops are the same parts of the source,
their masks taken on the stack.

    python3 units/test_keccak1y.py [states]     2,000 states a program if no number is given"""
import concurrent.futures, os, random, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import keccak, pq

STATES = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
PROGRAMS = {            # name: (bytes of the region below the routine's 896, bytes of the region)
    "Keccak1y": (64, 1024), "Keccak1yCompact": (64, 1024), "Keccak1yUnrolled": (64, 1024),
    "Keccak1yLow": (0, 960), "Keccak1yLowUnrolled": (0, 960),
}
LOOP = 26               # the gas of the program's own loop for one more permutation: push, swap, sub, dup, push, jumpi, jumpdest
EDGES = [0, 2**64 - 1, 2**63, 1, 0x5555555555555555, 0xaaaaaaaaaaaaaaaa]
words = lambda state: b"".join(v.to_bytes(32, "big") for v in state)


def instructions(code, helper):
    """The instructions of `code`: ("push", value) for a push, the opcode for the others. In the helper,
    `calldatasize`, `pc` and `msize` are pushes too, of 800, of the place of the instruction and of the size of
    the memory, which the addresses of its loads and stores give (each is pushed just before)."""
    out, pc, top = [], 0, 0
    while pc < len(code):
        op = code[pc]
        if 0x5f <= op <= 0x7f:
            out.append(("push", int.from_bytes(code[pc + 1:pc + 1 + op - 0x5f], "big")))
            pc += op - 0x5f
        elif helper and op in (0x36, 0x58, 0x59):
            out.append(("push", {0x36: 800, 0x58: pc, 0x59: (top + 31) // 32 * 32}[op]))
        else:
            if helper and op in (0x51, 0x52):
                assert out[-1][0] == "push"
                top = max(top, out[-1][1] + 32)
            out.append(op)
        pc += 1
    return out


def same_as_helper():
    """Fails unless the routine of units/Keccak1yLowUnrolled.hex is the helper's instructions, in the helper's
    order, with these differences and no other:
      - it starts with the `jumpdest` of its label;
      - a lane is read by `mload` at 88 more than where the helper reads it by `calldataload`;
      - after the 25 loads of the lanes, three instructions write the word of the lane 19 (at 88 + 608) to zero;
      - it ends with `jump` where the helper pushes 800 and 88 and returns."""
    helper = instructions(bytes.fromhex(open(os.path.join(ROOT, "src", "keccak", "geas", "KeccakF2.hex")).read().strip()), True)
    unit = bytes.fromhex(open(os.path.join(ROOT, "units", "Keccak1yLowUnrolled.hex")).read().strip())
    whole = instructions(unit, False)
    routine = whole[whole.index(0xf3) + 1:]         # after the `return` of the program around it
    assert routine[0] == 0x5b and helper[-3:] == [("push", 800), ("push", 88), 0xf3] and routine[-1] == 0x56
    ours, theirs, i, loads = routine[1:-1], helper[:-3], 0, 0
    for j, item in enumerate(theirs):
        if item == 0x35:                            # calldataload: the address before it was 88 less
            assert ours[i] == 0x51 and ours[i - 1] == ("push", theirs[j - 1][1] + 88), j
            loads += 1
            i += 1
            if loads == 25:
                assert ours[i:i + 3] == [("push", 0), ("push", 88 + 32 * 19), 0x52], "the word of the lane 19"
                i += 3
        elif j + 1 < len(theirs) and theirs[j + 1] == 0x35:
            i += 1                                  # the address of a lane: compared with its load
        else:
            assert ours[i] == item, "the instruction %d of the helper is %r, and here %r" % (j, item, ours[i])
            i += 1
    assert i == len(ours) and loads == 25
    return len(theirs)


def state_of(i, rng):
    if i < len(EDGES):
        return [EDGES[i]] * 25
    if i < 64:
        return [rng.choice(EDGES) for _ in range(25)]               # lanes of equal bits, mixed
    if i < 64 + 25:
        return [(2**64 - 1) * (j == i - 64) for j in range(25)]     # one lane of ones
    if i < 64 + 25 + 400:
        bit = (i - 89) * 4 + rng.randrange(4)                       # one bit, 400 of the 1,600
        return [(1 << (bit % 64)) * (j == bit // 64) for j in range(25)]
    return [rng.getrandbits(64) for _ in range(25)]


def case(name, code, i):
    below, size = PROGRAMS[name]
    rng = random.Random("%s %d" % (name, i))
    state = state_of(i, rng)
    n = 1 if i % 16 else rng.randrange(2, 41)
    dirt = [bytes(size), b"\xff" * size, rng.randbytes(size)][i % 3]
    want = state
    for _ in range(n):
        want = keccak.f1600(want)
    out, gas = pq.run(code, words(state) + n.to_bytes(32, "big") + dirt)
    assert out is not None and len(out) == 2 + 2 * size, (name, i)
    out = bytes.fromhex(out[2:])
    at = below + 88
    assert out[at:at + 800] == words(want), "%s: the state of the case %d" % (name, i)
    assert out[:below] == dirt[:below] and out[below + 896:] == dirt[below + 896:], "%s: memory that is not the routine's, case %d" % (name, i)
    return n, gas


def run(name):
    code = open(os.path.join(ROOT, "units", name + ".hex")).read().strip()
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        done = list(pool.map(lambda i: case(name, code, i), range(STATES)))
    by = {}
    for n, gas in done:
        by.setdefault(n, set()).add(gas)
    assert all(len(v) == 1 for v in by.values()), "%s: the gas depends on the state" % name
    one, two = (pq.run(code, bytes(800) + n.to_bytes(32, "big") + bytes(PROGRAMS[name][1]))[1] for n in (1, 2))
    # one more permutation: the routine, the three instructions that go to it and the place it comes back to, the loop
    return len(done), sum(n for n, _ in done), two - one - LOOP, len(code) // 2


if __name__ == "__main__":
    print("the unrolled routine with the state at 88 is the helper's %d instructions, but for the lanes read in memory,\n"
          "the word of the lane 19 written to zero, the numbers pushed and the jump back" % same_as_helper())
    for name in PROGRAMS:
        states, permutations, gas, size = run(name)
        print("%-20s ok: %5d states, %6d permutations; a permutation, with the jump to the routine and back: %d gas; the program: %d bytes"
              % (name, states, permutations, gas, size))
