"""src/keccak/geas/KeccakF2.eas, the Keccak-f[1600] of pq-ratchets PR #943 as a program that a verifier calls.

  - its code is the published one: the 22,512 bytes of the artifact of that pull request, by their SHA-256;
  - run on a state (800 bytes of calldata), it returns the state that ref/keccak.py computes, for 20,622 gas
    whatever the state: every state of one bit (1,600), lanes of equal bits, one lane of ones, random states;
  - called by units/KeccakF2Call.eas, which is to it what a verifier is, n times on the state where it is in the
    caller's memory: the state after n permutations, and what a permutation costs the caller, the account of the
    kernel warm and cold; and the caller's answer when there is no code at the kernel's address;
  - what it does with what it does not expect: calldata of another size, high bits set in a word.

    python3 units/test_keccakf2.py [states]     4,000 states if no number is given"""
import concurrent.futures, hashlib, os, random, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import keccak, kernels, pq

STATES = int(sys.argv[1]) if len(sys.argv) > 1 else 4000
# SHA-256 of the code of research/artifacts/keccak-f1600-deferred-iota.json (pq-ratchets, branch research, commit
# 6828ba57), a file whose own SHA-256, d76b774c2ce535ab46a93279dcf59a77ea74a53e4adca2a0d8734f857b85cb5f, is in the
# record of the pull request
PUBLISHED = "748d5eb4925f99f27b862079e1eca2faa62b186ae7d2f273e7d4da32a633ec07"
FRAME = 20622           # the gas of the kernel's own execution
CALL = 131              # of the caller, for one permutation: 100 for the call, its six arguments, the two tests
LOOP = 32               # of the loop of units/KeccakF2Call.eas, a turn
EDGES = [0, 2**64 - 1, 2**63, 1, 0x5555555555555555, 0xaaaaaaaaaaaaaaaa]
words = lambda state: b"".join(v.to_bytes(32, "big") for v in state)

code = open(os.path.join(ROOT, "src", "keccak", "geas", "KeccakF2.hex")).read().strip()
caller = open(os.path.join(ROOT, "units", "KeccakF2Call.hex")).read().strip()
address = "0x" + kernels.address("KeccakF2").hex()


def state_of(i, rng):
    if i < 1600:
        return [(1 << (i % 64)) * (j == i // 64) for j in range(25)]    # one bit
    i -= 1600
    if i < len(EDGES):
        return [EDGES[i]] * 25
    if i < 64:
        return [rng.choice(EDGES) for _ in range(25)]
    if i < 64 + 25:
        return [(2**64 - 1) * (j == i - 64) for j in range(25)]
    return [rng.getrandbits(64) for _ in range(25)]


def direct(i):
    state = state_of(i, random.Random(i))
    out, gas = pq.run(code, words(state))
    assert out == "0x" + words(keccak.f1600(state)).hex(), "the state %d" % i
    assert gas == FRAME, "the gas of the state %d: %d" % (i, gas)


def called(i):
    rng = random.Random(10**6 + i)
    state, n = state_of(1600 + 89 + i, rng), rng.randrange(1, 41)
    want = state
    for _ in range(n):
        want = keccak.f1600(want)
    out, gas = pq.run(caller, words(state) + n.to_bytes(32, "big"), accounts={address: code})
    assert out == "0x" + words(want).hex(), "the state %d after %d calls" % (i, n)
    return n


if __name__ == "__main__":
    runtime = bytes.fromhex(code)
    assert len(runtime) == 22512 and hashlib.sha256(runtime).hexdigest() == PUBLISHED, "not the published code"
    named = re.search(r"^#define KECCAK = (0x[0-9a-f]{40})\b", open(os.path.join(ROOT, "units", "KeccakF2Call.eas")).read(), re.M)
    assert named and named.group(1) == address, "units/KeccakF2Call.eas names the kernel by another address than %s" % address
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(direct, range(STATES)))
        calls = sum(pool.map(called, range(max(STATES // 40, 20))))
    print("the code is the published one: %d bytes, SHA-256 %s; its address %s" % (len(runtime), PUBLISHED, address))
    print("ok: %d states, %d gas each; %d more permutations through the caller" % (STATES, FRAME, calls))

    # what a permutation costs a caller: the account cold (the first call) and warm
    zero = bytes(800)
    g = [pq.run(caller, zero + n.to_bytes(32, "big"), accounts={address: code})[1] for n in range(4)]
    cold, warm = g[1] - g[0] - LOOP, g[2] - g[1] - LOOP
    assert g[3] - g[2] == g[2] - g[1] and warm == FRAME + CALL and cold == warm + 2500, g
    print("a permutation, for its caller: %d gas, the account warm (the kernel's %d and %d of the call); %d the first time, the account cold" % (warm, FRAME, CALL, cold))

    # no code at the address: the call succeeds and returns nothing, and the caller's answer is empty
    out, gas = pq.run(caller, zero + (1).to_bytes(32, "big"))
    assert out == "0x", out
    print("with no code at the address, the caller answers nothing: the test of the returned size")

    # calldata of another size: as many bytes are returned as were given (so never 800), and when they are more
    # than 800, the first 800 are not the state
    rng = random.Random(3)
    state = [rng.getrandbits(64) for _ in range(25)]
    good = words(keccak.f1600(state))
    for size in (0, 1, 32, 799, 801, 832, 1600):
        out, gas = pq.run(code, (words(state) + bytes(1600))[:size])
        assert out is not None and len(out) == 2 + 2 * size, size
        assert size < 800 or bytes.fromhex(out[2:])[:800] != good, size
    print("calldata of another size: as many bytes returned as given, and not the permuted state")

    # high bits set in a word: the answer is, most often, not the permutation of the low bits
    other = clean = total = 0
    for w in range(25):
        for bit in rng.sample(range(64, 256), 8):
            data = bytearray(words(state))
            data[32 * w:32 * w + 32] = (state[w] | (1 << bit)).to_bytes(32, "big")
            out, gas = pq.run(code, bytes(data))
            out = bytes.fromhex(out[2:])
            total += 1
            other += out != good
            clean += all(out[32 * i:32 * i + 24] == bytes(24) for i in range(25))
            assert gas == FRAME and len(out) == 800
    assert other > total // 2
    print("one high bit set in a word of the input: %d of %d answers are not the permutation of the low bits (%d have clean words)" % (other, total, clean))
