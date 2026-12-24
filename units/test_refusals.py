#!/usr/bin/env python3
"""What is not a signature makes the call fail: every verifier of src/, called on inputs that hold none.

A caller that looks at nothing but the success of its call must not take a refusal for an acceptance. A proof frame of
EIP-8141 is such a caller by its definition: "the claim holds if and only if the call succeeds, whatever it returns".
Until 2026-12-24 the verifiers returned the word 0 there, and a proof frame that named one of them would have accepted
every claim, with no proof at all.

The inputs, for each program: nothing; 64 bytes; a claim and an empty proof, a claim and 8,000 bytes, in the two layouts
that the EIP has had (key || msg || proof, and two bytes of lengths before them); the first valid vector of the program
as the proof of a claim, in both; and that vector with one bit of its signature changed. SHRINCS reads the byte 48 of
its input to choose between two verifications that share no ending: each input is given to it again with that byte
255, which is its stateless one, and it gets a short stateless input and a valid stateless signature with a bit
changed (the audit of 2026-12-24 found that without these the test passed on a SHRINCS whose stateless refusals
returned 0). On each the call must revert with the word 0 (pq.REFUSED). In a proof frame there are no contracts to call: without its kernels, or the contracts of
its key, a program may also fail with no data, and must not succeed.

These programs are still not made for proof frames: they do not read a claim (README, "The call").

    python3 units/test_refusals.py"""
import concurrent.futures, os, random, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref")]
import pq

NOT_VERIFIERS = re.compile(r"Matrix|Forward|KeccakF2|Expand|Register")        # kernels, and what makes a key


def inputs(name):
    rng = random.Random("refusals " + name)
    key, msg = rng.randbytes(32), rng.randbytes(32)
    lengths = bytes([32, 32])
    v = next(v for v in pq.vectors_of(name) if v["valid"])
    data, accounts = pq.prepared(name, v)
    changed = bytearray(data)
    changed[data.index(bytes.fromhex(v["sig"])) + len(v["sig"]) // 4 if v.get("sig") else len(data) // 2] ^= 1
    out = [("nothing", b""), ("64 bytes", key + msg), ("a claim, no proof", lengths + key + msg)]
    for before in (b"", lengths):
        out += [("a claim and 8,000 bytes", before + key + msg + rng.randbytes(8000)), ("a claim and a valid input", before + key + msg + data)]
    out.append(("a bit of the signature changed", bytes(changed)))
    if name == "SHRINCS":
        out += [(what + ", the byte 48 being 255", given[:48] + b"\xff" + given[49:]) for what, given in out if len(given) > 48]
        stateless = next(pq.prepared(name, v)[0] for v in pq.vectors_of(name) if v["valid"] and v["sig"].startswith("ff"))
        assert pq.run(pq.code_of(name), stateless)[0] == pq.ONE
        out += [("a stateless signature cut short", stateless[:64]), ("a stateless signature, one byte less", stateless[:48 + 5777 - 1]),
                ("a stateless signature, a bit changed", stateless[:3000] + bytes([stateless[3000] ^ 1]) + stateless[3001:]),
                ("the byte 255 and zeros", stateless[:48] + b"\xff" + bytes(5776 + 32))]
    return data, accounts, out


def one(name):
    code = pq.code_of(name)
    data, accounts, made = inputs(name)
    bad = [] if pq.run(code, data, accounts=accounts)[0] == pq.ONE else ["the valid vector is not accepted"]
    for what, given in made:
        out = pq.run(code, given, accounts=accounts)[0]
        if out != pq.REFUSED:
            bad.append("%s: %s" % (what, out))
        alone = pq.run(code, given)[0]
        if alone not in (pq.REFUSED, None):
            bad.append("%s, no other contract being there: %s" % (what, alone))
    return name, len(made), bad


if __name__ == "__main__":
    names = [name for name in pq.programs() if not NOT_VERIFIERS.search(name)]
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        done = list(pool.map(one, names))
    for name, _, bad in done:
        for line in bad:
            print("%s: %s" % (name, line))
    print("%d verifiers, %d inputs that hold no signature: %s" % (
        len(done), sum(n for _, n, _ in done), "a revert with the word 0 on each" if not any(b for _, _, b in done) else "NOT all refused"))
    sys.exit(any(b for _, _, b in done))
