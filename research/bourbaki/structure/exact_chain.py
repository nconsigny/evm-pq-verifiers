"""Exactness of the junction-hint schedule, checked on real Keccak-f[1600].

Claim (E1).  Let B_1..B_n be the padded 136-byte blocks of X = mu || w1Encode(w1'),
S_0 = 0, S_i = f(S_{i-1} xor B_i).  Let H be a set of indices ("hinted"), and let the
verifier be given 1600-bit words I_i for i in H.  It computes

    inp_i = I_i                 if i in H
          = T_{i-1} xor B_i     otherwise      (T_0 := 0)
    T_i   = f(inp_i)

in any order consistent with that data flow, and accepts only if

    I_i == T_{i-1} xor B_i      for every i in H      (all 1600 bits)

Then: all checks pass  =>  T_i = S_i for every i.  (Induction on i.)
So the accepted output trunc(T_n) is the standard's c~', and the verifier's relation
is FIPS 204 Verify with one extra input that is uniquely determined by (pk, sig, msg).

This script checks that on real Keccak, and checks that a single flipped bit anywhere in
a hint -- including in the capacity, which no sponge output ever reveals -- is caught.

Run: /projects/pq-evm-verifiers/.venv/bin/python exact_chain.py
"""
import os
import random
import sys

sys.path.insert(0, "/projects/pq-evm-verifiers/ref")
import keccak as K  # noqa: E402

RATE = 136


def blocks(x):
    """The padded SHAKE256 blocks of x, each as 25 lanes (zero outside the rate)."""
    b = bytearray(x) + b"\x1f" + bytes(-(len(x) + 1) % RATE)
    b[-1] |= 0x80
    out = []
    for at in range(0, len(b), RATE):
        s = [0] * 25
        for i in range(RATE // 8):
            s[i] = int.from_bytes(b[at + 8 * i:at + 8 * i + 8], "little")
        out.append(s)
    return out


def xor(a, b):
    return [u ^ v for u, v in zip(a, b)]


def true_chain(B):
    s, out = [0] * 25, []
    for blk in B:
        s = K.f1600(xor(s, blk))
        out.append(s)
    return out                                   # S_1 .. S_n


def hinted_verify(B, H, hints, waves):
    """Run the schedule; return (accepted, trunc32(T_n)).

    `waves` maps i -> wave number; permutations in the same wave are run together
    (one four-way call per 4 of them).  The data flow is only checked, not simulated.
    """
    n = len(B)
    T = {0: [0] * 25}
    order = sorted(range(1, n + 1), key=lambda i: (waves[i], i))
    for i in order:
        if i in H:
            inp = hints[i]
        else:
            if i - 1 not in T:
                raise AssertionError(f"P_{i} scheduled before P_{i-1}: bad schedule")
            if waves.get(i - 1, -1) >= waves[i] and i - 1 >= 1:
                raise AssertionError(f"P_{i} in the same or an earlier wave than P_{i-1}")
            inp = xor(T[i - 1], B[i - 1])
        T[i] = K.f1600(inp)
    ok = True
    for i in H:                                   # the checks, all 1600 bits
        if hints[i] != xor(T[i - 1], B[i - 1]):
            ok = False
    return ok, T[n]


def main():
    rng = random.Random(20261220)
    # ML-DSA-44 / 65 shape: mu (64 B) || w1Encode(w1') (768 B) = 832 B -> 7 blocks
    # ML-DSA-87 shape:      64 + 1024 = 1088 B                      -> 9 blocks
    cases = [("ML-DSA-44/65", 832, 7, {2, 4, 6}, {1: 1, 2: 0, 3: 1, 4: 0, 5: 1, 6: 0, 7: 1}),
             ("ML-DSA-87", 1088, 9, {2, 5, 8},
              {1: 1, 2: 0, 3: 1, 4: 2, 5: 0, 6: 1, 7: 2, 8: 1, 9: 2})]
    for name, nbytes, nblk, H, waves in cases:
        print(f"== {name}: X of {nbytes} bytes")
        for trial in range(40):
            X = bytes(rng.randrange(256) for _ in range(nbytes))
            B = blocks(X)
            assert len(B) == nblk, (len(B), nblk)
            S = true_chain(B)
            # the honest hints
            hints = {i: xor(S[i - 2] if i >= 2 else [0] * 25, B[i - 1]) for i in H}
            ok, Tn = hinted_verify(B, H, hints, waves)
            assert ok, "honest hint rejected"
            want = K.sponge(RATE, 0x1f, X, 64)
            got = b"".join(v.to_bytes(8, "little") for v in Tn[:17])[:64]
            assert got == want, "wrong output"
            if trial == 0:
                print(f"   {nblk} blocks, hints at {sorted(H)}, waves {waves}")
                print(f"   honest run: accepted, output matches SHAKE256 (64 bytes)  OK")
        # tampering: one bit anywhere in one hint, including the capacity lanes 17..24
        X = bytes(rng.randrange(256) for _ in range(nbytes))
        B, bad = blocks(X), 0
        S = true_chain(B)
        hints = {i: xor(S[i - 2] if i >= 2 else [0] * 25, B[i - 1]) for i in H}
        caps = 0
        for _ in range(400):
            i = rng.choice(sorted(H))
            lane, bit = rng.randrange(25), rng.randrange(64)
            h2 = dict((k, list(v)) for k, v in hints.items())
            h2[i][lane] ^= 1 << bit
            ok, Tn = hinted_verify(B, H, h2, waves)
            if ok:
                bad += 1
            if lane >= 17:
                caps += 1
        print(f"   400 single-bit tamperings of a hint ({caps} of them in the capacity, "
              f"lanes 17..24): accepted {bad}")
        assert bad == 0
        # tampering that keeps the chain consistent but changes the message block
        for pos, where in ((0, "first block"), (nbytes - 1, "last block")):
            Xp = bytearray(X)
            Xp[pos] ^= 1
            Bp = blocks(bytes(Xp))
            ok, Tn = hinted_verify(Bp, H, hints, waves)
            got = b"".join(v.to_bytes(8, "little") for v in Tn[:17])[:64]
            want = K.sponge(RATE, 0x1f, bytes(Xp), 64)
            # whether or not the hint checks still pass, the output must be the TRUE
            # SHAKE256 of the changed message: that is what exactness means.
            print(f"   one bit of X flipped in the {where}: hint checks pass={ok}, "
                  f"output == SHAKE256(X') : {got == want}")
            assert got == want or not ok
        print()
    print("exactness of the schedule: every honest run accepted and reproduces SHAKE256;")
    print("every tampered hint rejected (the check is on all 1600 bits).")


if __name__ == "__main__":
    main()
