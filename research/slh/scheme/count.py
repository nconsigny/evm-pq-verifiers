#!/usr/bin/env python3
"""Counts, for each vector of vectors/SLHDSA128s.json, the SHA-256 precompile calls that an exact
FIPS 205 verifier makes, split by kind, and checks it against the formula N = 255 + S.
Also measures the gas of src/slhdsa/geas/SLHDSA128s.hex on the same vectors, to fit gas(S)."""

import hashlib
import json
import os
import sys

ROOT = "/projects/pq-evm-verifiers"
sys.path.insert(0, os.path.join(ROOT, "ref"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import slhdsa_ref as R


class Counter:
    def __init__(self):
        self.kinds = {}
        self.steps = [0] * 7
        self.gas = 0

    def add(self, kind, nbytes):
        self.kinds[kind] = self.kinds.get(kind, 0) + 1
        self.gas += 100 + 60 + 12 * ((nbytes + 31) // 32)


def verify_counted(par, pk, msg, sig):
    """slh_verify of ref/slhdsa_ref.py with every hash counted."""
    c = Counter()
    n, a, k, hp, d = par.n, par.a, par.k, par.hp, par.d
    m = bytes([0, 0]) + msg
    seed, root = pk[:n], pk[n:]
    r = sig[:n]
    sig_fors = sig[n:n * (1 + k * (a + 1))]
    sig_ht = sig[n * (1 + k * (a + 1)):]

    # H_msg
    inner = hashlib.sha256(r + seed + root + m).digest()
    c.add("H_msg.inner", len(r + seed + root + m))
    out = b""
    ctr = 0
    while len(out) < par.m:
        out += hashlib.sha256(r + seed + inner + ctr.to_bytes(4, "big")).digest()
        c.add("H_msg.mgf1", len(r + seed + inner) + 4)
        ctr += 1
    digest = out[:par.m]

    k1 = (k * a + 7) // 8
    k2 = (par.h - hp + 7) // 8
    md = digest[:k1]
    tree = int.from_bytes(digest[k1:k1 + k2], "big") % 2 ** (par.h - hp)
    leaf = int.from_bytes(digest[k1 + k2:k1 + k2 + (hp + 7) // 8], "big") % 2 ** hp

    def F(ad, x):
        c.add("F", 64 + 22 + len(x))
        return hashlib.sha256(seed + bytes(64 - n) + ad + x).digest()[:n]

    def H(ad, x, kind="H"):
        c.add(kind, 64 + 22 + len(x))
        return hashlib.sha256(seed + bytes(64 - n) + ad + x).digest()[:n]

    # FORS
    roots = b""
    for i, index in enumerate(R.base_2b(md, a, k)):
        part = sig_fors[i * (a + 1) * n:(i + 1) * (a + 1) * n]
        t = (i << a) + index
        node = F(R.adrs(0, tree, R.FORS_TREE, leaf, 0, t), part[:n])
        idx = t
        for j in range(a):
            sib = part[n * (j + 1):n * (j + 2)]
            pair = node + sib if idx % 2 == 0 else sib + node
            idx //= 2
            node = H(R.adrs(0, tree, R.FORS_TREE, leaf, j + 1, idx), pair)
        roots += node
    node = H(R.adrs(0, tree, R.FORS_ROOTS, leaf), roots, "T_k")

    size = n * (par.len + hp)
    for layer in range(d):
        part = sig_ht[layer * size:(layer + 1) * size]
        digits = R.base_2b(node, 4, par.len1)
        csum = sum(15 - x for x in digits) << 4
        digits += R.base_2b(csum.to_bytes(2, "big"), 4, 3)
        ends = b""
        for i, x in enumerate(digits):
            v = part[n * i:n * (i + 1)]
            for j in range(x, 15):
                v = F(R.adrs(layer, tree, R.WOTS_HASH, leaf, i, j), v)
                c.steps[layer] += 1
            ends += v
        node = H(R.adrs(layer, tree, R.WOTS_PK, leaf), ends, "T_len")
        idx = leaf
        for j in range(hp):
            sib = part[n * (par.len + j):n * (par.len + j + 1)]
            pair = node + sib if idx % 2 == 0 else sib + node
            idx //= 2
            node = H(R.adrs(layer, tree, R.TREE, 0, j + 1, idx), pair)
        leaf, tree = tree % 2 ** hp, tree >> hp
    return node == root, c


def main():
    par = R.P128S
    vecs = json.load(open(os.path.join(ROOT, "vectors", "SLHDSA128s.json")))
    rows = []
    for v in vecs:
        if "pk" not in v or "sig" not in v:
            continue
        pk, sig, msg = bytes.fromhex(v["pk"]), bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])
        ok, c = verify_counted(par, pk, msg, sig)
        total = sum(c.kinds.values())
        S = sum(c.steps)
        rows.append((v["name"], ok, v.get("valid"), total, S, c.gas, c.kinds, c.steps))
        print("%-28s valid=%s ok=%s  calls=%4d  S=%4d  255+S=%4d  precompile_gas=%7d" %
              (v["name"], v.get("valid"), ok, total, S, 255 + S, c.gas))
        if total != 255 + S:
            print("   MISMATCH kinds:", c.kinds)
    return rows


if __name__ == "__main__":
    main()
