"""SLH-DSA-SHA2-128s and SLH-DSA-SHA2-192s: slh_verify of FIPS 205, written plainly from its algorithms, for the
tests. `verify(par, pk, msg, sig)` is slh_verify with the empty context string; `verify_internal` is
slh_verify_internal (Algorithm 20). `trace` collects what a debugger wants to see."""

import hashlib


class Par:
    def __init__(self, name, n, h, d, hp, a, k, m):
        self.name, self.n, self.h, self.d, self.hp, self.a, self.k, self.m = name, n, h, d, hp, a, k, m
        self.len1 = 2 * n
        self.len = self.len1 + 3
        self.sig = n * (1 + k * (a + 1) + h + d * self.len)
        self.big = hashlib.sha512 if n > 16 else hashlib.sha256         # H, T and H_msg; F is SHA-256
        self.block = 128 if n > 16 else 64


P128S = Par("SLH-DSA-SHA2-128s", 16, 63, 7, 9, 12, 14, 30)
P192S = Par("SLH-DSA-SHA2-192s", 24, 63, 7, 9, 14, 17, 39)

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4


def adrs(layer, tree, kind, a=0, b=0, c=0):
    """The 22 bytes of an address: layer, tree, type, then three words of 4 bytes."""
    return bytes([layer]) + tree.to_bytes(8, "big") + bytes([kind]) + a.to_bytes(4, "big") + b.to_bytes(4, "big") + c.to_bytes(4, "big")


def F(par, seed, ad, m):
    return hashlib.sha256(seed + bytes(64 - par.n) + ad + m).digest()[:par.n]


def H(par, seed, ad, m):
    return par.big(seed + bytes(par.block - par.n) + ad + m).digest()[:par.n]


def h_msg(par, r, seed, root, m):
    inner = par.big(r + seed + root + m).digest()
    out, counter = b"", 0
    while len(out) < par.m:
        out += par.big(r + seed + inner + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:par.m]


def base_2b(x, b, out_len):
    bits = int.from_bytes(x, "big") >> (8 * len(x) - b * out_len)
    return [(bits >> (b * (out_len - 1 - i))) & ((1 << b) - 1) for i in range(out_len)]


def climb(par, seed, node, index, path, make):
    """The root of the tree that `node`, of index `index`, is a leaf of: make(height, index) is the address."""
    for j, sibling in enumerate(path):
        pair = node + sibling if index % 2 == 0 else sibling + node
        index //= 2
        node = H(par, seed, make(j + 1, index), pair)
    return node


def fors_pk(par, sig_fors, md, seed, tree, leaf):
    n, a = par.n, par.a
    roots = b""
    for i, index in enumerate(base_2b(md, a, par.k)):
        part = sig_fors[i * (a + 1) * n:(i + 1) * (a + 1) * n]
        t = (i << a) + index
        node = F(par, seed, adrs(0, tree, FORS_TREE, leaf, 0, t), part[:n])
        roots += climb(par, seed, node, t, [part[n * (j + 1):n * (j + 2)] for j in range(a)],
                       lambda z, x: adrs(0, tree, FORS_TREE, leaf, z, x))
    return H(par, seed, adrs(0, tree, FORS_ROOTS, leaf), roots)


def wots_pk(par, sig, m, seed, layer, tree, leaf):
    n = par.n
    digits = base_2b(m, 4, par.len1)
    csum = sum(15 - x for x in digits) << 4
    digits += base_2b(csum.to_bytes(2, "big"), 4, 3)
    ends = b""
    for i, x in enumerate(digits):
        v = sig[n * i:n * (i + 1)]
        for j in range(x, 15):
            v = F(par, seed, adrs(layer, tree, WOTS_HASH, leaf, i, j), v)
        ends += v
    return H(par, seed, adrs(layer, tree, WOTS_PK, leaf), ends)


def verify_internal(par, pk, m, sig, trace=None):
    n = par.n
    if len(sig) != par.sig or len(pk) != 2 * n:
        return False
    seed, root = pk[:n], pk[n:]
    r, sig_fors, sig_ht = sig[:n], sig[n:n * (1 + par.k * (par.a + 1))], sig[n * (1 + par.k * (par.a + 1)):]
    digest = h_msg(par, r, seed, root, m)
    k1 = (par.k * par.a + 7) // 8
    k2 = (par.h - par.hp + 7) // 8
    md = digest[:k1]
    tree = int.from_bytes(digest[k1:k1 + k2], "big") % 2**(par.h - par.hp)
    leaf = int.from_bytes(digest[k1 + k2:k1 + k2 + (par.hp + 7) // 8], "big") % 2**par.hp
    node = fors_pk(par, sig_fors, md, seed, tree, leaf)
    if trace is not None:
        trace += [("digest", digest), ("fors", node)]
    size = n * (par.len + par.hp)
    for layer in range(par.d):
        part = sig_ht[layer * size:(layer + 1) * size]
        node = wots_pk(par, part, node, seed, layer, tree, leaf)
        node = climb(par, seed, node, leaf, [part[n * (par.len + j):n * (par.len + j + 1)] for j in range(par.hp)],
                     lambda z, x: adrs(layer, tree, TREE, 0, z, x))
        if trace is not None:
            trace.append(("root %d" % layer, node))
        leaf, tree = tree % 2**par.hp, tree >> par.hp
    return node == root


def verify(par, pk, msg, sig, ctx=b""):
    return len(ctx) <= 255 and verify_internal(par, pk, bytes([0, len(ctx)]) + ctx + msg, sig)


def answer(par, data):
    """What the verifier must return on the input `data`: pk || sig || msg."""
    head = 2 * par.n + par.sig
    return len(data) >= head and verify(par, data[:2 * par.n], data[head:], data[2 * par.n:head])
