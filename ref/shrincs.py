"""SHRINCS (BIP 363, draft 0.2.0): the verification of a signature, for an empty context. This repository's own
reading of the specification, which shares no code with its reference implementation (impl/shrincs.py of
github.com/SHRINCS/shrincs-bip); ref/shrincs_vectors.py has the two agree on every vector.

A public key is PK.seed || sl_root || sf_root, 16 bytes each. The first byte of a signature says which of the two
schemes signed:

    255     the stateless one, SLH-DSA of FIPS 205 with SHA-256 and the parameters n = 16, h = 45, d = 5,
            h' = 9, a = 13, k = 10, w = 16, on sf_root || msg: 5,777 bytes
    h       below 255, the stateful one: a one-time signature (WOTS+C: 32 chains whose digits sum to 240, and no
            checksum) by the leaf of height h of a tree of height 255, whose depth is 255 - h, and the siblings
            of the nodes from it to the root: 532 + (the bytes of the leaf's index, 1 to 4) + 16 (255 - h) bytes

verify() takes the signature at its exact length; split() says where a signature ends in sig || msg, which is how
the EVM verifier takes it.
"""

import hashlib

N = 16
K, A = 10, 13                       # the FORS trees, their height
LAYERS, HP = 5, 9                   # the layers of the hypertree, the height of their trees
LEN = 35                            # the chains of a stateless one-time key: 32 digits, 3 of checksum
CHAINS = 32                         # the chains of a stateful one-time key
SUM = 240                           # the sum of their digits
HEIGHT = 255                        # the height of the stateful tree
SL_SIG = 1 + N * (1 + K * (A + 1) + LAYERS * (LEN + HP))

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4
C_HASH, C_PK, C_TREE, C_GRIND = 16, 17, 18, 22


def sha(data):
    return hashlib.sha256(data).digest()


def adrs(height, index, kind, a=0, b=0, c=0):
    """An address, 22 bytes: the layer, or the height of a stateful node (1 byte); the tree, or the index of a
    stateful node (8); the type (1); three words of 4 bytes."""
    return bytes([height]) + index.to_bytes(8, "big") + bytes([kind]) + a.to_bytes(4, "big") + b.to_bytes(4, "big") + c.to_bytes(4, "big")


def T(seed, address, data):
    """F, H and T: they differ by the length of `data` only."""
    return sha(seed + bytes(48) + address + data)[:N]


def digits(data, count):
    return [(data[i // 2] >> (4 if i % 2 == 0 else 0)) & 15 for i in range(count)]


def climb(seed, node, index, siblings, address):
    """The root of the tree that has `node` at `index` of its height 0, `siblings` being those of the nodes
    from it to the root; address(height, index) is that of a node."""
    for level in range(len(siblings) // N):
        pair = node + siblings[N * level:][:N] if (index >> level) % 2 == 0 else siblings[N * level:][:N] + node
        node = T(seed, address(level + 1, index >> (level + 1)), pair)
    return node


def sf_index_bytes(height):
    return (min(HEIGHT - height, 32) + 7) // 8


def split(data):
    """The length of the signature that `data` starts with, by its first byte, or None if `data` is shorter."""
    if not data:
        return None
    size = SL_SIG if data[0] == HEIGHT else 1 + N + sf_index_bytes(data[0]) + 2 + N * CHAINS + N * (HEIGHT - data[0])
    return size if len(data) >= size else None


def verify_stateless(seed, sl_root, sf_root, sig, msg):
    R, fors, ht = sig[1:1 + N], sig[1 + N:][:N * K * (A + 1)], sig[1 + N + N * K * (A + 1):]
    digest = sha(R + seed + sha(R + seed + sl_root + bytes(2) + sf_root + msg) + bytes(4))
    md = int.from_bytes(digest, "big")
    tree = int.from_bytes(digest[17:22], "big") % 2**(HP * (LAYERS - 1))
    leaf = int.from_bytes(digest[22:24], "big") % 2**HP
    roots = b""
    for i in range(K):
        part = fors[N * (A + 1) * i:][:N * (A + 1)]
        index = (i << A) | ((md >> (256 - A * (i + 1))) & (2**A - 1))
        node = T(seed, adrs(0, tree, FORS_TREE, leaf, 0, index), part[:N])
        roots += climb(seed, node, index, part[N:], lambda height, at: adrs(0, tree, FORS_TREE, leaf, height, at))
    node = T(seed, adrs(0, tree, FORS_ROOTS, leaf), roots)
    for layer in range(LAYERS):
        part = ht[N * (LEN + HP) * layer:][:N * (LEN + HP)]
        d = digits(node, 32)
        csum = sum(15 - x for x in d)
        d += [(csum >> 8) & 15, (csum >> 4) & 15, csum & 15]
        ends = b""
        for chain in range(LEN):
            v = part[N * chain:][:N]
            for step in range(d[chain], 15):
                v = T(seed, adrs(layer, tree, WOTS_HASH, leaf, chain, step), v)
            ends += v
        node = T(seed, adrs(layer, tree, WOTS_PK, leaf), ends)
        node = climb(seed, node, leaf, part[N * LEN:], lambda height, at: adrs(layer, tree, TREE, 0, height, at))
        leaf, tree = tree % 2**HP, tree >> HP
    return node == sl_root


def verify_stateful(seed, sl_root, sf_root, sig, msg):
    height = sig[0]
    depth = HEIGHT - height
    size = sf_index_bytes(height)
    R, index = sig[1:1 + N], int.from_bytes(sig[1 + N:][:size], "big")
    if index >> depth:
        return False
    rest = sig[1 + N + size:]
    counter, chains, siblings = rest[:2], rest[2:][:N * CHAINS], rest[2 + N * CHAINS:]
    leaf = bytes([height]) + index.to_bytes(8, "big")
    digest = sha(R + seed + sha(R + seed + sf_root + leaf + bytes(2) + sl_root + msg) + leaf)
    d = digits(sha(seed + bytes(48) + adrs(height, index, C_GRIND)[:10] + digest + bytes(8) + counter)[:N], CHAINS)
    if sum(d) != SUM:
        return False
    ends = b""
    for chain in range(CHAINS):
        v = chains[N * chain:][:N]
        for step in range(d[chain], 15):
            v = T(seed, adrs(height, index, C_HASH, 0, chain, step), v)
        ends += v
    node = T(seed, adrs(height, index, C_PK), ends)
    return climb(seed, node, index, siblings, lambda level, at: adrs(height + level, at, C_TREE)) == sf_root


def verify(pk, sig, msg):
    """shrincs_verify(msg, sig, ctx, pk) for the empty ctx."""
    if len(pk) != 3 * N or split(sig) != len(sig):
        return False
    seed, sl_root, sf_root = pk[:N], pk[N:2 * N], pk[2 * N:]
    return (verify_stateless if sig[0] == HEIGHT else verify_stateful)(seed, sl_root, sf_root, sig, msg)


def verify_input(data):
    """What the EVM verifier answers on the input pk || sig || msg."""
    size = split(data[3 * N:])
    return size is not None and verify(data[:3 * N], data[3 * N:][:size], data[3 * N + size:])
