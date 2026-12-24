#!/usr/bin/env python3
"""A plain FIPS 205 slh_keygen / slh_sign for SLH-DSA-SHA2-128s, written from the standard's
algorithms, plus the pieces a grinding signer needs on their own:

  wots_pk(layer, tree, leaf)   the WOTS+ public key of one leaf          (FIPS 205 Alg. 5)
  xmss_root(layer, tree)       the root of one XMSS tree, cached         (Alg. 9)
  fors_pk_from_sk(md,tree,leaf) the FORS public key                      (Alg. 14/15)
  layer_cost(v)                the WOTS+ chain steps a verifier walks for the message v

Correctness is checked against ref/slhdsa_ref.verify.
"""

import hashlib
import hmac
import os
import sys

ROOT = "/projects/pq-evm-verifiers"
sys.path.insert(0, os.path.join(ROOT, "ref"))
import slhdsa_ref as R

PAR = R.P128S
N, H, D, HP, A, K, M = PAR.n, PAR.h, PAR.d, PAR.hp, PAR.a, PAR.k, PAR.m
LEN1, LEN = PAR.len1, PAR.len
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = 0, 1, 2, 3, 4, 5, 6

_sha = hashlib.sha256
Z48 = bytes(48)


def adrs(layer, tree, kind, a=0, b=0, c=0):
    return (bytes([layer]) + tree.to_bytes(8, "big") + bytes([kind])
            + a.to_bytes(4, "big") + b.to_bytes(4, "big") + c.to_bytes(4, "big"))


class Key:
    def __init__(self, sk_seed=None, sk_prf=None, pk_seed=None):
        self.sk_seed = sk_seed or os.urandom(N)
        self.sk_prf = sk_prf or os.urandom(N)
        self.pk_seed = pk_seed or os.urandom(N)
        self.pre = self.pk_seed + Z48          # the first 64-byte block of F/H/T/PRF
        self._xmss = {}
        self.pk_root = self.xmss_root(D - 1, 0)
        self.pk = self.pk_seed + self.pk_root

    # --- the tweakable hashes of FIPS 205 section 11.2.1 ---
    def F(self, ad, m):
        return _sha(self.pre + ad + m).digest()[:N]

    def Hs(self, ad, m):
        return _sha(self.pre + ad + m).digest()[:N]

    def PRF(self, ad):
        return _sha(self.pre + ad + self.sk_seed).digest()[:N]

    def PRFmsg(self, opt_rand, msg):
        return hmac.new(self.sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]

    # --- WOTS+ ---
    def wots_pk(self, layer, tree, leaf):
        pre, sks, ad0 = self.pre, self.sk_seed, (bytes([layer]) + tree.to_bytes(8, "big"))
        ends = bytearray()
        for i in range(LEN):
            ab = i.to_bytes(4, "big")
            a_prf = ad0 + bytes([WOTS_PRF]) + leaf.to_bytes(4, "big") + ab + b"\0\0\0\0"
            v = _sha(pre + a_prf + sks).digest()[:N]
            base = ad0 + bytes([WOTS_HASH]) + leaf.to_bytes(4, "big") + ab
            for j in range(15):
                v = _sha(pre + base + j.to_bytes(4, "big") + v).digest()[:N]
            ends += v
        return _sha(pre + ad0 + bytes([WOTS_PK]) + leaf.to_bytes(4, "big") + bytes(8) + bytes(ends)).digest()[:N]

    def wots_sign(self, m, layer, tree, leaf):
        digits = R.base_2b(m, 4, LEN1)
        csum = sum(15 - x for x in digits) << 4
        digits += R.base_2b(csum.to_bytes(2, "big"), 4, 3)
        pre, ad0 = self.pre, (bytes([layer]) + tree.to_bytes(8, "big"))
        out = bytearray()
        for i, x in enumerate(digits):
            ab = i.to_bytes(4, "big")
            a_prf = ad0 + bytes([WOTS_PRF]) + leaf.to_bytes(4, "big") + ab + b"\0\0\0\0"
            v = _sha(pre + a_prf + self.sk_seed).digest()[:N]
            base = ad0 + bytes([WOTS_HASH]) + leaf.to_bytes(4, "big") + ab
            for j in range(x):
                v = _sha(pre + base + j.to_bytes(4, "big") + v).digest()[:N]
            out += v
        return bytes(out)

    # --- XMSS ---
    def xmss_tree(self, layer, tree):
        """Every node of one XMSS tree, level by level; level 0 are the 2^h' WOTS+ public keys."""
        got = self._xmss.get((layer, tree))
        if got is not None:
            return got
        pre, ad0 = self.pre, (bytes([layer]) + tree.to_bytes(8, "big") + bytes([TREE]) + bytes(4))
        levels = [[self.wots_pk(layer, tree, i) for i in range(1 << HP)]]
        for z in range(1, HP + 1):
            prev, cur = levels[-1], []
            zb = z.to_bytes(4, "big")
            for i in range(len(prev) // 2):
                cur.append(_sha(pre + ad0 + zb + i.to_bytes(4, "big") + prev[2 * i] + prev[2 * i + 1]).digest()[:N])
            levels.append(cur)
        self._xmss[(layer, tree)] = levels
        return levels

    def xmss_root(self, layer, tree):
        return self.xmss_tree(layer, tree)[HP][0]

    def xmss_auth(self, layer, tree, leaf):
        lv = self.xmss_tree(layer, tree)
        return b"".join(lv[z][(leaf >> z) ^ 1] for z in range(HP))

    # --- FORS ---
    def fors_sk(self, tree, leaf, idx):
        return self.PRF(adrs(0, tree, FORS_PRF, leaf, 0, idx))

    def fors_tree_root(self, tree, leaf, i, want_auth=None):
        """The root of the i-th FORS tree (2^a leaves), and optionally the auth path of `want_auth`."""
        pre = self.pre
        ad_prf = bytes([0]) + tree.to_bytes(8, "big") + bytes([FORS_PRF]) + leaf.to_bytes(4, "big") + bytes(4)
        ad_t = bytes([0]) + tree.to_bytes(8, "big") + bytes([FORS_TREE]) + leaf.to_bytes(4, "big")
        base = i << A
        cur = []
        for j in range(1 << A):
            t = (base + j).to_bytes(4, "big")
            sk = _sha(pre + ad_prf + t + self.sk_seed).digest()[:N]
            cur.append(_sha(pre + ad_t + bytes(4) + t + sk).digest()[:N])
        auth = []
        node = cur[want_auth] if want_auth is not None else None
        pos = want_auth
        for z in range(1, A + 1):
            zb = z.to_bytes(4, "big")
            if want_auth is not None:
                auth.append(cur[(pos) ^ 1])
                pos >>= 1
            nxt = []
            for q in range(len(cur) // 2):
                nxt.append(_sha(pre + ad_t + zb + ((base >> z) + q).to_bytes(4, "big")
                                + cur[2 * q] + cur[2 * q + 1]).digest()[:N])
            cur = nxt
        return cur[0], auth

    def fors_pk(self, md, tree, leaf, with_sig=False):
        idxs = R.base_2b(md, A, K)
        roots = b""
        sig = bytearray()
        for i, ix in enumerate(idxs):
            root, auth = self.fors_tree_root(tree, leaf, i, ix if with_sig else None)
            roots += root
            if with_sig:
                sig += self.fors_sk(tree, leaf, (i << A) + ix)
                for s in auth:
                    sig += s
        pk = _sha(self.pre + adrs(0, tree, FORS_ROOTS, leaf) + roots).digest()[:N]
        return (pk, bytes(sig)) if with_sig else pk

    # --- the whole signature ---
    def split_digest(self, digest):
        k1 = (K * A + 7) // 8
        k2 = (H - HP + 7) // 8
        md = digest[:k1]
        tree = int.from_bytes(digest[k1:k1 + k2], "big") % 2 ** (H - HP)
        leaf = int.from_bytes(digest[k1 + k2:k1 + k2 + (HP + 7) // 8], "big") % 2 ** HP
        return md, tree, leaf

    def digest_of(self, r, msg):
        inner = _sha(r + self.pk_seed + self.pk_root + msg).digest()
        out = b""
        c = 0
        while len(out) < M:
            out += _sha(r + self.pk_seed + inner + c.to_bytes(4, "big")).digest()
            c += 1
        return out[:M]

    def index_of(self, opt_rand, msg):
        """(R, md, tree, leaf) for one value of opt_rand: three SHA-256 compressions' worth of work."""
        r = self.PRFmsg(opt_rand, msg)
        return (r,) + self.split_digest(self.digest_of(r, msg))

    def sign(self, msg, opt_rand=None, ctx=b""):
        mprime = bytes([0, len(ctx)]) + ctx + msg
        r, md, tree, leaf = self.index_of(opt_rand if opt_rand is not None else self.pk_seed, mprime)
        pk_fors, sig_fors = self.fors_pk(md, tree, leaf, with_sig=True)
        out = bytearray(r + sig_fors)
        node, t, lf = pk_fors, tree, leaf
        for layer in range(D):
            out += self.wots_sign(node, layer, t, lf)
            out += self.xmss_auth(layer, t, lf)
            node = self.xmss_root(layer, t)
            lf, t = t % 2 ** HP, t >> HP
        assert node == self.pk_root
        return bytes(out)


def layer_cost(v):
    """The WOTS+ chain steps a verifier walks for a one-time signature of the n-byte value v."""
    digits = R.base_2b(v, 4, LEN1)
    c = sum(15 - x for x in digits)
    return c + 45 - ((c & 15) + ((c >> 4) & 15) + ((c >> 8) & 15))


def steps_of(key, msg, opt_rand, ctx=b""):
    """S = sum of the 7 layers' chain steps, from the key alone: no signature needed.
    W_0 is the FORS public key; W_j (j>=1) is the root of the layer j-1 XMSS tree."""
    mprime = bytes([0, len(ctx)]) + ctx + msg
    r, md, tree, leaf = key.index_of(opt_rand, mprime)
    s = [layer_cost(key.fors_pk(md, tree, leaf))]
    t = tree
    for layer in range(D - 1):
        s.append(layer_cost(key.xmss_root(layer, t)))
        t >>= HP
    return r, tree, leaf, s
