"""The hash-based verifiers in Yul (src/*/yul/*.hex) against the geas programs (src/*/geas/*.hex, units/Sha512.hex): on every input
the two answers must be the same, and be 1 on the signatures as they are made.

    .venv/bin/python -B units/fuzz_yul_slh.py PART [seed]          (each part takes about a minute, 8 processes)

    signed128, signed192, signedstateless, signedstateful
             new keys and new signatures (the package slh-dsa; the reference implementation and `path_sign` of
             ref/shrincs_vectors.py), and changes of them drawn at random: those of units/fuzz_slhdsa.py and
             units/fuzz_shrincs.py, and a bit flipped in a part of the signature that is drawn first
    tampered the same changes on the valid vectors of the three verifiers
    short    every length from 0 to 130 bytes, lengths about those where a signature is whole, and random bytes
    depths   SHRINCS: a stateful signature at each depth, 1 to 255; the same with an index out of range
    roots    inputs whose signature is random bytes, on codes changed to return the root that they compute and not
             the comparison with the key's: the roots must be the same, 16 or 24 bytes. A stateful signature gets a
             counter that makes the digits sum to 240, so that the chains run
    gas      with too little gas: the Yul answers 1 on no input that is not valid, and gives no answer or the right
             one on those that are; the geas's behaviour is shown beside
    sha512   the compression function, on the empty input and 0 to 3 blocks
"""
import concurrent.futures as cf, os, random, re, subprocess, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, d) for d in ("tools", "ref", "units")]
import pq, yul
import layout
import shrincs as sref, shrincs_vectors as sv
NAMES = ("SLHDSA128s2", "SLHDSA192s", "SHRINCS")
code = lambda name: (pq.code_of(yul.geas_of(name) if "/" in name else name), yul.code_of(name))


def both(name, inputs, codes=None, cut=None):
    """The answers of the two on `inputs`: they must be equal."""
    g, y = codes or code(name)
    with cf.ThreadPoolExecutor(8) as pool:
        a, b = (list(pool.map(lambda d: pq.run(c, d), inputs)) for c in (g, y))
    out = []
    for d, (p, _), (q, _) in zip(inputs, a, b):
        assert p is not None and q is not None, "%s: a run fails on %s" % (name, d.hex())
        if cut: p, q = p[:cut], q[:cut]
        assert p == q, "%s: geas %s, Yul %s on %s" % (name, p, q, d.hex())
        out.append(p)
    return out


def part(rng, name, data):
    """One bit flipped in one part of the signature, each part being drawn as often."""
    d = bytearray(data)
    n, head, k, a, layers, ln, hp = {"SLHDSA128s2": (16, 32, 14, 12, 7, 35, 9), "SLHDSA192s": (24, 48, 17, 14, 7, 51, 9), "SHRINCS": (16, 49, 10, 13, 5, 35, 9)}[name]
    if name == "SHRINCS" and d[48] != 255:
        s = sref.sf_index_bytes(d[48]); at = 65 + s; kind = rng.randrange(6)
        lo, hi = [(48, 49), (49, 65), (65, at), (at, at + 2), (at + 2, at + 514), (at + 514, at + 514 + 16 * (255 - d[48]))][kind]
    else:
        fors, ht, layer = head + n, head + n * (1 + k * (a + 1)), n * (ln + hp)
        t, l = fors + rng.randrange(k) * (a + 1) * n, ht + rng.randrange(layers) * layer
        lo, hi = [(head, head + n), (t, t + n), (t + n, t + n * (a + 1)), (l, l + n * ln), (l + n * ln, l + layer)][rng.randrange(5)]
    d[rng.randrange(lo, hi)] ^= 1 << rng.randrange(8)
    return bytes(d)


def split(name, data):
    pk = {"SLHDSA128s2": 32, "SLHDSA192s": 48, "SHRINCS": 48}[name]
    size = {"SLHDSA128s2": 7856, "SLHDSA192s": 16224}.get(name) or sref.split(data[48:])
    return data[:pk], data[pk:pk + size], data[pk + size:]


def changes(rng, name, data, other, count):
    import fuzz_shrincs, fuzz_slhdsa, slhdsa_vectors
    pk, sig, msg = split(name, data)
    par = {"SLHDSA128s2": "SLHDSA128s", "SLHDSA192s": "SLHDSA192s"}.get(name)
    out = []
    for j in range(count):
        if j % 2: out.append(part(rng, name, data))
        elif par: out.append(fuzz_slhdsa.changed(rng, slhdsa_vectors.SETS[par][0], pk, sig, msg, other))
        else: out.append(fuzz_shrincs.changed(rng, pk, sig, msg, other))
    return out


def sign(job):
    """Two signatures by a new key: (name, input, input)."""
    kind, seed = job
    rng = random.Random("fuzz_slh %s %s" % (kind, seed))
    msgs = rng.randbytes(rng.randrange(301)), rng.randbytes(rng.randrange(1, 301))
    if kind in ("SLHDSA128s", "SLHDSA192s"):
        import slhdsa, slhdsa_vectors
        par, package = slhdsa_vectors.SETS[kind]
        pk, sk = slhdsa_vectors.keygen(par, rng.randbytes(16))
        key = slhdsa.SecretKey(sk, package)
        return [pk + key.sign_pure(m) + m for m in msgs]
    if kind == "stateless":
        impl = sv.bip()
        sk, pk = impl.shrincs_keygen(rng.randbytes(48), bytes([0, 3]))
        return [pk + impl.shrincs_sign(m, b"", sk, None, None) + m for m in msgs]
    depth = rng.choice([rng.randrange(1, 256), rng.randrange(1, 40)])
    index = rng.randrange(2**min(depth, 32))
    pk, key = sv.path_key("fuzz_slh %s %d %d" % (seed, depth, index), 255 - depth, index)
    return [pk + sv.path_sign(key, m) + m for m in msgs]


def long_shrincs(msg):
    """For units/test_yul_env.py: a stateless and a stateful signature of `msg`: (program, kind, input)."""
    impl = sv.bip()
    sk, pk = impl.shrincs_keygen(bytes(range(48)), bytes([0, 3]))
    pk2, key = sv.path_key("long_shrincs", 255 - 3, 5)
    return [("SHRINCS", "stateless", pk + impl.shrincs_sign(msg, b"", sk, None, None) + msg), ("SHRINCS", "stateful", pk2 + sv.path_sign(key, msg) + msg)]


def signed(name, kind, keys, count, seed):
    rng = random.Random("signed %s %s" % (kind, seed))
    with cf.ProcessPoolExecutor(8) as pool:
        made = list(pool.map(sign, [(kind, "%s/%d" % (seed, i)) for i in range(keys)]))
    inputs, must = [], []
    for a, b in made:
        tampered = changes(rng, name, a, split(name, b)[1], count)
        inputs += [a, b] + tampered
        must += [True, True] + [None] * len(tampered)
    says = both(name, inputs)
    assert all(s == pq.ONE for s, m in zip(says, must) if m), "a signature as it was made is refused"
    print("%s: %d new signatures (%s) accepted by both, %d changes of them, %d of which both accept: all answers equal" % (
        name, 2 * keys, kind, len(inputs) - 2 * keys, sum(s == pq.ONE for s, m in zip(says, must) if not m)))


def tampered(seed):
    for name, count in zip(NAMES, (60, 25, 12)):
        rng = random.Random("tampered %s %s" % (name, seed))
        valid = [d for v, d, _ in yul.cases_of(name) if v["valid"]]
        inputs = [c for i, d in enumerate(valid) for c in changes(rng, name, d, split(name, valid[i - 1])[1], count)]
        says = both(name, inputs)
        print("%s: %d changes of the %d valid vectors, both accept %d: all answers equal" % (name, len(inputs), len(valid), sum(s == pq.ONE for s in says)))


def short(seed):
    for name in NAMES:
        rng = random.Random("short %s %s" % (name, seed))
        head = {"SLHDSA128s2": 7888, "SLHDSA192s": 16272, "SHRINCS": 5825}[name]
        valid = [d for v, d, _ in yul.cases_of(name) if v["valid"]]
        inputs = [valid[0][:n] for n in range(131)] + [rng.randbytes(n) for n in range(0, 131, 5)]
        inputs += [valid[0][:head + d] for d in (-33, -2, -1, 0, 1)] + [bytes(n) for n in (0, 1, 32, 49, head - 1, head, head + 1)]
        inputs += [rng.randbytes(rng.randrange(head + 200)) for _ in range(20)]
        if name == "SHRINCS":
            for d in valid:                                    # at the end of each signature, stateless and stateful
                size = 48 + sref.split(d[48:]); inputs += [d[:size - 1], d[:size], d[:size + 1]]
        says = both(name, inputs)
        print("%s: %d short, truncated and random inputs, from 0 bytes, both accept %d: all answers equal" % (name, len(inputs), sum(s == pq.ONE for s in says)))


def depths(seed):
    """A signature at each depth of the stateful tree, 1 to 255, and the same with an index too large by 2^depth."""
    good, bad = [], []
    for depth in range(1, 256):
        rng = random.Random("depths %s %d" % (seed, depth)); index = rng.randrange(2**min(depth, 32)); msg = rng.randbytes(32)
        pk, key = sv.path_key("depths %s %d" % (seed, depth), 255 - depth, index)
        good.append(pk + sv.path_sign(key, msg) + msg)
        s = sref.sf_index_bytes(255 - depth)
        if depth < 8 * s: bad.append(good[-1][:65] + (index + 2**depth).to_bytes(s, "big") + good[-1][65 + s:])
    assert set(both("SHRINCS", good)) == {pq.ONE} and set(both("SHRINCS", bad)) == {pq.REFUSED}
    print("SHRINCS: a signature at each of the 255 depths accepted by both, %d with an index out of range refused by both" % len(bad))


def root_codes(name):
    """The two programs, changed to return the root and not its comparison with the key's."""
    tree = tempfile.mkdtemp()
    layout.copy_geas(tree)
    for f in ("lib/SLHDSA2Core.eas", "lib/SLHDSACore.eas", "lib/Sha512.eas", name + ".eas"):
        path = (layout.geas_lib(f[4:-4]) if f.startswith("lib/") else layout.geas(name)) + ".eas"
        text = open(os.path.join(tree, path)).read()
        # after the root is loaded: return it
        text, n = re.subn(r"(^ +push (?:NODE_)?PAYLOAD +;[^\n]*\n +mload +; \[root,[^\n]*\n)", r"\1    push 0\n    mstore\n    push 32\n    push 0\n    return\n", text, flags=re.M)
        assert n == {"lib/SLHDSA2Core.eas": 1, "SLHDSA192s.eas": 1, "SHRINCS.eas": 2}.get(f, 0), (f, n)
        open(os.path.join(tree, path), "w").write(re.sub(r"(;[^\n]*)?$", "", text, flags=re.M))
    run = subprocess.run([pq.GEAS, "-a", layout.geas(name) + ".eas"], capture_output=True, text=True, cwd=tree)
    assert run.returncode == 0, run.stderr[-1000:]
    text, settings = yul.source(name)
    old, new = {"SLHDSA192s": (r"mstore\(0, and\(shr\(5, returndatasize\(\)\), .*\n", "mstore(0, node)\n"),
                "SLHDSA128s2": (r"mstore\(0, and\(shr\(5, returndatasize\(\)\), and\(called, same\)\)\)", "mstore(0, mload(PAYLOAD()))"),
                "SHRINCS": (r"mstore\(0, and\(shr\(5, returndatasize\(\)\), same\)\)", "mstore(0, mload(PAYLOAD()))")}[name]
    text, n = re.subn(old, new, text)
    assert n == 1
    return run.stdout.strip(), yul.compile_(text, settings)


def roots(seed):
    for name, count in zip(NAMES, (150, 40, 400)):
        rng = random.Random("roots %s %s" % (name, seed))
        head = {"SLHDSA128s2": 7888, "SLHDSA192s": 16272, "SHRINCS": 5825}[name]
        inputs = []
        for i in range(count):
            d = bytearray(rng.randbytes(head + rng.randrange(200)))
            if name == "SHRINCS":
                if i % 4:
                    h = d[48] = rng.choice([rng.randrange(255), rng.randrange(215, 255)]); s = sref.sf_index_bytes(h)
                    d[65:65 + s] = rng.randrange(2**min(255 - h, 32)).to_bytes(s, "big")      # of another index the geas has the root elsewhere
                    d = grind(bytes(d))
                else: d[48] = 255
            inputs.append(bytes(d))
        says = both(name, inputs, root_codes(name), 2 + 2 * (24 if name == "SLHDSA192s" else 16))
        assert len(set(says)) == len(says) and pq.ZERO[:len(says[0])] not in says and pq.REFUSED not in says, "roots that are the same"
        print("%s: %d random signatures: the two compute the same root on each, all different" % (name, len(inputs)))


def grind(d):
    """`d`, a stateful input, with a counter that gives digits of sum 240."""
    from hashlib import sha256
    pk, h = d[:48], d[48]
    s = sref.sf_index_bytes(h); idx = int.from_bytes(d[65:65 + s], "big"); p = 65 + s
    leaf = bytes([h]) + idx.to_bytes(8, "big"); m = d[p + 514 + 16 * (255 - h):]
    R = d[49:65]
    digest = sha256(R + pk[:16] + sha256(R + pk[:16] + pk[32:] + leaf + b"\0\0" + pk[16:32] + m).digest() + leaf).digest()
    for c in range(65536):
        code_ = sha256(pk[:16] + bytes(48) + leaf + b"\x16" + digest + bytes(8) + c.to_bytes(2, "big")).digest()[:16]
        if sum((b >> 4) + (b & 15) for b in code_) == 240: return d[:p] + c.to_bytes(2, "big") + d[p + 2:]
    raise AssertionError


def gas(seed):
    for name in NAMES:
        rng = random.Random("gas %s %s" % (name, seed))
        g, y = code(name)
        valid = [d for v, d, _ in yul.cases_of(name) if v["valid"]]
        few = [valid[0], valid[-1]] + ([valid[len(valid) // 2]] if name == "SHRINCS" else [])
        few += [d + bytes(rng.choice([100000, 400000])) for d in few[:1]]          # a long message: its hash can fail alone
        jobs = []
        for d in few:
            bad = bytearray(d); bad[20] ^= 1
            for data, right in ((d, None), (bytes(bad), pq.REFUSED)):
                full = [pq.run(c, data) for c in (g, y)]
                right = full[0][0]
                assert full[1][0] == right
                jobs += [(data, right, [int(u * f) for _, u in full]) for f in [rng.random() for _ in range(12)] + [0.02, 0.5, 0.9, 0.99, 0.999, 0.9999, 1]]
                jobs += [(data, right, [u - k for _, u in full]) for k in (1, 2, 5, 40, 120, 250)]
        def one(job):
            data, right, limits = job
            return [pq.run(c, data, gas=l)[0] for c, l in zip((g, y), limits)]
        with cf.ThreadPoolExecutor(8) as pool: out = list(pool.map(one, jobs))
        count = {}
        for (data, right, limits), pair in zip(jobs, out):
            for who, o in zip(("geas", "Yul"), pair):
                kind = "no answer" if o is None else "the answer" if o == right else "0 on a valid input" if o == pq.REFUSED else "WRONG 1"
                assert kind != "WRONG 1" and (who, kind) != ("Yul", "0 on a valid input"), (name, who, limits)
                count[who, kind] = count.get((who, kind), 0) + 1
        print("%s: %d runs with too little gas or just enough:" % (name, len(jobs)), ", ".join("%s %s %d" % (*k, v) for k, v in sorted(count.items())))


def sha512(seed):
    rng = random.Random("sha512 %s" % seed)
    state = lambda f: b"".join(bytes(24) + f(8) for _ in range(8))              # 8 words of 64 bits, then blocks
    ones, zeros = (lambda n: b"\xff" * n), bytes
    inputs = [b""] + [state(f) + g(128 * n) for f in (ones, zeros, rng.randbytes) for g in (ones, zeros, rng.randbytes) for n in range(4)]
    inputs += [state(rng.randbytes) + rng.randbytes(128 * rng.randrange(1, 4)) for _ in range(400)]
    says = both("units/Sha512", inputs)
    print("units/Sha512: %d inputs, the empty one and 0 to 3 blocks, %d answers: all equal; the empty input gives %s.." % (len(inputs), len(set(says)), says[0][48:66]))


if __name__ == "__main__":
    what, seed = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "0"
    start = time.time()
    if what == "signed128": signed("SLHDSA128s2", "SLHDSA128s", 24, 24, seed)
    elif what == "signed192": signed("SLHDSA192s", "SLHDSA192s", 12, 24, seed)
    elif what == "signedstateless": signed("SHRINCS", "stateless", 16, 24, seed)
    elif what == "signedstateful": signed("SHRINCS", "stateful", 60, 24, seed)
    else: {"tampered": tampered, "short": short, "depths": depths, "roots": roots, "gas": gas, "sha512": sha512}[what](seed)
    print("%.0f s" % (time.time() - start))
