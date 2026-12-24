#!/usr/bin/env python3
"""The Yul equivalents of the geas programs: their codes, their answers, and what each costs against geas.

    python3 tools/yul.py build [Name ...]     compiles Name.yul into Name.hex (all of them, if none is named)
    python3 tools/yul.py check                fails if a code is not what solc makes of its source
    python3 tools/yul.py tune Name [Vector]   compiles Name under each setting of SETTINGS and prints bytes and gas
    python3 tools/yul.py test [Name ...]      runs each program on the vectors of its geas original: the answers must
                                              be those of the vectors, and the gas is compared vector by vector
    python3 tools/yul.py profile Name         where the gas of one run goes, by kind of instruction, geas and Yul
    python3 tools/yul.py source Name          prints the source with its includes in place, which solc takes as it is

src/SCHEME/yul/Name.yul is the equivalent of src/SCHEME/geas/Name.eas, units/yul/Name.yul that of units/Name.eas: the
same input, the same output, the same algorithm. src/SCHEME/yul/lib/ is what several include, by a line
`//@include SCHEME/yul/lib/File.yul` (the path is from src/); that line is the one thing here that is not Yul. A line `//@solc key=value ..` gives the settings that the
program is compiled with, the best that `tune` found for it: steps (the sequence of the Yul optimizer; `default` is
solc's own, `:` is none), runs, ssa (1: the experimental code generator on the SSA control-flow graph), limit (the
largest code, 24576 if it is not given).

Two rules keep the comparison honest. The runtime code is an object whose name ends by `_deployed`, inside the one that
creates it: solc takes any other for creation code, whose bytes run once, and then writes the long constants in the
way that is short and not in the way that is cheap (MLDSAForward2 costs twice the gas). And `verbatim` is refused: it
is a hole in the language through which assembly passes.

The gas is that of `tools/pq.py`: the execution alone, by go-ethereum's `evm run`. SOLC is the compiler, 0.8.38.
"""
import collections, concurrent.futures, glob, json, os, random, re, resource, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layout, pq

ROOT = pq.ROOT
SOLC = os.environ.get("SOLC", os.path.expanduser("~/.local/share/svm/0.8.38/solc-0.8.38"))
SOLC_VERSION = "0.8.38"
MEMORY, SECONDS, WORKERS = 3 << 30, 20, 8       # a run of solc: at most this, and so many at a time
DEFAULTS = {"steps": "default", "runs": "1000000", "ssa": "0", "limit": str(pq.CODE_LIMIT)}
# The sequences of the Yul optimizer that `tune` tries: solc's own, none, and some that put constants in place and
# leave the order of the code as it is written, which is what a program written with the stack in mind wants.
SEQUENCES = ("default", ":", "es:", "dhfoDesuTu:", "dhfogvies:ul", "dhfoDgvulfnTUtnIfes:", "dhfoDesicT:")
SETTINGS = [{"steps": s, "runs": r, "ssa": a} for s in SEQUENCES for r, a in (("1000000", "0"), ("1000000", "1"), ("200", "0"))]


class Failed(Exception):
    pass


def path_of(name):
    """A program in Yul: src/SCHEME/yul/Name.yul, or units/yul/Name.yul for the name units/Name."""
    return os.path.join(ROOT, "units", "yul", name[6:] + ".yul") if name.startswith("units/") else os.path.join(ROOT, layout.yul(name) + ".yul")


def programs(names=()):
    found = sorted(os.path.basename(p)[:-4] for p in glob.glob(os.path.join(ROOT, "src", "*", "yul", "*.yul")))
    found += sorted("units/" + os.path.basename(p)[:-4] for p in glob.glob(os.path.join(ROOT, "units", "yul", "*.yul")))
    return list(names) or found


def source(name):
    """The source of a program with its includes in place, and its settings."""
    def expand(text):
        return re.sub(r"^[ \t]*//@include (\S+)[ \t]*$", lambda m: expand(open(os.path.join(ROOT, "src", m.group(1))).read()), text, flags=re.M)
    text = expand(open(path_of(name)).read())
    given = re.search(r"^//@solc (.*)$", text, re.M)
    settings = {**DEFAULTS, **dict(item.split("=", 1) for item in (given.group(1).split() if given else ()))}
    bare = re.sub(r"//.*|/\*.*?\*/", "", text)
    assert "verbatim" not in bare, "%s: verbatim is not Yul" % name
    return text, settings


def compile_(text, settings):
    """The runtime code, in hexadecimal, of a source under some settings."""
    request = {"language": "Yul", "sources": {"in": {"content": text}}, "settings": {
        "evmVersion": "cancun", "outputSelection": {"*": {"*": ["evm.deployedBytecode.object"]}},
        "optimizer": {"enabled": True, "runs": int(settings["runs"]), "details": {"yul": True, **(
            {} if settings["steps"] == "default" else {"yulDetails": {"stackAllocation": True, "optimizerSteps": settings["steps"]}})}}}}
    if settings["ssa"] == "1":
        request["settings"].update(viaSSACFG=True, experimental=True)
    try:
        run = subprocess.run([SOLC, "--standard-json"], input=json.dumps(request), capture_output=True, text=True, timeout=SECONDS,
                             preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY)))
    except subprocess.TimeoutExpired:
        raise Failed("more than %d s" % SECONDS)
    try:
        answer = json.loads(run.stdout)
    except ValueError:
        raise Failed((run.stdout + run.stderr).strip()[-300:] or "exit %d" % run.returncode)
    errors = [e["formattedMessage"] for e in answer.get("errors", ()) if e["severity"] == "error"]
    if errors:
        raise Failed(errors[0][:1500])
    codes = [c["evm"]["deployedBytecode"]["object"] for f in answer["contracts"].values() for c in f.values() if c["evm"].get("deployedBytecode", {}).get("object")]
    if len(codes) != 1:
        raise Failed("no object whose name ends by _deployed")
    return codes[0]


def code_of(name):
    return open(path_of(name)[:-4] + ".hex").read().strip()


def geas_of(name):
    """The name that tools/pq.py has for the geas original."""
    return name


def inputs(name):
    """The vectors of the original, each with its input and the contracts that are there."""
    base = os.path.basename(name)
    vectors = pq.vectors_of(base)
    return [(v, *pq.prepared(base, v)) for v in vectors]


def lanes(rng, count, bound):
    return b"".join(rng.randrange(bound).to_bytes(8, "big") for _ in range(count))


def words(rng, count, bits):
    return b"".join(rng.getrandbits(bits).to_bytes(32, "big") for _ in range(count))


# The programs that have no file of vectors: what makes an input of each. The answer must be that of the original.
DRAWN = {
    "MLDSAForward2": lambda rng: lanes(rng, 256, 2 * 8380417),
    "MLDSA44Matrix3": lambda rng: lanes(rng, 256 * 5, 1 << 27) + rng.randbytes(1056 * 5),
    "MLDSA65Matrix2": lambda rng: lanes(rng, 256 * 6, 1 << 27) + rng.randbytes(1056 * 6),
    "MLDSA87Matrix3": lambda rng: lanes(rng, 256 * 8, 1 << 27) + rng.randbytes(1056 * 8),
    "KeccakF2": lambda rng: words(rng, 25, 64),
    "units/Keccak1x": lambda rng: words(rng, 25, 64) + rng.randrange(1, 4).to_bytes(32, "big"),
    "units/Keccak1y": lambda rng: words(rng, 25, 64) + rng.randrange(1, 4).to_bytes(32, "big") + rng.randbytes(1024),
    "units/Keccak4y": lambda rng: words(rng, 25, 256) + rng.randrange(1, 4).to_bytes(32, "big") + rng.randbytes(1792),
    "units/Sha512": lambda rng: words(rng, 8, 64) + rng.randbytes(128 * rng.randrange(1, 4)),
}


def drawn(name, count):
    """Inputs of a program without vectors, in the form of `inputs`; what is expected is what the original returns."""
    original = pq.code_of(geas_of(name))
    datas = [DRAWN[name](random.Random("%s %d" % (name, i))) for i in range(count)]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return [({"name": "input %d" % i, "valid": True, "output": out, "gas": gas}, data, None)
                for i, (data, (out, gas)) in enumerate(zip(datas, pool.map(lambda d: pq.run(original, d), datas)))]


def wanted(v):
    return v["output"] if "output" in v else pq.ONE if v["valid"] else pq.REFUSED


def with_yul_kernels(accounts):
    """The contracts of a run of a Yul program: the kernels that it calls are the Yul ones, at the addresses that the
    program has for the geas ones."""
    if not accounts:
        return accounts
    ours = {pq.code_of(k): code_of(k) for k in ("MLDSAForward2", "MLDSA44Matrix3", "MLDSA65Matrix2", "MLDSA87Matrix3")}
    return {address: ours.get(code, code) for address, code in accounts.items()}


def cases_of(name, count=200):
    if name in DRAWN:
        return drawn(name, count)
    return inputs(name) if os.path.exists(os.path.join(ROOT, "vectors", os.path.basename(name) + ".json")) else []


KINDS = {"stack": ("DUP", "SWAP", "POP"), "push": ("PUSH",), "jump": ("JUMP", "JUMPI", "JUMPDEST", "PC"), "memory": ("MLOAD", "MSTORE", "MSTORE8", "MCOPY", "CODECOPY", "MSIZE"),
         "input": ("CALLDATALOAD", "CALLDATACOPY", "CALLDATASIZE"), "call": ("STATICCALL", "GAS", "RETURNDATASIZE", "RETURNDATACOPY", "EXTCODECOPY", "KECCAK256")}


def traced(code, data, accounts):
    """The gas of one run by kind of instruction, that of the contracts it calls included in `call`."""
    with tempfile.TemporaryDirectory() as tmp:
        put = lambda n, t: open(os.path.join(tmp, n), "w").write(t)
        put("code", code); put("input", "0x" + data.hex())
        state = []
        if accounts:
            put("state", json.dumps({"config": pq.CHAIN, "gasLimit": hex(10**10), "difficulty": "0x0", "alloc": {a: {"code": "0x" + c, "balance": "0x0"} for a, c in accounts.items()}}))
            state = ["--prestate", os.path.join(tmp, "state")]
        run = subprocess.Popen([pq.EVM, "run", "--trace", "--trace.nostack", "--codefile", os.path.join(tmp, "code"), "--inputfile", os.path.join(tmp, "input"),
                                "--gas", str(10**9), *state], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        spent, count, before = collections.Counter(), collections.Counter(), None
        line = re.compile(r'"gas":"(0x[0-9a-f]+)".*"depth":(\d+).*"opName":"([A-Z0-9]+)"')
        for text in run.stdout:
            m = line.search(text)
            if not m or m.group(2) != "1":
                continue
            left, op = int(m.group(1), 16), re.sub(r"\d+$", "", m.group(3)) if m.group(3)[:3] in ("DUP", "SWA", "PUS") else m.group(3)
            if before:
                spent[before[1]] += before[0] - left
            count[op] += 1
            before = (left, op)
        run.wait()
    kinds = collections.Counter()
    for op, gas in spent.items():
        kinds[next((k for k, ops in KINDS.items() if op in ops), "arithmetic")] += gas
    return kinds, count


def profile(name, which=None):
    cases = cases_of(name, 1)
    case = next(c for c in cases if (c[0]["name"] == which if which else c[0]["valid"]))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        (geas, n), (ours, m) = pool.map(lambda run: traced(run[0], case[1], run[1]), ((pq.code_of(geas_of(name)), case[2]), (code_of(name), with_yul_kernels(case[2]))))
    print("%-12s %9s %9s %9s" % (name.split("/")[-1][:12], "geas", "Yul", "Yul-geas"))
    for k in ("arithmetic", "stack", "push", "memory", "jump", "input", "call"):
        print("%-12s %9d %9d %+9d" % (k, geas[k], ours[k], ours[k] - geas[k]))
    print("%-12s %9d %9d %+9d" % ("all", sum(geas.values()), sum(ours.values()), sum(ours.values()) - sum(geas.values())))
    for op in sorted(set(n) | set(m), key=lambda op: -abs(m[op] - n[op]))[:10]:
        print("    %-14s %7d %7d %+7d times" % (op, n[op], m[op], m[op] - n[op]))


def tune(name, which=None):
    text, _ = source(name)
    cases = cases_of(name, 1)
    case = next((c for c in cases if (c[0]["name"] == which if which else c[0]["valid"])), None)
    def one(settings):
        try:
            code = compile_(text, settings)
        except Failed as e:
            m = re.search(r"StackTooDeep|bad_alloc|Variable \S+ is \d+ slot|more than \d+ s", str(e))
            return settings, None, m.group(0) if m else str(e)[:120].replace("\n", " ")
        if not case:
            return settings, len(code) // 2, ""
        out, gas = pq.run(code, case[1], accounts=with_yul_kernels(case[2]))
        return settings, len(code) // 2, "%d gas%s" % (gas, "" if out == wanted(case[0]) else "  WRONG ANSWER %s" % out)
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        for settings, size, said in pool.map(one, SETTINGS):
            print("%-44s %s  %s" % (" ".join("%s=%s" % kv for kv in settings.items()), "%6d bytes" % size if size else "      fails", said), flush=True)
    if case:
        print("%-44s %6d bytes  %d gas" % ("geas", len(pq.code_of(geas_of(name))) // 2, pq.run(pq.code_of(geas_of(name)), case[1], accounts=case[2])[1]))


def test(name):
    """Runs the program and its original on the vectors. Returns (failures, [(gas of the original, gas here)] of
    the valid vectors, the same of the others)."""
    code, original = code_of(name), pq.code_of(geas_of(name))
    cases = cases_of(name)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        ours = list(pool.map(lambda c: pq.run(code, c[1], accounts=with_yul_kernels(c[2])), cases))
        theirs = list(pool.map(lambda c: pq.run(original, c[1], accounts=c[2]), cases))
    failures, valid, others = [], [], []
    for (v, _, _), (out, gas), (_, base) in zip(cases, ours, theirs):
        if out != wanted(v):
            failures.append("%s: %s, expected %s" % (v["name"], str(out)[:80], wanted(v)[:80]))
        (valid if v["valid"] else others).append((base, gas))
    return failures, valid, others


def build(name):
    text, settings = source(name)
    code = compile_(text, settings)
    if len(code) // 2 > int(settings["limit"]):
        raise Failed("%d bytes of code, above the limit" % (len(code) // 2))
    return code


def main(argv):
    command, names = argv[0], argv[1:]
    if command in ("build", "check"):
        version = subprocess.run([SOLC, "--version"], capture_output=True, text=True).stdout
        assert "Version: " + SOLC_VERSION in version, "SOLC is not solc %s" % SOLC_VERSION
        bad = False
        def one(name):
            try:
                return name, build(name)
            except Failed as e:
                return name, e
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            for name, code in pool.map(one, programs(names)):
                if isinstance(code, Failed):
                    print("%-28s %s" % (name, code)); bad = True
                elif command == "build":
                    open(path_of(name)[:-4] + ".hex", "w").write(code + "\n")
                    print("%-28s %6d bytes" % (name, len(code) // 2))
                elif not os.path.exists(path_of(name)[:-4] + ".hex") or code != code_of(name):
                    print("%-28s not the code of its source" % name); bad = True
        sys.exit(1 if bad else 0)
    elif command == "source":
        print(source(names[0])[0])
    elif command == "profile":
        profile(*names)
    elif command == "tune":
        tune(*names)
    elif command == "test":
        bad = False
        for name in programs(names):
            if name not in DRAWN and not os.path.exists(os.path.join(ROOT, "vectors", os.path.basename(name) + ".json")):
                print("%-16s no vectors" % name); continue
            failures, valid, others = test(name)
            bad = bad or bool(failures)
            base, ours = (sum(p[i] for p in valid) / max(1, len(valid)) for i in (0, 1))
            print("%-16s %3d valid, %3d not, %d failures; mean gas of the valid: geas %d, Yul %d (%+.2f%%); bytes: %d, %d" % (
                name, len(valid), len(others), len(failures), base, ours, 100 * (ours / base - 1) if base else 0, len(pq.code_of(geas_of(name))) // 2, len(code_of(name)) // 2), flush=True)
            for line in failures[:10]:
                print("    " + line)
        sys.exit(1 if bad else 0)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:] or ["help"])
