"""The hash-based verifiers in Yul where the vectors do not go, as units/test_slhdsa_env.py does for the geas ones
(the audit of 2026-12-23): no precompile at its address, and a gas limit that the caller chooses.

  1. With an account that has no code in the place of the precompile, every call succeeds and computes nothing: the
     answer must never be 1. The forgeries of the audit (units/data/*_forged_without_precompile.hex) are signatures
     that a program which does not look at what the calls returned accepts there. Each program is compiled with 0x42
     for the address of its precompile, and run with no code at 0x42, then with code that reverts.
  2. When a call that hashes the message fails for want of gas, a valid signature must get no answer, and not 0. A
     signature of a message of 65,536 bytes is run at limits up to a little more than what it takes.

    .venv/bin/python units/test_yul_env.py [limits, 400]"""
import concurrent.futures, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "ref"), os.path.join(ROOT, "units")]
import pq, yul

HERE, AT42 = "0x" + "00" * 19 + "aa", "0x" + "00" * 19 + "42"
PRECOMPILE = {"SLHDSA128s2": 2, "SLHDSA192s": 2, "SHRINCS": 2, "P521": 5}
FORGED = {"SLHDSA128s2": "slhdsa128s", "SLHDSA192s": "slhdsa192s"}


def redirected(name):
    text, settings = yul.source(name)
    text, count = re.subn(r"staticcall\(gas\(\), %d," % PRECOMPILE[name], "staticcall(gas(), 0x42,", text)
    assert count and count == len(re.findall(r"staticcall\(", re.sub(r"//.*", "", text))), "%s: a call that is not of the precompile" % name
    return yul.compile_(text, settings)


def without_precompile(name):
    code, bad = redirected(name), []
    cases = [(c[0]["name"], c[1]) for c in yul.cases_of(name) if c[0]["valid"]]
    if name in FORGED:
        data = bytes.fromhex(open(os.path.join(ROOT, "units", "data", FORGED[name] + "_forged_without_precompile.hex")).read())
        assert pq.run(yul.code_of(name), data)[0] == pq.REFUSED, "the forgery is accepted with the precompile"
        cases.append(("the forgery of the audit", data))
    jobs = [(what, data, there) for what, data in cases for there in ("", "5f5ffd")]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for (what, _, there), out in zip(jobs, pool.map(lambda j: pq.run_at(HERE, j[1], {HERE: code, AT42: j[2]}, gas=10**8)[0], jobs)):
            if out == pq.ONE:
                bad.append("%s answers 1 with %s at the precompile's address: %s" % (name, "a revert" if there else "no code", what))
    print("%-12s %3d runs without the precompile: %s" % (name, len(jobs), "never 1" if not bad else "; ".join(bad[:3])), flush=True)
    return bad


def long_signed():
    """A valid signature of a long message for each program: (name, what, input)."""
    import hashlib, random, slhdsa, slhdsa_vectors
    import fuzz_yul_slh as made
    msg = hashlib.shake_256(b"a long message").digest(65536)
    par, package = slhdsa_vectors.SETS["SLHDSA128s"]
    pk, sk = slhdsa_vectors.keygen(par, b"units/test_yul_env.py")
    return [("SLHDSA128s2", "", pk + slhdsa.SecretKey(sk, package).sign_pure(msg) + msg)] + made.long_shrincs(msg)


def gas_limits(name, what, data, count):
    code, bad = yul.code_of(name), []
    out, need = pq.run(code, data)
    assert out == pq.ONE, (name, what)
    limits = sorted({need * i // count for i in range(1, count + 1)} | set(range(max(1, need - 40), need + 3)))
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        outs = list(pool.map(lambda gas: pq.run_at(HERE, data, {HERE: code}, gas=gas)[0], limits))
    zeros = [gas for gas, out in zip(limits, outs) if out not in (None, pq.ONE)]
    if zeros:
        bad.append("%s %s answers 0 to a valid signature at %d of the limits, %d to %d" % (name, what, len(zeros), zeros[0], zeros[-1]))
    print("%-12s %-10s a valid signature of 65,536 bytes (%d gas) at %d limits: %s" % (name, what, need, len(limits), "no answer or 1" if not bad else bad[0]), flush=True)
    return bad


if __name__ == "__main__":
    bad = [b for name in PRECOMPILE for b in without_precompile(name)]
    bad += [b for name, what, data in long_signed() for b in gas_limits(name, what, data, int(sys.argv[1]) if len(sys.argv) > 1 else 400)]
    sys.exit(1 if bad else 0)
