"""With less gas than a verification takes, a verifier that calls kernels must fail or still answer 1 for a
signature that holds: never 0. tools/pq.py's `run` ignores its gas limit when other accounts are given (the
limit comes from the prestate), so this sweep uses `run_at`, which applies it.
Usage: gas_limits.py Name [Name ...]"""
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "tools")]
import pq

VERIFIER = "0x00000000000000000000000000000000005e71f1"
for name in sys.argv[1:]:
    vectors = pq.vectors_of(name)
    v = next(v for v in vectors if v["valid"] and len(v["msg"]) == 64)
    data, accounts = pq.prepared(name, v)
    held = {(a if a.startswith("0x") else "0x" + a).lower(): code for a, code in accounts.items()}
    held[VERIFIER] = pq.code_of(name)
    out, full, _ = pq.run_at(VERIFIER, data, held, gas=10**9)
    assert out == pq.ONE, (name, out)
    # the least limit that answers 1, by bisection: a call keeps a 64th aside at each kernel call
    lo, hi = full - 1, full + full // 32 + 5000
    assert pq.run_at(VERIFIER, data, held, gas=hi)[0] == pq.ONE
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if pq.run_at(VERIFIER, data, held, gas=mid)[0] == pq.ONE:
            hi = mid
        else:
            lo = mid
    least = hi
    limits = sorted({least - 1, least - 2, least - 100, least - 1000, full, full - 1, full - 1000, full - 10000, full - 50000,
                     full * 3 // 4, full // 2, full // 3, full // 4, full // 8, full // 16, 100000, 50000, 21000, 5000, 1000, 100, 1}
                    | {full - k * (full // 40) for k in range(1, 40)})
    answers = {}
    for gas in limits:
        if gas < 1:        # a limit of 0 in the prestate is read by `evm run` as no limit
            continue
        out = pq.run_at(VERIFIER, data, held, gas=gas)[0]
        answers[out] = answers.get(out, 0) + 1
        assert out in (None, pq.ONE), "%s answers %s with %d gas (it takes %d)" % (name, out, gas, full)
        assert out is None or gas >= least, (name, gas, least)
    print("%-11s takes %7d; least limit that answers 1: %7d (%d more); %d limits below it: %d fail, %d answer 1, 0 answer anything else" % (
        name, full, least, least - full, len([g for g in limits if g >= 1]), answers.get(None, 0), answers.get(pq.ONE, 0)))
