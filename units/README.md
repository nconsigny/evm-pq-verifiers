# Tests

`python3 tools/pq.py test` runs every program on its vectors (vectors/Name.json: official ones where they fit the
call, signatures of reference implementations, and negatives that each fail one check), and `forge test -vv` deploys
each code and runs the same vectors in Foundry (test/Verifiers.t.sol). This folder has the parts of the programs that
are run alone (Name.eas, and yul/Name.yul for the Yul) and the other tests:

    .venv/bin/python units/mldsa_fuzz.py            # ML-DSA against dilithium-py and ref/mldsa.py
    python3 tools/pq.py test units/MLDSA44Internal  # ACVP cases on Verify_internal (also 65, 87, *Rejections)
    .venv/bin/python ref/fndsa_vectors.py --fuzz 5000
    python3 units/test_fndsa.py                     # the stages of FN-DSA alone, at their bounds
    .venv/bin/python units/test_slhdsa_acvp.py      # every ACVP case of the two sets
    .venv/bin/python units/fuzz_slhdsa.py
    .venv/bin/python units/fuzz_shrincs.py          # SHRINCS against the BIP's implementation and ref/shrincs.py
    python3 units/slhdsa_comments.py                # the stack comments geas does not follow alone
    .venv/bin/python units/test_slhdsa_env.py       # SLH-DSA and SHRINCS without the precompile, and under a gas limit
    python3 units/test_refusals.py                   # every verifier: the call fails on what holds no signature, a proof frame's input among them
    python3 units/test_endings.py                    # every verifier, in its code: a call that succeeds has returned the word 1, on any input
    python3 units/test_p521_field.py; .venv/bin/python units/fuzz_p521.py
    python3 units/test_p521h.py                     # P521H: P521's vectors with hints, a fuzz against ref/p521h.py, the routines at their bounds, programs less one test
    python3 units/p521h_gas.py                      # P521H: the execution by part, what a transaction pays by tail
    python3 units/p521h_comments.py                 # P521H: the stack comments geas does not follow alone
    .venv/bin/python units/test_mldsa_k.py          # the K family: kernels alone, vectors, ACVP, fuzz
    .venv/bin/python units/test_mldsa_h.py          # H: each comparison alone, SampleInBall's bound, forced builds, fuzz
    .venv/bin/python units/test_mldsa_c.py          # KC, HC: keys in contracts, changed contracts
    .venv/bin/python units/test_mldsa_p.py          # KP: the unpacking and t1 alone, fuzz with any key bytes
    .venv/bin/python units/test_mldsa_k2.py         # the "2" kernels alone, against Python and the ported ones
    .venv/bin/python units/test_mldsa_2.py          # K2, H2, KC2, HC2
    .venv/bin/python units/test_mldsa_j.py          # J2, JC2: every bit of the junctions, forced builds, fuzz
    .venv/bin/python units/test_mldsa_acvp.py       # every NIST ACVP sigVer case, 180, through four paths
    .venv/bin/python units/test_mldsa_ball.py       # SampleInBall of the exact families on any first block
    .venv/bin/python units/test_mldsa_j.py          # J2, JC2: the comparisons with every bit flipped, forced builds, fuzz
    .venv/bin/python units/test_mldsa_expand.py     # Expand, ExpandP, Register against the references, and end to end
    python3 research/tools/gas_limits.py MLDSA44KC2  # with less gas than it takes: a failed call, never an answer
    python3 units/test_keccak1y.py; python3 units/test_keccakf2.py   # the newer Keccak-f, in code and as a kernel
    .venv/bin/python units/mldsa_2_gas.py           # the execution figures above (also mldsa_h_gas, mldsa_c_gas, mldsa_p_gas)
    .venv/bin/python research/check_fingerprint.py  # the identity the hinted hashing rests on
    python3 units/test_keccak4x.py; python3 units/test_keccak1x.py; python3 units/test_sha512.py

The vectors are written by ref/*_vectors.py (`.venv`: pycryptodome, dilithium-py, slh-dsa, cryptography; FN-DSA's
signer is the Rust tool of ref/fndsa_tool; SHRINCS's is the BIP's own implementation, which ref/shrincs_vectors.py
downloads at a pinned commit).

## The stack comments

The sources are written as those of lean-sphincs are: every instruction is followed by the stack that it leaves, top
first, and geas checks these comments; `tools/pq.py build` fails if geas has anything to say. geas follows the stack
only through the code it reaches without a computed jump: of a program made of routines it reads the code before the
first call and the first routine. units/slhdsa_comments.py, units/slhdsa2_comments.py and units/p521h_comments.py have
it read the rest for the SLH-DSA programs and for P521H (with the routines of src/p521/geas/lib/P521Field.eas that
P521H places); the other programs that have routines are not covered that way.
