# FN-DSA (provisional)

Gas is that of the execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork). The call and
its answer are in the [README](../../README.md) of the repository.

| Program | Scheme | pk, sig (bytes) | Code (bytes) | Gas |
|---|---|---|---|---|
| FNDSA512 | FN-DSA-512 (provisional, see below) | 897, 666 | 9,099 | 0.78M to 0.95M |
| FNDSA1024 | FN-DSA-1024 (provisional) | 1793, 1280 | 10,123 | 1.57M to 1.77M |

The input is `pk || sig || msg`. FN-DSA is not a standard yet: FIPS 206 is not published. The verifiers match Thomas
Pornin's fn-dsa (github.com/pornin/rust-fn-dsa, commit 0629bb1, v0.4.0; raw message, empty context), which differs
from round-3 Falcon. They must be checked again when FIPS 206 is published.

Both programs hash with the Keccak permutation of src/keccak/geas/lib/Keccak1x.eas
([src/keccak/README.md](../keccak/README.md)).
