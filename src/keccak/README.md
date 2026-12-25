# The Keccak permutations

What ML-DSA and FN-DSA hash with. These are not verifiers: files that the verifiers include, and one kernel.

`src/keccak/geas/lib/Keccak1y.eas` permutes one state in code (21,138 gas; the round of MuncleUscles/pq-ratchets #943,
looped) and src/keccak/geas/lib/Keccak4y.eas four states at once (46,834); the exact ML-DSA families use them.
src/keccak/geas/lib/Keccak1x.eas (22,080), src/keccak/geas/lib/Keccak4x.eas (53,393) and the kernel
src/keccak/geas/KeccakF2.eas (20,753 a call, a program of its own) are the earlier and the alternative forms
(research/KECCAK-RESULTS.md).

The Yul files of `yul/` are written from these by tools/yul_lift.py (research/yul/README.md).
