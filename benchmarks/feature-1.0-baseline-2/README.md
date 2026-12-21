# Encounter Feature Benchmark 1.0, baseline 2

All **49 matched workloads** ran strictly below **2.00× Rust** in median wall time. The slowest was the 64-row inventory stream at **1.981077×**. The full ranked run qualified 52 workloads and mapped 74 feature checks.

- [Ranked dashboard](ranking.html) and [all 49 Rust comparisons](rust-comparisons.md)
- [Raw timing samples and runner metadata](baseline.json)
- [Exact Assurance budgets](assurance-budgets.md) and [observed replies and refusals](assurance-budgets.json)
- [Feature coverage](coverage.md) and [artifact pins](artifact-pins.json)
- [Publication checksums](SHA256SUMS)

The baseline used 15 interleaved trials per implementation on a single logical CPU of an AMD EPYC 4245P Linux host. Cold workloads used fresh processes after correctness preflight warmed the filesystem cache. Every sample was checked against its expected output. The ratios use the declared same-run Rust references. The three toolchain conformance cases have their own expected outputs.

All 19 exact Dependency Assurance cutoffs matched the archived native Rust reference. Their one-unit-below requests refused with empty stdout. Both 64-proof batches returned the expected remaining fuel and refused atomically when the final proof was one unit short.

The benchmark retains the compiled runtime identity and fixture digests. The toolchain build oracle includes the pinned hosted executable’s digest. This publication retains the measured artifact configuration for each runner. It records the median for this run.

Run `python3 verify.py` in this directory to check publication checksums, every ranked ratio, feature mappings, and the exact Assurance evidence.
