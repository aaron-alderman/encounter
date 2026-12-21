# Encounter Feature Benchmark 1.0

This baseline covers **52 cases across eight suites** and **74 named feature checks**. **35 cases** have a matched Rust reference. The other cases use an explicit conformance oracle for the Encounter toolchain, data exchange, durable service, or browser workflow.

- [Pinned baseline and raw samples](baseline.json)
- [Rust comparisons](rust-comparisons.md)
- [Verified feature coverage and expansion catalogue](coverage.md)
- [Indicative hotspots](hotspots.md) and [diagnostic samples](diagnostics.json)
- [Runners, fixtures, and expected-output pins](artifact-pins.json)
- [Publication checksums](SHA256SUMS)

## Measurement protocol

The reference system is Linux on an AMD EPYC runner. The baseline uses nine interleaved trials on one logical CPU. Each cold invocation starts a fresh process after the correctness preflight warms the filesystem cache. Streams and batches report total elapsed time and normalize it by the declared operation count. RSS and file-open counts come from separate runs. The p95 is the nearest-rank sample of the recorded observations.

Qualification verified the expected output on each measurement, checked 19 exact Dependency Assurance budgets and one-unit-below refusal outcomes, and checked heterogeneous guest fuel and atomic failure on item 64. Loader, hosted-application, and native Rust measurements preserve the runner identity and expected output for their own comparison. Assurance runners use different optimizations and the same declared outcomes and budget checks.

The baseline is a public projection of the qualified run. It retains the timings, resource metrics, feature IDs, fixture digests, runner identities, and reference-configuration provenance. The published reference runner labels are artifact configurations rather than claims about a stock release build. The comparison measures those exact pinned binaries.

Run `python3 verify.py` in this directory to check the published checksums, case counts, exact-budget evidence, and feature links. The artifact inventory provides the identities required for an exact replay.
