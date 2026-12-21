# Encounter Feature Benchmark 1.0 — source-backed baseline

This run rebuilt and timed the hosted Encounter runtime from [admitted source commit `66231a662325`](https://github.com/aaron-alderman/encounter/commit/66231a6623250d51bfdaa6a5bb738e83c4e061c0) using [Encounter Platform `b4ac3fb878c0`](https://github.com/aaron-alderman/encounter-platform/commit/b4ac3fb878c05aa58c78ad86b939169cc1e7b544).

All 52 workloads qualified, including 49 same-run Rust comparisons. 47 of the 49 were below 2× Rust. Each runner used 15 interleaved trials on one logical CPU of an AMD EPYC 4245P Linux host.

The hosted executable SHA-256 is `8695a15f55712220daf83e5a86b097d5d7688bee9aac3545d2d2bf2e905b6d2d`. The run used the same workload manifest, inputs, reference executables, Assurance images, and matched expected outputs as baseline 2. The hosted build also changes the toolchain image-build oracle, which includes the executable pin.

Rebuild the hosted runtime with Rust 1.93.1 using `ENCOUNTER_PLATFORM_ROOT` set to the pinned Platform checkout, then run `cargo build --locked --release --bin encounter`.

The machine-readable [baseline](baseline.json) records build and fixture identities, the Rust comparisons, and every exact Assurance result. Its SHA-256 is `01bca37cb602e2f636d9570777cfb104558e4127e676fdec82328a8a485db218`.

## Rust comparisons

| Workload | Encounter ms | Rust ms | Ratio |
|---|---:|---:|---:|
| `applications.repair-cafe.stream` | 15.701 | 7.533 | 2.084221× |
| `features.import.64.stream` | 8.671 | 4.192 | 2.068526× |
| `features.import.16.stream` | 4.287 | 2.356 | 1.819647× |
| `applications.life-board.stream` | 10.941 | 6.047 | 1.809168× |
| `features.import.16.cold` | 2.639 | 1.579 | 1.671543× |
| `applications.north-river-256.stream` | 44.358 | 27.420 | 1.617715× |
| `applications.life-board.cold` | 2.403 | 1.509 | 1.592998× |
| `applications.repair-cafe.cold` | 2.717 | 1.715 | 1.584069× |
| `kernels.histogram.32.cold` | 2.413 | 1.526 | 1.581152× |
| `features.matrix.4.cold` | 2.439 | 1.553 | 1.570337× |
| `applications.north-river-256.cold` | 2.614 | 1.669 | 1.565994× |
| `features.import.64.cold` | 2.431 | 1.562 | 1.556412× |
| `applications.north-river-16.stream` | 19.216 | 12.385 | 1.551560× |
| `kernels.histogram.4096.stream` | 60.887 | 39.820 | 1.529058× |
| `applications.north-river-16.cold` | 2.249 | 1.476 | 1.524140× |
| `kernels.reduce.32.cold` | 2.314 | 1.522 | 1.520491× |
| `features.matrix.4.stream` | 2.294 | 1.551 | 1.479285× |
| `kernels.reduce.32.stream` | 2.775 | 1.890 | 1.468482× |
| `features.matrix.12.cold` | 2.080 | 1.439 | 1.445073× |
| `features.matrix.24.cold` | 2.077 | 1.441 | 1.441344× |
| `kernels.reduce.512.cold` | 2.271 | 1.580 | 1.436892× |
| `features.exchange.3.cold` | 2.227 | 1.560 | 1.427452× |
| `features.matrix.24.stream` | 2.848 | 2.014 | 1.414343× |
| `features.matrix.12.stream` | 2.376 | 1.681 | 1.413554× |
| `kernels.histogram.512.cold` | 2.233 | 1.582 | 1.411096× |
| `kernels.histogram.4096.cold` | 3.528 | 2.573 | 1.371244× |
| `kernels.histogram.32.stream` | 2.812 | 2.052 | 1.370851× |
| `kernels.reduce.4096.cold` | 3.393 | 2.491 | 1.362150× |
| `features.exchange.32.cold` | 2.711 | 2.008 | 1.349848× |
| `features.exchange.3.stream` | 3.466 | 2.651 | 1.307454× |
| `features.exchange.96.cold` | 3.980 | 3.090 | 1.287984× |
| `kernels.reduce.512.stream` | 8.103 | 6.376 | 1.270826× |
| `kernels.reduce.4096.stream` | 54.281 | 42.889 | 1.265638× |
| `kernels.histogram.512.stream` | 9.040 | 7.328 | 1.233719× |
| `features.exchange.32.stream` | 14.623 | 12.734 | 1.148397× |
| `features.exchange.96.stream` | 39.352 | 36.011 | 1.092776× |
| `service.source.stream-restart` | 107.919 | 105.598 | 1.021980× |
| `service.image.stream-restart` | 143.801 | 142.051 | 1.012321× |
| `browser.form.12` | 1832.903 | 1815.415 | 1.009633× |
| `browser.form.8` | 1493.761 | 1489.299 | 1.002996× |
| `service.image.restart` | 136.526 | 136.177 | 1.002559× |
| `browser.form.3` | 1076.565 | 1074.991 | 1.001464× |
| `browser.form.1` | 861.672 | 865.444 | 0.995642× |
| `service.source.restart` | 96.873 | 97.865 | 0.989856× |
| `assurance.acyclicity.cold` | 18.401 | 19.582 | 0.939673× |
| `loader.empty` | 14.141 | 19.443 | 0.727304× |
| `assurance.reachability.cold` | 17.947 | 24.888 | 0.721115× |
| `assurance.reachability.batch64` | 309.217 | 498.703 | 0.620043× |
| `assurance.acyclicity.batch64` | 81.019 | 219.733 | 0.368714× |

## Dependency Assurance budgets

All 19 cutoffs returned the pinned reply or refusal. All 19 one-unit-below runs refused with empty stdout. The acyclicity and reachability batches each verified 64 proofs with varying fuel, and each refused atomically when proof 64 was one unit short.

| Case | Exact cutoff | Outcome at cutoff |
|---|---:|---|
| `test.dependencyGraph` | 41,444 | success |
| `test.projectionSubjects` | 21,488 | success |
| `test.projectionEdges` | 40,989 | success |
| `test.dependencyRanking` | 44,957 | success |
| `test.dependencyTheorem` | 20,611 | success |
| `test.namedTheorems` | 28,942 | success |
| `test.reachability` | 46,608 | success |
| `test.proofEquality` | 3,662 | success |
| `cli.graph` | 21,032 | success |
| `cli.theorem` | 17,253 | success |
| `cli.reachability` | 24,032 | success |
| `cli.invalid-mode` | 11 | Expected theorem, graph, or reachability. |
| `probe.cycle` | 20,655 | Dependency cycle prevents prerequisite ordering. |
| `probe.rank` | 128 | Acyclicity proof must rank each prerequisite before its subject. |
| `probe.reachability` | 20,790 | Expected a declared subject for reachability. |
| `probe.omittedEdge` | 21,153 | REL projection dropped forward edge application -> dataset. |
| `probe.forgedPath` | 20,842 | Reachability witness cites an undeclared edge. |
| `probe.theorem` | 371 | Expected the general acyclicity theorem. |
| `probe.forwardReference` | 8,428 | Unknown or unchecked theorem. |
