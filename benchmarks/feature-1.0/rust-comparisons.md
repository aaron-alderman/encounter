# Rust comparisons

Median elapsed milliseconds per fresh invocation. A stream or batch contains the stated number of operations.
The ratio is Encounter elapsed time divided by Rust elapsed time. Each comparison shares its declared input and output contract.
Assurance, loading, hosted applications, and kernels use different runner configurations. Runner and image pins are in the baseline.

| Case | Encounter variant | Operations | Encounter ms | Rust ms | Ratio |
|---|---|---:|---:|---:|---:|
| `loader.empty` | local-relb | 0 | 18.97 | 27.12 | 0.70× |
| `loader.empty` | legacy-relb | 0 | 88.74 | 27.12 | 3.27× |
| `loader.empty` | text | 0 | 103.26 | 27.12 | 3.81× |
| `assurance.acyclicity.cold` | encounter | 1 | 26.96 | 31.69 | 0.85× |
| `assurance.acyclicity.batch64` | encounter | 64 | 121.45 | 328.63 | 0.37× |
| `assurance.reachability.cold` | encounter | 1 | 25.42 | 37.72 | 0.67× |
| `assurance.reachability.batch64` | encounter | 64 | 462.51 | 732.53 | 0.63× |
| `applications.repair-cafe.cold` | encounter | 1 | 5.47 | 1.87 | 2.92× |
| `applications.repair-cafe.stream` | encounter | 4,096 | 191.90 | 11.75 | 16.33× |
| `applications.life-board.cold` | encounter | 1 | 5.31 | 1.79 | 2.97× |
| `applications.life-board.stream` | encounter | 4,096 | 44.09 | 8.81 | 5.00× |
| `applications.north-river-16.cold` | encounter | 1 | 5.23 | 1.73 | 3.02× |
| `applications.north-river-16.stream` | encounter | 1,024 | 57.78 | 18.13 | 3.19× |
| `applications.north-river-256.cold` | encounter | 1 | 6.37 | 2.08 | 3.05× |
| `applications.north-river-256.stream` | encounter | 256 | 170.28 | 43.38 | 3.93× |
| `kernels.reduce.32.cold` | encounter | 1 | 5.28 | 1.74 | 3.03× |
| `kernels.reduce.32.stream` | encounter | 48 | 6.99 | 2.24 | 3.12× |
| `kernels.reduce.512.cold` | encounter | 1 | 5.08 | 1.80 | 2.82× |
| `kernels.reduce.512.stream` | encounter | 48 | 37.58 | 9.50 | 3.96× |
| `kernels.reduce.4096.cold` | encounter | 1 | 11.79 | 3.35 | 3.51× |
| `kernels.reduce.4096.stream` | encounter | 48 | 267.49 | 65.40 | 4.09× |
| `kernels.histogram.32.cold` | encounter | 1 | 5.40 | 1.83 | 2.94× |
| `kernels.histogram.32.stream` | encounter | 48 | 9.42 | 2.54 | 3.71× |
| `kernels.histogram.512.cold` | encounter | 1 | 6.57 | 1.90 | 3.45× |
| `kernels.histogram.512.stream` | encounter | 48 | 90.64 | 11.11 | 8.16× |
| `kernels.histogram.4096.cold` | encounter | 1 | 20.91 | 3.76 | 5.57× |
| `kernels.histogram.4096.stream` | encounter | 48 | 694.73 | 62.05 | 11.20× |
| `features.import.16.cold` | encounter | 1 | 5.98 | 1.85 | 3.24× |
| `features.import.16.stream` | encounter | 32 | 18.35 | 3.09 | 5.94× |
| `features.import.64.cold` | encounter | 1 | 7.96 | 1.86 | 4.28× |
| `features.import.64.stream` | encounter | 32 | 94.12 | 6.13 | 15.36× |
| `features.matrix.4.cold` | encounter | 1 | 5.38 | 1.73 | 3.12× |
| `features.matrix.4.stream` | encounter | 24 | 4.61 | 1.76 | 2.61× |
| `features.matrix.12.cold` | encounter | 1 | 4.25 | 1.58 | 2.69× |
| `features.matrix.12.stream` | encounter | 24 | 4.77 | 1.93 | 2.47× |
| `features.matrix.24.cold` | encounter | 1 | 4.12 | 1.58 | 2.61× |
| `features.matrix.24.stream` | encounter | 24 | 5.39 | 2.41 | 2.24× |
