# Rust comparisons

Median wall times in milliseconds from the same full ranked run. The table uses each case’s declared Encounter and Rust variants.

| Rank | Workload | Encounter variant | Operations | Encounter ms | Rust ms | Ratio |
|---:|---|---|---:|---:|---:|---:|
| 1 | `features.import.64.stream` | encounter | 32 | 11.230 | 5.669 | 1.981077× |
| 2 | `applications.life-board.stream` | encounter | 4,096 | 11.394 | 6.044 | 1.885033× |
| 3 | `features.import.16.stream` | encounter | 32 | 4.385 | 2.384 | 1.839872× |
| 4 | `applications.life-board.cold` | encounter | 1 | 2.821 | 1.544 | 1.827546× |
| 5 | `applications.north-river-256.cold` | encounter | 1 | 2.955 | 1.645 | 1.796900× |
| 6 | `kernels.histogram.32.cold` | encounter | 1 | 2.879 | 1.700 | 1.694043× |
| 7 | `features.import.16.cold` | encounter | 1 | 2.673 | 1.581 | 1.691153× |
| 8 | `features.matrix.4.cold` | encounter | 1 | 2.818 | 1.667 | 1.690968× |
| 9 | `applications.repair-cafe.stream` | encounter | 4,096 | 17.266 | 10.365 | 1.665765× |
| 10 | `applications.repair-cafe.cold` | encounter | 1 | 2.860 | 1.718 | 1.664840× |
| 11 | `features.matrix.4.stream` | encounter | 24 | 2.736 | 1.662 | 1.646749× |
| 12 | `features.exchange.3.cold` | encounter | 1 | 2.663 | 1.630 | 1.633340× |
| 13 | `applications.north-river-16.cold` | encounter | 1 | 2.442 | 1.502 | 1.626473× |
| 14 | `applications.north-river-256.stream` | encounter | 256 | 44.996 | 28.224 | 1.594256× |
| 15 | `features.matrix.12.cold` | encounter | 1 | 2.406 | 1.517 | 1.586334× |
| 16 | `applications.north-river-16.stream` | encounter | 1,024 | 21.345 | 13.530 | 1.577589× |
| 17 | `kernels.histogram.32.stream` | encounter | 48 | 3.608 | 2.350 | 1.535058× |
| 18 | `features.exchange.3.stream` | encounter | 24 | 5.035 | 3.290 | 1.530319× |
| 19 | `kernels.histogram.4096.stream` | encounter | 48 | 61.574 | 40.788 | 1.509637× |
| 20 | `features.matrix.24.cold` | encounter | 1 | 2.299 | 1.537 | 1.495867× |
| 21 | `features.matrix.12.stream` | encounter | 24 | 2.705 | 1.820 | 1.485967× |
| 22 | `kernels.histogram.512.cold` | encounter | 1 | 2.530 | 1.721 | 1.470109× |
| 23 | `features.matrix.24.stream` | encounter | 24 | 3.418 | 2.330 | 1.466979× |
| 24 | `kernels.reduce.512.cold` | encounter | 1 | 2.292 | 1.579 | 1.450935× |
| 25 | `features.import.64.cold` | encounter | 1 | 2.446 | 1.695 | 1.442716× |
| 26 | `features.exchange.32.cold` | encounter | 1 | 3.513 | 2.463 | 1.426171× |
| 27 | `kernels.reduce.32.cold` | encounter | 1 | 2.366 | 1.659 | 1.425691× |
| 28 | `kernels.reduce.32.stream` | encounter | 48 | 2.730 | 1.932 | 1.412610× |
| 29 | `kernels.histogram.4096.cold` | encounter | 1 | 3.793 | 2.761 | 1.373564× |
| 30 | `kernels.reduce.4096.cold` | encounter | 1 | 3.329 | 2.504 | 1.329184× |
| 31 | `features.exchange.96.cold` | encounter | 1 | 4.380 | 3.548 | 1.234580× |
| 32 | `kernels.reduce.512.stream` | encounter | 48 | 8.053 | 6.550 | 1.229421× |
| 33 | `features.exchange.32.stream` | encounter | 24 | 16.439 | 13.482 | 1.219332× |
| 34 | `kernels.histogram.512.stream` | encounter | 48 | 11.084 | 9.353 | 1.185120× |
| 35 | `features.exchange.96.stream` | encounter | 24 | 43.398 | 37.264 | 1.164605× |
| 36 | `browser.form.1` | encounter | 3 | 958.688 | 876.917 | 1.093249× |
| 37 | `service.source.stream-restart` | encounter | 65 | 116.800 | 107.859 | 1.082902× |
| 38 | `kernels.reduce.4096.stream` | encounter | 48 | 56.855 | 54.063 | 1.051651× |
| 39 | `browser.form.12` | encounter | 14 | 1967.607 | 1895.384 | 1.038105× |
| 40 | `browser.form.8` | encounter | 10 | 1527.240 | 1492.696 | 1.023142× |
| 41 | `service.image.stream-restart` | encounter | 65 | 163.878 | 160.534 | 1.020831× |
| 42 | `service.source.restart` | encounter | 5 | 99.672 | 100.373 | 0.993018× |
| 43 | `browser.form.3` | encounter | 5 | 1093.633 | 1110.370 | 0.984927× |
| 44 | `service.image.restart` | encounter | 5 | 153.207 | 159.943 | 0.957884× |
| 45 | `assurance.acyclicity.cold` | encounter | 1 | 20.536 | 23.645 | 0.868498× |
| 46 | `loader.empty` | local-relb | 0 | 17.719 | 22.974 | 0.771252× |
| 47 | `assurance.reachability.cold` | encounter | 1 | 18.428 | 24.457 | 0.753480× |
| 48 | `assurance.reachability.batch64` | encounter | 64 | 328.966 | 509.319 | 0.645895× |
| 49 | `assurance.acyclicity.batch64` | encounter | 64 | 87.964 | 238.080 | 0.369470× |
