# Indicative hotspots

These diagnostics prioritize follow-up work. The timings are fresh-process wall measurements on the reference host.

## Dynamic record updates

The histogram sweep held eight requests, 4,096 rows per request, and 965,478 input bytes fixed. 
Only the number of populated keys changed.

| Populated keys | Encounter ms | Rust ms |
|---:|---:|---:|
| 1 | 88.54 | 15.64 |
| 16 | 166.62 | 16.30 |
| 64 | 419.70 | 16.91 |
| 128 | 734.40 | 17.05 |

This is the clearest scaling signal. The hosted record-update path copies the record when inserting a field. The sweep is consistent with copy cost growing with the record. The sweep measures end-to-end time. Allocation, interpreter, and port costs still require direct profiling.

## CSV intake and validation

The fixed-size stream grows from 18.35 to 94.12 ms in Encounter when rows per request increase from 16 to 64. Rust grows from 3.09 to 6.13 ms. Both runtimes use the same CSV parser implementation. Profile the per-row validation, recovery, and aggregate-state updates before attributing the gap to the parser.

## Browser journey

Seven runs separated the twelve-submit journey into browser and driver phases. Form timings include navigation and the DOM assertion.

| Phase | Median ms |
|---|---:|
| Service readiness | 6.4 |
| Chromium launch | 163.4 |
| First page and style assertion | 284.4 |
| Twelve form submissions | 1135.6 |
| Fresh isolated session | 225.6 |
| Browser cleanup | 99.0 |

An individual submission had a median of 94.6 ms. Instrument the host request and rendered response separately before using this result to prioritize Encounter evaluation.
