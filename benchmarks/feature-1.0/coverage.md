# Feature coverage

Coverage counts named feature behaviors exercised by the versioned benchmark cases. It is a catalogue of evidence for this release profile.

| Feature family | Mapped checks |
|---|---:|
| assurance | 14 |
| data-and-numerics | 23 |
| language | 20 |
| service-and-browser | 12 |
| toolchain | 5 |

## Assurance

| Feature | Verified cases |
|---|---|
| `batch-fuel-isolation` | `assurance.reachability.batch64` |
| `binary-relb-loader` | `loader.empty` |
| `build-certified-pinned-index` | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `build-checked-canonical-theorem` | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `changed-theorem-statement-refusal` | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `direct-and-composed-path-proofs` | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `exact-meter-boundary` | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `finite-reachability-witness` | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `forged-edge-and-omitted-successor-refusal` | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `named-checked-theorem-reuse` | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `path-induction-base-and-step` | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `pinned-image-and-executable-identity` | `loader.empty` |
| `relb-image-local-node-slots` | `loader.empty` |
| `text-rel-loader` | `loader.empty` |

## Data And Numerics

| Feature | Verified cases |
|---|---|
| `atomic-aggregate-reduction` | `kernels.reduce.32.cold`, `kernels.reduce.32.stream`, `kernels.reduce.512.cold`, `kernels.reduce.512.stream`, `kernels.reduce.4096.cold`, `kernels.reduce.4096.stream` |
| `canonical-json` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `csv-multiline-field-and-line-diagnostic` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `csv-quoted-delimiters-and-escaped-quotes` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `csv-with-crlf-and-bom` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `dynamic-record-update` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `full-and-deficient-matrix-rank` | `features.matrix.4.cold`, `features.matrix.4.stream`, `features.matrix.12.cold`, `features.matrix.12.stream`, `features.matrix.24.cold`, `features.matrix.24.stream` |
| `grouped-record-aggregation` | `kernels.histogram.32.cold`, `kernels.histogram.32.stream`, `kernels.histogram.512.cold`, `kernels.histogram.512.stream`, `kernels.histogram.4096.cold`, `kernels.histogram.4096.stream` |
| `json-parse` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `matrix-vector-product` | `features.matrix.4.cold`, `features.matrix.4.stream`, `features.matrix.12.cold`, `features.matrix.12.stream`, `features.matrix.24.cold`, `features.matrix.24.stream` |
| `null-and-boolean-round-trip` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `parse-and-validate-natural-number` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `pinned-rel-fact-dataset` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `record-entries-round-trip` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `regex-validation` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `rel-typed-encode-and-decode` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `rfc3339-offset-parsing` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `scalar-quote-and-parse` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `text-join` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `text-trimming-and-case-normalization` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `unicode-nfc` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `utc-millisecond-formatting` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `utf8-byte-length` | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |

## Language

| Feature | Verified cases |
|---|---|
| `assert-with-diagnostic` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `branch-and-condition` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `distinct-values` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `effectful-each` | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `every-and-some` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `fold-with-accumulator` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `infix-arithmetic` | `features.matrix.4.cold`, `features.matrix.4.stream`, `features.matrix.12.cold`, `features.matrix.12.stream`, `features.matrix.24.cold`, `features.matrix.24.stream` |
| `interpolated-text` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `list-concatenation` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `local-binding-and-rebinding` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `map-and-filter` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `multiple-modules-and-linking` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `process-call` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `range-generation` | `applications.repair-cafe.cold`, `applications.repair-cafe.stream` |
| `record-and-list-literals` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `record-field-and-array-indexing` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `short-circuit-conditions` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `surface-module-v1` | `kernels.reduce.32.cold`, `kernels.reduce.32.stream` |
| `surface-module-v2` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `try-and-catch` | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |

## Service And Browser

| Feature | Verified cases |
|---|---|
| `browser-form-post` | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `browser-html-rendering` | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `browser-session-isolation` | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `build-rendered-css` | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `cookie-session-lifecycle` | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `durable-compare-and-swap` | `service.source.restart`, `service.source.stream-restart` |
| `durable-state-across-restart` | `service.source.restart`, `service.source.stream-restart` |
| `idempotent-operation-retry` | `service.source.restart`, `service.source.stream-restart` |
| `loopback-http-routing` | `service.source.restart`, `service.source.stream-restart` |
| `operation-receipt-recovery` | `service.source.restart`, `service.source.stream-restart` |
| `session-csrf-token-flow` | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `snapshot-current-revision` | `service.source.restart`, `service.source.stream-restart` |

## Toolchain

| Feature | Verified cases |
|---|---|
| `compiled-image-service-startup` | `service.image.restart`, `service.image.stream-restart` |
| `declaration-admission-and-source-check` | `toolchain.check` |
| `reproducible-image-serialization` | `toolchain.build` |
| `source-compilation-and-linking` | `toolchain.build` |
| `undeclared-port-grant-refusal` | `toolchain.missing-grant` |

## Expansion catalogue

- **Compiler bootstrap**. Clean self-hosted compiler rebuild, independent output comparator, and stage CPU and I/O.
- **Package resolution**. Offline package installation, exact locks, dependency closure, and package admission.
- **Wasm and workers**. Browser Wasm, worker isolation, and result parity across execution backends.
- **Asynchronous lifecycle**. Wakeups, queues, cancellation, and service saturation with bounded deadlines.
- **Permission and host boundary**. Filesystem attachments, explicit capabilities, mount isolation, and denied grants across runtimes.
- **Large durable workloads**. Storage growth, compaction, concurrent writers, restart recovery, and multi-session tail latency.
- **Distributed transports**. Controlled peer, HTTP client, and messaging workloads with pinned fixtures.
- **Xml and large data exchange**. XML tree transforms and large cross-format round trips.
