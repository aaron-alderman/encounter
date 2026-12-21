# Verified feature coverage

74 named behavior checks are mapped to the 52 qualified workloads.

| Feature | Family | Verified cases |
|---|---|---|
| `assert-with-diagnostic` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `atomic-aggregate-reduction` | data-and-numerics | `kernels.reduce.32.cold`, `kernels.reduce.32.stream`, `kernels.reduce.512.cold`, `kernels.reduce.512.stream`, `kernels.reduce.4096.cold`, `kernels.reduce.4096.stream` |
| `batch-fuel-isolation` | assurance | `assurance.reachability.batch64` |
| `binary-relb-loader` | assurance | `loader.empty` |
| `branch-and-condition` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `browser-form-post` | service-and-browser | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `browser-html-rendering` | service-and-browser | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `browser-session-isolation` | service-and-browser | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `build-certified-pinned-index` | assurance | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `build-checked-canonical-theorem` | assurance | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `build-rendered-css` | service-and-browser | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `canonical-json` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `changed-theorem-statement-refusal` | assurance | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `compiled-image-service-startup` | toolchain | `service.image.restart`, `service.image.stream-restart` |
| `cookie-session-lifecycle` | service-and-browser | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `csv-multiline-field-and-line-diagnostic` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `csv-quoted-delimiters-and-escaped-quotes` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `csv-with-crlf-and-bom` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `declaration-admission-and-source-check` | toolchain | `toolchain.check` |
| `direct-and-composed-path-proofs` | assurance | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `distinct-values` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `durable-compare-and-swap` | service-and-browser | `service.source.restart`, `service.source.stream-restart` |
| `durable-state-across-restart` | service-and-browser | `service.source.restart`, `service.source.stream-restart` |
| `dynamic-record-update` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `effectful-each` | language | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `every-and-some` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `exact-meter-boundary` | assurance | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `finite-reachability-witness` | assurance | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `fold-with-accumulator` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `forged-edge-and-omitted-successor-refusal` | assurance | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `full-and-deficient-matrix-rank` | data-and-numerics | `features.matrix.4.cold`, `features.matrix.4.stream`, `features.matrix.12.cold`, `features.matrix.12.stream`, `features.matrix.24.cold`, `features.matrix.24.stream` |
| `grouped-record-aggregation` | data-and-numerics | `kernels.histogram.32.cold`, `kernels.histogram.32.stream`, `kernels.histogram.512.cold`, `kernels.histogram.512.stream`, `kernels.histogram.4096.cold`, `kernels.histogram.4096.stream` |
| `idempotent-operation-retry` | service-and-browser | `service.source.restart`, `service.source.stream-restart` |
| `infix-arithmetic` | language | `features.matrix.4.cold`, `features.matrix.4.stream`, `features.matrix.12.cold`, `features.matrix.12.stream`, `features.matrix.24.cold`, `features.matrix.24.stream` |
| `interpolated-text` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `json-parse` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `list-concatenation` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `local-binding-and-rebinding` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `loopback-http-routing` | service-and-browser | `service.source.restart`, `service.source.stream-restart` |
| `map-and-filter` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `matrix-vector-product` | data-and-numerics | `features.matrix.4.cold`, `features.matrix.4.stream`, `features.matrix.12.cold`, `features.matrix.12.stream`, `features.matrix.24.cold`, `features.matrix.24.stream` |
| `multiple-modules-and-linking` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `named-checked-theorem-reuse` | assurance | `assurance.reachability.cold`, `assurance.reachability.batch64` |
| `null-and-boolean-round-trip` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `operation-receipt-recovery` | service-and-browser | `service.source.restart`, `service.source.stream-restart` |
| `parse-and-validate-natural-number` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `path-induction-base-and-step` | assurance | `assurance.acyclicity.cold`, `assurance.acyclicity.batch64` |
| `pinned-image-and-executable-identity` | assurance | `loader.empty` |
| `pinned-rel-fact-dataset` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `process-call` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `range-generation` | language | `applications.repair-cafe.cold`, `applications.repair-cafe.stream` |
| `record-and-list-literals` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `record-entries-round-trip` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `record-field-and-array-indexing` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `regex-validation` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `rel-typed-encode-and-decode` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `relb-image-local-node-slots` | assurance | `loader.empty` |
| `reproducible-image-serialization` | toolchain | `toolchain.build` |
| `rfc3339-offset-parsing` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `scalar-quote-and-parse` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `session-csrf-token-flow` | service-and-browser | `browser.form.1`, `browser.form.3`, `browser.form.8`, `browser.form.12` |
| `short-circuit-conditions` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `snapshot-current-revision` | service-and-browser | `service.source.restart`, `service.source.stream-restart` |
| `source-compilation-and-linking` | toolchain | `toolchain.build` |
| `surface-module-v1` | language | `kernels.reduce.32.cold`, `kernels.reduce.32.stream` |
| `surface-module-v2` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `text-join` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `text-rel-loader` | assurance | `loader.empty` |
| `text-trimming-and-case-normalization` | data-and-numerics | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `try-and-catch` | language | `features.import.16.cold`, `features.import.16.stream`, `features.import.64.cold`, `features.import.64.stream` |
| `undeclared-port-grant-refusal` | toolchain | `toolchain.missing-grant` |
| `unicode-nfc` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `utc-millisecond-formatting` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
| `utf8-byte-length` | data-and-numerics | `features.exchange.3.cold`, `features.exchange.3.stream`, `features.exchange.32.cold`, `features.exchange.32.stream`, `features.exchange.96.cold`, `features.exchange.96.stream` |
