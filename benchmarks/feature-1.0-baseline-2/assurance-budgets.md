# Exact Dependency Assurance budgets

The pinned candidate replayed the archived native Rust cutoffs. All one-unit-below requests refused with `meter-exhausted` and empty stdout.

| Case | Exact fuel | Exact result | Fuel one below |
|---|---:|---|---:|
| `test.dependencyGraph` | 41,444 | `true` | 41,443 |
| `test.projectionSubjects` | 21,488 | `true` | 21,487 |
| `test.projectionEdges` | 40,989 | `true` | 40,988 |
| `test.dependencyRanking` | 44,957 | `true` | 44,956 |
| `test.dependencyTheorem` | 20,611 | `true` | 20,610 |
| `test.namedTheorems` | 28,942 | `true` | 28,941 |
| `test.reachability` | 46,608 | `true` | 46,607 |
| `test.proofEquality` | 3,662 | `true` | 3,661 |
| `cli.graph` | 21,032 | `"{\"conclusion\":\"Acyclic\",\"forward\":{\"application\":[\"library\"],\"library\":[\"dataset\"]},\"prerequisiteOrder\":[\"dataset\",\"library\",\"application\"],\"projection\":{\"edges\":2,\"subjects\":3},\"subjects\":[\"application\",\"library\",\"dataset\"]}"` | 21,031 |
| `cli.theorem` | 17,253 | `"{\"proof\":{\"body\":{\"body\":{\"body\":{\"body\":{\"body\":{\"proof\":{\"argument\":{\"argument\":{\"name\":\"returning\",\"rule\":\"hypothesis\"},\"function\":{\"nodes\":[4],\"proof\":{\"argument\":{\"name\":\"outward\",\"rule\":\"hypothesis\"},\"function\":{\"nodes\":[4,5],\"proof\":{\"name\":\"path.append\",\"rule\":\"theorem\",\"statement\":{\"body\":{\"body\":{\"conclusion\":{\"body\":{\"conclusion\":{\"from\":0,\"kind\":\"path\",\"to\":2},\"kind\":\"implies\",\"premise\":{\"from\":1,\"kind\":\"path\",\"to\":2}},\"kind\":\"forall\",\"node\":2},\"kind\":\"implies\",\"premise\":{\"from\":0,\"kind\":\"path\",\"to\":1}},\"kind\":\"forall\",\"node\":1},\"kind\":\"forall\",\"node\":0}},\"rule\":\"at\"},\"rule\":\"apply\"},\"rule\":\"at\"},\"rule\":\"apply\"},\"function\":{\"nodes\":[4,4],\"proof\":{\"from\":0,\"motive\":{\"kind\":\"less\",\"lower\":{\"kind\":\"rank\",\"node\":1},\"upper\":{\"kind\":\"rank\",\"node\":0}},\"rule\":\"pathInduction\",\"single\":{\"argument\":{\"name\":\"edge\",\"rule\":\"hypothesis\"},\"function\":{\"nodes\":[0,1],\"proof\":{\"name\":\"ranking\",\"rule\":\"hypothesis\"},\"rule\":\"at\"},\"rule\":\"apply\"},\"step\":{\"lower\":{\"name\":\"ih\",\"rule\":\"hypothesis\"},\"rule\":\"lessTrans\",\"upper\":{\"argument\":{\"name\":\"edge\",\"rule\":\"hypothesis\"},\"function\":{\"nodes\":[0,3],\"proof\":{\"name\":\"ranking\",\"rule\":\"hypothesis\"},\"rule\":\"at\"},\"rule\":\"apply\"}},\"to\":1,\"via\":3},\"rule\":\"at\"},\"rule\":\"apply\"},\"rule\":\"lessIrrefl\"},\"name\":\"returning\",\"premise\":{\"from\":5,\"kind\":\"path\",\"to\":4},\"rule\":\"impIntro\"},\"name\":\"outward\",\"premise\":{\"from\":4,\"kind\":\"path\",\"to\":5},\"rule\":\"impIntro\"},\"node\":5,\"rule\":\"allIntro\"},\"node\":4,\"rule\":\"allIntro\"},\"name\":\"ranking\",\"premise\":{\"body\":{\"body\":{\"conclusion\":{\"kind\":\"less\",\"lower\":{\"kind\":\"rank\",\"node\":1},\"upper\":{\"kind\":\"rank\",\"node\":0}},\"kind\":\"implies\",\"premise\":{\"from\":0,\"kind\":\"edge\",\"to\":1}},\"kind\":\"forall\",\"node\":1},\"kind\":\"forall\",\"node\":0},\"rule\":\"impIntro\"},\"statement\":{\"conclusion\":{\"body\":{\"body\":{\"conclusion\":{\"conclusion\":{\"kind\":\"false\"},\"kind\":\"implies\",\"premise\":{\"from\":5,\"kind\":\"path\",\"to\":4}},\"kind\":\"implies\",\"premise\":{\"from\":4,\"kind\":\"path\",\"to\":5}},\"kind\":\"forall\",\"node\":5},\"kind\":\"forall\",\"node\":4},\"kind\":\"implies\",\"premise\":{\"body\":{\"body\":{\"conclusion\":{\"kind\":\"less\",\"lower\":{\"kind\":\"rank\",\"node\":1},\"upper\":{\"kind\":\"rank\",\"node\":0}},\"kind\":\"implies\",\"premise\":{\"from\":0,\"kind\":\"edge\",\"to\":1}},\"kind\":\"forall\",\"node\":1},\"kind\":\"forall\",\"node\":0}}}"` | 17,252 |
| `cli.reachability` | 24,032 | `"{\"paths\":[{\"from\":\"application\",\"kind\":\"path\",\"to\":\"library\"},{\"from\":\"application\",\"kind\":\"path\",\"to\":\"dataset\"}],\"subject\":\"application\",\"subjects\":[\"application\",\"library\",\"dataset\"]}"` | 24,031 |
| `cli.invalid-mode` | 11 | `Expected theorem, graph, or reachability.` | 10 |
| `probe.cycle` | 20,655 | `Dependency cycle prevents prerequisite ordering.` | 20,654 |
| `probe.rank` | 128 | `Acyclicity proof must rank each prerequisite before its subject.` | 127 |
| `probe.reachability` | 20,790 | `Expected a declared subject for reachability.` | 20,789 |
| `probe.omittedEdge` | 21,153 | `REL projection dropped forward edge application -> dataset.` | 21,152 |
| `probe.forgedPath` | 20,842 | `Reachability witness cites an undeclared edge.` | 20,841 |
| `probe.theorem` | 371 | `Expected the general acyclicity theorem.` | 370 |
| `probe.forwardReference` | 8,428 | `Unknown or unchecked theorem.` | 8,427 |

Both 64-proof batches passed a varying-fuel replay. A one-unit deficit on item 64 refused the whole batch with empty stdout.
The machine-readable report includes every observed exact reply and refusal.
