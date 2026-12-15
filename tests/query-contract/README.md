# Query and release tests

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Run `npm test` from the repository root with Node.js 24 and full Git history. Tests cover source and saved-snapshot lookup, publication and approval checks, and the independent reader. Historical releases and the historical engine are reconstructed from pinned commits. [Migration and rehearsal checks](../../releases/README.md#migration-and-rehearsal-checks)

Run `npm run --silent check:scenarios` to check the current source data. `check:phase1` is an alias kept for compatibility. Append `-- --snapshot public.json` to query a saved public snapshot. Use `--expect` with `t1`, `t3a`, `t3b`, or `t3c` to select historical expectations.

Run `node --test tests/query-contract/composite-components.test.mjs` for [composite risk](../../METHODOLOGY.md#11-assessing-a-composite). These tests exercise each direct composite decision, omit premises individually, and check contradictory observations. The [review record](../../docs/reviews/composite-components.zh-CN.md) lists the component roles and evidence limits. These cases are separate from the sample counts below.

The historical T3c replay checks its own snapshot. Applying the frozen T3c expectations to the current data intentionally reports differences for RC5 recognition and the scoped PBES2 RC5 decision. [The scenario test](scenario-matrix.test.mjs) checks those differences explicitly. Use the default expectations for current data.

<!-- stats:query-samples -->
The fixtures exercise 98 CycloneDX families, 56 identity lookups, 18 standard parameter sets, and 41 consumer scenarios. The independent reader comparison exercises 77 cases.
<!-- /stats:query-samples -->

The reader comparison records manual expectations, the independent reader and reference CLI outputs, and their reviewed differences. Scenario baseline matches track agreement with reviewed expectations, including controls and known gaps. Target matches and known gaps describe the selected inputs. [Test fixtures](fixtures/)
