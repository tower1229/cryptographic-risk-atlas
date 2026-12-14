# Query and release tests

Run `npm test` from the repository root with Node.js 24 and full Git history. Tests cover source and saved-snapshot lookup, publication and approval checks, and the independent reader. Historical releases and the historical engine are reconstructed from pinned commits. [Migration and rehearsal checks](../../releases/README.md#migration-and-rehearsal-checks)

Run `npm run --silent check:scenarios` to check the current source data. `check:phase1` is an alias kept for compatibility. Append `-- --snapshot public.json` to query a saved public snapshot. Use `--expect` with `t1`, `t3a`, `t3b`, or `t3c` to select historical expectations.

<!-- stats:query-samples -->
The fixtures exercise 98 CycloneDX families, 56 identity lookups, 18 standard parameter sets, and 41 consumer scenarios. The independent reader comparison exercises 77 cases.
<!-- /stats:query-samples -->

The reader comparison records manual expectations, the independent reader and reference CLI outputs, and their reviewed differences. Scenario baseline matches track agreement with reviewed expectations, including controls and known gaps. Target matches and known gaps describe the selected inputs. [Test fixtures](fixtures/)
