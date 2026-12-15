# Contributing

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Use Node.js 24, npm and a Git checkout with full history. Install the locked dependencies with `npm ci --ignore-scripts`. Run `npm run check` during development. From a clean checkout, run `npm run check:all` to reproduce CI, including the [release and candidate checks](releases/README.md#migration-and-rehearsal-checks). The same commands work on macOS, Linux and native Windows.

After changing reviewed data, criteria, or query samples, run `npm run stats`. Review and commit the resulting changes to [stats.json](stats.json), the README charts and alt text, and the generated blocks in the coverage, data contract, and query-test docs. Keep block markers on separate lines and edit surrounding prose directly. `npm run stats:check` compares all outputs without writing files. `npm run overview` and `npm run check:overview` still operate on the README charts and alt text alone.

`stats.json` identifies its format with `statsVersion` and records the public export's schema and release revisions. Coverage ratios include their numerator and denominator, a fraction on a 0–1 scale, and a percentage rounded to one decimal place. A zero denominator yields `null` for both values. A query baseline mismatch stops generation. Review changes to pinned catalogue mappings, query expectations, and release approvals through their existing review procedures.

## External standard and registry coverage

The [catalogues](catalogs/) define the source versions, samples, row locators and requirements behind `coverage.standards`. Each group counts its listed members, including entries with no matching public record. Each member has one stable ID and an explicit owning entity. A member enters the numerator when every requirement matches. Partial and missing members retain their source locator and failed checks in `stats.json`.

1. Reopen the primary source, confirm the edition and row, and document any proposed change to the sample or counting rule in the PR. Preserve the distinction between defining a registry row and observing which setting is in use. An overlapping member can appear in multiple sources, whose ratios are reported separately.
2. Map the member to the reviewed fact IDs and pin the exact scope, typed values, relation and evidence IDs needed for the claim. Use the published scope without its `entity` field, which is checked against the member's owner separately. A qualitative claim can pin the project-authored statement with `revision(statement)` from `scripts/release-model.mjs`. Evidence pins use `evidenceRevision(record)` from `scripts/stats/standards.mjs` to tie the link to its reviewed publication, locator and date fields. Keep registry identifiers tied to their registration fact and check binding targets, reuse and fixed-value provenance as applicable. For an assessment claim, pin the direct decision's effective scope and basis, including the conditions a caller would still need to establish.
3. Keep unrecorded members in the source list with explicit fact IDs and coverage requirements. Additional database rows begin contributing when they satisfy a reviewed mapping. Changes in evidence, statement wording or applicability that break a match require source and scope review before updating the mapping. Changes to catalogue definitions require a matching update of the relevant entry in `catalogs/integrity.json` using `revision(JSON.parse(fileContents))`. Review these pins separately from the generated results.
4. Run `npm run stats`, `npm run stats:check` and `npm run check`. Review the covered, partial and missing rows in the generated JSON and Markdown. Keep standards facts, decision applicability, and the query regression fixtures at their own review layers.

## Reviewed data

- Follow the [source policy](SOURCE_POLICY.md) and include source identity, version, URL and a durable passage locator.
- Keep unreviewed submissions in [candidates](data/candidates/). Record reviewed facts and cases under [reviewed data](data/reviewed/). The [templates](templates/) show the minimum record structure.
- Use the [data contract](docs/DATA_CONTRACT.md#reviewed-yaml) for record structure and the [methodology](METHODOLOGY.md) for decisions.
- Changes to sources, criteria or reusable bindings require a complete old/new comparison and scoped dispositions. See the [data contract](docs/DATA_CONTRACT.md#release-comparison) and [release approval procedure](releases/README.md).

Report a data correction using the [issue template](.github/ISSUE_TEMPLATE/data-correction.md).

Submit original contributions under the [terms for the relevant component](LICENSE_POLICY.md). Only contribute material you have the right to share. Identify third-party sources, versions and any required notices. Prefer independent factual summaries with precise source locations.
