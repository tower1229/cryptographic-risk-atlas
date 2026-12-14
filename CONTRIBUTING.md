# Contributing

Use Node.js 24, npm and a Git checkout with full history. Install the locked dependencies with `npm ci --ignore-scripts`. Run `npm run check` during development. From a clean checkout, run `npm run check:all` to reproduce CI, including the [release and candidate checks](releases/README.md#migration-and-rehearsal-checks). The same commands work on macOS, Linux and native Windows.

After changing reviewed data, run `npm run overview` to refresh the README charts and their alt text. Review the diff and commit any changes with the data. `npm run check:overview` checks both without writing files.

- Follow the [source policy](SOURCE_POLICY.md) and include source identity, version, URL and a durable passage locator.
- Keep unreviewed submissions in [candidates](data/candidates/). Record reviewed facts and cases under [reviewed data](data/reviewed/). The [templates](templates/) show the minimum record structure.
- Use the [data contract](docs/DATA_CONTRACT.md#reviewed-yaml) for record structure and the [methodology](METHODOLOGY.md) for decisions.
- Changes to sources, criteria or reusable bindings require a complete old/new comparison and scoped dispositions. See the [data contract](docs/DATA_CONTRACT.md#release-comparison) and [release approval procedure](releases/README.md).

Report a data correction using the [issue template](.github/ISSUE_TEMPLATE/data-correction.md).

Submit original contributions under the [terms for the relevant component](LICENSE_POLICY.md). Only contribute material you have the right to share. Identify third-party sources, versions and any required notices. Prefer independent factual summaries with precise source locations.
