# PQC Risk DB

Source-backed data on cryptographic risks for scanners and researchers. Each published decision identifies an applicable case, one final status, the project reason and the supporting passages. Schema 0.6.0 uses Methodology 0.3.0 and adds evidence-backed parameter domains and query applicability details.

The [Phase 1 internal candidate (中文)](docs/tasks/T6.md) passed technical acceptance. Its build commit, checksums and known limits are recorded there. This repository provides the sources and reproducible exports. The internal candidate is a separate validation artifact. See the [Phase 1 plan (中文)](docs/PHASE_1.zh-CN.md) for the acceptance criteria and scope.

## License

Original database and documentation use [CC0 1.0](LICENSES/CC0-1.0.txt). Original software and JSON Schemas use [0BSD](LICENSES/0BSD.txt). Both allow commercial use without attribution. See the [scope](LICENSE_POLICY.md) and [third-party notices](THIRD_PARTY.md) before redistributing source material.

## Query and export

Run from the repository root with Node.js 24.

```sh
npm ci --ignore-scripts
npm run --silent lookup -- --view risk --modulus 1024 RS256 iana.jose.alg
npm run --silent lookup -- --view risk ML-KEM-999
npm run --silent lookup -- --view policy rsa-signature-fips186
npm run --silent lookup -- ES384 iana.jose.alg
npm run --silent export:public > /tmp/pqc-risk-db.json
```

The RS256 lookup finds a `weak` result for signature authenticity on the observed short modulus. The binding retains JWS and SHA-256, and a separate fact records the JOSE minimum modulus. Without an observed key length, the lookup lists the condition on each applicable branch. Follow the decision basis and binding facts to their source locators.

`lookup --view risk --param parameter_set=ML-KEM-768 ML-KEM` selects the member through its published specialization and lists the remaining applicability requirements. A supplied `k` conflicting with the member's fixed specification blocks all risk branches. Check `observation_checks` and `unchecked_parameters` for each explicit input. [Runnable member, conflict and unchecked-input examples](examples/public-reader/INTEGRATION.zh-CN.md#仓库参考-cli)

The [methodology](METHODOLOGY.md) defines the four statuses and the strict 112-bit Weak today criterion. The [data contract](docs/DATA_CONTRACT.md) documents the fields and the full export.

The [offline public-package example](examples/public-reader/README.md) reads a verified T3c `public.json` using Node.js 24 built-ins. It includes fixed RS256 and ML-KEM-768 inputs and outputs. The [offline integration guide (中文)](examples/public-reader/INTEGRATION.zh-CN.md) covers observation mapping, conflicts and evidence tracing.

## Review and contributions

```sh
npm run check
npm run check:release
npm run check:release:actual
```

The [release review](docs/reviews/README.md) describes the baseline migration, complete release snapshots and change receipts. The [coverage table](docs/COVERAGE.md), [NIST IR 8547 source matrix](docs/IR8547_SOURCE_MATRIX.md) and [issue register](docs/KNOWN_ISSUES.md) document reviewed coverage and its boundaries.

Use the [contribution guide](CONTRIBUTING.md) to submit evidence or use the [data correction template](.github/ISSUE_TEMPLATE/data-correction.md).
