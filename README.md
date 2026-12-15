# PQC Risk DB

PQC Risk DB is a machine-readable database of classical and quantum risks in cryptography. Scanner developers and researchers can look up an algorithm or protocol identifier, check which assessments apply to the observed use and parameters, and trace each result to its evidence.

[Browse entities](data/reviewed/entity/) · [Browse evidence](data/reviewed/evidence/) · [Coverage and gaps](docs/COVERAGE.md) · [Methodology](METHODOLOGY.md)

<!-- overview -->
![236 entities. Schemes 150, Configurations 33, Registry mappings 27, Composites 26. 378 evidence records · 1041 facts.](docs/assets/entities.svg) ![276 direct assessments. weak 79, quantum-vulnerable 69, quantum-safe 56, to-confirm 72. 41 projections excluded.](docs/assets/assessments.svg)
<!-- /overview -->

One entity can have several assessments for different uses or parameters. One publication can support multiple evidence records. Bars compare counts within each panel. They measure neither coverage nor how common a risk is in deployed systems.

For a composite such as Bitcoin, start with the [guarantee under review](METHODOLOGY.md#11-assessing-a-composite). A component link describes a cryptographic role. The composite's own decision states which operation can fail and under what conditions. See the [authorization example](docs/DATA_CONTRACT.md#composite-authorization-observations) and the [review of 26 composites (中文)](docs/reviews/composite-components.zh-CN.md).

[Machine-readable statistics](stats.json)

## What does RS256 tell you?

In the JOSE namespace (`iana.jose.alg`), `RS256` identifies the signature scheme. The RSA modulus length is a separate observation.

| Observed input | Signature authenticity |
| --- | --- |
| `RS256` alone | `conditional` because the modulus length is unknown |
| `RS256` with a measured 1024-bit modulus | `weak` under [criterion R16-A](METHODOLOGY.md#weak-today-weak) |

This scanner observation implies neither JOSE compliance nor a recommendation to use a 1024-bit key.

[JOSE mapping](data/reviewed/entity/jose-rs256.yaml) → [RSA decision](data/reviewed/entity/rsa-signatures.yaml) → [NIST SP 800-57, Table 2 evidence](data/reviewed/evidence/nist-sp800-57pt1r5-table2-asymmetric-strengths.yaml)

## Use the data

Run the reference CLI and export the database from the repository root with **Node.js 24** and npm. These commands work in native Windows terminals, macOS and Linux.

```sh
npm ci --ignore-scripts
npm run --silent lookup -- --view risk --modulus 1024 RS256 iana.jose.alg
npm run export:public -- --output public.json
```

Use `npm run export:data -- --output full.json` for the full maintainer export. Each file export writes UTF-8 JSON with LF and no BOM, and requires a new file path in an existing directory. Use `npm run --silent export:public` or `npm run --silent export:data` to write the same JSON bytes to stdout.

Omit `--modulus 1024` to see the conditional result. Add `--snapshot public.json` to query the saved export.

[Data contract](docs/DATA_CONTRACT.md) · [JSON Schemas](schemas/) · [Offline reader](examples/public-reader/README.md) · [Contributing](CONTRIBUTING.md) · [Release review](releases/README.md)

## License

Original data and documentation use [CC0 1.0](LICENSES/CC0-1.0.txt). Original software and JSON Schemas use [0BSD](LICENSES/0BSD.txt). See the [license scope](LICENSE_POLICY.md) and [third-party notices](THIRD_PARTY.md).
