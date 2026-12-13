# PQC Risk DB

PQC Risk DB is a machine-readable database of human-reviewed classical and quantum risk assessments. Scanner developers and researchers can look up a cryptographic algorithm or protocol identifier, check which assessments apply to the observed use and parameters, and trace each result to its evidence.

[Browse entities](data/reviewed/entity/) · [Browse evidence](data/reviewed/evidence/) · [Coverage and gaps](docs/COVERAGE.md) · [Methodology](METHODOLOGY.md)

<!-- overview -->
![216 entities. Schemes 139, Configurations 27, Registry mappings 27, Composites 23. 350 evidence records · 838 facts.](docs/assets/entities.svg) ![236 direct assessments. weak 71, quantum-vulnerable 57, quantum-safe 49, to-confirm 59. 41 projections excluded.](docs/assets/assessments.svg)
<!-- /overview -->

One entity can have several assessments for different uses or parameters. One publication can support multiple evidence records. Bars compare counts within each panel. They measure neither coverage nor how common a risk is in deployed systems.

## What does RS256 tell you?

In the JOSE namespace (`iana.jose.alg`), `RS256` identifies the signature scheme. The `risk` view also needs the RSA modulus length to select an assessment.

| Observed input | Signature authenticity |
| --- | --- |
| `RS256` alone | `conditional` until the modulus length is known |
| `RS256` with a measured 1024-bit modulus | `weak` under [criterion R16-A](METHODOLOGY.md#weak-today-weak) |

This scanner observation implies neither JOSE compliance nor a recommendation to use a 1024-bit key.

[JOSE mapping](data/reviewed/entity/jose-rs256.yaml) → [RSA decision](data/reviewed/entity/rsa-signatures.yaml) → [NIST SP 800-57, Table 2 evidence](data/reviewed/evidence/nist-sp800-57pt1r5-table2-asymmetric-strengths.yaml)

## Use the data

Run the reference CLI and export the database from the repository root with **Node.js 24**. Use Bash or PowerShell 7.4+ to preserve the exact JSON bytes.

```sh
npm ci --ignore-scripts
npm run --silent lookup -- --view risk --modulus 1024 RS256 iana.jose.alg
node scripts/export-public.mjs > public.json
```

Omit `--modulus 1024` to see the conditional result. Add `--snapshot public.json` to query the saved export.

[Data contract](docs/DATA_CONTRACT.md) · [JSON Schemas](schemas/) · [Offline reader (中文)](examples/public-reader/README.md) · [Contributing](CONTRIBUTING.md) · [Release review](releases/README.md)

## License

Original data and documentation use [CC0 1.0](LICENSES/CC0-1.0.txt). Original software and JSON Schemas use [0BSD](LICENSES/0BSD.txt). See the [license scope](LICENSE_POLICY.md) and [third-party notices](THIRD_PARTY.md).
