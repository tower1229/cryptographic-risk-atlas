# Cryptographic Risk Atlas

[Project identity and artwork](docs/BRAND.md)

**PQC Risk DB** is the open, evidence-backed database behind Cryptographic Risk Atlas. Explore classical and quantum cryptographic risks for post-quantum migration, crypto-agility and cryptography bill of materials (CBOM) analysis.

[Catalogue](https://tower1229.github.io/cryptographic-risk-atlas/) · [Atlas](https://tower1229.github.io/cryptographic-risk-atlas/atlas.html) · [Evidence](https://tower1229.github.io/cryptographic-risk-atlas/evidence.html) · [Compare](https://tower1229.github.io/cryptographic-risk-atlas/compare.html) · [Coverage](https://tower1229.github.io/cryptographic-risk-atlas/coverage.html)

Look up an algorithm or protocol identifier from a scanner. See which assessments apply to the observed use, parameters and threat model, what information is missing, and which sources support the result.

[Build offline](docs/SITE.md) · [Data snapshots and verification](releases/README.md) · [Quick start](#quick-start) · [Coverage and gaps](docs/COVERAGE.md) · [Offline reader](examples/public-reader/README.md)

Use the [banking catalogue](banking-catalog.json) and its [integration guide](docs/BANKING-CATALOG.md) for a curated financial view. See the [traditional banking inventory and gaps](docs/reviews/banking.md) for the initial selection and the [protocol mapping review](docs/reviews/banking-protocol-identifiers.md) for field-specific lookup results.

Try [TLS hybrid key exchange in the atlas](https://tower1229.github.io/cryptographic-risk-atlas/atlas.html#tls-x25519mlkem768) to see why a composite and its components have separate assessments. For integrations, use the [consumer guide](docs/CONSUMERS.md). For citations, record the [snapshot and scope](releases/README.md#citing-a-snapshot).

## What can you tell from an identifier?

| Input | What you can establish | What else matters |
| --- | --- | --- |
| [`RS256`](data/reviewed/entity/jose-rs256.yaml) | The JOSE identifier specifies a signature scheme. The short-key assessment is `conditional`. | With a measured 1024-bit RSA modulus, signature authenticity is `weak` under [R16-A](METHODOLOGY.md#weak-today-weak). This example makes no claim of JOSE compliance. |
| [`ML-DSA-44`](data/reviewed/entity/ml-dsa-44.yaml) | For direct pure ML-DSA signatures, the security category depends on the approved, compliant random bit generator used for key generation. | With the other [standard conditions](data/reviewed/evidence/fips204-signature-parameter-sets.yaml) met, 128 to under 192 bits of generator security strength gives Category 1 and at least 192 bits gives Category 2. |
| [`TLS_AES_128_GCM_SHA256`](data/reviewed/entity/tls-aes-128-gcm-sha256.yaml) | TLS 1.3 uses AES-128-GCM for record protection and SHA-256 as the HKDF hash. | Assessing the connection requires separate handshake evidence for authentication and key exchange. The suite alone gives no connection-wide verdict. |

Follow the RS256 evidence chain from the [JOSE mapping](data/reviewed/entity/jose-rs256.yaml) through the [RSA decision](data/reviewed/entity/rsa-signatures.yaml) to [NIST SP 800-57, Table 2](data/reviewed/evidence/nist-sp800-57pt1r5-table2-asymmetric-strengths.yaml).

## Coverage and scale

<!-- overview -->
| Reference and measure | Covered | Share |
| --- | ---: | ---: |
| CycloneDX families recorded | 89/98 | 90.8% |
| CycloneDX families with a definite assessment | 65/98 | 66.3% |
| NIST IR 8547 Tables 2–8 members with reviewed facts | 42/46 | 91.3% |

![427 entities. Schemes 185, Configurations 52, Registry mappings 161, Composites 29. 557 evidence records · 1784 facts.](docs/assets/entities.svg) ![486 direct assessments. weak 93, quantum-vulnerable 156, quantum-safe 129, to-confirm 108. 50 projections excluded.](docs/assets/assessments.svg)
<!-- /overview -->

One reviewed member can count for a whole family. Fact coverage measures evidence for specified claims. Neither measure tells you how many scanner inputs will resolve. See [coverage definitions and gaps](docs/COVERAGE.md) and [machine-readable statistics](stats.json).

One entity can have several assessments for different uses or parameters. Bars compare counts within each panel. They do not measure prevalence in deployed systems.

## Quick start

Run the reference CLI and export the database from the repository root with **Node.js 24** and npm. These commands work in native Windows terminals, macOS and Linux.

```sh
npm ci --ignore-scripts
npm run --silent lookup -- --view risk --modulus 1024 RS256 iana.jose.alg
npm run --silent lookup -- --view risk TLS_AES_128_GCM_SHA256
npm run export:public -- --output public.json
node examples/public-reader/integration-demo.mjs public.json
```

Inspect `entities[].decisions[].applicability` in the RS256 result and `entities[].notes` for the TLS handshake boundary. The offline demo includes ML-DSA-44 with missing and verified key-generation observations. The [offline reader supports a subset of the reference CLI](examples/public-reader/INTEGRATION.md).

Use `npm run export:data -- --output full.json` for the full maintainer export. Each file export writes UTF-8 JSON with LF and no BOM, and requires a new file path in an existing directory. Use `npm run --silent export:public` or `npm run --silent export:data` to write the same JSON bytes to stdout.

Omit `--modulus 1024` to see the conditional result. Add `--snapshot public.json` to query the saved export.

## Integrations

[Choose a consumer interface](docs/CONSUMERS.md) · [CBOMkit field results](docs/reviews/cbom-field-check.md)

[Batch queries](examples/batch/README.md) use the reference engine. [Python](examples/python/README.md) traces a registered identifier to its evidence with the standard library. The [identifier sample](examples/identifiers/README.md) distinguishes native and adapter matches across five namespaces. The [CycloneDX example](examples/cyclonedx/README.md) reads a local inventory and reports ambiguous inputs, conflicting declarations and missing observations.

## How it works

[Entities](data/reviewed/entity/) separate facts backed by [source records](data/reviewed/evidence/) from assessments made under the [project methodology](METHODOLOGY.md). A component link describes a cryptographic role. For a composite such as Bitcoin, check the [guarantee under review](METHODOLOGY.md#11-assessing-a-composite), [authorization example](docs/DATA_CONTRACT.md#composite-authorization-observations) and [composite review](docs/reviews/composite-components.md).

[Data contract](docs/DATA_CONTRACT.md) · [JSON Schemas](schemas/) · [Offline reader](examples/public-reader/README.md) · [Contributing](CONTRIBUTING.md) · [Release review](releases/README.md)

## License

Original data and documentation use [CC0 1.0](LICENSES/CC0-1.0.txt). Original software and JSON Schemas use [0BSD](LICENSES/0BSD.txt). See the [license scope](LICENSE_POLICY.md) and [third-party notices](THIRD_PARTY.md).
