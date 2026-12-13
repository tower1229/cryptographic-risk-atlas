# PQC Risk DB

Source-backed data on cryptographic risks for scanners and researchers. Each published decision gives its applicable scope, final status, reason and supporting evidence.

## Query and export

Run from the repository root with Node.js 24.

```sh
npm ci --ignore-scripts
npm run --silent lookup -- --view risk --modulus 1024 RS256 iana.jose.alg
node scripts/export-public.mjs > public.json
```

The RS256 query finds a `weak` signature-authenticity case for the observed modulus. Queries can also read a saved public export with `--snapshot public.json`. Save an export with the direct Node command above in Bash or PowerShell 7.4+ to preserve its bytes.

- [Data contract](docs/DATA_CONTRACT.md) · [Classification methodology](METHODOLOGY.md) · [Coverage and gaps](docs/COVERAGE.md)
- [Offline reader and integration examples (中文)](examples/public-reader/README.md)
- [Contributing and validation](CONTRIBUTING.md) · [Release approval and reproducibility](releases/README.md)

## License

Original data and documentation use [CC0 1.0](LICENSES/CC0-1.0.txt). Original software and JSON Schemas use [0BSD](LICENSES/0BSD.txt). See the [licensing scope](LICENSE_POLICY.md) and [third-party notices](THIRD_PARTY.md) for redistribution.
