# Cryptographic Risk Atlas website and offline catalogue

The website presents **PQC Risk DB** under the [Cryptographic Risk Atlas name and visual identity](BRAND.md). The canonical page and sharing URLs point to the public site. The icon, styles and scripts are local for offline use.

## Published catalogue

Open the [live catalogue](https://tower1229.github.io/cryptographic-risk-atlas/) or download its [public snapshot](https://tower1229.github.io/cryptographic-risk-atlas/public.json) and [statistics](https://tower1229.github.io/cryptographic-risk-atlas/stats.json). The statistics and Coverage page use the same calculation from the approved snapshot.

The [Repository checks workflow](../.github/workflows/ci.yml) builds the Pages artifact on Ubuntu and verifies both JSON files against their tested SHA-256 digests. Pull requests exercise packaging without deploying. A push to `master` deploys that run's artifact after the three platforms agree on all checked digests. To rebuild after a failed deployment, run **Repository checks** manually on `master` with the Pages source set to **GitHub Actions**. The site updates independently of GitHub Releases.

## Build locally

With Node.js 24 and the repository dependencies installed, run these commands at the repository root. Use fresh paths for both outputs. If you already have the current approved public snapshot, pass its path to the second command and skip the export.

```sh
npm run export:public -- --output public.json
node scripts/site/build.mjs public.json site
```

Open `site/index.html` directly or serve the entire output directory at a static host such as GitHub Pages. Keep its files together. The builder checks the exact snapshot bytes against the [approval ledger](../releases/approvals.json) and validates the public data before creating the directory. It refuses an existing destination. Building locally does not publish the site.

The build also emits [banking-catalog.json](../banking-catalog.json), a derived four-view catalogue with its own [consumer guide](BANKING-CATALOG.md). It leaves public.json and the full Atlas unchanged.

## Explore a snapshot

- **Catalogue** searches names, entity IDs, synonyms, namespaces and identifier values. Space-separated terms must all appear in a record. Try `jose RS256` or `SSH hybrid`. For a field-specific match, enter `iana.ikev2.ke:20`, `iana.ikev2.encr:20` or `oid:1.3.132.0.34`. A literal identifier match takes priority over a fragment of a longer title. Combine a curated topic with an entity type to narrow the list. The [banking inventory](reviews/banking.md) records the selection and its limits. The OpenSSL topic lists exact cipher names from the snapshot. Display titles and topic selections are editorial aids outside the exact lookup contract. Search is case-insensitive. Numeric terms match whole digit sequences. An **External crosswalk** label marks hits that rely on [adapter mappings](../examples/identifiers/README.md) outside the approved snapshot, including fixed OIDs, TLS identifiers and selected CycloneDX examples. Open the entity’s crosswalk to inspect the source. Primitive-only and ambiguous mappings are excluded. Use the [reference CLI](../README.md#quick-start) for exact namespace resolution and observation checks.
- **Entity pages** start with a risk overview. The total includes pending cases and projections. The rated count excludes **To confirm**, which marks a documented question that needs more evidence. **Unassessed** means there is no applicable assessment in this view. Under **Risk by use**, follow a scenario to see its status, reason, conditions, exclusions and sources. Expand **Assessment basis and source locations** to verify the supporting facts and original documents. **Technical details** contains lookup fields, reviewed facts and the original records owned by the entity.
- **Curve pages** count specific uses from the [banking catalogue](BANKING-CATALOG.md), including assessments recorded on algorithms and protocols. The catalogue, comparison and detail pages share that count. [BN254](https://tower1229.github.io/cryptographic-risk-atlas/entities/bn254.html) illustrates two open questions on distinct operations. [P-521](https://tower1229.github.io/cryptographic-risk-atlas/entities/secp521r1.html) shows only the matching KEM from the ECH assessment. Follow the link to the original assessment for its full scope. Related references without a matching use carry no rating. A status belongs to the specified operation or whole hybrid exchange. Counting uses across curves can count a shared assessment more than once.
- **[Atlas](https://tower1229.github.io/cryptographic-risk-atlas/atlas.html)** shows composite assessments on the outer ring and direct components inside, in profile order. The default example is a TLS 1.3 hybrid exchange. TLS and SSH exchanges show the purpose first and put each contribution on its own line in the detail pane. The exact method name remains visible for inventory matching. SSH composite signatures have their own entries. The [banking view](BANKING-CATALOG.md) also indexes X.509 composite registrations as field mappings. Small screens start in matrix view so names remain visible. Select a sector or use the arrow keys. Matrix view keeps the selection. Split colours show multiple outcomes, including projections. An unassessed component differs from an empty grid cell. Component outcomes do not propagate to the composite. Follow the profile links for complete conditions and evidence.
- **[Coverage](https://tower1229.github.io/cryptographic-risk-atlas/coverage.html)** uses the repository statistics calculation at build time. CycloneDX presence and definite assessments are separate measures. Expand each reference for the denominator and scope, particularly for the selected IANA entries.
- **Evidence** searches source records, including document versions and locators. Citation links open the corresponding anchor in the offline index.
- **Compare** displays two records with independent scopes. Choose either record to change the pair. The URL fragment preserves the selection. Comparing two statuses without checking the use, threat, property and prerequisites can be misleading.
- **Public JSON** downloads the approved input unchanged. Each page shows the data revision, schema and methodology versions and the separate file SHA-256. Verify downloaded data using a trusted [distribution](../releases/README.md) before integration.

Search and comparison use local JavaScript. The catalogue, entity records and source index remain readable with JavaScript disabled. Only external references, repository history, methodology links and correction forms require network access. The correction link pre-fills the affected record and revision. Include the specific fact or decision ID and primary-source location before submitting. Repository links follow the current master branch, which may differ from the snapshot.

Run `node --test tests/query-contract/site.test.mjs` to check the build, local links, record coverage and handling of invalid input.
