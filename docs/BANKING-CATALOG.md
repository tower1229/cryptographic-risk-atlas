# Banking catalogue for the reference data page

[banking-catalog.json](../banking-catalog.json) is the complete English input to the financial view. Serve it as static JSON or import it at build time. No runtime joins to public.json, YAML, a search service or a risk engine are needed. Render strings as plain text. The general Atlas and public export cover additional sectors.

The [Pages endpoint](https://tower1229.github.io/cryptographic-risk-atlas/banking-catalog.json) is built from the approved public snapshot. Verify the public export against `snapshot.sha256`. The digest of the catalogue itself is different. Rebuild and deploy them from the same commit. See the [inventory](reviews/banking.md), [payment review](reviews/banking-payment-profiles.md) and [protocol identifier review](reviews/banking-protocol-identifiers.md).

## Reading version 1.0.0

```js
const response = await fetch('/banking-catalog.json')
if (!response.ok) throw new Error('Catalogue unavailable')
const catalog = await response.json()
if (catalog.formatVersion !== '1.0.0') throw new Error('Unsupported catalogue')
const { dimensions, items, sources } = catalog
const tabs = dimensions.map(({ id, title, count }) => ({ id, title, count }))
const protocols = dimensions.find(d => d.id === 'protocols')
const firstGroup = protocols.groups[0].items.map(id => items[id])
const selected = items['tls-1-3']
const rows = selected.components.map(link => ({
  name: items[link.target].displayName,
  role: link.role,
  selection: link.selection,
  context: link.context,
  references: link.sourceIds.map(id => sources[id])
}))
```

- Preserve the supplied order. The four dimensions are Algorithms, Elliptic Curves, Libraries & Implementations and Protocols & Compositions. Each item appears once. Group and dimension counts refer to navigation items. Use a non-null `entityId` for distinct database record counts.
- Use `displayName` as the heading and `summary` for context. `name` preserves the database name. For copyable technical spellings use `identifiers[].value` with its `namespace`. The optional `fieldLabel` explains the field. Search case-insensitively in `searchTerms`. An exact engineering spelling can lead both to its implementation and its algorithm. Match the namespace as well as the spelling for a precise mapping. Do not infer a product version from a hit.
- For TLS and SSH hybrid exchanges, use `exchange.title` as the heading and `exchange.variant` beneath it. `displayName` is a distinct single-line fallback. Keep `name` for copying the exact method. The `exchange` object distinguishes `classical` and `kem`, with `hash` for SSH or `groupNumber` and `groupHex` for TLS. Browse phrases such as `ECDSA P-256` can point to several records. They supply no observations or risk decisions.
- Show `specificationStatus` when present. A registered method can still depend on a draft. The optional `registration` on TLS signature schemes provides the registry statement, its `factId` and `sourceIds`. Keep the IANA Recommended flag separate from `assessmentState` and the actual application policy.
- Resolve each `components[].target` through `items`. Keep individual roles and any `context` even if the same target occurs twice. `usedBy` provides unique reverse navigation, including cross-references. An empty list means no further links in this view. PIN formats 1 and 2 are leaves. No cipher is inferred from a format alone.
- `sources` is a dictionary. Use item and component `sourceIds` and assessment `citations[].source` for links. `definitionFact`, `factIds`, `basis`, `path` and binding IDs are provenance handles into the pinned full snapshot. They are not links to additional catalogue items. Supplemental references have their own URLs and locators. An unversioned registry includes `versionKind: "review-date"`, its `reviewedAt` timestamp and a human-readable review label in `version`. Do not treat that date as the registry revision.
- The file includes only permitted records and selected fields. Keep search, counts, deep links and recommendations within the file. Reject unknown IDs. Do not enrich the view from arbitrary records in the general Atlas. Source websites are outside the scope of the filter.

### Links to assessed uses

Algorithms with or without direct assessments can have `relatedAssessments`. Each row links to `items[subject].assessments` by `assessmentId`. Show that record's own subject, property, conditions, and sources. The optional `via` identifies the intermediate algorithm variant. For example, AES-GCM can lead through AES-256-GCM to a TLS record about direct key search. This says nothing about the security of GCM as a whole.

These are navigation links. Never copy the target rating to the current algorithm, count the links as new assessments, or infer a deployment. A missing list means no curated links were supplied. The [link builder](../scripts/banking/related-assessments.mjs) can derive the same links from earlier exports containing the corresponding records.

For AES-KW and AES-KWP, an ASN.1 OID can carry `declared.wrappingKeyBits`. Select the corresponding assessment by `scope.when.secret_key_length`. The identifier alone cannot establish an independent uniform key. The length refers to the wrapping key. For XTS, match the individual AES key size and the variant. For HMAC, keep key origin, length and tag requirements visible. See the [algorithm review](reviews/banking-algorithm-scopes.md).

## Search and selection

The optional [browser search helper](../scripts/banking/search.mjs) accepts the JSON and a query. Results contain the item and the matching field. An exact match has score 0. A short product query such as Go or JCA opens the library or interface. Implementation labels put the algorithm or method first and keep the library accessible. Present all candidates when an unqualified name such as Ed25519 has more than one meaning.

```js
import { searchCatalog } from '../scripts/banking/search.mjs'
const results = searchCatalog(catalog, 'iana.tls-cipher-suites:0x1302')
const selected = results[0]?.item
```

People can paste earlier headings from reports into either search box. Keep `searchTerms` in the search index only. Use `displayName` for a result label. A query for `RSA` returns both the algorithm and the JWK key type. The qualified query `iana.jose.kty:RSA` returns only the JWK key type.

Reset the selected search result whenever the query changes. Keep a manual choice only within the same query. Use an empty state when there are no matches. OIDs, group numbers, hex codes and qualified values require complete tokens. For example, `23` resolves to P-256 and `oid:1.3.132.0.34` to P-384. A family term such as SHA-3 can return multiple variants. Show all candidates for bare codes such as `20` or `31`. Require the field before picking one for an inventory record. The Pages catalogue also accepts `namespace:value`. Browser search is case-insensitive. For an exact machine match use the [offline resolver](../examples/identifiers/README.md).

The optional `identifiers[].origin` value `adapter` marks a search crosswalk. Its `sourceIds` identify the reference material. A compact TLS code can refer to a registration fact for its original two-byte spelling. Local inventory labels use the `inventory.rsa-modulus` and `inventory.signature` namespaces. A result for RSA-3072 opens RSA with `declared.modulusBits` set to 3072. Show that declaration next to the match. It leaves key use and actual key measurements open. Similarly, `wrappingKeyBits` denotes the wrapping key, and `digestAlgorithm` alone leaves other signature parameters unspecified.

The optional `declared` fields include `aesKeyBits` per XTS component key, `curve` for the selected package, `blockCipher` for AES-CMAC, `logCost` for an explicit bcrypt preference, and `pinBlockFormat` and `responseMethod` for AWS request members. Render them as declarations. The separate offline resolver requires the exact case and namespace.

| Query | Expected selection |
|---|---|
| `iana.tls-supported-groups:0x11EC` | TLS 1.3 hybrid key exchange, X25519 with ML-KEM-768. Decimal group 4588 |
| `iana.tls-signature-schemes:0x0807` | TLS signature with Ed25519 |
| `iana.ssh.kex:mlkem768x25519-sha256` | SSH hybrid key exchange. Show SHA-256 in the combining hash field |
| `iana.ssh.pubkey:ssh-rsa` | Check the signature method independently of the RSA key format |
| `oid:1.2.840.10045.2.1` | EC public key type. Read its parameters for the curve |
| `oid:1.3.6.1.5.5.7.6.39` | X.509 composite with ML-DSA-44 and Ed25519 |
| `iana.jose.kty:OKP` | JWK key type |
| `iana.jose.crv:Ed25519` | JWK subtype. Use `iana.jose.alg:Ed25519` for the JWS algorithm |
| `iana.ikev2.ke:20` | IKEv2 key exchange with P-384 |
| `iana.ikev2.encr:20` | ESP AES-GCM with a 16-byte tag |
| `iana.jose.alg:A128KW` | JWE key management |
| `iana.jose.enc:A128GCM` | JWE content encryption |
| `iana.ikev2.prf:5` | IKEv2 PRF transform 5 |
| `aws.payment.arpc-method:ArpcMethod2` | ARPC with the method declaration visible |
| `aws.payment.pin-format:IsoFormat2` | Empty result. Find the offline format with `ISO PIN block 2` |
| `go.package:github.com/consensys/gnark-crypto/ecc/bn254/kzg` | KZG and the owning library. BN254 is the package's curve |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML SignatureMethod. Keep the URI intact |

## Relationship semantics

| selection | Display meaning |
|---|---|
| fixed | Part of this specific method under its stated conditions |
| option | One available choice for the named role. Choices can depend on each other |
| optional | A step that can be omitted |
| example | A documented example limited to its stated product or profile |
| reference | Related specification or workflow, without a required dependency |
| identifier | Namespace and spelling that identify a related algorithm. Any declared parameters remain unobserved |

These are selected links for navigation. They cannot establish a complete configuration or authorize combining every option. The `origin` field distinguishes existing snapshot links, engineering adapter entries and curated catalogue relationships. The [relationship definitions](../scripts/banking/relationships.mjs) add navigation without changing the database's formal bindings.

For TLS 1.3, a suite selects record protection and the HKDF hash. A key exchange group and a signature are separate selections. For X.509, the issuer signature and subject public key are independent. The issuer authorization example treats the response cryptogram as optional. The examples for TR-31, TR-34 and PIN translation refer to the stated service only.

The proof-system map uses implementation examples. PLONK in gnark v0.13.0 references KZG. The two KZG packages in gnark-crypto v0.18.0 target different curves. A relationship has no automatic effect on assessment applicability.

## Curve applications

Keep the curve name and its sector neutral. The optional `curveApplications` array on each curve lists reviewed combinations of a curve and an operation. A colored mark refers to one row. Count rows for a use overview and distinct `assessmentId` values for an assessment inventory. For the reviewed totals, sources and exclusions see [curve applications](reviews/banking-curve-applications.md).

- Resolve `items[row.subject].assessments` by the exact `row.assessmentId`. Display its status, scope, reason, questions and citations. The subject retains ownership. Neither the presence of an identifier nor an entry in `usedBy` establishes applicability.
- Use `category` and `title` for grouping and labels. The item IDs in `path` lead from the application to the curve, sometimes through a function. If present, `role` selects the first component edge. This path is a navigation aid independent of the assessment's own projection path.
- `selected` names one allowed member of a list in `scope.when`. Show only this member in that curve's detail. Keep the other requirements, exceptions and threat unchanged. Preserve the original assessment for other curves.
- Older catalogues can omit this array. Use the curve's own scoped detail if available and leave other references neutral. Never infer cases from titles, family membership or the linked item's outcomes.

```js
function curveCase(items, curve, row) {
  const d = items[row.subject]?.assessments.find(a => a.id === row.assessmentId)
  if (!d || d.scope.entity !== row.subject || row.path.at(-1) !== curve.id) return
  const when = { ...d.scope.when }
  for (const [key, value] of Object.entries(row.selected ?? {})) {
    if (!Array.isArray(when[key]) || !when[key].includes(value)) return
    when[key] = value
  }
  return { ...d, scope: { ...d.scope, ...(d.scope.when && { when }) } }
}
```

For P-521 the ECH case selects the P-521 DHKEM and keeps the Base mode, KDF and AEAD requirements. SPAKE2+ remains a reference for P-521 because the reviewed case names a P-256 suite. A hybrid exchange row concerns the complete method. Keep a standalone ECDH result separate.

## Payment details

Render an optional `item.paymentGuide` above the scoped assessments. Use `operation` as the title, `checks` as fields to inspect and `boundary` as a short limit. Link `sourceIds` to the supplied sources. The `factIds` may refer to related records. Older 1.0.0 snapshots and navigation items can omit the guide. Hide the section when absent.

In TR-34, distinguish the sender signature from recipient transport. Use `scope.when.key_role` on the collapsed row. An assessment that applies to the KDH signature covers only that operation. The ARPC selector or PIN format declaration alone cannot establish a measured observation. Distinguish successful verification from payment authorization.

## Assessment display

| assessmentState | Meaning |
|---|---|
| navigation | A profile, library, interface or reference entry with no independent rating |
| unassessed | An entity with no displayed assessment |
| open | Only to-confirm questions |
| scoped | At least one outcome within a particular scope. Other questions may remain open |

Separate the three risk colours from review coverage. Use a descriptive family, mode, key-size or technology heading for algorithm navigation. Other navigation entries can use “Reference only”. On a protocol entity, show the optional `assessmentNote` to explain which specific operation to inspect. A profile without an entity uses its summary and links. Label `open` as “Evidence gap”. For `unassessed`, show the related use if available, otherwise explain which configuration needs review. Older catalogues can lack these notes. Never interpret a missing record as evidence for any outcome.

`outcomes` lists distinct statuses for the item. Show separate results when they differ. Never rank a parent by its children. Preserve the complete `assessments[].scope`, including protocol, use, property, threat, when, conditions and exceptions where present. A projection has a `decision` and `path`. A to-confirm record carries its question and missing evidence. Keep it visible even if the item also has a rating. No customer observations have been evaluated.

For a protocol, put the property next to the outcome. A green shared-secret assessment cannot establish authenticated session security. Keep the specification status separate. See [the protocol inventory review](reviews/banking-protocol-scopes.md) and [the observation contract](DATA_CONTRACT.md#protocol-observations).

When several assessments have the same use and property, show `item.scenarioLabels?.[assessment.id]` in the collapsed row. This optional field is keyed by the full assessment ID, including projection paths. For older exports, derive a short distinction from the scope. Keep the full scope and citations available on expansion. Use an outline for navigation entries and reserve solid gray for unassessed entities.

## Rebuilding

Use Node 24 and an approved public export as described in [the site build guide](SITE.md#build-locally). The Pages builder also emits the same file beside public.json. To refresh the checked-in file and test it, run the following at the repository root.

```sh
npm run export:banking -- public.json --write
node --test tests/query-contract/banking*.test.mjs tests/query-contract/external-identifiers.test.mjs tests/query-contract/site.test.mjs
```

To generate a separate file use a fresh destination instead of `--write`. With no destination, `npm run --silent export:banking -- public.json` writes JSON to stdout. `snapshot.sha256` identifies the exact upstream public bytes. Pin the catalogue file digest separately when handing off a design revision because presentation changes can leave the upstream bytes unchanged.

The builder checks references, cycles, provenance, selection and excluded terms across the final serialization. Its `validateCatalog` checks current producer requirements, including payment guides and distinct scenario labels. Consumers should use the version and optional field rules above when reading earlier files. The tests compare the checked-in bytes with both a fresh export and a Pages build. If new material is blocked, review the scope and evidence before updating the selection. Never silently truncate safety conditions or citations.
