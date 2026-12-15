# CBOMkit field check

On 2026-12-15 the adapter matched **8 of 31 algorithm components** exactly across three inventories. Seven further rows resolved only to a curve, AES primitive or HMAC family. The original adapter resolved **0 of 22 algorithms** in
[CBOMkit's Keycloak inventory](https://github.com/cbomkit/cbomkit/blob/93c7997f3e07e46341d210697e59451aff6a4756/example/keycloak-cbom.json).
The two partial identities yielded no risk labels. This is a compatibility gap
for a particular producer sample. It does not characterize Keycloak's security
or the database's overall coverage.

## Evidence and limits

[CBOMkit](https://github.com/cbomkit/cbomkit/blob/93c7997f3e07e46341d210697e59451aff6a4756/README.md)
publishes the full CycloneDX 1.6 file separately from its README. The file
was updated in [PR 133](https://github.com/cbomkit/cbomkit/pull/133). Its
metadata records 2025-02-26T09:01:57Z and Keycloak main at `c5b391d`.
All 56 components have source occurrences, 103 in total. A spot check of
`/components/0` confirmed the ECDH call at
[Keycloak line 208](https://github.com/keycloak/keycloak/blob/c5b391dd7f995aa5f724b0fac945a9a7f0a106e5/crypto/default/src/main/java/org/keycloak/crypto/def/BCEcdhEsAlgorithmProvider.java#L208).
The file supplies no scanner version. This replay did not regenerate the scan,
validate the BOM schema or independently audit every occurrence.

## Keycloak baseline before paired identifiers

The [CLI](../../examples/cyclonedx/run.mjs) and [digest-checked replay](../../scripts/check-cbom-sample.mjs)
consume the unmodified original. The tested public export has methodology 0.3.1
and data revision `sha256:73d938a5a6cf630221b7e6ec8b50742e5b01370a4c21a12dc2c3e2f9aeea3c8c`.

| Result | Components | Interpretation |
| --- | ---: | --- |
| Partial | 2 | SHA512 at index 26 and SHA256 at index 48 resolve by OID only. |
| Unrecognized | 20 | Includes ECDH, RSA-2048, Ed25519, AES128-GCM, EC-secp256r1 and RSASSA-PSS. |
| Unsupported asset | 34 | 33 related materials and one protocol fall outside the algorithm adapter. |
| Matched | 0 | No risk query ran. |

## Independent replay after paired identifiers

The adapter now checks the name, primitive and OID together, plus the specified
digest size for hashes and the curve for Ed25519. In the Keycloak CLI replay,
indices 1 (SHA1), 12 (Ed25519), 26 (SHA512), 48 (SHA256) and 52 (RSASSA-PSS)
matched. Two other upstream inventories from the same commit tested the hash
pairs on different input projects. The upstream file named `flick-cbom.json`
identifies Apache Flink in its metadata.

| Inventory | Algorithms | Initially partial | Exact | Primitive | Curve | Family | Unrecognized | Outside scope |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Keycloak (`c5b391d`) | 22 | 2 | 5 | 3 | 3 | 1 | 10 | 34 |
| [Kafka](https://github.com/cbomkit/cbomkit/blob/93c7997f3e07e46341d210697e59451aff6a4756/example/kafka-cbom.json) (`f20f299`) | 7 | 2 | 2 | 0 | 0 | 0 | 5 | 4 |
| [Flink](https://github.com/cbomkit/cbomkit/blob/93c7997f3e07e46341d210697e59451aff6a4756/example/flick-cbom.json) (`69559fb`) | 2 | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| Total | 31 | 5 | 8 | 3 | 3 | 1 | 16 | 38 |

Initially no exact identity matched. The five initially partial rows are a
historical count. For current coverage, count only rows with `status: matched`
and `scope: entity` as exact. These samples share a producer and include
repeated algorithms. Outside scope are 37 related materials and one protocol.

A second pass added narrower matches in the Keycloak inventory. The eight
exact matches remained unchanged.

- At indices 2, 18 and 55, the EC name and curve attribute identify a curve.
  [RFC 5480 §2.1.1](https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1)
  distinguishes the EC public key OID from the named curve. No risk query ran.
- At 37, 42 and 50, the declarations support only AES-128 primitive lookup.
  The shared OID is the parent of the mode-specific identifiers in
  [RFC 3565](https://www.rfc-editor.org/rfc/rfc3565) and
  [RFC 5084](https://www.rfc-editor.org/rfc/rfc5084). No mode guarantee follows.
- At 6, [HMAC-SHA256](https://www.rfc-editor.org/rfc/rfc4231#section-2)
  selects the HMAC family with the SHA-256 constraint. The tag length is unknown.

All twelve risk queries stay `conditional`. The checker requires missing premises
and resolvable evidence citations for each branch and rejects applied risk labels.
Sixteen algorithm rows remain unrecognized, including RSA-2048 and ECDH.
A declared key size alone cannot identify a signature scheme.

## Replay

From the source checkout with Node.js 24 and a verified public export, run the
following optional network check. Only pinned public JSON is retrieved. The checker verifies each file against its own SHA-256.
SHA-256 of the original 60,547 Keycloak bytes is
`0e609973228c12132d2bfbccc946d3bed54c6f4ccf824bc27a3c22a05a05e3d4`.

```sh
(
base=https://raw.githubusercontent.com/cbomkit/cbomkit/93c7997f3e07e46341d210697e59451aff6a4756/example
for name in keycloak kafka flick; do
  curl -fsSL "$base/$name-cbom.json" | node scripts/check-cbom-sample.mjs public.json || exit 1
done
)
```

For per-row results, pass a verified local copy as the second argument to
`node examples/cyclonedx/run.mjs public.json keycloak-cbom.json --summary`.

## Fresh scan with an independent producer

On 2026-12-15 the [scanner check](../../scripts/check-scanner.py) ran the
[AST discovery engine](https://github.com/PQBlocks/cbom-scanner/blob/38c9ff7868fd19657bd3ae27eaf3c9850e5b87a4/src/pqblocks_scan/discovery.py#L126)
and [CycloneDX 1.6 generator](https://github.com/PQBlocks/cbom-scanner/blob/38c9ff7868fd19657bd3ae27eaf3c9850e5b87a4/src/pqblocks_scan/cbom.py#L64)
from PQBlocks/cbom-scanner against the synthetic Python snippet embedded in
the check. Python parsed the snippet without executing it. The generated
document went straight to the adapter via stdin. No network target, live
application, third-party risk rating or private inventory was used.

| Input from the scanner | Result | Interpretation |
| --- | --- | --- |
| ML-KEM-768, ML-DSA-65 | 2 exact identities | Imports alone leave the operational premises missing. |
| AES-256 | 1 primitive | The scanner fills in 256 for a call that supplies no key size. The declared primitive has no measured key size. |
| SHA-256, SHA-1 | 2 partial | The producer supplies numeric profile strings including `1` for SHA-1. The adapter does not treat these as measured output lengths. |
| MD5, RSA-2048, ECDSA-P256 | 3 unrecognized | These declarations remain unresolved in this adapter. The source contains a SECP256K1 key-generation call, which this scanner version also labels ECDSA-P256. |

All three evaluated scopes stayed conditional. The checker requires citations
and missing premises, and rejects a risk label on any branch. The eight
synthetic entries are separate from the 31 algorithms in the CBOMkit samples.
This verifies an actual producer-to-consumer path for two Python modules.
It does not establish compatibility with every scanner mode or a deployment.

Use Python 3.10 or later, Node.js 24 and a trusted source tree at
[38c9ff7](https://github.com/PQBlocks/cbom-scanner/tree/38c9ff7868fd19657bd3ae27eaf3c9850e5b87a4).
Only the original LF bytes of `src/pqblocks_scan/{__init__,cbom,discovery,models}.py`
are needed. The check verifies their SHA-256 values before importing them
in a temporary directory. The upstream source is not bundled. To check a
verified unpacked distribution, append `--root PATH_TO_BUNDLE`.

```sh
python3 -I -S scripts/check-scanner.py PATH_TO_SCANNER/src public.json
```
