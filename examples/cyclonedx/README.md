# Read a CycloneDX cryptography inventory offline

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Use Node.js 24 from the directory containing `examples/` and `scripts/` with a verified `public.json`. In a source checkout, create a local snapshot with `npm run export:public -- --output public.json` at a new path.

```sh
node examples/cyclonedx/run.mjs public.json examples/cyclonedx/input.cdx.json --summary
node examples/cyclonedx/run.mjs public.json examples/cyclonedx/input.cdx.json
```

Pass `-` as the second argument to read one complete UTF-8 JSON document from a scanner pipeline. For example, in a POSIX shell:

```sh
cat examples/cyclonedx/input.cdx.json | node examples/cyclonedx/run.mjs public.json - --summary
```

The CLI checks the exact snapshot bytes against its approved SHA-256 before reading the inventory. Use code and data from the same verified distribution. The digest check depends on a trusted copy of the code. Input is buffered until EOF. A snapshot mismatch, malformed JSON, invalid envelope or an adapter `invalid-input` row exits with code 1, a diagnostic on stderr and no report on stdout. Unknown identities, unsupported assets and conflicting declarations remain reportable results.

Compare the first command with [the expected summary](expected.json). The [20 constructed assets](input.cdx.json) include an ambiguous RSA name, conflicting ML parameters, a TLS suite and a hybrid group with and without explicit IANA namespaces, and an unknown name. The full report adds the snapshot revision, identifier sources, declarations, scope requirements and citations. Look up each citation's `source` in `public.json` under `evidence[].id`.

## What a match means

The adapter walks the root `components` tree of [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) and 1.7 JSON. Validate your BOM against its schema separately. JSON pointers distinguish repeated assets. Non-cryptographic components count under `ignored`. Metadata, dependencies, service trees, protocol internals and related key material are outside this algorithm example. Other cryptographic asset types return `unsupported-asset`.

- The [identifier resolver](../identifiers/resolve.mjs) checks the CycloneDX name, optional primitive and optional OID. When only one identifier resolves, the row remains `partial`. Different targets or inconsistent recognized parameters give `conflict`. Neither result produces a risk query.
- Parameter checks cover AES and ML numeric profile suffixes and explicit AES mode. Other modes or parameter identifiers remain partial. The GCM example resolves only the AES primitive. The scheme digest constrains RSA signature branches. A declared length never supplies a measured modulus.
- `matched` identifies the target within the resolver's scope. Read `risk.status` separately. A conditional branch lists missing requirements and carries no risk label. This example never treats a scanner rating, a key generation call, or an inventory entry as proof of a deployment guarantee.

## Namespace and scope

The summary carries the scope of the match. For example, `primitive` on AES-128-GCM limits the result to AES-128. Bare [ECDSA](https://cyclonedx.org/registry/cryptography/) identifies a family only. Its resolver entry remains unrecognized at the entity level because a FIPS profile or specific curve cannot be inferred.

This example uses the optional local component property `pqc-risk-db:namespace` to distinguish a producer's [IANA TLS identifiers](https://www.iana.org/assignments/tls-parameters/) from CycloneDX names. Add it only when the producer establishes that namespace. This is a local convention outside the standard taxonomy. Duplicate hints are rejected.

| Component name | Property value | Scope |
| --- | --- | --- |
| TLS_AES_128_GCM_SHA256 | `iana.tls-cipher-suites` | Suite 0x13,0x01 only. Authentication and key exchange remain unknown. |
| X25519MLKEM768 | `iana.tls-supported-groups` | Group 4588 only. Listing it does not establish negotiation. |

Without a hint, both names stay unresolved in the CycloneDX namespace. No row asserts a property of a connection or joins these components into one handshake.

## Replay a real Java scan

The [Sonar Cryptography Plugin example](https://github.com/cbomkit/sonar-cryptography/blob/09f872aa5bcedb3664d1ea234b6f2c2ab02f6ffb/README.md#example-output) documents the tool's scan of JDK and Bouncy Castle key generation. The upstream [Apache 2.0 license](https://github.com/cbomkit/sonar-cryptography/blob/09f872aa5bcedb3664d1ea234b6f2c2ab02f6ffb/LICENSE.txt) applies there. The following optional check fetches that README, verifies the extracted JSON's SHA-256, and runs the same local adapter. It sends no inventory or snapshot data upstream.

```sh
curl -fsSL https://raw.githubusercontent.com/cbomkit/sonar-cryptography/09f872aa5bcedb3664d1ea234b6f2c2ab02f6ffb/README.md | node examples/cyclonedx/check-sonar.mjs public.json
```

The pinned example yields three rows. AES-128 resolves by name but its OID remains unresolved. ML-DSA-44 agrees by name and OID and returns conditional coverage. The secret key is reported as unsupported. This replays the published output of a specific scan. It does not run the scanner or certify general tool compatibility.

## Historical inventory spellings

The [CBOMkit Keycloak example](https://github.com/cbomkit/cbomkit/blob/93c7997f3e07e46341d210697e59451aff6a4756/example/keycloak-cbom.json) supplies five additional combinations. The adapter checks exact names, OIDs and primitives together under the default namespace. Hashes also require the listed output size in `parameterSetIdentifier`. Ed25519 requires the observed curve spelling. The OIDs follow [RFC 4055](https://www.rfc-editor.org/rfc/rfc4055) and [RFC 8410 §3](https://www.rfc-editor.org/rfc/rfc8410#section-3).

| Name | OID | Primitive | Additional declaration |
| --- | --- | --- | --- |
| SHA1 | 1.3.14.3.2.26 | hash | 160 |
| SHA256 | 2.16.840.1.101.3.4.2.1 | hash | 256 |
| SHA512 | 2.16.840.1.101.3.4.2.3 | hash | 512 |
| Ed25519 | 1.3.101.112 | signature | Edwards25519 |
| RSASSA-PSS | 1.2.840.113549.1.1.10 | signature | none |

The full row records the joint match as `route: "cbomkit-pair"` with its sources. Individual `identifiers` still show what the standalone resolver could establish from each field. No new global aliases are added. The scan does not establish signature use, a measured key size, or an RSA-PSS hash choice. Generic AES or EC OIDs cannot establish a mode or curve. All five matches leave risk conditional.

Seven more rows identify a narrower part of an asset. Keep separate counts for these scopes. A parent OID alone cannot distinguish its children. In the EC examples, `1.2.840.10045.2.1` identifies the public key type. Only a matching name and explicit curve parameter identify the component. The row leaves the operation and its assessment open.

| Name | OID | Required declarations | Scope |
| --- | --- | --- | --- |
| EC-secp256r1, EC-secp384r1, EC-secp521r1 | 1.2.840.10045.2.1 | pke and an exact matching curve field | component |
| AES128 | 2.16.840.1.101.3.4.1 | block-cipher, 128 | primitive |
| AES128-CBC-PKCS5 | 2.16.840.1.101.3.4.1 | block-cipher, 128, cbc, pkcs5 | primitive |
| AES128-GCM | 2.16.840.1.101.3.4.1 | ae, 128, gcm | primitive |
| HMAC-SHA256 | 1.2.840.113549.2.9 | mac | family |

- [RFC 5480 §2.1.1](https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1) distinguishes the EC public key identifier from named curve parameters. The adapter records only the curve. No protocol or risk query follows. The primitive spelling is a producer convention.
- [RFC 3565](https://www.rfc-editor.org/rfc/rfc3565) and [RFC 5084](https://www.rfc-editor.org/rfc/rfc5084) distinguish the AES arc from mode-specific OIDs. Only AES-128 primitive coverage is queried. Mode and padding remain producer declarations.
- [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) identifies HMAC with SHA-256. The query targets the HMAC family with a hash constraint. Secret key length, origin and tag length remain missing. The conditional branch requires all three and does not establish a risk classification.
