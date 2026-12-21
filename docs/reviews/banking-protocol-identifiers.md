# Banking protocol identifier review

**21 December 2026** · [Consumer guide](../BANKING-CATALOG.md) · [Fixture](../../tests/query-contract/fixtures/protocol-identifiers.mjs) · [Checks](../../tests/query-contract/protocol-identifiers.test.mjs) · [Release receipt](../../releases/banking-protocol-identifiers.review.json)

A reader can now start with “TLS 1.3 hybrid key exchange”, check X25519 and ML-KEM-768 as separate contributions and copy the registered group name or code. The general [Atlas](https://tower1229.github.io/cryptographic-risk-atlas/atlas.html#tls-x25519mlkem768) includes all sectors. The [banking catalogue](../../banking-catalog.json) has its own selection and a check for excluded content across the serialized file.

## Five protocol families

The fixed sample counts distinct namespace and value pairs, including multiple spellings of one identity. The original comparison contained 240 inputs. This batch covers 217 in the five priority families, including 18 composite certificate OIDs. The remaining 23 COSE, DNSSEC and HPKE inputs are outside this batch. The sample does not measure field prevalence or scanner accuracy.

Each pair of numbers compares the approved baseline at `1fb4248` with this release. The adapter column includes direct snapshot matches. The banking column requires the expected target in a field-qualified search.

| Field family | Inputs | Direct snapshot | With identifier adapter | Banking catalogue |
|---|---:|---:|---:|---:|
| TLS groups, cipher suites and signature schemes | 95 | 18 → 81 | 28 → 95 | 26 → 93 |
| SSH exchange methods and public key algorithms | 26 | 4 → 24 | 4 → 26 | 4 → 26 |
| X.509 keys, named curves and signatures | 52 | 6 → 52 | 11 → 52 | 11 → 52 |
| JOSE algorithms and content encryption | 34 | 21 → 34 | 21 → 34 | 21 → 34 |
| IKEv2 transforms | 10 | 4 → 10 | 4 → 10 | 4 → 10 |
| **Total** | **217** | **53 → 201** | **68 → 217** | **66 → 215** |

The sixteen adapter inputs comprise nine hexadecimal TLS groups, five compact cipher suite codes and two documented SSH implementation names. The banking selection excludes the historical Kyber groups 25497 and 25498. The test also checks 13 JWK fields, three further IKEv2 methods and 28 rejected inputs. Run `node --test tests/query-contract/protocol-identifiers.test.mjs` to reproduce the current selections.

## What the fields establish

- **TLS.** Compare [supported groups and signature schemes](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) with the [handshake fields](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3). Keep the client offer, server selection, CertificateVerify and each certificate signature separate. Distinguish the two RSA-PSS key types. PKCS #1 v1.5 signatures in TLS 1.3 are limited to certificates. Each selected signature scheme retains the IANA Recommended flag as a registry fact.
- **SSH.** Separate the [registered fields](https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml), negotiated method, host key, user authentication and CA signature. An [RSA key blob](https://www.rfc-editor.org/rfc/rfc8332.html#section-3) alone cannot select SHA-1. Only the documented [libssh](https://www.rfc-editor.org/rfc/rfc8731.html) and [OpenSSH](https://www.rfc-editor.org/rfc/rfc9941.html) spellings have special handling. For pure ML-KEM, [draft 01](https://www.ietf.org/archive/id/draft-harrison-mlkem-ssh-01.html#section-5) uses different hyphenation in section 3.2. Only the IANA registration is accepted.
- **X.509.** At each chain position record the [subject key and issuer signature](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1) independently. Read EC curve parameters and RSA-PSS parameters in the relevant field. The [NIST register](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) supplies the pure algorithm OIDs. All 18 [RFC 10073 combinations](https://www.rfc-editor.org/rfc/rfc10073.html#section-6) agree with the [PKIX registry](https://www.iana.org/assignments/smi-numbers/smi-numbers.xhtml#smi-numbers-1.3.6.1.5.5.7.6). Each composite OID has its own component links, including the composite prehash.
- **JOSE.** Use [separate registries](https://www.iana.org/assignments/jose/jose.xhtml) for key types and curves. Separate JWS signatures and MACs from JWE key management and content encryption. Keep the observed operation distinct from the declared algorithm of an [AKP key](https://www.rfc-editor.org/rfc/rfc9964.html#section-3). The [date tests](../../tests/data-validation/jose-row-dates.test.mjs) cover each reviewed row in its own subregistry.
- **IKEv2.** Use the [transform type](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml#ikev2-parameters-8) with the number. Code 20 can mean the P-384 group or an encryption transform. A bare 31 can also match a TLS Brainpool group. Preserve proposal selection and the [additional exchange slot](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2) separately.

## Release and review boundaries

Codex prepared the records and performed a second review under delegated authority. This was a same-agent review. No independent expert or external certification is claimed. The two reads of the TLS, SSH, JOSE and IKEv2 registry XML agreed byte for byte. The review also checked the PKIX assignments, NIST register, RFCs and versioned drafts. Registry references to drafts remain visible, including the expired versions cited for TLS SLH-DSA and standalone SSH ML-KEM. Registration alone establishes neither implementation support nor production use.

The public SHA-256 changes from `36fb4a210275c9c2c1d47081350b6455f31204d93b6df73d610399455b02aff2` to `e8c8e9de1a3044dfce2b2d52e58b995c965a0591ef89736ee7698ec458df3cba`. The [ledger](../../releases/approvals.json) ties these bytes to the receipt. There are 94 new entities, 77 new sources, 347 new facts and 175 new component bindings. All 175 bindings have `reuse: false`. Changes on 39 existing records retain their earlier provenance. Of these, 36 gain identifiers and three gain facts alone. The receipt lists all 729 changes by stable ID and includes the new evidence and relationships.

The prior 292 decisions, 50 projections, 241 bindings, 1,232 facts, 467 evidence records, criteria and parameter definitions remain unchanged. New protocol registrations carry no new decision. Unassessed and draft states must remain separate from risk ratings. The four banking dimensions contain 107 algorithms, 14 curves, 12 libraries and interfaces, and 195 protocol and composition entries. Of the 328 items, 304 refer to reviewed database entities and 24 support navigation and implementation lookup.
