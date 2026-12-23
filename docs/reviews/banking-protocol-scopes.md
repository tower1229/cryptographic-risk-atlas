# Protocol and composition review

The banking catalogue has 200 entries across 13 groups and 651 component links. The baseline at `eedae02` contained 49 entries with scoped ratings, 19 with open questions only, nine navigation profiles and 123 without a review. The last group now contains 77 entries with ratings, 29 with open questions and 17 reference entries. The counts below assign each entry to one column. TR-34 and PBMAC1 also have open questions.

| Group | Rated by use | Evidence gap only | Reference only | Navigation |
|---|---:|---:|---:|---:|
| Network security | 0 | 0 | 0 | 5 |
| Certificates and API access | 0 | 0 | 3 | 2 |
| Message and key formats | 2 | 0 | 5 | 0 |
| JSON Web Encryption | 16 | 0 | 1 | 0 |
| IPsec transforms | 10 | 3 | 0 | 0 |
| Payments and PINs | 1 | 14 | 2 | 2 |
| Encryption and password schemes | 7 | 0 | 0 | 0 |
| TLS methods and legacy versions | 14 | 7 | 0 | 0 |
| TLS signature schemes | 32 | 0 | 0 | 0 |
| SSH methods | 19 | 6 | 0 | 0 |
| Certificate and JWS identifiers | 25 | 0 | 1 | 0 |
| X.509 composite signatures | 0 | 18 | 0 | 0 |
| JSON Web Key types | 0 | 0 | 5 | 0 |
| **Total** | **126** | **48** | **17** | **9** |

## Evidence and limits

The review reused existing evidence and decisions. It added 137 cases on 106 entities, including 52 quantum-safe, 41 quantum-vulnerable, 15 classically weak and 29 open questions. No outcome propagates across a component link. The [review receipt](../../releases/banking-protocol-scopes.review.json) records the changes and their basis. This was a Codex review under delegated authority. It provides no independent expert certification.

- Match the protocol definition to the exact use, parameter set, property and threat in the cited evidence. For example, [the TLS draft](https://www.ietf.org/archive/id/draft-ietf-tls-mlkem-10.html#section-4) identifies group 514. [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) supplies the operation requirements and [NIST IR 8547, Table 5](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=24) covers the ML-KEM parameter set. Rate only the shared secret under the [specified conditions](../DATA_CONTRACT.md#protocol-observations).
- Separate issuer, handshake, host and user signatures. Apply the short RSA key rule only to the observed signing modulus below 2048 bits. For pure post-quantum signatures, check the interface, generator and parameter-specific limits. The AES cases address a single key under an explicit key-search model.
- A protocol definition can specify a construction without establishing the required quantitative assurance. For example, [RFC 10073 section 9.2.1](https://www.rfc-editor.org/rfc/rfc10073.html#section-9.2.1) gives conditional assurance for composite signatures. The 18 X.509 cases still need evidence for the full parameter pair and verification procedure against the catalogue threshold. For each open case see `question` and `resolution_needed`.
- A key type, container or profile can leave the cryptographic operation unspecified. The 17 reference entries explain how to find the relevant operation in `assessmentNote`. The nine navigation profiles have no entity-level decision. Neither set contributes to the evidence gap count.

## Checks

The comparison retained all 333 prior direct decisions and 50 projections. The 137 additions matched their stated inputs. Omitting each condition individually yielded 538 conditional results. Conflicting values excluded the intended case in 538 checks, as did 137 unrelated-property queries. The [regression suite](../../tests/query-contract/banking-protocol-scopes.test.mjs) pins the inventory and representative observation boundaries.
