# Curve applications in the banking catalogue

Reviewed on 2026-12-22 by Codex under delegated review. The same agent reopened the original publications and checked scope in a second pass. No independent specialist sign-off is claimed.

## Inventory and limits

The input is the reviewed export at `e6bac2f79bee6d4fc542a5910e84f958108af1241dd98fddd2f363b49c883169`. The [receipt](../../releases/banking-curve-applications.review.json) records the before and after revisions and per-record dispositions. All 292 earlier decisions and 50 projections remain unchanged. The local revision adds 5 identifiers at the entity level, 10 evidence records, 59 facts, 10 descriptive links and 41 decisions. All new evidence, fact and decision IDs are the candidate IDs. The 37 new classified cases received individual review. Four reviewed questions remain open. No binding grants new risk reuse.

The four bank views contain 107 algorithms, 14 curves, 12 libraries and 200 protocols or compositions. A curve application is one reviewed combination of a curve and an assessment. The 71 combinations point to 66 distinct decisions or projections. One ECH assessment has five approved DHKEM choices, and one SUCI assessment has two profiles. This accounts for all five repeated assessment IDs beyond the first use. These totals do not measure deployment frequency, overall safety or exhaustive coverage of every protocol.

| Curve | Classified uses | Open uses | Examples |
|---|---:|---:|---|
| P-256 | 11 | 2 | TLS handshake signature, SSH host and user signatures, IKEv2, ES256, SPAKE2+, ECIES |
| P-384 | 8 | 2 | TLS, SSH, IKEv2, ES384 and ECH |
| P-521 | 8 | 0 | TLS, SSH, IKEv2, ES512 and ECH |
| Curve25519 | 7 | 3 | X25519, SSH, TLS, IKEv2, HPKE and SUCI Profile A |
| Curve448 | 5 | 0 | X448, SSH, TLS, IKEv2 and ECH |
| edwards25519 and edwards448 | 10 | 0 | Five signature cases each, including distinct SSH roles |
| Brainpool P256r1, P384r1 and P512r1 | 6 | 0 | TLS ECDHE and CertificateVerify on each curve |
| curveSM2 | 4 | 0 | TLS ECDHE, TLS signing, OpenSSL encryption and Bouncy Castle exchange |
| secp256k1 | 1 | 0 | ES256K in JWS |
| BN254 and BLS12-381 | 0 | 4 | Two verification questions per curve |
| **Total** | **60** | **11** | **7 hybrid questions and 4 verification questions remain open** |

## Review decisions

The protocol texts establish the operation and parameter choice. [RFC 9958 §4](https://www.rfc-editor.org/rfc/rfc9958.html#section-4) supplies the published classification for conventional ECDH shared secrets and traditional signatures in its CRQC model. It is informational. [NIST IR 8547 §§2.1.1–2.1.2](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) covers the NIST families, including RFC 8032 EdDSA. The records use the published assessment only for these specific mechanisms and properties. They make no claim of FIPS approval, classical security strength, a migration date, or a protocol-wide verdict. Registry flags describe registration and implementation policy.

| Added cases | Basis and observations required | Excluded or unresolved |
|---|---|---|
| 7 TLS exchanges | [RFC 9846 §§4.3.7–8](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.7), [RFC 8734 §3](https://www.rfc-editor.org/rfc/rfc8734.html#section-3), [RFC 8998](https://www.rfc-editor.org/rfc/rfc8998.html), [RFC 7748 §6](https://www.rfc-editor.org/rfc/rfc7748.html#section-6). Standalone group selected, exact curve and both shares. Existing P-256 and P-384 scopes retained. | Client offers, hybrid groups, complete key schedules and the distinct SM2 key exchange algorithm. |
| 7 TLS signatures | [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3), [RFC 8734 §§4–5](https://www.rfc-editor.org/rfc/rfc8734.html#section-4), [RFC 8032 §5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5) and [IANA](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme). CertificateVerify, exact signature scheme and curve, observed signature and known signer key. Brainpool schemes 0x081A–C are separate from groups 31–33. | Advertised schemes and certificate-chain signatures. |
| 3 JWS signatures | [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4), [RFC 8812 §3.2](https://www.rfc-editor.org/rfc/rfc8812.html#section-3.2) and [IANA JOSE](https://www.iana.org/assignments/jose/jose.xhtml). Observed ES384, ES512 or ES256K signature with corresponding key and curve. | ES256 is distinct from ES256K. JWK parameters alone, COSE and authorization decisions are outside scope. |
| 5 SSH exchanges | [RFC 5656 §§4 and 6](https://www.rfc-editor.org/rfc/rfc5656.html#section-4), [RFC 8731 §3](https://www.rfc-editor.org/rfc/rfc8731.html#section-3), [IANA SSH](https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml#ssh-parameters-16). Negotiated ECDH method with both shares. | Advertisements, signatures, hash properties and hybrid methods. |
| 10 SSH signatures | [RFC 5656 §3](https://www.rfc-editor.org/rfc/rfc5656.html#section-3), [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html), [RFC 4253 §§7–8](https://www.rfc-editor.org/rfc/rfc4253.html#section-7), [RFC 4252 §7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7). For each scheme distinguish a signed exchange hash from a signed user request. Require the observed signature and the public key. | Unsigned public-key probes, key type declarations, CA signatures. |
| 5 IKEv2 exchanges | [RFC 5903](https://www.rfc-editor.org/rfc/rfc5903.html), [RFC 8031](https://www.rfc-editor.org/rfc/rfc8031.html), [RFC 7296 §3.3](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.3), [RFC 9370 §2.2](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2). Selected type 4 method 19, 20, 21, 31 or 32 in IKE_SA_INIT with both shares. | Offers, additional slots and the combined IKE SA. |
| 4 open verification cases | [gnark v0.13.0](https://pkg.go.dev/github.com/consensys/gnark@v0.13.0/backend/groth16#Verify) and gnark-crypto v0.18.0 for [BN254](https://pkg.go.dev/github.com/consensys/gnark-crypto@v0.18.0/ecc/bn254/kzg#Verify) and [BLS12-381](https://pkg.go.dev/github.com/consensys/gnark-crypto@v0.18.0/ecc/bls12-381/kzg#Verify). The APIs support the method and curve mapping only. | Require evidence for Groth16 proof soundness or KZG single-opening binding for the matching version, setup and threat. Proof privacy and other protocols remain separate. |

## Reproduction

Run `node --test tests/query-contract/curve-use.test.mjs tests/query-contract/banking-curve-applications.test.mjs` for the observation matrix and catalogue invariants. The 41 examples independently specify fields and exercise 338 single omissions plus 338 contradictory inputs. A namespaced identifier can supply its uniquely stated protocol. The remaining observation requirements still apply. The historical CycloneDX owner list gains only the observed ES384 JWS decision in CDX-7. The previous expectation remains available as `--expect t9`.

The [consumer contract](../BANKING-CATALOG.md#curve-applications) preserves the owner, criteria, question, conditions and source IDs. Cases for HPKE Base, HPKE Auth, SUCI A, SUCI B and the exact P-256 SPAKE2+ suite have separate selectors. An unmatched path, a missing case or a scope conflict fails the current export. Unmapped references provide navigation only.
