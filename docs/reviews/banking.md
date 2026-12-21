# Traditional banking cryptography inventory and gaps

**v1.3 · 21 December 2026** · [Reproducible inventory](banking-inventory.md) · [Source and scope review](banking-payment-profiles.md) · [Website contract](../BANKING-CATALOG.md)

Start with a bank's certificates, protocol settings, API messages, payment HSM interfaces and software dependencies. Each supplies different evidence. A certificate OID can identify a scheme. A configuration can list options. A handshake can establish which option was selected.

The catalogue covers selected digital channels and card operations. Regional algorithms, migration pilots and research have their own entries. Counts describe this inventory. There is no customer deployment sample or compliance assessment. Inclusion of a legacy name supports identification.

## What the measurements show

- The website found **54 of 54** complete input spellings across nine workstreams, including 48 banking inputs and six research inputs. All **45 additional in-scope probes** found their expected first match. Seven excluded probes returned no match. [Page lookup](banking-inventory.md#banking-page-lookup) and [follow-up inputs](banking-inventory.md#follow-up-page-inputs).
- With the same 54 terms, the public query without context produced **39 direct matches, 8 restricted, 2 ambiguous and 5 unrecognized**. The five are an inventory label and four software identifiers resolved by the adapter. Preserve context requirements and alternate results for ambiguous names. [Native results](banking-inventory.md#target-spelling-test).
- The [topic appendix](banking-inventory.md#existing-records-by-topic) selects 184 of 328 reviewed records. Of these, 70 have at least one scoped outcome, 26 have open questions only and 88 have facts only. The website adds 15 related records and 24 navigation entries, yielding 223 entries across four views.
- The website has **144 item identifiers and 99 implementation mappings**. Five OpenSSL TLS strings appear in both sets. All 238 distinct namespace and spelling pairs resolve to their stated targets. Five of the implementation mappings use snapshot identifiers and [94 use adapters](banking-inventory.md#engineering-crosswalk). These counts describe exact labels, not the capabilities of a deployed library.

## Inventory by workstream

| Workstream | Selected identities and relationships | Evidence needed at a bank |
|---|---|---|
| Certificate keys and signatures | RSA, RSASSA-PSS, PKCS #1 v1.5, ECDSA, EdDSA, Ed25519/448, X.509 signature OIDs, RSA-3072 and RSA-4096 labels | Key role, observed modulus, PSS parameters, certificate issuance and validation context |
| Curves | P-256/384/521, secp256k1, Curve25519/448, Edwards, Brainpool, SM2 curve, BN254 and BLS12-381 | Named group, domain parameters and operation. X25519, Ed25519 and Curve25519 have different identities |
| Network | TLS 1.2 and 1.3, hybrid groups, mTLS, SSH host authentication and key exchange, IKEv2 PRF numbers and ESP AES-GCM | Negotiated versions, signatures, groups, transforms, tag length and key sizes |
| API and messaging | FAPI 2.0 Final, mTLS and DPoP choices, JWS, JWE, CMS content types and XML SignatureMethod URIs | Token binding vs client authentication, JOSE alg vs enc, signer and recipient roles |
| Issuing and acquiring | TR-31 B/D, X9.143, TR-34 sender and recipient, device and transaction derivation, ISO 9564 Part 1, PIN formats 0–4, ARQC, ARPC, ISO 9797-1 and MAC selectors 1 and 3 | Edition, operation, key roles, permitted translations, recipient checks, issuer and card profiles. Format 2 is restricted to offline IC card use |
| Storage and key protection | AES variants, GCM, CCM, XTS, KW/KWP, PKCS #12, PBES2, ChaCha20-Poly1305 and legacy DES/TDEA | Mode, key sizes, authentication mechanism and container contents |
| Software and HSM interfaces | OpenSSL, BoringSSL, Bouncy Castle, Go, GmSSL, liboqs, gnark-crypto, gnark, Java, PKCS #11, Windows CNG and OpenBSD crypt | Provider, version, platform, build options, mechanism parameters and observed calls |
| Hashing, derivation and randomness | SHA-1/2/3, HMAC variants, CMAC, HKDF, PBKDF2, SP 800-108/56C, Argon2id, scrypt, bcrypt and DRBG families | Digest, truncation, variant, cost, KDF profile, entropy and generator settings |
| Regional and migration | SM2/3/4/9, the two RFC 8998 suites, ML-KEM, ML-DSA, selected SLH-DSA variants, SSH and TLS hybrid exchanges | Applicable profile, negotiated method, exact parameter set and deployment evidence |
| Research | Groth16, PLONK, zk-STARK, Bulletproofs, KZG and Poseidon. The BLS signature draft links to a curve example | A curve, commitment, hash and proof system have different roles. Check the specific construction and backend before assessing a use |

## Data model and boundaries

1. Use reviewed entity IDs, configuration records, scoped facts, evidence and formal bindings for the database. Schema 0.6.0 expresses the added payment roles and conditions. The [earlier identity review](../../releases/banking-identities.review.json) and [core identifier review](../../releases/banking-core-identifiers.review.json) remain in the approval history.
2. Use the static banking export for navigation, readable names, software spellings and selected component examples. Keep search results, deep links, counts and recommendations within this export. The full Atlas covers other sectors. KZG uses a versioned package definition here. No application-specific risk assessment is imported.
3. Keep version-dependent product capability separate. Such a record would need product, version range, provider, platform or firmware, build options, operation, parameters, evidence, review date and the referenced entity revision. Installed, enabled, negotiated and observed state belongs to the asset inventory.

## Basis and limits

[BIS Project Leap phase 2](https://www.bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems) motivates the payment workstream. The [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html), [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html), [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html) and [RFC 8998](https://www.rfc-editor.org/rfc/rfc8998.html) anchor concrete profile and field distinctions. The [review report](banking-payment-profiles.md) documents the payment and research decisions and limits of public evidence.

Regenerate the appendix with Node 24 and the approved public export using `node scripts/banking-inventory.mjs public.json`. Treat the examples as a reproducible purposive sample. Do not infer detection rates or adoption.
