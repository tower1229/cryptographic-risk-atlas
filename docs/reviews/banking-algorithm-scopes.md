# Algorithm catalogue scope review

Codex reviewed the source definitions and existing decision boundaries on 2026-12-23 and repeated the checks as the same reviewer. This work carries no independent specialist sign-off. The [comparison receipt](../../releases/banking-algorithm-scopes.review.json) records the change from public snapshot `9a29d202` to `6890a981` under methodology 0.3.2. The 470 prior direct decisions, 50 projections and 426 bindings are unchanged. No protocol, library or curve receives an additional verdict.

## Cases added

All 16 cases address only key search. Their facts explicitly identify the use of a published primitive assessment in a particular configuration as a project inference. A mode name or key size cannot establish that all operational conditions hold.

| Entries | Cases | Scope and evidence |
|---|---:|---|
| AES-128/192/256-GCM | 3 | [RFC 5084 §3.2](https://www.rfc-editor.org/rfc/rfc5084.html#section-3.2) fixes the AES variant. Assess the uniform content encryption key in isolation. |
| AES-128-CCM and AES-128-CCM-8 | 2 | Preserve the different tag lengths in [RFC 5116 §5.3](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.3) and [RFC 6655 §6](https://www.rfc-editor.org/rfc/rfc6655.html#section-6). The ratings exclude authentication. |
| AES-KW and AES-KWP | 6 | [RFC 3394 §3](https://www.rfc-editor.org/rfc/rfc3394.html#section-3) and [RFC 5649 §5](https://www.rfc-editor.org/rfc/rfc5649.html#section-5) identify the wrapping key sizes. The wrapped material and integrity check remain outside the scope. |
| AES-XTS | 2 | [SP 800-38E §§3–4](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38e.pdf) distinguishes aggregate material from the AES variants. Select one data encryption key. Exclude the tweak key and storage protection as a whole. |
| HMAC-SHA-256/384/512 | 3 | Retain the approved key profiles from the HMAC and JWS records, with an independent uniform key and full tag of the stated size. Require separate observations. Do not infer JWS, a password distribution or tag unforgeability. |

The AES source is [NIST IR 8547 §4.1.3, Table 6](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25). The existing HMAC cases use the same section's conditional symmetric baseline together with [NIST's HMAC guidance](https://csrc.nist.gov/projects/message-authentication-codes), [SP 800-107 Rev. 1 §5.3.4](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-107r1.pdf) and [SP 800-57 Part 1 Rev. 5 Table 3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf). The method applies to the named key only.

## Navigation and configuration

Fifteen entries have no single operation to grade. AES, AES-GCM, ML-KEM, ML-DSA and SLH-DSA lead to specific variants. RSA, RSA-2048, DH, ECDH and BLS signatures require an operation or suite. Zero-knowledge proofs, Poseidon, PLONK, zk-STARK and Bulletproofs require a construction and parameters. They remain searchable. Their entry-level outcome lists stay empty.

Three schemes retain their own identity and lack a direct case. [RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) supplies an Argon2id profile already tracked under Argon2. [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8) defines the AEAD, and the TLS 1.3 record remains a separate open question. [SEC 1 v2 §3.6.1](https://www.secg.org/sec1-v2.pdf#page=38) specifies ANSI X9.63 KDF inputs. The implementation and input definitions do not establish a derived-key secrecy decision. The X9.42 result remains separate.

## Open records retained

The review compared the 31 existing questions with the scope of the supplied evidence and the new material. It did not attempt to establish the absence of other publications. Each record keeps its original ID, scope, exclusions, question, reason and evidence requirement.

| Cases | Scope boundary |
|---:|---|
| 2 | Standalone sntrup761 and the IETF ChaCha20 stream operation lack matching category evidence in the cited guidance. |
| 4 | Generic and three-key TDEA in SSH and ESP each require protocol-specific support. |
| 3 | The two CMAC profiles and one-time Poly1305 address tag verification. HMAC key-search decisions cannot resolve them. |
| 2 | The SHAKE256 collision and preimage questions cover distinct intermediate output intervals outside the explicit category assignment. |
| 5 | Two HKDF profiles, HMAC-MD5 in PBKDF2, SP 800-108 and SP 800-56C require evidence for the resulting derived key. |
| 2 | The PBKDF2 and scrypt PKCS #12 short-key records exclude lengths 1–13 octets when a MAC verification context is available. Preserve that exception. |
| 3 | Argon2id, bcrypt and PBKDF1 password scenarios depend on the password population. Parameter guidance alone is insufficient. |
| 3 | CTR_DRBG, Hash_DRBG and HMAC_DRBG distinguish conditional primitive approval from output unpredictability of a particular instance. |
| 1 | IKEv2 distinguishes the PPK from the derived SK_d. |
| 4 | KZG binding and Groth16 soundness on BN254 and BLS12-381 require specific implementation and property evidence. |
| 2 | RFC 8998 identifies SM3 and SM4 uses. AES and SHA assessments cannot stand in for them. |

The SHA-2 variants reject conflicting digest observations under their definition domains. [RFC 4231 §1](https://www.rfc-editor.org/rfc/rfc4231.html#section-1) and [RFC 7518 §3.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.1) fix the hash independently of the key and tag.

The [scope tests](../../tests/query-contract/banking-algorithm-scopes.test.mjs) cover positive, missing, contradictory and wrong-property cases. The [catalogue tests](../../tests/query-contract/banking-catalog.test.mjs) check link provenance and reject copied outcomes.
