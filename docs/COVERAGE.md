# Coverage

## CycloneDX catalogue

<!-- stats:cyclonedx -->
The [CycloneDX cryptography catalogue](https://cyclonedx.org/registry/cryptography/) snapshot dated 2026-02-24 contains 98 families.

| Classification | Families |
| --- | ---: |
| At least one definite assessment | 59 |
| Only `to-confirm` assessments | 29 |
| Facts only | 0 |
| Missing | 10 |

Catalogue presence is 88/98 (89.8%). Definite assessment coverage is 59/98 (60.2%).

The missing families are Skipjack, 3GPP-XOR, CAST6, RC5, RC6, HC, RABBIT, A5/2, CMEA, Yarrow.
<!-- /stats:cyclonedx -->

One reviewed member or applicable projection counts toward family coverage. A family may still have unreviewed variants or an unresolved bare-name query. Definition-only records count as present without a decision. The catalogue regression checks representative IDs and known name/alias probes. New members outside those probes require review. The source checkout's `cyclonedx.json` test fixture retains source order, digest, mappings and scope notes. [Third-party notice](../THIRD_PARTY.md)

## NIST IR 8547 Tables 2–8

The [October 2026 final report](https://csrc.nist.gov/pubs/ir/8547/final) locates these tables in §4.1.1–§4.1.3, printed pp. 15–19. The 46-item denominator expands ML-DSA and SLH-DSA by named parameter set, counts each of LMS/HSS and XMSS/XMSSMT once, and counts each named hash/XOF variant separately. The coverage column refers to reviewed facts for the cited rows. Policy notes and assessment scope can differ from the source's general text.

| Source locator | Reviewed coverage and gaps |
| --- | --- |
| [Table 2 and §2.1.1](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=22) | 3/3 traditional signature families (`ecdsa-signature-fips186`, `eddsa-signature-fips186`, `rsa-signature-fips186`). CRQC, NIST transition and separate federal priority guidance are scoped in the records. Specific historical verification and deployment parameters require separate facts. [CRQC discussion](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=10) |
| [Table 3 and following pre-hash guidance](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23) | 17/17. Three ML-DSA and twelve SLH-DSA sets carry distinct scope and parameter evidence. ML-DSA-44 changes category with the approved key-generation RBG's strength. `lms-hss-sp800208` and `xmss-xmssmt-sp800208` distinguish hash choices and require state handling under their narrow uses. |
| [Table 4](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23) | 3/3. `ffc-dh-mqv-sp80056a`, `ecc-dh-mqv-sp80056a` and `rsa-key-establishment-sp80056b` cover key establishment, with separate NIST and federal guidance and early migration context for long-lived secrets. The RSA row continues on the next page. [Continuation](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=24) |
| [Table 5 and following selection guidance](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=24) | 3/3 (`ml-kem-512`, `ml-kem-768`, `ml-kem-1024`). Separate facts cite the category rows and the default recommendation for 768 with alternatives where appropriate. Conditional use and parameter facts also cite FIPS 203. |
| [Table 6](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) | 3/3 for AES-128, AES-192 and AES-256 key-search resistance. An AES primitive assessment and a protocol suite assessment have separate scopes. |
| [Table 7](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) | 1/1 for Ascon-AEAD128. `ascon` records confidentiality and integrity separately under the applicable mode and operating conditions. |
| [Table 8](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) and [continuation](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=26) | 10/16 with reviewed collision and preimage facts. Covered entries are SHA-1, SHA-224/256/384/512, SHA3-224/256, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128. SHA-1 hashing uses `sha-1`; the separate `sha1-signature-hash` record covers signature collision resistance. Table 8's SHA-1 footnote 4 on FIPS-validated modules after 2030 is outside those hash strength records. Footnote 3 defines the preimage work factor. XOF ratings require sufficiently long output. |

The six Table 8 gaps below are source rows to review. Each pair is classical bits / NIST category, given for source navigation.

| Unreviewed variant | Collision | Preimage | Source premise |
| --- | --- | --- | --- |
| SHA-512/224 | 112 / <1 | 224 / 3 | FIPS 180 |
| SHA-512/256 | 128 / 2 | 256 / 5 | FIPS 180 |
| SHA3-384 | 192 / 4 | 384 / 5 | FIPS 202 |
| SHA3-512 | 256 / 5 | 512 / 5 | FIPS 202 |
| SHAKE128 | 128 / 2 | 128 / 2 | FIPS 202, sufficiently long output |
| SHAKE256 | 256 / 5 | 256 / 5 | FIPS 202, sufficiently long output |

HQC falls outside the 46-item denominator. The reviewed `hqc` record covers selection as an alternate KEM and submitted parameters, with zero risk decisions. [IR 8547 §2.1.2](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=11) · [NIST IR 8545 selection report](https://csrc.nist.gov/pubs/ir/8545/final)

### External policy leads

These edition-specific sources can guide further review. The NIST default parameter set and category floor do not establish eligibility under another institution's policy. Check jurisdiction, edition, asset class and whether a deadline is mandatory.

| Source | Boundary to verify |
| --- | --- |
| [NSA CNSA 2.0 FAQ v2.2, algorithm table](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF#page=7) and [timeframe](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF#page=17) | ML-KEM-1024 and AES-256 in the National Security Systems suite; separate acquisition and phase-out milestones. |
| [ASD ISM December 2026, Guidelines for Cryptography](https://www.cyber.gov.au/sites/default/files/2026-11/23.%20ISM%20-%20Guidelines%20for%20cryptography%20%28December%202026%29.pdf) | `ISM-1995` distinguishes 768 and 1024 and the 2030 cutoff. Check `ISM-1769` and `ISM-1770` for AES by system classification and `ISM-1917` for procurement support. |
| [UK NCSC PQC migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) | Planning milestones for 2028, 2031 and 2035. |
| [MAS TRM Guidelines §10.1–10.2](https://www.mas.gov.sg/regulation/guidelines/technology-risk-management-guidelines) and [consultation P019-2026](https://www.mas.gov.sg/publications/consultations/2026/consultation-paper-on-quantum-safe-migration-guidance-and-timelines-for-the-financial-sector) | Risk-based choices in the guidelines. The November 2026 paper was a consultation; verify any final circular independently. |
| [Singapore CSA Handbook V1](https://www.csa.gov.sg/resources/publications/quantum-safe-handbook-and-quantum-readiness-index/), [October 2026 advisory](https://www.csa.gov.sg/alerts-and-advisories/advisories/advisory-on-quantum-safe-migration-for-organisations/) and [AD-2026-020](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-020/) | Algorithm guidance and distinct milestones for critical information infrastructure owners and other organisations. |

## Additional reference samples

The denominators below apply to the stated source or sample. Queries may resolve additional linked objects, and the surrounding protocols or registries may contain additional entries.

| Source and scope | Coverage and known gaps |
| --- | --- |
| [NIST SP 800-57 Part 1 Rev. 5](https://doi.org/10.6028/NIST.SP.800-57pt1r5), Table 3 | SHA-1 collision resistance for digital signatures is covered under R16-A. Other usages, including HMAC, require separate evidence. |
| [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) §8 Table 2 | 3/3 ML-KEM parameter sets, with parameter values, minimum RBG strength, and conditional quantum assessments. |
| [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) | 3/3 ML-DSA parameter sets. ML-DSA-44 has two categories depending on the key generation RBG strength. |
| [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) | 12/12 SLH-DSA parameter sets. Direct signing and use with pre-hashing have separate conditions. |
| [IANA TLS Cipher Suites](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4) | 7 selected rows. The TLS 1.3 suite 0x13,0x01 leaves handshake context unresolved. Six earlier code points cover export suites, static RSA, anonymous DH, NULL encryption, and the initial connection state. |
| IANA JOSE and [RFC 7518 §3.5](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.5) | 3/3 PS signature identifiers. Each links to RSASSA-PSS and leaves the actual modulus length open. |
| IANA JOSE and [RFC 7518 §3.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3) | 3/3 RS signature identifiers with source-backed hashes, key length requirements, and row dates. Each links to RSASSA-PKCS1-v1_5. |
| IANA JOSE and [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) | 1/1 selected row, ES384. Links to ECDSA with P-384 and SHA-384. Signature encoding is recorded separately from the scheme binding. |
| IANA JOSE and [RFC 9864 §4.1](https://www.rfc-editor.org/rfc/rfc9864.html#section-4.1) | 3/3 alg identifiers, including the former and current EdDSA requirements and two parameter-specific replacements. |

## Classical weakness assessments

Use the risk view for the property and prerequisites of these representative assessments. Use the policy view for historical approvals, transitions, and prohibitions.

| Case | Representative lookup | What determines the result |
| --- | --- | --- |
| 01 Short RSA | `rsa-signatures`, `rsa-key-establishment` | Modulus length, signature or key-transport use, and the date of a historical signature. |
| 02 Finite-field DH and DSA | `ffc-dh-mqv-sp80056a`, `dsa-signature-fips186`, `diffie-hellman-group14-sha1` | Field and subgroup parameters, signature use, and the hash used by the complete SSH method. |
| 03 ECDSA and ECDH | `ecdsa-p192`, `ecdh-p224` | Named curve, base-point order, and signing or key-agreement use. P-224 is a 112-bit boundary case. |
| 04 Single DES | `des-single` | Effective key length for single DES. |
| 05 SHA-1 signatures | `sha1-signature-hash` | Collision resistance for digital signatures. |
| 06 MD5 signatures and certificates | `md5`, `hmac-md5` | Collision-dependent use and the documented certificate conditions. HMAC has a separate record. |
| 07 TLS 1.0 and 1.1 | `tls-1-0`, `tls-1-1` | Handshake integrity applies within its reviewed scope. A negotiated version alone does not establish the demonstrated downgrade prerequisites. Record protection depends on the suite. |
| 08 TDEA and Blowfish | `2TDEA`, `3TDEA`, `blowfish` | Keying option, mode, protocol, and traffic under one key. For Sweet32, distinguish the birthday-collision scale from the traffic in the demonstrated plaintext recovery. |
| 09 RC4 | `rc4` | Negotiated use and conditions of the published research. |
| 10 SSL 2.0 and 3.0 | `ssl-2-0`, `ssl-3-0` | Version and affected property, including separate conditions for SSL 3.0 CBC. |
| 11 Static RSA in TLS | `tls-rsa-key-transport` | The implementation determines exposure to the documented weakness. Modulus length and date determine the NIST policy. |
| 12 Export suites | `0x00,0x08`, `0x00,0x14` | Actual negotiation or documented downgrade conditions. |
| 13 Anonymous and NULL suites | `0x00,0x6C`, `0x00,0x3B`, `0x00,0x00` | Peer authentication and record confidentiality are assessed separately. The initial connection state cannot be negotiated. |

Report incorrect scope or a revised source through the [data correction template](../.github/ISSUE_TEMPLATE/data-correction.md).
