# Coverage

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

For composite entities, count decisions whose scope names the composite separately from decisions about its components. A component relation can describe an optional configuration. It does not by itself establish that the configuration was used.

## CycloneDX catalogue

<!-- stats:cyclonedx -->
The [CycloneDX cryptography catalogue](https://cyclonedx.org/registry/cryptography/) snapshot dated 2026-02-24 contains 98 families.

| Classification | Families |
| --- | ---: |
| At least one definite assessment | 65 |
| Only `to-confirm` assessments | 20 |
| Facts only | 4 |
| Missing | 9 |

Catalogue presence is 89/98 (90.8%). Definite assessment coverage is 65/98 (66.3%).

The missing families are Skipjack, 3GPP-XOR, CAST6, RC6, HC, RABBIT, A5/2, CMEA, Yarrow.
<!-- /stats:cyclonedx -->

One reviewed member or applicable projection counts toward family coverage. A family may still have unreviewed variants or an unresolved bare-name query. Definition-only records count as present without a decision. The catalogue regression checks representative IDs and known name/alias probes. New members outside those probes require review. The source checkout's `cyclonedx.json` test fixture retains source order, digest, mappings and scope notes. [Third-party notice](../THIRD_PARTY.md)

## NIST IR 8547 Tables 2–8

The [final report](https://csrc.nist.gov/pubs/ir/8547/final) locates these tables in §§4.1.1–4.1.3, printed pp. 15–19. The denominator expands ML-DSA and SLH-DSA by named parameter set, counts each of LMS/HSS and XMSS/XMSSMT once, and counts each named hash/XOF variant separately. A covered row meets all mapped checks. A partial row meets some checks, and a missing row meets none. In these tables, the checks cover reviewed facts for each row's stated properties and conditions. Policy notes and assessment scope can differ from the source's general text.

The [December scope review](reviews/pm-data-review.md) distinguishes a Category 1 lower bound from the exact Table 8 categories. SHAKE128, SHAKE256, Ascon-XOF128 and Ascon-CXOF128 retain scoped assessments at full strength. All four remain gaps in the exact-category checks.

<!-- stats:ir8547 -->
The catalogue counts 46 members in the [October 2026 Final PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). Reviewed fact coverage is 42/46 (91.3%), with 0 partial, 4 missing.

| Source locator | Reviewed coverage | Gaps | Scope |
| --- | ---: | --- | --- |
| [Table 2 and §2.1.1](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=22) | 3/3 (100.0%) | 0 partial, 0 missing | Traditional signature families. The CRQC assessment and NIST transition facts have distinct scopes. Historical verification, deployment parameters and separate federal deadlines require their own evidence. [CRQC discussion](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=10) |
| [Table 3 and following pre-hash guidance](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23) | 17/17 (100.0%) | 0 partial, 0 missing | ML-DSA and SLH-DSA sets carry distinct parameter evidence. ML-DSA-44 changes category with the approved key-generation RBG’s strength. LMS/HSS and XMSS/XMSSMT distinguish hash choices and require state handling under their narrow uses. |
| [Table 4](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23) | 3/3 (100.0%) | 0 partial, 0 missing | Approved legacy key establishment, with separate NIST and federal guidance and early migration context for long-lived secrets. [Continuation](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=24) |
| [Table 5 and following selection guidance](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=24) | 3/3 (100.0%) | 0 partial, 0 missing | Separate facts cite each category row and the default recommendation for ML-KEM-768 with alternatives where appropriate. The named parameter-set facts cite FIPS 203. |
| [Table 6](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) | 3/3 (100.0%) | 0 partial, 0 missing | AES key-search resistance. AES primitive and protocol suite assessments have separate scopes. |
| [Table 7](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) | 1/1 (100.0%) | 0 partial, 0 missing | Ascon-AEAD128 confidentiality and integrity have separate facts under the applicable mode and operating conditions. |
| [Table 8](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) | 12/16 (75.0%) | 0 partial, 4 missing | Each variant needs collision and preimage facts. SHA-1 hashing uses `sha-1`. The separate `sha1-signature-hash` record covers signature collision resistance. Table 8’s SHA-1 footnote 4 on FIPS-validated modules after 2030 is outside those hash strength records. Footnote 3 defines the preimage work factor. XOF ratings require sufficiently long output, and Table 8 gives no numeric length. Each SHAKE row needs a reviewed fact that carries the Table 8 category under that premise. Output-length strength facts and to-confirm decisions do not meet it. [Continuation](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=26) |
<!-- /stats:ir8547 -->

<!-- stats:ir8547-hash-gaps -->
Covered variants are SHA-1, SHA-224, SHA-512/224, SHA-256, SHA-512/256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384, SHA3-512, Ascon-Hash256.

4 Table 8 gaps remain for review. Each pair gives classical bits / NIST category. A status note counts reviewed to-confirm decisions for the row. They do not count as coverage.

| Variant and source row | Status | Collision | Preimage | Source premise |
| --- | --- | --- | --- | --- |
| [SHAKE128](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=26) | missing; 2 to-confirm | 128 / 2 | 128 / 2 | FIPS 202, sufficiently long output (no numeric length stated) |
| [SHAKE256](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=26) | missing; 2 to-confirm | 256 / 5 | 256 / 5 | FIPS 202, sufficiently long output (no numeric length stated) |
| [Ascon-XOF128](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=26) | missing | 128 / 2 | 128 / 2 | SP 800-232, sufficiently long output |
| [Ascon-CXOF128](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=26) | missing | 128 / 2 | 128 / 2 | SP 800-232, sufficiently long output |
<!-- /stats:ir8547-hash-gaps -->

<!-- stats:hqc -->
HQC falls outside the Tables 2–8 denominator. The reviewed `hqc` record covers selection as an alternate KEM and submitted parameters. The public dataset contains 0 direct risk decisions for HQC. [IR 8547 §2.1.2](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=11) · [NIST IR 8545 selection report](https://csrc.nist.gov/pubs/ir/8545/final)
<!-- /stats:hqc -->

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

The denominators apply to the stated source or sample. Both IANA ratios describe selected registry rows only. Registered settings and reviewed bindings describe the identifier. Actual deployment and negotiation require separate observations. The FIPS 203 sample also requires recorded risk decisions within the stated conditions.

<!-- stats:reference-samples -->
| Source and scope | Reviewed coverage | Gaps | Definition and limits |
| --- | ---: | --- | --- |
| [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) · ML-KEM parameter sets | 3/3 (100.0%) | 0 partial, 0 missing | Parameter values, encodings, minimum RBG strength and a reviewed quantum assessment with its recorded prerequisites. |
| [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) · ML-DSA parameter sets | 3/3 (100.0%) | 0 partial, 0 missing | Reviewed named sets, key and signature encodings, and distinct direct and pre-hash facts. FIPS 204 §3.6.1 and IR 8547 Table 3 footnote 2 distinguish the two ML-DSA-44 categories by approved key-generation RBG strength. |
| [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) · SLH-DSA parameter sets | 12/12 (100.0%) | 0 partial, 0 missing | Reviewed named sets, key and signature encodings, and separate direct-signing and pre-hash facts. The direct-signing evidence includes the RBG and per-key message assumptions. |
| [IANA TLS Cipher Suites](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4) · Selected cipher-suite rows | 7/7 (100.0%) | 0 partial, 0 missing | The TLS 1.3 suite 0x13,0x01 leaves handshake context unresolved. The earlier code points identify export suites, static RSA, anonymous DH, NULL encryption and the initial connection state. Negotiated values and deployment context require separate observations. |
| [IANA JOSE](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms) · [PS signature identifiers](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.5) | 3/3 (100.0%) | 0 partial, 0 missing | Each identifier links to RSASSA-PSS. The registered hash, MGF1 hash, salt length and minimum RSA modulus are normative settings. The actual modulus length requires an observation. |
| [IANA JOSE](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms) · [RS signature identifiers](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3) | 3/3 (100.0%) | 0 partial, 0 missing | Each identifier links to RSASSA-PKCS1-v1_5. The dated rows, signature hashes and minimum RSA modulus do not measure the actual key. |
| [IANA JOSE](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms) · [ES384 selected row](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) | 1/1 (100.0%) | 0 partial, 0 missing | ES384 links to ECDSA with P-384 and SHA-384. Signature encoding has its own fact. |
| [IANA JOSE](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms) · [EdDSA and replacements](https://www.rfc-editor.org/rfc/rfc9864.html#section-4.1) | 3/3 (100.0%) | 0 partial, 0 missing | The EdDSA registration has historical and current requirements. Each replacement binds a specific EdDSA parameter set. Choosing a replacement for a polymorphic EdDSA identifier requires the actual key subtype. |
<!-- /stats:reference-samples -->

[NIST SP 800-57 Part 1 Rev. 5, Table 3](https://doi.org/10.6028/NIST.SP.800-57pt1r5) supports the scoped R16-A assessment of SHA-1 collision resistance for digital signatures. Other uses, including HMAC, require separate evidence.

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
