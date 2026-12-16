# Risk data review · 16 December 2026

The baseline is commit `ad8f111af40b70b00a93a8d5bd02788d5853a8815a6f0eb2a8fe6071d7b3de0e`. The maintainer approved three groups of local changes on 16 December. Codex checked the sources, scopes and queries. Independent cryptography review remains open. See the [scope dispositions](../../releases/pm-data-review.review.json) and [snapshot digests](../../releases/approvals.json). Website presentation falls outside this review.

## Findings and dispositions

| Item | Finding and action |
| --- | --- |
| 1, 3 | At baseline, SNOW 3G and TUAK already had narrow weak cases alongside wider unresolved cases. A single verification probability cannot establish a repeatable work factor. CMAC-96, OpenSSH UMAC-64, 128-EIA1, TUAK f1 MAC-A and 128-EIA3 now retain their probabilities as limits and their questions as `to-confirm`. MILENAGE retains the separate chosen-input model with about 2^64 distinct RAND outputs and operations. Its source considers that model infeasible in normal operation. |
| 2 | The earlier decisions had conditions but belonged to standalone primitives. The new owners are `veracrypt-xts` for Camellia, Serpent, Twofish and AES, `openpgp-tag9` for the legacy IDEA case, and `dns-server-cookie-v1` for the on-path SipHash case. The five moved IDs are stable. The new AES case requires modifiable storage, required integrity and no independent check. |
| 4 | SHAKE128 and SHAKE256 meet the project floor at full classical strength. Collision thresholds are 256 and 512 output bits respectively. Preimage thresholds are 128 and 256. The intervening ranges starting at 224 and 112 respectively remain open. For both SHAKE functions and Ascon-XOF128 and Ascon-CXOF128, the supported lower bound is Category 1. The stronger exact categories require more evidence about the output-length premise. |
| 5 | The full HMAC-SHA-256 case answers key search for an independent uniform 256-bit key and a 256-bit tag. Full AES-128-CMAC forgery resistance remains open. Work on the block cipher key alone cannot settle the receiver's forgery risk. |
| 6, 9 | SHA-1 deprecation and the post-2030 restriction in FIPS-validated modules are now visible in policy data. The December NIST statement covers six classical owners and ML-KEM and ML-DSA. The NSA position is scoped to US National Security Systems. Earlier deadlines remain in force in the data pending a replacement schedule. |
| 7, 8 | SHA-224, SHA-512/224 and SHA3-224 collisions retain `M-QV-002` for the strength threshold. Three TLS and four SSH hybrid cases retain `to-confirm`. A standalone KEM assessment does not settle the complete exchange. |
| 10 | The baseline had 32 entities without direct or projected cases. The candidate has 50 of 254. Of these, 21 have links to assessments under other owners when queried by ID without observations. The other 29 include identifiers, draft groups and the initial TLS null state. No verdict is inferred from navigation. |
| 11 | The reported 48-input list was absent. The regression set covers certificate names and OIDs, four TLS 1.2 suites, four SSH methods or signature names, AES-256-GCM, HMAC-SHA256, HS256 and Kyber768. HS256 requires JWS context or the JOSE algorithm namespace. Round-3 Kyber768 remains distinct from ML-KEM-768. |
| 12 | Four overlapping direct cases now reuse scoped assessments. ANSI-KDF remains a family with separate X9.42 and X9.63 owners. Only X9.42 carries the RFC 2631 wrapping decision. Direct cases changed from 281 to 278, including the added AES case. Direct weak cases changed from 86 to 78. Projections changed from 41 to 48. |
| 13 | 70 of 166 undated baseline sources gained publication dates. Five newly added sources lack a confirmed publication date. In total 101 of 405 remain undated. Nine RFC titles were expanded and the Table 8 continuation locator was clarified. Access dates do not substitute for publication dates. |
| 14 | AI review attribution and maintainer approval do not establish independent specialist review. The queue below identifies the material still needing that review. |

## Follow-up query review

A separate Codex session reproduced a false navigation link from AES-256 to the mutually exclusive PBES2 DES and RC5 options. The direct decisions were unaffected. The fix requires the assessment to cite the component fact, or a distinct non-transferring relationship with compatible scope. Two explicit curve links cover [BIP 340](https://bips.dev/340/) and [DHKEM 0x0012](https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1) in [ECH Base mode](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1). P-521 no longer suggests an X25519 authentication case or P-256 SPAKE2+ suite. The original Codex reviewer rechecked the source passages and all four reuse mappings. The follow-up changed no direct decisions or projections.

## Evidence boundaries

- [SP 800-38B Appendix A](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf#page=16) discusses attempts. The [MILENAGE analysis](../../data/reviewed/evidence/etsi-tr135909-f1-security.yaml) supplies a separate operation count.
- [NIST IR 8547 §4.1.3 and Table 8](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) provides the general floor and conditional rows. [FIPS 202 Appendix A.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf#page=32) supplies the SHAKE strength plateaus. The [HMAC record](../../data/reviewed/entity/hmac.yaml) documents the key-search argument. These bounds are marked as project inferences.
- [NIST's December statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) does not identify an NSA report by title. The [NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) identifies its own companion advisory. The agency download was unavailable. The [AHA-hosted copy of PP-26-4956](https://www.aha.org/system/files/media/file/2026/12/national-security-agency-cybersecurity-advisory-immediate-actions-to-push-toward-post-quantum-december-2026.pdf#page=1) supplies the inventory scope and NSS qualification. No assumption about which report NIST meant is required.

## Direct IDs replaced by scoped reuse

| Retired direct ID | Current projection ID |
| --- | --- |
| `tdea-2key-r16-a` | `tdea-3des-2tdea-r16-a@tdea-2key-specialization` |
| `dsa-short-sig-r16-a-modulus` | `dsa-fips186-2-r16-a@dsa-historical-pairs` |
| `ffc-dh-1024-160-r16-a` | `ffc-dh-short-r16-a-legacy-fa@ffc-dh-legacy-fa` |
| `rsaes-oaep-rsa1024-decision` | `rsa-1024-key-establishment-strength@rsaes-oaep-1024-transport` |

See the regression tests for [scope and navigation](../../tests/query-contract/pm-review.test.mjs), [identifiers](../../tests/query-contract/pm-identifiers.test.mjs) and [transport names](../../tests/query-contract/pm-transport.test.mjs). Historical runners retain their original owner sets. They cannot count a case moved to a new owner until their catalogue changes.

## Independent specialist review queue

All rows are pending. Record each decision separately against the reviewed public SHA-256 and methodology version. Include the reviewer's name, relevant expertise, date, decision or projection ID, input conditions, source edition and locator, finding, disposition (retain, revise or withdraw) and rationale. Track unresolved conditions explicitly. A signature on one row does not clear the other rows.

| Area | Check before signing |
| --- | --- |
| RSA and ECC | Separate key identity, modulus or curve, signature and key agreement. Check the CRQC premise and the policy jurisdiction. |
| AES and MAC | Check the distinction between primitive key search, storage integrity and attainable verification attempts. Reopen the MILENAGE operating assumptions. |
| SHA and XOF | Verify the collision and preimage boundaries independently and check whether an exact Table 8 category is justified. |
| HMAC | Verify the key distribution, tag length and resistance property against SP 800-107 Rev. 1 §5.3.4 and IR 8547 §4.1.3. |
| ML-KEM and ML-DSA | Check parameter selection, randomness assumptions, key generation and signature interface against FIPS 203 and 204. |
| TLS and SSH hybrid exchange | Review each of the seven protocol cases against its combiner, adversary model and complete exchange. Record the missing premise for each unresolved case. |
