# Coverage

The pinned CycloneDX catalogue has 98 families. Of these, 59 have at least one definite case, 29 have only unresolved cases, and 10 are absent. One covered member counts toward family coverage. The absent families are Skipjack, 3GPP-XOR, CAST6, RC5, RC6, HC, RABBIT, A5/2, CMEA and Yarrow.

The denominators below apply to the stated source or sample. Queries may resolve additional linked objects, and the surrounding protocols or registries may contain additional entries.

| Source and scope | Coverage and known gaps |
| --- | --- |
| [NIST SP 800-57 Part 1 Rev. 5](https://doi.org/10.6028/NIST.SP.800-57pt1r5), Table 3 | SHA-1 collision resistance for digital signatures is covered under R16-A. Other usages, including HMAC, require separate evidence. |
| [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) §8 Table 2 | 3/3 ML-KEM parameter sets, with parameter values, minimum RBG strength, and conditional quantum assessments. |
| [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) §2.1.1 | 3/3 traditional FIPS 186 signature families, with their CRQC attack model. |
| NIST IR 8547 §4.1.1 Table 2 | 3/3 traditional signature families in the transition table. Includes the strength thresholds and two transition stages, with separate federal priority system guidance. Specific historical verification uses need additional applicable guidance. |
| [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) | 3/3 ML-DSA parameter sets. ML-DSA-44 has two categories depending on the key generation RBG strength. |
| [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) | 12/12 SLH-DSA parameter sets. Direct signing and use with pre-hashing have separate conditions. |
| [IANA TLS Cipher Suites](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4) | 7 selected rows. The TLS 1.3 suite 0x13,0x01 leaves handshake context unresolved. Six earlier code points cover export suites, static RSA, anonymous DH, NULL encryption, and the initial connection state. |
| IANA JOSE and [RFC 7518 §3.5](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.5) | 3/3 PS signature identifiers. Each links to RSASSA-PSS and leaves the actual modulus length open. |
| IANA JOSE and [RFC 7518 §3.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3) | 3/3 RS signature identifiers with source-backed hashes, key length requirements, and row dates. Each links to RSASSA-PKCS1-v1_5. |
| IANA JOSE and [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) | 1/1 selected row, ES384. Links to ECDSA with P-384 and SHA-384. Signature encoding is recorded separately from the scheme binding. |
| IANA JOSE and [RFC 9864 §4.1](https://www.rfc-editor.org/rfc/rfc9864.html#section-4.1) | 3/3 alg identifiers, including the former and current EdDSA requirements and two parameter-specific replacements. |

## Classical weakness assessments

The December 2026 baseline covers the following 13 cases. Use the risk view for the property and prerequisites of each assessment. Use the policy view for historical approvals, transitions, and prohibitions.

| Case | Representative lookup | What determines the result |
| --- | --- | --- |
| 01 Short RSA | `rsa-signatures`, `rsa-key-establishment` | Modulus length, signature or key-transport use, and the date of a historical signature. |
| 02 Finite-field DH and DSA | `ffc-dh-mqv-sp80056a`, `dsa-signature-fips186`, `diffie-hellman-group14-sha1` | Field and subgroup parameters, signature use, and the hash used by the complete SSH method. |
| 03 ECDSA and ECDH | `ecdsa-p192`, `ecdh-p224` | Named curve, base-point order, and signing or key-agreement use. P-224 is a 112-bit boundary case. |
| 04 Single DES | `des-single` | Effective key length for single DES. |
| 05 SHA-1 signatures | `sha1-signature-hash` | Collision resistance for digital signatures. |
| 06 MD5 signatures and certificates | `md5`, `hmac-md5` | Collision-dependent use and the documented certificate conditions. HMAC has a separate record. |
| 07 TLS 1.0 and 1.1 | `tls-1-0`, `tls-1-1` | Negotiated protocol version for handshake integrity. Record protection depends on the suite. |
| 08 TDEA and Blowfish | `2TDEA`, `3TDEA`, `blowfish` | Keying option, mode, protocol, and traffic protected under one key. |
| 09 RC4 | `rc4` | Negotiated use and conditions of the published research. |
| 10 SSL 2.0 and 3.0 | `ssl-2-0`, `ssl-3-0` | Version and affected property, including separate conditions for SSL 3.0 CBC. |
| 11 Static RSA in TLS | `tls-rsa-key-transport` | The implementation determines exposure to the documented weakness. Modulus length and date determine the NIST policy. |
| 12 Export suites | `0x00,0x08`, `0x00,0x14` | Actual negotiation or documented downgrade conditions. |
| 13 Anonymous and NULL suites | `0x00,0x6C`, `0x00,0x3B`, `0x00,0x00` | Peer authentication and record confidentiality are assessed separately. The initial connection state cannot be negotiated. |

Report incorrect scope or a revised source through the [data correction template](../.github/ISSUE_TEMPLATE/data-correction.md).
