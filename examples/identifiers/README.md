# External identifier sample

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Run with Node.js 24 and a verified Schema 0.6.0 public export.

```sh
node examples/identifiers/benchmark.mjs public.json
```

[35 fixed inputs](benchmark.mjs) exercise selected spellings from five namespaces.
The report includes the snapshot revision, expected identity or gap, actual route,
source URLs, declared parameters and offline reader status. Each spelling counts
once, including name and code for the same object. This sample measures neither
registry completeness nor scanner accuracy.

| Namespace | Inputs | Native | Additional exact | Primitive only | Unresolved | Reader profiles |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| asn1.oid | 8 | 7 | 1 | 0 | 0 | 3 |
| iana.tls-cipher-suites | 6 | 5 | 1 | 0 | 0 | 0 |
| iana.tls-supported-groups | 8 | 8 | 0 | 0 | 0 | 0 |
| iana.jose.alg | 4 | 4 | 0 | 0 | 0 | 1 |
| cyclonedx | 9 | 0 | 5 | 1 | 3 | 2 |

Native counts exact namespace/value matches in the export. Additional exact
counts identities from [the example adapter](resolve.mjs). For AES-128-GCM the
adapter returns only the AES-128 primitive and retains GCM as a mode declaration.
The unresolved inputs include ECDSA without further
detail and two ambiguous RSA spellings. Reader profiles counts the subset of
exact matches handled by the lightweight offline risk reader. All six return
`conditional` with no observations. An `unsupported` reader result says nothing
about the existence of assessments in the full data.

```js
import { resolveIdentifier } from './examples/identifiers/resolve.mjs';

const result = resolveIdentifier(snapshot, {
  namespace: 'cyclonedx', value: 'RSA-PKCS1-1.5-SHA-256-2048',
});
// result.entityId === 'rsassa-pkcs1-v1-5'
// result.declared contains digestAlgorithm 'SHA-256' and keyLength 2048 (bits).
```

Use `status`, `scope` and `route` before consuming an ID. A registry name cannot
prove a measured key size, a negotiated TLS group, a signing event or compliance.
This helper accepts exact, case-sensitive tokens and a limited subset of CycloneDX
patterns. It does not import new facts into the reviewed dataset. Use only trusted
snapshots. For raw declarations, retain the original input alongside the result.

## Reference scope

The linked registries are live. The fixed inputs stay local for offline replay.
The original sample was reviewed on 2026-12-15 against the public export at
`5aca2e0`. The table reflects the current export, including the named TLS groups and the P-256, P-384, P-521 and ML-DSA OIDs.

- [RFC 5480 §2.1.1.1](https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1.1),
  [RFC 9881 §2](https://www.rfc-editor.org/rfc/rfc9881#section-2) and
  [NIST CSOR, hash algorithms](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration)
  supply curve, ML-DSA and hash OIDs. A curve OID does not imply an ECDSA signature.
- [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8),
  [RFC 8734 §3](https://www.rfc-editor.org/rfc/rfc8734.html#section-3),
  [RFC 9846 Appendix B.4](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-B.4) and
  [IANA JOSE algorithms](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms)
  supply the selected protocol identifiers.
- [CycloneDX registry](https://cyclonedx.org/registry/cryptography/), pattern examples
  and algorithm rows for RSAES-PKCS1 and RSASSA-PKCS1, describe overlapping names.
  Supply `primitive: 'signature'` when independently established for the bare or
  key-length-only spelling. The PKE spelling is unsupported. The other samples
  exercise the AES, ML-KEM, ML-DSA, SHA-2 and ECDSA rows.

## Registry and inventory labels

Use `registryIdentifiers(snapshot)` for the registry and local inventory inputs, or `fixedIdentifiers(snapshot)` to include the engineering inputs below. TLS cipher suite names and compact hex spellings such as `0x1302` resolve through the snapshot's corresponding two-byte registration. The Brainpool TLS 1.3 group spellings and values 31–33 refer to the named curves in that protocol context.

The local `inventory.rsa-modulus` spellings RSA-3072 and RSA-4096 describe the size in bits of the [RSA modulus](https://www.rfc-editor.org/rfc/rfc8017.html#section-3.1). The adapter stores the number in `declared.modulusBits` and navigates to RSA. `inventory.signature` maps RSA-PSS to [RSASSA-PSS](https://www.rfc-editor.org/rfc/rfc8017.html#section-8.1). Keep an actual measurement and the operation separate.

The [protocol sample](https://github.com/tower1229/cryptographic-risk-atlas/blob/master/docs/reviews/banking-protocol-identifiers.md) covers additional field/value pairs. Pass the namespace and value as separate strings. Keep leading zeros on hex inputs.

- The adapter accepts a four-digit hexadecimal TLS group such as `0x11ec` only if the snapshot lists the corresponding decimal group. The two historical Kyber groups retain their original identities. Hex digits may use either case. A TLS signature scheme such as `0x080A` belongs to `iana.tls-signature-schemes`.
- `iana.ssh.kex` handles the registered method name. Only `curve25519-sha256@libssh.org` and `sntrup761x25519-sha512@openssh.com` have explicit historical spellings. The adapter checks the corresponding record and evidence. `iana.ssh.pubkey` describes another field.
- Use `iana.ikev2.ke`, `iana.ikev2.prf` and `iana.ikev2.encr` for key exchange, PRF and encryption transform IDs. Record each exchange slot separately.
- Separate `iana.jose.alg` and `iana.jose.enc` from the JWK fields `iana.jose.kty` and `iana.jose.crv`. In certificates, record the source field and chain position of each `asn1.oid` observation.

Use the complete standard URI with `xml.signature-method`. These are reviewed snapshot identifiers.

The registry adapter adds `aws.payment.pin-format` for the four [online translation members](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_TranslationIsoFormats.html) and `aws.payment.arpc-method` for the two [response selectors](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_CryptogramAuthResponse.html). The result carries the declared format or method with its supporting fact IDs. Calling the native query with a general PIN label still works without inferring the API, direction or key. Format 2 is confined to offline IC card verification.

## Engineering labels

The banking extension is counted separately from the 35 fixed samples. Pass the exact non-empty namespace and spelling to `resolveIdentifier`. A match supplies an algorithm identity for navigation. It never establishes a loaded provider, a call, an HSM configuration or the conditions of a decision. External labels are outside the native public snapshot and can be searched in the Pages catalogue.

| Namespace | Source and scope |
|---|---|
| `jca.signature`, `jca.mac`, `jca.cipher`, `jca.digest` | [Java SE 21 standard algorithm names](https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html), Signature, Mac, SHA-3 MessageDigest names and Cipher transformations. SHA256withRSA declares a hash. AES/GCM/NoPadding leaves the key size open. |
| `pkcs11.mechanism` | [Java 21 SunPKCS11 table](https://docs.oracle.com/en/java/javase/21/security/pkcs11-reference-guide1.html), Cipher, Mac and Signature rows. [OASIS PKCS #11 v3.1 §§6.16.1–3](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html) defines CKM_AES_KEY_WRAP and CKM_AES_KEY_WRAP_KWP. Leave the IV, actual formatting and unlisted PAD or PKCS7 variants unresolved. |
| `openssl.evp.cipher` | [OpenSSL 3.5 EVP_CIPHER-AES](https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/), GCM, XTS, WRAP and WRAP-PAD. XTS declares bits per AES key. The wrap names declare wrapping key bits. Keep TLS cipher strings in `openssl.cipher`. |
| `go.package`, `go.symbol` | Go 1.24.0 [crypto/ecdsa overview](https://pkg.go.dev/crypto/ecdsa@go1.24.0), [Sum256](https://pkg.go.dev/crypto/sha256@go1.24.0#Sum256) and [Sum384 and Sum512](https://pkg.go.dev/crypto/sha512@go1.24.0#Sum384). The sha256 package supports multiple hashes, so a package-only SHA-256 guess is excluded. |
| `go.package` | [gnark-crypto v0.18.0, ecc/bn254](https://pkg.go.dev/github.com/consensys/gnark-crypto@v0.18.0/ecc/bn254). The full import path identifies this library's curve entry. No proof system is implied. |
| `bc.class` | Bouncy Castle prov 1.87 [SHA256Digest](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/digests/SHA256Digest.html), [AESWrapEngine](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/engines/AESWrapEngine.html) and [AESWrapPadEngine](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/engines/AESWrapPadEngine.html). The documentation URL tracks the current release. |
| `openssl.evp.kem`, `openssl.evp.signature` | OpenSSL 3.5 [ML-KEM](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/) and [ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) parameter set names. |
| `openssl.evp.kdf`, `openssl.evp.rand` | OpenSSL 3.5 fetch names including [KBKDF](https://docs.openssl.org/3.5/man7/EVP_KDF-KB/), [SSKDF](https://docs.openssl.org/3.5/man7/EVP_KDF-SS/), SCRYPT and three DRBG implementations. |
| `boringssl.symbol` | [BoringSSL aead.h, pinned commit](https://raw.githubusercontent.com/google/boringssl/f825229291043d674fffa6bad2086ebdc2a0b936/include/openssl/aead.h). Three AEAD declarations. |
| `liboqs.symbol` | liboqs 0.14.0 [KEM identifiers](https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.14.0/src/kem/kem.h) and [signature identifiers](https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.14.0/src/sig/sig.h). |
| `gmssl.symbol` | GmSSL 3.1.1 SM2, SM3, SM4 and [SM9](https://raw.githubusercontent.com/guanzhi/GmSSL/v3.1.1/include/gmssl/sm9.h) declarations. |
| `cng.algorithm` | Microsoft's [CNG Bcrypt.h constants](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers). The RSA label leaves the operation open. |
| `go.package`, `go.symbol` | Go 1.24.0 [crypto/mlkem](https://pkg.go.dev/crypto/mlkem@go1.24.0). Only a specific symbol selects a parameter set here. The versioned [gnark backends](https://pkg.go.dev/github.com/consensys/gnark@v0.13.0/backend/plonk) and [gnark-crypto KZG packages](https://pkg.go.dev/github.com/consensys/gnark-crypto@v0.18.0/ecc/bls12-381/kzg) remain separate libraries. |
| `bc.field` | [SECObjectIdentifiers](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/asn1/sec/SECObjectIdentifiers.html#secp256k1) also documents the secp256k1 OID. |
| `openbsd.crypt-pref` | [OpenBSD 7.7 crypt_newhash](https://man.openbsd.org/OpenBSD-7.7/crypt_newhash.3). The explicit bcrypt preference declares a logarithmic cost. |

Use `engineeringIdentifiers()` from the same module to enumerate inputs. These mappings were checked on 2026-12-21. Missing targets remain unresolved in earlier snapshots.
