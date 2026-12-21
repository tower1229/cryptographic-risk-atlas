# Banking payment profiles and engineering identifiers

**21 December 2026** · [Inventory](banking-inventory.md) · [Consumer contract](../BANKING-CATALOG.md) · [Release receipt](../../releases/banking-payment-profiles.review.json)

Codex performed a second pass at the owner's request. The same agent prepared the changes and rechecked source passages, the data model and public queries. This records delegated review. Independent human certification and verification of a bank's production settings remain outside its scope.

## Inputs and disposition

The baseline is the approved [banking core release](../../releases/banking-core-identifiers.review.json) at `2a9f5bf`. Its public SHA-256 is `52dfde4c07a8c09e5327ee6904b9c7d476a94887c3045a13d5725639cd09da36`. The proposed public SHA-256 is `36fb4a210275c9c2c1d47081350b6455f31204d93b6df73d610399455b02aff2`. The [approval history](../../releases/approvals.json) pins the comparison.

The difference comprises 39 entities, 43 evidence records, 56 facts, 14 specific questions, two formal bindings and two projected results. The earlier 278 decisions, 239 bindings and 48 projections remain unchanged. No criterion changed. The 156 additions required no retrospective change to an earlier decision. The website also has curated navigation links that do not act as formal bindings.

## Payment cases

The payment group contains 17 database entries, two navigation entries and 31 links. Its 16 displayed cases include 14 direct questions, one projected question and one result reused under explicit conditions. Four entries have definitions only. A guide lists evidence to gather for each database entry. None of the guides asserts that a customer has supplied that evidence.

| Area | Passage checked and disposition | Boundary for a caller |
|---|---|---|
| TR-31 and X9.143 | [Exporting keys](https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-export.html) distinguishes B and D key block versions. [X9.143-2022](https://webstore.ansi.org/standards/ascx9/ansix91432022) identifies the exchange standard. | Verify the actual block version, wrapping key and optional headers at the recipient. Do not infer the payload algorithm or conformance from the block label. |
| TR-34 | [SigningKeyCertificate](https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_GetParametersForExport.html) and the [export workflow](https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-export.html) distinguish sender signing and recipient encryption. | Reuse the existing RSA signature assessment only for the stated export, KDH signing role, observed 2048-bit modulus and matching scope. KRD transport remains a separate question. Leave the exchange without an overall result. |
| DUKPT | [Initial key export](https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-export.html) excludes the transaction counter for the AES device identifier. [DukptAttributes](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_DukptAttributes.html) lists working key choices. | The AES-256 base and AES-128 working key pair is one selected case. Keep the initial key and transaction key operations distinct. |
| ISO 9564 | [Part 1](https://www.iso.org/standard/68669.html) and the [PCI supplement](https://listings.pcisecuritystandards.org/documents/Implementing_ISO_Format_4_PIN_Blocks_Information_Supplement.pdf) support the ATM format 4 example. [TranslationIsoFormats](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_TranslationIsoFormats.html) lists formats 0, 1, 3 and 4. | The family binding is limited to Part 1 and this interchange. Check direction and PAN rules. Keep format 2 in the offline IC card context, outside the online selectors. |
| ARQC and ARPC | [Issuer example](https://docs.aws.amazon.com/payment-cryptography/latest/userguide/use-cases-issuers.generalfunctions.arqc.html), [verification](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_VerifyAuthRequestCryptogram.html), [method 1](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_CryptogramVerificationArpcMethod1.html) and [method 2](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_CryptogramVerificationArpcMethod2.html). | Limit the example to EMV Option A, EmvCommon and its stated key. Distinguish a response code from a card status update. Require successful request verification for the response case. Payment authorization is a separate business decision. |
| ISO 9797-1 | [Public abstract](https://www.iso.org/standard/50375.html) and [MacAttributes](https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_MacAttributes.html) establish the part and two named selectors. | Preserve all three as identity records. Require the actual algorithm, cipher, padding, tag length and use before a further decision. |

Public ISO and ANSI pages support identity and published scope. The review did not inspect paid full texts or establish normative compliance. Product-specific behavior uses the named public interface. The evidence records carry the locators and review dates.

## Research and software

- [PLONK](https://pkg.go.dev/github.com/consensys/gnark@v0.13.0/backend/plonk) and [Groth16](https://pkg.go.dev/github.com/consensys/gnark@v0.13.0/backend/groth16) use versioned package examples. The [BN254](https://pkg.go.dev/github.com/consensys/gnark-crypto@v0.18.0/ecc/bn254/kzg) and [BLS12-381](https://pkg.go.dev/github.com/consensys/gnark-crypto@v0.18.0/ecc/bls12-381/kzg) KZG packages provide a neutral description and two distinct curve choices. Preserve these as examples.
- [Poseidon](https://www.usenix.org/conference/usenixsecurity21/presentation/grassi) is a hash. Keep it separate from curves, commitments and proof systems. The [ETSI technical report](https://www.etsi.org/deliver/etsi_tr/119400_119499/119476/01.01.01_60/tr_119476v010101p.pdf) provides context for proof systems. A research entry does not represent bank adoption.
- The [adapter crosswalk](../../examples/identifiers/README.md) separates symbols, packages, protocol selectors and declared parameters. A declared parameter never supplies a measured input. For unversioned references, display the review date explicitly. The filtered website keeps all relationships and citations inside its selected scope.

## Reproduction

1. Follow the [release comparison](../../releases/README.md) with the two input digests above. The receipt concerns the public data. The banking file has its own digest.
2. Run `node --test tests/query-contract/banking*.test.mjs tests/query-contract/external-identifiers.test.mjs` and `npm run check:all` on Node 24. The [payment cases](../../tests/query-contract/banking-payments.test.mjs) cover missing and conflicting parameters and the offline selector boundary. The [release rehearsal](../../tests/query-contract/evidence-rehearsal.test.mjs) traces a signature evidence change to the KDH case and excludes KRD transport.
3. Rebuild the [banking export](../BANKING-CATALOG.md#rebuilding) and regenerate the [inventory](banking-inventory.md). Check complete spellings and qualified identifiers separately. Compare the generated bytes with the published catalogue before switching a client to the new release.
