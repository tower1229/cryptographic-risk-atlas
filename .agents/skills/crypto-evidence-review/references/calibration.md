# Handoff and calibration examples

Use an existing project JSON file, workbook, or review form for handoff. Keep both rows below for each dispute and identify the claim each source supports.

| Level | What the next reviewer needs |
|---|---|
| Evidence | Draft ID, subject, individual claim, source and version, reproducible locator, source meaning, degree of support, level of engineering evidence, and gaps |
| Decision | Use and security property, parameters and units, protocol and threat premises, criteria and inferences, positive case, counterexample, expected result with missing inputs, disposition and formal ID, reviewer, and date |

Use these cases to calibrate new researchers. When citing an example, verify the specification edition used in the current review and the current criteria. Each result applies to the scenario shown.

| Input | Review and expected finding |
|---|---|
| NTLM uses MD4 for the NT hash, and the candidate claims authentication is missing | Reopen Microsoft MS-NLMP §3.3.1–3.3.2 and retain the fact about the construction. Evaluate unsalted password guessing, reuse of stolen credentials, and signature collision resistance separately. The first two do not establish missing protocol authentication under R16-C. Assess the consequences of credentials already being stolen as a separate case. [Microsoft NTLMv2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3) |
| A paper describes a related-key attack on RC2, and the draft rates a default 128-bit key configuration as weak | Verify the experiment's master key, effective bits, units, and adversary capabilities one by one. Section 2.5 analyzes a 64-byte master key. The candidate specifies 128 bits. The passage is locatable but does not support that scenario. Record a citation-to-parameter mismatch and count it separately from errors in criterion interpretation. [Kelsey et al., §2.5](https://www.schneier.com/wp-content/uploads/2016/02/paper-relatedkey.pdf) |
| An HPKE AEAD identifier of 0xFFFF is observed | RFC 9180 §5.3 supports an export-only application. That interface has no message to encrypt. The scan record cannot establish that application data travels in plaintext. To assess confidentiality of exported keys, review the mode, KEM, input secrets, and threat separately. [RFC 9180 §5.3](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.3) |
| The RC2 input key is 7 bytes long, or the effective key size has been independently verified as 56 bits | Either fact independently gives a 56-bit exhaustive-search upper bound. Check the query for the relevant property. Verify the boundary at 111 effective bits, 112 effective bits, and unknown values. Test a short input key and a long input key with restricted effective bits to catch false negatives. Decode the ASN.1 parameter version using the applicable specification first. Distinguish a field missing from observations from a field validly omitted in an encoding with a defined default. [RFC 2268 §2](https://www.rfc-editor.org/rfc/rfc2268.html#section-2) · [RFC 8018 Appendix B.2.3](https://www.rfc-editor.org/rfc/rfc8018.html#appendix-B.2.3) |
| OpenSSL's MD2 or a TLS suite is found | Provider documentation can establish library support and build conditions. A protocol registry can establish identifier meaning. Claims about product enablement or connection negotiation require the corresponding product or runtime evidence. [OpenSSL 3.5 legacy provider](https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-legacy/) |
| The catalogue lists RIPEMD, and a product uses RIPEMD-160 | Record the catalogue entry and member separately and test both family and member queries. Attach the product evidence only to the identified member. Count one family in the denominator and state the actual member coverage. [CycloneDX catalogue](https://cyclonedx.org/registry/cryptography/) |
| A current RFC and an older draft or engineering extension are available | Check how the documents relate, their normative language, and the implementation version. If a catalogue template includes a TLS 1.3 HKDF label, confirm the protocol's key schedule before deciding whether the label can alias the older TLS PRF. [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1) |

Reuse the existing tools. For example, run these commands from the repository root.

```sh
npm run --silent lookup -- --view risk --use digital-signature --property signature-authenticity --modulus 1024 RS256 iana.jose.alg
npm run --silent lookup -- --view risk --use digital-signature --property signature-authenticity --modulus 2048 RS256 iana.jose.alg
npm run --silent lookup -- --view risk --use digital-signature --property signature-authenticity RS256 iana.jose.alg
```

Compare the three outputs. Record the short-modulus branch as matched, excluded, or pending more inputs, respectively, and check the threat premise for the quantum branch separately. During parallel data editing, replay the queries on a verified public export from the same batch by adding `--snapshot <same-batch-public.json>` before `--view`. Record `release.data_revision` and rerun the queries on the final version when the batch is complete. One link can support multiple claims. Count the claims or scenarios actually checked when reporting individual acceptance results.

## Past blind review errors

| Actual repository case | Check to repeat before accepting a finding |
|---|---|
| A retrieved strongSwan excerpt does not contain `prfsha384` | Return to the original PRF table and check the keyword, algorithm name, and number on the same row. The row exists. Record a truncated retrieval. Similarly, a search that finds no mention of MD5 establishes only the result of that search. To determine approval status, identify the applicable regime and an exhaustive list or explicit rule. [strongSwan PRF table](https://docs.strongswan.org/docs/latest/config/proposals.html#_pseudo_random_functions) |
| The P-192 source contains `{{comparison}}`, and the PBES1 scope gives only `scope.from` | Query `ecdh-p192` and `pbes1` against the pinned snapshot. Return the decision ID, reason, and scope from the public output and compare them with the authoring fields. The publisher expands the template and inherits scope from the cited fact. Report a consumer output defect only if the error or omission appears at the actual consumer interface. |
| An RC2 paper discusses long keys, and the database has two short-key decisions | Extract the parameters, units, and bounds from the two `scope.when` objects. Assess separately whether the paper overturns an existing decision and whether it adds facts outside the current scopes. Establish the feasibility of the theoretical chosen-plaintext model and the deployment conditions independently. [CRYPTREC assessment](https://www.cryptrec.go.jp/exreport/cryptrec-ex-1042-2001.pdf) |
| A single NIST edition gives two RSA modulus lengths | Reopen SP 800-131A Rev. 2 §3, printed page 10. The main text gives 1792 bits and footnote 39 gives 1732 bits. Return both locators and state that the repository uses the value from the main text. This gives maintainers the information needed to distinguish an inconsistency in the source from a transcription error. [Original publication](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf#page=16) |

After independent review, record whether each finding is a confirmed error in an existing claim, a new scenario needing evidence, an editorial improvement, a blocked check, or a finding refuted by counterevidence. For a defect claimed to affect scan results, retain the query input, relevant actual output fields, version, and difference from the expectation. Deduplicate by record ID, claim, and scenario when aggregating, and check batch subtotals against the overall total.

To measure the effect of a revised brief, have the same model review the same unseen sample under the old and revised briefs in two independent fresh sessions. Hide the answers and the other session's output. Include independently adjudicated errors and correct records in the sample, and separately verify any unexpected real errors the model finds. Report precision (substantiated error claims divided by adjudicated error claims) and recall (known errors found divided by known errors in the sample), plus the number of items that could not be checked and the reasons. For open-ended error-finding without independently established ground truth, report verified results only. Leave a metric blank when its denominator is zero.
