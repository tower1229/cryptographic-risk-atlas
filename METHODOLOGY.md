# Classification methodology

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Version 0.3.2 · 2026-12-16

The [data contract](docs/DATA_CONTRACT.md) defines the encoding of facts and decisions. The [machine criteria](methodology/criteria.json) encode the versioned predicates.

## 1. Assessment scope and layers

Assess a defined object for one use and security property within the parameters, protocol, threat and other conditions supported by the cited sources. Facts express what sources establish. A project decision cites the precise facts supporting its case and explains which criterion wins. Institutional stances retain the original policy scope and wording. Evidence for a component or a different use can be read separately. Only reviewed bindings with matching use and property can project a result.

### 1.1 Assessing a composite

An overall decision describes one guarantee of the named composite. The same object can have different answers for transaction authorization, consensus, confidentiality and recovery after compromise. A summary may group identical labels for display, but must retain each case and its prerequisites. Never select a verdict by voting, by counting affected components or by taking the worst component label.

1. **Define the guarantee.** Name the protected operation, property, adversary, version and stage. State what would constitute failure. For example, a forged authorization and a confirmed transfer are different outcomes.
2. **Identify the actual construction.** Trace the protocol rules from inputs to the check or secret that protects the guarantee. Distinguish a required operation, an alternative path, a threshold share, an independent secret and an optional capability. Separate a standardized option from its selection in a particular session. Record the evidence for each decisive step.
3. **Test sufficiency.** Ask whether the property still holds after the alleged failure, with all other defenses functioning as specified. Check counterexamples such as a disabled key, a different negotiated suite, an unexposed public key or an uncompromised independent input. Apply the relevant row below to each step of a nested construction.
4. **Apply sections 2 and 3 to this case.** Follow the [source policy](SOURCE_POLICY.md#select-a-source-for-each-claim). Cite a published conclusion or work factor for the composite, or for the same mechanism, property and threat together with protocol rules establishing its exact role. If the grade requires a new security argument, keep the facts and document the unresolved question and evidence needed under section 3. Record the decisive facts, limitations and counterevidence. Match independently observable inputs using the [data contract](docs/DATA_CONTRACT.md#modeling-applicability).
5. **Verify the boundary.** Test a positive observation, a missing prerequisite, a conflicting observation and a different property. At a numeric boundary, test equality and its neighbors. Revisit dependent cases when a component, binding, protocol version or authorization policy changes.

| Construction | Required reasoning |
| --- | --- |
| Alternative paths | One enabled path that independently satisfies the entire check suffices to defeat that guarantee. In [BIP 341](https://bips.dev/341/#script-validation-rules), the key path can authorize a spend without the script path. |
| Joint checks and thresholds | Establish all required approvals or sufficient distinct eligible weight in the same state. Consider independent bypass paths separately. An individual validator signature cannot establish failure of consensus. [XRPL multi-signing](https://xrpl.org/docs/concepts/accounts/multi-signing) |
| Layered or selected mechanisms | Show that the attacker can bypass the protected step despite the other layers. For PBES2, direct search of a selected short cipher key can bypass password derivation when candidate plaintext is recognizable. This does not cover other cipher choices. [RFC 8018 §6.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-6.2) |
| Hybrid secret derivation | Check independence, randomness, encoding, transcript binding, combiner and attack model. A surviving secret can preserve confidentiality. A relative security claim or a component category alone does not establish the quantitative floor of the complete exchange. Evaluate authentication separately. [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html) · [RFC 10042 §5](https://www.rfc-editor.org/rfc/rfc10042.html#section-5) |
| Stateful protocols | Identify the compromise interval, recorded material, fresh inputs, mixing step and erasure assumptions. Separate initial authentication, past secrecy and subsequent recovery. [Signal Double Ratchet §8](https://signal.org/docs/specifications/doubleratchet/#security-considerations) |

Use a direct decision on the composite for a newly established consequence. Keep descriptive component links non-transferring. A separately reviewed binding may project a decision only within its matching use, property and constraints. Positive assurance must cover the complete evaluated construction and all relevant alternatives within scope. When the evidence leaves a specific question unresolved, record what would resolve it. Missing observations alone do not create a new `to-confirm` decision.

Revision 0.3.2 clarifies online verification and the symmetric security floor. It leaves the six machine predicates and their precedence unchanged. The methodology version changes in the release header while the criteria digest stays the same. Reassess the effective scope and basis of changed records separately.

## 2. Classification rules

### Weak today (`weak`)

R16 defines three criteria for a classical `weak` assessment. Any one criterion supports a scoped `weak` decision when backed by reviewed facts covering the use, security property, applicable parameters or attack conditions, and primary evidence.

| Rule | Criterion | Required evidence |
| --- | --- | --- |
| `R16-A` | Classical security strength strictly below 112 bits for the evaluated use | Cite an applicable standard's table or row, or original cryptanalysis connecting the strength to the relevant parameters and property. Exactly 112 bits is outside `R16-A`. A threshold comparison alone does not establish practical compromise of a specific deployment. [NIST SP 800-57 Part 1 Rev. 5 §5.6.1, Tables 2 and 3](https://doi.org/10.6028/NIST.SP.800-57pt1r5) |
| `R16-B` | A design flaw with a publicly demonstrated practical attack | Cite the original research and define the broken property, construction, attack model, and prerequisites. Results specific to an implementation or deployment establish only that scope. |
| `R16-C` | The scheme lacks the encryption or authentication protection being evaluated | Cite the specification defining the construction and identify the missing protection (such as peer authentication in anonymous key exchange or bulk encryption in null cipher suites). The missing protection must be relevant to the evaluated use. |

A single online comparison can have a known success probability even when the attacker cannot repeat it. Record that probability in the scoped `limit` fact. Do not enter its negative base-two logarithm as `classical_strength` for R16-A. Require evidence of work for the evaluated attack model, including the feasibility of the assumed queries in that model. A published operation count for a theoretical high-query model remains specific to that model. See [SP 800-38B Appendix A](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf#page=16).

Deprecation notices, migration deadlines, and legacy labels alone do not qualify for `weak`. For example, SHA-1's signature collision assessment stays scoped to collision resistance and does not transfer to HMAC uses. Implementation, deployment, and institutional policy belong in their own scopes.

### Quantum-vulnerable (`quantum-vulnerable`)

`quantum-vulnerable` covers two distinct rules. Both use the `quantum-vulnerable` label, and scoped decisions expose `criteria` so consumers can separate an effective quantum break (`M-QV-001`) from a below-baseline post-quantum security margin (`M-QV-002`):

| Rule | Criterion | Required evidence |
| --- | --- | --- |
| `M-QV-001` | Known effective quantum attack on the evaluated security property (e.g., Shor's algorithm against RSA, ECC, or finite-field discrete logarithms) | Cite a reviewed authoritative assessment or original quantum cryptanalysis defining the attack model, parameters, property, and conditions. A CRQC assumption describes a modeled adversary and does not establish that such a machine exists today. |
| `M-QV-002` | Authoritative rating explicitly below the NIST PQC Category 1 minimum post-quantum baseline (e.g., NIST IR 8547 rating SHA-224 / SHA3-224 collision resistance as `< Category 1`) | Cite the authoritative assessment establishing the below-Category-1 rating for the specific security property and use, and record the objective strength in a fact with a typed `nist_security_category` bound. |

**NIST PQC Category 1 baseline anchor:** `M-QV-002` is anchored strictly to the NIST PQC Category 1 minimum floor. A stricter institutional baseline (for example, CNSA 2.0 requiring Category 5 / AES-256) does not reclassify a Category 1 algorithm (such as AES-128) from `quantum-safe` to `quantum-vulnerable`; stricter agency baselines are preserved separately in `institutional_stances` and evaluated by consumers against the source-backed category facts. A generic search speedup or unratified margin commentary without an authoritative below-Category-1 rating does not qualify for `M-QV-001` or `M-QV-002`.

### Quantum-safe (`quantum-safe`)

| Rule | Criterion | Required evidence |
| --- | --- | --- |
| `M-QS-001` | Reviewed authoritative evidence supports resistance to known quantum attacks at or above the NIST PQC Category 1 floor under the stated parameters, use, and operating assumptions | Cite the governing standard or authoritative evaluation, preserve the attack model and decisive operating prerequisites (such as RBG strength or state persistence), and record objective strength in typed fact values when stated. |

[IR 8547 §4.1.3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) supports a Category 1 lower bound for an approved symmetric primitive with at least 128 classical bits in the evaluated property. Preserve the underlying assessment, scope and operating assumptions. Mark a cross-standard derivation as a project inference. Where Table 8 leaves the output size unspecified, the classical plateau alone cannot establish the exact higher category. A range containing weaker outputs needs a separate review before any subdivision.

A post-quantum name, standardization listing, quantum-resistant component in a composite, or mere absence of a published attack is insufficient on its own to assign `M-QS-001`.

## 3. Final statuses

A covered case has one status. Apply the Weak today tests first. If none applies, test for quantum vulnerability, then test for positive evidence of quantum safety. Use `to-confirm` only for a reviewed question whose evidence cannot settle the case. Specify the question, supporting sources and what would resolve it. A missing observation leaves a conditional case available for the reader. Some objects and uses have no decision.

Reviewers decide what the evidence can support and which prerequisites delimit that conclusion. Callers supply independently established observations or declared analysis premises. A query evaluates those inputs against the reviewed scope. A matched prerequisite cannot settle an open research question.

## 4. Evidence and changes

Preserve separate facts about strength, attack prerequisites and resistance. Keep the exact type of estimate or bound. A changed criterion or source can invalidate a verdict even if a summary label is unchanged. Preserve conflicting sources and require a maintainer's stated decision. Partition overlapping final decisions by the supported use, property and premises. Scope distinctions conveyed only by prose require reviewer judgment.

Follow the [release comparison procedure](docs/DATA_CONTRACT.md#release-comparison) when a criterion, source or binding changes.
