---
name: crypto-evidence-review
description: Use in PQC Risk DB to gather primary sources, verify cryptographic assets and engineering bindings, write or review risk decisions, model or migrate applicability conditions, and validate batches of research findings and query behavior.
---

# Cryptographic evidence and decision review

Identify the deliverable first: catalogue coverage, definitional facts, or risk decisions. Use the denominator and version specified by the task. Record the upstream catalogue version and the repository commit or export version. Count families, suites, identifiers, and scenarios separately. A single recorded member can count toward family coverage. Identify that member, the coverage of other variants, and the result of querying the bare family name.

From the project root, read the [source policy](../../../SOURCE_POLICY.md). For risk conclusions, check the [current methodology](../../../METHODOLOGY.md) and [machine-readable criteria](../../../methodology/criteria.json). Before writing or validating queries, read the [data contract](../../../docs/DATA_CONTRACT.md). Record what you checked at each level: the original source, the project decision, and the public query. When validating software behavior alone, use the supplied repository facts as the baseline and state that source passages were outside the review.

## Collect verifiable claims

1. Look up existing entities, aliases, evidence, and decisions. Identify the subject precisely enough to distinguish it, such as “CAST5 for decrypting legacy messages in OpenPGP.” Distinguish algorithm families, variants, protocol identifiers, compositions, configuration defaults, and actual negotiated values.
2. Write each candidate fact as a claim that can be evaluated on its own. Use official specifications and registries for definitions, parameters, and identifiers. Check versioned APIs or code symbols for implementations. Verify product use through specific calls, configurations, or release records. Use original research or applicable authoritative assessments for attacks and strength. Record the URL, publisher, version, locator, and what the passage directly supports. Record the source's status, such as final, draft, or withdrawn, and distinguish publication, successful access, and review dates.
3. State the limits of engineering evidence. A library API, an enabled build option, a product default, and an observed call each support a specific claim. When a document is unavailable or accessible only through secondary accounts, record which evidence is missing and retain the narrower fact already established.

## Move from facts to decisions

Read [Condition modeling and review](references/condition-modeling.md) before adding a decision, changing the scope of a fact or binding, decomposing a natural-language premise, or investigating an unexpected match. Determine which inputs callers can establish independently and which conclusions require reviewer judgment. Catalogue work and source location alone can skip this step.

For the same scenario, specify the subject, use, required security property, parameters and units, protocol role, threat, and necessary premises. Answer two questions separately. **Does the source passage establish the facts? Do those facts satisfy the current criteria?** Record each inferential step as a project inference with its basis. For conflicting sources, record the versions and scopes. Preserve the dispute if review cannot resolve it.

- For classical strength, preserve the distinction between upper bounds, lower bounds, exact values, and strict comparisons. For design flaws, check the attack model, feasibility, and affected security property against published research. For a claim of missing protection, first identify the protection required for the assessed use.
- For quantum risk, connect the attack capability to the security property it actually compromises. When citing a component's security category, a generic speedup, or a draft suite name, check support for the whole construction and the use under review. Reuse across components requires a binding that satisfies the applicable conditions.
- When only identity is established, record the facts with no decision. If a conditional decision already exists and scan inputs are missing, let the query return its conditions. Use `to-confirm` for a specific unresolved question after review and identify the evidence needed to resolve it. If the use itself does not apply, record why. Resolve each draft `insufficient_evidence` entry according to these distinctions.

## Review independently and validate findings

Reopen the original source and check the passage in the same edition. Record whether the source supports, partially supports, or fails to support the claim, and explain why. Decide separately whether to retain, narrow, or decline each candidate conclusion. Preserve the mapping from draft IDs to formal fact or decision IDs. Name the actual reviewer. Disclose a second pass by the same agent. For batches, you can independently write a few expected positive and negative cases before receiving the research and compare them afterward. Allow researchers to identify omissions in the reference answers. Obtain user authorization before delegating to external assistants.

Use the [handoff and calibration examples](references/calibration.md) to record differences that could change a conclusion. Look for the strongest counterevidence for the same subject, use, security property, and overlapping conditions. Check quantitative bounds, criterion precedence, and the decision's basis. When findings conflict, have the reviewer explain the scope, revise the decision, or leave the dispute open. A single criterion never changes a rating automatically. Source-collection tasks can end with delivery of the research findings.

For batch error-finding by Muse or another researcher, fill out the [blind review brief](references/blind-review.md) and provide the pinned version, samples, and query materials. Keep the [past blind review errors](references/calibration.md#past-blind-review-errors) with the acceptance reviewer and apart from the unseen examples used for scoring.

## Validate consumer results

For each deliverable claim about query behavior, write down the actual caller's input and expected result before running `lookup` for the same version. Use the comparisons below that apply to the claim. Preserve the version, input, and output fields needed to reproduce the finding. Report identity, decision applicability, and supporting evidence separately. Distinguish data errors, query implementation defects, and uses outside the current contract.

| What to check | How to check it |
|---|---|
| Parameters and identity | Test a fully specified positive case, a case that must be excluded, and cases omitting one input at a time. For thresholds, check equality and the nearest valid values on both sides. For a variant's fixed specification, also test a contradictory value in the same unit. Distinguish specification minima, measured values, and unrelated fields. Record whether a conflict was detected, ignored, or excluded. |
| Different input forms | With the same observations, query the concrete variant, the family name plus parameters, and an existing namespaced identifier. Check whether the public data locates the same subject and supporting evidence. Record unresolved relationships and ambiguity. Respect the binding's reuse scope. Test separately whether changing the use or protocol affects applicability. |
| Missing premises | Start with independently available observations and inspect each entry in `applicability_details.requirements`. Distinguish repeated numeric conditions, explanatory prose, and premises that still need evidence. Feeding all returned conditions back verbatim does not demonstrate that a scanner can match the decision automatically. |

## Verify changes

Follow the source policy for candidate submission, review, and promotion. Run `npm run validate` when data changes and `npm run check` after completing the batch. For releases that change sources, criteria, decisions, or bindings, follow `evidence_usage` and binding relationships to identify affected cases. Have a human decide individually whether to retain, revise, or withdraw each one. Check the actual baseline and proposed release snapshot using the [release comparison procedure](../../../docs/DATA_CONTRACT.md#release-comparison). Generate the change list with the [release review commands](../../../releases/README.md) and validate dispositions once receipts are available. Also run `npm run check:release` to verify migrations and rehearsals. List any scope left unverified because the actual baseline or receipts are missing.

Report the denominator, the scope checked, open items, and the corrections actually made for false positives and false negatives. Count structural validation, individual semantic reviews, and executed queries separately.
