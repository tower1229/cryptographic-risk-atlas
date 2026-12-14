# Condition modeling and review

Check the occurrence under review against the [current contract](../../../../docs/DATA_CONTRACT.md). The same sentence can serve different purposes in a fact, a direct decision, or a protocol binding. First record the subject, use, security property, threat, source locator, and inputs a caller can actually provide. Before migration, write a counterexample and expected result that would expose an incorrect rewrite.

## Who can answer the question?

Hold the known facts constant and try to construct two valid scenarios in which the claim is true in one and false in the other. Can this change the branch's applicability? Check each part of a compound sentence.

| Finding | Action |
|---|---|
| Already implied by identity, parameters, or a verified binding | Identify the fact or constraint that implies it. Remove the redundant requirement only after confirming that every relevant path still enforces it. |
| Explains a source, inference, or applicability boundary | Keep it in the relevant fact, reason, or note. First use an out-of-scope sample to show that the change does not broaden the match. |
| Has an independent observation, analysis assumption, or verifiable external claim | Use existing dimensions such as use, protocol, security property, or threat first. Put remaining decidable quantities, enumerations, and boolean claims in `when`. Identify who can provide the input and how to obtain it. |
| Combines multiple requirements | Separate numeric strength and compliance, configuration and actual negotiation, and components and the whole construction. Preserve conjunctions, alternative paths, temporal order, and the meaning of `except`. Keep any remaining constraint when equivalence cannot be established. |
| Still depends on qualitative judgment | Retain necessary `conditions` and supporting evidence. If a decision lacks supporting literature, follow the [methodology](../../../../METHODOLOGY.md#3-final-statuses). Callers cannot be asked to confirm a research conclusion. |

## Choose parameters

Look for established concepts in `scope.when`, `values`, and `relation.fixed` in comparable records. Compare the subject, operational stage, measurement definition, type, and unit. In particular, distinguish a specification minimum from an observed value and an effective length from an encoded length. When the same name has different units, keep the source unit and give the conversion or report that the values cannot be compared.

Document scenario-specific parameters on their owning record. Give the meaning, domain or unit, source, behavior when absent, and a counterexample. Propose a shared parameter only when independent scenarios need the same semantics and sharing would reduce repeated interpretation or conversions. A matching name alone is insufficient to merge parameters. Avoid adding a boolean key for every prose condition. Distinguish proposed keys and dictionaries from current public fields.

## Verify the rewrite

Run the query comparisons in the main skill. Start with independent observations, then add supported premises separately. Record explicit contradictions, missing information, and invalid input separately. An absent value must not default to `false`. Strength alone cannot establish that a device or randomness source is compliant.

1. Check facts. Verify the applicability of `definitions` and the scopes of related facts. Keeping only the number in `values` may leave the definition query insufficiently constrained.
2. Check direct decisions. Compare `applicability`, outstanding conditions, exclusions, rating, and supporting evidence. Preserve the question and resolution requirements when `to-confirm` applies.
3. Check related paths. Follow `bindings` and `projections` to verify fixed values, provenance, protocol constraints, and additional inherited premises. Replay the old input against the new snapshot, then test the new representation. Investigate each unexpected match or disappearance before accepting the rewrite.

For example, an interval can inadvertently admit values between discrete steps. The historical DSA trial checked definitions, direct decisions, and SSH projections with an in-range value outside the allowed set, a missing subgroup order bit length, and an incorrect bit length. The HMAC-MD5 trial illustrates a different constraint: removing explanatory prose must leave the unresolved research question intact. To revisit these trials, run `git show 725d644:docs/CONDITION_DESIGN.zh-CN.md`. The candidate keys and results apply only to that pinned trial.

For each change, report its location, evidence, original claim, where the claim is represented now, affected paths, before and after inputs, and differences in outputs. Distinguish an equivalent representation, a correction to a prior scope error, and a change that still needs evidence. If evidence cannot support the new scope, retain the original constraint and return it for review.
