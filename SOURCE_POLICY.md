# Source and review policy

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

The [data contract](docs/DATA_CONTRACT.md) defines facts, evidence links and scoped decisions.

## Select a source for each claim

| Claim | Preferred source | Scope to verify |
| --- | --- | --- |
| Definition, parameter, encoding, or construction | Governing specification, official erratum, or clearly marked draft | Version, fixed vs. variable parameters, prerequisites |
| Protocol identifier, code point, or OID | Official registry and defining specification | Namespace, exact registered value, object type, bound parameters |
| Attack, security strength, or cryptographic property | Authoritative standards assessment or original cryptanalysis research | Security property, attacker model, decisive conditions, exact strength vs. inequality, limits |
| Institutional stance, deprecation, or migration guidance | Original publication from the issuing institution | Jurisdiction, target object, scoped use, original wording (including any stated timeline text) |

Blogs, search summaries, secondary databases, and AI outputs may help discover primary sources, but published claims require direct, applicable primary evidence. Preserve source maturity, original terminology, and normative distinctions (`MUST`, `MAY`, `Deprecated`, `Disallowed`, `Legacy use`, `draft`, `final`). Retain exact official titles, brief source-language quotations, and exact protocol values where needed for traceability; label any separate English translation explicitly.

For a new or revised risk grade, cite an authoritative source that states the security conclusion for the
same mechanism, property and threat model. A second source can establish that the observed configuration
uses that exact mechanism. Apply the project criterion to the published conclusion or work factor.
If the grade would require a new security argument, retain the documented facts and record the specific
unresolved question as `to-confirm`. A component rating, output length or deprecation notice alone
does not establish a protocol-level security conclusion.

## Record precise evidence

Split independently correctable facts into separate groups. Keep each fact focused on what the source establishes, the conditions that matter and the supported bound with its unit. Use a decision to record the applicable criterion, complete basis and reason. See the [data contract](docs/DATA_CONTRACT.md#reviewed-yaml).

For a premise that changes applicability, record how a caller could verify it independently and which operation, event or key the observation belongs to. Distinguish configuration from actual use, a value from its source or compliance evidence, and a measured property from an analyst's threat assumption. Check that the source and typed condition describe the same scope. [Modeling applicability](docs/DATA_CONTRACT.md#modeling-applicability)

Reuse an evidence ID when publisher, document version, and supporting passage match. Update the evidence record if its existing `locator` or reviewed scope does not cover a new claim. Cite distinct provisions, registry rows with distinct dates, or document versions separately whenever the distinction could affect future re-review.

### Locator conventions

Keep `evidence.locator` as a single reproducible string. Put **version-stable native anchors first**, and place optional page numbers in parentheses as supplemental navigation:

- **Standards and papers:** Section number, table, row, or figure first, with optional page numbers in parentheses—for example, `§3 Table 2 (pp. 9–10)` or `§4.5, Table 2 (p. 11)`.
- **RFCs:** Section or appendix identifier—for example, `§3` or `Appendix A.1`.
- **IANA JOSE registry XML rows:** Start with the relative XML path from the root registry using local names in the IANA XML namespace, for example `registry[@id="web-signature-encryption-algorithms"]/record[value="ES384"]`. When one evidence record covers multiple rows sharing identical date attributes, combine their exact values with `or` in the predicate, followed by concise human-readable context.
- **Other primary sources:** Use the most durable structural anchor available (clause, table row, registry key, or source path and symbol).

Record `publisher`, `title`, `url`, `document_id`, `document_version`, `locator`, and `license_note` on every evidence record. Include a short `excerpt`, `archive_url`, or `content_sha256` where helpful to identify what was verified. Extensive reproduction of third-party material requires permission.

### Scope terminology

Reuse established use and property names where their meaning matches. Encode measurable prerequisites in `scope.when` with their units. Use `threat` for the relevant adversary premise and keep cited qualitative conditions in `scope.conditions`. Record explanatory context and applicability limits with the facts or notes.

## Preserve date precision

Date fields are kept strictly to source traceability and review provenance:

- `source_published_at` and `source_updated_at` (on `evidence`) record the source's own publication and revision dates for the cited scope, preserving year, quarter, month, or day precision (`YYYY`, `YYYY-Qn`, `YYYY-MM`, or `YYYY-MM-DD`). For registry rows, use the row's own registration and revision dates when published; omit unavailable dates rather than inventing precision. HTTP metadata and download timestamps do not establish when cited text was revised.
- `accessed_at` (on `evidence`) records the UTC timestamp when the cited material was successfully accessed.
- `reviewed_at` (on evidence or a reviewed entity batch) records when that scope was actually reviewed. A translation or editorial touch without source re-review keeps the existing `reviewed_at`.

Claim edit history is tracked in Git rather than a separate claim-change timestamp. Institutional policy timelines (such as deprecation or disallowance years) are preserved verbatim in `institutional_stances[].original_status` and in cited evidence—never invent month/day bounds to populate structured policy date fields. Keep missing parameters, inequalities, uncertainty, and assumptions explicit.

## Independent specialist review

Distinguish a source check, a maintainer's decision on a proposed change and a specialist's independent assessment. Record only completed work under the actual reviewer's identity. For each specialist assessment, record the reviewer’s expertise, date, snapshot digest, assessment ID, conditions, source locator, disposition and rationale. The source checkout contains the pending queue in `docs/reviews/pm-data-review.md`.

## Submit and review changes

1. Search existing stable IDs first. Place new unreviewed records under [data/candidates](data/candidates/) and edit existing candidates in place. For existing reviewed records, propose a patch on a focused branch and list the affected entities, facts, decisions, bindings, use and property names, and evidence IDs requiring review.
2. Provide a handoff summarizing changed IDs, direct source URLs and locators, effective scopes, revised decisions and binding paths, and unresolved questions. Record the actual collection and review work; keep public PR text focused on verifiable evidence and scope.
3. Reviewers reopen the primary material independently. Verify object identity, document version, wording, fixed and scoped parameters, strength bounds and units, normative status, evidence dates, linkage, and licensing. Check each decision's effective scope, criterion and basis, including any binding used for a projection. Use the [query contract](docs/DATA_CONTRACT.md#exports-and-lookup) to distinguish missing observations from unresolved evidence. Record the actual reviewer, date, reviewed scope, disposition, and any corrections in the review record. Prefer independent review and explicitly disclose a same-person or same-agent second pass and its limits.
4. Promote a new record from `data/candidates/` to `data/reviewed/` in one atomic change only after the record, its facts, decisions, use and property names, and dependent evidence pass review. Preserve an established identity even when there is no decision. For a reviewed open question, apply the [methodology's criteria for `to-confirm`](METHODOLOGY.md#3-final-statuses). Never place synthetic fixtures or placeholder URLs in `data/`.

When a primary source changes, inspect the new version, including errata, amendments and successors. Use `evidence_usage` to find affected facts, decisions and projections. Compare both complete exports and reconcile the scope, evidence and reason of each changed case. See the [release comparison procedure](docs/DATA_CONTRACT.md#release-comparison).
