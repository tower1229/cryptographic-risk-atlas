# SHAKE ratings in NIST IR 8547 Table 8

**Follow-up on 16 December 2026.** The [scope review](pm-data-review.md) supersedes the recommendation below for full-strength decisions. Exact-category coverage remains open.

**Recommendation.** Accept four conditional statements for editorial review. Keep both coverage gaps open pending a representation that preserves the published premise alongside existing strength intervals. No change to any decision is warranted by this review.

Reviewed on 2026-12-15 against commit `8c57c5333fb20a7162a9fcb97cc571020bbea307e2f8a20e76a766bb74e62450`, Schema 0.6.0, methodology 0.3.1, public data revision `sha256:73d938a5a6cf630221b7e6ec8b50742e5b01370a4c21a12dc2c3e2f9aeea3c8c`. The denominator is the 46 members of the [October 2026 Final catalogue](../../catalogs/nist-ir-8547.json), including 16 variants in Table 8.

## Source verification

I accessed both official PDFs directly on 2026-12-15. NIST, *Transition to Post-Quantum Cryptography Standards*, IR 8547, October 2026 Final, §4.1.3, [Table 8 header and footnote 3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=25) and [SHA-3 family continuation](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=26) (printed pp. 18–19) qualify both SHAKE rows with “assuming large enough output size”. The qualification applies to the whole row. Footnote 3 measures the work for a high probability of finding a first or second preimage. Its preimage column does not assert an exact first-preimage strength for every long output.

NIST, [FIPS 202, August 2015 Final, Appendix A.1, Table 4 and following discussion](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf#page=32), describes how classical strengths vary with output length. Its example shows that changing properties can change the strength even for one fixed output length. Those functions do not specify where the IR 8547 categories begin. An output measurement and the SHAKE name alone cannot establish the category premise.

## Candidate facts

Each candidate below uses the corresponding XOF directly, with `use = extendable-output-function`, `kind = resistance` and the existing [nist-ir8547-symmetric-strengths](../../data/reviewed/evidence/nist-ir8547-symmetric-strengths.yaml) passage. Retain the catalogue's exact qualitative `scope.conditions` entry on **each** fact. The output must be large enough for the stated Table 8 rating, and the table supplies no numerical length. The numbers below are ratings, never output lengths.

| Candidate fact ID | Property | Classical strength (bits) | NIST security category |
| --- | --- | ---: | ---: |
| `shake128-table8-collision-category` | collision-resistance | 128 | 2 |
| `shake128-table8-preimage-category` | preimage-resistance | 128 | 2 |
| `shake256-table8-collision-category` | collision-resistance | 256 | 5 |
| `shake256-table8-preimage-category` | preimage-resistance | 256 | 5 |

These are source-level statements. Do not infer a numeric condition, invent a scanner boolean, equate category with quantum bits, or transfer these ratings to an enclosing protocol. Preserve the four open questions on each of [SHAKE128](../../data/reviewed/entity/shake128.yaml) and [SHAKE256](../../data/reviewed/entity/shake256.yaml). The existing records already discuss the Table 8 qualifications in prose.

## Coexistence check

I ran two in-memory trials against the real entities, retaining all existing facts and decisions. To reproduce, start with `publicAuthorRecords(publicDataset(buildDataset()))`. Select the two SHAKE members of the IR catalogue's Table 8 group. Append their four fact rules to the respective entities with `fact` renamed to `id`, the owner added to `scope.entity`, and an explanatory statement. Run `assembleDataset`, then `publicDataset`, `assertPublicSnapshot` and `standardsCoverage` where assembly succeeds.

1. With both structured quantities exactly as catalogued, assembly rejects **eight** conflicts. For each property and variant, the short and intermediate output facts carry incompatible classical bounds. The [validator](../../scripts/validate-data.mjs) cannot prove a qualitative premise disjoint from these measured ranges. The [futureHash test](../../tests/query-contract/standards-coverage.test.mjs) replaces an entity and therefore does not exercise coexistence.
2. Keeping only `nist_security_category` in the new structured values passes assembly and public snapshot validation. Decisions, projections, bindings, parameters and criteria remain deeply equal. This is a possible partial representation for editorial consideration. The [coverage checker](../../scripts/stats/standards.mjs) correctly rejects it as a complete match because the expected classical quantity is absent. Coverage remains **14/16** in Table 8 and **44/46** overall.

For complete coverage, consider representing the two published quantities together as a conditional source rating distinct from an evaluated interval. Review the schema, coverage matching and display rules together before adopting that change. Do not suppress the overlap check, delete existing intervals or create an adjudication decision solely to increase coverage. A measured-output category decision would still require authoritative applicability evidence for that property and output.

Before promotion, test coexistence with all approved facts and verify that a short output, an omitted length and a length meeting the classical plateau never activate a new category decision. Inspect any caller that displays category values without the accompanying scope. This review checked source passages and structural feasibility only. It did not run consumer queries, approve a new snapshot or update the ledger.
