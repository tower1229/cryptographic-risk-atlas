# Integrate scanner observations with the public snapshot

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Use Node.js 24, `public.json`, and the adjacent `read-public.mjs` module. The reader supports Schema `0.6.0` and methodology `0.3.0`, `0.3.1` or `0.3.2`. Obtain the public bundle through a trusted channel and verify the snapshot against that bundle’s trusted manifest. The constructed inputs below run offline. [Fixed inputs and command-line examples](README.md)

## Choose an interface and interpret results

| | Bundled offline reader | Repository reference CLI |
|---|---|---|
| Input | Call `readPublic(snapshot, {value, namespace?, view?, observations?})` or pass a JSON request to `node examples/public-reader/run.mjs public.json request.json`. | Run `node scripts/lookup.mjs --snapshot public.json --view risk <value> [namespace]` in the source checkout with its dependencies installed. Pass use, security property, protocol, threat, modulus length, parameters, and verified text premises as options. Omit `--snapshot` to query the current source data. |
| Output | Read `identity`, `status`, and `applicableDecisions` separately. Use `branches[].missing` to identify observations to collect. A branch's `recordedStatus` is its rating in the database. | `status` reports the name lookup outcome, and `identification` may report `restricted`. Read `decision_coverage`, `decisions[].applicability`, `applicability_details.requirements`, and `excluded_decisions` to determine scope. |
| Coverage | Covers RS256 risk, FIPS RSA signature policy, and member lookup and narrowly scoped branches for ML-KEM, ML-DSA, and SLH-DSA. Handles a limited set of observation keys, numeric predicates, and specialization paths. It reports where evaluation stopped when it encounters a required predicate outside its scope, such as `in` or `except`. It follows available links to evidence. The publisher validates the full snapshot. | Queries the full database and reviewed projections. Supports parameter domains, conflicts with the selected member's `parameter_set`, scope exclusions, and definitions. Callers verify application-specific fields and the provenance of observations. The CLI fully validates snapshots supplied with `--snapshot`. |
| ML-KEM-768 | The family name and exact parameter set identify the member. The reader checks the unit and fixed specification for an observed `k`. Passing an encoded length directly returns `unsupported`. An adapter can check size facts separately. | The family name and exact parameter set identify the member through a public specialization. An observed `k=4 count` yields `parameter_checks[].result: conflict`, `decision_coverage: invalid-parameter`, and no decisions. Inspect `observation_checks` and `unchecked_parameters` to see which comparisons ran. |

Show a decision only for an asset that has supporting evidence and meets the decision's scope. For `conditional`, collect the missing observations. `excluded` means the branches do not apply, and `no-decision` leaves the asset without a decision. For `unresolved-identity`, `invalid-parameter`, `conflict`, `unsupported`, `unverified`, or `invalid-input`, preserve the original value and the reason evaluation stopped. For `to-confirm`, forward `question`, `resolution_needed`, and the supporting evidence. Each of these states leaves a positive security conclusion unsupported.

Keep the original asset ID, values, and provenance with the lookup result. For RSA, take the actual bit length of the integer `n` from the same key. The registered minimum is a specification value. Resolve conflicts between a JWS algorithm label and the key type in the adapter before querying. Follow the applicable branch to `criteria`, `basis`, and each fact's `sources`. For a projection, also retain `origin.decision`, `origin.path`, and the evidence for the binding. A policy query returns the institution's wording and scope. Maintainers determine applicability to a particular asset from its jurisdiction, operational stage, and time.

## Repository reference CLI

Run from the source repository root with Node.js 24 and the locked dependencies. The example invokes the reference CLI with an argument array, so numeric observations reach it as JSON in both macOS and Windows terminals. It prints one JSON response per query. The constructed positive case uses the full input from the pinned scenario. In an actual integration, assert only premises with independent support. Add `--snapshot public.json` to query a verified public snapshot of the same version.

```sh
node examples/reference-lookup.mjs ml-kem-768
```

All four queries use `key-establishment / shared-secret-confidentiality` and select ML-KEM-768 by its parameter set. The complete cases include the quantum adversary threat, the verified FIPS 203 operating premise with its Module-LWE assumption, and an exact RBG strength of 192 bits. The responses give these results in order.

| Input | Expected result |
|---|---|
| Complete case with `k=3 count` | `matched` |
| Use, property, and parameter set only | `conditional` |
| Complete case with `k=4 count` | `invalid-parameter` |
| Complete case with `asset_tag=demo` and no `k` | `matched` with `unchecked_parameters: ["asset_tag"]`. There is no observed `k` to compare. |

The CLI checks public domains, fixed specifications, and predicates for the current branches. Callers collect observations and validate their meaning. [Reference CLI inputs](../reference-lookup.mjs)

## Run the integration example

Run the bundled [integration example](integration-demo.mjs) from the consumer directory. In the source repository, you can pass a verified snapshot path as the last argument and grant read access to that path. The example uses a 1536-bit RS256 observation to show query results and provenance. It also checks ML-KEM-768 encoding sizes separately. The expected results include `weak`, four separate policy statements, size matches, missing sizes, and local size conflicts, plus a separate vector conflict.

```sh
node --permission --allow-fs-read=. examples/public-reader/integration-demo.mjs public.json
```

- **ML-KEM.** Use an exact value from the public domain for `parameter_set`. A bare family name leaves the member unspecified. Measure the raw public key or ciphertext bytes after removing text encoding and container overhead. For ML-KEM-768, the specified lengths are 1184 bytes for the key and 1088 for the ciphertext. Collect missing values and stop classification in the adapter if the lengths conflict. The specified `k=3 count` describes the vector structure. Report a `k` observation only after verifying the vector structure for that implementation. Even when lengths and vectors agree, the decision still requires the assessed threat, actual RBG strength, and evidence supporting the FIPS 203 operating requirements and research assumptions. Keep the returned compound premise open until verified.
- **ML-DSA-44.** The four cases in the example return `conditional`, `matched / quantum-safe` (category 1), `conditional`, and `excluded`, respectively. Trace the call chain to the actual signing event and original message to distinguish `pure-direct`, standard `prehash`, and `application-prehashed`. Join records using trusted, nonempty event, key, and module-mode identifiers. Check the sources for approval, seed, strength, and call-chain evidence. If the records cannot be joined, omit the affected keys and retain observations verified independently. Confirm the approved mode, applicable requirements, and fresh seed for generation of that same key, and establish `rbg_strength` separately. Omit values when evidence is missing. Use the boolean `false` when evidence establishes a contradiction within the same scope. The constructed `keyReview` in the example represents the result of those checks.
