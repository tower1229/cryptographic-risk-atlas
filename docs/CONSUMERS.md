# Integrating PQC Risk DB

PQC Risk DB powers [Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/). The repository is now [cryptographic-risk-atlas](https://github.com/tower1229/cryptographic-risk-atlas). Update saved Pages links and JSON download URLs to use the new site path. Distribution filenames and the CBOM namespace retain the identifier `pqc-risk-db`.

Choose a [verified snapshot](../releases/README.md) and keep its version manifest with your results. Review [data and software licensing](../LICENSE_POLICY.md) before redistribution.

| Task | Entry point | What the result establishes |
| --- | --- | --- |
| Inspect an algorithm and its sources | [Static catalogue](SITE.md) | Reviewed claims and their conditions, without evaluating a deployment |
| Read raw records in another language | [Python trace](../examples/python/README.md) | Exact registered identifiers, decisions, bindings and source locators |
| Evaluate observations | [Batch and Node.js interface](../examples/batch/README.md) | Reference results for individual inputs, with per-branch applicability |
| Implement an independent reader | [Small offline reader](../examples/public-reader/INTEGRATION.md) | A documented subset of the full query behavior |
| Map an external spelling | [Identifier sample](../examples/identifiers/README.md) | Native or adapter identity, declaration provenance and unresolved inputs |
| Import a cryptography inventory | [CBOM example](../examples/cyclonedx/README.md) · [field check](reviews/cbom-field-check.md) | What specific inventories establish about algorithms or their components |

## Acceptance checks for a scanner

1. Keep the original identifier, namespace, asset reference and evidence of the observation. Distinguish measurements from name declarations.
2. Resolve identity first. Preserve ambiguous, restricted and unsupported results. When only a primitive or curve is known, keep the scope on that component.
3. Pass independently established use, property, threat and parameters to the reference engine. Check conflicts and unchecked inputs. Display a decision as applicable only when its own branch matches. Retain its evidence and any projection path.
4. Recheck the same inputs against both snapshots when upgrading. The distribution's changes.json lists reviewed record transitions. Site, adapter and query-code updates can change what a consumer sees even if public.json is unchanged. Test those integrations on every package update.
5. Track exact identities, partial matches, conflicts, missing conditions, unsupported assets and applicable decisions separately. Keep the denominator and producer version with each report. [Standard coverage](COVERAGE.md) and input success answer different questions.

## Delivery choices

The static catalogue, JSON download, streaming batch interface and Python example work without an application server. The inspected CBOMs show a need for better mapping of producer-specific spellings and more complete observations. A network service would receive the same incomplete inputs. No measured workload in this evaluation requires remote execution.

Reconsider a hosted HTTP API when an independent integration cannot distribute a local snapshot or needs a centrally managed endpoint. First document its version-pinning, inventory privacy, throughput, availability and support requirements. Keep offline access available. No hosted API or public npm registry package is assumed by these examples.
