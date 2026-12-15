# Batch lookup

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Use Node.js 24 and the verified public.json from the same distribution. From the package root or the source checkout with a local export, run

```sh
node scripts/batch.mjs public.json examples/batch/requests.jsonl
```

A .json file holds an array of objects. Other files and stdin (use `-`) hold one JSON object per line. JSONL streams in order with backpressure. Each output line has a zero-based index, an optional caller-supplied string id, and either the reference lookup result or a row error. Exit codes are 0 for completed queries, 2 for rejected rows, and 1 for a fatal error such as an unapproved snapshot or unreadable file. Discard partial output on a fatal error.

Use `value` and optional `namespace`, `view` (risk by default, full or policy), and `observations` with use, property, protocol, threat, conditions and when. Only supply independently established observations. [Sample rows](requests.jsonl) · [Result contract](../../docs/DATA_CONTRACT.md#exports-and-lookup)

An identity match only identifies candidates. Inspect each entity's decision_coverage, parameter_checks and decisions[].applicability. Preserve conditional, excluded, unchecked and unresolved cases. This interface uses the reference query engine. The smaller [reader example](../public-reader/README.md) has a different output contract.

For a Node.js consumer, load the verified bytes once and reuse the query function.

```js
import { readFileSync } from 'node:fs';
import { openSnapshot, queryBatch } from './scripts/batch.mjs';
const query = openSnapshot(readFileSync('public.json'));
for (const row of queryBatch(query, [{ value: 'RS256', namespace: 'iana.jose.alg' }])) {
  console.log(row);
}
```
