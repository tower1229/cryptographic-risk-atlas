# Read public.json offline

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Use Node.js 24 and a verified Schema 0.6.0 public snapshot. If you received a candidate bundle, verify the trusted manifest as described in the bundle's README and run from the `consumer/` directory. In the source repository, you can supply a local export of the same version. [Public data contract](../../docs/DATA_CONTRACT.md#schema-compatibility)

```sh
node --permission --allow-fs-read=. examples/public-reader/run.mjs public.json examples/public-reader/fixtures/rs256.input.json
node --permission --allow-fs-read=. examples/public-reader/run.mjs public.json examples/public-reader/fixtures/kem-conflict.input.json
```

| Constructed input | Expected result |
| --- | --- |
| [RS256 input](fixtures/rs256.input.json) · [output](fixtures/rs256.output.json) | A measured 2047-bit modulus matches a `weak` projection. The result includes the original decision, binding, criterion, and evidence, and gives the JOSE minimum modulus length separately. At 2048 bits, the threat premise still needs to be supplied. |
| [ML-KEM-768 input](fixtures/kem-conflict.input.json) · [output](fixtures/kem-conflict.output.json) | An observed `k=4 count` conflicts with the specified value of `3 count`. The result retains the member identity and evidence, reports `status: "conflict"`, and has no applicable decisions. |

The command takes the snapshot path and the request JSON path. You can also call `readPublic(snapshot, request)` directly. Supply an exact ID, name, or registered value in `value` and use `iana.jose.alg` for RS256 risk queries. Pass the use, security property, and verified premises in `observations`. For example, represent an exact numeric observation as `{"eq": 2047, "unit": "bits"}`. Submit a text premise verbatim only when you can verify it.

Find candidate and selected entities and their supporting evidence in `identity`. Specification values appear in `normative` and `origin.fixed`, and observed values remain in `input`. Each branch lists missing inputs in `missing` and conflicts in `conflicts`. The `applicableDecisions` array contains only decisions that apply to the request. See `categoryFacts` for ML-DSA-44 category applicability. Use `view: "policy"` for a separate institutional policy query. The command exits with status 1 for unreadable input and reports the outcome of valid queries in the JSON `status` field.

The example covers JOSE RS256, RSA signature policy, and member selection and narrowly scoped decisions for ML-KEM, ML-DSA, and SLH-DSA. It handles conjunctions of the numeric predicates `eq`, `lt`, `le`, `gt`, and `ge`, compares observations with fixed specifications, and locates supporting evidence. Set membership via `in`, scope subtraction via `except`, recomputation of criteria, reasoning over full source text, and general-purpose scanning are outside its scope. It reports the reason when it cannot evaluate a required condition. [Observation collection, integration example, and reference CLI](INTEGRATION.md)
