# Trace a registered identifier in Python

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

Use Python 3.10 or newer with the standard library. From a verified distribution, replace DIGEST with the trusted public.sha256 field from version.json.

```sh
python3 examples/python/trace.py public.json DIGEST iana.jose.alg RS256
```

This example checks the file digest, resolves an exact registered value and follows direct and projected records to their original decisions, bindings, facts and source locators. RS256 returns three projected branches. An ambiguous or unrecognized identifier stops before the evidence trace.

The script leaves applicability unevaluated. Recorded statuses belong to conditional scopes. To evaluate observations, use the [reference batch interface](../batch/README.md). The [data contract](../../docs/DATA_CONTRACT.md) explains the difference between record identity and applicability.
