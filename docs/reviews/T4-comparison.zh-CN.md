# T4 逐例对照

同一公开包 SHA-256 `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`。
输入及手工预期见 [用例表](../../tests/query-contract/phase1/t4-cases.mjs)，其中 VAR 两个入口分别计行。
方括号内为实际可见分支的库内等级。conditional 时等级属于分支。其余差异见 [回执](T4.zh-CN.md)。

| 场景 | 人工预期（选中身份 · 结果） | 示例实际 | 参考查询实际 |
|---|---|---|---|
| `RSA-01` | jose-rs256 · conditional | jose-rs256 · conditional · [weak, quantum-vulnerable, quantum-vulnerable] | jose-rs256 · conditional · [weak, quantum-vulnerable, quantum-vulnerable] |
| `RSA-02` | jose-rs256 · matched · [weak] | jose-rs256 · matched · [weak] | jose-rs256 · matched · [weak] |
| `RSA-03` | jose-rs256 · conditional · [quantum-vulnerable] | jose-rs256 · conditional · [quantum-vulnerable] | jose-rs256 · conditional · [quantum-vulnerable] |
| `RSA-04` | jose-rs256 · matched · [quantum-vulnerable] | jose-rs256 · matched · [quantum-vulnerable] | jose-rs256 · matched · [quantum-vulnerable] |
| `RSA-05` | jose-rs256 · conditional · [quantum-vulnerable] | jose-rs256 · conditional · [quantum-vulnerable] | jose-rs256 · conditional · [quantum-vulnerable] |
| `RSA-06` | jose-rs256 · matched · [quantum-vulnerable] | jose-rs256 · matched · [quantum-vulnerable] | jose-rs256 · matched · [quantum-vulnerable] |
| `RSA-07` | jose-rs256 · excluded | jose-rs256 · excluded | jose-rs256 · no-decision |
| `RSA-08` | jose-rs256 · excluded | jose-rs256 · excluded | jose-rs256 · excluded |
| `RSA-09` | rsa-signature-fips186 · policy | rsa-signature-fips186 · policy · 4 项政策 | rsa-signature-fips186 · policy · 4 项政策 |
| `RSA-namespace` | ∅ · unresolved-identity | ∅ · unresolved-identity · unrecognized | ∅ · unresolved-identity · unrecognized |
| `PQC-01` | ml-kem-768 · matched · [quantum-safe] · k=consistent | ml-kem-768 · matched · [quantum-safe] · k=consistent | ml-kem-768 · matched · [quantum-safe] |
| `PQC-02` | ml-kem-768 · matched · [quantum-safe] · k=consistent | ml-kem-768 · matched · [quantum-safe] · k=consistent | ml-kem · no-decision |
| `PQC-03` | ml-kem · unresolved-identity | ml-kem · unresolved-identity | ml-kem · no-decision |
| `PQC-04` | ∅ · unresolved-identity | ∅ · unresolved-identity · unrecognized | ml-kem · invalid-parameter · unrecognized |
| `PQC-05` | ml-kem-768 · conflict | ml-kem-768 · conflict | ml-kem-768 · invalid-parameter |
| `PQC-06` | ∅ · unresolved-identity | ∅ · unresolved-identity · ambiguous | jose-ed25519, rfc8032-ed25519 · unresolved-identity · ambiguous |
| `PQC-illegal-family` | ml-kem · invalid-parameter | ml-kem · invalid-parameter | ml-kem · invalid-parameter |
| `COND-01` | ml-dsa-44 · conditional | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa-44 · conditional · [quantum-safe] |
| `COND-02` | ml-dsa-44 · conditional | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa-44 · conditional · [quantum-safe] |
| `COND-03` | ml-dsa-44 · excluded | ml-dsa-44 · excluded | ml-dsa-44 · excluded |
| `COND-04` | ml-kem-768 · conflict · k=conflict | ml-kem-768 · conflict · k=conflict | ml-kem-768 · matched · [quantum-safe] |
| `K-direct-omitted` | ml-kem-768 · matched · k=unmeasured | ml-kem-768 · matched · [quantum-safe] · k=unmeasured | ml-kem-768 · matched · [quantum-safe] |
| `K-direct-unit` | ml-kem-768 · invalid-input | ml-kem-768 · invalid-input | ml-kem-768 · matched · [quantum-safe] |
| `K-direct-format` | ml-kem-768 · invalid-input | ml-kem-768 · invalid-input | ml-kem-768 · matched · [quantum-safe] |
| `K-direct-obs-only` | ml-kem-768 · conditional · k=consistent | ml-kem-768 · conditional · [quantum-safe] · k=consistent | ml-kem-768 · conditional · [quantum-safe] |
| `K-family-conflict` | ml-kem-768 · conflict · k=conflict | ml-kem-768 · conflict · k=conflict | ml-kem · no-decision |
| `K-family-omitted` | ml-kem-768 · matched · k=unmeasured | ml-kem-768 · matched · [quantum-safe] · k=unmeasured | ml-kem · no-decision |
| `K-family-unit` | ml-kem-768 · invalid-input | ml-kem-768 · invalid-input | ml-kem · no-decision |
| `K-family-format` | ml-kem-768 · invalid-input | ml-kem-768 · invalid-input | ml-kem · no-decision |
| `K-family-obs-only` | ml-kem-768 · conditional · k=consistent | ml-kem-768 · conditional · [quantum-safe] · k=consistent | ml-kem · no-decision |
| `DSA44-structured-128` | ml-dsa-44 · matched · [quantum-safe] | ml-dsa-44 · matched · [quantum-safe] | ml-dsa-44 · matched · [quantum-safe] |
| `DSA44-structured-191` | ml-dsa-44 · matched · [quantum-safe] | ml-dsa-44 · matched · [quantum-safe] | ml-dsa-44 · matched · [quantum-safe] |
| `DSA44-structured-192` | ml-dsa-44 · matched · [quantum-safe] | ml-dsa-44 · matched · [quantum-safe] | ml-dsa-44 · matched · [quantum-safe] |
| `DSA44-missing-signature_interface` | ml-dsa-44 · conditional | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa-44 · conditional · [quantum-safe] |
| `DSA44-contrary-signature_interface` | ml-dsa-44 · excluded | ml-dsa-44 · excluded | ml-dsa-44 · excluded |
| `DSA44-missing-keygen_rbg_approved_and_compliant` | ml-dsa-44 · conditional | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa-44 · conditional · [quantum-safe] |
| `DSA44-contrary-keygen_rbg_approved_and_compliant` | ml-dsa-44 · excluded | ml-dsa-44 · excluded | ml-dsa-44 · excluded |
| `DSA44-application-prehashed` | ml-dsa-44 · excluded | ml-dsa-44 · excluded | ml-dsa-44 · excluded |
| `DSA44-bool-string` | ml-dsa-44 · invalid-input | ml-dsa-44 · invalid-input | ml-dsa-44 · excluded |
| `DSA44-interface-unknown` | ml-dsa-44 · invalid-input | ml-dsa-44 · invalid-input | ml-dsa-44 · excluded |
| `DSA44-strength-unit` | ml-dsa-44 · invalid-input | ml-dsa-44 · invalid-input | ml-dsa-44 · excluded |
| `VAR-ml-kem-512/direct` | ml-kem-512 · conditional · [quantum-safe] | ml-kem-512 · conditional · [quantum-safe] | ml-kem-512 · conditional · [quantum-safe] |
| `VAR-ml-kem-512/family` | ml-kem-512 · conditional · [quantum-safe] | ml-kem-512 · conditional · [quantum-safe] | ml-kem · no-decision |
| `VAR-ml-kem-768/direct` | ml-kem-768 · conditional · [quantum-safe] | ml-kem-768 · conditional · [quantum-safe] · k=unmeasured | ml-kem-768 · conditional · [quantum-safe] |
| `VAR-ml-kem-768/family` | ml-kem-768 · conditional · [quantum-safe] | ml-kem-768 · conditional · [quantum-safe] · k=unmeasured | ml-kem · no-decision |
| `VAR-ml-kem-1024/direct` | ml-kem-1024 · conditional · [quantum-safe] | ml-kem-1024 · conditional · [quantum-safe] | ml-kem-1024 · conditional · [quantum-safe] |
| `VAR-ml-kem-1024/family` | ml-kem-1024 · conditional · [quantum-safe] | ml-kem-1024 · conditional · [quantum-safe] | ml-kem · no-decision |
| `VAR-ml-dsa-44/direct` | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa-44 · conditional · [quantum-safe] |
| `VAR-ml-dsa-44/family` | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa-44 · conditional · [quantum-safe] | ml-dsa · no-decision |
| `VAR-ml-dsa-65/direct` | ml-dsa-65 · conditional · [quantum-safe] | ml-dsa-65 · conditional · [quantum-safe] | ml-dsa-65 · conditional · [quantum-safe] |
| `VAR-ml-dsa-65/family` | ml-dsa-65 · conditional · [quantum-safe] | ml-dsa-65 · conditional · [quantum-safe] | ml-dsa · no-decision |
| `VAR-ml-dsa-87/direct` | ml-dsa-87 · conditional · [quantum-safe] | ml-dsa-87 · conditional · [quantum-safe] | ml-dsa-87 · conditional · [quantum-safe] |
| `VAR-ml-dsa-87/family` | ml-dsa-87 · conditional · [quantum-safe] | ml-dsa-87 · conditional · [quantum-safe] | ml-dsa · no-decision |
| `VAR-slh-dsa-sha2-128s/direct` | slh-dsa-sha2-128s · conditional · [quantum-safe] | slh-dsa-sha2-128s · conditional · [quantum-safe] | slh-dsa-sha2-128s · conditional · [quantum-safe] |
| `VAR-slh-dsa-sha2-128s/family` | slh-dsa-sha2-128s · conditional · [quantum-safe] | slh-dsa-sha2-128s · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-sha2-128f/direct` | slh-dsa-sha2-128f · conditional · [quantum-safe] | slh-dsa-sha2-128f · conditional · [quantum-safe] | slh-dsa-sha2-128f · conditional · [quantum-safe] |
| `VAR-slh-dsa-sha2-128f/family` | slh-dsa-sha2-128f · conditional · [quantum-safe] | slh-dsa-sha2-128f · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-sha2-192s/direct` | slh-dsa-sha2-192s · conditional · [quantum-safe] | slh-dsa-sha2-192s · conditional · [quantum-safe] | slh-dsa-sha2-192s · conditional · [quantum-safe] |
| `VAR-slh-dsa-sha2-192s/family` | slh-dsa-sha2-192s · conditional · [quantum-safe] | slh-dsa-sha2-192s · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-sha2-192f/direct` | slh-dsa-sha2-192f · conditional · [quantum-safe] | slh-dsa-sha2-192f · conditional · [quantum-safe] | slh-dsa-sha2-192f · conditional · [quantum-safe] |
| `VAR-slh-dsa-sha2-192f/family` | slh-dsa-sha2-192f · conditional · [quantum-safe] | slh-dsa-sha2-192f · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-sha2-256s/direct` | slh-dsa-sha2-256s · conditional · [quantum-safe] | slh-dsa-sha2-256s · conditional · [quantum-safe] | slh-dsa-sha2-256s · conditional · [quantum-safe] |
| `VAR-slh-dsa-sha2-256s/family` | slh-dsa-sha2-256s · conditional · [quantum-safe] | slh-dsa-sha2-256s · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-sha2-256f/direct` | slh-dsa-sha2-256f · conditional · [quantum-safe] | slh-dsa-sha2-256f · conditional · [quantum-safe] | slh-dsa-sha2-256f · conditional · [quantum-safe] |
| `VAR-slh-dsa-sha2-256f/family` | slh-dsa-sha2-256f · conditional · [quantum-safe] | slh-dsa-sha2-256f · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-shake-128s/direct` | slh-dsa-shake-128s · conditional · [quantum-safe] | slh-dsa-shake-128s · conditional · [quantum-safe] | slh-dsa-shake-128s · conditional · [quantum-safe] |
| `VAR-slh-dsa-shake-128s/family` | slh-dsa-shake-128s · conditional · [quantum-safe] | slh-dsa-shake-128s · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-shake-128f/direct` | slh-dsa-shake-128f · conditional · [quantum-safe] | slh-dsa-shake-128f · conditional · [quantum-safe] | slh-dsa-shake-128f · conditional · [quantum-safe] |
| `VAR-slh-dsa-shake-128f/family` | slh-dsa-shake-128f · conditional · [quantum-safe] | slh-dsa-shake-128f · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-shake-192s/direct` | slh-dsa-shake-192s · conditional · [quantum-safe] | slh-dsa-shake-192s · conditional · [quantum-safe] | slh-dsa-shake-192s · conditional · [quantum-safe] |
| `VAR-slh-dsa-shake-192s/family` | slh-dsa-shake-192s · conditional · [quantum-safe] | slh-dsa-shake-192s · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-shake-192f/direct` | slh-dsa-shake-192f · conditional · [quantum-safe] | slh-dsa-shake-192f · conditional · [quantum-safe] | slh-dsa-shake-192f · conditional · [quantum-safe] |
| `VAR-slh-dsa-shake-192f/family` | slh-dsa-shake-192f · conditional · [quantum-safe] | slh-dsa-shake-192f · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-shake-256s/direct` | slh-dsa-shake-256s · conditional · [quantum-safe] | slh-dsa-shake-256s · conditional · [quantum-safe] | slh-dsa-shake-256s · conditional · [quantum-safe] |
| `VAR-slh-dsa-shake-256s/family` | slh-dsa-shake-256s · conditional · [quantum-safe] | slh-dsa-shake-256s · conditional · [quantum-safe] | slh-dsa · no-decision |
| `VAR-slh-dsa-shake-256f/direct` | slh-dsa-shake-256f · conditional · [quantum-safe] | slh-dsa-shake-256f · conditional · [quantum-safe] | slh-dsa-shake-256f · conditional · [quantum-safe] |
| `VAR-slh-dsa-shake-256f/family` | slh-dsa-shake-256f · conditional · [quantum-safe] | slh-dsa-shake-256f · conditional · [quantum-safe] | slh-dsa · no-decision |
