# Query and release tests

Run `npm test` from the repository root with Node.js 24 and full Git history. Tests cover source and saved-snapshot lookup, publication and approval checks, and the independent reader. Historical releases and the historical engine are reconstructed from pinned commits. [Migration and rehearsal checks](../../releases/README.md#migration-and-rehearsal-checks)

运行 `npm run --silent check:phase1` 核对当前源码。指定公开快照时追加 `-- --snapshot public.json`；历史预期用 `--expect t1|t3a|t3b|t3c` 选择一项。样本包括 CycloneDX 的 98 个族、56 个身份、18 个标准参数集和 41 个消费场景。另有 77 行独立读包器与参考 CLI 对照，保留人工预期、独立输出和参考查询的已审差异。样本与历史预期在 [测试夹具](phase1/)。
