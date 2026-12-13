# Query and release tests

Run `npm test` from the repository root with Node.js 24 and full Git history. Tests cover source and saved-snapshot lookup, publication and approval checks, and the independent reader. Historical releases and the historical engine are reconstructed from pinned commits. [Migration and rehearsal checks](../../releases/README.md#migration-and-rehearsal-checks)

运行 `npm run --silent check:scenarios` 核对当前源码，`check:phase1` 为兼容入口。指定公开快照时追加 `-- --snapshot public.json`。历史预期可用 `--expect` 指定 `t1`、`t3a`、`t3b` 或 `t3c`。样本包括 CycloneDX 的 98 个族、56 个身份、18 个标准参数集和 41 个消费场景。另有 77 行独立读包器与参考 CLI 对照，保留人工预期、独立输出和参考查询的已审差异。 [测试夹具](fixtures/)
