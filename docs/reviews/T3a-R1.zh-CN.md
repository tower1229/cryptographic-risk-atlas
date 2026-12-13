# T3a-R1 · 补齐旧参数范围审核

2026-12-13（Asia/Shanghai） · 执行回执 · 待负责人独立复验

起点为 `codex/phase1-t3a-dsa` 上的 `1383e3695147b05d3e4f12a2ca7783c3a30fa9f2846f231d146e18d9bbc70c6a`，工作区干净，T3a 候选提交 `8867ddbd22c000fe9034fec42d2bad3702932206adf6bf3da7be62b9ab9b6ae0` 是其祖先。复用 Node.js 24.22.3、npm 11.19.1 和现有依赖。 [任务单](../tasks/T3a-R1.md)

## 审核修订

旧代码用 `covers(original, current)` 检查是否存在承接该规则的较小参数选择器。这个检查能约束直接映射，却无法证明旧选择器的全部范围有去向。现在保留直接映射的原检查，再用 `coveredBy(currentScopes, original)` 核对全部旧范围。每个片段保留 `except`，只在与旧参数范围相交的部分贡献覆盖。缺少明确处置且旧范围未覆盖时，审核报告按旧规则 ID 记录错误。整段处置缺失时可以同时定位多条规则。

覆盖片段来自同一迁移后实体的直接映射，以及旧裁决明示引用该参数规则所关联的旧主张、且由台账列出的现行裁决目标。后者可补上同一旧裁决拆分后单独承接的配置范围。仅凭参数相同的另一实体无法补齐。显式处置仍要求保留片段对应直接映射、保留与撤回互斥、两者完整覆盖旧域，且撤回不得与同一旧规则映射到的现行范围重叠。此检查针对旧参数值域，旧裁决的用途、定性前提、依据和覆盖仍由原有独立审核校验。 [迁移审核](../../scripts/audit-migration.mjs) · [现行台账](../../releases/migration-0.5.0.json)

## 9 条旧参数规则

| 旧规则 ID | 当前覆盖与处置 |
|---|---|
| `dsa-short-l-below-2048` | 旧 `L<2048`。保留 `dsa-short-sig-range-strength` 所列九点且 N=160，范围余部由签入台账显式撤回。 |
| `dsa-short-n-below-224` | 旧 `N<224`。同一九点配对只承接其中一部分，余部由该规则自己的条目撤回。 |
| `dsa-verify-legacy-historic-pairs` | `dsa-short-sig-verify-legacy-range` 覆盖相同九点与 N=160，历史政策前提继续由事实及政策记录承载。 |
| `sp80056a-fa-1024-160` | `ffc-dh-short-sp80056a-fa` 与 `ffc-dh-short-r16-a-legacy-fa` 承接精确 1024/160。 |
| `noncompliant-ffc-dh-short-p` | modulus 片段为 `L<2048` 且排除 1024/160。同实体的已映射 FA 裁决恰好承接排除的配对，两片段并集覆盖旧范围。 |
| `noncompliant-ffc-dh-short-q` | subgroup 片段覆盖 `N<224` 中 `L≥2048` 的部分。其余由 modulus 片段与旧范围的交集及 FA 配对承接。 |
| `rsa-ke-below-2048` | `rsa-sub2048-key-establishment-strength` 承接 `observed_modulus_length<2048 bits`。 |
| `rsa-sig-below-2048` | `rsa-short-sig-range-strength` 及其裁决承接相同的 `observed_modulus_length<2048 bits`。 |
| `rsa-sig-verify-legacy-historic-lengths` | `rsa-short-sig-verify-legacy-range` 保留 1024、1280、1536、1792 四个值。 |

在 `c16ee07` 的 FFC DH 记录中，旧 `ffc-dh-short-r16-a` 同时引用 `ffc-dh-short-noncompliant-range` 与 `ffc-dh-short-sp80056a-fa`。现行台账将该裁决映射至 `ffc-dh-short-r16-a-modulus`、`-subgroup` 和 `-legacy-fa` 三片。移走台账中的 `-legacy-fa` 目标后，即使已发布的 `ffc-dh-1024-160` 独立实体仍存在，两个旧阈值的参数审计也会报出缺口。这保留了分开的事实和裁决语义。 [FFC DH 正式实体](../../data/reviewed/entity/ffc-dh-mqv-sp80056a.yaml) · [独立配置](../../data/reviewed/entity/ffc-dh-1024-160.yaml)

## 内存负例及正对照

使用同一份经校验的候选公开快照、同一份 `c16ee07` 历史输入和台账的独立内存副本。改动前在派单提交直接复现前三个缺失样本。随后对七个样本调用派单提交的审核实现和修订后的实现，记录以下实际结果。自动测试复用既有 P1 的候选导出和历史数据读取。 [针对性回归](../../tests/query-contract/p1.test.mjs)

| 样本 | 修订前 | 修订后 |
|---|---|---|
| 签入台账 | 9 条规则，零错误 | 9 条规则，零错误，两条 DSA 处置均保留 |
| 删 L 处置 | 零错误，L 行没有范围处置 | 拒绝，定位 `dsa-short-l-below-2048` |
| 删 N 处置 | 零错误，N 行没有范围处置 | 拒绝，定位 `dsa-short-n-below-224` |
| 删整个 `predicate_corrections` | 零错误，两行均没有范围处置 | 拒绝，同时定位 L、N 两条旧规则 |
| 从 L 撤回范围再扣除 513/160 | 拒绝，`invalid predicate partition for dsa-short-l-below-2048` | 同样拒绝并定位相同规则 |
| 移除 L 撤回的排除项，使其与保留片段重叠 | 拒绝，`invalid predicate partition for dsa-short-l-below-2048` | 同样拒绝并定位相同规则 |
| 去掉旧 FFC DH 裁决台账中的 FA 目标 | 旧裁决审核报告 `ffc-dh-short-r16-a` 范围缺口 | 同时报告该裁决及 `noncompliant-ffc-dh-short-p`、`noncompliant-ffc-dh-short-q` 两条参数规则缺口 |

三个 DSA 缺失样本中，旧裁决的 93 个分支仍全部完整。新增诊断来自参数审计。发布检查收到该错误会非零退出。已有分区错误依然抛出带旧规则 ID 的错误。

## 复验

按照 T3a 回执的 PowerShell 命令重建 T1、T3a 和 A8，临时目录改用 `dist/t3a-r1-local`。派单起点与补正后的候选导出逐字节相同，为 1,819,114 字节。A8 从 `527e93a` 仅提取原导出所需的四个目录，复用已有依赖。 [快照重建命令](T3a.zh-CN.md#复现与交接边界)

| 快照 | 原始文件 SHA-256 |
|---|---|
| T1 | `5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e` |
| T3a 补正前后 | `bba1c5c53c8b8eabfdeac9320fe7089a0a1ed8a93f5103c51f269338c19d7a11` |
| A8 原版 | `c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e` |

候选公开快照通过 `assertPublicSnapshot`，`release.data_revision` 仍为 `sha256:ee23c27558c1e58e49c7ba385843b14b7967893ddc71413aea8f17f313662c42`。

```powershell
node --test --test-name-pattern T3a-R1 tests/query-contract/p1.test.mjs
npm run --silent check:phase1 -- --snapshot dist/t3a-r1-local/t1.json
npm run --silent check:phase1 -- --expect t3a --snapshot dist/t3a-r1-local/after.json
npm run --silent check:phase1 -- --expect t3a
$env:PQC_OBSERVATION_BEFORE = (Resolve-Path dist/t3a-r1-local/a8.json).Path
$env:PQC_OBSERVATION_AFTER = (Resolve-Path dist/t3a-r1-local/after.json).Path
npm run check
Remove-Item Env:PQC_OBSERVATION_BEFORE,Env:PQC_OBSERVATION_AFTER
npm run check:release -- dist/t3a-r1-local/release
git diff --check
git diff --cached --check
```

| 检查 | 实际结果 |
|---|---|
| T3a-R1 针对性回归 | 4/4 通过，覆盖签入台账和表中的全部变体。 |
| `npm run check`，含 A8 两个快照 | 数据校验通过，566 个记录、838 条事实、236 条裁决。93/93 测试通过，零失败、零跳过。A8 两项均执行，仓库相对链接检查通过。 |
| `npm run check:release` | 9 条参数规则、88 个历史实体、367 条历史事实、83 条历史裁决和 93 个裁决分支通过，审核零错误。10 次发布演练完成，25 项文件校验和匹配，演练的正式公开导出字节与受测候选一致。 |
| T1 和 T3a 预期 | T1 的 41 个场景零差异，原 13 项缺口可见。T3a 的两种入口报告逐字节一致，31 项预期差异逐项匹配，零意外差异。56 个身份、18 个变体、98 族覆盖结果与 T3a 一致。 |
| Git 差异检查 | 工作区和暂存区差异检查通过。本批范围限定于审计器、针对性测试和本回执。 |

旧范围的故障复现可使用任务单中的脚本。临时目录存放两个候选导出、T1、A8、历史记录的内存输入缓存、日志及发布演练。在相关执行进程退出、摘要和审计结果核对后清理。 [复现脚本](../tasks/T3a-R1.md#唯一阻塞项)

本批未发现需要变更历史台账的证据。范围证明继续使用当前审核的作用域模型，数值、单位与排除项均按其集合语义处理。顶层用途、属性和定性前提属于独立的裁决审核。本次交付等待负责人复验。
