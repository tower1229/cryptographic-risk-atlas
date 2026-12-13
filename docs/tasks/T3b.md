# T3b · 修订 HMAC-MD5 适用条件

**已验收，2026-12-13。** 对应[首期计划](../PHASE_1.zh-CN.md) A2、A3。关闭 `MAC-01`、`MAC-03` 两个消费偏差。下一批为 [T3c 签名条件试点](T3c.md)。

## 负责人签收

接收提交 `4dc0d5a14f97e0fb260d50444c5cb637a0873ede97a5283efcf978b376d18a1f` 和[执行回执](../reviews/T3b.zh-CN.md)，已快进合入本地 master。

- 负责人会话于 2026-12-13 独立重开 [RFC 6151 §§2、2.3](https://www.rfc-editor.org/rfc/rfc6151.html#section-2.3) 和 [IETF 状态页](https://datatracker.ietf.org/doc/rfc6151/)。采用四处条件修订，保留原有解释及两个待确认问题。此次复核只确认适用边界，未评估现时实际部署或新增强度证据。实体原批次审核元数据沿用，当前局部复核见本记录和执行回执。
- 在两版快照上交叉测试 6 种用途输入、6 种属性输入和 3 种原句输入，共 216 次。独立输入、回填旧句、提供无关句的结果均符合预期，问题、补证要求、依据与引用未变。另在有效内存副本给不可伪造性分支恢复原句，T3b 检查准确报出 MAC-03 的三个字段差异。
- A8、T1、T3a、T3b 的原始摘要与回执一致。三套预期分别零意外差异，T3b 两入口一致，错用 T3a 预期非零退出并报出两例六项变化。实际两版回执校验通过，4 项发布变化与[附件](../../releases/0.6.0/hmac-md5-dispositions.json)一致，236 条旧直接裁决及 41 条旧投影均有处置。
- 含 A8 的 `npm run check` 97/97 通过。迁移审核 9 条旧参数规则、93 个裁决分支通过，发布演练 10 次、25 项校验和一致。Git 差异检查通过，临时目录已清理。41 项场景仍有 PQC-02、COND-04 两个偏差，18 项族名加参数的查询限制仍在，留给 T4。

## 起点和依据

- 在现有检出目录和 `codex/phase1-t3b-hmac` 分支执行，核对派单提交、`git status -sb`、续作祖先及已有差异，保护他人改动。复用 Node.js 24 和本机依赖。改动前先重放 `npm run --silent check:phase1 -- --expect t3a`。基线为 [T3a-R1 已验提交](T3a-R1.md) `d1bf78817330cb0285a48756024b071ea789c5b339530aa2d90b90da621ffc61`，公开导出 1,819,114 字节，SHA-256 为 `bba1c5c53c8b8eabfdeac9320fe7089a0a1ed8a93f5103c51f269338c19d7a11`，数据版本为 `sha256:ee23c27558c1e58e49c7ba385843b14b7967893ddc71413aea8f17f313662c42`。
- 阅读 [T2 裁定](T2.md)、[T2 回执 M1 和 MAC 部分](../reviews/T2.zh-CN.md)、[条件研究](../CONDITION_DESIGN.zh-CN.md)、[数据契约](../DATA_CONTRACT.md)、[来源政策](../../SOURCE_POLICY.md)和[方法学](../../METHODOLOGY.md)。使用 [crypto-evidence-review](../../.agents/skills/crypto-evidence-review/SKILL.md) 及[条件建模指引](../../.agents/skills/crypto-evidence-review/references/condition-modeling.md)。在修改前写明独立输入、预期与反例。
- 重开 [RFC 6151 §§2、2.3](https://www.rfc-editor.org/rfc/rfc6151.html#section-2.3)，核对[现有证据](../../data/reviewed/evidence/rfc6151-md5-security-considerations.yaml)。记录实际访问日期、发布状态、定位、支持程度、复核者和推论边界。分别说明 MD5 签名碰撞、HMAC 的 MAC 用途、PRF/KDF 与新协议设计建议。不能以未展示实际漏洞推导肯定强度。若原文无法取得或出现实质冲突，记录阻塞及已完成部分。

## 允许的变更

1. 正式数据只改 [hmac-md5](../../data/reviewed/entity/hmac-md5.yaml)。核查 `hmac-md5-rfc6151-mac-assessment`、其两条直接裁决和引用同一说明句的 MAC 备注，共四处。注意 YAML 锚点和别名。逐处证明身份、用途和属性已限定相应范围，移除重复或说明性的适用条件。保留解释、证据链、审核记录、原有 ID、依据、问题和解决条件。检查公开视图中的事实、备注及裁决，避免留下同一句隐性门槛。
2. 不改其他实体、共享证据、PRF/KDF 前提、机构立场、组件非复用关系、判据、Schema、查询或导出语义。不得把 MD5 签名用途的结论投影到 MAC。若发现必须扩大改动的证据，列具体依据交负责人裁定。
3. 允许添加或调整必要的验收脚本、自动测试、候选预期与复验文档。沿用现有测试入口，避免复制判定逻辑。保留 T1、T3a 的历史预期和负例，禁止重写历史回执或弱化迁移审核。不做 ML-DSA、ML-KEM 和后续批次。

## 验收矩阵

对上版和候选使用相同输入。先独立查询，再单列受控旧句回放。核对 `identification`、`decision_coverage`、逐条 `applicability`、缺项、排除、状态、问题和引用。

| 输入 | 候选预期 |
|---|---|
| `HMAC-MD5`，`use=message-authentication-code`，分别指定 `message-authentication` 和 `mac-unforgeability` | MAC-01/03 各只命中对应的一条问题，另一条排除。适用性 `matched`，状态 `to-confirm`，保留 `question`、`resolution_needed`、依据和 RFC 定位。MAC-02/04 旧句回放与独立输入结论一致。 |
| 仅用途、仅各自属性、两者均缺 | 分别保留两个、一个、两个条件分支，只请求缺失的维度，不再请求解释原句。不能默认替调用方选属性。 |
| MAC-05、错误用途或属性、PRF 和 KDF | MAC 问题不适用。旧句不能让错误用途命中。对照 T2 两个 PRF/KDF 用例，确认其独立事实和原有限制不变。 |
| `policy` 与 `full`，MD5 签名对照 | 保留新协议设计立场及出处。政策不充当风险结论，MD5 自身查询结果不变，组件关系仍为 `reuse: false`。 |

将自动回归纳入 `npm test`。检查 [A6 和 A7](../../tests/query-contract/observation-query.test.mjs) 对 `scope.conditions` 的旧假设。用冻结的旧输入验证回放，避免直接从被测输出取条件。保留嵌套排除测试。至少用一个有效内存反例证明恢复解释门槛或放宽用途会被候选检查拒绝。

## 交回要求

- 显式增加 `--expect t3b`，复用 T3a 的逐字段核对机制。T1、T3a、T3b 各自在对应公开快照上零意外差异，错用 T3a 预期检查 T3b 须失败并列出新增差异。41 个场景仅剩 `PQC-02`、`COND-04` 两个目标偏差。56 项身份、18 个成员定位、98 族覆盖和 DSA 回归保持不变。HMAC 仍属待确认。
- 复用 [T3a 重建与发布流程](../reviews/T3a.zh-CN.md#复现与交接边界)。给出从干净检出重建旧版的命令，避免复制整库。对 T3a、T3b 两份完整公开快照校验后实际对比，核对 `evidence_usage`、变化清单、旧范围保留及新增独立命中的原因。用 [review-release.mjs](../../scripts/review-release.mjs) 验证实际回执，并交付可复现的紧凑处置材料。不得用预设演练代替。
- 运行三套预期重放、候选两入口比对、含原始 0.5.0 A8 的 `npm run check`、`npm run check:release`、实际回执校验、`git diff --check` 和 `git diff --cached --check`。新增 `docs/reviews/T3b.zh-CN.md` 记录命令、版本、摘要、逐项结果、例外及未核范围。说明临时文件用途，进程退出后清理自建可再生副本，勿提交大快照。
- 仅提交本批成果到本地分支。勿合并、推送、发布或自行签收。交回分支、提交哈希、工作区状态、回执及需要负责人解决的具体问题。
