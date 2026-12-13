# T3b · 修订 HMAC-MD5 适用条件

2026-12-13（Asia/Shanghai） · 执行回执 · 交项目负责人独立验收

## 修改前的独立输入与预期

起点为 `codex/phase1-t3b-hmac` 的 `6b846782af3a936d9002e6f9eaedfb0462ded9c8de6e8429a5a32fae43b96f19`，工作区干净。已验 T3a-R1 提交是其祖先，派单提交只增改阶段计划和任务文档。复用 Node.js 24.22.3、npm 11.19.1 和现有依赖。改动前保存并校验 T3a 原始公开导出，`--expect t3a` 重放零意外差异。

调用方从机制名称或已核实的构造获得 HMAC-MD5 身份，从配置或调用路径获得 `message-authentication-code` 用途，按所问问题分别提供 `message-authentication` 或 `mac-unforgeability` 属性。以下两版共用输入先独立查询，再用 T1 冻结原句受控回放。

| 输入 | 修改前的预期 | 候选预期 |
|---|---|---|
| 完整 MAC 用途和各自属性 | 独立输入条件分支还要求原句，回放命中 | 只命中对应的 `to-confirm`，排除另一条，保留问题、补证要求、依据和 RFC 定位 |
| 只给用途、只给各自属性、只给身份 | 依次有两条、一条、两条可能分支，额外要求原句 | 分支数相同，每条只请求缺失维度，属性不默认 |
| MAC-05、错误用途配正确属性、正确 MAC 用途配错误属性 | 两条 MAC 分支均排除 | 独立输入及旧句回放均排除 |
| PRF 或 KDF，属性为 `pseudorandomness` | 两条 MAC 分支均排除，PRF/KDF 的 RFC 事实保留自己的条件 | 同旧版，单独确认该前提始终只作用于相关事实和说明 |
| `policy`、`full`，MD5 签名对照 | 有独立 IETF 立场和出处，MD5 查询有自己的结果 | 保持该立场和 MD5 查询，组件关系继续 `reuse: false` |

若在有效候选中恢复原句，完整 MAC 输入应重新落到条件分支并使候选检查失败。保留用途但提交错误属性，以及提交旧句但用途为数字签名，均是预期排除的反例。 [T3b 任务单](../tasks/T3b.md) · [T2 M1 及 MAC 复核](T2.zh-CN.md)

## 原文复核

2026-12-13（Asia/Shanghai）由 Codex 打开 RFC 正文和 IETF Datatracker，随后由同一执行者把四个命题与现有证据 YAML、事实、裁决和备注逐处交叉核对。RFC 6151 是 IETF 于 2011-03 发布的 Informational RFC，更新 RFC 1321 与 RFC 2104 的安全考虑。现有证据的定位已覆盖任务所需的 §2（p. 2）与 §2.3（pp. 3–4）。原文与 T2 裁定相符。 [正式正文](https://www.rfc-editor.org/rfc/rfc6151.html) · [IETF 发布状态](https://datatracker.ietf.org/doc/rfc6151/) · [库内证据](../../data/reviewed/evidence/rfc6151-md5-security-considerations.yaml)

| 命题 | 支持程度与项目推论 |
|---|---|
| 依赖碰撞抗性的 MD5 数字签名 | §2 直接支持在依赖碰撞抗性的使用中淘汰 MD5，数字签名是列举的场景。将该结果用于裁决 HMAC-MD5 的消息认证或 MAC 不可伪造性缺少相同构造和属性的依据。 |
| HMAC-MD5 用作 MAC | §2.3 直接支持该 RFC 对所回顾攻击的有限评估。相关密钥下的 NMAC-MD5 结果缺乏向 HMAC-MD5 的适用性，所引 HMAC-MD5 区分结果也没有给出明确的伪造路径。原文对实际 MAC 漏洞的判断带有限定，无法据此推导今天的经典或量子强度、实际伪造风险或普遍安全保证。两个 `to-confirm` 继续等待适用的评估。 |
| PRF/KDF | §2.3 直接支持对 PRF/KDF 实际影响仍未明了的描述。区分 HMAC 的底层哈希实例和针对随机函数进行区分是两个不同问题，MAC 段的判断不足以解决 PRF 或 KDF 的伪随机性。 |
| 新协议设计 | §§2、2.3 直接支持 IETF 建议新设计避免 HMAC-MD5，也保留了既有协议迁移紧迫性的限定。该政策措辞本身无法支持实际 MAC 攻破或强度判级。 |

## 正式修订

正式数据只在 `hmac-md5.yaml` 删去四处重复适用条件。原句的 MAC 语境已由 `entity: hmac-md5` 和 `use: message-authentication-code` 明确给出。其 MD5 签名证据边界由事实陈述、实体备注和不可伪造性说明继续解释。调用方需要提供所问属性，证据能否解决该问题仍由研究复核。 [正式实体](../../data/reviewed/entity/hmac-md5.yaml) · [条件建模指引](../../.agents/skills/crypto-evidence-review/references/condition-modeling.md)

| 原句出现位置 | 保留的范围与说明 |
|---|---|
| 事实 `hmac-md5-rfc6151-mac-assessment` | 用途为 MAC，属性为消息认证和不可伪造性。§§2、2.3 的事实陈述和 RFC 证据引用继续提供签名证据边界及 MAC 评估。 |
| 裁决 `hmac-md5-confirm-message-authentication-code-message-authentication` | 单一属性 `message-authentication`。移除承载原句的 `&a1`。 |
| 裁决 `hmac-md5-confirm-message-authentication-code-mac-unforgeability` | 单一属性 `mac-unforgeability`。移除 `*a1`。 |
| 复用条件的 MAC 备注 | 用途为 MAC，覆盖上述两个属性。移除 `*a1`，保留事实引用与密钥长度、标签截断和经典及量子评估的补证说明。 |

保留 `&a2` 和相关引用、实体原审核元数据、两条裁决的 ID、状态、依据、理由、`question` 和 `resolution_needed`。现有 PRF/KDF 的事实及条件、新协议设计事实和机构政策均通过前后核对。MD5 组件路径继续为 `reuse: false`，HMAC-MD5 的公开风险投影为 0。

## 完整公开快照与实际影响

| 快照 | 字节数 | `release.data_revision` | 原始字节 SHA-256 |
|---|---:|---|---|
| T1 | 1,820,034 | `sha256:13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa` | `5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e` |
| T3a | 1,819,114 | `sha256:ee23c27558c1e58e49c7ba385843b14b7967893ddc71413aea8f17f313662c42` | `bba1c5c53c8b8eabfdeac9320fe7089a0a1ed8a93f5103c51f269338c19d7a11` |
| T3b | 1,818,310 | `sha256:6ebece1ab33432366eb43b2793c38ee4a19c541b8720bac9215dc98bceb985ee` | `f93038bc6864f7680b1d8ba5549bb96f6b860a414b3cef92e1141108d5f1f6c1` |

三版 Schema 均为 0.6.0，方法学均为 0.3.0，判据摘要均为 `sha256:a70614c1a1369938b6356a16317e167e8dbbdefa4937b4fbca629a594bbdfe27`。T3a 从已验提交重建后与改动前原始导出逐字节一致。A8 的原始 0.5.0 公开导出由 `527e93a` 的必要子目录重建，1,091,381 字节，SHA-256 为 `c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e`。 [T3a-R1 起点与验收](../tasks/T3a-R1.md)

两份完整快照均通过 `assertPublicSnapshot`。比较器列出 4 项实际变动，分别是实体备注及其事实出处视图、MAC 事实的范围、两条直接裁决的范围及其事实出处视图。全快照再逐字段核对，唯一的其他变化是数据摘要。216 个实体、838 条事实和 236 条直接裁决的总数无增减。350 条证据、6 条判据、144 条判据检查、83 条绑定、41 条投影及 199 条参数记录逐项一致，本次判据个审队列为空。 [实际差异附件](../../releases/0.6.0/hmac-md5-dispositions.json)

RFC 6151 的 `evidence_usage` 两侧均列 11 条事实、6 条直接裁决和 0 条投影，引用 ID 逐项相同。HKDF、PBKDF2、MD5 的引用和记录经全量核对一致。236 条旧直接裁决和 41 条旧投影均通过范围分区。两条 MAC 旧范围由同 ID 裁决完整承接，各为一项 `replaced`，无范围撤回。新增独立命中仅出现在相同的 HMAC-MD5 身份、MAC 用途与指定属性交集内。附件中的 `newlyMatched` 给出新旧范围之差及实际输入，`conditional → matched` 表明问题可直接取得，其状态仍为 `to-confirm`。 [范围处置和证据反查](../../releases/0.6.0/hmac-md5-dispositions.json)

## 回归实测

T3b 的 MAC 矩阵对两版各执行 11 组输入，每组独立查询和旧句回放各一次，共 44 次查询。MAC-01、MAC-03 从要求原句变为直接匹配，MAC-02、MAC-04 均保留原结论。仅用途、仅各自属性、仅身份分别保留两条、一条、两条可能分支，每条只请求实际缺失的维度。MAC-05、错误用途、错误属性及 T2 的 PRF/KDF 用例均返回 `no-decision`，两条 MAC 分支明确排除。通过事实定义链接、裁决依据和备注检查 RFC 定位、问题、补证要求和解释文字。额外重放 PRF/KDF 自身条件，并比对 `policy`、`full`、MD5 签名查询和组件关系。 [MAC 回归](../../tests/query-contract/t3b-mac.test.mjs)

A6 直接用 MAC 用途和属性取待确认问题。A7 的历史 subgroup 排除从 T1 冻结快照按固定旧输入重放，原有 RSA 缺项和嵌套 `except` 断言保留。嵌套样本显式提供独立的合成基础条件。候选负例在内存恢复一条旧解释，经编译与公开校验后，`--expect t3b` 对 MAC-01 报出条件分支和旧句缺项。T1 和 T3a 既有负例均执行。 [A6–A8 回归](../../tests/query-contract/observation-query.test.mjs) · [版本预期和负例](../../tests/query-contract/phase1.test.mjs)

| 命令或检查 | 实测 |
|---|---|
| T1、T3a、T3b 各自的 `check:phase1` 重放 | 三版均为 41 场景、0 意外差异。T1 保留 13 个历史偏差，T3a 保留 4 个，T3b 仅剩 `PQC-02`、`COND-04`。56 项身份 45/8/3，18/18 唯一定位且裸族 18/18 `no-decision`，98 族覆盖 59/29/0/10，DSA 回归通过。 |
| T3b 源数据入口与指定快照入口 | 报告逐字节一致。37 个字段差异均符合候选预期，其中 31 个沿用 T3a。 |
| 用 T3a 预期检查 T3b | 退出 1。MAC-01、MAC-03 各报 `coverage`、`decisions`、`requirements` 三项差异。 |
| `npm run check`，提供 A8 两版快照 | 566 个记录、838 条事实、236 条裁决校验通过。97/97 测试通过，0 失败、0 跳过，A8 两项及仓库链接检查通过。 |
| `npm run check:release -- dist/t3b-local/rehearsal` | 迁移零错误，覆盖 88 个旧实体、367 条事实、83 条裁决和 93 个裁决分支。10 次发布演练通过，25 项校验和一致。02 各变体、03 和 04 各列 2 个既有 DSA 演练个审项。 |
| `node scripts/review-release.mjs` 比较及校验实际回执 | 完整比较列出 4 项变化。对真实 T3a/T3b 快照和完整回执校验输出 `Release review reconciled.` |
| `git diff --check`、`git diff --cached --check` | 工作差异及暂存差异通过。 |

## 从干净检出复验

在包含 T3a-R1 和旧 A8 提交的 T3b 检出中，使用 Node.js 24 和已有依赖，在仓库根目录用 PowerShell 执行。T1 和 T3a 的重建直接从 Git 读取指定版本 YAML，复用现有导出器并核对原始字节。 [T1 重建脚本](../../scripts/release/rebuild-snapshot.mjs) · [T3a 重建脚本](../../scripts/release/rebuild-dsa-snapshot.mjs) · [T3a 验收流程](T3a.zh-CN.md#复现与交接边界)

```powershell
New-Item -ItemType Directory -Path dist/t3b-local -Force
node docs/reviews/T3a-baseline.mjs dist/t3b-local/t1.json
node docs/reviews/T3b-baseline.mjs dist/t3b-local/t3a.json
node -e 'const p=require("node:child_process"); require("node:fs").writeFileSync("dist/t3b-local/t3b.json",p.execFileSync(process.execPath,["scripts/export-public.mjs"],{maxBuffer:8388608}));'
Get-FileHash dist/t3b-local/t1.json,dist/t3b-local/t3a.json,dist/t3b-local/t3b.json
npm run --silent check:phase1 -- --expect t1 --snapshot dist/t3b-local/t1.json
npm run --silent check:phase1 -- --expect t3a --snapshot dist/t3b-local/t3a.json
npm run --silent check:phase1 -- --expect t3b > dist/t3b-local/phase1-source.json
npm run --silent check:phase1 -- --expect t3b --snapshot dist/t3b-local/t3b.json > dist/t3b-local/phase1-snapshot.json
node -e 'const fs=require("node:fs"); require("node:assert/strict").deepEqual(fs.readFileSync("dist/t3b-local/phase1-source.json"),fs.readFileSync("dist/t3b-local/phase1-snapshot.json"));'
npm run --silent check:phase1 -- --expect t3a --snapshot dist/t3b-local/t3b.json
if ($LASTEXITCODE -ne 1) { throw 'Expected a T3a mismatch on the T3b snapshot' }
node scripts/review-release.mjs dist/t3b-local/t3a.json dist/t3b-local/t3b.json
node docs/reviews/T3b-release.mjs dist/t3b-local/t3a.json dist/t3b-local/t3b.json dist/t3b-local/receipt.json > dist/t3b-local/summary.json
node scripts/review-release.mjs dist/t3b-local/t3a.json dist/t3b-local/t3b.json dist/t3b-local/receipt.json
node -e 'const fs=require("node:fs"); const read=(path)=>JSON.parse(fs.readFileSync(path,"utf8")); require("node:assert/strict").deepEqual(read("dist/t3b-local/summary.json"),read("docs/reviews/T3b-release.json"));'
New-Item -ItemType Directory -Path dist/t3b-local/a8
git archive --format=tar --output=dist/t3b-local/a8-input.tar 527e93a data schemas scripts methodology
tar -xf dist/t3b-local/a8-input.tar -C dist/t3b-local/a8
node -e 'const p=require("node:child_process"); require("node:fs").writeFileSync("dist/t3b-local/a8.json",p.execFileSync(process.execPath,["scripts/export-public.mjs"],{cwd:"dist/t3b-local/a8",maxBuffer:8388608}));'
Get-FileHash dist/t3b-local/a8.json
$env:PQC_OBSERVATION_BEFORE = (Resolve-Path dist/t3b-local/a8.json).Path
$env:PQC_OBSERVATION_AFTER = (Resolve-Path dist/t3b-local/t3b.json).Path
npm run check
Remove-Item Env:PQC_OBSERVATION_BEFORE,Env:PQC_OBSERVATION_AFTER
npm run check:release -- dist/t3b-local/rehearsal
git diff --check
git diff --cached --check
```

`dist/t3b-local` 仅存放可重建的快照、A8 源码子集、检查日志、完整处置回执和演练结果。校验摘要和回执、确认进程退出后清理该目录。提交保留复验脚本、紧凑差异附件和本回执。

## 交接边界

本次文献复核集中于 RFC 6151 的四个命题。实际部署、具体协议与密钥材料、标签长度组合及最新经典和量子强度证据仍待独立调查，两条 MAC 问题继续待确认。T3b 未触及 PQC-02、COND-04 或后续数据批次。本地提交交项目负责人按本文复验。
