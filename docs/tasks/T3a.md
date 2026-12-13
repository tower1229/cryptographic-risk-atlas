# T3a · 修订 DSA 与 SSH 范围

**2026-12-13 已验收并合入本地 master。** 数据及版本回执首轮通过，迁移审核经 [T3a-R1 补正及复验](T3a-R1.md)通过。下一批为 [T3b](T3b.md)。本批首次修订正式数据。目标是让独立取得的 L、N 足以判断已审的 DSA 短参数场景，同时消除历史定义、直接裁决、通用分支与 SSH 投影之间的范围漏洞。

## 起点与责任

在本机现有检出目录、`codex/phase1-t3a-dsa` 分支工作。用 `git status -sb` 和 `git rev-parse HEAD` 核对派单起点。续作时核对祖先、已有差异并保护他人改动。复用 Node.js 24 和现有依赖。起点与 [T1 基线](T1.md)的数据、判据及公开导出摘要一致。**改动前先保留可复验的旧版**，按 T1 记录验证原始字节、`release.data_revision` 与公开快照。优先用 Git 对象和现有导出逻辑重建，避免完整副本。

先读 [T2 裁定](T2.md)、[证据与实验回执](../reviews/T2.zh-CN.md) 的 D1–D9 和 DSA 章节、[第一阶段目标](../PHASE_1.zh-CN.md)、[来源政策](../../SOURCE_POLICY.md)、[方法学](../../METHODOLOGY.md)和[数据契约](../DATA_CONTRACT.md)。使用 [crypto-evidence-review](../../.agents/skills/crypto-evidence-review/SKILL.md) 及[条件建模指引](../../.agents/skills/crypto-evidence-review/references/condition-modeling.md)。对正式变更的关键命题重开一手资料，记录实际访问日期、版本、位置、支持程度和推论。若原文与裁定矛盾，保留争议并报告，不强行满足预期。

## 已决定的范围

以下均针对 `digital-signature / signature-authenticity` 的经典短参数判断。L、N 分别是解码后正整数 p、q 的位长，单位 bits。长度仅用于场景判断，不能证明域参数完全合法、历史政策许可或实际部署。改动前写下独立输入、目标和应排除的反例。

| 正式实体 | 变更要求 |
|---|---|
| [dsa-fips186-2-signature](../../data/reviewed/entity/dsa-fips186-2-signature.yaml) | 依 D1 正文，L 仅取 512、576、640、704、768、832、896、960、1024，N=160。明确区分 D2 的后续建议。在参数定义、强度事实与直接裁决的适用范围落实两维约束，移走已完整表达的旧句，补直接依据。整段采用 D3 表 2 支持的严格 `<112 bits`，保留 R16-A。D4 的精确配对不得直接充当整段的原报上界。 |
| [ssh-dss](../../data/reviewed/entity/ssh-dss.yaml) | 首期仅对实测 1024/160 复用历史风险裁决。按 D5、D7 记录项目收窄的理由，保留 IANA 身份、RFC 格式和其他用途的独立语义。不把 1024 当作 RFC 4253 对所有历史实现的强制要求。不从名字、签名字节或 `relation.fixed` 代填实测值。核查绑定作用域及实际投影。 |
| [dsa-signature-fips186](../../data/reviewed/entity/dsa-signature-fips186.yaml) | 同时审查 `dsa-short-sig-range-strength`、其 `-subgroup` 分支及两条依赖裁决。短参数肯定范围只保留上述九个配对。消除重复文字和无依据的更短区间，撤回或合并无剩余支持的分支，不留下孤立或重叠结论。保留有据的其他配对、量子场景、政策时间及历史批准前提。 |
| [dsa-1024-160-signature](../../data/reviewed/entity/dsa-1024-160-signature.yaml) | 依 D4、D8 保留精确配对的 `≤80 bits` 和 `weak`。同步处置事实、裁决的重复句，检查判据作用域。完整观测直接命中，缺 L 或 N 只问缺项，错误值排除。不改变专化的非复用含义。 |

允许修改这四个实体、直接相关证据、迁移处置、测试、验收脚本及必要文档。沿 `evidence_usage` 和绑定列出影响，区分共享引用与真正发生变化的结论。复用可用的证据 ID，避免无关日期改写。不得改判据、Schema、技能或查询语义，不实施 HMAC、ML-DSA、ML-KEM、T4–T9，不扩大 SSH 用途。若必须超出边界才能正确交付，先完成独立部分，记录最小阻塞和方案。

## 必验结果

1. 在旧版和候选版对照 [T1 DSA-01 至 15](../../tests/query-contract/phase1/scenarios.mjs) 与 [T2 历史矩阵、通用 DSA 和 SSH 用途](../reviews/T2.mjs)。保留旧句回放并另测独立输入，检查定义、适用性、判据、裁决依据、投影路径与缺项。旧句不能覆盖错误观测。既有 ID 发生变化时保留新旧映射。
2. 对历史和通用短参数分支覆盖九个合法点及 511、513、1025、错误或缺失的 N、缺 L。补 1024/159、2048/160，均不得肯定命中该短参数裁决。2048/224、2048/256、3072/256 的其他有据行为不回归。SSH 覆盖 512、576、1024、513，1024 缺 N、缺 L 且 N=160 时保留条件，明确越界即排除该投影。对错误用途、独立注册和格式、政策视图分别断言。排除某条路径不等于资产安全。
3. 保留 [T1 测试](../../tests/query-contract/phase1.test.mjs) 的历史预期、负例和旧快照重放能力。候选预期单独维护，明确选版，逐项列出允许变化的 ID、字段、旧值、新值和理由。可增设候选入口或显式参数。不得按实测生成预期、以摘要自动放行、忽略整组或将未解释差异改为成功。T1 旧版仍应零差异，候选与旧版的原始差异可见，候选验收无意外差异。56 个身份、18 组映射、98 族覆盖类别不变，目录裁决 ID 随实际处置对账。未处理的非 DSA 缺口继续保留。
4. 对照 [迁移审核](../../scripts/audit-migration.mjs) 和[台账](../../releases/migration-0.5.0.json)，逐段说明保留、改写、合并与撤回，旧范围分区互斥且完整。范围纠错不得登记为等价改写。保留旧数据的原义及原文。核对 [A7](../../tests/query-contract/observation-query.test.mjs)、[历史 DSA 回归](../../tests/query-contract/query.test.mjs) 和[演练预期](../../tests/query-contract/rehearsal-expectations.mjs)。若撤回旧例，改用隔离样本或其他有效场景继续验证 `except` 方向、缺项和排除语义。不得削弱审计、删测或新增跳过来通过检查。
5. 用两份已校验的完整公开快照运行[版本对比](../DATA_CONTRACT.md#release-comparison)，交回逐项差异、范围处置及复测证据。比对不相关实体、裁决和投影。T5 再做最终同版回执与集成验收。不得以预设演练替代真实差异。

## 交付

- 将自动回归纳入 `npm test`。运行 `npm run check`、`npm run check:release`、旧版及候选版的基线验证、实际版本对比、`git diff --check`、`git diff --cached --check`。T2 及条件研究脚本锁定旧数据，改动前复跑即可。记录所有命令、版本、摘要、分母、跳过与未覆盖范围。A8 仍缺旧文件时如实披露。
- 交付 `docs/reviews/T3a.zh-CN.md` 及必要的紧凑机器可读附件。给出从干净检出重建两版、复跑及定位差异的步骤。临时文件明确用途与清理条件，确认不再占用后清理自建可再生副本。保留必要证据，勿提交大快照、依赖或演练目录。
- 只提交本批成果至本地分支，勿合并、推送或发布。交回分支、提交哈希、工作区状态、回执、残余风险及需要负责人裁定的事项。
