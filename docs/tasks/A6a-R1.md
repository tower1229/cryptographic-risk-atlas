# A6a-R1 · 核对 NIST 材料类型与消费包文字来源

## 负责人最终验收，2026-12-13

**A6a 和 R1 通过。** [执行回执](../reviews/A6a-R1.zh-CN.md)原提交 `8a523e6bf8997ecea58d3ce1b5b5087dd6a96441e6d938d29b54f162208c0dba` 已快进合入本地 master。以下结论覆盖首轮暂缓决定。

- 复跑五种统计。逐项核对 350 个 ID、69 组索引、838 条事实关联、124 个状态路径和 55 条摘录摘要。原 NIST 系列 50 条中 7 条移出，8 个指定例外均已明确载体和条款边界。
- 独立遍历 T6 复得 25 个摘录 ID、89 个字段、90 对。逐对核对路径、摘要、关联来源与处置组，包含 3 对同版不同证据 ID。查阅论文时补得 Mono 专段和 §V-D 标题，修正 4 对同一条件的分类。最终 31 组共 10 对技术事实、29 对项目摘要、51 对原文或近原文。核验范围为全量结构与来源关联、重点原件抽查。
- 消费包和维护包文件清单、T6 三摘要与使用者样例复验通过。全量查阅第三方版本及正式授权仍待后续。A6a 的签收仅覆盖审计工作。

## 负责人首轮验收，2026-12-13

[A6a](A6a.md) 暂缓签收。[主回执](../reviews/A6a.zh-CN.md)、[条款索引](../reviews/A6a-sources.zh-CN.md)和[脚本](../../scripts/a6a/inspect.mjs)提交于 `db10ddef751efece2f4082b3ca416ea8563780940e7ab2f8ced6c373659ae99b`，相对派单基线只新增这三项。保留原分支，补正从该提交派生。A6b 未启动。

已通过的部分无需重做。负责人复跑四种统计、T6 维护校验、仓库链接与提交差异检查，独立比对消费 27 和维护 7 个文件、350 个证据 ID 及版本和 URL、838 条事实反查、124 处机构状态与关联来源、55 条摘录摘要。原 65 个组都能定位到索引。T6 三个摘要未变。四种公开范围、权属待确认项、署名与复现引用的区分可保留。未获授权与 A6a 审计能否签收分别判断。

### 缺口一 · 按证据 ID 前缀误分材料

`sourceGroup()` 将其余 `nist-` 和 `fips` 一律归入 `NIST-SERIES`。例如 [FIPS 206 会议演示](https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon)与 [MAC 项目页](https://csrc.nist.gov/projects/message-authentication-codes)被导向[技术系列出版物条款](https://www.nist.gov/open/license)。无法据此确认这些载体适用该条款。此项对应原任务第 2、3 条。

复查原 50 条 `NIST-SERIES` 的实际载体和所用部分。特别核对下列八项。

- `nist-fips206-development`、`nist-approved-hmac-mac`、`nist-approved-hkdf-key-agreement`。
- `fips203-potential-updates`、`fips204-potential-updates` 两份 XLSX。
- `fips203-csrc-abstract`、`nist-sp80038b-cmac-definition`、`nist-sp80038b-cmac-guessing`。区分网页摘要、计划说明、原出版物附录等实际引用部分。

修正脚本与索引，使逐 ID 输出可追到实际载体、条款或未知项。混合记录可在同组下列例外。补足原件定位、查阅日期、判断依据和保守处置。检查其他来源组有无同类明显错配。无需逐篇重查全部 350 份原作。复验上述例外与真正的 FIPS／SP 正文不会混淆，新增分组后更新统计。

### 缺口二 · 状态之外的文字复用

原回执识别出状态和部分可疑来源，但对其他字段只做了抽样。消费包 `hmac-md5-rfc6151-mac-assessment.statement` 末句与 [RFC 6151 §2.3](https://www.rfc-editor.org/rfc/rfc6151.html#section-2.3) 有连续相同措辞，`ssl30-rfc7568-prohibition.statement` 近似连写了 [RFC 7568 §3](https://www.rfc-editor.org/rfc/rfc7568.html#section-3) 的两句。原索引的状态处置不能直接覆盖这些事实、条件及派生文字。此项对应原任务第 1–3 条。

在只读脚本增加可复跑的比对。以固定 T6 的 `maintainer/full.json` 中 55 个非空 `evidence[].excerpt` 为线索，对 `consumer/public.json` 中每个字符串值单独比较。两侧用 JS `trim().toLowerCase().split(/\s+/u)`，保留标点。任意连续 8 个完整词元相同即记候选，同一摘录 ID 和 JSON 路径只计一次，不跨字段，不拼接键名。负责人基线为 **25 个摘录 ID，89 个唯一路径，90 对 ID 与路径**。

| 消费包字段 | 唯一路径数 |
|---|---:|
| 实体事实的 statement、scope.conditions | 51、8 |
| 实体立场的 original_status、scope.conditions | 15、10 |
| 实体 notes 的 statement | 2 |
| 裁决的 reason、scope.conditions | 1、2 |

8 词窗口仅用于重现线索。维护摘录可能是项目自己的摘要。命中不能证明复制、侵权或需要删除，未命中也不能证明清权。不得将此统计用作发布门槛或强制改写规则。

列出每对的 ID、字段路径、实体或裁决定位、来源关联和处置组。逐组对照真实原件，优先核对上述两例及论文、裁决、条件。相同来源与相同措辞可合并研判，保留逐路径反查。区分事实／技术值、自写摘要复用、原文或近原文、来源未明。不同来源不能只按字符串合并归权。记录原件定位和判断依据，不能核实的列明范围及最小处置。对前两例明确说明公开包实际带出什么、保留需要什么或建议如何处理。不得在回执或脚本输出中复录长段文字。

## 交付与边界

在干净的 `codex/phase1-a6a-r1` 本地分支执行。沿用 [A6a 原任务](A6a.md) 的只读边界与前后成品校验，不改任何正式数据、许可、构建或 T6 实物。允许修订原审计三件套，另交 `docs/reviews/A6a-R1.zh-CN.md` 补正回执及必要的紧凑清单。原审计的时间、基线与原始结果留痕，当前结论应清晰可辨。说明对四种公开范围建议有无影响。无需补齐 C1 权属、实际整改 C2 或落实 C3 许可。

复跑原四种统计及新增比对，验证 350 个 ID 唯一且分组与索引相符、候选对全部有处置或明确未知，检查 T6 三摘要、`npm.cmd run check:repo`、工作区与暂存区差异。只提交本批成果，报告起止提交及复验结果，留在本地分支待验收。不得推送、对外联系、发布、授权或开启后续批次。
