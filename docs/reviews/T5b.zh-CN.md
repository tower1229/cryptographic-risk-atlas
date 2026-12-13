# T5b · 同版核对与真实版本更新审核

2026-12-13（Asia/Shanghai）。在 `codex/phase1-t5b-review` 从 `ae60fa5cbf1c5abc9c9db1b36955ce57c80862ce9001051eb9e2153e9d446e4d` 开始。工作区和暂存区干净。复用 Node.js 24.22.3、npm 11.19.1、PowerShell 7.7.0、已有依赖和 Git 对象。以下为执行会话的签收建议。 [T5b 任务单](../tasks/T5b.md) · [第一阶段计划](../PHASE_1.zh-CN.md)

| 项目 | 签收建议 | 剩余风险及负责人决定 |
|---|---|---|
| A1 范围 | **建议通过。** 98 族逐项对账，56 个身份及候选不变，18 个参数集均有唯一成员。 | 接收 29 个仅待确认、10 个目录缺失及当前 SSH 窄范围。构造样本无法估计生产资产覆盖率。 |
| A2 可追溯 | **结构核对通过，建议签收代表命题；一项研究个审待负责人核定。** 236 条直接裁决、41 条投影全查连接，人工有 21 个命题组的独立分母。 | 核定 ML-DSA-44 的 M-QS-001 个审和当前窄范围。RSA 非标准位长是已有项目推论。T2 的判据优先级自动诊断边界和两个 MAC 开放问题留存。 |
| A3 可消费 | **建议按独立读取的既定范围通过。** 原 41 例、77 条 T4 对照、一次构造下游试用与 R1 重放均有记录。 | 签收时保留 `PQC-02` 与 `COND-04` 的 CLI 差异。其中已知 k 冲突仍肯定判级会影响直接将 CLI 等级用于资产报告的调用方。ML-KEM 复合前提与生产取证继续待验。 |
| A4 更新 | **工程回执通过，建议接受旧范围处置。** 直接比较完整 T1 与候选，41 个变更和 7 个判据项目已对账。 | 独立确认 SSH 1024/160、通用 DSA 撤回范围及 ML-DSA-44 的旧句兼容处置；ML-DSA-44 个审标记仍保留。 |

两端均从完整公开 JSON 用 `assertPublicSnapshot` 校验。候选字节与 T3c 签收相同。Schema 均为 `0.6.0`，方法学均为 `0.3.0`，判据摘要均为 `sha256:a70614c1a1369938b6356a16317e167e8dbbdefa4937b4fbca629a594bbdfe27`。 [T3c 版本账](T3c.zh-CN.md#历史迁移和实际版本影响)

| 快照 | 字节 | `release.data_revision` 的 SHA-256 | 原始字节 SHA-256 |
|---|---:|---|---|
| T1 | 1,820,034 | `13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa` | `5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e` |
| 候选 | 1,818,037 | `0369553b8d85547da251ce499f68cf18b21784808785db12db58d6ce0843891f` | `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f` |

## A1 · 范围

`check:phase1 -- --expect t3c` 的源码及快照报告逐字节相同，SHA-256 `5d9e6a0fcd04d29016e1ae437f2881d802a6df680e771fdc89e146dfe4465c61`。复验脚本分别读取两端并输出 `audit.json` 中的 `catalog`、`identity` 和 `variants`，可按稳定 ID 连接冻结清单。

| 分母 | 候选实测及 T1 差异 |
|---|---|
| 98 个 CycloneDX 固定族 | 编号、原名及 145 个不同代表实体逐项核对。88/98 有成员。59 族至少一个明确场景、29 族在该统计范围仅待确认、0 仅事实、10 缺失，各项分类均保持。明确场景涉及 153 个不同裁决或投影（17 个投影），待确认涉及 50 个不同 ID。唯一清单差异是 `CDX-12` DSA 移除 `dsa-short-sig-r16-a-subgroup`，其余四项 DSA 范围的变化见 A4。DSA 仍有其他明确场景。固定来源更新时刻 `2026-02-24T00:00:00Z`，字节摘要 `86cad42c3efb18caac241025696d5a7d08adffa472fbc35934f7b105d1b11550`。 [98 族清单与逐项原因](../../tests/query-contract/phase1/cyclonedx.json) · [目录对账口径](cyclonedx-algorithm-family-coverage.zh-CN.md) · [后续逐族复核](cyclonedx-50-family-risk-review.zh-CN.md) |
| 56 个身份样本 | `ID-01` 至 `ID-56` 的查询词、`identification` 和完整候选集合与冻结清单、T1 逐项相同。45 `matched`、8 `restricted`、3 `ambiguous`。限制身份需补场景，歧义保留候选。该计数只回答身份识别。 [冻结身份与候选](../../tests/query-contract/phase1/identities.json) · [原逐行记录](quantum-risk-muse-2026-12-11.zh-CN.md) |
| 18 个标准参数集 | ML-KEM 3、ML-DSA 3、SLH-DSA 12。同版逐项核对封闭域、精确 `parameter_set`、专化路径、固定值所有者和标准表定位。CLI 直接 18/18 选中变体且有条件分支，族加参数 18/18 仍停在族并 `no-decision`。读包器两种入口 36/36 都定位正确，裸参数请求 36/36 均有条件分支、0 个适用裁决。 `reuse:false` 的成员到族关系提供定位，当前裁决来自成员自身。 [逐项映射与出处](../../tests/query-contract/phase1/variants.json) · [T4 逐项对照](T4-comparison.zh-CN.md) |

10 个缺失族的探针仍为未识别。分别是 Skipjack（历史兼容）、3GPP-XOR（测试用途，生产与版本待核）、CAST6、RC5、RC6（有定义或接口，需工程用途）、HC（待分 128/256）、RABBIT（部署待核）、A5/2、CMEA（历史通信场景待定）、Yarrow（已知使用集中于退役版本）。没有扩采或改变纳入标准。29 个仅待确认的族见复验输出 `catalog` 的 `pending` ID 及对应裁决。族级覆盖证明至少一个成员或场景已评审，无法代表族内所有实现或资产。

## A2 · 证据可追溯

基础快照验证重建作者记录和公开派生视图，核对数据与判据摘要、引用、事实作用域、同范围重叠及数值理由。现有测试还包括丢投影、悬空引用、错判据、定量单位不一致、重复路径、过期文案等反例。本批在实际候选上补做明确的连接对账：每个基事实全覆盖原裁决，判据映射到当前范围和状态，数值依据回连命中且覆盖完整范围的检查；定性依据核对事实类型。逐项核对事实及定位、URL 协议、引用列表和反向索引。对投影再核对每一跳及目标方向、`reuse`、范围交集、固定值授权与拥有事实，并核对来源字段与原裁决一致。 [快照校验器](../../scripts/export-public.mjs) · [发布视图](../../scripts/release-model.mjs) · [本批核对脚本](T5b-check.mjs)

| 程序分母 | 实测 |
|---|---|
| 236 条直接裁决 | 71 `weak`、57 `quantum-vulnerable`、49 `quantum-safe`、59 `to-confirm`。177 条分级的判据完整：R16-A 45、R16-B 18、R16-C 8、M-QV-001 55、M-QV-002 2、M-QS-001 49。59 条待确认逐条有问题、补证要求和依据，均未填风险判据。245 个不同依据事实，464 条裁决引用，涉及 180 个不同证据 ID。 |
| 41 条投影 | 15 `weak`（R16-A）、26 `quantum-vulnerable`（M-QV-001）。关联 22 条不同路径、15 个不同原依据事实、23 个不同绑定依据事实。23 条投影经过带固定参数的路径，其余 18 条的路径没有固定参数。184 条投影引用，涉及 31 个不同证据 ID。候选没有待确认投影。 |
| 648 条引用连接 | 两类合计涉及 192 个证据 ID（全包 350）。零缺失判据、问题、依据、定位或投影链错误。事实层验证检查引用一致和可定位性，文献解释由人工索引覆盖其指定分母。 |

[原文核验索引](T5b-sources.zh-CN.md)按 21 个影响处置的命题组记版本、定位及复核角色。18 组本轮直接读原文，3 组以同版历史复核为主。新增 DSA 出处和范围复用已验 T3a，MAC 使用 T2/T3b，ML-DSA-44 使用 T2/T3c 并重读关键段落。补查 JOSE/RSA、政策、标准变体条件、SSH 和同版 TLS。台账单列了没有重新取得的 TLS XML 日期和沿用历史核验的文献。其余裁决未做全量逐条原文重审。

保留 T2 方法学边界。其 AES-128 内存反例把 Category 1 故意改成低于 1，公开校验仍能同时给肯定裁决和反向判据命中。当前候选再用已发布数值检查做同实体或投影目标、同用途/属性及重叠范围筛查。未发现结构化反向命中，结果如下。 `audit.json` 列出全部未覆盖的裁决 ID。三项部分可比均为 ML-KEM 512/768/1024，无法仅凭现有类型化字段证明文字前提之间的蕴含。 [T2 反例及局限](T2.zh-CN.md#方法学一致性)

| 检查 | 分母 | 整段可比 | 部分可比 | 无重叠数值界 | 反向命中 |
|---|---:|---:|---:|---:|---:|
| 直接 R16-A | 106 | 38 | 3 | 65 | 0 |
| 直接 M-QV-002 | 49 | 46 | 3 | 0 | 0 |
| 投影 R16-A | 26 | 11 | 0 | 15 | 0 |
| 投影 M-QV-002 | 0 | 0 | 0 | 0 | 0 |

## A3 · 原场景和离线接入

41 个冻结场景在候选预期下零意外差异。41 项已签变化中 40 项是场景字段，1 项是 CDX-12。下表 I 为构造的独立观测或旁读请求，S 为显式指定分析威胁且未回填原句的受控情景，R 为冻结回填实验。负责人复验更正为 22 I、4 S、15 R。S 包含 RSA-04、RSA-06、COND-01、COND-03。13 个 R 达到参考查询的角色目标，另两个 R 保留 CLI 偏差。`audit.json` 的 `scenarioGroups` 给出逐组 ID，`scenarioRows` 按 ID 保留冻结输入、目标、已签字段变化及实际。 [原场景与目标](../../tests/query-contract/phase1/scenarios.mjs)

| 场景 | 输入性质与目标 | 同版实测 |
|---|---|---|
| RSA-01 | I，缺实测模长 | 三分支 `conditional`，登记下限独立，等值和更长分支另缺威胁。 |
| RSA-02 | I，2047 | `matched / weak`，短分支。 |
| RSA-03 / 04 | I / S，2048 缺威胁 / 给 CRQC | 等值分支 `conditional` / `matched / quantum-vulnerable`。 |
| RSA-05 / 06 | I / S，2049 缺威胁 / 给 CRQC | 更长分支 `conditional` / `matched / quantum-vulnerable`。 |
| RSA-07 / 08 | I，错用途 / 错协议 | CLI 分别 `no-decision` / `excluded`，两例排除全部投影。读包器将错用途也汇总为 `excluded`。 |
| RSA-09 | I，机构政策旁读 | 4 条机构陈述及事实，无资产风险输出。 |
| PQC-01 / 02 | R，768 直接 / 族入口，同样前提 | 直接 `matched / quantum-safe`。CLI 族入口 `allowed / no-decision`；独立读包器两者同一变体及裁决。 |
| PQC-03 / 04 | I，裸族 / 非法名称 | CLI 裸族 `no-decision`；非法名称 `unrecognized`，带域候选和 `invalid-parameter`。读包器分别报告缺参数及未识别，均无肯定判定。 |
| PQC-05 | R，已命名 768 却给合法 512 参数 | CLI `invalid-parameter` 并保留冲突出处，读包器 `conflict`。 |
| PQC-06 | I，裸 Ed25519 | 两个候选、`unresolved-identity`。 |
| COND-01 / 02 | S / R，192 位及威胁 / 再给旧句 | 皆 `conditional`，要求接口和 keygen RBG 合规两键。 |
| COND-03 | S，127 位 | `excluded`。 |
| COND-04 | R，768 已知 `k=4 count` | CLI `matched / quantum-safe`；读包器 `conflict`，无适用裁决。 |
| DSA-01 / 02 / 03 | I，1024/160、缺 N、缺 L | `matched / weak`、`conditional` 仅缺 N、`conditional` 仅缺 L。 |
| DSA-04 / 05 | I，错 N / 错 L | 皆 `excluded`。 |
| DSA-06 | R，1024/160 回填旧句 | `matched / weak`，与 DSA-01 同一裁决。 |
| DSA-07 / 08 | I / R，历史 513/160，有无旧句 | 规则 `excluded`，参数定义不适用。 |
| DSA-09 / 10 | I / R，SSH 513/160，有无旧句 | 投影 `excluded`，SSH 格式定义仍 `matched`。 |
| DSA-11 / 12 / 13 | R，历史 512/160、576/160、1024/160 | 定义适用，均 `matched / weak`。T3a 独立观测对照亦覆盖这三点。 |
| DSA-14 / 15 | R，历史 576 错 N / 缺 N | 错 N 时裁决排除、定义不适用；缺 N 时均条件，仅请求 N。 |
| TLS-01 / 02 | I，0x13,0x01 / 再指定握手 | 皆 `no-decision`，02 的密钥建立边界定义适用。 |
| MAC-01 / 02 | I / R，消息认证 | 同一 `matched / to-confirm`，保留问题及补证。 |
| MAC-03 / 04 | I / R，MAC 不可伪造性 | 同一 `matched / to-confirm`，保留问题及补证。 |
| MAC-05 | I，签名抗碰撞用途 | `no-decision`，两个 MAC 问题均排除。 |

T4 的 77 条对照逐字节复现，现有工程测试的 94 条读包器断言通过。77 条含 18 个 VAR × 两个入口，`VAR-ml-kem-768` 和 `PQC-02` 验证同一族定位，后一例追加受控裁决前提。`PQC-06` 与 `ID-06` 共享名称及候选，`ID-36–38`、`ID-40–42`、`ID-44` 分别与七个变体共享直接名称。身份覆盖、变体定位及场景重放各有分母，重叠不累计为独立资产。 [T4 逐项对照](T4-comparison.zh-CN.md) · [T4 原预期](T4-expectations.zh-CN.md)

两条 CLI 实际输出使用同一快照和原始场景参数，以独立进程重跑。最小复现为 `T5b-check.mjs` 输出 `cliDifferences` 中的 `input`、完整 `args` 和两侧结果。

- **PQC-02。** CLI 返回 `identification: matched`、实体 `ml-kem`、参数域 `allowed`、`decision_coverage: no-decision`、空裁决。消费者按公开的域与专化定位 `ml-kem-768`，原受控前提下返回 `ml-kem-768-qs / quantum-safe`，依据与 PQC-01 相同。直接用 CLI 的族结果做资产过滤会漏掉这个适用分支。
- **COND-04。** CLI 返回实体 `ml-kem-768`、`decision_coverage: matched`、`ml-kem-768-qs / matched / quantum-safe`。读包器保存 `ml-kem-768-parameters`、实测 4、规范 3 及 FIPS 203 表 2，返回 `conflict` 和空裁决。应在肯定判级前检查已取得的 k；一致的编码长度无法解除冲突。T4 记录的错误 k 类型/单位归同一能力差异。此次核对的原场景与加验样本中未见其他同范围的肯定误判。

### 试用发现处置

沿用唯一一次独立 Codex 构造试用。重放包 15 个辅助文件与冻结 T4 Git 对象逐字节一致，候选 `public.json` 同摘要。限权复现首轮 13 行和末轮 21 行（末轮两次），分别与已提交记录字节相同。R1 定向 95/95，零跳过；目录外读取探针被拒。独立试用数量为 1，本批是工程重放。 [T5a 原始记录及逐例附件](T5a.zh-CN.md) · [T5a-R1 反例及处置](T5a-R1.zh-CN.md) · [限权复验](T5b-offline.mjs)

| 建议或缺陷 | 本批处置、证据及余项 |
|---|---|
| P1 · 规范名称、尺寸和向量 | 接入说明实跑族名加短配置映射、直接入口与同一专化路径。尺寸在适配层读 `ml-kem-768-encoded-sizes`，显示一致、缺值或冲突。直传尺寸仍 `unsupported`，本地比较独立。实测向量 4 与尺寸一致时仍由读包器拦截。维护者决定是否另行纳入通用尺寸接口。 |
| P1 · 契约入口与状态混淆 | 接入说明随包列请求、结果字段、最小处置与离线样例，列明两个入口的支持范围和 CLI 的 k 风险。完整查询解释仍见仓库契约。 |
| P1 · ML-KEM 复合文字前提 | 保留当前前提及三变体范围。说明清单无法证明运行配置、随机源要求及 Module-LWE 假设，缺项照实返回。负责人决定单开研究任务，先证明各前提和取证责任再拆分。 |
| P2 · ML-DSA 输入及证据来源 | 实跑浅记录、已核实调用链及生成证据、跨密钥、应用预哈希。状态为 `conditional / matched / conditional / excluded`，完整案仅类别 1 匹配。实部署仍需核验数据流、生成配置、证据真实性和归属。 |
| P2 · 资产裁决与机构政策 | 实跑 1536 位 RS256，输出原裁决、绑定、判据、依据和文献；政策四条单列机构和范围，适用性留给消费方。 |
| R1 · 无效关联、审计引用、空记录及明确否定 | 沿用 R1 已签适配器补正，95 项定向断言连同原输出重放。无据值省略，已核实的否定才传 false，强度独立保留。关联样例验证的是构造记录的转换，生产 ID 命名域及审计真实性仍待工程核实。 |

接入说明中的代码从隔离目录执行，仅使用同版公开包、读包器和 Node 内置模块。说明已从根 README 接入，可随包放在读包器旁。 [下游离线接入说明](../../examples/public-reader/INTEGRATION.zh-CN.md)

## A4 · 实际版本总回执

用原生比较器直接打开两端所有记录，再用 `buildReceipt` 生成完整回执。T3a、T3b、T3c 用作已验理由与交叉核验，核对中间数据摘要衔接、稳定 ID、动作、变化字段与判据项。两端净变化与三批变更 ID 无重叠，分别对应 30 项 DSA/SSH、4 项 HMAC-MD5、7 项 ML-DSA-44。本次仍以端点重新求差异、旧范围分区和新增范围。工程演练另外运行。 [生成器](../../scripts/release/rebuild-initial-receipt.mjs) · [紧凑附件](../../releases/0.6.0/initial-impact-index.json) · [T3a](../../releases/0.6.0/dsa-ssh-dispositions.json) · [T3b](../../releases/0.6.0/hmac-md5-dispositions.json) · [T3c](../../releases/0.6.0/ml-dsa-44-dispositions.json)

| 视图 | T1 → 候选 | 同 ID 逐项一致 | 变动 |
|---|---:|---:|---:|
| 实体 | 216 → 216 | 210 | 6 |
| 证据 | 348 → 350 | 348 | 2 |
| 事实 | 839 → 838 | 827 | 12 |
| 判据 | 6 → 6 | 6 | 0 |
| 数值检查 | 145 → 144 | 139 | 6 |
| 直接裁决 | 237 → 236 | 230 | 7 |
| 绑定 | 83 → 83 | 81 | 2 |
| 投影 | 41 → 41 | 40 | 1 |
| 参数 | 199 → 199 | 194 | 5 |

41 项有 36 替换、2 新增、3 撤回。三个撤回行是同一 DSA subgroup 的事实、派生检查和直接裁决。比较器的实体视图省略 `review`，附件额外记录 4 个 DSA/SSH 实体审核元数据变化，并列出 6 组 `evidence_usage` 反查净变化。完整回执覆盖所有 237 条旧直接裁决和 41 条旧投影。范围片段中，直接裁决为 230 保留、6 替换、4 撤回，投影为 40 保留、1 替换、1 撤回。片段数可多于旧行数。

| 改变的旧范围 | 交集、撤回及候选新增适用 |
|---|---|
| DSA 精确 1024/160 | 同 ID 承接原范围。类型化数值对本身足够，新增无旧句的独立命中。保持 ≤80。 |
| 历史 DSA 直接裁决、通用 DSA modulus | 旧范围分别与九点域求交，余部撤回。九点内采用有据的严格 <112 判定。新增独立配对输入的命中，旧句保留在历史输入中。 |
| 通用 DSA subgroup | 整支撤回，旧分支已排除 L<2048，无法归入九点。 |
| SSH 历史投影 | 与实测 1024/160 的交集承接，其他 L 的旧余部撤回。新增不需旧句的 1024/160 输入适用范围。实际首期只评数字签名。 |
| HMAC-MD5 两裁决 | 同 ID 替换完整旧范围，无撤回。新增同机制、用途与所问属性下不回填解释文字的范围，等级仍 `to-confirm`。 |
| ML-DSA-44 | 旧句与新结构化前提的交集保留等级。交集外的旧范围撤回，有证据的新结构化输入补进候选范围。旧句单独回放仍条件，和明确否定同给则排除。 [T3c 实测见证](../../releases/0.6.0/ml-dsa-44-dispositions.json) |

判据队列七项。R16-A 精确、历史、通用 modulus 三项 `matched → matched`，subgroup 一项 `matched → not-applicable`，均有 T3a 研究处置。M-QV-002 的两个 ML-DSA-44 类别比较 `excluded → excluded`，这是阈值比较。M-QS-001 对 `ml-dsa-44-assessment` 为 `individual → individual`，按原文核对支持窄用法内继续使用，但回执保留 `individual-review`。程序认可该标记及覆盖完整性，独立研究签收仍待负责人。

### DSA 与 SSH 的真实影响链

从 `fips186-2-historical-dsa-parameters` 的新旧 `evidence_usage` 反查。T1 中仅引用到通用历史验证事实（1/0/0 个事实／直接裁决／投影），候选为 5/2/1。候选的 `dsa-fips186-2-parameters` 和 `dsa-fips186-2-classical-strength` 分别补上九点定义与强度对照。后一事实由旧 SP 800-57 的估计改为 FIPS 186-2 加 SP 800-131A Rev. 2 表 2，界从 ≤80 变为 <112。二者沿 `dsa-fips186-2-r16-a` 到同 ID 的 SSH 投影。精确 1024/160 配置另有 ≤80 事实。

绑定事实 `ssh-dss-binds-dsa-fips186-2-signature` 从只引 RFC 4253 改为同时引用 RFC 8332 §1，只有后者新增证据记录。反查该新增来源得到 1/0/1，命中绑定事实和投影，未上溯成直接裁决依据。实际路径新增 L=1024、N=160 的范围限制，`parameters` 仍为空，两值必须独立观测。独立的格式事实 `ssh-dss-binding` 另补 FIPS 186-2 的 q 依据。逐项与比较清单核对，改变的是历史定义与强度事实、原裁决、绑定事实和路径、投影，以及部分参数的出处。共享的 NIST SP 800-57 在候选中有 31/13/22 个引用对象，变更交集只有 4/4/1。RSA 等共享对象可在完整清单中查证。 [逐端追溯与清单交集](../../releases/0.6.0/initial-impact-index.json)

HMAC-MD5 的 RFC 6151 反查保持 11/6/0，变更交集仍有 1 个事实和 2 条裁决。ML-DSA-44 的 FIPS 204 与 IR 8547 反查 ID 也全等，但三条事实与一条裁决改变范围。只盯文献或链接增减会漏掉这两类适用性变化，应同时比较事实、判据检查及派生裁决的范围。

原生命令报告 `Release review reconciled.`。对真实回执作四个内存反例：省略实际 SSH 投影差异、省略整个旧投影处置、只省略该投影撤回余集、省略 ML-DSA 个审项目，校验均拒绝。

## 复验与保留材料

在仓库根目录，使用 Node.js 24、PowerShell 7.4+ 及已有锁定依赖。完整复验只需单个新目录。脚本重建两端和原始 A8，按任务单运行两个阶段基线入口、离线试用与示例、真实回执生成与校验、全量检查和发行演练，核对校验和与 Git 差异。

```powershell
pwsh -NoProfile -File docs/reviews/T5b-replay.ps1 -OutputDirectory dist/t5b-verify
```

只核对已有快照时，以下直接运行原生校验。生成器要求输出路径不存在。可用最前面的完整流程重建本机留存目录对应的所有产物。

```powershell
node docs/reviews/T5b-release.mjs dist/t5b-local/t1.json dist/t5b-local/candidate.json dist/t5b-local/receipt-reproduced.json
node scripts/review-release.mjs dist/t5b-local/t1.json dist/t5b-local/candidate.json dist/t5b-local/receipt-reproduced.json
```

| 检查 | 实测 |
|---|---|
| 原 A8 与 `npm run check` | 从 `527e93a` 的最小导出源码子集重建 1,091,381 字节旧包，SHA-256 `c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e`。566 个记录、838 个事实、236 条直接裁决通过验证。200/200 测试通过，含两条 A8，0 失败、0 跳过。 |
| `npm run check:release` | 88 个实体、367 个事实、83 个历史裁决、93 个范围分支及 9 条历史参数规则迁移零错误。10 次演练成功，25 项校验和一致。02 四次、03、04 各有两项既有 DSA 演练个审，其阈值属于演练，与正式 112 位规则及本批真实队列分开。发布演练中的公开包与本批候选逐字节相同。 |
| 真实回执 | 本机 `dist/t5b-local/receipt.json`，267,642 字节，SHA-256 `7c8ea2fb8313c0456be98405c39e90aae1129a73b2afed873f09eb3abd77bf7d`。摘要、逐变更处置、影响链和校验反例的复验脚本随本批提交。 |
| Git | 工程完成后核对 `git diff --check`、`git diff --cached --check`、暂存文件逐项范围及提交边界。 |

本机临时目录用于原 A8 的最小源码子集、快照、原始比较、回执、离线隔离目录与演练。进程退出并核验后，只保留两端快照和真实完整回执供负责人直接复验；其他可再生产物清理。仓库保留紧凑附件和全部复验入口。此次交回限于本地 T5b 审核成果，由负责人决定签收。
