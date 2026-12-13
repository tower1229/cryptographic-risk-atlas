# T3c · ML-DSA-44 签名条件试点

2026-12-13（Asia/Shanghai） · Codex 执行与二次核验 · 交项目负责人独立验收

## 修改前的独立预期

以 `ML-DSA-44`、`digital-signature / signature-unforgeability`、原量子对手威胁为固定输入。独立提供同一把密钥及所评签名操作的观测。以下是验证查询行为用的构造输入。T3b 在 128 bits 及以上还要求两条旧句。预计候选在两项新观测成立且强度可核实时直接匹配原裁决。先冻结起点的 T3b 完整导出并重放，再改正式文件。 [任务单](../tasks/T3c.md)

| 输入 | 预期 |
|---|---|
| `pure-direct`、随机源批准与运行要求成立、127 bits | 排除裁决、评估和两条类别事实。随机源声明与单独的强度门槛分别检测。 |
| 同上，128、129、191 bits | 匹配评估、类别 1 和原 `M-QS-001` 裁决，排除类别 2。 |
| 同上，192、193 bits | 匹配评估、类别 2 和同一裁决，排除类别 1。 |
| 其余观测充分，逐项省略接口、批准与合规、强度 | 在未被已知强度排除时，报告对应缺项。仅有强度则缺两个新键。 |
| 强度合格，但合规明确为 `false`、接口为 `prehash` 或 `application-prehashed` | 排除该分支，即使回填全部旧句。预哈希事实保留自己的用途。 |
| 旧 COND-01…03 原输入 | 01 缺两个新键，02 从命中转为缺相同两键，03 继续排除。具有同义实际证据的调用者可改传结构化观测。 |
| 改错用途、属性、威胁或单位，传字符串 `"true"` 或未知接口值 | 不产生肯定命中，同时记录 CLI 的实际处理方式。 |

最直接的反例是在 192 bits 加入明确不合规，或在 192 bits 保留已知合规并切换为任一种散列路径。两种情况下四处范围均应排除。删除任一结构化前提应使相应反例失败。把 128 或 192 的界移一位应使相邻边界查询失败。类别检查行即便可见，也要检查其适用性及正式裁决是否出现。

## 原文复核

2026-12-13 由 Codex 重开两个 NIST 正式版本、两个发布页及 FIPS 204 潜在勘误工作簿。随后由同一执行者逐项对照 T2 的 Q1、Q2、U2、库内证据定位、原条件、类型化范围和实测。下表覆盖影响本试点的六项命题。原文核验范围限于这些命题，负责人独立复核待办。 [T2 原文复核台账](T2.zh-CN.md#原文复核台账)

| 来源和定位 | 直接支持及项目采用的范围 |
|---|---|
| FIPS 204 正式版，2024-08-13，摘要、§3.1（印刷 p. 9） | 标准说明面对大规模量子计算对手的安全评估，§3.1 给出选择消息攻击下的强不可伪造性设计目标。项目沿用数字签名的不可伪造性和原量子威胁。 [正式正文](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=19) · [发布状态](https://csrc.nist.gov/pubs/fips/204/final) |
| FIPS 204 §3.6.1（p. 12）、§5.1 算法 1（p. 17） | 密钥生成的 256 位种子须新鲜、由按 SP 800-90A/B/C 要求获批准的 RBG 产生。ML-DSA-44 强度下限为 128 bits，推荐至少 192 bits，落在两者之间时类别降为 1。种子长度和 hedged 签名阶段的 `rnd` 是不同观测。项目把强度界与批准及其他运行要求分别测试。 [随机源要求](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=22) · [密钥生成算法](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=27) |
| FIPS 204 §4 表 1–2（pp. 15–16）及 NIST IR 8547 正式版，2026-10-27，§2.1.1 和 §4.1.1 表 3 脚注 2（p. 16） | 表中的 ML-DSA-44 名义类别是 2。IR 8547 脚注记录批准 RBG 低于 192 bits 时降为 1，FIPS 204 §3.6.1 同时限定该分段的 128 bits 下限，两者可合读。IR 8547 表的经典强度栏描述参数集。项目将支持范围分别落成 `[128,192)` 和 `[192,+∞)` 两类事实，在两段均由有据的抗伪造评估支持原裁决。 [FIPS 204 表 1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=25) · [IR 8547 表 3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23) · [发布状态](https://csrc.nist.gov/pubs/ir/8547/final) |
| FIPS 204 §§5.2–5.4.1（pp. 17–21）及 IR 8547 表 3 后段 | 纯接口、标准 HashML-DSA 和应用层先散列是不同路径。前两种标准接口构造的签名输入有不同域分离。§5.4 对保留强度的散列路径规定批准的哈希或 XOF 及碰撞、第二原像强度，标准预哈希另涉及经验证模块。项目沿用更窄的原消息直接签署分支，预哈希事实保留独立用途。识别路径及确认配置仍需具体工程证据。 [纯接口与散列路径](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=28) · [IR 8547 预哈希段](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23) |
| FIPS 204 Potential Updates，Sheet1，2026-07-31，行 12、16–27 | 12 项潜在更正。行 17 修正内部消息变量，行 18 修文内链接，行 21 调整随机生成失败的表示，行 25 调整验证异常的返回值，行 27 调整表 1 重复次数和附录 C 循环界。核对后，本批用到的接口区别、随机源条件、类别分界和编码长度仍由正式正文支持。下载工作簿 SHA-256 `5bc93ce63bc647e6d1d456cb2d3a171426c15aca4a7a0e0edd40d08b7a34c793` 与冻结证据相符。 [工作簿](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx) |
| IR 8547 状态及勘误查找 | CSRC 正式页以 2026-10-27 为终版发布日期，2024 初稿已被取代。查阅正式页及 NIST 现行 PQC 发布目录，未见更改表 3 该脚注的单独勘误。采用上述正式印本。 [正式页](https://csrc.nist.gov/pubs/ir/8547/final) · [PQC 发布目录](https://csrc.nist.gov/projects/post-quantum-cryptography/publications) |

## 正式数据与契约

唯一改动的正式实体是 `ml-dsa-44`。四处范围都用 `signature_interface: pure-direct`、`keygen_rbg_approved_and_compliant: true` 及原强度界表达旧前提。`true` 的作用域限于实际密钥生成的随机源获批准并符合除独立强度界之外的运行要求，包括新鲜种子。逐项保留用途、属性、威胁、事实陈述、依据、等级和专化关系。 [正式实体](../../data/reviewed/entity/ml-dsa-44.yaml) · [局部契约、输入错误与 CLI 示例](../DATA_CONTRACT.md#ml-dsa-44-signature-pilot-inputs)

| 对象 | 旧命题的结构化去向及解释 |
|---|---|
| `ml-dsa-44-assessment` | 原消息直接签署及批准、合规、至少 128 bits 的密钥生成随机源，分别落在两个局部键和原 `rbg_strength.ge` 上。事实陈述继续说明评估以标准规定的使用条件为前提。 |
| `ml-dsa-44-category-1` | 原消息直接签署、批准随机源和 `[128,192)`。局部合规键也要求有证据的生成过程。备注跟随类别 1 范围，保留 FIPS 204 的下限和 IR 8547 的降档解释。 |
| `ml-dsa-44-category-2` | 原消息直接签署、批准随机源和 `[192,+∞)`。局部合规键也要求有证据的生成过程。备注跟随类别 2 范围，保留 192 bits 是对产生新鲜种子的随机源的推荐值。 |
| `ml-dsa-44-qs` | 与评估事实共用完整范围，保留 `quantum-safe`、`M-QS-001`、`ml-dsa-44-assessment` 及原理由。两段类别事实属于各自的支持范围。`M-QV-002` 比较行中的 `excluded` 只表示类别值不落在 `<1 category`，即使输入缺项，也可能列出该检查行。以 `definitions[].applicability` 和裁决适用性判断当前场景。 |

`ml-dsa-44-prehash` 及原补证备注对两条散列路径保留原有证据界限，签名原消息的肯定裁决对它们排除。`ml-dsa-44-family-parameter` 继续是 `reuse: false` 的专化。消费者需自行检查来源、类型、取值和单位。CLI 对合法 JSON 字符串 `"true"`、未知枚举以及错误的 `bytes` 单位均解析成功并以 `excluded` 返回，格式缺少 `unit` 的对象则退出 1。旧句回放有一项兼容性变化，`COND-02` 从 `matched` 改为 `conditional`，与 `COND-01` 同样要求两个局部键。`COND-03` 继续排除。已掌握同义证据的调用方改传结构化观测后，可取得同一裁决及其原依据。 [历史用例](../../tests/query-contract/phase1/scenarios.mjs) · [T3c 回归](../../tests/query-contract/t3c-mldsa44.test.mjs)

## 历史迁移和实际版本影响

起点 `codex/phase1-t3c-mldsa44` 的 `8ea544fa4c3dfbdedd11f539bb7eb90a45a863b0244128845bf47dd792a45b61` 工作区干净。T3b 已验数据提交 `4dc0d5a14f97e0fb260d50444c5cb637a0873ede97a5283efcf978b376d18a1f` 是祖先，派单只增改文档。改正式文件前，重放 `--expect t3b` 并保存完整公开导出，从已验提交重建后逐字节比对。以下四版 Schema 均为 `0.6.0`，方法学均为 `0.3.0`，判据摘要均为 `sha256:a70614c1a1369938b6356a16317e167e8dbbdefa4937b4fbca629a594bbdfe27`。 [T3b 冻结重建脚本](../../scripts/release/rebuild-hmac-snapshot.mjs)

| 版本 | 字节 | `release.data_revision` 的 SHA-256 | 原始字节 SHA-256 |
|---|---:|---|---|
| T1 | 1,820,034 | `13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa` | `5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e` |
| T3a | 1,819,114 | `ee23c27558c1e58e49c7ba385843b14b7967893ddc71413aea8f17f313662c42` | `bba1c5c53c8b8eabfdeac9320fe7089a0a1ed8a93f5103c51f269338c19d7a11` |
| T3b | 1,818,310 | `6ebece1ab33432366eb43b2793c38ee4a19c541b8720bac9215dc98bceb985ee` | `f93038bc6864f7680b1d8ba5549bb96f6b860a414b3cef92e1141108d5f1f6c1` |
| T3c | 1,818,037 | `0369553b8d85547da251ce499f68cf18b21784808785db12db58d6ce0843891f` | `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f` |

`c16ee07` 的 `ml-dsa-44-qs` 历史范围含两条原句，经现有审核器归一还含 `rbg_strength ≥128 bits`。台账把两条原句的移除登记为 `scope-change`。保留旧范围内同时满足结构化两键的交集，撤回 `旧范围 except {pure-direct 且 true}`。审核器证明两个部分不相交、穷尽旧范围，且撤回部分无重叠的现行裁决。仅有旧句的输入观察不完整，当前结果仍为条件分支。若旧句与结构化观测明确冲突，则排除。历史记录的裁决、事实和参数迁移审核共 88 个实体、367 条事实、83 条裁决、93 个裁决分支、9 项历史参数规则，零错误。原 A8 用 `527e93a` 的 0.5.0 公开导出独立重放。 [迁移台账](../../releases/migration-0.5.0.json) · [原审核器](../../scripts/audit-migration.mjs)

完整 T3b/T3c 对比列出 7 项变化，分别是 ML-DSA-44 的实体备注及相关事实出处视图、3 个事实范围、2 个类别数值检查范围、1 个直接裁决范围及出处视图。总数保持 216 个实体、838 条事实、144 个数值检查、236 条直接裁决，分别有 215、835、142、235 项逐项一致。350 条证据、6 条判据、83 条绑定、41 条投影、199 条参数记录及完整 `evidence_usage` 逐字段一致。FIPS 204 相关证据反查为 20 个事实、3 条裁决和 0 条投影，IR 8547 为 46、15、0，两个反查均只有本实体的 3 个事实和 1 条裁决受影响。 [完整比较生成脚本](T3c-release.mjs) · [紧凑处置附件](../../releases/0.6.0/ml-dsa-44-dispositions.json)

实际对比校验了旧版全部 236 条直接裁决及 41 条投影的范围分区。本裁决用同 ID 承接交集，旧版余集单列撤回，候选余集即由结构化证据取得的新增命中。附件给出 `matched → conditional`、`matched → excluded`、两版均 `matched`、`conditional → matched` 四组实测和各自的完整输入。判据队列三个项目中，两个数值检查保留排除结果。定性 `M-QS-001` 仍由人工复核，本文记录执行者的原文复核，等待负责人独立核定。 [处置附件](../../releases/0.6.0/ml-dsa-44-dispositions.json)

## 试点的采集能力和成本

工程证据要求来自对标准、输入定义及调用场景的分析。本批没有取得或观测实际部署、密钥生成事件、供应商远程证明或扫描器覆盖率。回归与版本对比的输入全部为构造实验，证明的是给定输入时的契约行为。

| 观测 | 可独立采集的候选信息 | 人工确认或外部证据 | 定义与持续维护 |
|---|---|---|---|
| `signature_interface` | 在可见源码中追踪签名入口和参数来源，或在已插桩调用链将源消息、散列步骤和实际签名操作关联。协议字段或机制标识可提示标准预哈希，纯 API 符号本身只能确认入口。 | 动态派发、跨进程或插件、远程签名、封装后的原消息来源及仅可见内部代表值的路径，需要应用方证据或执行记录。观测须覆盖同一操作和所用密钥。 | 库内为一个枚举、三种值、四处适用范围及两处随范围说明。消费端需按 API 和版本维护入口映射、数据流或追踪规则，升级后复核实际分流。已有完整可审计调用链时适合用作复用候选。 |
| `keygen_rbg_approved_and_compliant` | 在可见环境读取模块标识、版本、配置、模式和生成事件的非秘密元数据，按密钥 ID、生成时间和事件 ID 建立关联。已有可验证签名的模块证明时，可自动核验其中明确覆盖的字段。 | 模块批准范围及批准模式、实际 RBG 和生成事件的绑定、种子新鲜性的流程或证明、密钥导入来源和外部 HSM/KMS 的可见性均需逐案核实。证书只能支持其声明覆盖的模块与配置。未知时省略，明确违反才报 `false`。独立的 `rbg_strength` 仍需验证运行配置的强度。 | 库内一个布尔和四处适用范围，批准与运行合规均需成立。消费端成本集中在跨日志或供应商证明关联、证书与配置版本跟踪、密钥轮换或导入的重新取证，以及证明过期后的降级处理。布尔值压缩了结果，证据记录仍需分别保存这两项依据。 |

本库已完成的维护工作量包括两项局部定义、四处范围、两处备注、一项历史裁决迁移、九项试点回归和一次全库版本对比。扫描集成和每次资产取证耗时未实测。接口枚举适合在其他变体拥有同义接口、明确原消息来源且有可复验样本时重新审议。随机源布尔仅适合生成要求、证据来源和核实责任相同的范围。不同变体的生成要求、数值门槛和类别分段逐份查证，构造实验不足以支持普遍自动采集。建议维护为本实体局部契约，将复用决定留给负责人，第一阶段按原排期优先 T4。

## 检查与复验

| 检查 | 实测结果 |
|---|---|
| T1、T3a、T3b、T3c 的 `check:phase1` | 每版 41 场景，零意外差异。T1 按冻结预期留 13 个目标偏差，T3a 留 4 个，T3b 和 T3c 只留 `PQC-02`、`COND-04`。T3c 共有 41 项预期字段变化，其中本批新增 4 项。56 项身份分布 45/8/3，18 个变体均唯一定位且裸族均 `no-decision`，98 族覆盖分布 59/29/0/10。 |
| 候选两入口与错版负例 | 源数据和 T3c 公开快照入口的报告逐字节一致。T3b 预期查 T3c 及 T3c 预期查 T3b 均退出 1，精确报告 `COND-01` 一项和 `COND-02` 三项差异。历史错版、损坏文件和其他 Phase 1 负例继续通过。 |
| 用途、阈值与条件回归 | 六个强度点分别覆盖完整输入、逐项与两键缺失、明确否定、两种散列路径、错误用途/属性/威胁、原句回放。四份合法内存副本分别移除一个键、抬高最低值或错移类别分界，均被断言识别。三个契约 CLI 示例实际返回 `matched`、`excluded`、`conditional`。 |
| `npm run check`，含原 A8 | 566 个记录、838 条事实与 236 条裁决校验通过，106/106 测试通过，0 失败、0 跳过，含两项 A8 与仓库链接检查。A8 原始导出为 1,091,381 字节，SHA-256 `c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e`。 |
| `npm run check:release` | 迁移零错误，10 次演练通过，25 项文件校验和一致。02 各变体、03、04 各有两项既有 DSA 演练个审。 |
| 实际版本比较与回执 | 两个完整公开快照校验通过。比较器列 7 项变化及 3 项判据复核，完整处置校验输出 `Release review reconciled.`，生成摘要与提交附件逐字节一致。 |
| Git | `git diff --check`、暂存清单、`git diff --cached --check` 和提交边界检查。仅本批成果进入当前本地分支。 |

以下从仓库根目录运行，复用 Node.js 24.22.3、npm 11.19.1 和原依赖。

```powershell
New-Item -ItemType Directory -Path dist/t3c-local,dist/t3c-local/a8
node docs/reviews/T3a-baseline.mjs dist/t3c-local/t1.json
node docs/reviews/T3b-baseline.mjs dist/t3c-local/t3a.json
node docs/reviews/T3c-baseline.mjs dist/t3c-local/t3b.json
node -e 'const p=require("node:child_process");require("node:fs").writeFileSync("dist/t3c-local/t3c.json",p.execFileSync(process.execPath,["scripts/export-public.mjs"],{maxBuffer:8388608}));'
Get-FileHash dist/t3c-local/t1.json,dist/t3c-local/t3a.json,dist/t3c-local/t3b.json,dist/t3c-local/t3c.json
foreach ($v in 't1','t3a','t3b','t3c') {
  npm run --silent check:phase1 -- --expect $v --snapshot "dist/t3c-local/$v.json" > "dist/t3c-local/phase1-$v.json"
  if ($LASTEXITCODE -ne 0) { throw "Phase 1 replay failed for $v" }
}
npm run --silent check:phase1 -- --expect t3c > dist/t3c-local/phase1-source.json
node -e 'const fs=require("node:fs");require("node:assert/strict").deepEqual(fs.readFileSync("dist/t3c-local/phase1-source.json"),fs.readFileSync("dist/t3c-local/phase1-t3c.json"));'
npm run --silent check:phase1 -- --expect t3b --snapshot dist/t3c-local/t3c.json
if ($LASTEXITCODE -ne 1) { throw 'Expected T3b assumptions to fail against T3c' }
npm run --silent check:phase1 -- --expect t3c --snapshot dist/t3c-local/t3b.json
if ($LASTEXITCODE -ne 1) { throw 'Expected T3c assumptions to fail against T3b' }
node scripts/review-release.mjs dist/t3c-local/t3b.json dist/t3c-local/t3c.json
node docs/reviews/T3c-release.mjs dist/t3c-local/t3b.json dist/t3c-local/t3c.json dist/t3c-local/receipt.json > dist/t3c-local/summary.json
node scripts/review-release.mjs dist/t3c-local/t3b.json dist/t3c-local/t3c.json dist/t3c-local/receipt.json
node -e 'const fs=require("node:fs");require("node:assert/strict").deepEqual(fs.readFileSync("dist/t3c-local/summary.json"),fs.readFileSync("docs/reviews/T3c-release.json"));'
git archive --format=tar --output=dist/t3c-local/a8-input.tar 527e93a data schemas scripts methodology
tar -xf dist/t3c-local/a8-input.tar -C dist/t3c-local/a8
node -e 'const p=require("node:child_process");require("node:fs").writeFileSync("dist/t3c-local/a8.json",p.execFileSync(process.execPath,["scripts/export-public.mjs"],{cwd:"dist/t3c-local/a8",maxBuffer:8388608}));'
Get-FileHash dist/t3c-local/a8.json
$env:PQC_OBSERVATION_BEFORE = (Resolve-Path dist/t3c-local/a8.json).Path
$env:PQC_OBSERVATION_AFTER = (Resolve-Path dist/t3c-local/t3c.json).Path
npm run check
Remove-Item Env:PQC_OBSERVATION_BEFORE,Env:PQC_OBSERVATION_AFTER
npm run check:release -- dist/t3c-local/rehearsal
git diff --check
git diff --cached --check
```

`dist/t3c-local` 用于基线、当前快照、A8 最小源码子集、NIST 工作簿、完整回执、检查日志及演练。核验完成且相关进程退出后清理该目录。提交保留复验脚本、紧凑处置附件和本文。

## 交接

本批原文可取得，FIPS 204 与 IR 8547 在各自适用范围内可合读，迁移分区已完整证明。请负责人独立核定窄场景证据、旧句兼容性处置及两个键的复用取舍。散列路径判级、真实部署采集覆盖率和其他变体仍在试点范围外。
