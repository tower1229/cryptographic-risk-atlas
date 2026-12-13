# 独立读取 public.json

使用 Node.js 24。示例面向 Schema 0.6.0、方法学 0.3.0 的 T3c 公开包。先从可信渠道取得已校验的包，再以原始字节校验 SHA-256。T3c 文件为 1,818,037 字节，摘要为 `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`。示例只检查版本及实际用到的连接与谓词。公开发布方负责完整结构、范围一致性和数据摘要校验。 [数据契约](../../docs/DATA_CONTRACT.md) · [T4 复验回执](../../docs/reviews/T4.zh-CN.md)

## 从空目录运行

下例使用 PowerShell 7。在空目录放入 `run.mjs`、`read-public.mjs`、已校验的 `public.json` 及 `fixtures/` 中的两个 `*.input.json`。运行时只需这五个文件与 Node.js 24。命令中的文件路径均相对于该目录。

```powershell
Get-FileHash public.json -Algorithm SHA256
node --permission --allow-fs-read=. run.mjs public.json rs256.input.json
node --permission --allow-fs-read=. run.mjs public.json kem-conflict.input.json
```

RS256 的完整输入如下。该构造样本给出 2047 bits 的模长，输出适用的 `weak` 投影、原裁决、绑定路径、判据和文献定位。`normative.required_modulus_length` 单列注册要求。[RS256 输入](fixtures/rs256.input.json) · [固定输出](fixtures/rs256.output.json)

```json
{
  "value": "RS256",
  "namespace": "iana.jose.alg",
  "view": "risk",
  "observations": {
    "use": "digital-signature",
    "property": "signature-authenticity",
    "when": { "observed_modulus_length": { "eq": 2047, "unit": "bits" } }
  }
}
```

只把模长改成 2048 bits，等值分支会变为 `conditional`，缺少的前提是威胁，`applicableDecisions` 为空。

```powershell
$input2048 = Get-Content -Raw rs256.input.json | ConvertFrom-Json
$input2048.observations.when.observed_modulus_length.eq = 2048
$input2048 | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8NoBOM rs256-2048.input.json
node --permission --allow-fs-read=. run.mjs public.json rs256-2048.input.json
```

第二项输入有意回填文字前提，复现明知实测 `k=4 count` 的 ML-KEM-768 构造样本。输出保留 768 身份、规范 `3 count`、实测 `4 count` 及事实出处，停止于 `conflict`。 [固定输入](fixtures/kem-conflict.input.json) · [固定输出](fixtures/kem-conflict.output.json)

## 输入与输出

- `value` 支持精确实体 ID、名称和注册值。RS256 风险查询需明确给出 `iana.jose.alg`。已证实的注册协议单列为 `identity.registryProtocol`。显式协议观测优先。裸名称有多个候选时保留候选。
- `observations` 受理 `use`、`property`、`protocol`、`stage`、`threat` 和 `conditions`。公开范围中的字段值须精确匹配，允许事实给出一组选项。文字条件只接受逐字确认，且要求调用者有实际依据。缺少结构化键时仍按缺项返回。
- `observations.when` 受理该场景用到的参数。模长、RBG 强度用正整数 `bits`，ML-KEM-768 的 `k` 用正整数 `count`，SLH-DSA 的 `log2_messages_per_key` 用非负有限 `log2-count`。数值观测只接受 `{"eq": 数值, "unit": "单位"}`。公开的必要谓词支持同单位 `eq/lt/le/gt/ge` 合取。成员和族使用精确 `parameter_set` 字符串。ML-DSA-44 接受本地 `signature_interface` 枚举和 `keygen_rbg_approved_and_compliant` 布尔值；强度单独检查。 [局部观测来源](../../docs/DATA_CONTRACT.md#ml-dsa-44-signature-pilot-inputs)
- `identity` 展示名字候选、选中身份和族域/专化证据。成员到族的 `reuse:false` 专化只定位。规范参数列于 `normative`、成员定位及投影的 `origin.fixed`。资产观测保留在 `input`。缺少 k 时显示 `unmeasured`，其余前提照常判断。
- `branches` 中 `missing` 是仍需的输入，`conflicts` 是明确不符合的输入。`recordedStatus` 是公开记录的等级，`applicableDecisions` 只列适用分支。正式 `to-confirm` 保留问题和所需依据。判据、依据、投影来源和 URL 可从分支追查。`categoryFacts` 仅展示 ML-DSA-44 类别事实的独立适用性。
- `{"value":"rsa-signature-fips186","view":"policy"}` 读取该实体的机构原文、适用范围、版本及出处。政策视图列出发布陈述，部署适用性需按其范围另行核实。
- 格式无法读取时命令退出 1。合法 JSON 查询返回 JSON，其中 `status` 报告匹配、待定、排除或停止原因。调用方应检查它和 `applicableDecisions`。条件分支、未决问题或其他停止状态均无肯定安全结论。

## 范围

签署合规、观测采集和完整资产校验由调用者负责。示例覆盖 T4 的 JOSE RS256、RSA 政策、三个 PQC 族的身份定位和窄分支读取。专化固定的参数集仅用于身份检查。公包缺少可用域、路径、依据或定位时，结果保留停止原因。无法解释的必要条件也会停止。

数值判据检查 `criterion_checks`、反查 `evidence_usage`、其余参数事实与 `parameters` 汇总、备注、运行假设、审核元数据、来源反推和完整查询别名查找均在示例范围之外。示例直接读取所需事实、判据与绑定；不会重新计算裁决或推断文本蕴含。集合谓词 `in`、范围减法 `except` 和其他查询族需要另行实现。已记录的证据 URL 仅输出为文本。

仓库参考 CLI 和独立读包器各有返回契约。对同一 ML-KEM-768 固定规格冲突，参考 CLI 的风险覆盖为 `invalid-parameter`，独立读包器的 `status` 为 `conflict`，两侧均保留选中的身份和冲突来源，适用分支为空。独立示例对超出试点范围的输入可能返回停止状态。 [入口对照与可运行样例](INTEGRATION.zh-CN.md)
