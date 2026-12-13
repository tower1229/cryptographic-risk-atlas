# 用公开包接入扫描结果

准备 Node.js 24、`public.json` 和同目录的 `read-public.mjs`。本文对应当前公开数据，Schema `0.6.0`、方法学 `0.3.0`。从可信渠道取得公开包，校验 1,818,037 字节及 SHA-256 `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`。下文的构造样本可离线运行。 [固定输入与命令行示例](README.md)

## 选择入口并处理返回值

| | 随包读包器 | 仓库参考 CLI |
|---|---|---|
| 输入 | `readPublic(snapshot, {value, namespace?, view?, observations?})`。示例可经 `node examples/public-reader/run.mjs public.json request.json` 接收 JSON。 | 在有依赖的仓库中运行 `node scripts/lookup.mjs --snapshot public.json --view risk <value> [namespace]`，用选项传用途、性质、协议、威胁、模长、参数和经核实的文字前提。省略 `--snapshot` 则查询当前源码数据。 |
| 解释结果 | 分别读 `identity`、`status` 和 `applicableDecisions`。用 `branches[].missing` 补采。分支的 `recordedStatus` 是库内等级。 | `status` 是名称查找结果，`identification` 另可为 `restricted`。用 `decision_coverage`、`decisions[].applicability`、`applicability_details.requirements` 与 `excluded_decisions` 判断范围。 |
| 支持范围 | RS256 风险、FIPS RSA 签名政策、ML-KEM／ML-DSA／SLH-DSA 的成员和窄分支。支持有限的观测键、数量谓词和专化，遇到 `in` 或 `except` 等超出实现范围的必要谓词保留停止状态。按读到的连接查证据，完整快照校验由发布方做。 | 查询全库及已评审投影，支持域值、选中成员的 `parameter_set` 矛盾、范围排除与定义等。未知业务字段和观测来源仍由调用方核实。CLI 在 `--snapshot` 路径做完整快照校验。 |
| ML-KEM-768 | 族名加规范参数名可定位成员。对实测 `k` 检查单位及固定规格。编码长度直传返回 `unsupported`，可在自己的适配器另查尺寸事实。 | 族名加精确参数集通过公开专化定位成员。实测 `k=4 count` 返回 `parameter_checks[].result: conflict`、`decision_coverage: invalid-parameter` 和空裁决。查看 `observation_checks` 与 `unchecked_parameters` 确认实际只做了哪些比较。 |

只对有证据且范围命中的资产展示裁决。`conditional` 继续补采，`excluded` 表示这些分支不适用，`no-decision` 保留无裁决。遇到 `unresolved-identity`、`invalid-parameter`、`conflict`、`unsupported`、`unverified` 或 `invalid-input` 时保留原值和停止原因。命中 `to-confirm` 时转交 `question`、`resolution_needed` 和依据。以上状态均不足以产生肯定安全结论。

将原始资产 ID、字段值和来源与查询结果一并保留。RSA 模长从同一密钥的整数 `n` 取实际位长。注册下限是规范值，JWS 标签和密钥类型冲突应先在适配层处置。沿适用的分支读取 `criteria`、`basis` 及各事实的 `sources`，有投影时另存 `origin.decision`、`origin.path` 和绑定依据。政策查询返回机构表述及作用域。是否适用于某条资产由维护者结合辖区、操作阶段与时间判断。

## 仓库参考 CLI

以下命令从源仓库运行，使用 PowerShell 7。受控正例沿用冻结场景的完整输入。实际接入时，只断言已有独立依据的前提。可在每条命令上加 `--snapshot public.json` 查询同版公开快照。

```powershell
$scope = @('--view', 'risk', '--use', 'key-establishment', '--property', 'shared-secret-confidentiality')
$member = @('--param', 'parameter_set=ML-KEM-768', 'ML-KEM')
$complete = $scope + @(
  '--threat', 'An adversary with access to a quantum computer.',
  '--condition', 'Uses the ML-KEM-768 parameter set and operating requirements in FIPS 203. The security assessment depends on cryptographic assumptions including Module-LWE.',
  '--param', 'rbg_strength={"eq":192,"unit":"bits"}'
)
node scripts/lookup.mjs @complete --param 'k={"eq":3,"unit":"count"}' @member
node scripts/lookup.mjs @scope @member
node scripts/lookup.mjs @complete --param 'k={"eq":4,"unit":"count"}' @member
node scripts/lookup.mjs @complete --param 'asset_tag=demo' @member
```

四条依次得到 `matched`、`conditional`、`invalid-parameter` 和带 `unchecked_parameters: ["asset_tag"]` 的 `matched`。最后一条省略 `k`，因此没有该项实测比较。参考 CLI 的检查以公开域、固定规格和当前分支谓词为限。观测采集和字段的业务验证由调用方负责。

## 可运行的接入样例

从使用者目录根部运行随包的 [integration-demo.mjs](integration-demo.mjs)。在源仓库中可把最后一个实参换为验证后的快照路径，并授予该路径读取权限。示例以 1536 位 RS256 展示查询与来源，以 ML-KEM-768 展示旁路尺寸核对。预期包括 `weak`、四条独立政策、尺寸一致／缺项／本地冲突，以及独立的向量冲突。

```powershell
node --permission --allow-fs-read=. examples/public-reader/integration-demo.mjs public.json
```

- **ML-KEM。** `parameter_set` 使用公开域中的精确值，裸族不默认选成员。长度来自去掉文本编码与容器封装后的原始公钥或密文字节。1184／1088 是 768 的规范尺寸，缺失时留待补采，冲突时在适配层停止资产判级。规范 `k=3 count` 表示向量规格。只有已核实属于该实现的向量结构才可提交 `k` 观测。即使尺寸和向量都一致，仍需本次评估的威胁、实际 RBG 强度，以及有据的 FIPS 203 运行要求和研究假设。保留返回的复合前提待确认。
- **ML-DSA-44。** 上例四项依次为 `conditional`、`matched / quantum-safe`（类别 1）、`conditional`、`excluded`。调用链需追到实际签名事件和原始消息，区分 `pure-direct`、标准 `prehash` 与 `application-prehashed`。按可信且非空的事件、密钥与模块模式标识关联记录，核对审批、种子、强度和调用链的来源引用。关联失败时省略受影响的键，保留独立证实的其余键。确认同一密钥生成的批准模式、适用要求及新鲜种子，并单独证实 `rbg_strength`。缺证据时省略；同范围有明确否定证据时传布尔 `false`。示例中的 `keyReview` 表示这些检查已经完成的构造结果。
