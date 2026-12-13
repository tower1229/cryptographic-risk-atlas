# 用公开包接入扫描结果

准备 Node.js 24、`public.json` 和同目录的 `read-public.mjs`。本文对应 T3c 数据，Schema `0.6.0`、方法学 `0.3.0`。从可信渠道取得公开包，校验 1,818,037 字节及 SHA-256 `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`。下文的构造样本可离线运行。 [固定输入与命令行示例](README.md)

## 选择入口并处理返回值

| | 随包读包器 | 仓库参考 CLI |
|---|---|---|
| 输入 | `readPublic(snapshot, {value, namespace?, view?, observations?})`。示例可经 `run.mjs public.json request.json` 接收 JSON。 | 在有依赖的仓库中运行 `node scripts/lookup.mjs --snapshot public.json --view risk <value> [namespace]`，用选项传用途、性质、协议、威胁、模长、参数和经核实的文字前提。省略 `--snapshot` 则查询当前源码数据。 |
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

把以下代码保存为与读包器同目录的 `integration-demo.mjs`，从该目录运行 `node --permission --allow-fs-read=. integration-demo.mjs`。示例以 1536 位 RS256 展示查询与来源，以 ML-KEM-768 展示旁路尺寸核对。预期包括 `weak`、四条独立政策、尺寸一致／缺项／本地冲突，以及独立的向量冲突。

```javascript
import { readFileSync } from 'node:fs';
import { readPublic } from './read-public.mjs';

const snapshot = JSON.parse(readFileSync('public.json', 'utf8'));
const query = (value, observations) => readPublic(snapshot, { value, observations });
const qty = (eq, unit) => ({ eq, unit });
const rsa = readPublic(snapshot, {
  value: 'RS256', namespace: 'iana.jose.alg',
  observations: { use: 'digital-signature', property: 'signature-authenticity',
    when: { observed_modulus_length: qty(1536, 'bits') } },
});
const signature = rsa.branches.find((branch) => branch.applicability === 'matched');
const policy = readPublic(snapshot, { value: 'rsa-signature-fips186', view: 'policy' });
console.log(JSON.stringify({ risk: rsa.applicableDecisions, origin: signature.origin.path,
  direct: signature.origin.decision, criteria: signature.criteria.map(({ id }) => id),
  bindingSources: signature.origin.bindingBasis.flatMap(({ sources }) => sources),
  basis: signature.basis, policy: policy.policy.map(({ institution, scope, original_status }) =>
    ({ institution, scope, original_status })) }));

const kemScope = { use: 'key-establishment', property: 'shared-secret-confidentiality' };
const configuredProfile = '768'; // Keep the inventory value alongside the canonical request.
const domain = snapshot.entities.find(({ id }) => id === 'ml-kem').facts
  .find(({ parameter_domain }) => parameter_domain?.parameter === 'parameter_set');
const profile = domain.parameter_domain.allowed_values.find((name) => name === 'ML-KEM-' + configuredProfile);
if (!profile) throw new Error('Unknown ML-KEM profile');
const member = query('ML-KEM', { ...kemScope, when: { parameter_set: profile } });
const explicit = query('ML-KEM-768', kemScope);
const measured = (slots) => query('ML-KEM-768', { ...kemScope, when: { k: qty(slots.length, 'count') } });
const sizes = snapshot.entities.find(({ id }) => id === member.identity.selected).facts
  .find(({ id }) => id === 'ml-kem-768-encoded-sizes');
const localLengths = (publicKeyBytes, ciphertextBytes) =>
  Object.entries({ encapsulation_key_size: publicKeyBytes, ciphertext_size: ciphertextBytes })
    .map(([name, observed]) => {
      const expected = sizes.values[name].eq;
      return { name, observed, expected, unit: 'bytes', fact: sizes.id, sources: sizes.evidence,
        comparison: observed === undefined ? 'unmeasured' : observed === expected ? 'consistent' : 'conflict' };
    });
console.log(JSON.stringify({ selected: [member.identity.selected, explicit.identity.selected], path: member.identity.specialization.path,
  risks: [member.status, explicit.status], kFromFormat: explicit.normative.k.comparison,
  lengthCases: [localLengths(1184, 1088), localLengths(1184), localLengths(1185, 1088)],
  observedK: [measured([0, 1, 2]).status, measured([0, 1, 2, 3]).status] }));

const signatureScope = { use: 'digital-signature', property: 'signature-unforgeability',
  threat: 'An adversary with quantum computing capabilities.' }; // Analyst scenario.
// These are constructed results of engineering checks, with their original IDs.
const event = { id: 'sign-1', key: 'key-1' };
const callReview = { event: 'sign-1', interface: 'pure-direct', ref: 'trace-1' };
const keyReview = { key: 'key-1', approvedAndCompliant: true, strengthBits: 128, ref: 'keygen-1' };
const linked = (left, right, ref) => typeof left === 'string' && left.trim() &&
  left === right && typeof ref === 'string' && ref.trim();
function assessDsa(call, generation) {
  const when = {};
  if (linked(event.id, call?.event, call?.ref)) when.signature_interface = call.interface;
  if (linked(event.key, generation?.key, generation?.ref)) {
    when.keygen_rbg_approved_and_compliant = generation.approvedAndCompliant;
    when.rbg_strength = qty(generation.strengthBits, 'bits');
  }
  const result = query('ML-DSA-44', { ...signatureScope, when });
  return { when, status: result.status, decisions: result.applicableDecisions,
    categories: result.categoryFacts.filter((fact) => fact.applicability === 'matched').map(({ value }) => value.eq) };
}
console.log(JSON.stringify({ dsa: [
  assessDsa(), assessDsa(callReview, keyReview), assessDsa(callReview, { ...keyReview, key: 'key-2' }),
  assessDsa({ ...callReview, interface: 'application-prehashed' }, keyReview),
] }));
```

- **ML-KEM。** `parameter_set` 使用公开域中的精确值，裸族不默认选成员。长度来自去掉文本编码与容器封装后的原始公钥或密文字节。1184／1088 是 768 的规范尺寸，缺失时留待补采，冲突时在适配层停止资产判级。规范 `k=3 count` 表示向量规格。只有已核实属于该实现的向量结构才可提交 `k` 观测。即使尺寸和向量都一致，仍需本次评估的威胁、实际 RBG 强度，以及有据的 FIPS 203 运行要求和研究假设。保留返回的复合前提待确认。
- **ML-DSA-44。** 上例四项依次为 `conditional`、`matched / quantum-safe`（类别 1）、`conditional`、`excluded`。只有浅日志时省略三个键。调用链需追到实际签名事件和原始消息来源，明确区分 `pure-direct`、标准 `prehash` 与 `application-prehashed`。密钥生成记录需归属同一密钥，确认模块、批准模式、适用运行要求及新鲜种子，并单独证实 `rbg_strength`。缺证据时省略，已有同范围明确否定证据时传布尔 `false`。验证审计记录和标识的真实性及归属是调用方责任。示例中的 `keyReview` 表示这些检查已经完成的构造结果。
