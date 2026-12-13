# T5a 独立下游离线集成试用

2026-12-13，由未参与前序数据库设计、采集或查询示例开发的独立 Codex 会话执行。试用使用构造的扫描观测和审计记录。执行中验证的是读包和适配行为，生产采集准确性、真实模块合规性和部署适用性均待验。

交付包可以支持三组试用中的身份识别、范围判断和证据追溯。RS256 有可直接追溯的风险结果，ML-DSA-44 能消费有充分来源的结构化观测。ML-KEM-768 的常见编码长度需要用公开事实在适配层另行核对，普通设备清单也不足以提供其风险裁决所需的 RBG 与运行证据。

## 起点、材料和复跑

- Windows，PowerShell 7.7.0，Node.js v24.22.3。起始分支 `codex/phase1-t5a-trial`，Git SHA-256 提交 `aafd9382d1ad2a5c7960c80cf389e450fce1519ba3e1532cca237da53179081a`，`git status -sb` 显示工作区干净。复用当前检出和随包读包器。
- `dist/t5a-intake/` 已有 16 个文件。派单标明来自 `6feaabbee22d95972a08edf0df42dbf30843aafa294f60b9975a36a902c2b0f4`。本次核对 `public.json` 原始长度 1,818,037 字节，SHA-256 为 `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`。试用前后逐文件哈希相同，原包留在本机。
- 公开包为 Schema `0.6.0`、方法学 `0.3.0`。`release.data_revision` 为 `sha256:0369553b8d85547da251ce499f68cf18b21784808785db12db58d6ce0843891f`，`release.criteria_revision` 为 `sha256:a70614c1a1369938b6356a16317e167e8dbbdefa4937b4fbca629a594bbdfe27`。这两个值照录自包头，文件完整性使用上面的原始字节摘要核对。
- 事先已知任务场景，以及扫描器可以读取协议标签、统计解码长度和关联审计记录的基本做法。使用的帮助限于任务单、派单、环境指令、包内示例、契约、修订说明和公开数据。读包直接调用随包 `readPublic`。无需额外人员、依赖、仓库源码或外部请求，也未接触真实密钥或生产配置。文献 URL 和定位只核对包内记录。

从仓库根目录运行下方命令，输出到标准输出。末尾参数改为 `first` 可复跑首轮。

```powershell
node --permission --allow-fs-read=dist/t5a-intake --allow-fs-read=docs/reviews/T5a docs/reviews/T5a/trial.mjs dist/t5a-intake final
```

读取权限仅授予交付包和本批自建目录。实际探针显示两个目录可读，试读目录外的 `docs/tasks/T5a.md` 被 Node 以 `ERR_ACCESS_DENIED` 拒绝，文件写权限、子进程、Worker 和网络权限均未授予。保存结果时由 PowerShell 从进程外重定向。两次独立重跑的最终输出与保存文件逐字节一致，SHA-256 为 `8cd186180ac979b2ad0281fb1a7e82969774f02a3fd9257a5597a829d47a1234`。首轮也可逐字节复现，其输出 SHA-256 为 `cc3b02cb62b6cbb9df4d10be38f06462b4d9f81958d17836a71a1b6a9b5de37d`。

## 观测设计与执行顺序

1. 阅读任务单后、打开包内示例前，先定义三条扫描资产、数据来源和验收条件。JWS 解析器提供签名标签和场景，独立密钥清单可提供模长；设备清单提供型号或族配置，编码采集器报告解码后的字节数；签名事件通过事件 ID 和 key ID 与调用链、密钥生成记录关联。资产的生产运行前提、实际随机源和研究假设当时不可知。验收要求保留未知和冲突、每个对照只改一处原始观测、至少一条结果可追到同版证据。 [原始清单](T5a/observations.json)
2. 先读公开读包器的 README 和入口 `run.mjs`，以自拟清单发出 13 个请求，保存请求和实际返回。规范 `k`、最低模长、方法学判据和风险所需前提均未回填到观测。 [首轮结果](T5a/first-results.json)
3. 再读包内契约、修订说明及读包器实现，按公开包事实修订转换。补充 7 条单字段变体和一个独立威胁情景，保留首轮清单。实验用威胁记在 `analystThreats`，不要当作扫描器发现。查询的用途和性质是评估目标。缺值省略，数值用 `{eq, unit}`，只从可关联的来源记录导出布尔值或枚举。 [补充观测与情景](T5a/second-pass.json) · [适配代码](T5a/adapter.mjs)
4. 最终报告包含 21 行资产情形、1 个长度直传探针和 1 个政策查询。读包器的原始状态、分支缺项、冲突与适用结果放在 `reader`，扫描工具的处置放在 `disposition`。`lengthCheck` 是本地编码检查，`traces` 保留实际命中结果的版本内证据。 [最终结果](T5a/results.json)

`conditional` 表示还有必要输入，`excluded` 表示给定输入与评估范围不符。两者的空 `applicableDecisions` 均应保留为无可用资产裁决。`recordedStatus` 仍可描述某个公开分支。项目另有正式 `to-confirm` 裁决用于已评审的开放问题，本批实际结果未命中该状态。

### 首轮得到的结果与调整依据

| 首轮用例 | 实际返回 | 调整依据 |
| --- | --- | --- |
| `jose`、`jose-modulus` | 均为 `conditional`。3072 bits 排除短模长和等于 2048 bits 的分支，剩余分支缺威胁。 | 保留原始查询的未知项。另做显式 CRQC 情景，以及不同于固定样本的 1536 bits 观测。 |
| `jose-other-context`、`jose-conflicting-key-type` | 显式 `tls` 使全部 JWS 投影 `excluded`。`keyType=EC` 当时未送入，读包结果与 3072 bits 原案相同。 | 上游来源冲突在适配层拦截，保留原字段与原因。 |
| `kem`、`kem-partial`、`kem-conflict` | 直接型号均选中 `ml-kem-768`，均为 `conditional`，`k=unmeasured`。缺密文长度和公钥长度矛盾在首轮不可见。 | 读包器的 `when` 白名单没有编码长度。用选中成员的尺寸事实另做比较，直接捕捉本地冲突。 |
| `kem-family`、`kem-family-profile` | 族名缺配置时 `unresolved-identity`。`{"parameter_set":"768"}` 返回 `invalid-parameter`，原因 `parameter_set is outside the family domain`。 | 根据闭合域使用规范字符串 `ML-KEM-768` 发送短配置，原始值 `"768"` 仍留在清单。 |
| `dsa`、`dsa-call`、`dsa-linked-keygen`、`dsa-unlinked-keygen` | 四行均为 `excluded`。首轮错误复用了 JOSE 的 `signature-authenticity`，返回的分支要求 `signature-unforgeability`。日志和密钥生成字段尚未转换。 | 包内契约的 ML-DSA pilot 段提供准确的性质、观测字段和证据规则。先修复查询，再按证据充足度逐步送入观测。 |

## 逐例结果

### JOSE RS256 · `gw-stage/sessions#verify-17`

| 用例 | 原始变化或场景 | 最终结果与解释 |
| --- | --- | --- |
| `jose` | `modulusBits=null` | 匹配 `jose-rs256`，`conditional`。签名弱分支缺实测模长，两个量子分支还缺威胁。注册最低要求 `>=2048 bits` 单列。 |
| `jose-modulus` | 从 `jose` 只改模长，`null → 3072` | `conditional`。短模长及等于 2048 的分支排除，大于 2048 的分支只缺 `CRQC running Shor’s algorithm`。 |
| `jose-other-context` | 从 3072 位案只改 `scanContext`，`jose-compact → tls-certificate-inventory` | 仍有 JOSE 候选和注册协议 `JWS`。显式传入 `tls` 后三个投影 `excluded`。证据仅支持排除这些 JWS 投影，TLS 资产自身的判断待另查。 |
| `jose-legacy-modulus` | 从 3072 位案只改模长，`3072 → 1536` | `matched`，唯一适用裁决 `weak`。构造观测也低于包记录的 JOSE 注册要求。 |
| `jose-conflicting-key-type` | 从 3072 位案只改 `keyType`，`RSA → EC` | 本地 `local-conflict`，停止发请求。保留声明的 RS256、原模长和 EC 记录，由扫描工程核对事件与密钥清单是否错配。 |
| `jose-modulus-crqc` | 复用 3072 位原始观测，另设显式分析威胁 | `matched`，`rsa-long-signature-authenticity` 的 JOSE 投影给出 `quantum-vulnerable`，判据 `M-QV-001`。适用性依赖该情景。 |

1536 位案在同一公开快照中的追溯链如下。

1. 投影 `rsa-short-sig-r16-a@jose-rs256-settings/rsassa-pkcs1-v1-5-rsa-binding` 在 JWS、签名真实性和实测模长 `<2048 bits` 的范围生效。路径两个事实把 `jose-rs256` 连到 `rsassa-pkcs1-v1-5` 再连到 `rsa-signatures`，第一跳固定 SHA-256。包内定位是 RFC 7518 §3.3 第 1、2 段和 `alg` 表，以及 RFC 8017 §8.2 RSA 原语、编码和哈希假设段，另含附录 A.2.4 的哈希选项。 [RFC 7518 §3.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3) · [RFC 8017 §8.2](https://www.rfc-editor.org/rfc/rfc8017.html#section-8.2)
2. 直接裁决 `rsa-short-sig-r16-a` 为 `weak`，依据 `rsa-short-sig-range-strength` 给出 `classical_strength <112 bits`。方法学 `0.3.0` 的 `R16-A` 使用相同阈值，公开 `criterion_checks` 中 `R16-A/rsa-short-sig-range-strength` 为 `matched`。这是范围强度上界，1536 是本次构造模长观测。依据定位包含 SP 800-57 Part 1 Rev. 5 §5.6.1、§5.6.1.1 表 2，SP 800-131A Rev. 2 §3 表 2 及相关脚注，以及 FIPS 186-5 §5.1。 [SP 800-57 Part 1 Rev. 5](https://doi.org/10.6028/NIST.SP.800-57pt1r5) · [SP 800-131A Rev. 2](https://doi.org/10.6028/NIST.SP.800-131Ar2) · [FIPS 186-5](https://doi.org/10.6028/NIST.FIPS.186-5)

政策旁读 `{"value":"rsa-signature-fips186","view":"policy"}` 返回四条机构陈述。选出的 NIST 陈述为 `Disallowed after 2035`，包内版本 `October 2026 Final`，依据事实 `rsa-signature-nist-disallowed` 和 `rsa-signature-legacy-verification-scope`。范围为指定 FIPS 186 RSA 参数下生成新签名以施加保护，表项要求至少 112 bits 经典强度，联邦优先系统有较早计划。历史签名验签范围另有事实。这里的观测是 JWS 验签，机构陈述仅作为迁移背景，未用于 `weak` 或量子风险裁决，也不足以判定该资产的政策合规性。应由维护者核实适用域与操作阶段。 [NIST IR 8547 §4.1.1 表 2，印刷页 15](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=22) · [§4.1 状态定义，印刷页 14](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=21)

### ML-KEM-768 · `edge-module/demo-04#encapsulation`

| 用例 | 原始变化 | 最终结果与解释 |
| --- | --- | --- |
| `kem` | 直接型号，公钥 1184 bytes，密文 1088 bytes | 选中 `ml-kem-768`，`conditional`。两长度与表 3 一致，`k` 未测。 |
| `kem-family` | 从 `kem` 只改 `inventoryModel` 为 `ML-KEM` | `unresolved-identity`，闭合域只列出候选配置。型号未定时不做本地尺寸比较。 |
| `kem-family-profile` | 从族名案只改 `configuredProfile`，`null → "768"` | 将配置规范化为 `ML-KEM-768` 后选中同一成员。风险仍 `conditional`，两长度一致，`k` 未测。 |
| `kem-partial` | 从 `kem` 只改 `ciphertextBytes`，`1088 → null` | 风险仍 `conditional`。本地 `incomplete`，公钥一致，密文长度未测，保留规范 1088 供补采。 |
| `kem-conflict` | 从 `kem` 只改 `publicKeyBytes`，`1184 → 1185` | 读包仍 `conditional`，本地 `local-conflict`。报告并列实测 1185 和规范 1184，保留成员。需核对字节统计点、封装头或型号。 |
| `kem-vector-observed` | 从 `kem` 只加模拟编码器向量槽位 `[0,1,2]` | 适配层实际由数组长度构造 `k=3 count`，与表 2 一致。仍为 `conditional`。 |
| `kem-vector-conflict` | 从向量案只改槽位为 `[0,1,2,3]`，两编码长度照旧 | 读包 `conflict`，保留成员、实测 `4 count`、规范 `3 count` 和出处；停止在分支评估前。本地长度一致不能消除冲突。 |

两条身份路线都得到 `ml-kem-768-parameter-set` 专化路径，`reuse:false`，固定值来自成员事实，族域来自 `ml-kem-parameter-set-domain`。路径用来定位成员，风险分支来自成员自身。若未采到向量，包内 `k=3` 保持为规范值。字节数核对使用同一成员的 `ml-kem-768-encoded-sizes`。 [FIPS 203 §8 表 2，印刷页 39](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf#page=48) · [FIPS 203 §8 表 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)

长度接口的最小复现保存在 `results.json` 的 `probes.length`，可用同一复跑命令重现。传入 `{"value":"ML-KEM-768","view":"risk","observations":{"when":{"encapsulation_key_size":{"eq":1184,"unit":"bytes"}}}}` 实际返回 `unsupported`，`field` 为 `encapsulation_key_size`，`reason` 为 `observation is outside the selected profile`，无适用裁决。这阻断了用读包器直接提交扫描器常见尺寸的路线，本批用公开事实补了本地核对。将来可把尺寸和编码口径纳入读取契约，或交付可复用的尺寸事实查询。

成员已识别且规范检查通过时，风险分支仍要求生成随机源强度 `>=192 bits` 和逐字确认的运行条件（FIPS 203 参数与运行要求，并涉及 Module-LWE 假设）。本次设备清单和构造编码数据不能证明这些要求。RBG 取证和实现运行条件需工程方补充，研究假设的适用性需研究或评审人员核实。保留 `conditional` 和缺项，ML-KEM 资产肯定风险结论待验。

### ML-DSA-44 · `build-sandbox/attestation#sig-29`

| 用例 | 原始变化 | 最终结果与解释 |
| --- | --- | --- |
| `dsa` | 只有签名事件、算法标签和 key ID | 识别 `ml-dsa-44`，`conditional`。缺接口、keygen RBG 合规及强度。两条类别事实也都 `conditional`。 |
| `dsa-call` | 只加同事件的 API 记录 | 仍缺三项。`ML-DSA.Sign` 和 `inputKind=message` 未交代实参的来源。 |
| `dsa-linked-keygen` | 在简略调用记录上只加同一 key ID 的生成日志 | 仍缺三项。日志的 `approved-csprng` 和成功标签没有模块、配置、新鲜种子证据或实际强度。 |
| `dsa-unlinked-keygen` | 从上一例把生成记录的 `keyId` 改为 `attest-k30` | 仍 `conditional`，记录归属换成另一把密钥，审计记录被拒，未知不会变成 `false`。 |
| `dsa-audited-call` | 从简略且已关联的生成案只更换 `callTrace` | 同事件的参数链证据定位到原始消息，接受 `pure-direct`，只剩生成 RBG 合规与强度两个缺项。 |
| `dsa-audited-keygen` | 在有参数链的案上只更换 `keyGenerationRecord` | 同 key ID、模块与模式、批准及适用要求的审计、新鲜种子记录齐全，接受 JSON `true` 和单独评审的 `128 bits`。`matched`，`ml-dsa-44-qs` 为 `quantum-safe`，`M-QS-001`，类别 1 匹配、类别 2 排除。 |
| `dsa-audit-other-key` | 从完整证据案只改生成记录的 `keyId`，`attest-k29 → attest-k30` | 只接受 `pure-direct`。两个生成值撤回，`conditional`，无适用裁决。 |
| `dsa-audit-prehashed` | 从完整证据案只改 `callTrace.lineage.signerArgument`，由原始消息改为应用计算的摘要 | 接受 `application-prehashed`，返回 `excluded`。RBG 信息照旧，两条类别都被排除。完整审计不改变该输入路径超出本裁决范围的事实。 |

完整案按构造证据演示可满足的输入，现实取证需要关联到部署模块、模式、生成事件和同一签名密钥。`pure-direct` 的依据是调用链实参来源；`rbg_strength` 的依据是该模式的强度审阅记录。单凭种子长度、签名随机性和算法名都无法补这两类数据。公开 `ml-dsa-44-assessment` 的来源定位指向 IR 8547 §2.1.1、§4.1.1 表 3 与 FIPS 204 §3.6.1、§§5.2 和 5.4。 [NIST IR 8547 表 3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=23) · [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26)

## 集成缺口与交付建议

| 优先级 | 实际障碍及影响 | 推荐改动 |
| --- | --- | --- |
| P1 | README 提到精确 `parameter_set`，但首次读入设备短配置 `768` 要到失败后再查域。编码长度虽有事实，读包 `when` 仍拒绝。普通清单缺 `k` 的来源，同时仍可有可核实的长度。 | 在独立读包入口提供族名加配置、长度读回与字节计数口径的可运行例；列出观测键与事实键的对照，展示长度冲突与向量冲突。 |
| P1 | 同一份数据契约交替说明完整 `lookup` CLI 和随包窄读包器，字段如 `decision_coverage` / `applicability_details` 与随包 `status` / `branches` 不同。T4、T3c 复验回执、`reviews/README.md` 和 `scripts/lookup.mjs` 不在包内，运行那些命令或核对更广查询行为仍受阻。 | 加一页与随包版本锁定的请求和响应约定，逐状态列最低处理要求，把每组可运行示例和证据来源要求放进交付包。为完整 CLI 与包内读包器明确标出入口和差异。 |
| P1 | ML-KEM 最后一个运行条件要求逐字确认复合句。资产清单无法验证整句，直接照抄会把待证明条件误当成证据。 | 把运行要求和研究假设写成独立、带来源的结构化前提，允许返回各自的待补证据信息。 |
| P2 | ML-DSA 证据表足以解释值，但首轮易复用错误性质，且调用链来源、同一 key ID 的约束要自行实现。读包器接受值，不能审计值的来源。 | 交付浅日志、完整审计、跨密钥以及预哈希的原始事件到请求示例，配套各分支预期和来源说明。 |
| P2 | `status`、分支 `recordedStatus`、适用裁决和政策阶段需要一起理解，宽泛政策文字容易被误贴到验签资产。 | 给出报告接入示例，保留读包状态、适用裁决、机构政策作用域与本地冲突处置。 |

本批保留了资产 ID、原值和来源，但 `operation`、密钥 ID、调用链引用、模块与审计引用不作为读包请求字段。它们用于本地上下文、关联或留证。浅日志的 `inputKind`、`output`、`entropySource` 未用于证明决定性前提。KEM 的解码长度只用于本地核对。包内全量 `parameters`、`evidence_usage`、运行假设、备注、审核元数据、全量 schema 验证以及其他查询族均未消费。`criterion_checks` 仅对已命中裁决关联判据和依据事实做同版连接。包内文献定位支持复验入口，文献原文、实际采集能力及其他版本的行为待验。
