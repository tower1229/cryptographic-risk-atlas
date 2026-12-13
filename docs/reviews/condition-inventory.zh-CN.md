# 风险查询条件盘点

2026-12-13，Codex 对 `beb2ebd` 的公开导出进行语义初筛，供[条件契约提案](../CONDITION_DESIGN.zh-CN.md)评审。以库内事实为基线。未逐一重开外部文献，表中建议不授权修改正式裁决。

## 复查一条条件

从仓库根目录用 Node.js 24 运行 [复查脚本](condition-study.mjs)。同一文本在不同对象的处置仍需分别审定。

```sh
node docs/reviews/condition-study.mjs
node docs/reviews/condition-study.mjs --list 008
node docs/reviews/condition-study.mjs --list
```

编号按固定公开快照中 `decisions`、`projections` 的顺序，对各自有效作用域中的条件原句按首次出现编号，从 000 开始。脚本检查摘要后才使用编号。编号只用于本次复查。末两条命令分别输出单条或全部原句、裁决和投影 ID、作用域、直接及绑定依据，以及这些依据中携带相同原句的事实 ID。文字不同不意味着证据缺失。合并行展示首句的开头。次数列依次为直接裁决和投影中的出现次数。

## 盘点边界

| 按公开输出分别统计 | 总记录 | 带条件记录 | 条件出现次数 | 去重文本 |
|---|---:|---:|---:|---:|
| 直接裁决 | 237 | 112 | 204 | 112 |
| 投影 | 41 | 7 | 7 | 5 |
| 绑定路径 | 83 | 4 | 5 | 5 |
| 事实 | 839 | 254 | 404 | 238 |
| 机构立场 | 124 | 91 | 137 | 87 |
| 备注 | 247 | 51 | 54 | 46 |

全部六类合计去重 301 种。下表覆盖所有直接裁决和投影上的 113 种文本，共 211 次出现。其余 188 种仅计数，不将风险查询的建议套用到政策、备注、无投影的关系或其他事实。当前这些输出的 `except` 内没有额外文字前提。

| 文本编号 | 建议 | 次数 | 首句节选 | 处理依据与复核点 |
|---|---|---:|---|---|
| 000,018 | 观测 | 11 / 0 | The adversary has the public verification key for the evalu… | 区分签名者公钥可得与仅知道一个账户标识。记录对手能否获取该主体的验签公钥。 |
| 001 | 拆分 | 1 / 0 | Both devices use the announced hybrid initial exchange and… | 双端实际初始交换与被动记录分开核对。已在威胁维度表达的部分不再要求输入。 |
| 002 | 拆分 | 1 / 0 | OpenVPN tunnel uses Blowfish in CBC mode (BF-CBC). | CBC 已在参数里，另需确认隧道实际使用的套件。 |
| 003,074 | 保留 | 3 / 0 | Data encrypted under a single key reaches the birthday-coll… | 同一密钥下的规模、持续流量及换钥条件联合复核。演示数据量不能转成通用硬阈值。 |
| 004,075 | 拆分 | 3 / 0 | Repeated transmission of a target secret (such as HTTP Basi… | 重复秘密与已知或可预测的相邻明文须分别成立。 |
| 005,076 | 说明 | 6 / 0 | Sweet32 (2016) provides no empirical demonstration or concr… | 外推缺乏实测属于待确认理由。保留协议、用途、分组长度和待解决问题。 |
| 006 | 重复 | 1 / 0 | Applies to single DES with a 56-bit effective key (64-bit e… | 单 DES 身份与有效、编码长度已给出。与 TDEA 的比较移到说明。 |
| 007 | 重复 | 1 / 0 | Applies to DSA digital signatures with L = 1024 bits and N… | 指定 DSA 变体的精确 L、N 已在强度事实及裁决表达。 |
| 008 | 拆分 | 1 / 1 | FIPS 186-2 DSA parameter domain: 512 <= L <= 1024 bits, N =… | 历史 DSA 区间遗漏 64 位步长。保留 N，复核 L 离散集合和 ssh-dss 投影。 |
| 009 | 保留 | 2 / 0 | Observed DSA domain parameters satisfy L = len(p) < 2048 bi… | 短模数和短子群分支分别受 when 与 except 限制。先解决缺一项能否判断与实体备注的分歧。 |
| 010,013,015,021,054,112 | 保留 | 7 / 4 | Applies to Elliptic Curve DH and MQV as specified in SP 800… | 核对规范版本、适用构造与合规边界。名称、算法族或模长均不足以证明已落入规范范围，含 RSA 绑定。 |
| 011,012,019,020 | 重复 | 4 / 0 | Measured by len(n) = 192 bits (below 224 bits); falls outsi… | 曲线与阶长、FFC 参数或指定 MODP 组已结构化。超出批准范围的解释单独保留。 |
| 014 | 拆分 | 1 / 0 | The ECIES ciphertext, recipient public key, agreed algorith… | 密文、接收方公钥、约定算法与辅助信息的可得性分别检查。 |
| 016 | 保留 | 1 / 0 | A valid large finite-field group and recipient public key a… | 有效大群缺少精确适用定义。不得从算法名推断群有效性或输入可得性。 |
| 017 | 观测 | 1 / 0 | The public BLS12-381 setup parameters are those used to ver… | 核对验证时实际使用的设置参数与指定公开参数是否一致。 |
| 022,023 | 保留 | 3 / 0 | SP 800-56A row in SP 800-131A Rev. 2 Table 4: legacy FA par… | 保留历史 FA 与其他分支边界。先核对合规限定和 except 例外，避免从位长推断参数来源。 |
| 024 | 说明 | 2 / 0 | Evaluated as a keyed message authentication code (HMAC-MD5)… | MAC 用途已限定，签名碰撞结论不转移的理由留在原事实和说明。保留两个待确认问题。 |
| 025,033,102,108 | 拆分 | 4 / 0 | Uses an approved SP 800-208 LMS or HSS parameter set with S… | 散列选择已有 hash_variant。具体参数集批准状态与算法族分开核对。 |
| 026,029,103,105 | 保留 | 8 / 0 | No individual OTS private key is used to sign more than one… | 核实一次性密钥复用、索引持久化的先后顺序及多树限定。简写与完整前提不可直接互换。 |
| 027,030 | 保留 | 8 / 0 | Key generation and signature generation are performed in ha… | 硬件模块要求涉及生成、签署及不可导出。保留完整约束并查明两处措辞是否同义。 |
| 028,104 | 保留 | 4 / 0 | Applies to LMS and HSS as specified under SP 800-208 and li… | 规范覆盖范围待与具体参数集及模块要求逐项比对。 |
| 031,034,106,109 | 重复 | 4 / 0 | Limited to the LMS/HSS [SP800208] Table 3 rows labeled With… | 表中散列分组已由 hash_variant 限制。先核对标准中别名对应关系。 |
| 032,107 | 保留 | 4 / 0 | The concrete LMS or HSS parameter set must be one approved… | 指定散列下参数集是否获准需配对证据，不能只匹配散列。 |
| 035,110 | 说明 | 2 / 0 | SP 800-208 §4.3 (Tables 5 and 6) names the corresponding 25… | 文献名称差异属于来源解释。保留两份文献原用语及定位。 |
| 036 | 保留 | 1 / 0 | The documented Flame certificate issuance and validation co… | 历史证书案例的签发与验证条件需逐条复查后才能拆解。 |
| 037 | 保留 | 1 / 0 | Applies only to digital signature and certificate uses that… | 用途和属性已有约束，仍需明确何时实际依赖抗碰撞性及证书用途边界。 |
| 038 | 保留 | 2 / 0 | Applies to X.509 certificate signing with MD5 where the sig… | 历史签发环境含多项定性要求，不能只用摘要名称替代。 |
| 039,055 | 说明 | 5 / 0 | Does not transfer to HMAC-MD5, preimage-only uses, or unspe… | 不同用途之间不可转移是适用边界说明。验证目标用途和属性仍排除其他场景。 |
| 040 | 观测 | 15 / 0 | The original message is signed directly using the standard'… | 实际使用原消息纯签名接口。预哈希接口及应用自行预哈希分开处理。 |
| 041,042,043 | 拆分 | 15 / 0 | Key generation uses an approved, standards-compliant random… | 保留各分支已有的 rbg_strength。另核实密钥生成随机源获准及合规情况。 |
| 044,045,046 | 拆分 | 3 / 0 | Uses the ML-KEM-1024 parameter set and operating requiremen… | 变体身份、运行要求和数学假设分别表达。未具体化的操作要求仍为前提。 |
| 047 | 保留 | 1 / 0 | An active adversary can intervene in the exchange as descri… | 所引章节的干预能力有特定模型，暂保留原限定。 |
| 048,049 | 拆分 | 2 / 0 | The negotiated IND-CCA KEM contribution remains secret, pre… | 分别核对协商或回退路径、秘密状态、擦除或后续失陷、对手可得输入及时间关系。 |
| 050,052 | 拆分 | 3 / 0 | TLS endpoints negotiate an RC4 cipher suite for HTTPS witho… | 实际套件或链路配置与实现细节分别核对，不能由支持列表推断。 |
| 051,053 | 保留 | 3 / 0 | A target secret (such as a session cookie) is repeatedly en… | 相关性、流量、对齐或单次密钥周期等前提尚需联合解释。 |
| 056 | 拆分 | 2 / 0 | The observed exchange selects this standalone ECDHE group a… | 实际选择独立组和双方公开份额的可得性各自核对。 |
| 057 | 拆分 | 12 / 0 | At most 2^64 messages are signed per key pair; the assessed… | 每密钥消息数上限已有 log2_messages_per_key。核对 EUF-CMA 属性限定后保留其解释。 |
| 058,111 | 拆分 | 3 / 0 | The validator BLS public key is available. The evaluated pr… | 明确哪位签名者的公钥可得。单个签名与其他签名、法定人数的范围分开。 |
| 059,062 | 说明 | 2 / 2 | Complete method assessment limited by the SHA-1 hash cap (~… | SSH 组合强度依据放回事实与理由。保留散列和组约束，单独处理实测模长，清理过时字段措辞。 |
| 060,061 | 保留 | 2 / 0 | Conditional on the CRQC attack model; applies to the RFC 44… | 核对威胁维度和 RFC 机制限制，勿将无需模长的结论扩展到具体群强度。 |
| 063,067,077,079,088,089 | 观测 | 10 / 0 | The peers negotiate this exact key-exchange method. | 分别记录实际协商的方法、版本、套件或所选签名角色。支持列表不能确认实际选择。 |
| 064 | 拆分 | 1 / 0 | The negotiated signature algorithm is ssh-rsa. Observing th… | 协商所得签名算法可观测。公钥编码不足以确认算法的限制写入说明。 |
| 065 | 保留 | 1 / 0 | An accessible server enables SSL 2.0 with 40-bit export cip… | 两条替代路径各自有前提。验证交集及优先关系前不合并成布尔值。 |
| 066,068,073,081,083,092,099 | 拆分 | 10 / 0 | The target TLS server shares the same RSA key or certificat… | 分开实际协商、配置和额外环境前提。保留独立认证、密钥复用或密钥调度等适用限定。 |
| 069 | 保留 | 1 / 0 | An active man-in-the-middle can induce repeated requests wi… | 对手能力与请求内容条件须按原模型复核。 |
| 070 | 说明 | 1 / 0 | Does not apply to non-CBC SSL 3.0 cipher suites (such as RC… | 排除非 CBC 和其他版本的说明须等版本及模式已显式约束后才可移出。 |
| 071,072 | 重复 | 2 / 0 | Applies to two-key TDEA (Key1 != Key2, Key3 = Key1); does n… | 密钥选项已限定 2TDEA。仅给通用名称时仍不得推断选项。 |
| 078,080 | 拆分 | 2 / 0 | Applies to the Finished handshake transcript integrity MAC… | 先明确 Finished 计算的目标属性。其他场景的额外前提留作边界说明。 |
| 082,090,091 | 说明 | 3 / 0 | Applies specifically to peer authentication; record encrypt… | 保留认证、记录保密性和初始状态的边界描述，验证协商与用途限制。 |
| 084,093 | 说明 | 2 / 0 | Does not apply to non-export TLS_DHE_* cipher suites using… | 仅在实际出口套件身份已限定时，其他套件的对比才移入说明。 |
| 085,087,094 | 说明 | 4 / 0 | NIST SP 800-57 Part 1 Rev. 5 Table 2 comparable classical s… | 表格定位、判据依据、缺陷归属写入事实或裁决理由，不要求调用方证明出处。 |
| 086,095,096 | 保留 | 6 / 0 | Server supports DHE_EXPORT AND a TLS client offers non-expo… | 涉及多端配置和实现行为的联合前提。尚无独立可靠观测时保持条件性。 |
| 097,098 | 说明 | 4 / 0 | Merely supporting or negotiating a TLS_RSA_* cipher suite d… | 只有验证实现级前提与密钥传输用途仍有效后，才能移出防止误用的说明。 |
| 100,101 | 拆分 | 2 / 0 | The adversary has the public inputs to every DH contributio… | 逐项核对对手可得的输入和参与能力，保留可选贡献的适用限定。 |
