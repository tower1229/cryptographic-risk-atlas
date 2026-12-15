# 组合资产的整体评定与组件风险

2026-12-15，Codex 逐条核对并由同一代理二次复查。基线为 b67da8d，公开导出数据版本为 `sha256:73d938a5a6cf630221b7e6ec8b50742e5b01370a4c21a12dc2c3e2f9aeea3c8c`，Schema 0.6.0，[方法 0.3.1](../../METHODOLOGY.md#11-assessing-a-composite)。

### 人工确认

2026-12-15，项目维护者确认 [PR #23](https://github.com/tower1229/cryptographic-risk-atlas/pull/23) 中提交 `54be5d4` 的全部 11 项 M-QV-001 判断，同意按原适用条件保留“量子脆弱”评定并合并。范围包括 Bitcoin ECDSA 与两条支出路径、Ethereum EOA、Signal 经典 Double Ratchet 恢复、Solana 单签、X448、XEdDSA、XRPL 主密钥与常规密钥授权及单个验证者签名。此次确认针对评定处置，原始证据复查仍由上述代理完成。[回执](../../releases/composite-components.review.json)中的 `individual-review` 标识判据需要逐项判断的方式。

## 核查结果

基线中 23 个 composite 有 16 个未列出组件。拆出 Double Ratchet、SPQR 和 ML-KEM Braid 后共 26 个。全部可查到有来源的直接组件关系，共 132 条，涉及 55 个不同的目标实体。另有 13 条组件关系的起点是具体配置或密码方案。计数只覆盖库中已明确收录的构造和选项，未按部署采样，也不穷举代码依赖。

26 个组合共 35 条直接评定，18 条量子脆弱，3 条经典脆弱，14 条待确认。按组合去重，14 个至少有一条明确结论，12 个仅有待确认问题，未评定为零。整体一栏只收录以该对象为主体的限定结论，可能仅适用于某个配置或属性。组件栏包含互斥选项、推荐方案和示例，具体角色和出处见各行链接。所有组件关系均禁用自动复用。组件自身即使有评定，也需要另行核对协议、属性、参数及前提。

| 组合资产 | 整体记录 | 作用、前提和复评依据 | 直接组件 ID |
| --- | --- | --- | --- |
| [PQ3](../../data/reviewed/entity/apple-imessage-pq3.yaml) | 量子脆弱、待确认 | 设备 ECDSA 签名保护注册密钥，验证公钥可得时存在伪造风险。混合初始交换的保密性另需整体强度证据。 | crystals-kyber、ecdh、secp256r1、hkdf、sha-384、aes-256 |
| [Bitcoin](../../data/reviewed/entity/bitcoin.yaml) | 量子脆弱 | ECDSA 单公钥和 Taproot 密钥路径均可独立完成指定输出的支出授权。仅有公钥哈希不能满足前提。 | bitcoin-taproot、bitcoin-hash160、bitcoin-ecdsa、sha-256 |
| [HASH160](../../data/reviewed/entity/bitcoin-hash160.yaml) | 待确认 | 针对未公开公钥的 P2WPKH，缺少有效编码域上的组合原像成本。碰撞结论不能替代原像结论。 | sha-256、ripemd-160 |
| [ECIES](../../data/reviewed/entity/ecies.yaml) | 量子脆弱 | SEC 1 的 P-256 配置及 SUCI A、B 分开审查。须有密文、对应公钥与必要派生输入，恢复接收方秘密后可破坏相应保密性。 | x25519、secp256r1、ansi-kdf、sha-256、hmac、aes-128 |
| [Ethereum](../../data/reviewed/entity/ethereum.yaml) | 量子脆弱 | 普通外部账户签名决定交易发送方。合约钱包的独立校验、验证者签名和数据承诺超出本项范围。 | ethereum-eoa、bls、ethereum-blob-kzg、keccak-256、ethereum-bls12381-precompile、sha-256 |
| [Hybrid Public Key Encryption](../../data/reviewed/entity/hpke.yaml) | 量子脆弱 | ECH Base 的经典 DHKEM 影响内部 ClientHello 保密性。Auth X25519 的静态密钥影响发送方认证。两项结论均不能套用到带独立预共享密钥的模式。 | secp256r1、secp384r1、secp521r1、x25519、x448、hkdf、sha-256、sha-384、sha-512、aes-128、aes-256、chacha20、poly1305 |
| [PBES1](../../data/reviewed/entity/pbes1.yaml) | 经典脆弱 | DES 或 RC2 的实际密钥空间上限为 64 位，直接搜索可绕过口令派生。 | pbkdf1、md2、md5、sha-1、des-single、rc2 |
| [PBES2](../../data/reviewed/entity/pbes2.yaml) | 经典脆弱 | 保留单 DES 结论，新增短密钥 RC5-CBC-Pad。均要求可识别明文，不能覆盖 AES 配置。 | pbkdf2、des-single、tdea-3key、rc2、rc5、aes-128、aes-192、aes-256、hmac |
| [PBMAC1](../../data/reviewed/entity/pbmac1.yaml) | 待确认 | RFC 9879 建议拒绝不足 20 字节的派生密钥。1 至 19 字节跨越项目阈值，建议本身无法给出整个区间的统一强度。 | pbkdf2、hmac、hmac-sha1 |
| [PQXDH](../../data/reviewed/entity/pqxdh.yaml) | 量子脆弱、待确认 | 主动冒充影响认证。后备预密钥泄露且 DH 输入可得时可影响旧会话。秘密 KEM 输入仍在的被动场景另行待证。 | x25519、x448、xeddsa、hkdf、sha-256、sha-512、crystals-kyber |
| [Signal Double Ratchet](../../data/reviewed/entity/signal-double-ratchet.yaml) | 量子脆弱 | 一次性状态泄露后，若仅靠经典 DH 恢复且后续交换被记录，量子攻击可破坏恢复保证。 | x25519、x448、hkdf、hmac、sha-256、sha-512、aes-256 |
| [ML-KEM Braid](../../data/reviewed/entity/signal-ml-kem-braid.yaml) | 待确认 | 增量接口和跨轮状态需要对应的密钥安全界。标准 ML-KEM 实体的评定无法涵盖整个流程。 | ml-kem-512、ml-kem-768、ml-kem-1024 |
| [Signal Sparse Post-Quantum Ratchet](../../data/reviewed/entity/signal-spqr.yaml) | 待确认 | 新纪元秘密混入与旧链状态删除是恢复前提。对恢复后密钥仍缺适用的类别下界。 | signal-ml-kem-braid、hkdf、sha-256、sha-512、aes-256、hmac |
| [Signal Triple Ratchet](../../data/reviewed/entity/signal-triple-ratchet.yaml) | 待确认 | 混合保证和恢复过程有文献支持。单独攻破经典分支不足以判断最终消息密钥，恢复后类别下界仍待核实。 | signal-double-ratchet、signal-spqr、hkdf、pqxdh、sha-256、sha-512、aes-256、hmac |
| [Solana](../../data/reviewed/entity/solana.yaml) | 量子脆弱 | 限定 Ed25519 且消息头只需一名签名者。伪造这一签名可满足全部签名要求，多签与程序内部检查不在范围内。 | solana-ed25519-transaction、solana-alpenglow、secp256k1、secp256r1 |
| [SPAKE2PLUS](../../data/reviewed/entity/spake2plus.yaml) | 量子脆弱 | 限定 P-256 套件。需要完整的匹配注册记录、双方份额及上下文。仅记录握手无法直接满足此案。 | secp256r1、secp384r1、secp521r1、edwards25519、edwards448、sha-256、sha-512、hkdf、hmac、cmac、aes-128 |
| [SRP](../../data/reviewed/entity/srp.yaml) | 量子脆弱 | 限定 TLS-SRP 的 2048 位组。匹配验证值后来泄露并有完整公开交换时，量子攻击影响预主密钥。其他组须分开判断。 | sha-1、srp-finite-field-groups |
| [mlkem1024nistp384-sha384](../../data/reviewed/entity/ssh-mlkem1024nistp384-sha384.yaml) | 待确认 | ML-KEM-1024 与 P-384 经 SHA-384 组合。更强输入的相对保证仍需对应 SSH 密钥派生的量化下界。 | ml-kem-1024、secp384r1、sha-384 |
| [mlkem768nistp256-sha256](../../data/reviewed/entity/ssh-mlkem768nistp256-sha256.yaml) | 待确认 | ML-KEM-768 与 P-256 经 SHA-256 组合。新鲜性和 KDF 假设影响结论，不能从 P-256 单独判定。 | ml-kem-768、secp256r1、sha-256 |
| [mlkem768x25519-sha256](../../data/reviewed/entity/ssh-mlkem768x25519-sha256.yaml) | 待确认 | ML-KEM-768 与 X25519 经 SHA-256 组合。需核对实际协商、独立性与组合强度，客户端默认优先级不代表本次协商。 | ml-kem-768、x25519、sha-256 |
| [sntrup761x25519-sha512](../../data/reviewed/entity/ssh-sntrup761x25519-sha512.yaml) | 待确认 | sntrup761 与 X25519 经 SHA-512 组合。需要参数集和协议的安全界，单一分支的设计目标不足。 | sntrup761、x25519、sha-512 |
| [SecP256r1MLKEM768](../../data/reviewed/entity/tls-secp256r1mlkem768.yaml) | 待确认 | P-256 与 ML-KEM-768 的共享秘密进入 TLS 1.3 密钥计划。组合下界待证，证书签名独立评定。 | secp256r1、ml-kem-768 |
| [SecP384r1MLKEM1024](../../data/reviewed/entity/tls-secp384r1mlkem1024.yaml) | 待确认 | P-384 与 ML-KEM-1024 的组合仍须验证输入独立性、编码和派生过程。组件类别不能直接迁移。 | secp384r1、ml-kem-1024 |
| [X25519MLKEM768](../../data/reviewed/entity/tls-x25519mlkem768.yaml) | 待确认 | 检查 ML-KEM-768 与 X25519 的输入顺序和握手记录绑定。仅恢复 X25519 无法证明组合秘密已泄露。 | x25519、ml-kem-768 |
| [X3DH](../../data/reviewed/entity/x3dh.yaml) | 量子脆弱 | 全部 DH 公开输入均可得时，初始秘密受影响。主动冒充还要求目标身份公钥和干预能力。 | x25519、x448、xeddsa、hkdf、sha-256、sha-512 |
| [XRP Ledger](../../data/reviewed/entity/xrp-ledger.yaml) | 量子脆弱 | 启用的主密钥和当前常规密钥是独立路径。常规密钥限定 Payment，停用或轮换后的旧密钥以及多签门限不适用。 | xrpl-account-signing、xrpl-validator-signing、sha-256、ripemd-160、sha-512 |

## 从组件作用判断组合风险

先确定要保护的对象和安全属性，再列出协议接受的路径。若一条可独立完成授权的路径可被攻破，即使其他路径仍然安全，也足以否定相同条件下的授权保证。若操作还需要其他独立条件，须逐项核对。混合密钥协商还要检查组合函数及剩余输入。组件标签不参与投票或取最大值。

### Bitcoin 支出授权

在基线 `b67da8d` 中查询 Bitcoin 返回 `no-decision`。同一代理重读 [Bitcoin 量子攻击分析第 13–14 页 B 节](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf#page=13)、[BIP 341 的支出验证规则](https://bips.dev/341/#script-validation-rules)及下列标准后，新增两项 Bitcoin 直接评定。该研究明确论证了未经授权的支出，满足 M-QV-001。保留所有组件的原评定和禁止自动复用的关系。可按[数据契约中的命令](../DATA_CONTRACT.md#composite-authorization-observations)复查匹配和排除条件。

| 新事实 → 决策 | 交易输出类型 | 支出授权的决定条件 |
| --- | --- | --- |
| bitcoin-ecdsa-spend-crqc → bitcoin-ecdsa-spend-qv | P2PK、P2PKH、P2WPKH | 单公钥 ECDSA 授权。P2PK 直接公开公钥，后两种还要确认已知公钥的编码与输出哈希匹配 |
| bitcoin-taproot-spend-crqc → bitcoin-taproot-spend-qv | P2TR | 有效的输出公钥公开。BIP 341 接受独立的密钥路径，其他脚本分支的附加限制无法保护这条路径 |

两项均以 Bitcoin 协议的 `spend-authorization` 用途和 `spend-authorization-unforgeability` 属性为限，假定攻击者拥有可运行 Shor 算法的密码学相关量子计算机。对仍未花费的输出，从锁定脚本读取 `bitcoin_output_type`。从该输出或其他公开记录确认攻击者已掌握对应有效公钥后才能传入 `signer_public_key_known: true`。仅输入 BTC 或缺少公钥信息时保留条件，明确为 false 时排除这两项。未评估交易能否抢先确认、共识、挖矿或全网受影响余额。有关证据 ID 与来源详见 [Bitcoin 记录](../../data/reviewed/entity/bitcoin.yaml)。

### Ethereum、Solana 与 XRP Ledger 的交易授权

相对基线 `b67da8d`，原有 23 条组合评定范围均保留，新增 12 条组合评定。Bitcoin、HASH160、Ethereum、Solana、Signal Triple Ratchet 和 XRP Ledger 从无整体记录变为有条件的整体记录。下列四条交易授权评定的用途为 `transaction-authorization`，属性为 `transaction-authorization-unforgeability`，对应 M-QV-001。

| 新事实 → 决策 | 需要从协议或账本核实的内容 | 不适用的反例 |
| --- | --- | --- |
| ethereum-eoa-sender-crqc → ethereum-eoa-sender-qv | Ethereum 执行层交易的发送方是 EOA，采用 ECDSA-secp256k1。签名披露或其他可靠记录可确认公钥 | 只知道地址、合约内部操作或 BLS 验证者 |
| solana-single-signer-crqc → solana-single-signer-qv | 消息头 num_required_signatures 等于 1，签名方案是 Ed25519，公钥属于该唯一必需签名者 | 两个签名位只掌握一个公钥，或程序内部的独立授权 |
| xrpl-master-authorization-crqc → xrpl-master-authorization-qv | 账户的主密钥对应已知公钥，在所评账本状态未禁用，使用单签 | 已设 lsfDisableMaster 或评估的是加权多签路径 |
| xrpl-regular-authorization-crqc → xrpl-regular-authorization-qv | 单签 Payment 的常规密钥与所评账本 RegularKey 一致 | 已轮换、已移除或仅主密钥能授权的操作 |

共同前提是攻击者可运行 Shor 算法且已知正确的验证公钥。未观测到公钥信息时不能把它填成 false。XRP Ledger 两条路径均覆盖 ECDSA-secp256k1 和 Ed25519。配置多签不自动停用其他路径。上述结论只涉及授权层，不预测交易执行、余额变化、最终确认或验证者共识。

[账户暴露研究，第 23 和 34 页](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf#page=23)和[椭圆曲线离散对数分析](https://arxiv.org/abs/quant-ph/0301141)支持威胁前提。[Ethereum 安全说明](https://pq.ethereum.org/faq/)与[交易定义](https://ethereum.org/en/developers/docs/transactions/)支持发送方范围。[Solana 消息头](https://solana.com/developers/docs/core/transactions/transaction-structure)限定必需签名。另核对了[密钥权限](https://xrpl.org/docs/concepts/accounts/cryptographic-keys)、[主密钥禁用标志](https://xrpl.org/docs/references/protocol/transactions/types/accountset)、[常规密钥替换](https://xrpl.org/docs/references/protocol/transactions/types/setregularkey)和[多签权重](https://xrpl.org/docs/concepts/accounts/multi-signing)。

### 分层配置与混合构造

- 新增 pbes2-rc5-cbc-pad-short-key → pbes2-rc5-cbc-pad-short-key-weak。PKCS #5 v2.1 选用 RC5-CBC-Pad、实际密钥为 1 至 13 字节且有足够已知明文时，可绕过口令派生直接搜索，至多 104 位。14 字节已超出本条范围。[RFC 8018 §6.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-6.2) · [附录 B.2.4](https://www.rfc-editor.org/rfc/rfc8018.html#appendix-B.2.4)
- [RFC 10042 §§1、5](https://www.rfc-editor.org/rfc/rfc10042.html#section-5)明确给出相对于较强分支的保证。三种 SSH ML-KEM 方法补录了以 `-combiner-assumptions` 结尾的事实，分别说明新鲜随机数、KDF 与随机预言机假设。相对保证并未给出所有已协商会话的具体类别下界。[RFC 9941](https://www.rfc-editor.org/rfc/rfc9941.html)、[RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html) 和 [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) 分别核对了另一 SSH 方法和三个 TLS 组。
- [PQXDH §4](https://signal.org/docs/specifications/pqxdh/) 区分认证与被动保密性。[Signal Ratchet §8](https://signal.org/docs/specifications/doubleratchet/#security-considerations) 与 [Braid](https://signal.org/docs/specifications/mlkembraid/) 提供恢复机制及混合安全论证，仍需对所评恢复阶段核对项目要求的数值下界。未把定性支持记为已达标。
- 重新打开 [ETSI TS 133 501 V18.9.0 附录 C.3.4](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/18.09.00_60/ts_133501v180900p.pdf#page=242)，确认 SUCI Profile A、B 的曲线和 KDF。其余各行见对应实体中的证据编号和定位。

## 结论与证据边界

- Bitcoin 的 ECDSA 评定要求 P2PK、P2PKH 或 P2WPKH 且签名公钥已知。输出类型由脚本确认，公钥可见性须核对支出或其他披露记录。仅有哈希时不能推定公钥已知。Taproot 使用原有独立评定。P2WPKH 未披露公钥时，HASH160 在有效公钥编码域上的原像成本待确认。RIPEMD-160 的碰撞估计不回答这个问题。[Bitcoin 开发者指南](https://developer.bitcoin.org/devguide/transactions.html) · [BIP 141](https://bips.dev/141/) · [暴露模型，第 12–14 页](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf#page=12)
- XRP Ledger 的账户签名与验证者签名拆开。新增评定限于已知获授权 secp256k1 验证公钥的单个签名，需结合相应账本区间的授权记录。验证流程的实现证据限于 rippled 2.5.0。单个签名的结论不覆盖共识门槛。SHA-512Half 只取 SHA-512 的前半段。
- X448 在有效交换的两个公开份额可得时评定共享秘密。XEdDSA 限定曲线、有效素数阶公钥及可见性。两者均以能够运行 Shor 算法的量子计算机为前提。没有把单个经典输入的脆弱性转给混合握手。[RFC 7748 §6.2](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.2) · [椭圆曲线离散对数分析](https://arxiv.org/abs/quant-ph/0301141)
- 经典 Double Ratchet 的恢复风险需要一次性状态泄露、后续流量和公开份额被记录、恢复仅依靠经典 DH。Braid、SPQR 和 Triple Ratchet 各保留独立待确认问题。审查重点分别是增量接口的安全界、攻陷后的新鲜输出与删除、混合后的整体恢复保证。第 7.2 节的摘要与消息加密示例是推荐选项。[Signal 规范](https://signal.org/docs/specifications/doubleratchet/)
- 经典脆弱新增四个范围，分别是 RC5、选择该参数的 PBES2 和两项 TLS-SRP 有限域。RC5-CBC-Pad 限 PKCS #5 v2.1、可验证明文和实测 1 至 13 字节密钥，穷举空间至多 104 位。TLS-SRP 只采用 ECRYPT II 2012 模型对 RFC 5054 附录 A 两组有限域离散对数的估计，分别为 73 和 89 位。未估计用户密码或会话密钥恢复成本。[RFC 8018](https://www.rfc-editor.org/rfc/rfc8018.html#appendix-B.2.4) · [RFC 5054](https://www.rfc-editor.org/rfc/rfc5054.html#appendix-A) · [估计来源](../../data/reviewed/evidence/ecrypt-ii-2012-prime-field-dlog-estimates.yaml)
- sntrup761 的 IND-CCA2 设计目标没有给出相同模型下的量子安全类别，单独保留待确认。SSH 和 TLS 的混合方案仍需组合级证据。
- 55 个直接组件中，8 个只有事实。secp256k1、secp521r1、edwards25519、edwards448 和 ECDH 需要指定运算及角色。Kyber 需要区分具体版本和参数，不能套用最终版 ML-KEM 的评级。Keccak-256 需要区分原始输出和截断地址的安全属性。EIP-2537 提供算术操作，接口存在无法证明调用者执行了特定签名协议。

## 可复查记录

在仓库根目录运行 `npm run check:release:actual` 可复算[审批台账](../../releases/approvals.json)中的完整转换。运行 `node --test tests/query-contract/composite-components.test.mjs` 可复查适用范围。回执校验检查数据和处置清单能否逐项对应，维护者对证据和理由的判断仍须单独记录。

相对 b67da8d 新增 14 个实体、22 份证据和 20 条直接评定，其中 11 条量子脆弱、4 条经典脆弱、5 条待确认。候选 ID 晋级时保持不变。原有 256 条直接评定和 41 条映射逐条保留。修订的旧事实仅为 XRP Ledger 账户签名的角色说明，关系不传递结论。方法论更新了组合评审步骤。六条判据及其优先级未改动。变更与原有范围的处置详见[本地复核清单](../../releases/composite-components.review.json)。

[查询回归用例](../../tests/query-contract/composite-components.test.mjs)覆盖所有 35 条组合决策的匹配样例、前提缺失和冲突情形。定性条件由测试显式提供，不能证明现场自动采集。TLS 组标识已限定协议时省略协议仍可匹配，显式冲突会排除。仅按实体查询时新增评定均为条件适用。明确满足前提后匹配相应结论，参数或协议冲突时排除。改变用途或属性后，查询的是另一个问题，可能没有评定。CycloneDX 第 76 项按 RC5 窄范围计入，冻结查询报告仅允许该项和第 86 项 PBES2 新增 RC5 决策两处差异。裸 RC5 不会直接匹配短密钥评定。

## 本次新增来源

- [bip141-witness-p2wpkh](https://bips.dev/141/)，Witness program, version 0 and 20-byte programs (P2WPKH), signature and key checks.
- [bitcoin-header-hash](https://developer.bitcoin.org/reference/block_chain.html)，Block Headers, previous block header hash and merkle root hash fields.
- [bitcoin-p2pkh-spend](https://developer.bitcoin.org/devguide/transactions.html)，P2PKH Script Validation, key generation, public-key hash and signature script using secp256k1 ECDSA.
- [ethereum-transaction-authorization](https://ethereum.org/en/developers/docs/transactions/)，What’s a transaction? Externally owned senders, signature field and separate block inclusion.
- [google-quantumai-account-exposure](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf)，Account Vulnerability (p. 23), and the third category of persistent account protocols (p. 34). EOA exposure, standard Solana keypairs and XRP Ledger rotation.
- [google-quantumai-bitcoin-outputs](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf)，Bitcoin script types and public-key exposure, printed pp. 12–14, P2PK, P2PKH, P2WPKH and key reuse.
- [rfc10042-hybrid-security](https://www.rfc-editor.org/rfc/rfc10042.html)，Sections 1 and 5. Independence and security relative to the stronger scheme, per-connection randomness, KDF and random-oracle assumptions.
- [rfc8018-component-options](https://www.rfc-editor.org/rfc/rfc8018.html)，Appendices B.1–B.3 and A.4–A.5, optional PBES2 ciphers including RC5-CBC-Pad (§B.2.4), HMAC PRFs and PBMAC1 MAC schemes.
- [rfc9941-sntrup-goal](https://www.rfc-editor.org/rfc/rfc9941.html)，§4, IND-CCA2 design goal for sntrup761 and separate analysis of the SHA-512 hybrid.
- [sec2-p521](https://www.secg.org/sec2-v2.pdf)，§2.6.1, recommended parameters for secp521r1.
- [signal-ml-kem-braid-rev1](https://signal.org/docs/specifications/mlkembraid/)，KEM parameter table and incremental KEM interface for Braid.
- [signal-pqxdh-primitives](https://signal.org/docs/specifications/pqxdh/)，§§2.1–2.2, choice of curve, example KEM, XEdDSA, DH and HKDF inputs.
- [signal-ratchet-recommendations](https://signal.org/docs/specifications/doubleratchet/)，§§2.3, 3, 7.1–7.2 and 8.11, DH ratchet, external functions, integration, recommended DH/KDF and sparse exchange choices, CBC and HMAC example, recording after compromise.
- [signal-x3dh-primitives](https://signal.org/docs/specifications/x3dh/)，§§2.1–2.2, parameter choices and cryptographic notation for DH, Sig and KDF.
- [signal-xeddsa-rev1](https://signal.org/docs/specifications/xeddsa/)，§§2–3, 5–6, conversion of public keys, calculate_key_pair, XEdDSA signing and verification.
- [solana-required-signers](https://solana.com/developers/docs/core/transactions/transaction-structure)，Signatures and Message → Header. Ed25519 over the serialized message, fee payer and num_required_signatures.
- [xrpl-authorization-methods](https://xrpl.org/docs/concepts/accounts/multi-signing)，Introduction and signer list quorum. Coexistence with master and regular authorization and minimum combined weight.
- [xrpl-hash-identifiers](https://xrpl.org/docs/references/protocol/data-types/basic-data-types)，Hashes, SHA-512Half construction, transaction and ledger identifiers, and distinction from SHA-512/256.
- [xrpl-master-disable](https://xrpl.org/docs/references/protocol/transactions/types/accountset)，AccountSet Flags, asfDisableMaster and its corresponding ledger flag lsfDisableMaster.
- [xrpl-single-key-authority](https://xrpl.org/docs/concepts/accounts/cryptographic-keys)，Master Key Pair and Regular Key Pair. Enabled master authority, replacement of regular keys, exceptions and consequences of disclosure.
- [xrpl-validation-key-250](https://github.com/XRPLF/rippled/blob/2.5.0/src/libxrpl/protocol/STValidation.cpp)，STValidation::isValid, getSignerPublic key type assertion and verifyDigest.
- [xrpl-validation-message](https://xrpl.org/docs/concepts/consensus-protocol/consensus-structure)，Validation messages with a signed ledger hash and supermajority comparison.
