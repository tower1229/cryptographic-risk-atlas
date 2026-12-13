# 独立读取 public.json

使用 Node.js 24 和已校验的 Schema 0.6.0 公开快照。取得候选包时，先按包首页核对可信清单，再在 `consumer/` 根部运行。用源仓库时可提供本地导出的同版快照。 [公开数据契约](../../docs/DATA_CONTRACT.md#schema-compatibility)

```powershell
node --permission --allow-fs-read=. examples/public-reader/run.mjs public.json examples/public-reader/fixtures/rs256.input.json
node --permission --allow-fs-read=. examples/public-reader/run.mjs public.json examples/public-reader/fixtures/kem-conflict.input.json
```

| 构造样本 | 预期 |
| --- | --- |
| [RS256 输入](fixtures/rs256.input.json) · [输出](fixtures/rs256.output.json) | 2047 位实测模长命中 `weak` 投影。返回原裁决、绑定、判据和证据，另列 JOSE 规范下限。改为 2048 位仍需补充威胁前提。 |
| [ML-KEM-768 输入](fixtures/kem-conflict.input.json) · [输出](fixtures/kem-conflict.output.json) | 实测 `k=4 count` 与规范 `3 count` 冲突，保留成员身份和依据，`status` 为 `conflict`，适用裁决为空。 |

命令接收快照与查询 JSON 路径。也可直接调用 `readPublic(snapshot, request)`。用 `value` 提供精确 ID、名称或注册值，RS256 风险查询使用 `iana.jose.alg`。用 `observations` 提供用途、属性和有依据的前提。数值观测使用 `{"eq": 数值, "unit": "单位"}`。文字前提仅在能确认时按原句提交。

从 `identity` 查看候选、选中对象和身份依据。规范值见 `normative` 与 `origin.fixed`，实测保留在 `input`。分支的 `missing` 是缺项，`conflicts` 是冲突，`applicableDecisions` 只列本次适用的裁决。ML-DSA-44 的类别适用性见 `categoryFacts`。`view: "policy"` 可单独查询机构政策。命令遇到不可读取的输入退出 1，合法查询用 JSON 的 `status` 报告处理结果。

该示例覆盖 JOSE RS256、RSA 签名政策、ML-KEM／ML-DSA／SLH-DSA 的成员定位及窄场景裁决。支持必要数值谓词的 `eq/lt/le/gt/ge` 合取、固定规格比较和出处定位。集合 `in`、范围减法 `except`、判据复算、全文推理和通用扫描超出示例范围。遇到无法解释的必要条件会保留停止原因。 [观测采集、接入程序与参考 CLI 对照](INTEGRATION.zh-CN.md)
