# 密码风险图谱

[English](README.md) · [在线查询](https://tower1229.github.io/cryptographic-risk-atlas/) · [组合图谱](https://tower1229.github.io/cryptographic-risk-atlas/atlas.html) · [证据索引](https://tower1229.github.io/cryptographic-risk-atlas/evidence.html) · [条目对比](https://tower1229.github.io/cryptographic-risk-atlas/compare.html) · [覆盖统计](https://tower1229.github.io/cryptographic-risk-atlas/coverage.html)

Cryptographic Risk Atlas 帮助你从扫描结果中的算法名、参数或协议标识符出发，判断哪些风险评定适用、还缺少什么信息，以及如何查证原始依据。底层开放数据库 **PQC Risk DB** 同时记录传统密码风险与量子计算带来的风险。

## 从一条扫描结果开始

- 查询 [RS256](https://tower1229.github.io/cryptographic-risk-atlas/entities/jose-rs256.html) 时，先确认签名方案，再查看实际 RSA 模数长度。仅有标识符时，不能判定是否使用了短密钥。
- 打开 [Bitcoin 组合图谱](https://tower1229.github.io/cryptographic-risk-atlas/atlas.html#bitcoin)，对照外环的整体评定和内层的直接组件。组件的评定不会自动传递给组合。点击详情核对输出类型、签名公钥是否已知等条件。
- 查看[覆盖统计](docs/COVERAGE.md)时，区分已收录、已有明确评定和仅有事实依据。各标准和注册表的统计范围不同。

## 集成与复核

从[集成指南](docs/CONSUMERS.md)选择[批量查询](examples/batch/README.md)、[CycloneDX CBOM](examples/cyclonedx/README.md)或 [Python 示例](examples/python/README.md)。使用前请[核验数据快照](releases/README.md)，引用时保留版本、摘要、记录 ID、适用条件和原始出处。

[评定方法](METHODOLOGY.md) · [数据契约](docs/DATA_CONTRACT.md) · [来源政策](SOURCE_POLICY.md) · [贡献指南](CONTRIBUTING.md) · [许可范围](LICENSE_POLICY.md) · [品牌资料](docs/BRAND.md)
