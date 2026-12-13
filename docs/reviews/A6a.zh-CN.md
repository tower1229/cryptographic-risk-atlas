# A6a · 许可范围与权属核查回执

**独立消费包具备按拟议双许可发布的路径，现有 T6 实物仍是内部候选。** 首发在权限上只需处理消费包。但负责人须确认项目有权授出的内容，处置混合字段及样例中的第三方文字和目录素材，交付实际适用的许可文本、署名及例外清单，并在新候选上复验。较大的三种公开范围另有阻塞。A6a 核查意见供负责人验收，A6 的许可授予及发布决策仍待负责人。 [任务单](../tasks/A6a.md) · [T6 签收](../tasks/T6.md) · [当前许可状态](../../LICENSE_POLICY.md)

核查日期为 **2026-12-13（Asia/Shanghai）**。起点 `c4315e7271fdc90e0570f3e6fdb488f657072af35062bb31f2e17f2bd94d6f37`，分支 `codex/phase1-a6a-rights`，开始时工作区及暂存区干净。沿用 Git 忽略的 `dist/phase1-t6-candidate` 与 Node.js 24.22.3、npm 11.19.1、Git 2.51.0.windows.1。固定成品提交是 `f69021bcc9df3df3ef42039cb96dcb98e71daa9bceb38a0eceeddce675558eb3`。由同一审计执行者读取实物、核对源记录和公开条款。未取得权利人的单独确认。

**2026-12-13 R1 补正。** 原审计固定于 `db10ddef751efece2f4082b3ca416ea8563780940e7ab2f8ced6c373659ae99b`，其时间、基线和统计留在本回执。当前来源归组为 69 组。原 `NIST-SERIES` 50 条中有七条改按网页、演示稿或工作簿处理，SP 800-38B 正式附录仍归系列。消费侧新增 90 对文字线索的逐组处置。C2 复验应同时覆盖事实、注释、条件和裁决理由。四种公开范围、权属及署名的决定继续适用。 [R1 补正回执](A6a-R1.zh-CN.md) · [修订后的来源索引](A6a-sources.zh-CN.md)

## 四种公开范围的决定

| 范围 | 已查事实及可保留项 | 阻塞、最小补救与复验 |
| --- | --- | --- |
| **独立消费包** | 27 文件和 350 条证据。可保留项目有权授权的整理、裁决、文档、代码和 Schema，可保留单项事实、原出处、IANA 技术注册数据及独立结果。`public.json` 的证据对象无非空 `excerpt`。实际发布载荷仍有机构立场措辞、目录衍生内容与输出。 | **C1 权属和授权主体未闭合**。按代码／Schema、数据文字及选编、文档与贡献逐组确认。**C2 第三方表达需处置**。优先逐字段处理 RFC 近原文、NIST 表／原句署名、IANA 与 RFC 混合状态、CycloneDX 可保留内容，未知商业许可时保留引用、结构事实和自拟表述。**C3 许可交付缺失**。定稿两份许可文本、适用范围、第三方例外和随包署名，更新内部候选提示和引用指引。重新跑字段及输出审计、独立读包、离线链接、CLI 样例和新包完整性校验。 |
| **另公开维护包** | 7 文件。复现实用的结构差异、版本与项目编写索引可以保留。新增完整审核导出、冻结 T1 公开快照、处置、内部审核字段及 55 个非空摘录。 | 除 C1–C3，按 `--excerpts` 逐条去除或改写未清权的文字，保留有出处的 IANA 单元，确认 NIST 及 RFC 保留项的声明。核对内部审核、访问、档案地址和导入元数据，决定公开范围。对 T1、完整导出、总回执和影响索引扫描同源文字镜像，跑原生版本比较和投影一致性校验。该阻塞不影响单独消费。 |
| **公开仓库当前树** | 起始树 723 个 Git 跟踪常规文件。随树分发项目脚本、维护资料、技能、测试、完整源记录。锁文件只有依赖元数据。可保留项目已清权的程序、Schema、方法学与自编测试。 | 除消费侧问题，当前树包含摘录的 YAML、IANA 实体 XML、CycloneDX 98 族有序抽取、内部研究回执和技能文档。应对目标树按路径清权，保留适用的上游许可／通知，核验贡献与 AI 辅助来源，排除未确认的附件、模板和试用记录。固定目标 `git ls-tree`，逐项复看下节的实物及提交。XML 与完整目录问题可留待仓库范围，独立包只需处理自己带出的数据。 |
| **公开含历史仓库** | 本机起点与 `--all` 可达均为 137 个提交，含历史失败稿、删档与 Git 身份元数据。可按对象审核而保留可清权提交与项目可公开的历史。 | 逐个拟发布 ref 和可达对象审核第三方旧版本、贡献权属及个人元数据。若要保留完整历史，旧对象与当前树同样须批准。若只批准当前树，另在获批的渠道用干净快照交付，不随附 `.git`。将历史范围另行决策。列出实际拟发布的 ref、对象集、路径和声明再复验。原仓库历史及其他本地对象保留原状。 |

## 消费包逐文件清单

下表路径均相对 `consumer/`。`项目 CC` 指确认权属后项目可授的 CC BY 4.0 范围，`项目 Apache` 指确认权属后项目可授的 Apache-2.0 范围。第三方素材按实际条款落到字段、段落或输出。构建关系以固定候选的打包脚本为准。 [构建脚本](../../scripts/t6/build.mjs) · [逐来源条款](A6a-sources.zh-CN.md)

| # | 文件 | 来源、范围、例外及处置 |
| --- | --- | --- |
| 1 | `SHA256SUMS` | 由 26 个载荷字节生成，文件名和摘要用于完整性校验。发布时随实际载荷生成新清单，从可信渠道提供清单本身摘要。 |
| 2 | `version.json` | 构建器生成的提交、数据及锁文件摘要、工具版本。候选值 `phase1-t6-internal` 属内部标签，正式包用新标识和对应摘要，保留旧签收回溯。工具及锁文件字节未随之分发。 |
| 3 | `public.json` | `buildDataset()` 后经 `publicDataset()` 生成。`criteria` 为项目判据，`entities` 中名称、标识、参数、事实和机构用词需逐项归源，项目原创文字和合法选编可用项目 CC。`decisions`、`projections`、`bindings`、`parameters`、`criterion_checks` 组合项目判断和已引用事实，派生不改变输入来源。`evidence` 是文献元数据、短定位及现有说明，`evidence_usage` 为派生索引。`review` 保留复核和导入元数据。确认可公开、可识别程度及项目署名资格。字段的优先处置见下节。 |
| 4 | `verify.mjs` | 仓库 `scripts/t6/verify.mjs` 原样，项目 Apache。内置 Node 标准库导入，候选专用摘要、标记和 CLI 提示由发布构建针对实际候选复算。 |
| 5 | `README.zh-CN.md` | `docs/candidate/README.zh-CN.md.in` 模板。项目 CC，PowerShell 可复制代码块用项目 Apache，样例名称与输入为标识或构造值。获准发布时换掉首段内部限定，标出许可、例外、校验和引用入口。 |
| 6 | `LICENSE_POLICY.md` | 根文件适配 `package.json` 链接。政策文字为项目 CC 候选。正式包需有效范围、两份许可文本及第三方通知，现有的 `UNLICENSED`／`private` 表示候选事实。 |
| 7 | `SOURCE_POLICY.md` | 根文件适配包外候选路径。项目 CC，保留书目、注册表语法和技术标签。未来区分原文、项目摘要及受权复用，校对 `original_status` 的保存规则与发布结果。 |
| 8 | `METHODOLOGY.md` | 根文件原样。项目政策、规则与裁决解释拟为项目 CC，外引 NIST SP 800-57 的强度事实、表定位与项目 112-bit 比较逻辑各归来源。 |
| 9 | `methodology/criteria.json` | 仓库判据原样，六项。随 `public.json` 配套一致。机器可读判据及阈值判断属于项目 CC 拟议范围，可用外引数字以出处说明。 |
| 10 | `schemas/common.schema.json` | 仓库共享 Schema 原样，项目 Apache。`$schema` 和 `$ref` 给出标准元 Schema 或本地引用，不随包交付上游元 Schema。 |
| 11 | `schemas/entity.schema.json` | 仓库审核实体 Schema 原样，项目 Apache。共享 Schema 和字段定义属于实现，属性名、单位与通用类型单列为技术标识。 |
| 12 | `schemas/evidence.schema.json` | 仓库审核证据 Schema 原样，项目 Apache。`excerpt` 属性的定义本身不含摘录。文档应保留它与实际公开快照字段的区别。 |
| 13 | `docs/SCHEMA.zh-CN.md` | `docs/candidate/SCHEMA.zh-CN.md.in`。项目 CC，三个本地链接与仓库专用完整快照验证界线均保留。 |
| 14 | `docs/SCHEMA_0.5.0_REVISION.md` | 仓库旧版修订说明，适配为包外源码记录引用。项目 CC，示例代码块用项目 Apache。RS256／ES384／DSA 示例用 RFC 与 NIST 发行号、表和事实值，逐版保留原证据定位。 |
| 15 | `docs/SCHEMA_0.6.0_REVISION.md` | 仓库新版修订说明，适配仓库外链。项目 CC，示例代码块用项目 Apache，合成输入与项目输出分开。 |
| 16 | `docs/DATA_CONTRACT.md` | 仓库契约适配包内 `public.json`、包外比较和审核命令。项目 CC，仓库专用的 PowerShell／查询片段用项目 Apache，来源事实及状态标签保持定位。 |
| 17 | `docs/COVERAGE.md` | 仓库覆盖文档加 T6 段首。项目汇总为项目 CC，CycloneDX 固定分母及十个缺口标签关联上游，表格还使用 NIST、IANA、RFC 事实及名称。确认十个名称的归源及适用声明，保留统计、事实与外链，发布包的对账证据应可从获批渠道独立取得。 |
| 18 | `docs/CITATION.zh-CN.md` | `docs/candidate/CITATION.zh-CN.md.in`。项目 CC。引用例子含项目 ID、上游定位、政策和结论区别。正式版把必要许可署名与可选研究复现分开，按包内有效声明链接。 |
| 19 | `examples/public-reader/README.md` | `docs/candidate/reader.zh-CN.md.in`。项目 CC，示例命令／JSON 调用用项目 Apache，产品和算法名称属标识。核对命令位置和仓库功能说明。 |
| 20 | `examples/public-reader/INTEGRATION.zh-CN.md` | 仓库样例指南，构建器改读取路径。项目 CC，JavaScript 代码段用项目 Apache。固定观测是构造案例，示例返回会复制公开事实、政策及定位，随源字段处置。 |
| 21 | `examples/public-reader/integration-demo.mjs` | 由适配后的单一 JavaScript 围栏逐字节抽出。项目 Apache，代码中的参数是构造输入和规范事实，运行输出另随 `public.json` 的权利来源。 |
| 22 | `examples/public-reader/read-public.mjs` | 仓库原样。项目 Apache，Node 内置模块。代码会传播所查 `policy` 的文句以及数据事实和出处，修订后的公开数据与例外列表须重放此入口。 |
| 23 | `examples/public-reader/run.mjs` | 仓库原样。项目 Apache，Node 内置模块和随包读包器，stdout 权利随实际输出。 |
| 24 | `examples/public-reader/fixtures/rs256.input.json` | 仓库的合成请求，注册值与 2047 bits 为技术标识或测试值，独立自编样本拟按示例范围处理。 |
| 25 | `examples/public-reader/fixtures/rs256.output.json` | 仓库固定输出，实物从同版输入＋`public.json` 重放一致。含 RFC 7518 的规范事实、IANA `RS256`、NIST 强度事实及项目裁决，政策为空。复验出处完整及变更后快照一致。 |
| 26 | `examples/public-reader/fixtures/kem-conflict.input.json` | 仓库的合成冲突请求，ML-KEM-768 是标准标识，观测为构造的测试值。自编样本拟按示例范围处理。 |
| 27 | `examples/public-reader/fixtures/kem-conflict.output.json` | 仓库固定输出，实物重放一致。显示 FIPS 203 §8 表 2 的固定值、出处及项目冲突信息，政策为空。规范事实保持出处。更新后重新比对样本。 |

**实物检查。** 12 份 Markdown 的行内链接中，按本次忽略 fenced code 的口径核对 57 处包内相对链接及其标题，另识别 12 处外链，仅作为文献定位。维护侧另有 6 处包内相对链接，两侧合计 63 处，与 T6 签收一致。仓库专属路径仍出现在覆盖对账、历史 Schema 说明、契约和 CLI 文中，均以包外材料或路径说明出现。若只发布消费包，`docs/COVERAGE.md` 的 T5b 复验说明应给经批准的公开替代定位，或说明可由上游与包内文件复核的范围。消费包未见依赖目录、锁文件本体、第三方原件、许可正文或 NOTICE。两份固定输出政策均为空，动态接入样例三行中仅首行的政策查询带出四处 `original_status`，涉及 SP 800-131A Rev. 2、FIPS 186-5、IR 8547 等。实际运行输出 SHA-256 与 T6 一致。 [接入样例仓库原件](../../examples/public-reader/INTEGRATION.zh-CN.md)

## 混合字段与第三方材料

**已查事实。** 838 条 `facts`、247 条 `notes`（其中 150 条连接事实），350 个 ID 均出现在 `evidence_usage`，其中 `rfc9496-ristretto255-group` 无反向参考，仅随证据目录保留书目与定位。`facts[].passage` 三处属于定位，分别为 `jose-es384-binding`、`jose-es384-signature-encoding`、`srp-tls-legacy-group-support`。证据还能由 `facts[].statement`／`values`、`identifiers`、`scope.conditions`、`notes`、`reason`、输出 `normative`／`sources` 进入发布表面。样本对照包括 ES384 的 RFC／IANA 标识和定长、FIPS 203 的三参数集规范值与接入冲突、SP 800-57 和 IR 8547 的数值与条件、RFC 6151 文字、CycloneDX RIPEMD 及十个覆盖缺口。未见源码或规范参考实现随这些数据复制。这个判断是本地结构遍历和高风险字段抽查，全文比对、代码相似度和未知源逐版本授权仍有限制。 [来源及样本矩阵](A6a-sources.zh-CN.md)

**机构立场。** 非空 `original_status` 有 124 处、54 种文本，按文本、机构、版本、证据集合进一步分为 79 组。NIST 59 处，NIST 撤回公告 1，IETF 34，IANA 24，总统行政令 3，OMB 3。脚本把单处记录定位到实体及下标，沿 `facts` 追到原件与旁证。相同标签可分别来自 FIPS 过渡、RFC 规范或 IANA 技术注册表。相同字符串涉及不同 RFC 的 TLS 和 SSL 条款，保留相应原出处。政策原词、标签、简写日期、缩写规范词和近原文句各依实际使用与适用条款处理。近原文或疑似改作优先处理 RFC 6151、9580、4346、5246、7568、9325、10015。保留独立事实，确需引用时隔离、定位原版和随附原通知。字段名的 `original_` 也不能证明是原句。若发布版对现有字段换成项目自述，应在文档／输出区分状态值、机构原文和项目摘要，重新确认机器语义、稳定 ID 连通和变更记录。 [逐组条款](A6a-sources.zh-CN.md#rfc-版本正文与代码组件)

**R1 的字段复核。** 55 条非空维护摘录与消费 JSON 的字符串值比对，复现 25 个摘录 ID、89 个唯一字段、90 对。RFC 6151 §2.3 的近逐字措辞实际出现于 HMAC-MD5 的事实和注释，RFC 7568 §3 的两句禁止要求被近似连写于 SSLv3 事实。其他命中含技术值、项目摘要复用，以及需补证的合成条件。`--overlaps` 输出逐对定位、实际引用来源和处置组。匹配及未匹配都只供人工溯源，发布结论按实际原文、适用条款及后续处置确定。 [字段、原件及处置](A6a-R1.zh-CN.md#逐组溯源及处置)

**数据库与目录。** 技术值、注册名、时间等单项事实通常可独立保留。短字符串在多处重复或空 `excerpt` 只能描述实物，不能证明权利。连续表述、独创的选择和编排、定序目录、跨字段的重复抽取可能有另外的权利。CycloneDX 消费侧只见 RIPEMD 的四个变体名、覆盖统计、十个缺口及引用，整份有序清单及按族研究结果在仓库。IANA 的选定单元有 CC0 条款依据，源记录里链接的 RFC 文字依 RFC 条款。FIPS 203／204／205 的参数、IR 8547 的表值与可保护表达分开。NIST 原表、原句或派生文字如保留，按原权利主体条件加清楚的书目和 credit，逐件核对外引第三方。 [美国版权局数据库说明](https://www.copyright.gov/register/tx-databases.html) · [欧盟数据库指令第 7 条](https://eur-lex.europa.eu/eli/dir/1996/9/art_7/oj/eng) · [逐来源条款](A6a-sources.zh-CN.md)

## 维护包逐文件初筛

下表路径相对 `maintainer/`。T1、完整导出和两个差异文件须作为实际正文核查。README 的相对文件链接有效，要求从源仓库运行的脚本和工具没有复制进维护包。 [生成关系](../../scripts/t6/build.mjs)

| 文件 | 新增范围、处理及复验 |
| --- | --- |
| `README.zh-CN.md` | 维护者模板，项目 CC，PowerShell 片段项目 Apache。内部用途、仓库引用和审核路径需由负责人决定。 |
| `full.json` | 同版完整审核导出，350 条证据及 55 条非空 `excerpt`。13 条 NIST 技术系列、20 条不同年代 RFC、10 条 IANA 行材料、1 条联邦公告、11 条论文／公告／站点类。包含访问日期、档案地址、摘要、差距、审核状态、作者侧决策等新增字段。对照 `--excerpts` 的 ID、版本、定位和摘要，逐条留下出处和处置。IANA 行按其条款可留，其他是否原文或独立转述取决于同版本实读。 |
| `t1-public.json` | 从冻结旧源重建，348 条证据，无非空 `excerpt`。较现版缺 `fips186-2-change-notice-1-modulus`、`rfc8332-ssh-dss-context`。也含 124 处／54 种状态，按旧字节及同文不同出处复查。 |
| `release-receipt.json` | 由两版数据生成，41 个真实变化及 7 个判据复核，含保留、替换及撤回范围和理由。项目编写处置拟用项目 CC，扫描旧版正文、元数据和处置理由是否带出应排除材料，验证两端配套。 |
| `impact-index.json` | `docs/reviews/T5b-release.json` 原样，作处置索引和复核路径，含审核元数据变化、证据反查和反例。项目 CC 与第三方引用按实际用法处理，复查版本性内容、内部角色和证据元数据再比较。 |
| `version.json` | 构建器生成实物摘要、Git 版本、工具关联及技能树 OID。只指向技能文件，不分发技能正文。 |
| `SHA256SUMS` | 6 个载荷的文件名和摘要，随获准公开的维护候选重算。 |

同一项目证据备注与原许可有差异风险。例如 `rfc6151-md5-security-considerations`、`rfc9864-jose-ecdsa-fully-specified` 的文字需对原句复验，不能继承 `license_note` 的摘要结论。研究论文的已列摘录多为研究结果综合，SLOTH 的实际论文文本仅有带条件的非商业复制权，ACM 的两个纸版也无覆盖本目标的普遍商用复制条款。即便决定保留独立摘要，仍应为摘录与摘要区分清晰来源，并检查维护结构中的复制件。 [论文及许可条款](A6a-sources.zh-CN.md#论文报告其他标准和产品材料)

## 当前树、贡献和整个 Git 历史

- **已查事实。** 起点 723 个 Git 条目均为常规文件，无 Git 子模块。抽查 `data/reviewed`、`docs/reviews`、`tests/data-validation`、`tests/query-contract/phase1`、`scripts`、`schemas`、`examples`、`.agents/skills`、`.github`、`CONTRIBUTING.md` 和依赖锁。当前树未见随包的 `node_modules`、第三方库二进制、整本标准或完整论文。例外是 `tests/data-validation/fixtures/jose-row-dates.xml` 实际抽取并复排 13 个 JOSE 官方记录及注册组更新时间，核对另一子注册表的同名行。`tests/query-contract/phase1/cyclonedx.json` 有 98 项上游原序的 `family` 字段，同时有本项目的实体、裁决和备注。`docs/reviews/cyclonedx-*` 记目录名、次序、复核和研究结果。IANA 例外明确标为 CC0 路径，CycloneDX 完整抽取至少单列 Apache 来源及通知，已复得有序名称，上游网站原始快照字节仍未取回。 [XML 样本](../../tests/data-validation/fixtures/jose-row-dates.xml) · [目录清单](../../tests/query-contract/phase1/cyclonedx.json) · [目录审计](cyclonedx-algorithm-family-coverage.zh-CN.md)
- **依赖与外来代码。** 四个直接开发依赖 `ajv`、`ajv-formats`、`fast-xml-parser`、`yaml`。锁文件共 15 个包条目（13 MIT、1 BSD-3-Clause、1 ISC），仅为元信息。现有安装中 14 个根目录有 `LICENSE`／`license`，`@nodable/entities` 仅核到锁项 MIT 与包元信息，打入未来整包前需查该版完整文件与原声明。消费者四个 `.mjs` 只有 Node 标准模块及包内相对模块。引用实现的许可证不能给本项目代码确权。若发布渠道未来携带依赖或打包后的代码，应检查实物中原许可证、版权和适用 NOTICE。仓库 CI 的外部 Actions 是引用，在当前树未见 vendoring。 [元信息](../../package.json) · [锁文件](../../package-lock.json) · [CI](../../.github/workflows/ci.yml)
- **贡献权属待确认。** 137 个可达提交有两种原始作者显示名（82／55），三种提交者显示名（82／38／17），61 处 `Co-authored-by`，无 `Signed-off-by`。两组都触及数据、文档、脚本、测试、Schema、技能等，范围可从两组早期提交 `a4527bd31331`、`4f592e1e9798` 和起点历史追溯。显示名、工具署名、作者邮箱是否相同均不能证明身份、雇佣、权利归属或同意双许可。贡献说明和 PR 模板未见已采用的授予条款或 CLA／DCO 约定。请负责人书面确认实际权利人及可用署名，确认设立前及早期贡献、雇佣或委托成果、是否有转移或代授权、Apache 权限及专利授权资格。数据库如在相应法域享有特别权利，还需确认实际数据库制作者、投入承担及可授范围。有关署名只使用核准后的主体。 [贡献说明](../../CONTRIBUTING.md) · [PR 模板](../../.github/PULL_REQUEST_TEMPLATE.md) · [Apache-2.0 §§2–3、5](https://www.apache.org/licenses/LICENSE-2.0)
- **研究回执与工具生成待确认。** 消费快照有 152 个实体含 `review.reviewer`、86 个含 `review.imported_from`。该类字段仅记录复核／导入。Muse 回执记有盲审、首稿及采纳修订，现存技能从 `3fbcc9d` 起，包中只通过维护版本指针定位。负责人需确认哪些内容转录、人工改写或为原创综合，具体服务、账户主体、使用日期与当时条款可否覆盖，相关输入和结果有无外来材料或保密约定，技能或模板有无第三方来源。平台向账户方的输出权约定不能解决外来素材授权、雇主或委托权属、是否产生版权等问题。维护／仓库另外检查试用输入输出的公开同意和内部标签。 [Muse 收录回执](cyclonedx-muse-inventory.zh-CN.md) · [盲审采纳记录](muse-blind-followup.zh-CN.md) · [审核技能](../../.agents/skills/crypto-evidence-review/SKILL.md) · [服务条款入口示例](https://openai.com/policies/services-agreement/)
- **历史初筛事实。** 非浅 SHA-256 仓库。起始时 46 个 `--all` 引用（20 本地分支、15 远程跟踪、11 工具引用），均无只在本地其他引用可达而从起点不可达的提交。137 提交、2,572 个可达对象、806 个出现过的路径，60 个历史删除路径。抽查最大历史 blob、仓库初始化、已删流程技能和回执、IANA XML 首次引入 `8fcf07a`、CycloneDX 固定清单首次引入 `2d462f0` 及数据摘录／状态文本的历史变化。历史 `0810046` 删除早期技能／工作流及多份研究说明，旧版本仍可取。`git fsck --full --no-reflogs --unreachable` 另见 1 个不可达提交、3 blob、9 tree，属本机对象集单独风险，未展开其内容。整 `.git` 复制会扩大暴露面。原始 Git 作者、提交者、签名尾注、refs 与消息同样属于待批准的发布内容。文件型筛查未见大型原件或二进制附件，未逐一人工复审所有历史文本，也未查询远程实际 refs 或隐藏服务器对象。 |

## 可执行的许可方案与署名草案

**专业判断。** CC BY 4.0 §§2–4 支持共享和改编含商业使用，条件落在许可覆盖范围。共享受许可内容时，依 §3(a) 在合理可实现的方式下保留提供的作者及指名署名方、版权声明、许可与免责声明提示、材料 URI，标明本次修改并留前次修改指示，同时附许可文本或链接。收到许可方要求时在合理可行范围移除相应署名信息。§2(a)(5) 禁止对受许可材料再施限制，不得借署名暗示背书。若 §4 的特殊数据库权确实存在且由项目持有，§4(a) 允许抽取、复用、复制及共享全部或实质部分。§4(b) 在下游享有此类数据库权的数据库中纳入全部或实质部分时，将该数据库本身作为改编材料。§4(c) 共享全部或实质部分须满足 §3(a)。单项事实和适用法下可自由使用的部分无需凭该许可取得权利。依法独立保护的原创编排、文字和可许可的数据库权可纳入。应该用内容范围及例外清单具体指出代码、第三方和公共领域材料。 [CC BY 4.0 法律文本](https://creativecommons.org/licenses/by/4.0/legalcode.en)

Apache-2.0 拟用于项目拥有的程序、CLI、校验器、示例代码、Schema 和文档内标出的可复用代码。§4(a)–(d) 要求分发时提供许可副本，显著标示修改过的文件，并保留适用的版权、专利、商标和署名声明。上游携带且适用的 `NOTICE` 应按许可允许的位置保留可读署名。`NOTICE` 不是许可正文，也不改变许可。§3 专利许可仅及有权授出的特定贡献专利权利要求，§6 的商标规范与第三方标准的实施另行处理。两份拟议许可都可满足免费商业使用、收费集成、自愿回馈和私有修改的目标。发生共享或分发时仍履行相应条件。 [Apache-2.0 正文](https://www.apache.org/licenses/LICENSE-2.0)

拟议包级署名文字可放在许可证及声明入口，下游产品可在关于页面、集成文档或随附声明的合理位置给出同等信息。

> PQC Risk DB，© `<年份>` `<权利人>`。项目有权许可的数据整理及原创文档按 CC BY 4.0 使用。作者及指名署名方为 `<署名主体>`。本集成对 `<修改内容>` 做了修改，延续原有修改标记。版权、源材料、许可与免责声明见 `<项目归属页 URI>`，各来源材料按随附第三方声明所列范围使用。

实际分发程序、Schema 或代码片段时，随附对应 Apache-2.0 及适用通知。逐条覆盖 API 结果的品牌标识、强制反馈或推广条件不属于本方案。可选的研究复现写法独立成段。

> PQC Risk DB `<公开版本>`，Schema `<版本>`，方法学 `<版本>`，`release.data_revision` `<SHA-256>`，`release.criteria_revision` `<SHA-256>`，`public.json` SHA-256 `<摘要>`，由 `<可复现版本 URI>` 取得。用 `rsa-short-sig-r16-a` 及实际投影的 `origin.path`、事实 `rsa-short-sig-range-strength` 和条件范围定位项目判断，对照判据 `R16-A` 及 RFC 7518 §3.3、RFC 8017 §8.2、NIST SP 800-57 Part 1 Rev. 5 §5.6.1.1 表 2。

保留可验证的独立数据包只需发布实际内容所适用的条目、书目和许可声明。拟采用的范围、权利人、署名文本、发布版本、渠道及是否公开更大范围，由负责人签收后确定。

## 复验与本地交付

以下为原 A6a 的复验入口，在仓库根执行。原四种统计输出均仅读本地既有成品，审计输出用 ID、字段与内容摘要指认。原回执提交为 `db10ddef751efece2f4082b3ca416ea8563780940e7ab2f8ced6c373659ae99b`。当前脚本对原命令采用修订后的归组。R1 新增 `--overlaps`，相关结果见补正回执。 [统计入口](../../scripts/a6a/inspect.mjs) · [来源与未知项](A6a-sources.zh-CN.md) · [R1 验收入口](A6a-R1.zh-CN.md#本地复验与交付)

```powershell
$kit = 'dist/phase1-t6-candidate'
$base = 'c4315e7271fdc90e0570f3e6fdb488f657072af35062bb31f2e17f2bd94d6f37'
node scripts/a6a/inspect.mjs $kit --summary
node scripts/a6a/inspect.mjs $kit --evidence
node scripts/a6a/inspect.mjs $kit --stances
node scripts/a6a/inspect.mjs $kit --excerpts
node scripts/t6/verify-maintainer.mjs $kit f69021bcc9df3df3ef42039cb96dcb98e71daa9bceb38a0eceeddce675558eb3
npm.cmd run check:repo
git diff --check
git diff --cached --check
git diff --cached --name-status
git diff --name-status $base HEAD
git status --short --branch
```

| 检查 | 结果 |
| --- | --- |
| 成品校验 | 开始和提交前均通过。消费清单 `83fadb7c44fc6b9cdaff3f01391cb246c15efb4e49018cdd67170b379c8bbd3e`，公开 JSON `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`，维护清单 `79603d2bffa2da4d08da3eb7457e2df03a20931c23c664620abc6641058ea236`，三值与 T6 一致。维护校验计 6 个载荷、41 项真实变化、7 项判据复核。 |
| 逐文件、逐 ID 统计 | 消费 27、维护 7（各含自身清单），证据 350／350 分入 65 组，状态 124／54，维护 55 非空摘录，消费零。两个固定输出的字节和接入样例 stdout 一致。 |
| 仓库检查、差异检查 | `npm.cmd run check:repo`、`git diff --check`、`git diff --cached --check` 均通过。提交范围为本回执、同目录来源索引及 `scripts/a6a/inspect.mjs`。 |
| 本地交付 | 保留本地原任务分支与 T6 忽略目录。当前回执、来源索引和只读脚本以单独审计提交交回负责人。 |
