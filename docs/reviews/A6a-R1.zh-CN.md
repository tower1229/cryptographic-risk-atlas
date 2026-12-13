# A6a-R1 · 许可核查补正回执

**NIST 来源已按实际载体重分，独立复验得到 25 个摘录 ID、89 个唯一字段路径、90 对 ID 与路径。** 消费包实际带出的近原文包括 RFC 6151 的 HMAC-MD5 事实及注释、RFC 7568 的 SSLv3 事实，以及若干 TLS 条件、政策与事实中的表述。后续 C2 处置应覆盖这些字段及会传播它们的输出。原 A6a 的四种公开范围建议仍适用。 [补正任务](../tasks/A6a-R1.md) · [主回执](A6a.zh-CN.md) · [来源索引](A6a-sources.zh-CN.md)

核查日期 **2026-12-13（Asia/Shanghai）**。本地 `codex/phase1-a6a-r1` 从干净的 `835498e05e8ab5fb3ef031c46cb506652e7623f5689a732491e9d3a9cafd7b92` 开始。原 A6a 审计提交 `db10ddef751efece2f4082b3ca416ea8563780940e7ab2f8ced6c373659ae99b` 留存。复用固定 T6 `f69021bcc9df3df3ef42039cb96dcb98e71daa9bceb38a0eceeddce675558eb3` 及现有 Node 环境。由同一审计执行者复核两项问题。负责人首轮通过项沿用。

## NIST 材料与条款

原 `NIST-SERIES` 的 50 条逐 ID 对照文献号、URL 载体和实际定位。43 条归于正式系列出版物，其中 26 条为 NIST Virtual Library PDF、3 条为 CSRC 正式出版文件、13 条使用正式出版 DOI，1 条从落地页定位 SP 800-38B 附录。7 条移至下面四组。证据 ID 仍为 350 个，当前索引共 69 组，原版本、URL、定位和结构反查保持原样。

| 八项核查 | R1 判断与最小处置 |
| --- | --- |
| `nist-fips206-development` | `NIST-PRESENTATION`，2025 研讨会 Status Update PDF 第 1–3、8 页。项目使用 Falcon 与拟议标准的关系和开发状态。保留事实和会务／幻灯片链接。附件特定重印许可和图表来源仍待核实。 [会务页](https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon) · [演示原件](https://csrc.nist.gov/csrc/media/presentations/2025/fips-206-fn-dsa-%28falcon%29/images-media/fips_206-perlner_2.1.pdf) |
| `nist-approved-hmac-mac`、`nist-approved-hkdf-key-agreement` | `NIST-PROJECT`，分别为 MAC **Approved Algorithms** 和 CMVP §6.2.7 及 2026-04-09 变更记录。可保留独立的批准事实及网页出处。CSRC 页面声明允许复制和分发页面公开信息，排除标有版权的材料，并请求适当署名。引用 FIPS 198-1、RFC 5869 的原文时各自归源。 [MAC 项目页](https://csrc.nist.gov/projects/message-authentication-codes) · [CMVP 补充页](https://csrc.nist.gov/Projects/cryptographic-module-validation-program/sp-800-140-series-supplemental-information/sp800-140d) · [CSRC 使用声明](https://csrc.nist.gov/disclaimer) |
| `fips203-potential-updates`、`fips204-potential-updates` | `NIST-XLSX`。各自发布页列为潜在更新；按既有 T2／T3c 的 SHA-256 和 Sheet1 定位保留行号、日期、独立核查结论及链接。本次核对官方发布页可索引内容，工具未读到 XLSX 二进制。附件版权条件尚未知，保留单元格表达或表结构前需按同字节原件核授权。 [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [T2 工作簿复验](T2.zh-CN.md) |
| `fips203-csrc-abstract`、`nist-sp80038b-cmac-definition` | `NIST-PUBLICATION-PAGE`。两者均是 CSRC 网页 Abstract，也能定位到各自正式 PDF 的 Abstract。FIPS 203 还引用网页 2025-11-17 的 Planning Note 和 Errata 链接，三者分别归源。使用正式出版物前置摘要时才走相关 NIST 技术系列条件，网页文本走 CSRC 声明，所链工作簿另核。 [FIPS 203 网页](https://csrc.nist.gov/pubs/fips/203/final) · [正式 PDF](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) · [CMAC 网页](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final) · [正式 PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38b.pdf) |
| `nist-sp80038b-cmac-guessing` | 保留 `NIST-SERIES`。实际引用 2016-10 更新版 A.1–A.2、B 的原出版物内容，CSRC 网页是导航。保留随机猜测概率、界限及正文定位，涉及原文时按官方系列条款及例外处理。 [附录原件](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38b.pdf#page=16) · [NIST 技术系列条款](https://www.nist.gov/open/license) |

另外摸排 350 个 ID 按组的主机、载体和定位。已记录的 POODLE 作者报告托管于 OpenSSL 网站、Signal 的发布页与源代码许可、产品手册与源码仓库、IANA 注册数据与所链 RFC 等分界仍有用。未见另一处同类的网页或附件误用技术系列条款。历史/未固定版本的准确许可仍沿用索引的未知标记。 [补正后的来源索引](A6a-sources.zh-CN.md)

## 消费包文字比对及复验入口

以固定 T6 的 55 条非空维护摘录为起点。先独立用逐字段双循环重跑，随后用 `[8 词窗口 → 摘录 ID]` 索引实现可复跑脚本。两侧按 JavaScript `trim().toLowerCase().split(/\s+/u)`，窗口必须同字段内连续且完整，保留标点，只遍历字符串值。按摘录 ID 与 RFC 6901 JSON Pointer 去重。`--overlaps` 输出每对的原件 URL、版本、定位、实体／事实或裁决 ID、反查的实际证据 ID、字段摘要及下表处置组。输出可用 JSON Pointer 反查原字段，用摘要对账。

| 字段 | 唯一路径 |
| --- | ---: |
| 实体事实 `statement`／`scope.conditions` | 51／8 |
| 机构立场 `original_status`／`scope.conditions` | 15／10 |
| 实体 `notes[].statement` | 2 |
| 裁决 `reason`／`scope.conditions` | 1／2 |
| 合计 | 89 |

一条 RSA-1024 强度事实同时命中 SP 800-57 Rev. 5 的两条摘录。只有其中一条是该事实的实际引用 ID，另一条是同版同段内容。另有两条 TDEA 强度事实命中了 SP 800-57 Rev. 5 的另一摘录，实际引用仍指向同版的对称强度记录。以源、版本和原段归权，保留三次命中与反查差异。8 词窗口只复现筛选线索。匹配本身不能证明复制或侵权，匹配不到也不能证明权利已查清。表中分类是人工研判，统计阈值不用于发布门槛或自动改写。

### 两个需直接处置的事实字段

- **RFC 6151 §2.3。** `/entities/62/facts/0/statement`（`hmac-md5-rfc6151-mac-assessment`）的末句包含与 §2.3 连续相同的结论措辞，嵌入项目对不同用途的说明。`/entities/62/notes/3/statement` 也保留原句尾部，另加项目判断。MD5 的事实和状态时常接近同一 RFC 的 §2，须分别归源。建议用自拟文字保留原研究条件、消息认证用途及结论上限。确需保留原片段时，标为原文，依据 2011 版文首通知与 TLP 4.0 §3(c) 保持片段原样、署 IETF 并标 RFC 与小节。按比例和实质性核对原声明及作者标示。其他修改式复用须另有授权依据。 [原文 §2.3](https://www.rfc-editor.org/rfc/rfc6151.html#section-2.3) · [IETF 条款存档](https://trustee.ietf.org/documents/trust-legal-provisions/)
- **RFC 7568 §3。** `/entities/178/facts/2/statement`（`ssl30-rfc7568-prohibition`）实际把禁用 SSLv3 与禁止从 TLS 协商 SSLv3 的相邻句连成一个从句，整体接近原文。建议以项目语言分别写清两项规范事实。确需逐字引用时依文首通知与 TLP 5.0 §3(c) 隔离未改片段、署名和标注小节，按实际复制程度保留其通知。§3(d) 与 §4 分别限制改作并处理符合定义的代码组件，这一协议正文用语应走正文路径。此前已记的 `original_status` 单列处置。 [原文 §3](https://www.rfc-editor.org/rfc/rfc7568.html#section-3) · [TLP 5.0 勘误版](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/)

## 逐组溯源及处置

表中数字为候选对数。`source-wording` 包括原片段或近原文，可能与结构事实共处。技术事实可以独立表述，项目摘要仍受项目权属确认约束。下列条款均于本次日期查阅。NIST 正文实际保留原文或衍生材料时，先确认员工创作范围和第三方例外，附原书目及 NIST 请求的 courtesy credit。IETF 未改片段按发布版声明与适用 TLP 保留署名和出处，改作需独立依据。 [NIST 系列条款](https://www.nist.gov/open/license) · [IETF 版本存档](https://trustee.ietf.org/documents/trust-legal-provisions/)

| 处置组与对数 | 原件对照、判断及后续最小处置 |
| --- | --- |
| `BLOWFISH` 1 | 作者站 1994 版 **Abstract／Description of the Algorithm** 分别叙述密钥长度、分组与轮结构。本地把散见的技术特征合写，重合主要由术语和技术值构成。原论文及作者站版的商业复制许可未确认。留独立事实及定位，拟引原段再查原版权利。 [作者版](https://www.schneier.com/academic/archives/1994/09/description_of_a_new.html) |
| `DES-FIPS` 1 | FIPS 46-3 归档封面及 Specifications（印刷页 8）支撑历史日期、密钥位数及角色。命中落在项目将技术规格与撤回时间合写的句子，保留独立摘要并分别标封面和规格定位。 [NIST 原件](https://csrc.nist.gov/files/pubs/fips/46-3/final/docs/fips46-3.pdf) |
| `DES-EFF` 1 | EFF 1998 FAQ 成本、耗时、搜索统计及其它算法范围小节。重合集中在技术或历史事实。本地对单位和叙述作了重新组织。保留事实、范围与链接。官网通用 CC BY 4.0 只及适用的 EFF 原创材料，历史站及嵌入材料的授权范围仍待查。 [FAQ 原件](https://w2.eff.org/Privacy/Crypto/Crypto_misc/DESCracker/HTML/19980716_eff_des_faq.html) · [EFF 版权政策](https://www.eff.org/copyright) |
| `DES-WITHDRAWAL` 1 | 70 FR 28907–28908 的撤回公告 **Summary／Dates**。事实字段的撤回理由及替代建议保留了接近公告的连续表达。日期、发布主体、文号与替代建议可独立写，需沿用原文则明示美国政府来源和适用范围，避免延伸至报道或第三方附件。 [公告原件](https://www.govinfo.gov/content/pkg/FR-2005-05-19/pdf/05-9945.pdf) · [17 USC §105](https://www.govinfo.gov/content/pkg/USCODE-2023-title17/html/USCODE-2023-title17-chap1-sec105.htm) |
| `FIPS186-4-DSA` 1 | FIPS 186-4 §4.1–§4.2 的 DSA 参数对。重合为符号和数值，保留事实和标准定位。 [正式版](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf) |
| `FIPS186-5-DSA` 4、`FIPS186-5-ECDSA` 1 | §4 末的旧签名验签条件接近原文，分布于三条事实及一个状态。保留条件时采用独立表述或归源的 NIST 表述。§6.1 表 1 的 224–255 位与 112 位，其重合为技术值及比较，另与 SP 800-57 表 2 合列。保留数值及并列来源。 [正式版](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) |
| `NIST-57-PROSE` 5、`NIST-57-TABLE` 2 | SP 800-57 Part 1 Rev. 5 §5.6.1 的 80 位评语为原句或近句，分别在 DES、RSA、TDEA 文字出现。同一 RSA 路径有两对。§5.6.1.1 表 2 的有限域与 RSA 参数和“无 512 位行”为技术值与项目查表结论。保留数值，区分表中上限与项目推论。评语可自述或随适用声明保存。 [§5.6.1](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r5.pdf#page=65) · [表 2](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r5.pdf#page=67) |
| `NIST-131A-TDEA` 4、`NIST-131A-TDEA-STATUS` 2 | SP 800-131A Rev. 2 §2 表 1 及随文的遗留模式和三密钥限制。四条事实沿用接近原文的限制或例外措辞，两个状态则把日期、现有用途和块数门槛重新组合成摘要。保留区别、日期和条件，原片段标来源或改为独立表达。 [正式版 §2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf#page=12) |
| `NIST-67-TECHNICAL` 3、`NIST-67-WITHDRAWAL` 9 | SP 800-67 Rev. 2 §2、§3.1、§3.4 的密钥结构和限额为技术事实。2024-01-01 撤回封面给出的三个遗留用途按原次序接近地出现在事实、立场条件与状态。保留历史事实、限制和版本，发布版把封面转述与原文分开。 [撤回封面、原出版物](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-67r2.pdf) |
| `NIST-131A-RSA-THRESHOLD` 1、`NIST-131A-RSA` 6 | SP 800-131A Rev. 2 §6 表 5 及正文。模长下限是技术／政策事实。另六处将非合规类别、填充、模长与两个时间段组合成项目条件，句式及字段结构与原表有别。保留技术条件及各自状态，复验独立语义和出处，须引用原表内容时另按系列条款。 [正式版 §6 与表 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf#page=20) |
| `RFC6151` 4、`RFC7568` 1 | 见上节的具体路径、原段和保留条件。RFC 6151 的 MD5 用途事实与政策也分别带出 §2 近句。保留用途差异和结论边界，避免把机构结论和项目判断合为同一陈述。 |
| `RFC6176` 2、`RFC7465` 1 | RFC 6176 §2 的缺陷描述和 §3 的客户端／服务端要求，RFC 7465 §1–2 的禁止要求。事实字段用项目连接词压缩若干规范句，其中包含原句式与规范词组合。保持角色、适用版本及行为，在引用和自拟表述中择一并归源。 [RFC 6176 §§2–3](https://www.rfc-editor.org/rfc/rfc6176.txt) · [RFC 7465 §2](https://www.rfc-editor.org/rfc/rfc7465.html#section-2) |
| `RFC4346` 2 | 两条 `original_status` 的禁止协商措辞接近附录 A.5。2006 年原件文末 **Full Copyright Statement** 指向当时 BCP 78，按 RFC 3978 和原声明核许可。保留独立的 TLS 版本和禁止事实，复制原文时对照并随附原声明所需信息。 [RFC 4346](https://datatracker.ietf.org/doc/html/rfc4346#appendix-A.5) · [RFC 3978](https://datatracker.ietf.org/doc/html/rfc3978) |
| `RFC9325` 12、`RFC9325-CONDITIONS` 8 | §4.1 中 NULL 套件和 112 位门槛的规范措辞重复进入六条事实和六条状态，部分近逐字。另八处条件是五类名称／门槛经项目名词化的表达，在事实和政策之间复用。保留技术含义和出处，近原文按 TLP 5.0 正文条款处理。 [RFC 9325 §4.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.1) |
| `RFC10015` 4、`RFC10015-IANA` 2、`RFC10015-CONDITIONS` 2 | §§2–4，§5 对应表及 §6 表 6。六条事实保留并列的客户端和服务端近原文要求，其中两条另含 IANA `Recommended` 值。两处条件为项目概括，互引 RFC 9325。发布时按 TLP 5.0 处理正文。注册值独立按 IANA 条款保留，保持更新前后范围。 [RFC 10015 §§2–6](https://www.rfc-editor.org/rfc/rfc10015.html#section-2) · [IANA 条款](https://www.iana.org/help/licensing-terms) |
| `STEVENS` 1 | CRYPTO 2009 机构库正式版 §4–5 与表 3。重合来自研究时间、条件和结果的项目综合，原段是分开叙述。PDF 首附机构库 **General rights**，限私人学习／研究并允许分享 URL，未见覆盖商业再分发的许可。保留独立摘要和证据定位，不沿用纸版表达或图表。 [TU/e 机构库原件](https://pure.tue.nl/ws/files/3191443/Metis227808.pdf) |
| `RC4-NOMORE` 1、`DROWN` 2 | 分别复看作者公开的 USENIX 2015 摘要及 §6、2016 摘要及 §1。RC4 事实重合来自项目组合研究对象与条件。DROWN 重合一条为事实摘要，另一条是项目裁决对其事实的重述。纸版材料由作者保有权利，USENIX 开放访问未发现可供此包使用的商业原文许可。留项目摘要、条件和定位，确需复制原文另核授权。T6 两条 PDF 直链未展开，使用作者站的对应会议版核对。 [RC4 会议版](https://www.rc4nomore.com/vanhoef-usenix2015.pdf) · [DROWN 会议版](https://drownattack.com/drown-attack-paper.pdf) · [USENIX 版权政策](https://www.usenix.org/conferences/author-resources/submissions-policy) |
| `SWEET32` 1、`LOGJAM` 1 | Sweet32 §5 原文先列未实测的协议，再以指代概括未测范围。消费字段合写限制与缓解，是项目摘要。Logjam 摘要／§1 与事实字段重合的是工程术语和研究条件，项目重组其关系。Sweet32 首面的著作权通知与仅为政府目的的政府复用权、Logjam 的个人／课堂条件均不足以授权发布包中的论文原文。保留独立摘要、限制及文献，原文复制需按相应首面通知处理。 [Sweet32 原件](https://sweet32.info/SWEET32_CCS16.pdf) · [Logjam 原件](https://weakdh.org/imperfect-forward-secrecy-ccs15.pdf) |
| `FREAK` 4 | 同一项目摘要传播到事实条件、注释和两个裁决条件。IEEE S&P 2015 [Mono 专段](https://www.ieee-security.org/TC/SP2015/papers-archived/6949a535.pdf#page=9)第四项及其结论直接指向 [§V-D 标题及正文](https://www.ieee-security.org/TC/SP2015/papers-archived/6949a535.pdf#page=11)。标题列有 Mono，[该节末尾的产品汇总](https://www.ieee-security.org/TC/SP2015/papers-archived/6949a535.pdf#page=12)未列 Mono。结合两处可以追溯该历史例示，[Mono 公告](https://www.mono-project.com/news/2015/03/07/mono-tls-vulnerability/)另说明修复版本。保留项目独立归纳与历史限定，后续补核源记录页码及 Mono 专段定位。未取得 [IEEE 原文商业转载许可](https://ieeexplore.ieee.org/Xplorehelp/downloads/license-information/IEEE.html)。 |

合计 31 组、90 对。按对计有 10 对技术事实、29 对项目摘要、51 对原文或近原文。负责人于 2026-12-13 复核时将原提交 `8a523e6` 的 4 对 `FREAK` 从来源未闭合改列项目摘要，依据见上行。51 对对应 50 个唯一路径。命中数量不代表侵权数量。实际改写、保留某段原文或授权范围须由后续批次决定。

## 公开范围与遗留事项

| 范围 | 本次影响 |
| --- | --- |
| 消费包 | C2 字段边界扩展至事实 `statement`、事实和立场的 `scope.conditions`、注释、裁决理由及条件。后续按 ID、路径及派生输出复验，窗口仅辅助回查。C1 项目权属与 C3 许可及声明仍待决。 |
| 维护包 | 55 条原摘录还须按原件和实际使用单独处置。补正说明同一表达也可能出现在消费侧。维护包其余新增内容沿用原判。 |
| 当前仓库 | 正式源记录与生成包分开核查。涉及同一表达时由稳定 ID 回查 YAML、测试与样例，原树中的目录、XML、贡献问题沿用原判。 |
| 含 Git 历史仓库 | 现行处置也不能覆盖旧版本的文字或授权。可达对象、历史贡献和旧素材的公开范围仍按原回执决定。 |

本次新增的明确遗留是两份 XLSX 的附件级版权与原字节复查、FIPS 206 部分素材的重印条件、少数历史网页／论文的准确再用许可，以及 FREAK 证据定位复核。CycloneDX 原网站锁定快照等原 A6a 已标未知继续保留。负责人首轮接受的权属待确认与署名边界继续适用。 [原回执](A6a.zh-CN.md) · [NIST 材料索引](A6a-sources.zh-CN.md)

## 本地复验与交付

```powershell
$kit = 'dist/phase1-t6-candidate'
$base = '835498e05e8ab5fb3ef031c46cb506652e7623f5689a732491e9d3a9cafd7b92'
$t6 = 'f69021bcc9df3df3ef42039cb96dcb98e71daa9bceb38a0eceeddce675558eb3'
node scripts/a6a/inspect.mjs $kit --summary
node scripts/a6a/inspect.mjs $kit --evidence
node scripts/a6a/inspect.mjs $kit --stances
node scripts/a6a/inspect.mjs $kit --excerpts
node scripts/a6a/inspect.mjs $kit --overlaps
node scripts/t6/verify-maintainer.mjs $kit $t6
Get-FileHash "$kit/consumer/public.json" -Algorithm SHA256
npm.cmd run check:repo
git diff --check
git diff --cached --check
git diff --cached --name-status
git diff --name-status $base HEAD
git status --short --branch
```

统计应显示 27／7 个文件、350 个唯一证据 ID 并对应 69 个索引组、124 个状态路径及 54 种状态、55 条维护摘录。89 个命中路径与 90 对均有处置。T6 三摘要与签收一致。仓库链接检查、工作区及暂存区差异检查通过。只交回 [补正脚本](../../scripts/a6a/inspect.mjs)、本回执及 [主回执](A6a.zh-CN.md) 和 [来源索引](A6a-sources.zh-CN.md) 的补正。执行提交为 `8a523e6bf8997ecea58d3ce1b5b5087dd6a96441e6d938d29b54f162208c0dba`。后续负责人复验结论见[任务单](../tasks/A6a-R1.md)。
