# T3a · 修订 DSA 与 SSH 范围

2026-12-13（Asia/Shanghai） · 执行回执 · 交项目负责人独立验收

## 修改前的输入与预期

起点 `b82c6a1aba24ca2cc13321185e861186f42d6ecae7d8cd40f48b1e53e7266b8a` 位于 `codex/phase1-t3a-dsa`，工作区干净。Node.js 24.22.3、npm 11.19.1，复用现有依赖。改动前已导出并校验 T1 全量公开快照，原始 1,820,034 字节的 SHA-256 为 `5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e`，`release.data_revision` 为 `sha256:13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa`。源数据与指定快照两种 T1 入口的报告逐字节一致，差异为空。T2 及条件研究基线已复跑。

调用方从解码后的正整数公开域参数 `p`、`q` 分别计算位长 L、N，单位 bits。观察用途为 `digital-signature / signature-authenticity`。SSH 由独立的 `iana.ssh.pubkey` 标识定位，并从密钥的两个 `mpint` 取值。位长匹配只支持所评场景。完整参数有效性、实际协商、应用历史政策所需的生成时间和当时批准情况分别核查。

| 路径 | 旧版预期与候选预期 |
|---|---|
| 历史 DSA 定义、强度、直接裁决 | 旧版对连续 L 及 N=160 依赖原句，定义尤其可在错误参数下出现。候选只接受 L∈{512,576,640,704,768,832,896,960,1024} 与 N=160，直接命中 `weak`，整段强度严格 <112。 |
| SSH 投影 | 旧版继承历史连续域及原句。候选只接受实测 1024/160。512、576、513 与 1025 均排除路径，注册、格式和政策仍独立可查。 |
| 通用短参数 | 旧版 modulus 条件为 L<2048，subgroup 条件为 N<224 且排除 L<2048，两者都依赖原句。候选保留 modulus ID 承接九点，撤回无剩余的 subgroup 分支。复测三个较长配对及已有量子、政策路径。 |
| 精确配置 | 旧版 1024/160 的直接裁决仍要求确认已由位长给出的原句。候选直接命中，保留 ≤80 和非复用专化。 |

历史、通用和精确配置对明确错误值优先排除，对仍可能适用的缺 L 或 N 只请求所缺参数。需排除的反例含 511/160、513/160、1025/160、1024/159 和 2048/160。对两版分别重放旧句，候选不能被旧句恢复错误命中。排除路径的输出只说明该路径的覆盖边界。

## 原文复核

2026-12-13 重开 D1–D9 共 9 个命题、10 份一手文件或注册表。Codex 完成原文核查，随后由同一执行者把正文、表格、脚注与正式引用路径逐项交叉复核。负责人独立核验待交接。D6 本次查看 IANA 网页。关于 XML 行更新时间字段的旧记录沿用 T2。

| 来源与定位 | 支持程度与采用范围 |
|---|---|
| D1 · NIST FIPS 186-2，2000-01，历史归档，§4 p. 8、§5 pp. 8–9 | §4 直接支持 L 端点、步长和 q 的 160 位长度。扫描文本对比较符的识别有损，结合 D2 的 §4 复述和 D3 脚注 36 交叉确认端点。§5 的签名分量 `r,s` 与 q 区分。 [FIPS 186-2](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub186-2.pdf#page=17) |
| D2 · NIST FIPS 186-2 Change Notice 1，2001-10-05，2009-06-09 被取代，The Size of the Prime Modulus p. 71 | 直接支持后续对 L=1024 的建议，措辞为 `should`。原正文的历史域仍按 D1 记录。实际历史部署需按时间与适用要求复核。 [Change Notice 1](https://csrc.nist.gov/files/pubs/fips/186-2/upd1/final/docs/fips186-2-change1.pdf#page=74) |
| D3 · NIST SP 800-131A Rev. 2，2019-03 正式版，§3 pp. 8–10、表 2 脚注 32、p. 10 脚注 36/37 | 表 2 和正文直接支持先前由 FIPS 186 规定的短参数配对的 <112 界，分别给出生成 `Disallowed` 及既有签名验证 `Legacy use` 的语境。脚注 32 指历史下界，步长由 D1 给出。表中的 `or` 是政策表表达，无法单凭该项为任意非标准整数对赋强度。Rev. 3 在 NIST 列为草案。 [Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf#page=15) · [版本状态](https://csrc.nist.gov/Projects/key-management/publications) |
| D4 · NIST SP 800-57 Part 1 Rev. 5，2020-05 正式版，§5.6.1.1、表 2 FFC 行 pp. 54–55 | 直接支持精确 1024/160 的 ≤80 bits 和 2048/224 的 112 bits。表未逐点评估其他八个历史短点，整段使用 D3。Rev. 6 在 NIST 列为草案。 [Rev. 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=67) · [版本状态](https://csrc.nist.gov/Projects/key-management/publications) |
| D5 · IETF RFC 4253，2006-01，Standards Track，§6.6 pp. 14–15、§12.1 | 直接支持四个公钥分量、DSS 签名与验证引用、SHA-1 和 160 位签名分量编码。绑定所用的 N 来自引用链上的 D1。§6.6 无单列公钥模数位数要求。 [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253.html#section-6.6) |
| D6 · IANA Secure Shell Protocol Parameters，网页更新标记 2026-09-08，`ssh-parameters-19` 的 `ssh-dss` 行 | 直接支持同名标识、同名格式、RFC 4253 §6.6。注册行无法支持参数观测、部署或批准。 [IANA 注册表](https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml#ssh-parameters-19) |
| D7 · IETF RFC 8332，2018-03，Standards Track，§1 p. 2 | 直接支持引言对 1024-bit DSA 与 SHA-1 的描述。它为项目收窄提供佐证，覆盖选择仍属项目裁定。条文新增 RSA 算法，未规定所有历史 `ssh-dss` 实现的模数。 [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332.html#section-1) |
| D8 · NIST FIPS 186-3，2009-06，已被取代，及 186-4，2013-07，2024-02-03 撤回，各 §4.1–4.2 | 两版直接列出 (1024,160)、(2048,224)、(2048,256)、(3072,256)。这为精确配对提供独立依据，其他八个短点继续以 D1 定义。 [FIPS 186-3](https://csrc.nist.gov/files/pubs/fips/186-3/final/docs/fips_186-3.pdf#page=27) · [FIPS 186-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf#page=25) |
| D9 · NIST FIPS 186-5，2023-02 正式版，实施条款 12、§4 p. 16 | 直接支持移除新 DSA 签名生成批准，既有签名验证另有实施日期前生成的要求。实施条款还说明过渡安排。查询保留签名生成时点和当时批准两个独立条件。 [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf#page=25) |

## 正式修订与迁移对账

| 受影响对象 | 数据处置及影响 |
|---|---|
| `dsa-fips186-2-signature` | `dsa-fips186-2-parameters`、`dsa-fips186-2-classical-strength` 和 `dsa-fips186-2-r16-a` 同用九点与 N=160。定义补 D1、D2，强度用 D1、D3。R16-A 仍判 `weak`。旧连续显示名可作检索别名。旧连续区间中不在九点的部分撤回。 |
| `ssh-dss` | `ssh-dss-binds-dsa-fips186-2-signature` 和 `dsa-fips186-2-r16-a@ssh-dss-binds-dsa-fips186-2-signature` 同为 1024/160。旧风险范围中其余 L 均撤回，含仍属历史 DSA 的 512 与 576。绑定无 `fixed` 或参数代填，投影继续继承历史 <112，而精确配置单独记 ≤80。IANA 身份、政策、RFC 格式及相应用途独立保留。 |
| `dsa-signature-fips186` | `dsa-short-sig-range-strength` 与 `dsa-short-sig-r16-a-modulus` 保留 ID，仅覆盖九点。旧 modulus 范围其余部分撤回。旧 `dsa-short-sig-range-strength-subgroup` 与 `dsa-short-sig-r16-a-subgroup` 整支撤回，旧分支在 `N<224` 中已排除 `L<2048`，与九点无交集。保留 2048/224、2048/256、3072/256 的已有行为以及独立的历史政策条件。 |
| `dsa-1024-160-signature` | 在 `dsa-1024-160-classical-strength` 和 `dsa-1024-160-r16-a` 使用相同的 1024/160 条件，原句为等价的表达改写，完整观测新增可直接命中的输入形式。D4 上界与 `weak` 保留，`dsa-1024-160-signature-specialization` 仍为 `reuse: false`。 |

同一数值配对的独立观测在四条保留路径上可直接命中。由旧句门槛移除而新增的查询命中，与被撤回的数值范围分别记在回执的 `newlyMatched` 和 `affectedOldRanges`。迁移台账仅将精确 1024/160 的重复裁决原句记为等价。历史定义、历史裁决、SSH 风险绑定、通用短范围均按范围纠错对账。历史验证的重复数字句由事实及政策声明的 `when` 承接，时间与当时批准的限定保留。 [迁移台账](../../releases/migration-0.5.0.json) · [版本差异附件](../../releases/0.6.0/dsa-ssh-dispositions.json)

`c16ee07` 的旧事实原文、使用范围、旧裁决理由与原证据由 Git 直接读取。审计覆盖 88 个实体、97 项旧证据、367 条旧事实、83 条旧裁决及 93 个旧裁决分支。历史直接旧分支分成九点和离散域外余部。通用旧 modulus 分成九点和余部，旧 subgroup 整支撤回。原始的两个阈值谓词另有各自的完整分区，它们原本可以重叠，发布裁决上的 `except` 负责把旧裁决路径分开。旧裁决及谓词余部均通过互斥与完整性审核。 [迁移审核](../../scripts/audit-migration.mjs)

## 两版实际公开差异

| 快照 | `release.data_revision` | 原始字节 SHA-256 |
|---|---|---|
| T1，1,820,034 字节 | `sha256:13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa` | `5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e` |
| T3a，1,819,114 字节 | `sha256:ee23c27558c1e58e49c7ba385843b14b7967893ddc71413aea8f17f313662c42` | `bba1c5c53c8b8eabfdeac9320fe7089a0a1ed8a93f5103c51f269338c19d7a11` |

两份完整公开 JSON 均以 `assertPublicSnapshot` 校验，Schema 为 0.6.0，方法学为 0.3.0，判据摘要为 `sha256:a70614c1a1369938b6356a16317e167e8dbbdefa4937b4fbca629a594bbdfe27`。完整对比列出 30 项变化。每项的对象、字段、处置和依据，以及所有受影响旧裁决范围和引用增减均在附件。完整回执覆盖 237 条旧直接裁决和 41 条旧投影，每条均完成范围分区与校验。 [版本对比脚本](T3a-release.mjs) · [实际差异与范围附件](../../releases/0.6.0/dsa-ssh-dispositions.json)

比较器的实体字段清单省略 `review` 元数据。本批四个实体的审核时间随本次复核更新。

| 发布视图 | 旧版 → 候选 | 逐 ID 相同 |
|---|---:|---:|
| 实体 | 216 → 216 | 212 |
| 证据 | 348 → 350 | 348 |
| 事实 | 839 → 838 | 831 |
| 判据 | 6 → 6 | 6 |
| 判据检查 | 145 → 144 | 141 |
| 直接裁决 | 237 → 236 | 233 |
| 绑定 | 83 → 83 | 81 |
| 投影 | 41 → 41 | 40 |
| 参数行 | 199 → 199 | 194 |

沿 `evidence_usage` 复核 10 个本批证据 ID。D3 的事实、直接裁决、投影引用数分别从 21/5/13 到 19/4/13，D4 从 34/16/23 到 31/13/22，D5 从 14/4/2 到 13/3/2。附件列出各项实际移除和新增 ID。共享的 RSA、ECDSA 等使用方在本次对比中保持原记录。唯一指向历史 DSA 的 SSH 路径改窄，唯一被撤回的裁决 ID 是通用 DSA subgroup。D2 与 D7 新增各自的证据记录，D7 的既有 RSA §§2–3 记录继续单独引用。 [证据反查与逐项差异](../../releases/0.6.0/dsa-ssh-dispositions.json)

## 回归实测

- T1 旧版用原始预期重放 41 项，零差异，13 个历史缺口原样可见。候选以 `--expect t3a` 检查，同样 41 项，逐字段核对 31 项允许变化，其中 1 项是 CDX-12 裁决 ID 清单，其余覆盖 DSA 用例。候选零意外差异，直接拿候选跑 T1 会失败并保留原始差异。旧版和候选分别复验 56 个身份（45/8/3）、18 个映射（18/18 可唯一定位，裸族查询 18/18 `no-decision`）和 98 族（59 明确、29 待确认、0 仅事实、10 缺失）。 [T1 用例](../../tests/query-contract/phase1/scenarios.mjs) · [候选预期与理由](../../tests/query-contract/phase1/t3a-expectations.mjs)
- 改前 T2 的历史矩阵 18 行及通用 DSA/SSH 用途对照通过。新增两版共用的矩阵有 23 个配对或缺参输入，每项分别用独立观测与旧句回放，经历史直接、通用直接和 SSH 三条路径核对。精确配置另以 7 个输入逐项双重放，长配对逐一核对数值检查和 CRQC 裁决。通用历史验证只给长度时仍为条件，SSH 的 `ssh-host-key-signature` 与 `key-establishment` 均无风险投影。SSH 的注册、格式与 `policy` 视图另有断言。 [DSA 回归](../../tests/query-contract/t3a-dsa.test.mjs)
- A7 使用经 T1 字节校验的冻结快照重放已撤回的 subgroup 分支，保留 `except` 方向、内层缺 L 及明确排除时无请求的检查。A7 的嵌套样本和 RSA 前提检查保留，候选另断言撤回分支无法命中。发布演练的既有查询检查改用候选裁决 ID 清单。 [A7 回归](../../tests/query-contract/observation-query.test.mjs) · [发布演练预期](../../tests/query-contract/rehearsal-expectations.mjs)

| 检查 | 结果 |
|---|---|
| `npm run check`，提供 A8 两版快照 | 校验 566 个记录、838 条事实、236 条裁决。89/89 测试通过，0 失败、0 跳过。A8 两项均执行。仓库相对链接检查通过。 |
| `npm run check:release` | 迁移审计零错误，10 次发布演练通过，25 项校验和匹配。02 的 4 个变体、03、04 各有 2 个既知需个审的 DSA 下界条目，其余演练为 0。这些是演练工作项，实际版本比较的 4 项 R16-A 检查均已处置。 |
| T1 与 T3a 基线命令、T2、条件研究 | T1 两入口报告相同，T3a 两入口报告相同。T2 和条件研究按旧版复跑。 |
| 完整公开快照对比与回执校验 | 两份快照及回执校验通过，`Release review reconciled.`。 |
| `git diff --check`、`git diff --cached --check` | 本批工作差异和暂存差异通过。 |

## 复现与交接边界

在干净的候选检出用 Node.js 24 和现有依赖，从仓库根目录运行。下列命令适用于 PowerShell，`dist/t3a-local` 是本批可重建的临时验收目录。

```powershell
New-Item -ItemType Directory -Path dist/t3a-local
node docs/reviews/T3a-baseline.mjs dist/t3a-local/t1.json
node -e 'const p=require("node:child_process"); require("node:fs").writeFileSync("dist/t3a-local/t3a.json",p.execFileSync(process.execPath,["scripts/export-public.mjs"],{maxBuffer:8388608}));'
Get-FileHash dist/t3a-local/t1.json,dist/t3a-local/t3a.json
npm run --silent check:phase1 -- --snapshot dist/t3a-local/t1.json
npm run --silent check:phase1 -- --expect t3a
npm run --silent check:phase1 -- --expect t3a --snapshot dist/t3a-local/t3a.json
node --test tests/query-contract/t3a-dsa.test.mjs
node scripts/review-release.mjs dist/t3a-local/t1.json dist/t3a-local/t3a.json
node docs/reviews/T3a-release.mjs dist/t3a-local/t1.json dist/t3a-local/t3a.json dist/t3a-local/receipt.json > dist/t3a-local/summary.json
node scripts/review-release.mjs dist/t3a-local/t1.json dist/t3a-local/t3a.json dist/t3a-local/receipt.json
npm run check:release -- dist/t3a-local/rehearsal
```

重放 A8 可从 `527e93a` 提取当时的导出器、数据、判据及 Schema 到临时目录，复用上级目录已有的 `node_modules`。该方法实测生成 1,091,381 字节，与 A8 锁定的 SHA-256 `c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e` 完全一致。

```powershell
New-Item -ItemType Directory -Path dist/t3a-local/a8
git archive --format=tar --output=dist/t3a-local/a8-input.tar 527e93a data schemas scripts methodology
tar -xf dist/t3a-local/a8-input.tar -C dist/t3a-local/a8
node -e 'const p=require("node:child_process"); require("node:fs").writeFileSync("dist/t3a-local/a8.json",p.execFileSync(process.execPath,["scripts/export-public.mjs"],{cwd:"dist/t3a-local/a8",maxBuffer:8388608}));'
Get-FileHash dist/t3a-local/a8.json
$env:PQC_OBSERVATION_BEFORE = (Resolve-Path dist/t3a-local/a8.json).Path
$env:PQC_OBSERVATION_AFTER = (Resolve-Path dist/t3a-local/t3a.json).Path
npm run check
Remove-Item Env:PQC_OBSERVATION_BEFORE,Env:PQC_OBSERVATION_AFTER
git diff --check
git diff --cached --check
```

在派单提交或其数据等效的干净检出，`npm run check:phase1`、`node docs/reviews/T2.mjs` 和 `node docs/reviews/condition-study.mjs` 重放改动前结果。条件研究通过 34 个分支查询和 4 个定义查询。两份正式快照、历史 A8 导出及源码子集、发布演练和原始输出日志均可重建，相关进程结束并核对摘要、回执和检查结果后清理临时目录。

文献复核未发现需要改动负责人裁定的冲突。当前覆盖仍限于任务定义的数字签名场景，实际部署、完整域参数合法性、给定资产的历史验证授权，以及 SSH 其他用途超出本批测量。T1 中 `PQC-02`、`COND-04`、`MAC-01`、`MAC-03` 继续待后续批次。T5 的同版集成验收与独立试用仍由后续批次处理。
