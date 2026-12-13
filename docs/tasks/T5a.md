# T5a · 下游离线试用

**已验收，2026-12-13。** 接受[试用记录](../reviews/T5a.zh-CN.md)及提交 `99a9fe033db21798cc969ca0b0c8f37ebb140b7fa5c15342a7a048b8aa4dd8ca`。[T5a-R1 补正及复验](T5a-R1.md)通过后已一并快进合入本地 master。试用目录已清理，可按文末步骤重建。下一批为 [T5b](T5b.md)。

本批由没有参与示例编写的新会话扮演下游开发者。目标是判断现有交付材料足以让扫描工具开发者把自己的资产观测转换为可解释的结果到什么程度。允许报告受阻。试用中发现的问题留给负责人和 T5b 核对。

## 输入边界

- 使用本机已有检出，分支 `codex/phase1-t5a-trial`。先核对派单提交和 `git status -sb`，保护已有成果。试用前后可用 Git 检查状态和提交本批产物。
- 除本任务单、派单说明和环境指令，试用只读 `dist/t5a-intake/` 中的交付材料和自己编写的内容。使用 Node.js 24 内置模块，离线操作。不得查看仓库其他资料、历史评审、执行回执、维护脚本、测试或参考查询。材料内的链接若指向包外，记录对任务的影响。允许直接查阅随包示例及数据文件。
- 本机已备 16 个文件，来自 `6feaabbee22d95972a08edf0df42dbf30843aafa294f60b9975a36a902c2b0f4`。核对 `public.json` 原始长度 1,818,037 字节和 SHA-256 `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`。材料缺失才使用文末重建步骤。不得替换、改动或删除材料，负责人验收后清理。
- 如实记录执行者为独立 Codex 会话，注明事先已知的信息和所有外部帮助。样本使用构造观测，不接触真实私钥、生产配置或外部服务。不声称真人试用、外部采用或生产准确率。

## 下游任务

假设你负责为扫描结果增加风险说明。先用自己的字段设计一个小型 JSON 资产清单，给每条记录一个稳定 ID。写下原始观测的来源假设、哪些信息不可知、准备回答的问题以及接受结果的条件。保留首次尝试的输入和失败情况。允许参考随包固定样本熟悉接口，单独重放这些样本不计试用。

1. 用简短适配代码将自拟清单转换为读包请求，再把返回值整理成面向扫描工具的精简报告。允许直接使用随包示例。不得预置记录到答案的映射或把公开包里待核实的前提直接填作实测。若需加入受控假设，单列来源，保留原始观测版本。
2. 至少试以下三组。每组包含一对只改一个原始字段的对照。保留资产 ID 和原始值，解释差异及剩余不确定性。
   - JOSE RS256 签名资产。包括未取得模长、得到实测模长及另一种上下文。至少自选一条不同于随包输入的资产，追查一条结果的绑定路径和原文位置。另为维护者提取一条相关机构政策，说明它与资产结果的关系。
   - 设备清单中同一个 ML-KEM-768 实现，分别来自直接型号和族名加配置。尝试实际可取得的参数、不完整记录及一项与规格矛盾的观测，解释如何识别对象并处置冲突。
   - ML-DSA-44 签名记录。比较日志信息不足、补充调用链和密钥生成记录、改变其中一项证据时的判断。说明为何接受或拒绝这些观测。
3. 自选一个清单中可能出现的异常或歧义，记录实际处理方式。说明未知值、规范值与实测值如何区分，哪些需要工程或研究人员另行核实。至少有一条完整的风险结果能追溯至同版裁决、判据、依据事实、文献 URL 和定位。只检查公开包提供的文献线索，无需联网。
4. 若某步无法独立完成，保留最小复现、实际输出、缺少的说明或字段、影响和可行建议。继续其他组。不要为得到理想结果去修改交付材料。首次尝试和阅读材料后的调整应分别记录。

## 交回与验收

- 仅提交 `docs/reviews/T5a.zh-CN.md` 和 `docs/reviews/T5a/` 下的清单、小型适配代码及紧凑结果。记录环境、材料摘要、输入转换、试用顺序、可复制命令、逐例实际输出与解释、完成及受阻步骤、未消费字段和建议优先级。明确区分已实测行为与推测。缺少独立试用证据时保留待验。
- 提供一条可复跑的离线命令，以材料目录为输入，重新生成或核对精简报告。使用 Node.js 24 的 `--permission` 和 `--allow-fs-read` 将运行时读取限制在交付材料和本批自建目录。记录实际限制。两次重跑结果一致，或解释差异。无需重建数据库或运行仓库全量测试。
- 执行 `git diff --check`、`git diff --cached --check`，检查暂存范围。临时文件先说明用途，进程退出后仅清理自己创建的可再生产物。保留下一轮复验所需材料。仅本地提交，交回哈希、分支、工作区状态、复现命令与主要发现。不得合并、推送、发布、修改产品或启动 T5b。

## 仅在交付目录缺失时重建

在派单起点的干净工作区用 PowerShell 7 执行。此步只负责准备相同文件，不查阅导出逻辑。目录已有但损坏时先保留现场并报告。

```powershell
$ErrorActionPreference = 'Stop'
$kit = 'dist/t5a-intake'
if (Test-Path -LiteralPath $kit) { throw 'Existing trial directory' }
New-Item -ItemType Directory -Path $kit | Out-Null
$files = git ls-tree -r --name-only 6feaabbee22d95972a08edf0df42dbf30843aafa294f60b9975a36a902c2b0f4 -- examples/public-reader docs/DATA_CONTRACT.md docs/SCHEMA_0.5.0_REVISION.md docs/SCHEMA_0.6.0_REVISION.md METHODOLOGY.md methodology/criteria.json schemas
if ($files.Count -ne 15) { throw 'Unexpected trial file list' }
foreach ($file in $files) {
  New-Item -ItemType Directory -Force -Path (Split-Path "$kit/$file" -Parent) | Out-Null
  Copy-Item -LiteralPath $file -Destination "$kit/$file"
}
node -e 'const fs=require("node:fs"),p=require("node:child_process"); fs.writeFileSync("dist/t5a-intake/public.json",p.execFileSync(process.execPath,["scripts/export-public.mjs"],{maxBuffer:8388608}));'
if ((Get-FileHash "$kit/public.json").Hash -ne '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f') { throw 'Snapshot mismatch' }
```
