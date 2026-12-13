# T5a-R1 工程补正回执

2026-12-13，在 `codex/phase1-t5a-r1` 执行负责人追加的工程复验，沿用 T5a 的构造观测。起点为 `00264e50d303c7553b16416c1d6c893c26e94099fb551fffb48e0e621f63d150`，初始工作区和暂存区均干净。使用当前 Windows 检出、PowerShell 7.7.0、Node.js v24.22.3，以及原交付目录 `dist/t5a-intake/`。 [补正任务单](../tasks/T5a-R1.md) · [独立试用原回执](T5a.zh-CN.md)

## 先复现，再修正

从原始清单及补充样本的 `from`、`field`、`value` 重建 `dsa-audited-keygen`，保持原威胁，按用例修改原始观测的内存副本。每例直接调用 `adapt`，再把实际请求交给原包 `readPublic`。逐例检查 `observations.when`、返回状态、适用裁决和命中的类别事实。 [原始清单](T5a/observations.json) · [补充样本](T5a/second-pass.json) · [定向回归](T5a/ml-dsa-evidence.test.mjs)

原适配器运行同一组断言为 **62/95 通过、33 失败**，退出 1。事件或密钥两边同时删除、置 null、空串或纯空白的 8 例均把无效关联当成匹配，返回 `matched / quantum-safe` 和类别 1。对应 16 个单边用例原已保持 `conditional`。四个审计引用分别为纯空白时也全部误命中。基础样本无两类记录，分别删除顶层事件 ID 或密钥 ID 后，均报 `TypeError: Cannot read properties of null (reading 'entryPoint')`。已关联且引用齐全时，批准评审或种子新鲜度分别给出布尔 `false`，旧请求均漏掉合规字段，返回 `conditional`。

修正后，事件 ID、密钥 ID 和需要相互比对的模块模式必须是非空白字符串，并按原值严格相等。`trim()` 只用于判断空白。接口依赖事件关联与有效调用链引用。合规和强度分别验证证据，密钥错配同时撤销两者，单项审计缺证时保留其余有据观测。合规 `true` 需要已关联的批准和新鲜种子两项肯定证据。满足本项归属、模式和引用要求的明确否定足以传 `false`，即使另一项未知。引用失效、模式不符或尚未取证本身均不构成否定。适配器仍发出原风险查询，由读包器判断适用性。 [适配器](T5a/adapter.mjs) · [ML-DSA-44 局部契约](../DATA_CONTRACT.md#ml-dsa-44-signature-pilot-inputs)

## 回归矩阵

| 组别 | 用例数 | 修正前失败 | 修正后实际行为 |
| --- | ---: | ---: | --- |
| 事件 ID 与密钥 ID | 40 | 12 | 双边和单边各测删除、null、空串、纯空白、数字和布尔型，另测大小写与填充空格错配。事件无效时只省略接口，密钥无效时省略合规和强度。 |
| 审计引用与同值无效模块模式 | 30 | 15 | 四类引用和三处同时相同的模块模式，各测六种无效值。调用链引用失效仅省略接口，批准或种子引用失效仅省略合规，强度引用失效仅省略强度。生成模式无效时保留接口。 |
| 生成、批准、强度三处各自的模式错配 | 3 | 0 | 批准模式错配时保留强度，强度模式错配时保留合规，生成模式与两审计均不符时保留接口。 |
| 空记录和缺标识 | 4 | 2 | 基础样本分别删顶层 ID，及完整样本分别删关联记录，均继续查询并返回 `conditional`。 |
| 合规布尔值与独立证据 | 14 | 4 | 两类有据的布尔 `false` 均传入，保留 128 bits 强度，返回 `excluded`。失去该否定的引用或同一密钥归属、传入字符串布尔值或缺失证明时不提交合规键，保留 `conditional`。也验证了单项有据否定与另一项未知并存。 |
| 完整正例与强度边界 | 4 | 0 | 原完整 128 bits 案和 191 bits 案命中 `ml-dsa-44-qs / quantum-safe`、类别 1。192 bits 命中同一裁决、类别 2。127 bits 为 `excluded`。 |

修正后 **95/95 通过，0 失败、0 跳过**。所有证据不足的用例均无适用裁决和已命中的类别，原完整正例仍可命中。

## 复现与交付校验

从仓库根目录运行。T5a 的 13 条首轮记录与两次各 21 条的末轮记录，都以原始 stdout 字节与 Git 中保留的对应结果比较。

```powershell
node --permission --allow-fs-read=dist/t5a-intake --allow-fs-read=docs/reviews/T5a --test-reporter=tap docs/reviews/T5a/ml-dsa-evidence.test.mjs dist/t5a-intake

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$nodeFlags = @('--permission', '--allow-fs-read=dist/t5a-intake', '--allow-fs-read=docs/reviews/T5a')
foreach ($mode in @('first', 'final', 'final')) {
  $file = if ($mode -eq 'first') { 'first-results.json' } else { 'results.json' }
  node @nodeFlags docs/reviews/T5a/trial.mjs dist/t5a-intake $mode |
    node @nodeFlags -e 'const {readFileSync} = require("node:fs");
      const {strictEqual} = require("node:assert");
      const chunks = [];
      process.stdin.on("data", (chunk) => chunks.push(chunk));
      process.stdin.on("end", () => {
        strictEqual(Buffer.concat(chunks).equals(readFileSync(process.argv[1])), true, "stdout differs");
        console.log(process.argv[1] + " byte-for-byte");
      });' "docs/reviews/T5a/$file"
}
```

实际 Node 读取权限只授予交付目录和试用目录，未授予文件写入、子进程、Worker 或网络权限。PowerShell 原样传递标准输出，比较在内存中完成。

| 重放 | 字节数 | SHA-256 |
| --- | ---: | --- |
| 首轮 1 次 | 59,704 | `cc3b02cb62b6cbb9df4d10be38f06462b4d9f81958d17836a71a1b6a9b5de37d` |
| 末轮 2 次 | 57,613 | `8cd186180ac979b2ad0281fb1a7e82969774f02a3fd9257a5597a829d47a1234` |

起点与结束时逐文件比对 16 项交付材料，哈希一致。`public.json` 为 1,818,037 字节，SHA-256 为 `03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f`。复用原环境，未创建临时文件。原试用回执、清单、运行器和结果文件保留；本地提交范围只有适配器、定向回归和本回执。`npm run check:repo`、`git diff --check`、`git diff --cached --check` 均通过。

## 剩余限制

测试验证构造记录在适配层的关联和读包行为。生产采集器仍需负责 ID 的命名域及唯一性、审计记录真实性和引用可追溯性。本适配器检查引用格式以及随记录提供的归属和模式，无法独立证明真实模块获批、种子生成过程或实际 RBG 强度。
