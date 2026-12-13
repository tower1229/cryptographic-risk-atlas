# T3a-R1 · 防止迁移审核漏掉收窄范围的处置记录

**补正通过，2026-12-13。** [执行回执](../reviews/T3a-R1.zh-CN.md)及提交 `d1bf78817330cb0285a48756024b071ea789c5b339530aa2d90b90da621ffc61` 已随 T3a 快进合入本地 `master`。下一批为 [T3b](T3b.md)。

## 负责人复验结论

- 独立核对 9 条旧参数规则。只删 L、只删 N、删除整段分别定位 1、1、2 条缺失规则。三个反例的 93 个旧裁决分支仍全部完整，错误来自参数审核。对 L、N 分别构造 1023/160 漏项、撤回重叠和保留 ID 错配，6 个反例均被拒绝。删掉 FFC DH 的 FA 映射后，两个旧参数规则和旧裁决均报错。正式台账零错误。
- 本批仅改审核器、回归和回执。独立重建 A8、T1、T3a 的原始 SHA-256 均符合回执，候选公开数据与补正前相同。T1 零差异，T3a 两入口一致，31 项预期变化、零意外差异。重建的 30 项发布变化与正式附件完全一致，两版回执校验通过。
- 含 A8 的 `npm run check` 93/93 通过，其中补正回归 4/4。发布演练 10 次，25 项校验和一致，迁移审核覆盖 88 个旧实体、367 条事实、83 条裁决和 93 个分支。`git diff --check` 通过。临时目录已清理。本轮为工程补正复验，文献与正式数据语义沿用首轮验收。

## 负责人首轮验收

验收提交 `8867ddbd22c000fe9034fec42d2bad3702932206adf6bf3da7be62b9ab9b6ae0`，对照 [T3a 任务单](T3a.md)和[执行回执](../reviews/T3a.zh-CN.md)。

- 抽核 FIPS 186-2 Change Notice 1、SP 800-131A Rev. 2、SP 800-57 Part 1 Rev. 5、RFC 4253 与 RFC 8332 的相关段落。四个实体及两份新增证据符合 T2 裁定。对固定 N=160、L 从 510 到 1026 的每个整数，四条路径共 2068 次独立查询，历史和通用各命中九点，SSH 与精确配置各只命中 1024。另查两种错误用途，均未误命中。
- T1、T3a、历史 A8 三份公开快照均重建至回执原始摘要。T1 无差异，T3a 两入口一致，31 个字段差异符合预期，错用 T1 预期时非零退出。原 13 个场景偏差剩 PQC-02、COND-04、MAC-01、MAC-03。18 个变体的族名查询仍由 T4 处理。
- 完整版本比较与处置校验通过，30 项发布变化与 [T3a-release.json](../../releases/0.6.0/dsa-ssh-dispositions.json) 逐项一致。提供两版 A8 文件后 `npm run check` 89/89 通过。发布演练 10 次完成，25 项校验和一致。审核所用临时副本已清理。

## 唯一阻塞项

[reconcilePredicate](../../scripts/audit-migration.mjs#L133) 在没有处置条目时检查 `covers(original, current)`。原范围包含一个更小的现行范围就会通过。删除[迁移台账](../../releases/migration-0.5.0.json)中的任意一条或整个 `predicate_corrections` 后，两个历史阈值仍可由同一个九点子集通过审核，遗漏的范围在参数审核输出中没有去向。审计末尾的检查只防多余条目。旧裁决的独立分区仍有保护，不能代替旧参数规则的核对。

当前签入的两条处置均正确。负责人在内存中删项后观察到 `errors.length === 0`，且对应 `predicates` 行失去 `retained` 和 `withdrawn`。单独缩小已登记的撤回范围、遗漏旧证据移除理由或漏掉旧裁决撤回均能被拦截。请补齐整条处置缺失的检查。

从仓库根目录用以下 PowerShell 命令复现。仅使用内存副本。

```powershell
@'
import { readFileSync } from 'node:fs';
import { legacyRecords, auditMigration } from './scripts/audit-migration.mjs';
import { buildDataset } from './scripts/export-data.mjs';
import { publicDataset } from './scripts/export-public.mjs';
const legacy = legacyRecords(), snapshot = publicDataset(buildDataset());
const base = JSON.parse(readFileSync('docs/reviews/migration-0.5.0.json', 'utf8'));
for (const key of ['dsa-short-l-below-2048', 'dsa-short-n-below-224', 'both']) {
  const ledger = structuredClone(base);
  if (key === 'both') delete ledger.predicate_corrections;
  else delete ledger.predicate_corrections[key];
  try {
    const result = auditMigration(snapshot, legacy, ledger);
    console.log(key, result.errors, result.predicates.filter(p => p.old.startsWith('dsa-short-')));
  } catch (error) { console.log(key, error.message); }
}
'@ | node --input-type=module
```

## 补正边界与验收

1. 限改迁移审核、针对性自动回归，以及新增 `docs/reviews/T3a-R1.zh-CN.md`。保持正式数据、公开导出、现有台账、T1/T3a 预期、已验回执和产品语义不变。不得按 DSA ID、总数或版本摘要硬编码放行或拒绝。
2. 当原参数范围只有一部分仍有去向，缺少必要的明确处置时，审核必须失败，给出可定位的旧规则 ID。用正确的范围方向处理多个片段和排除项，保留原有对无关规则及错误映射的约束。对全部 9 条旧参数规则核对依据。注意 FFC DH 的 `noncompliant-ffc-dh-short-p/q` 有排除项与独立的 1024/160 路径，不能简单翻转一次 `covers` 或去掉排除项。若发现需要改台账的其他历史问题，先报告具体证据及最小方案，勿顺带改变已审范围。
3. 将只删 L、只删 N、删除整个对象的三个负例纳入 `npm test`，用未修改台账做正对照。另测撤回范围少一段或与保留范围重叠，证明报错针对具体规则。不得通过改快照或摘要使负例提前失败。复用旧输入，避免为每个样本重复导出。
4. 按 [T3a 复现说明](../reviews/T3a.zh-CN.md#复现与交接边界)核对 A8、T1 与 T3a 摘要。跑针对性测试、含 A8 的 `npm run check`、`npm run check:release`、T1 旧快照和 T3a 候选两套预期、`git diff --check` 及暂存检查。报告处置前后、9 条规则的核对结果和任何限制。本批无需重做取证或重写正式版本回执。
5. 核实进程结束后清理自建可再生临时文件。只提交本批文件至当前本地分支，不改写历史、不合并、不推送。交回提交哈希、分支、回执、检查结果和工作区状态，等待负责人复验。
