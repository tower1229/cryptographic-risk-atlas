import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { compareReader } from '../../tests/query-contract/phase1/reader-comparison.mjs';

if (process.argv.length !== 3) throw new Error('Usage: node docs/reviews/T4-compare.mjs public.json');
const bytes = readFileSync(process.argv[2]);
const snapshot = JSON.parse(bytes);
assertPublicSnapshot(snapshot);

const report = [
  '# T4 逐例对照',
  '',
  '同一公开包 SHA-256 `' + createHash('sha256').update(bytes).digest('hex') + '`。',
  '输入及手工预期见 [用例表](../../tests/query-contract/phase1/t4-cases.mjs)，其中 VAR 两个入口分别计行。',
  '方括号内为实际可见分支的库内等级。conditional 时等级属于分支。其余差异见 [回执](T4.zh-CN.md)。',
  '',
  '| 场景 | 人工预期（选中身份 · 结果） | 示例实际 | 参考查询实际 |',
  '|---|---|---|---|',
];
for (const [id, ...cells] of compareReader(snapshot)) {
  report.push('| `' + id + '` | ' + cells.join(' | ') + ' |');
}
process.stdout.write(report.join('\n') + '\n');
