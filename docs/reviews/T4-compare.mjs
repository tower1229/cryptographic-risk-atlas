import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readPublic } from '../../examples/public-reader/read-public.mjs';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { cases } from '../../tests/query-contract/phase1/t4-cases.mjs';

if (process.argv.length !== 3) throw new Error('Usage: node docs/reviews/T4-compare.mjs public.json');
const bytes = readFileSync(process.argv[2]);
const snapshot = JSON.parse(bytes);
assertPublicSnapshot(snapshot);

const state = (entity, status, branches, suffix = '') =>
  [entity || '∅', status, branches && '[' + branches + ']', suffix].filter(Boolean).join(' · ');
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
for (const { id, input, expected } of cases) {
  const example = readPublic(snapshot, input);
  const { value, namespace, view, observations } = input;
  const reference = lookup(snapshot, value, namespace, view, observations);
  const exampleLevels = example.branches.filter((branch) => branch.recordedStatus).map((branch) => branch.recordedStatus);
  const referenceLevels = reference.entities.flatMap((entity) => entity.decisions ?? []).map((branch) => branch.status);
  const exampleDetail = example.normative.k ? 'k=' + example.normative.k.comparison
    : example.policy.length ? example.policy.length + ' 项政策'
    : !example.identity.selected ? example.identity.status : '';
  const referenceDetail = view === 'policy' ? reference.entities.flatMap((row) => row.institutional_stances).length + ' 项政策'
    : reference.identification !== 'matched' ? reference.identification : '';
  const refStatus = [...new Set(reference.entities.map((entity) => entity.decision_coverage).filter(Boolean))].join('/')
    || (view === 'policy' ? 'policy' : 'unresolved-identity');
  report.push('| `' + id + '` | ' + state(expected.selected, expected.status, expected.level, expected.k ? 'k=' + expected.k : '') +
    ' | ' + state(example.identity.selected, example.status, exampleLevels.join(', '), exampleDetail) +
    ' | ' + state(reference.entities.map((entity) => entity.id).join(', '), refStatus, referenceLevels.join(', '), referenceDetail) + ' |');
}
process.stdout.write(report.join('\n') + '\n');
