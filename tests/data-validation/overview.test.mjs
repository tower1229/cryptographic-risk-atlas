import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { XMLValidator } from 'fast-xml-parser';
import { overview, syncOverview } from '../../scripts/overview.mjs';

function fixture() {
  return {
    entities: [
      { kind: 'scheme', id: 'ml-kem-768', name: 'A & B <C>', facts: [{}, {}] },
      { kind: 'scheme', id: 'extra', name: 'Other', facts: [] },
      { kind: 'configuration', id: 'bitcoin-taproot', name: 'Taproot', facts: [{}] },
      { kind: 'registry_mapping', id: 'jose-rs256', name: 'RS256', facts: [] },
      { kind: 'composite', id: 'bitcoin', name: 'Bitcoin', facts: [] },
    ],
    decisions: ['weak', 'quantum-safe', 'weak', 'to-confirm'].map((status) => ({ status })),
    projections: [{ status: 'quantum-vulnerable' }],
    evidence: [{}, {}],
    criteria: [],
    bindings: [],
  };
}

function workspace(t) {
  const root = mkdtempSync(join(tmpdir(), 'pqc-overview-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, 'README.md'), 'Before\n<!-- overview -->\n<!-- /overview -->\nAfter\n');
  return root;
}

test('overview counts scoped decisions separately from projections and sums entity facts', () => {
  const [entities, assessments] = overview(fixture());
  assert.equal(entities.title, '5 entities');
  assert.equal(entities.footer, '2 evidence records · 3 facts');
  assert.equal(assessments.title, '4 direct assessments');
  assert.equal(assessments.footer, '1 projection excluded');
  const groups = ({ rows }) => Object.fromEntries(rows.map(({ label, count }) => [label, count]));
  assert.deepEqual(groups(entities), { Schemes: 2, Configurations: 1, 'Registry mappings': 1, Composites: 1 });
  assert.deepEqual(groups(assessments), { weak: 2, 'quantum-vulnerable': 0, 'quantum-safe': 1, 'to-confirm': 1 });
});

test('unknown groups and misclassified examples fail explicitly', () => {
  const data = fixture();
  assert.throws(() => overview({ ...data, decisions: [{ status: 'new' }] }), /status: new/);
  data.entities[0].kind = 'new';
  assert.throws(() => overview(data), /kind: new/);
  data.entities[0].kind = 'composite';
  assert.throws(() => overview(data), /example for scheme/);
});

test('data changes refresh proportional bars, escaped examples and accessible text together', (t) => {
  const root = workspace(t);
  const data = fixture();
  const chart = () => readFileSync(join(root, 'docs/assets/entities.svg'), 'utf8');
  syncOverview(root, data, true);
  assert.equal(XMLValidator.validate(chart()), true);
  assert.match(chart(), /A &amp; B &lt;C&gt;/);
  assert.match(chart(), /class="bar" y="9" width="157.00"/);
  data.entities.push({ kind: 'scheme', facts: [{}] });
  data.decisions.push({ status: 'weak' });
  assert.throws(() => syncOverview(root, data), /entities.svg: stale[\s\S]*assessments.svg: stale/);
  syncOverview(root, data, true);
  assert.match(chart(), /class="bar" y="9" width="104.67"/);
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  assert.match(readme, /^Before\n.*\n!\[6 entities. Schemes 3,.*4 facts.*5 direct assessments. weak 3,.*\n.*\nAfter\n$/);
  syncOverview(root, data);
});

test('check reports a missing chart, altered count and stale alt text without repairing them', (t) => {
  const root = workspace(t);
  const data = fixture();
  syncOverview(root, data, true);
  const missing = join(root, 'docs/assets/entities.svg');
  const stale = join(root, 'docs/assets/assessments.svg');
  const readme = join(root, 'README.md');
  unlinkSync(missing);
  const altered = readFileSync(stale, 'utf8').replace('>2</text>', '>99</text>');
  writeFileSync(stale, altered);
  const incorrect = readFileSync(readme, 'utf8').replace('5 entities', '99 entities');
  writeFileSync(readme, incorrect);
  assert.throws(() => syncOverview(root, data),
    /entities.svg: missing overview\n.*assessments.svg: stale overview\nREADME.md: stale overview\nRun npm run overview/);
  assert.equal(existsSync(missing), false);
  assert.equal(readFileSync(stale, 'utf8'), altered);
  assert.equal(readFileSync(readme, 'utf8'), incorrect);
});
