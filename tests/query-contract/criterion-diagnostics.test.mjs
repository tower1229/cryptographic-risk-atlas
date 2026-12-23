import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { diagnoseCriteria } from '../../scripts/diagnose-criteria.mjs';
import { assembleDataset, buildDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const snapshot = publicDataset(buildDataset());
const entityId = 'aes-128';
const factId = 'aes-128-key-search-resistance';
const decisionId = factId + '-decision';
const criterion = 'M-QV-002';
const property = 'key-search-resistance';
const use = 'block-encryption';
const category = (bounds, unit = 'category') => ({ ...bounds, unit });
const compareId = criterion + '/' + factId;
const pathId = 'fixture-aes-specialization';
const projectedEntity = 'diagnostic-aes-member';

function fixture(change) {
  const docs = publicAuthorRecords(structuredClone(snapshot));
  const aes = docs.find(({ record }) => record.id === entityId).record;
  change(aes.facts.find(({ id }) => id === factId), aes, docs);
  return publicDataset(assembleDataset(docs));
}

const direct = (report) => report.cases.direct.find((row) => row.decision === decisionId && row.criterion === criterion);
const pair = (row, id = factId) => row.facts.find(({ fact }) => fact === id);

test('T2-CRITERIA-AES128-01 identifies the same reviewed basis and preserves the existing verdict', (t) => {
  const changed = fixture((fact) => { fact.values.nist_security_category = category({ lt: 1 }); });
  assertPublicSnapshot(changed);
  assert.deepEqual(changed.decisions, snapshot.decisions);
  assert.notEqual(changed.release.data_revision, snapshot.release.data_revision);
  assert.equal(snapshot.criterion_checks.find(({ id }) => id === compareId).result, 'excluded');
  assert.equal(changed.criterion_checks.find(({ id }) => id === compareId).result, 'matched');
  const answer = lookup(changed, entityId, undefined, 'risk', { use, property });
  assert.deepEqual(answer.entities[0].decisions.map(({ id, applicability, status }) => [id, applicability, status]),
    [[decisionId, 'matched', 'quantum-safe']]);

  const directory = mkdtempSync(join(tmpdir(), 'pqc-t9d-'));
  t.after(() => rmSync(directory, { recursive: true }));
  const path = join(directory, 'synthetic.json');
  const original = JSON.stringify(changed);
  writeFileSync(path, original);
  const run = spawnSync(process.execPath, ['scripts/diagnose-criteria.mjs', '--snapshot', path], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stderr, /1 conflict/);
  const report = JSON.parse(run.stdout);
  assert.deepEqual(report, diagnoseCriteria(changed));
  assert.equal(JSON.stringify(changed), original);
  const row = direct(report);
  assert.equal(row.source_decision, decisionId);
  assert.equal(row.status, 'quantum-safe');
  assert.equal(row.outcome, 'conflict');
  const finding = pair(row);
  assert.equal(finding.outcome, 'conflict');
  assert.equal(finding.basis, 'decision');
  assert.equal(finding.quantity, 'nist_security_category');
  assert.deepEqual(finding.predicate, category({ lt: 1 }));
  assert.deepEqual(finding.value, category({ lt: 1 }));
  assert.deepEqual(finding.overlap, { entity: entityId, use, property });
  assert.equal(finding.sources[0].source, 'nist-ir8547-symmetric-strengths');
  assert.ok(finding.sources[0].locator && finding.sources[0].document_version && finding.sources[0].url);
});

test('the Category 1 threshold distinguishes exclusion, strict hits, crossing bounds, missing bounds and units', () => {
  assert.equal(direct(diagnoseCriteria(snapshot)).outcome, 'compared');
  for (const [value, outcome, reason] of [
    [category({ eq: 1 }), 'excluded', undefined],
    [category({ lt: 1 }), 'conflict', undefined],
    [category({ ge: 0, le: 1 }), 'information-insufficient', 'crosses-threshold'],
    [category({ lt: 1 }, 'bits'), 'information-insufficient', 'wrong-unit'],
    [undefined, 'information-insufficient', 'missing-bound'],
  ]) {
    const release = fixture((fact) => {
      if (value) fact.values.nist_security_category = value;
      else {
        delete fact.values.nist_security_category;
        fact.manual_review = ['nist_security_category'];
      }
    });
    const finding = pair(direct(diagnoseCriteria(release)));
    assert.equal(finding.outcome, outcome, JSON.stringify(value));
    assert.equal(finding.reason, reason);
  }
  assert.throws(() => fixture((fact) => { fact.values.classical_strength = { lt: 112, unit: 'bits' }; }),
    /reviewed matching weak criterion preempts the quantum decision/);
});

test('different use, property, threat, typed premises and explicit exceptions stay outside the conflict', () => {
  const release = fixture((fact, aes) => {
    const scope = { ...fact.scope, threat: 'fixture-A', when: { mode: 'A' }, conditions: ['fixture premise'] };
    const { conditions, ...withoutPremise } = scope;
    fact.scope = scope;
    delete fact.values.nist_security_category;
    aes.decisions[0].scope = scope;
    for (const [id, alternate] of [
      ['fixture-other-use', { ...scope, use: 'digital-signature' }],
      ['fixture-other-property', { ...scope, property: 'collision-resistance' }],
      ['fixture-other-threat', { ...scope, threat: 'fixture-B' }],
      ['fixture-other-mode', { ...scope, when: { mode: 'B' } }],
      ['fixture-except', { ...withoutPremise, except: [{ conditions }] }],
      ['fixture-other-source-claim', { ...scope, conditions: ['another premise'] }],
    ]) {
      aes.facts.push({ ...fact, id, scope: alternate, values: { nist_security_category: category({ lt: 1 }) } });
    }
  });
  const row = direct(diagnoseCriteria(release));
  assert.equal(row.outcome, 'review-needed');
  for (const id of ['fixture-other-use', 'fixture-other-property', 'fixture-other-threat', 'fixture-other-mode', 'fixture-except']) {
    assert.equal(pair(row, id).outcome, 'unrelated-scope', id);
    assert.equal(pair(row, id).overlap, undefined);
  }
  assert.equal(pair(row, 'fixture-other-source-claim').outcome, 'review-needed');
});

test('a reusable projection reports its source decision, narrowed scope and evidence path', () => {
  const build = (below, reuse) => fixture((fact, aes, docs) => {
    fact.values.nist_security_category = category(below ? { lt: 1 } : { eq: 1 });
    const id = projectedEntity;
    const scope = { entity: id, use, property, protocol: 'fixture protocol', when: { mode: 'A' } };
    const link = { id: pathId, kind: 'definition', scope, statement: 'Synthetic binding for the diagnostic regression.',
      evidence: fact.evidence, relation: { kind: 'binding', target: entityId, reuse, role: 'synthetic fixture' } };
    docs.push({ collection: 'reviewed', path: id + '.yaml',
      record: { ...aes, id, name: 'Diagnostic counterexample AES member', identifiers: [], facts: [link], decisions: [] } });
  });
  for (const [below, outcome] of [[false, 'compared'], [true, 'conflict']]) {
    const release = build(below, true);
    const report = diagnoseCriteria(release);
    const row = report.cases.projection.find((entry) => entry.criterion === criterion && entry.path.id === pathId);
    assert.equal(row.outcome, outcome);
    assert.equal(row.decision, decisionId + '@' + pathId);
    assert.equal(row.source_decision, decisionId);
    assert.equal(row.path.target, entityId);
    assert.deepEqual(row.path.binding_facts, [pathId]);
    assert.deepEqual(pair(row).overlap, { entity: projectedEntity, use, property,
      protocol: 'fixture protocol', when: { mode: 'A' } });
    assert.equal(pair(row).owner, entityId);
    assert.equal(pair(row).sources[0].source, 'nist-ir8547-symmetric-strengths');
  }
  const withoutReuse = diagnoseCriteria(build(true, false));
  assert.ok(withoutReuse.cases.projection.every((entry) => entry.path.id !== pathId));
});
