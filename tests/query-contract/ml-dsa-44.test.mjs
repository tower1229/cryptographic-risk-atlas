import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { rebuildT3b } from '../../scripts/release/rebuild-hmac-snapshot.mjs';
import { assembleDataset, buildDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { explainScopeMatch } from '../../scripts/scope.mjs';
import { scenarios } from './fixtures/scenarios.mjs';

const candidate = publicDataset(buildDataset());
const id = 'ml-dsa-44';
const decision = `${id}-qs`;
const assessment = `${id}-assessment`;
const categoryId = (value) => `${id}-category-${value}`;
const interfaceKey = 'signature_interface';
const complianceKey = 'keygen_rbg_approved_and_compliant';
const strengthKey = 'rbg_strength';
const sources = ['fips204-signature-parameter-sets', 'nist-ir8547-pq-signatures-table3'];
const bits = (eq) => ({ eq, unit: 'bits' });
const complete = (strength) => ({
  use: 'digital-signature', property: 'signature-unforgeability',
  threat: 'An adversary with quantum computing capabilities.',
  when: { [interfaceKey]: 'pure-direct', [complianceKey]: true, [strengthKey]: bits(strength) },
});
const bounds = new Map([[127, null], [128, 1], [129, 1], [191, 1], [192, 2], [193, 2]]);
const required = (parameter, predicate) => ({ field: 'when', parameter, predicate });
const interfaceRequirement = required(interfaceKey, 'pure-direct');
const complianceRequirement = required(complianceKey, true);
const minimumRequirement = required(strengthKey, { ge: 128, unit: 'bits' });
const legacy = scenarios.find(({ id }) => id === 'COND-02').input.observations.conditions;
const query = (snapshot, observations) => lookup(snapshot, 'ML-DSA-44', undefined, 'full', observations);

function checkBranch(snapshot, observations, applicability, categories, requirements = []) {
  const answer = query(snapshot, observations);
  assert.equal(answer.identification, 'matched');
  assert.deepEqual(answer.entities.map(({ id }) => id), [id]);
  const [row] = answer.entities;
  const excluded = ['excluded', 'no-decision'].includes(applicability);
  assert.equal(row.decision_coverage, applicability);
  assert.deepEqual(row.decisions.map(({ id }) => id), excluded ? [] : [decision]);
  assert.deepEqual(row.excluded_decisions.map(({ id }) => id), excluded ? [decision] : []);
  const branch = (excluded ? row.excluded_decisions : row.decisions)[0];
  const facts = new Map(answer.facts.map((fact) => [fact.id, fact]));
  assert.deepEqual(branch.scope, facts.get(assessment).scope);
  const observed = { entity: id, ...observations };
  const expectedScope = {
    applicability: excluded ? 'excluded' : applicability,
    ...(applicability === 'conditional' && { requirements }),
  };
  assert.deepEqual(explainScopeMatch(facts.get(assessment).scope, observed), expectedScope);
  if (!excluded) {
    assert.equal(branch.applicability, applicability);
    assert.deepEqual(branch.applicability_details?.requirements ?? [], requirements);
    assert.equal(branch.status, 'quantum-safe');
    assert.deepEqual(branch.criteria, ['M-QS-001']);
    assert.deepEqual(branch.basis, [assessment]);
    assert.deepEqual(branch.citations.toSorted((a, b) => a.source.localeCompare(b.source)),
      sources.map((source) => ({ source, fact: assessment })));
  }
  for (const value of [1, 2]) {
    const fact = facts.get(categoryId(value));
    assert.deepEqual(fact.evidence.toSorted(), sources);
    assert.deepEqual(fact.values.nist_security_category, { eq: value, unit: 'category' });
    const relevant = categories.includes(value);
    assert.equal(row.definitions.find(({ fact }) => fact === categoryId(value))?.applicability,
      relevant ? applicability : undefined);
    assert.equal(explainScopeMatch(fact.scope, observed).applicability, relevant ? applicability : 'excluded');
    const check = row.criterion_checks.find(({ fact }) => fact === categoryId(value));
    assert.deepEqual(check && { scope: check.scope, criterion: check.criterion, result: check.result, test: check.test },
      relevant ? { scope: fact.scope, criterion: 'M-QV-002', result: 'excluded',
        test: { quantity: 'nist_security_category', predicate: { lt: 1, unit: 'category' } } } : undefined);
  }
  assert.deepEqual(facts.get(assessment).evidence.toSorted(), sources);
  assert.match(answer.evidence.find(({ id }) => id === sources[0]).locator, /3\.6\.1/);
  assert.match(answer.evidence.find(({ id }) => id === sources[1]).locator, /footnote 2/);
  return answer;
}

for (const [strength, category] of bounds) {
  test(`T3c ${strength} bits retains the independently established range and requirements`, () => {
    const observations = complete(strength);
    const applicable = category ? [category] : [];
    checkBranch(candidate, observations, category ? 'matched' : 'excluded', applicable);
    for (const requirement of [interfaceRequirement, complianceRequirement, minimumRequirement]) {
      const { [requirement.parameter]: omitted, ...when } = observations.when;
      const remaining = requirement === minimumRequirement ? [1, 2] : applicable;
      checkBranch(candidate, { ...observations, when }, remaining.length ? 'conditional' : 'excluded',
        remaining, [requirement]);
    }
    for (const conditions of [undefined, legacy]) {
      checkBranch(candidate, { ...observations, conditions, when: { [strengthKey]: bits(strength) } },
        category ? 'conditional' : 'excluded', applicable, [interfaceRequirement, complianceRequirement]);
      for (const when of [{ [complianceKey]: false }, { [interfaceKey]: 'prehash' }, { [interfaceKey]: 'application-prehashed' }]) {
        checkBranch(candidate, { ...observations, conditions, when: { ...observations.when, ...when } }, 'excluded', []);
      }
    }
    for (const [wrongQuestion, coverage] of [
      [{ use: 'pre-hash-signature' }, 'no-decision'],
      [{ use: 'key-establishment' }, 'no-decision'],
      [{ property: 'signature-authenticity' }, 'no-decision'],
      [{ threat: 'An adversary limited to classical computation.' }, 'excluded'],
    ]) {
      checkBranch(candidate, { ...observations, ...wrongQuestion }, coverage, []);
    }
  });
}

test('T3c replays the historical COND inputs and accepts evidence for the same scene in structured form', () => {
  const previous = rebuildT3b();
  const rows = scenarios.filter(({ id }) => /^COND-0[123]$/.test(id));
  assert.deepEqual(rows.map(({ input }) => query(previous, input.observations).entities[0].decision_coverage),
    ['conditional', 'matched', 'excluded']);
  assert.deepEqual(rows.map(({ input }) => query(candidate, input.observations).entities[0].decision_coverage),
    ['conditional', 'conditional', 'excluded']);
  assert.equal(query(previous, complete(192)).entities[0].decision_coverage, 'conditional');
  const oldMatch = query(previous, rows[1].input.observations).entities[0].decisions[0];
  const newMatch = checkBranch(candidate, complete(192), 'matched', [2]).entities[0].decisions[0];
  for (const field of ['id', 'status', 'criteria', 'basis', 'citations', 'reason']) {
    assert.deepEqual(newMatch[field], oldMatch[field]);
  }
  for (const [use, route] of [['pre-hash-signature', 'prehash'], ['application-level-hashing', 'application-prehashed']]) {
    const observations = complete(192);
    observations.use = use;
    observations.when[interfaceKey] = route;
    const before = query(previous, observations);
    const after = checkBranch(candidate, observations, 'no-decision', []);
    const prehash = ({ facts }) => facts.find(({ id }) => id === 'ml-dsa-44-prehash');
    assert.deepEqual(prehash(after), prehash(before));
    assert.equal(after.entities[0].definitions.find(({ fact }) => fact === 'ml-dsa-44-prehash').applicability, 'matched');
  }
});

test('T3c CLI distinguishes generic parse errors from out-of-scope local inputs', () => {
  const { use, property, threat } = complete(192);
  const run = (route, compliance, strength) => spawnSync(process.execPath, ['scripts/lookup.mjs', '--view', 'risk',
    '--use', use, '--property', property, '--threat', threat, 'ML-DSA-44',
    '--param', `${interfaceKey}=${route}`, '--param', `${complianceKey}=${compliance}`, '--param', `${strengthKey}=${strength}`],
  { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  for (const [route, compliance, strength, parsed, coverage] of [
    ['pure-direct', 'true', bits(192), true, 'matched'],
    ['pure-direct', 'false', bits(192), false, 'excluded'],
    ['pure-direct', '"true"', bits(192), 'true', 'excluded'],
    ['unknown-interface', 'true', bits(192), true, 'excluded'],
    ['pure-direct', 'true', { eq: 192, unit: 'bytes' }, true, 'excluded'],
  ]) {
    const result = run(route, compliance, JSON.stringify(strength));
    assert.equal(result.status, 0, result.stderr);
    const answer = JSON.parse(result.stdout);
    assert.deepEqual(answer.query.observations, { use, property, threat,
      when: { [interfaceKey]: route, [complianceKey]: parsed, [strengthKey]: strength } });
    assert.equal(answer.entities[0].decision_coverage, coverage);
    assert.deepEqual(answer.entities[0].decisions.map(({ id, applicability }) => [id, applicability]),
      coverage === 'matched' ? [[decision, 'matched']] : []);
    assert.deepEqual(answer.entities[0].excluded_decisions.map(({ id }) => id), coverage === 'excluded' ? [decision] : []);
  }
  const malformed = run('pure-direct', 'true', '{"eq":192}');
  assert.equal(malformed.status, 1);
  assert.match(malformed.stderr, /invalid observation for rbg_strength/);
});

function alterScopes(edit) {
  const documents = publicAuthorRecords(structuredClone(candidate));
  const { record } = documents.find(({ record }) => record.id === id);
  for (const row of [...record.facts, ...record.decisions].filter(({ id }) =>
    [assessment, categoryId(1), categoryId(2), decision].includes(id))) edit(row.id, row.scope.when);
  const changed = publicDataset(assembleDataset(documents));
  assertPublicSnapshot(changed);
  assert.notEqual(changed.release.data_revision, candidate.release.data_revision);
  return changed;
}

test('T3c boundary and exclusion assertions reject recompiled counterexamples', () => {
  for (const [parameter, contrary] of [[interfaceKey, 'application-prehashed'], [complianceKey, false]]) {
    const changed = alterScopes((id, when) => { delete when[parameter]; });
    const observations = complete(192);
    observations.when[parameter] = contrary;
    assert.equal(query(changed, observations).entities[0].decision_coverage, 'matched');
    assert.throws(() => checkBranch(changed, observations, 'excluded', []), assert.AssertionError);
  }
  const raisedMinimum = alterScopes((id, when) => {
    if (id !== categoryId(2)) when[strengthKey].ge = 129;
  });
  assert.equal(query(raisedMinimum, complete(128)).entities[0].decision_coverage, 'excluded');
  assert.throws(() => checkBranch(raisedMinimum, complete(128), 'matched', [1]), assert.AssertionError);

  const raisedRecommendation = alterScopes((id, when) => {
    if (id === categoryId(1)) when[strengthKey].lt = 193;
    if (id === categoryId(2)) when[strengthKey].ge = 193;
  });
  assert.equal(query(raisedRecommendation, complete(192)).entities[0].decision_coverage, 'matched');
  assert.throws(() => checkBranch(raisedRecommendation, complete(192), 'matched', [2]), assert.AssertionError);
});
