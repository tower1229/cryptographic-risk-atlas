import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { readPublic } from '../../examples/public-reader/read-public.mjs';
import { assembleDataset, buildDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { casesFor, lookup } from '../../scripts/lookup.mjs';
import { scenarios } from './fixtures/scenarios.mjs';

const snapshot = publicDataset(buildDataset());
const directory = mkdtempSync(join(tmpdir(), 'pqc-t9a-'));
after(() => rmSync(directory, { recursive: true }));
const snapshotPath = join(directory, 'public.json');
const save = (path, release) => writeFileSync(path, JSON.stringify(release));
save(snapshotPath, snapshot);

const { observations: complete } = scenarios.find(({ id }) => id === 'PQC-01').input;
const quantity = (eq, unit = 'count') => ({ eq, unit });
const member = 'ml-kem-768';
const withK = (k) => ({ ...complete, when: { ...complete.when, k } });
const query = (observations, release = snapshot, id = member) => lookup(release, id, undefined, 'risk', observations);
const row = (answer) => answer.entities[0];
const fixed = (answer) => row(answer).parameter_checks.find(({ parameter }) => parameter === 'k');

function cli(args) {
  return spawnSync(process.execPath, ['scripts/lookup.mjs', ...args], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 });
}

function argsFor(view, observations, value = 'ML-KEM-768') {
  return ['--view', view, ...['use', 'property', 'threat'].flatMap((key) =>
    observations[key] === undefined ? [] : ['--' + key, observations[key]]),
    ...(observations.conditions ?? []).flatMap((value) => ['--condition', value]),
    ...Object.entries(observations.when).flatMap(([name, value]) => ['--param', name + '=' + JSON.stringify(value)]), value];
}

function blocked(answer) {
  assert.equal(answer.identification, 'matched');
  assert.equal(row(answer).decision_coverage, 'invalid-parameter');
  assert.deepEqual(row(answer).decisions, []);
  assert.deepEqual(row(answer).excluded_decisions, []);
  assert.deepEqual(row(answer).criterion_checks, []);
}

test('COND-04 and its control call both actual CLI entry points and agree with the callable query', () => {
  for (const view of ['risk', 'full']) {
    for (const [id, result] of [['PQC-01', 'consistent'], ['COND-04', 'conflict']]) {
      const { value, observations } = scenarios.find((scenario) => scenario.id === id).input;
      const expected = lookup(snapshot, value, undefined, view, observations);
      for (const source of [[], ['--snapshot', snapshotPath]]) {
        const call = cli([...source, ...argsFor(view, observations)]);
        assert.equal(call.status, 0, call.stderr);
        assert.deepEqual(JSON.parse(call.stdout), expected, id);
      }
      const reader = readPublic(snapshot, { value, view: 'risk', observations });
      assert.equal(fixed(expected)?.result, result, id);
      assert.equal(reader.normative.k.comparison, result, id);
      if (result === 'conflict') {
        blocked(expected);
        assert.equal(reader.status, 'conflict');
      } else {
        assert.deepEqual(row(expected).decisions.map(({ id, status }) => [id, status]), [['ml-kem-768-qs', 'quantum-safe']]);
      }
    }
  }
  const answer = query(withK(quantity(4)));
  assert.deepEqual(fixed(answer), {
    entity: member, fact: 'ml-kem-768-parameters', evidence: ['fips203-parameter-sets'],
    parameter: 'k', value: quantity(4), expected: quantity(3), unit: 'count',
    applicability: 'matched', result: 'conflict',
  });
  assert.match(answer.evidence.find(({ id }) => id === 'fips203-parameter-sets').locator, /Table 2/);
  assert.deepEqual(casesFor(snapshot, member, withK(quantity(4))), []);
});

test('fixed specification checks the entire family, preserves missing observations and rejects malformed k', () => {
  for (const [id, value, k, strength] of [
    ['ml-kem-512', 'ML-KEM-512', 2, 128], [member, 'ML-KEM-768', 3, 192], ['ml-kem-1024', 'ML-KEM-1024', 4, 256],
  ]) {
    const observations = { ...complete, when: { parameter_set: value, rbg_strength: quantity(strength, 'bits') } };
    assert.equal(fixed(query(observations, snapshot, id)), undefined);
    assert.ok(row(query(observations, snapshot, id)).decisions.length);
    assert.equal(fixed(query({ ...observations, when: { ...observations.when, k: quantity(k) } }, snapshot, id)).result,
      'consistent');
    blocked(query({ ...observations, when: { ...observations.when, k: quantity(k + 1) } }, snapshot, id));
  }
  const { k, ...withoutK } = complete.when;
  const unmeasured = query({ ...complete, when: withoutK });
  assert.equal(row(unmeasured).decision_coverage, 'matched');
  assert.equal(fixed(unmeasured), undefined);
  for (const observation of [quantity(3, 'bits'), '3', 3, true, null, quantity(0), quantity(-1), quantity(3.5),
    quantity(NaN), quantity(Infinity), quantity(Number.MAX_SAFE_INTEGER + 1), { ge: 3, unit: 'count' }]) {
    const answer = query(withK(observation));
    blocked(answer);
    assert.equal(fixed(answer).result, 'invalid');
    assert.deepEqual(casesFor(snapshot, member, withK(observation)), []);
  }
  for (const observation of [quantity(3, 'bits'), 3, quantity(0), quantity(3.5)]) {
    const run = cli(['--snapshot', snapshotPath, ...argsFor('risk', withK(observation))]);
    assert.equal(run.status, 0, run.stderr);
    blocked(JSON.parse(run.stdout));
  }
  assert.match(cli(['--param', 'k=1e999', 'ML-KEM-768']).stderr, /invalid observation for k/);
  assert.match(cli([...argsFor('risk', complete), '--param', 'k=3']).stderr, /unique name=value/);
  const mismatch = query({ ...complete, when: { ...complete.when, parameter_set: 'ML-KEM-512' } });
  blocked(mismatch);
  assert.equal(row(mismatch).parameter_checks.at(-1).parameter, 'parameter_set');
});

test('fixed k follows an applicable, traceable specification in the supplied release', () => {
  const mutate = (change) => {
    const docs = publicAuthorRecords(structuredClone(snapshot));
    const { record } = docs.find(({ record }) => record.id === member);
    const fact = record.facts.find(({ values }) => values?.k);
    change(fact, record);
    return publicDataset(assembleDataset(docs));
  };
  const changed = mutate((fact, record) => {
    const old = fact.id;
    fact.id = 'fixture-new-table-row';
    fact.values.k.eq = 4;
    for (const note of record.notes) note.facts = note.facts?.map((id) => id === old ? fact.id : id);
  });
  const path = join(directory, 'mutated.json');
  save(path, changed);
  const result = cli(['--snapshot', path, ...argsFor('risk', complete)]);
  assert.equal(result.status, 0, result.stderr);
  const answer = JSON.parse(result.stdout);
  blocked(answer);
  assert.equal(fixed(answer).fact, 'fixture-new-table-row');
  assert.deepEqual(fixed(answer).expected, quantity(4));
  assert.equal(row(query(withK(quantity(4)), changed)).decision_coverage, 'matched');

  for (const change of [
    (fact) => { delete fact.values.k; },
    (fact) => { fact.evidence = ['fips203-csrc-abstract']; },
    (fact) => { fact.scope.protocol = 'fixture-only'; },
    (fact) => { fact.values.k.unit = 'bits'; },
    (fact, record) => record.facts.push({ ...fact, id: 'fixture-conflicting-table-row', values: { k: quantity(4) } }),
  ]) {
    const mutated = query(complete, mutate(change));
    blocked(mutated);
    assert.equal(fixed(mutated).result, 'unverified');
  }
});

function withKSource(change) {
  const docs = publicAuthorRecords(structuredClone(snapshot));
  const { record } = docs.find(({ record }) => record.id === 'fips203-parameter-sets');
  change(record);
  const release = publicDataset(assembleDataset(docs));
  assertPublicSnapshot(release);
  return release;
}

for (const [name, mutate, expected] of [
  ['lowercase table', (source) => { source.locator = source.locator.replace('Table 2', 'table 2'); }, 'conflict'],
  ['section only', (source) => { source.locator = '§ 8'; }, 'unverified'],
  ['wrong table', (source) => { source.locator = '§ 8, Table 3'; }, 'unverified'],
  ['ambiguous table', (source) => { source.locator = '§ 8, Table 2 or Table 3'; }, 'unverified'],
  ['wrong document', (source) => { source.document_id = 'FIPS 204'; }, 'unverified'],
]) {
  test(`COND-04 still blocks after a shared source change (${name})`, () => {
    const release = withKSource(mutate);
    const path = join(directory, name + '.json');
    save(path, release);
    const { observations } = scenarios.find(({ id }) => id === 'COND-04').input;
    for (const view of ['risk', 'full']) {
      for (const value of ['ML-KEM-768', 'ML-KEM']) {
        const answer = lookup(release, value, undefined, view, observations);
        const run = cli(['--snapshot', path, ...argsFor(view, observations, value)]);
        assert.equal(run.status, 0, run.stderr);
        assert.deepEqual(JSON.parse(run.stdout), answer);
        assert.equal(row(answer).id, member);
        blocked(answer);
        assert.equal(fixed(answer).result, expected);
        if (expected === 'unverified') {
          assert.equal(fixed(answer).expected, undefined);
          assert.equal(answer.observation_checks.k, undefined);
          assert.ok(answer.unchecked_parameters.includes('k'));
        } else {
          assert.deepEqual(fixed(answer).expected, quantity(3));
          assert.equal(answer.observation_checks.k[0].result, 'conflict');
          assert.ok(!answer.unchecked_parameters.includes('k'));
        }
      }
    }
    assert.deepEqual(casesFor(release, member, observations), []);
  });
}

test('unusable k evidence blocks all ML-KEM members only when k is supplied', () => {
  const release = withKSource((source) => { source.locator = '§ 8'; });
  const path = join(directory, 'unusable-k.json');
  save(path, release);
  for (const [id, name, k] of [
    ['ml-kem-512', 'ML-KEM-512', 2], [member, 'ML-KEM-768', 3], ['ml-kem-1024', 'ML-KEM-1024', 4],
  ]) {
    const supplied = { when: { parameter_set: name, k: quantity(k + 1) } };
    for (const value of [name, 'ML-KEM']) {
      for (const view of ['risk', 'full']) {
        const answer = lookup(release, value, undefined, view, supplied);
        if (view === 'risk') {
          const run = cli(['--snapshot', path, ...argsFor(view, supplied, value)]);
          assert.equal(run.status, 0, run.stderr);
          assert.deepEqual(JSON.parse(run.stdout), answer);
        }
        assert.equal(row(answer).id, id);
        blocked(answer);
        assert.equal(fixed(answer).result, 'unverified');
        assert.equal(answer.observation_checks.k, undefined);
        assert.ok(answer.unchecked_parameters.includes('k'));
      }
      const omitted = lookup(release, value, undefined, 'risk', { when: { parameter_set: name } });
      assert.equal(row(omitted).decision_coverage, 'conditional');
      assert.equal(fixed(omitted), undefined);
    }
    assert.deepEqual(casesFor(release, id, supplied), []);
    assert.equal(fixed(query({ when: { parameter_set: name, k: quantity(k) } }, release, id)).result, 'unverified');
  }
  const { k, ...withoutK } = complete.when;
  const omitted = query({ ...complete, when: withoutK }, release);
  assert.equal(row(omitted).decision_coverage, 'matched');
  assert.equal(fixed(omitted), undefined);

  const other = { when: { parameter_set: 'ML-DSA-44' } };
  const accepted = query(other, release, 'ml-dsa-44');
  const unknown = query({ when: { ...other.when, k: quantity(4) } }, release, 'ml-dsa-44');
  assert.deepEqual(row(unknown), row(accepted));
  assert.deepEqual(unknown.unchecked_parameters, ['k']);
  const policy = lookup(release, 'ML-KEM-768', undefined, 'policy', complete);
  assert.deepEqual(row(policy), row(lookup(release, 'ML-KEM-768', undefined, 'policy')));
  assert.equal(policy.observation_checks, undefined);
  assert.equal(policy.unchecked_parameters, undefined);
});
