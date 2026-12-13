// Design experiment only. No checkout, fixture writes or edits to reviewed records.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { compareReleases } from '../../scripts/review-release.mjs';
import { readRepository } from '../../scripts/validate-data.mjs';

const { documents, parseErrors } = readRepository();
assert.deepEqual(parseErrors, []);
function snapshot() {
  const result = publicDataset(assembleDataset(structuredClone(documents)));
  assertPublicSnapshot(result);
  return result;
}
const base = snapshot();
assert.equal(base.release.data_revision, 'sha256:13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa',
  'Run this historical study against beb2ebd');
assert.equal(base.release.criteria_revision, 'sha256:a70614c1a1369938b6356a16317e167e8dbbdefa4937b4fbca629a594bbdfe27');
const { decisions, projections, bindings, entities } = base;
const facts = entities.flatMap(e => e.facts);
const sources = new Map(facts.map(f => [f.id, f]));
const layers = { decisions, projections, bindings, facts,
  stances: entities.flatMap(e => e.institutional_stances ?? []), notes: entities.flatMap(e => e.notes ?? []) };
const conditions = row => row.scope?.conditions ?? [];
const all = Object.values(layers).flat();
assert(!all.some(row => JSON.stringify(row.scope?.except ?? []).includes('"conditions"')));
const total = new Set(all.flatMap(conditions)).size;
assert.equal(total, 301);
const cases = [...decisions, ...projections];
const texts = [...new Set(cases.flatMap(conditions))];
assert.equal(texts.length, 113);
const ledger = readFileSync(new URL('condition-inventory.zh-CN.md', import.meta.url), 'utf8');
const rows = new Map();
for (const line of ledger.split(/\r?\n/).filter(s => /^\| \d{3}[, ]/.test(s))) {
  const [, numbers, action, counts, excerpt, review] = line.split('|').map(s => s.trim());
  const ids = numbers.split(',').map(Number);
  assert(texts[ids[0]].startsWith(excerpt.replace(/…$/, '')));
  const count = group => group.flatMap(conditions).filter(t => ids.includes(texts.indexOf(t))).length;
  assert.equal(counts, [count(decisions), count(projections)].join(' / '));
  for (const id of ids) {
    assert(!rows.has(id) && texts[id] && review);
    rows.set(id, { action, review });
  }
}
assert.equal(rows.size, texts.length);
const inventory = texts.map((text, id) => {
  const owners = cases.filter(x => conditions(x).includes(text)).map(x => {
    const basis = [...x.basis, ...(x.binding_basis ?? [])];
    return { id: x.id, scope: x.scope, basis, sameText: basis.filter(k => conditions(sources.get(k)).includes(text)) };
  });
  return { id: String(id).padStart(3, '0'), ...rows.get(id), text, owners };
});
const args = process.argv.slice(2);
if (args.length) {
  assert(args[0] === '--list' && args.length <= 2, 'Expected --list [NNN]');
  const result = inventory.filter(x => args.length === 1 || x.id === args[1]);
  assert(result.length, 'Unknown condition number');
  for (const row of result) console.log(JSON.stringify(row));
} else {
  for (const [layer, group] of Object.entries(layers)) {
    const words = group.flatMap(conditions);
    console.log(layer, group.length, group.filter(x => conditions(x).length).length, words.length, new Set(words).size);
  }
  for (const [action, group] of Map.groupBy(inventory, x => x.action)) {
    console.log(action, group.length, group.flatMap(x => x.owners).length);
  }
  console.log('No identical premise in cited basis:', inventory.flatMap(x => x.owners).filter(x => !x.sameText.length).length);
  experiment();
}

function experiment() {
  const bits = eq => ({ eq, unit: 'bits' });
  const signature = { use: 'digital-signature', property: 'signature-authenticity' };
  const dsa = 'dsa-1024-160-signature';
  const ml = 'ml-dsa-65';
  const legacy = 'dsa-fips186-2-signature';
  const mac = 'hmac-md5';
  const pq = { use: 'digital-signature', property: 'signature-unforgeability',
    threat: 'An adversary with quantum computing capabilities.' };
  const full = { signature_interface: 'pure-direct', keygen_rbg_approved_and_compliant: true,
    rbg_strength: bits(192) };
  const auth = { use: 'message-authentication-code', property: 'message-authentication' };
  const query = (data, id, observations) => lookup(data, id, undefined, 'risk', observations).entities[0];
  const ln = (l, n = 160) => ({ ...signature, when: { L: bits(l), N: bits(n) } });

  // Specify counterexamples before applying the candidate edits.
  const tests = [
    [dsa, ln(1024), 'matched', 'weak'], [dsa, ln(1024, 161), 'excluded'],
    [dsa, { ...signature, when: { L: bits(1024) } }, 'conditional'],
    [ml, { ...pq, when: full }, 'matched', 'quantum-safe'],
    [ml, { ...pq, when: { ...full, rbg_strength: bits(191) } }, 'excluded'],
    [ml, { ...pq, when: { ...full, rbg_strength: bits(193) } }, 'matched', 'quantum-safe'],
    [ml, { ...pq, when: { ...full, keygen_rbg_approved_and_compliant: false } }, 'excluded'],
    [ml, { ...pq, when: { ...full, signature_interface: 'prehash' } }, 'excluded'],
    [ml, { ...pq, when: { ...full, signature_interface: 'application-prehashed' } }, 'excluded'],
    [ml, { ...pq, when: { rbg_strength: bits(192) } }, 'conditional'],
    [mac, auth, 'matched', 'to-confirm'],
    [mac, { ...auth, property: 'mac-unforgeability' }, 'matched', 'to-confirm'],
    [mac, { ...auth, use: 'digital-signature' }, 'no-decision'],
  ];
  for (const key of Object.keys(full)) {
    const missing = { ...full };
    delete missing[key];
    tests.push([ml, { ...pq, when: missing }, 'conditional', undefined, key]);
  }
  for (const id of [legacy, 'ssh-dss']) {
    for (const l of [512, 576, 1024]) tests.push([id, ln(l), 'matched', 'weak']);
    for (const l of [511, 513, 1023, 1025]) tests.push([id, ln(l), 'excluded']);
    tests.push([id, { ...signature, when: { N: bits(160) } }, 'conditional']);
    const replay = { ...ln(513), conditions: [texts[8]] };
    assert.equal(query(base, id, replay).decision_coverage, 'matched');
    tests.push([id, replay, 'excluded']);
  }
  assert.equal(query(base, dsa, ln(1024)).decision_coverage, 'conditional');
  assert.equal(query(base, mac, auth).decision_coverage, 'conditional');
  assert.equal(query(base, mac, { ...auth, property: 'mac-unforgeability' }).decision_coverage, 'conditional');
  const definitionTests = [
    [ln(1024), 'matched'],
    [{ ...signature, when: { L: bits(1024) } }, 'conditional'],
    [ln(1024, 161), 'excluded'],
    [ln(513), 'excluded'],
  ];
  // Modify only the four selected entities in memory, including supporting facts.
  const entitiesById = new Map(documents.map(x => [x.record.id, x.record]));
  function rewrite(id, ids, parameters) {
    const e = entitiesById.get(id);
    for (const row of [...e.facts, ...e.decisions, ...(e.notes ?? [])]) {
      if (!conditions(row).some(t => ids.includes(texts.indexOf(t)))) continue;
      assert(conditions(row).every(t => ids.includes(texts.indexOf(t))));
      delete row.scope.conditions;
      if (parameters) row.scope.when = { ...row.scope.when, ...parameters };
    }
  }
  rewrite(dsa, [7], ln(1024).when);
  rewrite(ml, [40, 42], { signature_interface: 'pure-direct', keygen_rbg_approved_and_compliant: true });
  rewrite(mac, [24]);
  rewrite(legacy, [8], {
    L: { in: Array.from({ length: 9 }, (_, i) => 512 + i * 64), unit: 'bits' }, N: bits(160),
  });
  const trial = snapshot();
  // Definitions are selected from fact.scope directly, before intersecting with fact.values.
  for (const [input, expected] of definitionTests) {
    const definition = query(trial, legacy, input).definitions.find(x => x.fact === 'dsa-fips186-2-parameters');
    assert.equal(definition?.applicability ?? 'excluded', expected);
  }
  for (const [id, observations, coverage, status, missing] of tests) {
    const result = query(trial, id, observations);
    assert.equal(result.decision_coverage, coverage, JSON.stringify({ id, observations }));
    const hits = result.decisions.filter(x => x.applicability === 'matched');
    assert.deepEqual(hits.map(x => x.status), status ? [status] : []);
    if (status === 'to-confirm') assert(hits[0].question && hits[0].resolution_needed);
    if (missing) assert.deepEqual(result.decisions[0].applicability_details.requirements.map(x => x.parameter), [missing]);
  }
  const changes = compareReleases(base, trial).changes;
  assertPublicSnapshot(base);
  const affected = new Set([dsa, ml, legacy, mac, 'ssh-dss']);
  for (const kind of ['decisions', 'projections']) {
    const outside = data => data[kind].filter(x => !affected.has(x.scope.entity));
    assert.deepEqual(outside(trial), outside(base));
    const grades = data => data[kind].map(({ id, status, criteria, basis, citations }) =>
      ({ id, status, criteria, basis, citations }));
    assert.deepEqual(grades(trial), grades(base));
  }
  console.log('Passed', tests.length, 'case queries and', definitionTests.length, 'definition queries. Changed public rows:', changes.length);
  for (const [kind, delta] of Map.groupBy(changes, x => x.kind)) console.log(kind, delta.length);
}
