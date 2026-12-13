import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { readPublic } from '../../examples/public-reader/read-public.mjs';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { criterionApplies, effectiveFactScope, indexes } from '../../scripts/release-model.mjs';
import { coveredBy, covers, intersectScopes, overlaps } from '../../scripts/scope.mjs';
import { scenarios } from '../../tests/query-contract/phase1/scenarios.mjs';
import { sha256 } from '../../scripts/release/rebuild-snapshot.mjs';

const root = new URL('../..', import.meta.url);
const read = (path) => readFileSync(new URL(path, root));
const fixture = (name) => JSON.parse(read(`tests/query-contract/phase1/${name}.json`));
const run = (...args) => execFileSync(process.execPath, args, { cwd: root, maxBuffer: 16 * 1024 * 1024 });
const [t1File, snapshotFile, ...extra] = process.argv.slice(2);
assert.ok(t1File && snapshotFile && !extra.length, 'Usage: node docs/reviews/T5b-check.mjs <t1.json> <candidate.json>');
const oldBytes = readFileSync(t1File);
const bytes = readFileSync(snapshotFile);
assert.deepEqual([sha256(oldBytes), sha256(bytes)], [
  '5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e',
  '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f',
]);
const old = JSON.parse(oldBytes);
const snapshot = JSON.parse(bytes);
for (const data of [old, snapshot]) assertPublicSnapshot(data);
const maps = indexes(snapshot);
const paths = new Map(snapshot.bindings.map((row) => [row.id, row]));
const direct = new Map(snapshot.decisions.map((row) => [row.id, row]));
const counts = (rows, field) => Object.fromEntries([...Map.groupBy(rows, (row) => row[field])]
  .map(([value, items]) => [value, items.length]));
const query = (data, { value, namespace, view = 'risk', observations }) =>
  lookup(data, value, namespace, view, observations);

const sourceReport = run('scripts/check-phase1.mjs', '--expect', 't3c');
assert.deepEqual(sourceReport, run('scripts/check-phase1.mjs', '--expect', 't3c', '--snapshot', snapshotFile));
const phase = JSON.parse(sourceReport);
const baseline = JSON.parse(run('scripts/check-phase1.mjs', '--expect', 't1', '--snapshot', t1File));
assert.deepEqual(baseline.cyclonedx, phase.cyclonedx);
assert.deepEqual(baseline.identity, phase.identity);
assert.deepEqual(baseline.variants, phase.variants);
const expectedChanges = (set, id) => phase.approvedChanges.filter((row) => row.set === set && row.id === id);
const catalog = fixture('cyclonedx').families.map(({ number, name, entities, explicit = [], pending = [], note }) => {
  const id = `CDX-${number}`;
  const changes = expectedChanges('cyclonedx', id);
  const current = { explicit, pending, ...Object.fromEntries(changes.map(({ field, after }) => [field, after])) };
  return { id, name, entities, ...current, note, changes,
    category: current.explicit.length ? 'explicit' : current.pending.length ? 'pending' : entities.length ? 'facts' : 'missing' };
});
const identity = fixture('identities').map(([id, value, expected, candidates]) => {
  const [oldResult, current] = [old, snapshot].map((data) => {
    const { identification, entities } = query(data, { value });
    return { identification, candidates: entities.map(({ id }) => id).sort() };
  });
  assert.deepEqual(current, { identification: expected, candidates: candidates.toSorted() }, id);
  assert.deepEqual(oldResult, current, id);
  return { id, value, ...current };
});
const variantEntries = fixture('variants');
const variants = phase.variants.rows.map((row) => {
  const { family, domain, factSuffix, source } = variantEntries.find(({ family }) => family === row.family);
  const [member] = row.members;
  const input = { view: 'risk', observations: { when: { parameter_set: row.parameter_set } } };
  const [direct, throughFamily] = [row.parameter_set, family].map((value) => readPublic(snapshot, { ...input, value }));
  assert.equal(direct.status, 'conditional', row.id);
  assert.deepEqual(direct.applicableDecisions, [], row.id);
  assert.deepEqual(direct.identity.specialization, throughFamily.identity.specialization, row.id);
  assert.deepEqual([direct.identity.selected, throughFamily.identity.selected, throughFamily.status],
    [member, member, 'conditional'], row.id);
  return { ...row, domain, path: member + factSuffix, owner: member + factSuffix, source,
    readerDirect: direct.status, readerFamily: throughFamily.status };
});

const nonblank = (text) => typeof text === 'string' && text.trim().length > 0;
function citations(facts, id) {
  return facts.flatMap((factId) => {
    const fact = maps.facts.get(factId);
    assert.ok(fact?.evidence?.length, id + ': ' + factId);
    if (Object.hasOwn(fact, 'passage')) assert.ok(nonblank(fact.passage), factId);
    return fact.evidence.map((source) => {
      const item = maps.evidence.get(source);
      assert.ok(item, source);
      const url = URL.parse(item.url);
      assert.ok(url && ['http:', 'https:'].includes(url.protocol) && nonblank(item.locator), source);
      return { source, fact: factId, ...(fact.passage && { passage: fact.passage }) };
    });
  });
}

function traceCase(row, kind) {
  const base = kind === 'projections' ? direct.get(row.decision) : row;
  const id = row.id;
  assert.ok(base?.basis.length, id);
  assert.ok(nonblank(row.reason), id);
  if (row.status === 'to-confirm') {
    assert.ok(nonblank(row.question) && nonblank(row.resolution_needed), id);
  } else {
    assert.ok(row.criteria?.length, id);
    for (const criterionId of row.criteria) {
      const rule = maps.criteria.get(criterionId);
      assert.ok(rule && rule.outcome === row.status && criterionApplies(rule, row.scope), id);
      const { quantity, fact_kind } = rule.test;
      assert.ok(base.basis.some((factId) => quantity
        ? snapshot.criterion_checks.some((check) => check.id === `${criterionId}/${factId}` &&
          check.result === 'matched' && covers(check.scope, base.scope))
        : maps.facts.get(factId)?.kind === fact_kind), id + ': ' + criterionId);
    }
  }
  for (const factId of base.basis) assert.ok(covers(effectiveFactScope(maps.facts.get(factId)), base.scope), id);

  const binding = kind === 'projections' ? paths.get(row.path) : undefined;
  if (kind === 'projections') {
    assert.ok(binding?.reuse, id);
    assert.deepEqual([row.basis, row.criteria, row.status, row.reason, row.question, row.resolution_needed],
      [base.basis, base.criteria, base.status, base.reason, base.question, base.resolution_needed], id);
    const { entity, ...targetScope } = base.scope;
    assert.equal(binding.target, entity, id);
    assert.equal(binding.scope.entity, row.scope.entity, id);
    assert.deepEqual(intersectScopes(binding.scope, targetScope), row.scope, id);
    let local = row.scope.entity;
    for (const factId of binding.binding_facts) {
      const hop = maps.facts.get(factId);
      assert.ok(hop?.relation?.reuse && hop.scope.entity === local, id + ': ' + factId);
      assert.ok(covers({ ...hop.scope, entity: row.scope.entity }, row.scope), id + ': ' + factId);
      local = hop.relation.target;
    }
    assert.equal(local, entity, id);
    for (const [name, owner] of Object.entries(binding.parameters)) {
      assert.ok(binding.binding_facts.some((fact) => maps.facts.get(fact).relation.fixed?.[name] === owner.fact), id);
      assert.deepEqual(row.parameters[name], owner, id + ': ' + name);
      assert.ok(covers({ when: { [name]: owner.value } }, row.scope), id + ': ' + name);
    }
    for (const [name, { fact, value }] of Object.entries(row.parameters)) {
      assert.deepEqual(maps.facts.get(fact)?.values?.[name], value, id + ': ' + name);
    }
    assert.deepEqual(row.binding_basis, [...new Set([...binding.binding_facts,
      ...Object.values(row.parameters).map(({ fact }) => fact)])], id);
  }
  const refs = [...base.basis, ...(row.binding_basis ?? [])];
  assert.deepEqual(row.citations, citations(refs, id), id);
  for (const { source, fact } of row.citations) {
    const usage = snapshot.evidence_usage[source];
    assert.ok(usage?.facts.includes(fact) && usage[kind].includes(id), id + ': ' + source);
  }
}

const evidence = Object.fromEntries(['decisions', 'projections'].map((kind) => {
  const rows = snapshot[kind];
  for (const row of rows) traceCase(row, kind);
  return [kind, { total: rows.length, statuses: counts(rows, 'status'), citations: rows.flatMap((row) => row.citations).length,
    basisFacts: new Set(rows.flatMap((row) => row.basis)).size,
    bindingFacts: new Set(rows.flatMap((row) => row.binding_basis ?? [])).size,
    sources: new Set(rows.flatMap((row) => row.citations.map(({ source }) => source))).size,
    fixedPaths: rows.filter((row) => Object.keys(paths.get(row.path)?.parameters ?? {}).length > 0).length,
    distinctPaths: new Set(rows.map(({ path }) => path).filter(Boolean)).size,
    criterionUses: counts(rows.flatMap(({ criteria }) => (criteria ?? []).map((id) => ({ id }))), 'id') }];
}));
evidence.sources = new Set([...snapshot.decisions, ...snapshot.projections]
  .flatMap((row) => row.citations.map(({ source }) => source))).size;

// Screen the published numeric checks for opposite outcomes in overlapping cases.
// A complete exclusion requires structured coverage of the entire case.
const numericScreen = {};
for (const kind of ['decisions', 'projections']) {
  for (const rule of ['R16-A', 'M-QV-002']) {
    const rows = snapshot[kind].filter(({ status }) =>
      status === 'quantum-safe' || (rule === 'R16-A' && status === 'quantum-vulnerable'));
    const checks = snapshot.criterion_checks.filter(({ criterion, result }) =>
      criterion === rule && result !== 'not-applicable');
    const unresolved = [];
    const conflicts = [];
    let fullyCompared = 0;
    for (const { id, scope, path } of rows) {
      const owners = [scope.entity, paths.get(path)?.target];
      const pairs = checks.filter((check) => owners.includes(check.scope.entity))
        .map((check) => ({ ...check, scope: { ...check.scope, entity: scope.entity } }))
        .filter((check) => overlaps(check.scope, scope));
      const opposite = pairs.filter(({ result }) => result === 'matched');
      if (opposite.length) conflicts.push({ id, facts: opposite.map(({ fact }) => fact) });
      else if (coveredBy(pairs.filter(({ result }) => result === 'excluded').map((row) => row.scope), scope)) fullyCompared++;
      else unresolved.push({ id, comparableFacts: pairs.map(({ fact, result }) => ({ fact, result })) });
    }
    numericScreen[`${kind}/${rule}`] = { denominator: rows.length, fullyCompared, unresolved, conflicts };
  }
}

const scenarioRows = scenarios.map(({ id, input, baseline, target }) => {
  const result = query(snapshot, input);
  const changes = expectedChanges('scenarios', id);
  const expected = { ...baseline, ...Object.fromEntries(changes.map(({ field, after }) => [field, after])) };
  const actual = {
    identification: result.identification, entities: result.entities.map(({ id }) => id).sort(),
    ...(input.view === 'policy' ? {
      policy: result.entities.flatMap((entity) => entity.institutional_stances.map((s) => [s.institution, s.original_status, s.facts])),
    } : {
      coverage: result.entities.map((entity) => entity.decision_coverage),
      decisions: result.entities.flatMap((entity) => entity.decisions.map((d) => [d.id, d.applicability, d.status])),
      excluded: result.entities.flatMap((entity) => entity.excluded_decisions.map((d) => d.id)),
      requirements: Object.fromEntries(result.entities.flatMap((entity) => entity.decisions
        .filter((d) => d.applicability_details?.requirements.length)
        .map((d) => [d.id, d.applicability_details.requirements]))),
      definitions: Object.fromEntries(Object.keys(expected.definitions ?? {}).map((id) => [id,
        result.entities.flatMap((entity) => entity.definitions).find((d) => d.fact === id)?.applicability ?? null])),
    }),
  };
  return { id, input, controlled: baseline.controlled ?? false,
    explicitThreat: Boolean(input.observations.threat), target, candidateExpected: expected, actual,
    approvedChanges: changes.map(({ field, reason }) => ({ field, reason })),
    remainingGap: phase.scenarios.gaps.some((row) => row.id === id) };
});

// Classify premise replays first, even when the replay includes a threat.
const scenarioGroups = { I: [], S: [], R: [] };
for (const { id, controlled, explicitThreat, input } of scenarioRows) {
  assert.equal(controlled, Boolean(input.observations.conditions?.length), id);
  scenarioGroups[controlled ? 'R' : explicitThreat ? 'S' : 'I'].push(id);
}
assert.deepEqual(scenarioGroups.S, ['RSA-04', 'RSA-06', 'COND-01', 'COND-03']);
assert.deepEqual(Object.values(scenarioGroups).map((ids) => ids.length), [22, 4, 15]);

const cliDifferences = ['PQC-02', 'COND-04'].map((id) => {
  const { value, namespace, view, observations } = scenarios.find((row) => row.id === id).input;
  const args = ['scripts/lookup.mjs', '--snapshot', snapshotFile, '--view', view];
  for (const name of ['use', 'property', 'protocol', 'threat']) {
    if (observations[name] !== undefined) args.push('--' + name, observations[name]);
  }
  for (const condition of observations.conditions) args.push('--condition', condition);
  for (const [name, value] of Object.entries(observations.when)) args.push('--param', `${name}=${JSON.stringify(value)}`);
  args.push(value, ...(namespace ? [namespace] : []));
  // Create the CLI argument vector without a shell to preserve JSON and the premise exactly.
  const result = JSON.parse(run(...args));
  const input = { value, namespace, view, observations };
  if (!namespace) delete input.namespace;
  assert.deepEqual(result, query(snapshot, input), id);
  const reader = readPublic(snapshot, input);
  const [entity] = result.entities;
  return { id, input, args, cli: { identity: result.identification, selected: entity.id, coverage: entity.decision_coverage,
    checks: entity.parameter_checks, decisions: entity.decisions.map((row) => [row.id, row.applicability, row.status]) },
  reader: { selected: reader.identity.selected, status: reader.status,
    decisions: reader.applicableDecisions, k: reader.normative.k } };
});
assert.deepEqual(cliDifferences.map(({ cli, reader }) => [cli.coverage, reader.status]),
  [['no-decision', 'matched'], ['matched', 'conflict']]);
const t4 = run('docs/reviews/T4-compare.mjs', snapshotFile);
assert.deepEqual(t4, read('docs/reviews/T4-comparison.zh-CN.md'));
const t4ComparisonRows = t4.toString('utf8').split('\n').filter((line) => line.startsWith('| `')).length;
assert.equal(t4ComparisonRows, 77);

process.stdout.write(JSON.stringify({
  release: phase.version, phaseReportSha256: sha256(sourceReport), catalog, identity, variants,
  evidence, numericScreen, scenarioRows, scenarioGroups, cliDifferences, t4ComparisonRows,
}, null, 2) + '\n');
