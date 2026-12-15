import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, readdirSync, statSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { checkQueryScenarios, currentScenarioExpectation } from '../../scripts/check-query-scenarios.mjs';
import { withTemporaryDirectory } from '../../scripts/cli-files.mjs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { deriveViews } from '../../scripts/release-model.mjs';
import { catalogueStats, computeStats } from '../../scripts/stats/compute.mjs';
import { databaseStats } from '../../scripts/stats/database.mjs';
import { syncStats } from '../../scripts/stats/index.mjs';
import { entity, scope, source } from '../data-validation/fixtures.mjs';
import catalog from './fixtures/cyclonedx.json' with { type: 'json' };
import identities from './fixtures/identities.json' with { type: 'json' };
import variants from './fixtures/variants.json' with { type: 'json' };
import { scenarios } from './fixtures/scenarios.mjs';
import { cases } from './fixtures/reader-cases.mjs';

const snapshot = JSON.parse(execFileSync(process.execPath, ['scripts/export-public.mjs'], { maxBuffer: 8 * 1024 * 1024 }));
const stats = computeStats(snapshot);
const sum = (values) => values.reduce((total, value) => total + value, 0);

test('statistics reconcile with all public record layers and exclude projections from assessment counts', () => {
  const { database } = stats;
  assert.deepEqual(stats.snapshot, { schemaVersion: snapshot.schema_version, dataRevision: snapshot.release.data_revision,
    methodologyRevision: snapshot.release.methodology_revision, criteriaRevision: snapshot.release.criteria_revision });
  assert.equal(database.entities.total, new Set(snapshot.entities.map(({ id }) => id)).size);
  assert.equal(database.evidenceRecords, new Set(snapshot.evidence.map(({ id }) => id)).size);
  assert.equal(database.facts, new Set(snapshot.entities.flatMap(({ facts }) => facts.map(({ id }) => id))).size);
  assert.equal(database.directAssessments.total, new Set(snapshot.decisions.map(({ id }) => id)).size);
  assert.equal(database.projections, new Set(snapshot.projections.map(({ id }) => id)).size);
  assert.equal(database.criteria, snapshot.criteria.length);
  assert.equal(database.bindings, snapshot.bindings.length);
  assert.equal(sum(Object.values(database.entities.byKind)), database.entities.total);
  assert.equal(sum(Object.values(database.directAssessments.byStatus)), database.directAssessments.total);
  for (const [kind, count] of Object.entries(database.entities.byKind)) {
    assert.equal(count, snapshot.entities.filter((row) => row.kind === kind).length);
  }
  for (const [status, count] of Object.entries(database.directAssessments.byStatus)) {
    assert.equal(count, snapshot.decisions.filter((row) => row.status === status).length);
  }
  const decisions = new Set(snapshot.decisions.map(({ id }) => id));
  assert.ok(snapshot.projections.every(({ id, decision }) => !decisions.has(id) && decisions.has(decision)));
});

test('synthetic records and a reusable binding add and remove separate counts', () => {
  const edge = { id: 'fixture-link', scope: { ...scope, entity: 'fixture-config' }, evidence: [source.id],
    relation: { kind: 'binding', target: entity.id, role: 'configuration', reuse: true } };
  const config = { id: edge.scope.entity, kind: 'configuration', facts: [edge], decisions: [] };
  const count = (entities, evidence) => {
    const authored = { entities, evidence, criteria: snapshot.criteria };
    return databaseStats({ ...authored, ...deriveViews(authored) });
  };
  const base = count([entity], [source]);
  const expanded = count([entity, config], [source]);
  assert.equal(expanded.entities.total, base.entities.total + 1);
  assert.equal(expanded.entities.byKind.configuration, base.entities.byKind.configuration + 1);
  assert.equal(expanded.facts, base.facts + 1);
  assert.equal(expanded.projections, base.projections + 1);
  assert.equal(expanded.bindings, base.bindings + 1);
  assert.deepEqual(expanded.directAssessments, base.directAssessments);
  const removed = count([], []);
  assert.equal(removed.entities.total, 0);
  assert.equal(removed.facts, 0);
  assert.equal(removed.evidenceRecords, 0);
  assert.equal(removed.directAssessments.total, 0);
  assert.equal(removed.projections, 0);
  assert.throws(() => databaseStats({ ...snapshot, entities: [{ kind: 'prototype' }] }), /Unknown kind: prototype/);
  assert.throws(() => databaseStats({ ...snapshot, decisions: [{ status: 'constructor' }] }), /Unknown status: constructor/);
});

test('CycloneDX classifications and gaps agree with the actual mapped public records', () => {
  const actual = stats.coverage.cyclonedx;
  const decisions = [...snapshot.decisions, ...snapshot.projections];
  const groups = Map.groupBy(catalog.families, ({ entities, scope = {} }) => {
    if (!entities.length) return 'missing';
    const applicable = decisions.filter((decision) => entities.includes(decision.scope.entity) &&
      Object.keys(scope).every((key) => scope[key] === decision.scope[key]));
    if (applicable.some(({ status }) => status !== 'to-confirm')) return 'explicit';
    return applicable.length ? 'pending' : 'facts';
  });
  for (const [coverage, count] of Object.entries(actual.counts)) assert.equal(count, (groups.get(coverage) ?? []).length);
  assert.equal(actual.denominator, catalog.families.length);
  assert.equal(sum(Object.values(actual.counts)), actual.denominator);
  assert.deepEqual(actual.missingFamilies, groups.get('missing').map(({ number, name }) => ({ number, name })));
  for (const key of ['pending', 'facts']) {
    assert.deepEqual(actual.unresolvedFamilies.filter(({ coverage }) => coverage === key).map(({ name }) => name),
      (groups.get(key) ?? []).map(({ name }) => name));
  }
  for (const [ratio, numerator] of [[actual.cataloguePresence, actual.recorded], [actual.definiteAssessmentCoverage, actual.counts.explicit]]) {
    assert.equal(ratio.numerator, numerator);
    assert.equal(ratio.denominator, catalog.families.length);
    assert.equal(ratio.fraction, numerator / catalog.families.length);
    assert.equal(ratio.percentage, Number((100 * ratio.fraction).toFixed(1)));
  }
});

test('statistics reject missing mapped data and the catalogue reports an invalid empty denominator', () => {
  const documents = publicAuthorRecords(snapshot).filter(({ record }) => record.id !== 'j-pake');
  const altered = publicDataset(assembleDataset(documents));
  assert.throws(() => computeStats(altered), /cyclonedx\/CDX-16\/entities/);
  const empty = checkQueryScenarios(snapshot, { catalogFamilies: [] });
  assert.ok(empty.differences.some(({ set, field }) => set === 'cyclonedx' && field === 'count'));
  const coverage = catalogueStats(empty.cyclonedx);
  const undefinedRatio = { numerator: 0, denominator: 0, fraction: null, percentage: null };
  assert.deepEqual(coverage.cataloguePresence, undefinedRatio);
  assert.deepEqual(coverage.definiteAssessmentCoverage, undefinedRatio);
});

test('a mapped family with facts and no decision counts toward presence only', () => {
  const families = catalog.families.map((family) => family.name === 'Skipjack' ? { ...family, entities: ['hqc'] } : family);
  const coverage = catalogueStats(checkQueryScenarios(snapshot, { catalogFamilies: families }).cyclonedx);
  const current = stats.coverage.cyclonedx;
  assert.equal(coverage.cataloguePresence.numerator, current.cataloguePresence.numerator + 1);
  assert.deepEqual(coverage.definiteAssessmentCoverage, current.definiteAssessmentCoverage);
  assert.ok(coverage.unresolvedFamilies.some(({ name, coverage }) => name === 'Skipjack' && coverage === 'facts'));
});

test('sample sizes come from the exercised fixtures and track the CLI baseline', () => {
  const { queryScenarios: query, readerComparison } = stats.validation;
  assert.equal(query.expectation, currentScenarioExpectation);
  assert.equal(query.baselineMatches, true);
  assert.equal(query.identityLookups.cases, identities.length);
  assert.equal(query.standardParameterSets.cases, variants.flatMap(({ variants }) => variants).length);
  assert.equal(query.consumerScenarios.cases, scenarios.length);
  assert.equal(readerComparison.cases, cases.length);
  for (const { denominator, baselineMatches, targetMatches, controlsMatched, knownGaps } of Object.values(query.consumerScenarios.groups)) {
    assert.equal(baselineMatches, denominator);
    assert.equal(targetMatches + controlsMatched + knownGaps, baselineMatches);
  }
  assert.equal(query.consumerScenarios.knownGapIds.length,
    sum(Object.values(query.consumerScenarios.groups).map(({ knownGaps }) => knownGaps)));
});

function withStatsDocs(run) {
  return withTemporaryDirectory(join(tmpdir(), 'pqc stats data ✓-'), (root) => {
    for (const path of ['README.md', 'docs/COVERAGE.md', 'docs/DATA_CONTRACT.md', 'tests/query-contract/README.md']) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), readFileSync(path));
    }
    return run(root);
  });
}

function state(root) {
  return readdirSync(root, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile())
    .map(({ parentPath, name }) => join(parentPath, name)).sort()
    .map((path) => [path, statSync(path, { bigint: true }).mtimeNs, readFileSync(path)]);
}

test('generation is idempotent and checks preserve bytes and modification times on success and failure', () => withStatsDocs((root) => {
  const files = syncStats(root, { snapshot, write: true });
  const statsPath = join(root, 'stats.json');
  const bytes = readFileSync(statsPath);
  assert.equal(bytes[0], 123);
  assert.equal(bytes.at(-1), 10);
  assert.ok(!bytes.includes(13));
  assert.deepEqual(JSON.parse(bytes), stats);
  for (const path of files.keys()) utimesSync(join(root, path), 0, 0);
  const generated = state(root);
  syncStats(root, { snapshot, write: true });
  assert.deepEqual(state(root), generated);
  syncStats(root, { snapshot });
  assert.deepEqual(state(root), generated);

  writeFileSync(statsPath, '\uFEFF{broken');
  unlinkSync(join(root, 'docs/assets/entities.svg'));
  const drifted = state(root);
  assert.throws(() => syncStats(root, { snapshot }), /stats.json: stale[\s\S]*entities.svg: missing[\s\S]*npm run stats/);
  assert.deepEqual(state(root), drifted);
  syncStats(root, { snapshot, write: true });
  assert.deepEqual(readFileSync(statsPath), bytes);
  unlinkSync(statsPath);
  const missing = state(root);
  assert.throws(() => syncStats(root, { snapshot }), /stats.json: missing/);
  assert.deepEqual(state(root), missing);
}));

test('Markdown updates preserve adjacent prose and reject malformed markers before writing any output', () => withStatsDocs((root) => {
  const path = join(root, 'docs/COVERAGE.md');
  const start = '<!-- stats:cyclonedx -->';
  const end = '<!-- /stats:cyclonedx -->';
  const before = 'Before · manual text  \n\n';
  const after = '\n\nAfter · manual text  ';
  const originalCoverage = readFileSync(path, 'utf8');
  const externalBlocks = originalCoverage.slice(originalCoverage.indexOf('<!-- stats:ir8547 -->'));
  writeFileSync(path, `${before}${start}\nStale coverage\n${end}${after}\n\n${externalBlocks}`);
  syncStats(root, { snapshot, write: true });
  const rendered = readFileSync(path, 'utf8');
  assert.ok(rendered.startsWith(before + start + '\n'));
  assert.ok(rendered.includes('\n' + end + after));
  const { cataloguePresence, definiteAssessmentCoverage } = stats.coverage.cyclonedx;
  for (const [ratio, title] of [[cataloguePresence, 'Catalogue presence'], [definiteAssessmentCoverage, 'Definite assessment coverage']]) {
    assert.ok(rendered.includes(`${title} is ${ratio.numerator}/${ratio.denominator} (${ratio.percentage.toFixed(1)}%)`));
  }

  writeFileSync(join(root, 'stats.json'), 'Unchanged while Markdown is malformed');
  const invalid = [start, `${end}\n${start}`, `${start}\n${end}\n${start}\n${end}`,
    `${start}\n<!-- stats:nested -->\n<!-- /stats:nested -->\n${end}`, `Inline ${start}\n${end}`,
    `${start.replace(' -->', '-->')}\n${end}`, 'No markers', Buffer.from([0xff])];
  for (const contents of invalid) {
    writeFileSync(path, contents);
    const original = state(root);
    assert.throws(() => syncStats(root, { snapshot, write: true }), /docs\/COVERAGE\.md:[\s\S]*npm run stats/);
    assert.deepEqual(state(root), original);
  }
  unlinkSync(path);
  const missing = state(root);
  assert.throws(() => syncStats(root, { snapshot }), /docs\/COVERAGE\.md: cannot read Markdown \(ENOENT\)/);
  assert.deepEqual(state(root), missing);
}));
