import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { buildDataset } from './export-data.mjs';
import { assertPublicSnapshot, publicDataset } from './export-public.mjs';
import { criterionScope, indexes } from './release-model.mjs';
import { compareBound, coveredBy, covers, intersectScopes, overlaps } from './scope.mjs';

const screens = {
  'R16-A': ['quantum-vulnerable', 'quantum-safe'],
  'M-QV-002': ['quantum-safe'],
};
const outcomes = ['conflict', 'review-needed', 'compared', 'information-insufficient', 'no-overlapping-bound'];

function sources(fact, evidence) {
  return fact.evidence.map((source) => {
    const { document_id, document_version, locator, url } = evidence.get(source);
    return { source, document_id, document_version, locator, url,
      ...(fact.passage && { passage: fact.passage }) };
  });
}

function assessFact(fact, rule, decision, origin, evidence) {
  const { quantity, predicate } = rule.test;
  const value = fact.values?.[quantity];
  const basis = origin.basis.includes(fact.id) ? 'decision' :
    decision.binding_basis?.includes(fact.id) ? 'binding' : 'other';
  if (value === undefined && !fact.manual_review?.includes(quantity)) return undefined;

  const factScope = criterionScope(fact, rule);
  const aligned = factScope && { ...factScope, entity: decision.scope.entity };
  const overlap = aligned && intersectScopes(aligned, decision.scope);
  const detail = { fact: fact.id, owner: fact.scope.entity, basis, quantity, predicate,
    ...(value !== undefined && { value }), fact_scope: factScope ?? fact.scope, sources: sources(fact, evidence) };
  if (!overlap || !overlaps(overlap, overlap)) return { ...detail, outcome: 'unrelated-scope' };

  if (value === undefined) return { ...detail, overlap, outcome: 'information-insufficient', reason: 'missing-bound' };
  const comparison = compareBound(value, predicate);
  if (comparison === 'indeterminate') {
    return { ...detail, overlap, outcome: 'information-insufficient',
      reason: value.unit === predicate.unit ? 'crosses-threshold' : 'wrong-unit' };
  }
  if (comparison === 'excluded') return { ...detail, overlap, outcome: 'excluded' };
  const sharedPremise = covers({ conditions: factScope.conditions ?? [] }, decision.scope);
  if (basis === 'other' || !sharedPremise) {
    return { ...detail, overlap, outcome: 'review-needed',
      reason: basis === 'other' ? 'outside-judgment-basis' : 'additional-qualitative-premise' };
  }
  return { ...detail, overlap, outcome: 'conflict' };
}

function assessCase(decision, origin, path, rule, maps) {
  const owners = [...new Set([decision.scope.entity, origin.scope.entity])];
  const facts = owners.flatMap((owner) => maps.entities.get(owner).facts.flatMap((fact) =>
    assessFact(fact, rule, decision, origin, maps.evidence) ?? []));
  const excluded = facts.filter((fact) => fact.outcome === 'excluded').map(({ overlap }) => overlap);
  const outcome = facts.some((fact) => fact.outcome === 'conflict') ? 'conflict' :
    facts.some((fact) => fact.outcome === 'review-needed') ? 'review-needed' :
    facts.some((fact) => fact.outcome === 'information-insufficient' && fact.basis !== 'other') ? 'information-insufficient' :
    coveredBy(excluded, decision.scope) ? 'compared' :
    facts.some((fact) => fact.overlap) ? 'information-insufficient' : 'no-overlapping-bound';
  return { decision: decision.id, source_decision: origin.id, criterion: rule.id, status: decision.status,
    applied_criteria: decision.criteria, scope: decision.scope, outcome, facts,
    ...(path && { path: { ...path, sources: path.binding_facts.map((id) => ({
      fact: id, sources: sources(maps.facts.get(id), maps.evidence),
    })) } }) };
}

function summarize(rows, rules) {
  return Object.fromEntries(rules.map((rule) => {
    const cases = rows.filter((row) => row.criterion === rule.id);
    const facts = cases.flatMap((row) => row.facts.filter((fact) => fact.overlap));
    return [rule.id, { cases: cases.length,
      outcomes: Object.fromEntries(outcomes.map((outcome) => [outcome, cases.filter((row) => row.outcome === outcome).length])),
      overlapping_facts: facts.length, decision_basis_facts: facts.filter((fact) => fact.basis === 'decision').length }];
  }));
}

export function diagnoseCriteria(snapshot) {
  const maps = indexes(snapshot);
  const rules = Object.keys(screens).map((id) => maps.criteria.get(id)).filter((rule) => rule?.test.quantity);
  const direct = new Map(snapshot.decisions.map((decision) => [decision.id, decision]));
  const paths = new Map(snapshot.bindings.map((path) => [path.id, path]));
  const screen = (decision, origin, path) => rules.filter((rule) => screens[rule.id].includes(decision.status))
    .map((rule) => assessCase(decision, origin, path, rule, maps));
  const cases = {
    direct: snapshot.decisions.flatMap((decision) => screen(decision, decision)),
    projection: snapshot.projections.flatMap((decision) => {
      const path = paths.get(decision.path);
      const origin = direct.get(decision.decision);
      if (!path?.reuse || path.target !== origin?.scope.entity) throw new Error(`Invalid projection path for ${decision.id}`);
      return screen(decision, origin, path);
    }),
  };
  return {
    schema_version: snapshot.schema_version, release: snapshot.release,
    summary: { published: { direct: snapshot.decisions.length, projection: snapshot.projections.length },
      direct: summarize(cases.direct, rules), projection: summarize(cases.projection, rules) },
    rules: rules.map(({ id, outcome, test }) => ({ id, outcome, test })),
    review: [
      'Review the higher-priority rule, effective overlap and cited passages before retaining or changing a judgment.',
      'Other overlapping facts and additional qualitative premises require manual review.',
      'This screen covers quantitative R16-A and M-QV-002 only. It leaves qualitative evidence and provenance judgments to reviewers.',
    ],
    cases,
  };
}

function run() {
  const { values: { snapshot: file } } = parseArgs({ options: { snapshot: { type: 'string' } } });
  const snapshot = file ? JSON.parse(readFileSync(file, 'utf8')) : publicDataset(buildDataset());
  assertPublicSnapshot(snapshot);
  const report = diagnoseCriteria(snapshot);
  const cases = [...report.cases.direct, ...report.cases.projection];
  const count = (outcome) => cases.filter((row) => row.outcome === outcome).length;
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  console.error(`Criterion diagnostic: ${snapshot.decisions.length} direct decisions, ${snapshot.projections.length} projections. ` +
    `${count('conflict')} conflicts and ${count('review-needed')} other findings for manual review. ` +
    `${count('information-insufficient') + count('no-overlapping-bound')} cases lack a complete comparison.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { run(); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
