import { isDeepStrictEqual } from 'node:util';
import { indexes, revision } from '../release-model.mjs';
import ir8547 from '../../catalogs/nist-ir-8547.json' with { type: 'json' };
import fips203 from '../../catalogs/fips-203.json' with { type: 'json' };
import fips204 from '../../catalogs/fips-204.json' with { type: 'json' };
import fips205 from '../../catalogs/fips-205.json' with { type: 'json' };
import ianaTls from '../../catalogs/iana-tls.json' with { type: 'json' };
import ianaJose from '../../catalogs/iana-jose.json' with { type: 'json' };
import evidencePins from '../../catalogs/evidence.json' with { type: 'json' };
import integrity from '../../catalogs/integrity.json' with { type: 'json' };
import { ratio } from './ratio.mjs';

export const standardsCatalogs = [ir8547, fips203, fips204, fips205, ianaTls, ianaJose];

const metrics = new Set(['reviewed-facts', 'hash-strength-facts', 'facts-and-conditional-decision', 'registration-and-definition']);
const statuses = new Set(['weak', 'quantum-vulnerable', 'quantum-safe', 'to-confirm']);
const factKinds = new Set(['definition', 'strength', 'absence', 'resistance', 'policy', 'limit', 'practical-attack', 'quantum-attack']);
const hashProperties = ['collision-resistance', 'preimage-resistance'];
const scopeFields = new Set(['use', 'property', 'protocol', 'stage', 'threat', 'when', 'except', 'conditions']);
const factFields = new Set(['fact', 'scope', 'kind', 'values', 'relation', 'passage', 'statementRevision', 'evidence']);
const revisionPattern = /^sha256:[a-f0-9]{64}$/;
const idPattern = /^[a-z0-9][a-z0-9-]*$/;
const nonblank = (value) => typeof value === 'string' && value.trim().length > 0;
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const nonempty = (value) => Array.isArray(value) && value.length > 0;
const id = (value) => typeof value === 'string' && idPattern.test(value);
const unique = (values) => new Set(values).size === values.length;
const https = (url) => typeof url === 'string' && URL.canParse(url) && new URL(url).protocol === 'https:';
const sourceBound = (bound, unit) => bound?.unit === unit && Object.keys(bound).length === 2 &&
  Number.isFinite(bound.eq ?? bound.lt);

function requireCatalog(condition, location, reason) {
  if (!condition) throw new Error(`Coverage catalogue ${location}: ${reason}`);
}

function validateMember(member, metric, pins, path) {
  requireCatalog(id(member.id) && id(member.entity) && nonblank(member.name) && nonblank(member.locator) &&
    (member.url === undefined || https(member.url)), path, 'invalid member identity or source locator');
  requireCatalog(nonempty(member.facts) && unique(member.facts.map(({ fact }) => fact)), path,
    'expected distinct required facts');
  const byId = new Map(member.facts.map((rule) => [rule.fact, rule]));
  for (const rule of member.facts) {
    const location = `${path}/${rule.fact}`;
    requireCatalog(Object.keys(rule).every((key) => factFields.has(key)) &&
      (rule.kind === undefined || factKinds.has(rule.kind)) && (rule.values === undefined || object(rule.values)),
    location, 'unknown fact field, kind or values');
    requireCatalog(id(rule.fact) && object(rule.scope) && Object.keys(rule.scope).every((key) => scopeFields.has(key)),
      location, 'invalid fact ID or scope');
    requireCatalog(nonempty(rule.evidence) && unique(rule.evidence), location, 'expected distinct evidence IDs');
    for (const evidence of rule.evidence) {
      requireCatalog(Object.hasOwn(pins, evidence), location, `unknown evidence pin ${evidence}`);
    }
    if (rule.relation) {
      requireCatalog(id(rule.relation.target) && typeof rule.relation.reuse === 'boolean' &&
        ['binding', 'specialization', 'replacement', 'component'].includes(rule.relation.kind), location,
      'invalid relation target, kind or reuse');
      for (const [parameter, owner] of Object.entries(rule.relation.fixed ?? {})) {
        requireCatalog(Object.hasOwn(byId.get(owner)?.values ?? {}, parameter), location,
          `unknown fixed-value owner ${owner} for ${parameter}`);
      }
    }
    requireCatalog(rule.statementRevision === undefined || revisionPattern.test(rule.statementRevision),
      location, 'invalid statement revision');
  }
  if (metric === 'registration-and-definition') {
    const identifier = member.identifier;
    requireCatalog(nonblank(identifier?.namespace) && nonblank(identifier.value) && byId.has(identifier.fact),
      path, 'registry member needs an identifier linked to a required registration fact');
  } else {
    requireCatalog(member.identifier === undefined, path, 'unexpected identifier rule');
  }
  if (metric === 'hash-strength-facts') {
    requireCatalog(nonblank(member.premise) && member.facts.length === hashProperties.length &&
      hashProperties.every((property) => member.facts.some(({ scope, values }) => scope.property === property &&
        sourceBound(values?.classical_strength, 'bits') && sourceBound(values?.nist_security_category, 'category'))),
    path, 'expected both hash strength facts and a source premise');
  }
  if (metric === 'facts-and-conditional-decision') {
    const decision = member.decision;
    requireCatalog(id(decision?.id) && statuses.has(decision.status) && nonempty(decision.criteria) &&
      decision.criteria.every(nonblank) && unique(decision.criteria) && nonempty(decision.basis) &&
      unique(decision.basis) && decision.basis.every((basis) => byId.has(basis)) &&
      object(decision.scope?.when) && Object.keys(decision.scope.when).length > 0 &&
      Object.keys(decision.scope).every((key) => scopeFields.has(key)),
    path, 'expected a conditional decision with its required fact basis');
  } else {
    requireCatalog(member.decision === undefined, path, 'unexpected decision rule');
  }
}

function validateCatalogs(catalogs, pins, lock) {
  requireCatalog(object(pins) && Object.entries(pins).every(([key, digest]) => id(key) && revisionPattern.test(digest)),
    'evidence.json', 'invalid evidence pins');
  requireCatalog(nonempty(catalogs) && unique(catalogs.map(({ id }) => id)),
    'integrity.json', 'expected distinct catalogues');
  for (const catalog of catalogs) {
    const { id: catalogId, source, groups } = catalog;
    requireCatalog(id(catalogId) && catalog.catalogVersion === 1 && nonblank(source?.name) && https(source.url) &&
      nonblank(source.version) && nonblank(catalog.scope) && nonblank(catalog.denominatorRule),
    catalogId, 'invalid format version, source or scope');
    requireCatalog(nonempty(groups) && unique(groups.map(({ id }) => id)), catalogId,
      'expected distinct groups with a nonempty denominator');
    const members = groups.flatMap((group) => group.members ?? []);
    requireCatalog(unique(members.map(({ id }) => id)), catalogId, 'duplicate member ID');
    for (const group of groups) {
      const path = `${catalogId}/${group.id}`;
      requireCatalog(id(group.id) && nonblank(group.name) && nonblank(group.locator) && nonblank(group.notes) &&
        (group.url === undefined || https(group.url)), path, 'invalid group identity or scope');
      requireCatalog(metrics.has(group.metric), path, `unknown metric ${group.metric}`);
      requireCatalog(nonempty(group.members), path, 'empty denominator');
      for (const member of group.members) validateMember(member, group.metric, pins, `${path}/${member.id}`);
    }
    requireCatalog(lock.catalogs[catalogId] === revision(catalog), catalogId,
      'definition differs from the reviewed integrity pin; inspect member identity, scope and mappings');
  }
  requireCatalog(Object.keys(lock.catalogs).length === catalogs.length, 'integrity.json', 'catalogue omitted');
  requireCatalog(lock.evidence === revision(pins), 'evidence.json', 'evidence pins differ from the reviewed integrity pin');
}

export function evidenceRevision({
  publisher, url, document_id, document_version, locator, source_published_at, source_updated_at, specification_status,
}) {
  return revision({ publisher, url, document_id, document_version, locator, source_published_at, source_updated_at, specification_status });
}

function checkFact(owner, rule, maps) {
  const fact = owner?.facts.find(({ id }) => id === rule.fact);
  if (!fact) {
    if (maps.facts.has(rule.fact)) return 'wrong-entity';
    return owner ? 'missing-fact' : 'missing-entity';
  }
  const { entity, ...scope } = fact.scope;
  if (entity !== owner.id) return 'wrong-entity';
  if (!isDeepStrictEqual(scope, rule.scope)) return 'wrong-scope';
  if (fact.kind !== rule.kind || !isDeepStrictEqual(fact.values, rule.values) || fact.passage !== rule.passage) {
    return 'wrong-fact';
  }
  if (rule.statementRevision && revision(fact.statement ?? null) !== rule.statementRevision) return 'changed-statement';
  if (!isDeepStrictEqual(fact.relation, rule.relation)) return 'wrong-relation';
  if (rule.relation && !maps.entities.has(rule.relation.target)) return 'missing-relation-target';
  const evidence = rule.evidence.find((id) => !fact.evidence.includes(id) || !maps.matchingEvidence.has(id));
  if (evidence) return 'wrong-evidence';
}

function checkDecision(owner, rule, maps) {
  const decision = maps.decisions.get(rule.id);
  if (!decision) return 'missing-decision';
  const { entity, ...scope } = decision.scope;
  if (entity !== owner?.id ||
    !isDeepStrictEqual({ scope, status: decision.status, criteria: decision.criteria, basis: decision.basis },
      { scope: rule.scope, status: rule.status, criteria: rule.criteria, basis: rule.basis })) return 'wrong-decision';
}

function evaluateMember(member, metric, maps) {
  const { id, name, locator, entity, url, premise, facts, identifier, decision } = member;
  const owner = maps.entities.get(entity);
  const unmet = [];
  for (const rule of facts) {
    const reason = checkFact(owner, rule, maps);
    if (reason) unmet.push({ fact: rule.fact, reason, ...(reason === 'wrong-evidence' && { expectedEvidence: rule.evidence }) });
  }
  if (identifier) {
    const { namespace, value, fact } = identifier;
    if (!owner?.identifiers.some((row) => row.namespace === namespace && row.value === value && row.facts.includes(fact))) {
      unmet.push({ identifier: { namespace, value }, reason: 'missing-registration-link' });
    }
  }
  if (decision) {
    const reason = checkDecision(owner, decision, maps);
    if (reason) unmet.push({ decision: decision.id, reason });
  }
  const required = facts.length + Number(Boolean(identifier)) + Number(Boolean(decision));
  const status = unmet.length === 0 ? 'covered' : unmet.length === required ? 'missing' : 'partial';
  const sourceStrengths = metric === 'hash-strength-facts' ? Object.fromEntries(hashProperties.map((property) =>
    [property, facts.find(({ scope }) => scope.property === property).values])) : undefined;
  // Reviewed open questions are reported beside an unmet row. They never satisfy a requirement.
  const unresolved = metric === 'hash-strength-facts' && unmet.length ? [...maps.decisions.values()]
    .filter(({ scope, status: verdict }) => scope.entity === entity && verdict === 'to-confirm' &&
      hashProperties.includes(scope.property))
    .map(({ id: decisionId }) => decisionId).toSorted() : [];
  return { id, name, entity, locator, ...(url && { url }), ...(identifier && { identifier: identifier.value }),
    ...(sourceStrengths && { sourceStrengths, premise }), status, ...(unmet.length && { unmet }),
    ...(unresolved.length && { unresolved }) };
}

function summarize(members) {
  const counts = { covered: 0, partial: 0, missing: 0 };
  for (const { status } of members) counts[status]++;
  return { denominator: members.length, counts, coverage: ratio(counts.covered, members.length) };
}

export function standardsCoverage(snapshot, {
  catalogs = standardsCatalogs, pins = evidencePins, lock = integrity,
} = {}) {
  validateCatalogs(catalogs, pins, lock);
  const maps = indexes(snapshot);
  maps.matchingEvidence = new Set(Object.entries(pins).filter(([id, digest]) => {
    const record = maps.evidence.get(id);
    return record && evidenceRevision(record) === digest;
  }).map(([id]) => id));
  maps.decisions = new Map(snapshot.decisions.map((decision) => [decision.id, decision]));
  return Object.fromEntries(catalogs.map(({ id, catalogVersion, source, scope, denominatorRule, groups }) => {
    const report = groups.map(({ members, ...group }) => {
      const results = members.map((member) => evaluateMember(member, group.metric, maps));
      return { ...group, ...summarize(results), members: results };
    });
    return [id, { catalogVersion, source, scope, denominatorRule,
      ...summarize(report.flatMap(({ members }) => members)), groups: report }];
  }));
}
