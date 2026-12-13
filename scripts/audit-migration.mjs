import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { parseYaml } from './validate-data.mjs';
import { assertPublicSnapshot, publicEvidence } from './export-public.mjs';
import { indexes, canonical } from './release-model.mjs';
import { coveredBy, covers, intersectScopes, overlaps } from './scope.mjs';

const migration = JSON.parse(readFileSync(new URL('../docs/reviews/migration-0.5.0.json', import.meta.url)));
const same = (a, b) => isDeepStrictEqual(canonical(a), canonical(b));

// Read only the reviewed YAML blobs, directly from the nominated Git revision.
export function legacyRecords() {
  const git = (...args) => execFileSync('git', args, { cwd: new URL('..', import.meta.url), encoding: 'utf8' });
  const paths = git('ls-tree', '-r', '--name-only', migration.baseline, 'data/reviewed')
    .split('\n').filter((file) => file.endsWith('.yaml'));
  const records = paths.map((file) => parseYaml(git('show', `${migration.baseline}:${file}`), file));
  return { entities: records.filter((r) => r.record_type === 'entity'), evidence: records.filter((r) => r.record_type === 'evidence') };
}

const aliases = { modulus_length: 'observed_modulus_length', field_modulus_length: 'L', subgroup_order_length: 'N' };
const oldParameter = (key) => aliases[key] ?? key;
const value = ({ value, unit }) => typeof value === 'number' ? { eq: value, unit: unit ?? 'count' } : value;
const bounds = (op, n) => ({ [op]: n, unit: 'bits' });

function typedScope({ conditions, ...other }) {
  const { except, ...base } = other;
  // A legacy natural-language qualifier is reviewed separately. An exclusion
  // containing only prose cannot be treated as a typed exclusion of everything.
  const typed = (except ?? []).map(typedScope).filter((cut) => Object.keys(cut).length);
  return { ...base, ...(typed.length ? { except: typed } : {}) };
}

function normalizeLegacyScope(entity, claim, currentEntity) {
  const legacy = claim.scope;
  const id = claim.claim_id;
  const when = Object.fromEntries(Object.entries(legacy.parameters ?? {})
    .filter(([key]) => !['nist_security_category', 'classical_security_strength'].includes(key))
    .map(([key, parameter]) => [oldParameter(key), value(parameter)]));
  if (typeof when.hash_variant === 'string' && when.hash_variant.includes(' or ')) when.hash_variant = when.hash_variant.split(' or ');
  const rbg = legacy.conditions?.map((condition) => condition.match(/random bit generator with at least (\d+) bits/)).find(Boolean);
  if (rbg) when.rbg_strength = bounds('ge', Number(rbg[1]));
  if (legacy.conditions?.some((condition) => condition.startsWith('At most 2^64 messages'))) {
    when.log2_messages_per_key = { le: 64, unit: 'log2-count' };
  }
  if (/^ml-kem.*-qs$/.test(id)) {
    const minimum = entity.claims.find((claim) => claim.claim_id.endsWith('-rbg')).statement.match(/at least (\d+) bits/);
    when.rbg_strength = bounds('ge', Number(minimum[1]));
  }
  const shortModulus = /^rsa-short-(?:ke|sig)-/.test(id);
  if (shortModulus) when.observed_modulus_length = bounds('lt', 2048);
  if (id === 'rsa-signature-qv' || id === 'rsa-ke-qv') when.observed_modulus_length = bounds('ge', 2048);
  if (id === 'ml-dsa-44-qs') when.rbg_strength = bounds('ge', 128);
  if (id === 'dsa-fips186-2-r16-a') when.L = { ge: 512, le: 1024, unit: 'bits' };

  let alternatives = [{ ...(Object.keys(when).length && { when }) }];
  if (/^(?:dsa-short-sig-r16-a|ffc-dh-short-(?:r16-a|qv))$/.test(id)) {
    alternatives = [{ when: { L: bounds('lt', 2048) } }, { when: { N: bounds('lt', 224) },
      except: [{ when: { L: bounds('lt', 2048) } }] }];
  }
  const threat = legacy.attack_model && (/Shor/i.test(legacy.attack_model) ? 'CRQC running Shor’s algorithm' : legacy.attack_model);
  return legacy.usages.flatMap((use) => legacy.security_properties.flatMap((property) => alternatives.map((branch) => ({
    entity: currentEntity, use, property, ...branch,
    ...(legacy.lifecycle_stages?.length && { stage: legacy.lifecycle_stages.length === 1 ? legacy.lifecycle_stages[0] : legacy.lifecycle_stages }),
    ...(threat && { threat }),
    ...(legacy.conditions?.length && { conditions: legacy.conditions }),
  }))));
}

function required(condition, reason) {
  if (!condition) throw new Error(reason);
}

// Terms in `conditions` are opaque premises. A nested term's enclosing
// selector is part of its identity because an exclusion can change coverage.
function qualifiers(scope) {
  const conditions = (scope.conditions ?? []).toSorted();
  const nested = (scope.except ?? []).filter((cut) => hasQualifiers(cut));
  return { conditions, ...(nested.length && { except: nested }) };
}

function hasQualifiers(scope) {
  return Boolean(scope.conditions?.length || scope.except?.some(hasQualifiers));
}

function reconcileBranch(id, claim, row, oldScope, candidates, errors) {
  const intersections = [];
  const review = [];
  let pending = false;
  for (const current of candidates.filter((entry) => overlaps(typedScope(oldScope), typedScope(entry.scope)))) {
    let target = current.scope;
    const before = qualifiers(oldScope), after = qualifiers(target);
    if (!same(before, after)) {
      const approval = row.qualitative?.[current.id];
      const exact = approval?.reason?.trim() && same(before, approval.before) && same(after, approval.after);
      // Only named, reviewed restatements may change how prose is compared.
      // A real scope change must use the original terms and a coverage partition.
      const equivalent = exact && approval.disposition === 'equivalent' && !before.except && !after.except;
      if (equivalent) {
        const { conditions, ...structured } = target;
        target = { ...structured, ...(before.conditions.length && { conditions: before.conditions }) };
      } else if (!exact || approval.disposition !== 'scope-change') {
        pending = true;
        errors.push({ id, case: current.id, reason: 'unreviewed qualitative scope change',
          added: after.conditions.filter((condition) => !before.conditions.includes(condition)),
          removed: before.conditions.filter((condition) => !after.conditions.includes(condition)), before, after });
      }
      review.push({ case: current.id, before, after,
        disposition: equivalent ? 'equivalent' : exact && approval.disposition === 'scope-change' ? 'scope-change' : 'individual-review',
        ...(exact && { reason: approval.reason }) });
    }
    const scope = intersectScopes(oldScope, target);
    if (!scope || !overlaps(scope, scope)) continue;
    const sameVerdict = current.status === claim.risk_level && current.criteria.includes(claim.rule_id);
    intersections.push({ action: sameVerdict ? 'retained' : 'replaced', case: current.id, scope });
  }
  const withdrawals = (row.withdrawals ?? []).flatMap((item) => {
    if (!item.scope) return [];
    const scope = intersectScopes(oldScope, item.scope);
    return scope && overlaps(scope, scope) ? [{ action: 'withdrawn', scope, reason: item.reason }] : [];
  });
  const all = [...intersections, ...withdrawals];
  const disjoint = all.every((part, i) => all.slice(i + 1).every((other) => !overlaps(part.scope, other.scope)));
  const complete = !pending && disjoint && coveredBy(all.map((part) => part.scope), oldScope);
  if (!complete) errors.push({ id, old: oldScope, reason: disjoint ? 'uncovered or unreviewed legacy range' : 'overlapping legacy dispositions',
    candidates: candidates.map((entry) => ({ id: entry.id, scope: entry.scope })) });
  return { old_scope: oldScope, complete, intersections, ...(withdrawals.length && { withdrawals }),
    ...(review.length && { qualitative_review: review }) };
}

function reconcilePredicate(ruleId, original, relevant, siblings, correction, errors) {
  const withScopes = (rows) => rows.filter((row) => row.scope.when).map((row) => ({
    id: row.id, scope: { entity: original.entity, when: row.scope.when, ...(row.scope.except && { except: row.scope.except }) },
  }));
  const directlyMapped = withScopes(relevant);
  const siblingScopes = withScopes(siblings).filter(({ scope }) => overlaps(scope, original));
  const scopes = [...directlyMapped, ...siblingScopes];
  const current = [...relevant, ...siblingScopes].map(({ id }) => id);
  if (!correction) {
    // Preserve the directly mapped predicate check. Coverage of the old range
    // is a separate test over the union, with all exclusions in force.
    required(directlyMapped.some(({ scope }) => covers(original, { entity: scope.entity, when: scope.when })),
      `missing typed predicate from ${ruleId}`);
    if (!coveredBy(scopes.map(({ scope }) => scope), original)) {
      errors.push({ id: ruleId, old: original, reason: 'uncovered legacy predicate range requires an explicit correction', candidates: scopes });
    }
    return { old: ruleId, scope: original, current };
  }
  const { retained, withdrawn, reason } = correction;
  required(reason?.trim() && retained?.id && retained.scope && withdrawn &&
    directlyMapped.some(({ id, scope }) => id === retained.id && same(scope, retained.scope)) &&
    overlaps(retained.scope, retained.scope) && overlaps(withdrawn, withdrawn) &&
    covers(original, retained.scope) && covers(original, withdrawn) &&
    !overlaps(retained.scope, withdrawn) && coveredBy([retained.scope, withdrawn], original) &&
    !scopes.some(({ scope }) => overlaps(scope, withdrawn)), `invalid predicate partition for ${ruleId}`);
  return { old: ruleId, scope: original, current, retained, withdrawn, reason };
}

export function auditMigration(snapshot, legacy = legacyRecords(), ledger = migration) {
  assertPublicSnapshot(snapshot);
  const maps = indexes(snapshot);
  const targetId = (id) => ledger.moved_entities[id] ?? id;
  const cases = [...snapshot.decisions, ...snapshot.projections];
  const oldFacts = [], oldDecisions = [], entities = [], links = [], parameters = [], predicates = [], stances = [], assumptions = [], limitations = [];
  const errors = [];
  for (const source of legacy.evidence) {
    const current = maps.evidence.get(source.id);
    const expected = publicEvidence(source);
    const corrections = ledger.evidence_corrections?.[source.id] ?? {};
    for (const [field, change] of Object.entries(corrections)) {
      required(same(expected[field], change.before) && change.reason, `invalid evidence correction at ${source.id}/${field}`);
      expected[field] = change.after;
    }
    required(current && same(current, expected),
      `evidence removed or changed at ${source.id}`);
  }
  for (const previous of legacy.entities) {
    const entity = maps.entities.get(targetId(previous.id));
    required(entity, `missing migrated entity ${previous.id}`);
    entities.push({ old: previous.id, current: entity.id, action: entity.id === previous.id ? 'retained' : 'consolidated' });
    for (const identifier of previous.identifiers) {
      const current = entity.identifiers.find((item) => item.namespace === identifier.namespace && item.value === identifier.value);
      required(current && same(current.facts, identifier.claim_ids), `missing identifier ${identifier.namespace}/${identifier.value}`);
    }
    for (const relation of [
      ...(previous.targets ?? []),
      ...(previous.scheme_ref ? [{ entity_ref: previous.scheme_ref }] : []),
      ...(previous.underlying_primitives ?? []),
      ...(previous.migration_candidates ?? []).map((row) => ({ ...row, entity_ref: row.target_ref })),
    ]) {
      const newTarget = previous.id === 'rsa-2048-signature' ? 'rsa-signatures' : targetId(relation.entity_ref);
      const paths = snapshot.bindings.filter((path) => path.scope.entity === entity.id && path.target === newTarget);
      required(paths.length, `missing reviewed relationship ${previous.id} → ${relation.entity_ref}`);
      links.push({ from: previous.id, to: relation.entity_ref, paths: paths.map((row) => row.id) });
    }
    for (const [key, old] of Object.entries(previous.parameters ?? {})) {
      const name = key === 'minimum_rsa_modulus_length' ? 'required_modulus_length' : oldParameter(key);
      const expected = key === 'minimum_rsa_modulus_length' ? bounds('ge', old.value) : value(old);
      const owners = snapshot.parameters.filter((item) => item.scope.entity === entity.id && item.name === name && same(item.value, expected));
      required(owners.length, `lost fixed parameter ${previous.id}/${key}`);
      parameters.push({ entity: previous.id, parameter: key, value: expected, facts: owners.map((item) => item.fact) });
    }
    for (const rule of previous.parameter_rules ?? []) {
      const original = { entity: entity.id, when: Object.fromEntries(rule.all_of.map(({ parameter, operator, value, unit }) =>
        [oldParameter(parameter), { [operator]: value, unit }])) };
      const sourceIds = new Set(rule.claim_ids.flatMap((id) => [id, ...((ledger.decisions[id]?.targets) ?? [])]));
      const entityCases = cases.filter(({ scope }) => scope.entity === entity.id);
      const relevant = [
        ...entity.facts.filter((fact) => [...sourceIds].some((id) => fact.id === id || fact.id === id + '-subgroup')),
        ...entityCases.filter((decision) => sourceIds.has(decision.id) || decision.basis.some((id) => sourceIds.has(id))),
      ];
      // An old judgment can cite this rule's claim and a separately scoped
      // companion claim. Its reviewed targets can account for both pieces.
      const siblingTargets = new Set(previous.claims
        .filter((claim) => claim.source_claim_ids?.some((id) => rule.claim_ids.includes(id)))
        .flatMap((claim) => ledger.decisions[claim.claim_id]?.targets ?? []));
      const siblings = entityCases.filter((row) => siblingTargets.has(row.decision ?? row.id) && !relevant.includes(row));
      predicates.push(reconcilePredicate(rule.rule_id, original, relevant, siblings, ledger.predicate_corrections?.[rule.rule_id], errors));
    }
    for (const previousStance of previous.institutional_stances ?? []) {
      const current = entity.institutional_stances.find((item) => item.institution === previousStance.institution &&
        item.original_status === previousStance.original_status && same(item.facts, previousStance.claim_ids));
      required(current, `missing stance ${previous.id}/${previousStance.original_status}`);
      const { stance_date, applies_from, applies_until, deadline } = previousStance;
      stances.push({ entity: previous.id, wording: current.original_status, facts: current.facts, scope: current.scope,
        previous_timeline: { stance_date, applies_from, applies_until, deadline } });
    }
    for (const policy of previous.registry ? [previous.registry, ...(previous.registry.previous_statuses ?? [])] : []) {
      const migrated = entity.institutional_stances.find((row) => row.institution === previous.registry.name &&
        row.original_status === policy.original_status && same(row.facts, policy.claim_ids));
      required(migrated, `missing registry stance on ${previous.id}`);
      stances.push({ entity: previous.id, wording: migrated.original_status, facts: migrated.facts, scope: migrated.scope });
    }
    for (const previousAssumption of previous.operational_assumptions ?? []) {
      const current = entity.operational_assumptions?.find((item) => item.statement === previousAssumption.statement &&
        item.violation_effect === previousAssumption.violation_effect && same(item.facts, previousAssumption.claim_ids));
      required(current, `missing operational assumption ${previous.id}/${previousAssumption.statement}`);
      assumptions.push({ entity: previous.id, facts: current.facts });
    }
    for (const text of [...(previous.gaps ?? []), ...(previous.assessment_gaps ?? []).map((row) => row.missing_information.join(' '))]) {
      const edit = ledger.note_wording?.[entity.id]?.find((row) => row.before === text);
      required(entity.notes?.some((row) => row.statement === (edit?.after ?? text)), `missing applicability note on ${previous.id}`);
      limitations.push({ entity: previous.id, text, ...(edit && { revised_text: edit.after, reason: edit.reason }) });
    }
    for (const claim of previous.claims) {
      const id = claim.claim_id;
      if (claim.basis === 'source_statement') {
        const row = maps.facts.get(id);
        const correction = ledger.fact_wording?.[id];
        required(row, `missing old source fact ${id}`);
        required(row.statement === claim.statement || row.statement === ledger.fact_wording?.[id]?.statement || ['rsa-2048-sig-classical-strength', 'rsa-2048-sig-crqc',
          'rsa-short-sig-range-strength'].includes(id), `unreviewed source wording change at ${id}`);
        const movedSources = claim.evidence_ids.filter((source) => !row.evidence.includes(source));
        const otherOwners = movedSources.flatMap((source) => [...maps.facts.values()]
          .filter((fact) => ['rsa-2048-fips-approval', 'rsa-2048-config-binding'].includes(fact.id) && fact.evidence.includes(source)).map((fact) => fact.id));
        const removed = correction?.removed_sources;
        const reviewedRemoval = removed && same(movedSources.toSorted(), Object.keys(removed).sort()) &&
          Object.values(removed).every((reason) => reason.trim()) && row.statement === correction.statement;
        required((!removed && !movedSources.length) || reviewedRemoval ||
          (id === 'rsa-2048-sig-classical-strength' && otherOwners.length), `lost or unreviewed source from ${id}`);
        oldFacts.push({ old: id, current: row.id, owner: row.scope.entity, previous_scope: claim.scope,
          current_scope: row.scope, statement_retained: row.statement === claim.statement,
          ...(correction && { wording_review: { before: claim.statement, ...correction } }),
          ...(reviewedRemoval && { previous_sources: claim.evidence_ids }),
          sources: [...row.evidence], ...(otherOwners.length && { separated_source_facts: otherOwners }) });
        continue;
      }
      const row = ledger.decisions[id];
      required(Array.isArray(row?.targets) && (row.targets.length || row.withdrawals?.length), `missing old judgment ${id}`);
      const candidate = cases.filter((c) => row.targets.includes(c.decision ?? c.id) && c.scope.entity === entity.id);
      required(row.targets.every((target) => candidate.some((c) => (c.decision ?? c.id) === target)), `dangling judgment disposition ${id}`);
      const scopes = normalizeLegacyScope(previous, claim, entity.id);
      for (const item of row.withdrawals ?? []) {
        if (!item.reason?.trim() || !item.scope || !overlaps(item.scope, item.scope) || !coveredBy(scopes, item.scope)) {
          errors.push({ id, reason: 'invalid or out-of-range legacy withdrawal', scope: item.scope });
        } else if (cases.some((entry) => overlaps(entry.scope, item.scope))) {
          errors.push({ id, reason: 'legacy withdrawal overlaps a published case', scope: item.scope });
        }
      }
      const parts = scopes.map((oldScope) => reconcileBranch(id, claim, row, oldScope, candidate, errors));
      oldDecisions.push({ id, old_entity: previous.id, criterion: claim.rule_id, previous_basis: claim.source_claim_ids,
        previous_reason: claim.rationale, previous_sources: claim.evidence_ids, parts,
        reason: row.reason ?? 'The migrated decision retains the reviewed criterion and its typed applicability. The original rationale and source references were compared.' });
    }
  }
  required(oldDecisions.length === Object.keys(ledger.decisions).length, 'stale old judgment dispositions');
  required(Object.keys(ledger.predicate_corrections ?? {}).every((id) =>
    predicates.some((row) => row.old === id)), 'stale legacy predicate disposition');
  return { baseline: ledger.baseline, release: snapshot.release, entities, evidence: legacy.evidence.length, facts: oldFacts,
    decisions: oldDecisions, relationships: links, parameters, predicates, stances, assumptions, limitations, errors };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const [, , input, output] = process.argv;
    const snapshot = JSON.parse(readFileSync(input, 'utf8'));
    const audit = auditMigration(snapshot);
    writeFileSync(output, JSON.stringify(audit, null, 2) + '\n');
    if (audit.errors.length) throw new Error(`uncovered legacy scopes: ${audit.errors.map((row) => row.id).join(', ')}`);
    console.log(`Compared ${audit.entities.length} entities, ${audit.facts.length} facts and ${audit.decisions.length} decisions against ${audit.baseline}.`);
  } catch (error) { console.error(error.stack); process.exitCode = 1; }
}
