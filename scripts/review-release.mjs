import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { isMain, jsonBytes, writeOutput } from './cli-files.mjs';
import { isDeepStrictEqual } from 'node:util';
import { assertPublicSnapshot } from './export-public.mjs';
import { canonical, criterionApplies, criterionScope, effectiveFactScope, indexes } from './release-model.mjs';
import { compareBound, coveredBy, covers, equivalentScope, intersectScopes, overlaps } from './scope.mjs';

const same = (a, b) => isDeepStrictEqual(canonical(a), canonical(b));
const decisionKinds = ['decisions', 'projections'];
const stableOrder = (rows) => rows.toSorted((a, b) => a.id.localeCompare(b.id, 'en'));

function publishedRows(release) {
  const maps = indexes(release);
  const evidence = (ids) => ids.map((id) => maps.evidence.get(id));
  const facts = (ids) => ids.map((id) => {
    const fact = maps.facts.get(id);
    return { fact, sources: evidence(fact.evidence) };
  });
  const decorate = (row) => ({
    ...row,
    provenance: facts([...row.basis, ...(row.binding_basis ?? [])]),
    // Header-only revision changes do not reopen a decision. Substantive test
    // changes are inventoried separately and compared against supported bounds.
  });
  return {
    entities: release.entities.map(({ facts: f, decisions: d, review, ...identity }) => ({
      ...identity, provenance: facts([
        ...identity.identifiers.flatMap((item) => item.facts),
        ...(identity.institutional_stances ?? []).flatMap((item) => item.facts),
        ...(identity.operational_assumptions ?? []).flatMap((item) => item.facts),
        ...(identity.notes ?? []).flatMap((item) => item.facts ?? []),
      ]),
    })),
    evidence: release.evidence,
    facts: [...maps.facts.values()].map((fact) => ({ ...fact, sources: evidence(fact.evidence) })),
    criteria: release.criteria,
    criterion_checks: release.criterion_checks,
    decisions: release.decisions.map(decorate),
    bindings: release.bindings.map((path) => ({
      ...path, provenance: facts([...new Set([...path.binding_facts, ...Object.values(path.parameters).map((p) => p.fact)])]),
    })),
    projections: release.projections.map(decorate),
    parameters: release.parameters.map((item) => ({
      id: `${item.fact}/${item.name}`, ...item, provenance: facts([item.fact]),
    })),
  };
}

function union(oldRows, newRows) {
  const oldById = new Map(oldRows.map((row) => [row.id, row]));
  const newById = new Map(newRows.map((row) => [row.id, row]));
  return [...new Set([...oldById.keys(), ...newById.keys()])].sort()
    .map((id) => ({ id, before: oldById.get(id), after: newById.get(id) }));
}

function factComparison(fact, criterion) {
  if (!fact || !criterion || !criterionApplies(criterion, fact.scope)) return 'not-applicable';
  if (!criterion.test.quantity) return fact.kind === criterion.test.fact_kind ? 'individual' : 'not-applicable';
  const value = fact.values?.[criterion.test.quantity];
  if (value) return compareBound(value, criterion.test.predicate);
  return fact.manual_review?.includes(criterion.test.quantity) ? 'indeterminate' : 'not-applicable';
}

function sameStrictCutoff(a, b) {
  if (!a?.test.quantity || !b?.test.quantity) return false;
  const p = a.test.predicate, q = b.test.predicate;
  return same(a.applies_to, b.applies_to) && a.test.quantity === b.test.quantity && p.unit === q.unit &&
    Object.keys(p).length === 2 && Object.keys(q).length === 2 && 'lt' in p && 'lt' in q;
}

export function evaluateCriterionChange(before, after, factBefore, factAfter) {
  const from = factComparison(factBefore, before);
  const to = factComparison(factAfter, after);
  let band;
  let bandComparison;
  if (from !== 'not-applicable' && to !== 'not-applicable' && sameStrictCutoff(before, after) && before.test.predicate.lt !== after.test.predicate.lt) {
    const a = before.test.predicate, b = after.test.predicate;
    band = { ge: Math.min(a.lt, b.lt), lt: Math.max(a.lt, b.lt), unit: a.unit };
    bandComparison = compareBound(factAfter.values?.[after.test.quantity], band);
  }
  const considered = from !== 'not-applicable' || to !== 'not-applicable';
  const oldScope = considered ? criterionScope(factBefore, before) : null;
  const newScope = considered ? criterionScope(factAfter, after) : null;
  const scopeChanged = oldScope && newScope ? !equivalentScope(oldScope, newScope) : oldScope !== newScope;
  const selected = from !== to || scopeChanged || (band && bandComparison !== 'excluded') ||
    (!sameStrictCutoff(before, after) && !same(before, after) &&
      [from, to].some((outcome) => ['individual', 'indeterminate'].includes(outcome))) ||
    ((from !== 'not-applicable' || to !== 'not-applicable') && !same(factBefore, factAfter));
  const individual = selected && [from, to].some((outcome) => ['individual', 'indeterminate'].includes(outcome));
  return { from, to, selected: Boolean(selected), individual, ...(scopeChanged && { old_applicability: oldScope, new_applicability: newScope }), ...(band && { band, band_comparison: bandComparison }) };
}

function affectedPaths(fact, release) {
  if (!fact) return [];
  const effective = effectiveFactScope(fact);
  const { entity, ...remote } = effective;
  return release.bindings.filter((path) => path.reuse && path.target === entity &&
    overlaps(path.scope, remote)).map((path) => path.id);
}

export function compareReleases(before, after) {
  const oldRows = publishedRows(before), newRows = publishedRows(after);
  const inventory = {}, changes = [];
  for (const kind of Object.keys(oldRows)) {
    const rows = union(oldRows[kind], newRows[kind]);
    inventory[kind] = { before: oldRows[kind].length, after: newRows[kind].length, union: rows.length, unchanged: 0 };
    for (const row of rows) {
      if (same(row.before, row.after)) { inventory[kind].unchanged++; continue; }
      changes.push({ kind, ...row, fields: [...new Set([...Object.keys(row.before ?? {}), ...Object.keys(row.after ?? {})])]
        .filter((key) => !same(row.before?.[key], row.after?.[key])).sort() });
    }
  }
  const criterion_review = [];
  const facts = union(oldRows.facts, newRows.facts);
  for (const rule of union(oldRows.criteria, newRows.criteria)) {
    for (const item of facts) {
      if (same(rule.before, rule.after) && same(item.before, item.after)) continue;
      const result = evaluateCriterionChange(rule.before, rule.after, item.before, item.after);
      if (!result.selected) continue;
      criterion_review.push({ criterion: rule.id, fact: item.id, ...result, paths: [...new Set([
        ...affectedPaths(item.before, before), ...affectedPaths(item.after, after),
      ])].sort() });
    }
  }
  return { from: before.release, to: after.release, inventory, changes, criterion_review };
}

function remainder(scope, intersections) {
  if (!intersections.length) return scope;
  const cuts = intersections.map(({ entity, ...part }) => part);
  return { ...scope, except: [...(scope.except ?? []), ...cuts] };
}

export function partitionChanges(oldCases, newCases, replacements, trigger) {
  const after = new Map(newCases.map((row) => [row.id, row]));
  return oldCases.map((previous) => {
    const candidates = (replacements[previous.id] ?? (after.has(previous.id) ? [previous.id] : [])).map((id) => {
      if (!after.has(id)) throw new Error(`unknown replacement ${id}`);
      return after.get(id);
    });
    const parts = [];
    for (const candidate of candidates) {
      const intersection = intersectScopes(previous.scope, candidate.scope);
      if (intersection && overlaps(intersection, intersection)) {
        parts.push({ action: same(previous, candidate) ? 'retained' : 'replaced',
          replacement: candidate.id, scope: intersection, reason: trigger });
      }
    }
    if (!coveredBy(parts.map((part) => part.scope), previous.scope)) {
      parts.push({ action: 'withdrawn', scope: remainder(previous.scope, parts.map((part) => part.scope)), reason: trigger });
    }
    return { id: previous.id, parts };
  });
}

export function assertPartitions(oldCases, newCases, partitions) {
  const after = new Map(newCases.map((row) => [row.id, row]));
  const byId = new Map(partitions.map((row) => [row.id, row]));
  if (byId.size !== partitions.length || byId.size !== oldCases.length) throw new Error('missing or extra old scope dispositions');
  for (const previous of oldCases) {
    const parts = byId.get(previous.id)?.parts;
    if (!parts?.length) throw new Error(`missing disposition for ${previous.id}`);
    for (const [i, part] of parts.entries()) {
      if (!part.reason || !part.scope || !overlaps(part.scope, part.scope) || !covers(previous.scope, part.scope)) {
        throw new Error(`invalid scope disposition for ${previous.id}`);
      }
      if (parts.slice(i + 1).some((sibling) => overlaps(part.scope, sibling.scope))) {
        throw new Error(`overlapping dispositions for ${previous.id}`);
      }
      if (part.action === 'withdrawn') {
        if (part.replacement) throw new Error(`withdrawal contains a replacement for ${previous.id}`);
        if (newCases.some((target) => overlaps(target.scope, part.scope))) {
          throw new Error(`withdrawn range still has a published answer for ${previous.id}`);
        }
      } else {
        const target = after.get(part.replacement);
        if (!['retained', 'replaced'].includes(part.action) || !target || !covers(target.scope, part.scope)) {
          throw new Error(`replacement does not cover disposition for ${previous.id}`);
        }
        if (part.action === 'retained' && !same(previous, target)) throw new Error(`changed case marked retained for ${previous.id}`);
      }
    }
    if (!coveredBy(parts.map((part) => part.scope), previous.scope)) throw new Error(`uncovered old range for ${previous.id}`);
  }
}

export function buildReceipt(before, after, { trigger, replacements = {}, reviewFact, explainChange }) {
  const comparison = compareReleases(before, after);
  const partitions = {};
  for (const kind of decisionKinds) {
    const oldCases = stableOrder(before[kind]);
    const newCases = stableOrder(after[kind]);
    partitions[kind] = partitionChanges(oldCases, newCases, replacements, trigger);
  }
  const changes = comparison.changes.map(({ kind, id, fields, before, after }) => ({
    kind, id, fields, action: before ? (after ? 'replaced' : 'withdrawn') : 'new', reason: explainChange({kind, id, before, after}),
  }));
  const criterion_review = comparison.criterion_review.map((item) => ({ ...item, ...reviewFact(item) }));
  return { trigger, ...comparison, changes, partitions, criterion_review };
}

export function newlySettled(item) {
  if (item.to !== 'matched') return false;
  return item.from !== 'matched' || Boolean(item.old_applicability && item.new_applicability &&
    !covers(item.old_applicability, item.new_applicability));
}

export function assertReceipt(before, after, receipt) {
  const comparison = compareReleases(before, after);
  if (!same(receipt.from, comparison.from) || !same(receipt.to, comparison.to) ||
      !same(receipt.inventory, comparison.inventory)) throw new Error('receipt does not enumerate both complete releases');
  const diffKey = ({ kind, id }) => `${kind}/${id}`;
  const dispositions = new Map(receipt.changes.map((item) => [diffKey(item), item]));
  if (dispositions.size !== receipt.changes.length || dispositions.size !== comparison.changes.length) {
    throw new Error('missing or extra change dispositions');
  }
  for (const row of comparison.changes) {
    const item = dispositions.get(diffKey(row));
    const action = row.before ? (row.after ? 'replaced' : 'withdrawn') : 'new';
    if (!item?.reason || item.action !== action || !same(item.fields, row.fields)) throw new Error(`missing disposition for ${diffKey(row)}`);
  }
  const queueKey = ({ criterion, fact }) => `${criterion}/${fact}`;
  const work = new Map(receipt.criterion_review.map((item) => [queueKey(item), item]));
  if (work.size !== receipt.criterion_review.length || work.size !== comparison.criterion_review.length) {
    throw new Error('incomplete criterion review queue');
  }
  for (const row of comparison.criterion_review) {
    const item = work.get(queueKey(row));
    if (!item?.reason || !same(row, Object.fromEntries(Object.keys(row).map((key) => [key, item[key]]))) ||
        (row.individual ? item.disposition !== 'individual-review' : !['approved', 'retained'].includes(item.disposition))) {
      throw new Error(`missing or invalid criterion review for ${queueKey(row)}`);
    }
  }
  for (const kind of decisionKinds) assertPartitions(before[kind], after[kind], receipt.partitions[kind]);
  const maps = indexes(after);
  for (const item of comparison.criterion_review) {
    if (!newlySettled(item)) continue;
    const fact = maps.facts.get(item.fact);
    const rule = maps.criteria.get(item.criterion);
    const { entity, ...remote } = criterionScope(fact, rule);
    const eligible = (row) => row.criteria?.includes(rule.id) && row.basis.includes(fact.id);
    if (!coveredBy(after.decisions.filter(eligible).map((row) => row.scope), { entity, ...remote })) {
      throw new Error(`newly settled fact lacks a decision covering its scope: ${fact.id}`);
    }
    for (const path of after.bindings.filter((p) => p.target === entity && p.reuse &&
        [remote.use].flat().includes(p.scope.use) && [remote.property].flat().includes(p.scope.property))) {
      const expected = intersectScopes(path.scope, remote);
      if (!expected || !overlaps(expected, expected)) continue;
      if (!coveredBy(after.projections.filter((row) => row.path === path.id && eligible(row)).map((row) => row.scope), expected)) {
        throw new Error(`newly settled projection missing: ${fact.id} via ${path.id}`);
      }
    }
  }
}

if (isMain(import.meta)) {
  try {
    const { values, positionals: [oldFile, newFile, receiptFile, ...extra] } = parseArgs({
      allowPositionals: true, options: { output: { type: 'string' } },
    });
    if (!oldFile || !newFile || extra.length || (receiptFile && values.output !== undefined)) {
      throw new Error('Usage: node scripts/review-release.mjs <old-public.json> <new-public.json> [review.json | --output <change-queue.json>]');
    }
    const read = (file) => JSON.parse(readFileSync(file, 'utf8'));
    const previous = read(oldFile), next = read(newFile);
    assertPublicSnapshot(previous);
    assertPublicSnapshot(next);
    if (receiptFile) {
      assertReceipt(previous, next, read(receiptFile));
      console.log('Release review reconciled.');
    } else writeOutput(jsonBytes(compareReleases(previous, next)), values.output);
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
