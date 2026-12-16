import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { assembleDataset } from './export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from './export-public.mjs';
import { effectiveFactScope } from './release-model.mjs';
import { assertReceipt, buildReceipt, compareReleases, newlySettled } from './review-release.mjs';
import { covers, overlaps } from './scope.mjs';

const quantumPremise = 'CRQC running Shor’s algorithm';
const selectedRsa = 'rsa-2048-signature-authenticity';
const outgoing = [
  { decision: 'rsa-1024-key-establishment-strength', replacement: 'rsa-1024-key-establishment-crqc-verdict', fact: 'rsa-1024-ke-crqc' },
  { decision: 'rsa-sub2048-key-establishment-strength', replacement: 'rsa-sub2048-key-establishment-crqc-verdict', fact: 'rsa-short-ke-crqc' },
];

function republish(publication, criteria, label, revise) {
  const docs = publicAuthorRecords(structuredClone(publication));
  revise?.(docs.filter(({ record }) => record.record_type === 'entity').map(({ record }) => record));
  return publicDataset(assembleDataset(docs, { criteria, methodologyRevision: `${publication.release.methodology_revision}-rehearsal-${label}` }));
}

export function removeKeyEstablishment(base) {
  const criteria = structuredClone(base.criteria);
  const r16 = criteria.find((rule) => rule.id === 'R16-A');
  r16.applies_to.excluded_uses = ['key-establishment'];
  const replacements = Object.fromEntries(outgoing.map(({ decision, replacement }) => [decision, [replacement]]));
  const result = republish(base, criteria, 'scope', (entities) => {
    // In this trial the field estimates remain facts, without a replacement verdict.
    const groups = entities.find((e) => e.id === 'srp-finite-field-groups');
    if (groups) groups.decisions = groups.decisions.filter(({ id }) =>
      !['srp-field-1024-estimate-decision', 'srp-field-1536-estimate-decision'].includes(id));
    for (const row of outgoing) {
      const entity = entities.find((e) => e.decisions.some((d) => d.id === row.decision));
      const index = entity.decisions.findIndex((d) => d.id === row.decision);
      entity.decisions[index] = {
        id: row.replacement, scope: { from: row.fact },
        status: 'quantum-vulnerable', criteria: ['M-QV-001'],
        reason: 'The reviewed quantum attack applies to this key-establishment case under the CRQC premise.',
      };
    }
  });
  // Follow the same path when a reused judgment changes its ID.
  for (const row of base.projections) {
    if (replacements[row.decision]) {
      replacements[row.id] = replacements[row.decision].map(id => id + '@' + row.path);
    }
  }
  return { result, replacements };
}

export function withCutoff(base, cutoff, { explicitWinner = false, label } = {}) {
  const criteria = structuredClone(base.criteria);
  criteria.find((criterion) => criterion.id === 'R16-A').test.predicate.lt = cutoff;
  const comparison = compareReleases(base, { ...base, criteria });
  const eligible = new Set(comparison.criterion_review.filter(newlySettled).map((row) => row.fact));
  return republish(base, criteria, label ?? (explicitWinner ? 'winner' : `floor-${cutoff}`), (entities) => {
    if (explicitWinner) {
      const entity = entities.find((e) => e.id === 'rsa-signatures');
      const index = entity.decisions.findIndex((decision) => decision.id === selectedRsa);
      entity.decisions[index] = { id: selectedRsa, scope: { from: 'rsa-2048-sig-classical-strength' },
        status: 'weak', criteria: ['R16-A'] };
    }
    for (const entity of entities) for (const fact of entity.facts.filter((f) => eligible.has(f.id))) {
      if (explicitWinner && fact.id === 'rsa-2048-sig-classical-strength') continue;
      const scope = effectiveFactScope(fact);
      const current = base.decisions.filter((decision) => overlaps(decision.scope, scope));
      if (current.length > 1 || current.some((decision) => decision.status === 'weak')) {
        throw new Error(`new weak case ${fact.id} needs individual scope review`);
      }
      const previous = current[0];
      const sourceIndex = previous ? entity.decisions.findIndex((decision) => decision.id === previous.id) : -1;
      const winner = { id: previous?.id ?? `${fact.id}-weak`, scope: { from: fact.id }, status: 'weak', criteria: ['R16-A'] };
      if (previous && !covers(scope, previous.scope)) {
        const { entity: id, ...restriction } = scope;
        // Retain a prior quantum decision only where the new strength evidence does not apply.
        const residual = { ...previous.scope, except: [...(previous.scope.except ?? []), restriction] };
        entity.decisions[sourceIndex] = { ...entity.decisions[sourceIndex], id: previous.id + '-outside-new-weak', scope: residual };
        entity.decisions.push(winner);
      } else if (previous) entity.decisions[sourceIndex] = winner;
      else entity.decisions.push(winner);
    }
  });
}

export function receiptFor(before, after, trigger, replacements = {}) {
  // Include retained residuals in the explicit replacement coverage of each prior case.
  for (const kind of ['decisions', 'projections']) for (const previous of before[kind]) {
    const residual = after[kind].find((d) => d.id === previous.id.replace(/^(.*?)(@|$)/, '$1-outside-new-weak$2'));
    if (residual) replacements[previous.id] = [previous.id, residual.id];
  }
  return buildReceipt(before, after, {
    trigger,
    replacements,
    explainChange({ kind, before, after }) {
      if (kind === 'criteria') return trigger;
      const row = after ?? before;
      if (kind === 'projections') return `Revalidated the represented scope and the reviewed binding path ${row.path}.`;
      if (kind === 'decisions') return row.reason;
      return `Reviewed the changed public ${kind} record under this rehearsal.`;
    },
    reviewFact(row) {
      if (row.individual) return { disposition: 'individual-review',
        reason: row.to === 'matched'
          ? 'The old comparison needed individual review. The proposed bound settles the new criterion and requires a covering decision.'
          : 'The published bounds cannot settle membership across this changed range. Keep the evidence and request a narrower applicable rating.' };
      return { disposition: 'approved',
        reason: row.to === 'matched' ? 'The supported interval now meets the criterion.' : 'The applicability of the criterion changed for this reviewed fact.' };
    },
  });
}

function json(path, object) {
  writeFileSync(path, JSON.stringify(object, null, 2) + '\n');
  return JSON.parse(readFileSync(path, 'utf8'));
}

export function rehearse(publicPath, output) {
  const base = JSON.parse(readFileSync(publicPath, 'utf8'));
  assertPublicSnapshot(base);
  mkdirSync(output, { recursive: true });
  const scope = removeKeyEstablishment(base);
  const baseline120 = withCutoff(base, 120);
  const interval128 = withCutoff(base, 128);
  const binding128 = withCutoff(base, 128, { label: 'bindings' });
  const winner128 = withCutoff(base, 128, { explicitWinner: true });
  const runs = [
    ['01-scope', base, scope.result, 'Remove the literal key-establishment use from the trial R16-A applicability.', scope.replacements],
    ['02-from-official-to-120', base, baseline120, 'Expand the R16-A floor to 120 bits for the first interval endpoint.'],
    ['02-from-official-to-128', base, interval128, 'Expand the R16-A floor to 128 bits for the second interval endpoint.'],
    ['02-interval-forward', baseline120, interval128, 'Review the affected [120,128) band even when both summaries are indeterminate.'],
    ['02-interval-reverse', interval128, baseline120, 'Review the same affected band for the reverse threshold change.'],
    ['03-bindings', base, binding128, 'Propagate the trial floor change through reviewed binding paths.'],
    ['04-winner', base, winner128, 'Rebuild the 2048-bit RSA signature winner from the classical strength evidence.'],
  ];
  const results = [];
  const emitted = new Set();
  for (const [name, previous, proposed, trigger, replacements] of runs) {
    const filename = (release) => `${release.release.methodology_revision}.json`;
    const beforeFile = previous === base ? publicPath : resolve(output, filename(previous));
    const before = previous === base ? base : JSON.parse(readFileSync(beforeFile, 'utf8'));
    const afterFile = resolve(output, filename(proposed));
    const after = emitted.has(afterFile) ? JSON.parse(readFileSync(afterFile, 'utf8')) : json(afterFile, proposed);
    emitted.add(afterFile);
    assertPublicSnapshot(before);
    assertPublicSnapshot(after);
    const receipt = json(resolve(output, `${name}.review.json`), receiptFor(before, after, trigger, replacements));
    assertReceipt(before, after, receipt);
    results.push({ name, before: beforeFile, after: afterFile, changes: receipt.changes.length, individual_review: receipt.criterion_review.filter((row) => row.individual).length });
  }
  return results;
}

export { quantumPremise };

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [, , input, output] = process.argv;
  try {
    if (!input || !output) throw new Error('Usage: node scripts/rehearse-release.mjs <public.json> <output-directory>');
    process.stdout.write(JSON.stringify(rehearse(input, output), null, 2) + '\n');
  } catch (error) { console.error(error.stack); process.exitCode = 1; }
}
