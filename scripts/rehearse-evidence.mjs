import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { deepStrictEqual } from 'node:assert/strict';
import { assembleDataset } from './export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from './export-public.mjs';
import { receiptFor } from './rehearse-release.mjs';
import { assertReceipt } from './review-release.mjs';

const ratingId = 'rsa-2048-sig-classical-strength';
const familyId = 'rsa-2048-signature-authenticity';
const erratumId = 'rehearsal-rsa-2048-strength-erratum';
const historicalId = 'rehearsal-rsa-2048-former-strength-estimate';
const correctedReason = 'The hypothetical erratum revises the former RSA-2048 signing estimate for the assessed modulus and property. {{comparison}}';

function applyErratum(records) {
  const family = records.get('rsa-signatures');
  const rating = family.facts.find((fact) => fact.id === ratingId);
  if (rating.values.classical_strength.eq !== 112) throw new Error('the rehearsal requires the reviewed 112-bit estimate');

  family.facts.push({
    id: historicalId,
    scope: structuredClone(rating.scope),
    evidence: rating.evidence,
    statement: 'The original NIST SP 800-57 Part 1 Rev. 5 Table 2 estimates 112 bits for RSA-2048. '
      + 'This preserves the earlier source wording for the hypothetical correction.',
  });
  rating.values.classical_strength.eq = 96;
  rating.evidence = [erratumId];
  rating.rating_label = 'hypothetical erratum estimate';
  rating.statement = 'The hypothetical erratum rates 2048-bit RSA signature authenticity at 96 bits of classical strength. '
    + 'It supersedes the former estimate solely for this configuration, use and property in this exercise.';
  const index = family.decisions.findIndex((decision) => decision.id === familyId);
  family.decisions[index] = { id: familyId, scope: { from: ratingId }, status: 'weak', criteria: ['R16-A'], reason: correctedReason };

  const config = records.get('rsa-2048-signature');
  const note = config.notes.find((row) => row.facts?.includes(ratingId));
  note.statement = 'The original NIST table estimates 112 bits. The hypothetical erratum supplies the estimate used in this exercise. '
    + 'Strength estimates alone do not establish the absence of classical attacks.';
  note.facts = [historicalId, ratingId, ...note.facts.filter((id) => id !== ratingId)];

  const date = '2026-12-11T00:00:00Z';
  records.set(erratumId, {
    schema_version: '0.5.0', record_type: 'evidence', review_status: 'reviewed', specification_status: 'final',
    id: erratumId, publisher: 'pqc-risk-db release rehearsal',
    title: 'Hypothetical correction of the RSA-2048 signature strength estimate',
    // Frozen synthetic source identifier. Preserving it keeps the rehearsal snapshots reproducible.
    url: 'https://github.com/tower1229/pqc-risk-db/blob/feat/schema-0.5.0/docs/reviews/README.md#hypothetical-evidence-correction',
    document_id: 'pqc-risk-db RSA-2048 evidence rehearsal', document_version: 'Rehearsal 1',
    locator: 'Hypothetical erratum, RSA digital-signature authenticity at an observed modulus of exactly 2048 bits',
    accessed_at: date, reviewed_at: date,
    license_note: 'Synthetic rehearsal material maintained in this repository.',
  });
}

function read(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

function write(path, data) {
  writeFileSync(path, JSON.stringify(data, null, 2) + '\n');
  return read(path);
}

export function rehearseEvidence(publicPath, fullPath, output) {
  const base = read(publicPath);
  const full = read(fullPath);
  assertPublicSnapshot(base);
  deepStrictEqual(publicDataset(full), base);
  mkdirSync(output, { recursive: true });

  // Restore reason templates from the public decisions and keep the reviewed full source metadata.
  const originals = new Map([...full.entities, ...full.evidence].map((record) => [record.id, record]));
  const records = new Map(publicAuthorRecords(base).map(({ record }) => {
    const original = originals.get(record.id);
    const restored = record.record_type === 'entity' ? { ...original, decisions: record.decisions } : original;
    return [record.id, restored];
  }));

  const scenarios = [
    ['05-evidence-correction', 'Hypothetical correction from 112 to 96 bits for RSA-2048 signature authenticity.', applyErratum],
    ['06-evidence-source-revision', 'Hypothetical revision of the erratum locator and version. The assessment stays the same.', (records) => {
      const source = records.get(erratumId);
      source.document_version = 'Rehearsal 2';
      source.locator += ', scoped comparison row in the amended worksheet';
    }],
    ['07-evidence-choice-reason', 'Hypothetical clarification of evidence selection with the same sources and result.', (records) => {
      const decision = records.get('rsa-signatures').decisions.find((row) => row.id === familyId);
      decision.reason = 'The hypothetical erratum gives the estimate for the exact RSA modulus and signature-authenticity property. '
        + 'The earlier table entry remains available for its source history. {{comparison}}';
    }],
  ];

  const results = [];
  let beforeFile = publicPath;
  for (const [name, trigger, revise] of scenarios) {
    revise(records);
    const docs = [...records.values()].map((record) => ({ path: record.id, collection: 'reviewed', record }));
    const next = assembleDataset(docs, {
      criteria: base.criteria, methodologyRevision: base.release.methodology_revision,
    });
    const fullFile = resolve(output, `${name}.full.json`);
    const afterFile = resolve(output, `${name}.json`);
    const after = write(afterFile, publicDataset(write(fullFile, next)));
    const before = read(beforeFile);
    assertPublicSnapshot(after);
    const receiptFile = resolve(output, `${name}.review.json`);
    const receipt = write(receiptFile, receiptFor(before, after, trigger));
    assertReceipt(before, after, receipt);
    results.push({ name, before: beforeFile, after: afterFile, full: fullFile,
      changes: receipt.changes.length, individual_review: receipt.criterion_review.filter((item) => item.individual).length });
    beforeFile = afterFile;
  }
  return results;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const [, , publicPath, fullPath, output] = process.argv;
    if (!publicPath || !fullPath || !output) throw new Error('Usage: node scripts/rehearse-evidence.mjs <public.json> <full.json> <output-directory>');
    process.stdout.write(JSON.stringify(rehearseEvidence(publicPath, fullPath, output), null, 2) + '\n');
  } catch (error) { console.error(error.stack); process.exitCode = 1; }
}
