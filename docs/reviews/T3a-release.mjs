import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { assertReceipt, buildReceipt } from '../../scripts/review-release.mjs';
import { coveredBy, overlaps } from '../../scripts/scope.mjs';
import { sha256 } from '../../scripts/release/rebuild-snapshot.mjs';

const exact = 'dsa-1024-160-classical-strength';
const definition = 'dsa-fips186-2-parameters';
const historical = 'dsa-fips186-2-classical-strength';
const short = 'dsa-short-sig-range-strength';
const subgroup = short + '-subgroup';
const binding = 'ssh-dss-binds-dsa-fips186-2-signature';
const projected = 'dsa-fips186-2-r16-a@' + binding;
const exactReason = 'The exact observed pair now expresses the repeated premise. SP 800-57 Table 2 continues to support the <=80-bit estimate.';
const historicalReason = 'FIPS 186-2 §4 supplies nine pairs. SP 800-131A Rev. 2 Table 2 supplies the strict <112-bit bound across those pairs.';
const shortReason = 'D1 and D3 support the nine historical pairs. The previous L<2048 remainder lacks support in this assessment.';
const subgroupReason = 'The old N<224 branch excludes L<2048, so it has no intersection with the nine documented short pairs.';
const bindingReason = 'The project narrows the risk path to independent 1024/160 observations. RFC 4253 defines the format. RFC 8332 §1 describes 1024-bit ssh-dss.';
const formatReason = 'RFC 4253 supports the wire format and SHA-1. FIPS 186-2 §4 supports the bit length of q independently of the signature integer encodings.';
const reasons = {
  entities: {
    'dsa-1024-160-signature': 'The scoped strength fact changes provenance for the existing note.',
    'dsa-fips186-2-signature': 'The name and note describe historical coverage, with the old display name retained for lookup. The note distinguishes the narrower SSH risk binding.',
    'dsa-signature-fips186': 'The short-parameter explanation follows the documented pairs. The historical verification stance retains the independent approval and timing prerequisite alongside typed lengths.',
    'ssh-dss': 'The note records the first-phase risk boundary and preserves the format, registry and separate signature-hash context.',
  },
  evidence: {
    'fips186-2-change-notice-1-modulus': 'Separately cites the later 1024-bit recommendation.',
    'rfc8332-ssh-dss-context': 'Cites §1 for the SSH description. The existing §2–3 evidence continues to support RSA.',
  },
  facts: {
    [exact]: exactReason,
    [definition]: 'The typed historical pair replaces prose. FIPS 186-2 §4 defines the domain and Change Notice 1 gives the later recommendation.',
    [historical]: historicalReason,
    [short]: shortReason,
    [subgroup]: subgroupReason,
    'dsa-short-sig-verify-legacy-range': 'The existing typed pair covers the numeric prerequisite. Signature generation timing and approval at that time remain required.',
    'ssh-dss-binding': formatReason,
    [binding]: bindingReason,
  },
  criterion_checks: {
    ['R16-A/' + exact]: exactReason,
    ['R16-A/' + historical]: historicalReason,
    ['R16-A/' + short]: shortReason,
    ['R16-A/' + subgroup]: subgroupReason,
  },
  decisions: {
    'dsa-1024-160-r16-a': exactReason,
    'dsa-fips186-2-r16-a': historicalReason,
    'dsa-short-sig-r16-a-modulus': shortReason,
    'dsa-short-sig-r16-a-subgroup': subgroupReason,
  },
  bindings: {
    'dsa-1024-160-signature-specialization': 'The cited fact has an exact typed scope. The fixed values and reuse:false stay intact.',
    [binding]: bindingReason,
  },
  projections: { [projected]: bindingReason + ' The inherited historical strength bound is <112 bits.' },
  parameters: {
    [exact + '/L']: exactReason,
    [exact + '/N']: exactReason,
    [definition + '/N']: 'N=160 retains its value. The defining fact now publishes both observed selectors and directly cites FIPS 186-2.',
    'ssh-dss-binding/N': formatReason,
    'ssh-dss-binding/signature_hash': formatReason,
  },
};

const sources = [
  'fips186-2-historical-dsa-parameters', 'fips186-2-change-notice-1-modulus',
  'nist-sp800-131ar2-table2-digital-signatures', 'nist-sp800-57pt1r5-table2-asymmetric-strengths',
  'rfc4253-ssh-pubkey-and-kex', 'iana-ssh-parameters-pubkey', 'rfc8332-ssh-dss-context',
  'fips186-3-historical-dsa-parameters', 'fips186-4-dsa-and-p192-parameters', 'fips186-5-dsa-rsa-ecdsa-scope',
];

function citationChanges(before, after, id) {
  return Object.fromEntries(['facts', 'decisions', 'projections'].map((kind) => {
    const previous = before.evidence_usage[id]?.[kind] ?? [];
    const next = after.evidence_usage[id]?.[kind] ?? [];
    return [kind, { before: previous.length, after: next.length,
      removed: previous.filter((ref) => !next.includes(ref)), added: next.filter((ref) => !previous.includes(ref)) }];
  }));
}

const [, , previousFile, candidateFile, receiptFile, extra] = process.argv;
if (!previousFile || !candidateFile || !receiptFile || extra) {
  throw new Error('Usage: node docs/reviews/T3a-release.mjs <t1-public.json> <t3a-public.json> <full-receipt.json>');
}
const bytes = [previousFile, candidateFile].map((file) => readFileSync(file));
const [before, after] = bytes.map((payload) => {
  const snapshot = JSON.parse(payload);
  assertPublicSnapshot(snapshot);
  return snapshot;
});
const hashes = bytes.map(sha256);
assert.equal(hashes[0], '5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e');
const receipt = buildReceipt(before, after, {
  trigger: 'T3a evidence and scope review of historical, generic and exact DSA and the SSH projection',
  reviewFact: ({ criterion, fact }) => ({ disposition: 'approved', reason: reasons.criterion_checks[criterion + '/' + fact] }),
  explainChange: ({ kind, id }) => reasons[kind]?.[id],
});
assert.deepEqual(receipt.changes.map(({ kind, id }) => kind + '/' + id).sort(),
  Object.entries(reasons).flatMap(([kind, rows]) => Object.keys(rows).map((id) => kind + '/' + id)).sort());
const affectedOldRanges = {};
const newlyMatched = {};
for (const kind of ['decisions', 'projections']) {
  const affected = receipt.partitions[kind].filter(({ id }) => Object.hasOwn(reasons[kind], id));
  const current = new Map(after[kind].map((row) => [row.id, row.scope]));
  for (const { id, parts } of affected) {
    const previous = before[kind].find((row) => row.id === id).scope;
    for (const part of parts) part.reason = reasons[kind][id];
    const next = current.get(id);
    if (!next || coveredBy([previous], next)) continue;
    const { entity, ...cut } = previous;
    const scope = { ...next, except: [...(next.except ?? []), cut] };
    assert.ok(overlaps(scope, scope));
    newlyMatched[id] = { scope, reason: 'Within the observed numeric domain the old query sentence is no longer required.' };
  }
  affectedOldRanges[kind] = affected;
}
assertReceipt(before, after, receipt);
writeFileSync(receiptFile, JSON.stringify(receipt, null, 2) + '\n');
const { from, to, inventory, changes, criterion_review } = receipt;
console.log(JSON.stringify({
  from, to, sha256: { from: hashes[0], to: hashes[1] }, inventory, changes, criterion_review,
  affectedOldRanges, newlyMatched, evidence_usage: Object.fromEntries(sources.map((id) => [id, citationChanges(before, after, id)])),
}, null, 2));
