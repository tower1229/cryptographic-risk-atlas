import { deepStrictEqual } from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { relative, resolve, sep } from 'node:path';
import { withTemporaryDirectory } from './cli-files.mjs';
import { auditMigration } from './audit-migration.mjs';
import { assertPublicSnapshot, publicDataset } from './export-public.mjs';
import { rehearseEvidence } from './rehearse-evidence.mjs';
import { rehearse } from './rehearse-release.mjs';
import { schemaVersion } from './validate-data.mjs';

const output = resolve(process.argv[2] ?? `dist/acceptance-${schemaVersion}`);
mkdirSync(output, { recursive: true });

function exportFile(command, name) {
  const payload = execFileSync(process.execPath, [command], { maxBuffer: 20 * 1024 * 1024 });
  const destination = resolve(output, name);
  withTemporaryDirectory(resolve(output, '.pqc-export-'), (directory) => {
    const pending = resolve(directory, name);
    writeFileSync(pending, payload);
    renameSync(pending, destination);
  });
  return destination;
}

const publicPath = exportFile('scripts/export-public.mjs', 'public.json');
const fullPath = exportFile('scripts/export-data.mjs', 'full.json');
const snapshot = JSON.parse(readFileSync(publicPath, 'utf8'));
assertPublicSnapshot(snapshot);
deepStrictEqual(publicDataset(JSON.parse(readFileSync(fullPath, 'utf8'))), snapshot);
const r16 = snapshot.criteria.find((rule) => rule.id === 'R16-A');
if (snapshot.release.methodology_revision !== '0.3.0' || r16.test.predicate.lt !== 112) {
  throw new Error('official release must use Methodology 0.3.0 and the 112-bit floor');
}
const audit = auditMigration(snapshot);
const auditPath = resolve(output, 'migration-review.json');
writeFileSync(auditPath, JSON.stringify(audit, null, 2) + '\n');
if (audit.errors.length) throw new Error(`uncovered old scopes: ${audit.errors.map((row) => row.id).join(', ')}`);
const rehearsalDir = resolve(output, 'rehearsals');
const results = [
  ...rehearse(publicPath, rehearsalDir),
  ...rehearseEvidence(publicPath, fullPath, rehearsalDir),
];
const indexPath = resolve(output, 'rehearsals/index.json');
writeFileSync(indexPath, JSON.stringify(results, null, 2) + '\n');
const files = new Set([publicPath, fullPath, auditPath, indexPath]);
for (const row of results) {
  files.add(resolve(row.after));
  if (row.full) files.add(resolve(row.full));
  files.add(resolve(output, 'rehearsals', `${row.name}.review.json`));
}
const checksums = [...files].map((file) =>
  `${createHash('sha256').update(readFileSync(file)).digest('hex')}  ${relative(output, file).split(sep).join('/')}`);
writeFileSync(resolve(output, 'SHA256SUMS'), checksums.join('\n') + '\n');

console.log(`Audited ${audit.entities.length} old entities, ${audit.facts.length} old facts and ${audit.decisions.length} old decisions.`);
for (const row of results) console.log(`${row.name}: ${row.changes} changes, ${row.individual_review} individual-review items`);
console.log(`Artifacts: ${output}`);
