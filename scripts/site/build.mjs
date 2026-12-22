import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { computeStats } from '../stats/compute.mjs';
import { isMain, jsonBytes, writeNewFile } from '../cli-files.mjs';
import { approvedDigest } from '../candidate/approved.mjs';
import { assertPublicSnapshot } from '../export-public.mjs';
import { buildCatalog } from '../banking/catalog.mjs';
import { pages } from './pages.mjs';

export function buildSite(bytes, output) {
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== approvedDigest) throw new Error('Expected the approved public.json bytes');
  const snapshot = JSON.parse(bytes);
  assertPublicSnapshot(snapshot);
  const stats = computeStats(snapshot);
  const banking = buildCatalog(snapshot, digest);
  mkdirSync(output);
  mkdirSync(join(output, 'entities'));
  const write = (path, data) => writeNewFile(join(output, path), data);
  write('public.json', bytes);
  write('banking-catalog.json', jsonBytes(banking));
  write('stats.json', jsonBytes(stats));
  for (const asset of ['style.css', 'browse.js', 'atlas.css', 'atlas.js', 'mark.svg', 'share.png']) write(asset, readFileSync(new URL(asset, import.meta.url)));
  for (const [path, html] of pages(snapshot, digest, stats.coverage, banking)) write(path, html);
}

if (isMain(import.meta)) {
  const [input, output, ...extra] = process.argv.slice(2);
  if (!input || !output || extra.length) throw new Error('Usage: node scripts/site/build.mjs public.json new-directory');
  buildSite(readFileSync(input), output);
}
