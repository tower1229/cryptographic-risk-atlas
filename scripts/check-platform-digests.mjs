import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

try {
  const paths = process.argv.slice(2);
  assert.ok(paths.length >= 2, 'Usage: node scripts/check-platform-digests.mjs <digest.json> <digest.json> [...]');
  const reports = paths.map((path) => {
    const report = JSON.parse(readFileSync(path, 'utf8'));
    assert.match(report.git_commit, /^[a-f0-9]{64}$/, `Invalid Git commit in ${path}`);
    assert.ok(['public.json', 'full.json', 'stats.json'].every((file) => Object.hasOwn(report.files, file)),
      `Missing core artifact digests in ${path}`);
    for (const [file, digest] of Object.entries(report.files)) {
      assert.match(digest, /^[a-f0-9]{64}$/, `Invalid SHA-256 for ${file} in ${path}`);
    }
    return report;
  });
  const [baseline, ...others] = reports;
  for (const [index, report] of others.entries()) {
    const label = `${paths[0]} and ${paths[index + 1]}`;
    assert.equal(report.git_commit, baseline.git_commit, `Git commits differ between ${label}`);
    assert.deepEqual(Object.keys(report.files).sort(), Object.keys(baseline.files).sort(), `Artifact sets differ between ${label}`);
    for (const [file, digest] of Object.entries(baseline.files)) {
      assert.equal(report.files[file], digest, `${file} SHA-256 differs between ${label}`);
    }
  }
  console.log(`Matched ${Object.keys(baseline.files).length} SHA-256 digests from ${paths.length} runs at ${baseline.git_commit}.`);
  console.log(`${baseline.files['public.json']}  public.json`);
  console.log(`${baseline.files['full.json']}  full.json`);
  console.log(`${baseline.files['stats.json']}  stats.json`);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
