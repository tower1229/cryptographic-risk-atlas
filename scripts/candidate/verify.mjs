import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { approvedDigest, distributionVersion } from './approved.mjs';

const sha256Pattern = /^[a-f0-9]{64}$/;
const fileName = /^[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*$/;
export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
export const fileInfo = (bytes) => ({ bytes: bytes.length, sha256: sha256(bytes) });
export const requireNode24 = () => assert.equal(process.versions.node.split('.')[0], '24', 'Node.js 24 required');

export function publicVersion(bytes) {
  const info = fileInfo(bytes);
  assert.equal(info.sha256, approvedDigest, 'Unapproved public export');
  const { schema_version, release } = JSON.parse(bytes);
  return { ...info, schema_version, release };
}

export function checksumText(files) {
  return [...files.keys()].sort().map((name) => `${sha256(files.get(name))}  ${name}\n`).join('');
}

function listFiles(directory, prefix = '') {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const name = prefix + entry.name;
    assert.match(name, fileName, 'Invalid bundle path');
    if (entry.isDirectory()) return listFiles(join(directory, entry.name), name + '/');
    assert.ok(entry.isFile(), `Expected a regular file: ${name}`);
    return [name];
  });
}

export function verifyChecksums(directory) {
  assert.ok(lstatSync(directory).isDirectory(), 'Expected a bundle directory');
  const checksumPath = join(directory, 'SHA256SUMS');
  assert.ok(lstatSync(checksumPath).isFile(), 'SHA256SUMS must be a regular file');
  const checksumBytes = readFileSync(checksumPath);
  const lines = checksumBytes.toString('utf8').split('\n');
  assert.equal(lines.pop(), '', 'SHA256SUMS must end with LF');
  const listed = new Map();
  for (const line of lines) {
    const [hash, name, extra] = line.split('  ');
    assert.ok(sha256Pattern.test(hash) && name !== undefined && fileName.test(name) &&
      name !== 'SHA256SUMS' && extra === undefined && !listed.has(name), `Invalid checksum row: ${line}`);
    listed.set(name, hash);
  }
  const names = [...listed.keys()];
  assert.ok(names.length > 0, 'Expected at least one listed payload file');
  assert.deepEqual(names, names.toSorted(), 'SHA256SUMS paths must be sorted');
  assert.deepEqual(listFiles(directory).sort(), [...names, 'SHA256SUMS'].sort(), 'Missing or unexpected bundle files');
  const files = new Map(names.map((name) => {
    const bytes = readFileSync(join(directory, name));
    assert.equal(sha256(bytes), listed.get(name), `SHA-256 mismatch: ${name}`);
    return [name, bytes];
  }));
  return { files, checksums: fileInfo(checksumBytes) };
}

export function verifyConsumer(directory, expectedCommit) {
  requireNode24();
  const { files, checksums } = verifyChecksums(directory);
  const manifest = JSON.parse(files.get('version.json'));
  if (distributionVersion) {
    assert.equal(manifest.distribution_version, distributionVersion, 'Distribution version');
    assert.equal(manifest.candidate, undefined);
    const history = JSON.parse(files.get('changes.json'));
    assert.equal(history.distribution_version, distributionVersion);
    assert.equal(history.snapshot_sha256, approvedDigest);
  } else {
    assert.equal(manifest.candidate, 'phase1-t6-internal');
  }
  assert.match(manifest.git_commit, sha256Pattern, 'Invalid SHA-256 Git commit');
  if (expectedCommit !== undefined) assert.equal(manifest.git_commit, expectedCommit, 'Source Git commit');
  assert.match(manifest.package_lock_sha256, sha256Pattern, 'Invalid lock file digest');
  if (!distributionVersion) {
    assert.match(manifest.tools.node, /^24\.\d+\.\d+$/, 'Builder must use Node.js 24');
    assert.match(manifest.tools.npm, /^\d+\.\d+\.\d+$/, 'Invalid npm version');
    assert.match(manifest.tools.git, /^git version \d+\.\d+\.\d+\S*(?: \([^\r\n]+\))?$/, 'Invalid Git version');
  }
  const bytes = files.get('public.json');
  const snapshot = JSON.parse(bytes);
  assert.deepEqual(manifest.public, publicVersion(bytes), 'Manifest public version');
  const rules = JSON.parse(files.get('methodology/criteria.json'));
  assert.equal(rules.version, snapshot.release.methodology_revision, 'Machine criteria version');
  assert.deepEqual(rules.criteria, snapshot.criteria, 'Machine criteria differ from public.json');
  return { manifest, snapshot, payloadFiles: files.size, checksums };
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  try {
    const [expectedCommit, ...extra] = process.argv.slice(2);
    assert.equal(extra.length, 0, 'Usage: node verify.mjs [expected-git-commit]');
    const result = verifyConsumer(dirname(fileURLToPath(import.meta.url)), expectedCommit);
    console.log(JSON.stringify({ verified_files: result.payloadFiles, SHA256SUMS: result.checksums,
      ...result.manifest }, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
