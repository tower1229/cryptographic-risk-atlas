import { approvedDigest } from './approved.mjs';
import { assertRelativeLinks, renderPackageDoc } from './package-docs.mjs';

const reader = 'examples/public-reader';

export function consumerFiles(publicBytes, manifest, read, version = null, extras = new Map()) {
  const copied = [
    'LICENSE', 'LICENSES/0BSD.txt', 'LICENSES/CC0-1.0.txt', 'LICENSES/Apache-2.0.txt',
    'methodology/criteria.json', 'schemas/common.schema.json',
    'schemas/entity.schema.json', 'schemas/evidence.schema.json',
    `${reader}/integration-demo.mjs`, `${reader}/run.mjs`, `${reader}/read-public.mjs`,
    `${reader}/fixtures/rs256.input.json`, `${reader}/fixtures/rs256.output.json`,
    `${reader}/fixtures/kem-conflict.input.json`, `${reader}/fixtures/kem-conflict.output.json`,
  ];
  const files = new Map(copied.map((path) => [path, read(path)]));
  const docs = [
    'LICENSE_POLICY.md', 'THIRD_PARTY.md', 'SOURCE_POLICY.md',
    'docs/COVERAGE.md', 'docs/DATA_CONTRACT.md', 'METHODOLOGY.md',
    `${reader}/README.md`, `${reader}/INTEGRATION.md`,
  ];
  for (const path of docs) files.set(path, renderPackageDoc(path, read(path)));
  const templateDir = version ? 'distribution' : 'candidate';
  const templates = [
    ['README.md', 'README'],
    ['docs/CITATION.md', 'CITATION'],
  ];
  for (const [path, name] of templates) files.set(path, read(`docs/${templateDir}/${name}.md.in`));
  files.set('approved.mjs', Buffer.from(`export const approvedDigest = ${JSON.stringify(approvedDigest)};\nexport const distributionVersion = ${JSON.stringify(version)};\n`));
  files.set('verify.mjs', read('scripts/candidate/verify.mjs'));
  files.set('public.json', publicBytes);
  files.set('version.json', Buffer.from(JSON.stringify(manifest, null, 2) + '\n'));
  for (const [path, bytes] of extras) {
    if (files.has(path)) throw new Error('Duplicate packaged path: ' + path);
    files.set(path, bytes);
  }
  assertRelativeLinks(files);
  return files;
}
