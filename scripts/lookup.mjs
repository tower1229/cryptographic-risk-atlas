import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { buildDataset } from './export-data.mjs';
import { assertPublicSnapshot, publicDataset } from './export-public.mjs';
import { lookup } from './query.mjs';
export { lookup, casesFor } from './query.mjs';

const modulusParameter = 'observed_modulus_length';

function runLookup() {
  const args = parseArgs({ options: {
    snapshot: { type: 'string' },
    view: { type: 'string', default: 'full' },
    use: { type: 'string' }, property: { type: 'string' }, protocol: { type: 'string' },
    threat: { type: 'string' }, modulus: { type: 'string' },
    param: { type: 'string', multiple: true }, condition: { type: 'string', multiple: true },
  }, allowPositionals: true });
  const [value, namespace, ...extra] = args.positionals;
  if (!value || extra.length) throw new Error('Usage: npm run --silent lookup -- [--snapshot public.json] [--view full|risk|policy] [--modulus bits] [--param name=value] <name-or-identifier> [namespace]');
  const { view, modulus, snapshot, param = [], condition, ...observations } = args.values;
  if (condition) observations.conditions = condition;
  const parameters = new Map();
  for (const entry of param) {
    const pair = /^([a-zA-Z][a-zA-Z0-9_-]*)=(.+)$/.exec(entry);
    if (!pair || parameters.has(pair[1])) throw new Error('each --param must supply a unique name=value');
    const [, key, input] = pair;
    let parsed = input;
    try { parsed = JSON.parse(input); } catch { /* An unquoted canonical name is a string. */ }
    if (parsed === null || (typeof parsed === 'number' && !Number.isFinite(parsed)) ||
        (typeof parsed === 'object' && !(Object.keys(parsed).length === 2 &&
          Number.isFinite(parsed.eq) && typeof parsed.unit === 'string' && parsed.unit.trim()))) {
      throw new Error(`invalid observation for ${key}`);
    }
    parameters.set(key, parsed);
  }
  if (modulus !== undefined) {
    if (parameters.has(modulusParameter)) throw new Error(`${modulusParameter} was supplied twice`);
    parameters.set(modulusParameter, { eq: Number(modulus), unit: 'bits' });
  }
  if (parameters.size) observations.when = Object.fromEntries(parameters);
  const release = snapshot ? JSON.parse(readFileSync(snapshot, 'utf8')) : publicDataset(buildDataset());
  if (snapshot) assertPublicSnapshot(release);
  process.stdout.write(JSON.stringify(lookup(release, value, namespace, view, observations), null, 2) + '\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { runLookup(); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
