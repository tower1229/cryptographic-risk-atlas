import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createReadStream, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { approvedDigest } from './candidate/approved.mjs';
import { lookup, QueryInputError } from './query.mjs';

const text = (x) => typeof x === 'string' && x.trim().length > 0;
const object = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const only = (x, fields) => object(x) && Object.keys(x).every((key) => fields.includes(key));

function validate(request) {
  if (!only(request, ['id', 'value', 'namespace', 'view', 'observations']) || !text(request.value) ||
      ('id' in request && !text(request.id)) || ('namespace' in request && !text(request.namespace))) {
    throw new QueryInputError('Expected a nonblank value and optional id, namespace, view and observations');
  }
  const { observations = {} } = request;
  const dimensions = ['use', 'property', 'protocol', 'threat'];
  if (!only(observations, [...dimensions, 'when', 'conditions']) ||
      dimensions.some((key) => key in observations && !text(observations[key]))) {
    throw new QueryInputError('Invalid observation dimensions');
  }
  const { conditions = [], when = {} } = observations;
  if (!Array.isArray(conditions) || !conditions.every(text) || !object(when)) throw new QueryInputError('Invalid conditions or when');
  for (const [name, value] of Object.entries(when)) {
    if (!/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(name) || Object.hasOwn(Object.prototype, name) ||
        !(text(value) || typeof value === 'boolean' || Number.isFinite(value) ||
          (only(value, ['eq', 'unit']) && Number.isFinite(value.eq) && text(value.unit)))) {
      throw new QueryInputError('Invalid parameter name or observed value');
    }
  }
}

// Pin once per batch. The authenticated archive supplies both the code and the digest.
export function openSnapshot(bytes) {
  if (createHash('sha256').update(bytes).digest('hex') !== approvedDigest) throw new QueryInputError('Unapproved public snapshot');
  const snapshot = JSON.parse(bytes);
  return (request) => {
    validate(request);
    // The engine shares evidence and scope objects with its input. Isolate each caller.
    const { value, namespace, view = 'risk', observations } = request;
    return structuredClone(lookup(snapshot, value, namespace, view, observations));
  };
}

function queryRow(query, input, index, jsonLine = false) {
  const row = { index };
  try {
    const request = jsonLine ? JSON.parse(input) : input;
    if (text(request?.id)) row.id = request.id;
    row.result = query(request);
  } catch (error) {
    if (!(error instanceof QueryInputError || jsonLine && error instanceof SyntaxError)) throw error;
    row.error = error instanceof SyntaxError ? 'Invalid JSON' : error.message;
  }
  return row;
}

export function* queryBatch(query, inputs) {
  let index = 0;
  for (const request of inputs) yield queryRow(query, request, index++);
}

async function run() {
  const [snapshot, path, ...extra] = process.argv.slice(2);
  if (!snapshot || !path || extra.length) throw new QueryInputError('Usage: node scripts/batch.mjs public.json requests.json[l]');
  const query = openSnapshot(readFileSync(snapshot));
  const array = path.endsWith('.json');
  const inputs = array ? JSON.parse(readFileSync(path, 'utf8')) :
    createInterface({ input: path === '-' ? process.stdin : createReadStream(path), crlfDelay: Infinity });
  if (array && !Array.isArray(inputs)) throw new QueryInputError('Expected a JSON array');
  let index = 0;
  for await (const item of inputs) {
    const row = queryRow(query, item, index++, !array);
    if (row.error) process.exitCode = 2;
    if (!process.stdout.write(JSON.stringify(row) + '\n')) await once(process.stdout, 'drain');
  }
}

if (import.meta.main) {
  try { await run(); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
