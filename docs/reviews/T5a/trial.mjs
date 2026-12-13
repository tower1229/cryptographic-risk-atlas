import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { adapt, checkKemLengths, compactRisk, traceDecision } from './adapter.mjs';

const [, , intakeArg, mode, ...extra] = process.argv;
if (process.versions.node.split('.')[0] !== '24' || !intakeArg || !['first', 'final'].includes(mode) || extra.length) {
  throw new Error('Usage (Node.js 24): node [permissions] trial.mjs <intake-dir> first|final');
}

const intake = resolve(intakeArg);
const bytes = readFileSync(resolve(intake, 'public.json'));
const sha256 = createHash('sha256').update(bytes).digest('hex');
if (bytes.length !== 1818037 || sha256 !== '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f') {
  throw new Error('Unexpected snapshot size or SHA-256');
}

const snapshot = JSON.parse(bytes);
const readerUrl = pathToFileURL(resolve(intake, 'examples/public-reader/read-public.mjs'));
const { readPublic } = await import(readerUrl.href);
const { assets, variants } = JSON.parse(readFileSync(new URL('observations.json', import.meta.url), 'utf8'));
const additional = mode === 'final'
  ? JSON.parse(readFileSync(new URL('second-pass.json', import.meta.url), 'utf8')) : {};

const cases = new Map(Object.entries(assets).map(([id, raw]) => [id, { id, group: id, raw }]));
for (const { id, from, field, value } of [...variants, ...(additional.variants ?? [])]) {
  const parent = cases.get(from);
  const raw = structuredClone(parent?.raw);
  const path = field.split('.');
  const key = path.pop();
  const target = path.reduce((object, segment) => object?.[segment], raw);
  if (cases.has(id) || !target || field === 'assetId' ||
      JSON.stringify(target[key]) === JSON.stringify(value)) {
    throw new Error(`Invalid single-field comparison: ${id}`);
  }
  const change = Object.hasOwn(target, key) ? { field, before: target[key], after: value }
    : { field, beforeAbsent: true, after: value };
  target[key] = value;
  cases.set(id, {
    id, group: parent.group, from, change, raw,
  });
}

function firstRequest({ group, raw }) {
  if (group === 'kem') {
    const when = raw.configuredProfile === null ? {} : { parameter_set: raw.configuredProfile };
    return { value: raw.inventoryModel, view: 'risk', observations: { when } };
  }

  const observations = { use: 'digital-signature', property: 'signature-authenticity' };
  if (group === 'dsa') return { value: raw.algorithmLabel, view: 'risk', observations };

  if (raw.modulusBits !== null) {
    observations.when = { observed_modulus_length: { eq: raw.modulusBits, unit: 'bits' } };
  }
  if (raw.scanContext === 'tls-certificate-inventory') observations.protocol = 'tls';
  return { value: raw.algorithmLabel, namespace: 'iana.jose.alg', view: 'risk', observations };
}

function summarizeFirst(result) {
  return {
    status: result.status,
    identity: result.identity,
    normative: result.normative,
    reason: result.reason,
    applicableDecisions: result.applicableDecisions,
    branches: result.branches?.map(({ status, recordedStatus, missing, conflicts }) => ({
      status, recordedStatus, missing, conflicts,
    })),
    categoryFacts: result.categoryFacts?.map(({ status, missing, conflicts }) => ({ status, missing, conflicts })),
  };
}

const material = { bytes: bytes.length, sha256 };
if (mode === 'first') {
  const rows = [...cases.values()].map(({ id, group, raw, from, change }) => {
    const request = firstRequest({ group, raw });
    const row = { id, assetId: raw.assetId, from, change, request };
    try {
      return { ...row, ...summarizeFirst(readPublic(snapshot, request)) };
    } catch (error) {
      return { ...row, error: error.message };
    }
  });
  process.stdout.write(`${JSON.stringify({ mode, material, rows }, null, 2)}\n`);
} else {
  const traces = {};
  const threats = additional.analystThreats;
  const base = cases.get('jose-modulus');
  const scenario = { id: 'jose-modulus-crqc', group: base.group, raw: base.raw, from: base.id };
  const rows = [...cases.values(), scenario].map(({ id, group, raw, from, change }) => {
    const threat = threats[id] ?? threats[group];
    const { request, notes } = adapt({ group, raw, threat });
    const row = { id, assetId: raw.assetId, from, change, request, notes };
    if (!request) return { ...row, disposition: 'local-conflict' };

    const result = readPublic(snapshot, request);
    const lengthCheck = group === 'kem' ? checkKemLengths(snapshot, raw, result.identity) : undefined;
    for (const branch of result.branches.filter(({ applicability }) => applicability === 'matched')) {
      traces[branch.id] ??= traceDecision(snapshot, branch);
    }
    const disposition = lengthCheck?.status === 'conflict' ? 'local-conflict' : result.status;
    return { ...row, disposition, lengthCheck, reader: compactRisk(result) };
  });

  const lengthRequest = { value: assets.kem.inventoryModel, view: 'risk', observations: { when: {
    encapsulation_key_size: { eq: assets.kem.publicKeyBytes, unit: 'bytes' },
  } } };
  const policyRequest = { value: 'rsa-signature-fips186', view: 'policy' };
  const policy = readPublic(snapshot, policyRequest);
  const probes = {
    length: { request: lengthRequest, reader: compactRisk(readPublic(snapshot, lengthRequest)) },
    policy: { request: policyRequest, status: policy.status, count: policy.policy.length,
      stance: policy.policy.find(({ facts }) => facts.includes('rsa-signature-nist-disallowed')) },
  };

  const header = JSON.stringify({ mode, material, schema: snapshot.schema_version, release: snapshot.release }, null, 2);
  process.stdout.write(`${header.slice(0, -2)},\n  "rows": [\n${rows.map((row) => `    ${JSON.stringify(row)}`).join(',\n')}\n`);
  process.stdout.write(`  ],\n  "probes": ${JSON.stringify(probes, null, 2)},\n  "traces": ${JSON.stringify(traces, null, 2)}\n}\n`);
}
