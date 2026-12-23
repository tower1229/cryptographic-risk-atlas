import assert from 'node:assert/strict';
import { test } from 'node:test';
import { publicDataset } from '../../scripts/export-public.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { lookup } from '../../scripts/query.mjs';
import { resolveIdentifier } from '../../examples/identifiers/resolve.mjs';
import { paymentGuide } from '../../scripts/banking/payments.mjs';
import { validateCatalog } from '../../scripts/banking/catalog.mjs';
import catalog from '../../banking-catalog.json' with { type: 'json' };

const data = publicDataset(buildDataset());
const aws = 'AWS Payment Cryptography';
const verify = 'VerifyAuthRequestCryptogram';
const exchange = 'TR34_KEY_BLOCK export';
const pin = ['pin-block-protection', 'pin-confidentiality'];
const auth = ['key-block-protection', 'key-attribute-binding'];
const derive = ['key-derivation', 'transaction-key-isolation'];
const atm = { payment_operation: 'ATM PIN interchange', pin_block_format: 'ISO-4' };
const part = 'ISO 9564-1:2017';

// Caller inputs are set independently of the generated scopes. In particular the
// KDH observation must refer to the actual signing key, never the recipient key.
const cases = [
  ...['B', 'D'].map(v => ['TR-31', 'tr-31-export-' + v.toLowerCase() + '-review', ...auth, aws,
    { payment_operation: 'ExportKey', key_block_version: v }]),
  ['X9.143', 'x9-143-exchange-review', ...auth, 'ANSI X9.143-2022',
    { payment_operation: 'Device-to-device key exchange', key_block_version: 'D' }],
  ['TR-34', 'tr-34-aws-transport-review', 'key-transport', 'key-transport-confidentiality', aws,
    { payment_operation: exchange, key_role: 'KRD encryption certificate' }],
  ['TR-34', 'rsa-2048-signature-authenticity@tr-34-aws-signature', 'digital-signature', 'signature-authenticity', aws,
    { payment_operation: exchange, key_role: 'KDH signing certificate', observed_modulus_length: { eq: 2048, unit: 'bits' } },
    'CRQC running Shor’s algorithm'],
  ['DUKPT', 'dukpt-device-key-review', ...derive, aws, { payment_operation: 'Initial key export', dukpt_variant: 'AES' }],
  ['AES DUKPT', 'aes-dukpt-working-key-review', ...derive, 'ANSI X9.24-3-2017',
    { payment_operation: 'Transaction working key derivation', base_key_type: 'AES_256', working_key_type: 'AES_128' }],
  ['ISO 9564', 'iso-9564-1-atm-format-4-review@iso-9564-part-1-atm', ...pin, part, atm],
  [part, 'iso-9564-1-atm-format-4-review', ...pin, part, atm],
  ...[0, 1, 3, 4].map(n => ['ISO PIN block ' + n, 'iso-pin-block-' + n + '-translation-review', ...pin, aws,
    { payment_operation: 'TranslatePinData', pin_block_format: 'ISO-' + n, block_direction: 'outgoing' }]),
  ['ARQC', 'arqc-emv-common-review', 'request-cryptogram-verification', 'transaction-authenticity', aws,
    { payment_operation: verify, major_key_derivation_mode: 'EMV_OPTION_A', session_key_derivation: 'EmvCommon',
      master_key_type: 'TDES_2KEY' }],
  ...[1, 3].map(n => ['iso-9797-1-mac-' + n, 'iso-9797-1-mac-' + n + '-open',
    'message-authentication-code', 'mac-unforgeability', aws, { method_selected: true },
    'An adversary with quantum computing capabilities.', 'to-confirm']),
  ...[1, 2].map(n => ['ARPC', 'arpc-method-' + n + '-review', 'response-cryptogram-generation',
    'issuer-response-authenticity', aws, { payment_operation: verify, response_method: 'ArpcMethod' + n, request_verified: true }]),
];

function decisions(name, observations) {
  const result = lookup(data, name, undefined, 'risk', observations);
  assert.equal(result.identification, 'matched', name);
  return result.entities[0].decisions;
}

test('each payment operation requires the documented context and all observed parameters', () => {
  assert.equal(cases.length, 18);
  for (const [name, id, use, property, protocol, when, threat, expected] of cases) {
    const input = { use, property, protocol, when, ...(threat && { threat }) };
    const rows = decisions(name, input);
    assert.deepEqual(rows.map(r => [r.id, r.applicability]), [[id, 'matched']], name);
    assert.equal(rows[0].status, expected ?? (threat ? 'quantum-vulnerable' : 'to-confirm'), id);
    if (rows[0].status === 'to-confirm') assert.ok(rows[0].question && rows[0].resolution_needed && rows[0].reason, id);
    for (const field of ['protocol', 'use', 'property']) {
      assert.deepEqual(decisions(name, { ...input, [field]: 'different' }), [], id + ' ' + field);
    }
    for (const parameter of Object.keys(when)) {
      const partial = { ...when };
      delete partial[parameter];
      const row = decisions(name, { ...input, when: partial }).find(d => d.id === id);
      assert.equal(row?.applicability, 'conditional', id + ' ' + parameter);
      assert.ok(row.applicability_details.requirements.some(r => r.parameter === parameter), id + ' ' + parameter);
      const wrong = parameter === 'observed_modulus_length' ? { eq: 2049, unit: 'bits' }
        : typeof when[parameter] === 'boolean' ? !when[parameter] : 'other';
      assert.ok(!decisions(name, { ...input, when: { ...when, [parameter]: wrong } }).some(r => r.id === id), id);
    }
    assert.ok(decisions(name).every(row => row.applicability === 'conditional'), name);
  }
});

test('TR-34 stops at the KDH signature and requires a measured modulus and a threat premise', () => {
  const [, id, use, property, protocol, when, threat] = cases.find(row => row[1].endsWith('@tr-34-aws-signature'));
  const call = changes => decisions('TR-34', { use, property, protocol, when, threat, ...changes });
  for (const eq of [2047, 2049, 3072]) {
    assert.deepEqual(call({ when: { ...when, observed_modulus_length: { eq, unit: 'bits' } } }), []);
  }
  assert.deepEqual(call({ when: { ...when, key_role: 'KRD encryption certificate' } }), []);
  assert.deepEqual(call({ threat: 'different' }), []);
  const unresolved = decisions('TR-34', { use, property, protocol, when });
  assert.equal(unresolved[0].applicability, 'conditional');
  assert.equal(unresolved[0].id, id);
  assert.throws(() => call({ when: { ...when, observed_modulus_length: { eq: 256, unit: 'bytes' } } }), /bits/);
});

test('payment guides identify their sources and separate online selectors from offline IC card use', () => {
  const items = Object.values(catalog.items).filter(i => i.group === 'Payments and PINs' && i.entityId);
  const facts = new Map(data.entities.flatMap(e => e.facts.map(f => [f.id, f])));
  assert.equal(items.length, 17);
  assert.deepEqual(items.flatMap(i => i.assessments.map(a => a.id)).sort(), cases.map(c => c[1]).sort());
  for (const { paymentGuide: g, sourceIds } of items) {
    assert.ok(g.operation && g.boundary && g.checks.length >= 2);
    assert.deepEqual(g.sourceIds, [...new Set(g.factIds.flatMap(id => facts.get(id).evidence))]);
    assert.ok(g.sourceIds.every(id => catalog.sources[id]?.url && sourceIds.includes(id)));
  }
  for (const missing of [undefined, []]) {
    assert.equal(paymentGuide('tr-34', id => id === 'tr-34-aws-signature' ? missing : facts.get(id).evidence), undefined);
  }
  const copy = structuredClone(catalog);
  delete copy.items.arqc.paymentGuide;
  assert.throws(() => validateCatalog(copy), /payment guide/);
  const offline = catalog.items['iso-pin-block-2'];
  assert.deepEqual(offline.usedBy, ['iso-9564-1']);
  assert.deepEqual(offline.assessments, []);
  assert.deepEqual(offline.identifiers, []);
  assert.equal(resolveIdentifier(data, { namespace: 'aws.payment.pin-format', value: 'IsoFormat2' }).status, 'unrecognized');
  for (const n of [0, 1, 3, 4]) {
    const result = resolveIdentifier(data, { namespace: 'aws.payment.pin-format', value: 'IsoFormat' + n });
    assert.equal(result.entityId, 'iso-pin-block-' + n);
    assert.deepEqual(result.declared, { pinBlockFormat: 'ISO-' + n });
  }
  for (const n of [1, 2]) {
    const value = 'ArpcMethod' + n;
    const result = resolveIdentifier(data, { namespace: 'aws.payment.arpc-method', value });
    assert.equal(result.entityId, 'arpc');
    assert.deepEqual(result.declared, { responseMethod: value });
    assert.deepEqual(result.factIds, ['arpc-method-' + n]);
    assert.equal(lookup(data, value, 'aws.payment.arpc-method').identification, 'unrecognized');
  }
});
