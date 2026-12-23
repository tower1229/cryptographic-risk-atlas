import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';

const snapshot = publicDataset(buildDataset());

function identity(value, expected, namespace, coverage = 'no-decision') {
  const r = lookup(snapshot, value, namespace);
  assert.equal(r.identification, 'matched', value);
  assert.deepEqual(r.entities.map(e => e.id), [expected]);
  assert.equal(r.entities[0].decision_coverage, coverage, value);
  assert.ok(r.evidence.length);
}

test('key wrap OIDs and X.509 signatures distinguish wrapping mode and certificate role', () => {
  identity('AES-KW', 'aes-kw', undefined, 'conditional');
  identity('AES-KWP', 'aes-kwp', undefined, 'conditional');
  for (const [n, bits] of [128, 192, 256].entries()) {
    const oid = '2.16.840.1.101.3.4.1.';
    identity(oid + (5 + n * 20), 'aes-kw', 'asn1.oid', 'conditional');
    identity(oid + (8 + n * 20), 'aes-kwp', 'asn1.oid', 'conditional');
    identity('id-aes' + bits + '-wrap-pad', 'aes-kwp', undefined, 'conditional');
  }
  for (const [n, bits] of [256, 384, 512].entries()) {
    const id = 'x509-ecdsa-with-sha' + bits;
    identity('ecdsa-with-SHA' + bits, id, undefined, 'conditional');
    identity('1.2.840.10045.4.3.' + (2 + n), id, 'asn1.oid', 'conditional');
  }
  assert.equal(lookup(snapshot, 'RSA-3072').identification, 'unrecognized');
  assert.equal(lookup(snapshot, '1.2.840.10045.4.3.2', 'iana.tls-supported-groups').identification, 'unrecognized');
});

test('the five RFC 9846 suite registrations resolve separately from key exchange and authentication', () => {
  const names = ['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256',
    'TLS_AES_128_CCM_SHA256', 'TLS_AES_128_CCM_8_SHA256'];
  for (const [n, name] of names.entries()) {
    const id = name.toLowerCase().replaceAll('_', '-');
    identity(name, id, undefined, 'conditional');
    identity('0x13,0x0' + (n + 1), id, 'iana.tls-cipher-suites', 'conditional');
  }
});

test('payment labels distinguish formats, editions, key management and response direction', () => {
  for (const [name, id] of [
    ['TR-31', 'tr-31'], ['X9.143', 'x9-143'], ['TR-34', 'tr-34'], ['DUKPT', 'dukpt'],
    ['AES DUKPT', 'aes-dukpt'], ['ISO 9564', 'iso-9564'], ['ISO 9564-1:2017', 'iso-9564-1'],
    ['ARQC', 'arqc'], ['ARPC', 'arpc'],
  ]) identity(name, id, undefined, 'conditional');
  for (const i of [0, 1, 3, 4]) {
    identity('ISO PIN block ' + i, 'iso-pin-block-' + i, undefined, 'conditional');
    assert.equal(lookup(snapshot, 'IsoFormat' + i, 'aws.payment.pin-format').identification, 'unrecognized');
  }
  identity('ISO PIN block 2', 'iso-pin-block-2');
  assert.equal(lookup(snapshot, 'IsoFormat2', 'aws.payment.pin-format').identification, 'unrecognized');
});

test('named curves and AES-GCM parameters are separate identities with no implicit operation', () => {
  for (const name of ['Curve25519', 'Curve448']) identity(name, name.toLowerCase(), undefined, 'conditional');
  identity('BN254', 'bn254');
  for (const [bits, suffix] of [[256, 7], [384, 11], [512, 13]]) {
    identity('1.3.36.3.3.2.8.1.1.' + suffix, 'brainpoolp' + bits + 'r1', 'asn1.oid', 'conditional');
  }
  assert.equal(lookup(snapshot, 'curveSM2').identification, 'restricted');
  identity('41', 'curve-sm2', 'iana.tls-supported-groups', 'conditional');
  assert.equal(lookup(snapshot, 'alt_bn128').identification, 'unrecognized');
  identity('AES-GCM', 'aes-gcm');
  identity('2.16.840.1.101.3.4.1.6', 'aes-128-gcm', 'asn1.oid', 'conditional');
  identity('2.16.840.1.101.3.4.1.26', 'aes-192-gcm', 'asn1.oid', 'conditional');
});
