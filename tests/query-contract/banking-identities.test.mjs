import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';

const snapshot = publicDataset(buildDataset());

function identity(value, expected, namespace) {
  const r = lookup(snapshot, value, namespace);
  assert.equal(r.identification, 'matched', value);
  assert.deepEqual(r.entities.map(e => e.id), [expected]);
  assert.equal(r.entities[0].decision_coverage, 'no-decision');
  assert.ok(r.evidence.length);
}

test('payment labels distinguish formats, editions, key management and response direction', () => {
  for (const [name, id] of [
    ['TR-31', 'tr-31'], ['X9.143', 'x9-143'], ['TR-34', 'tr-34'], ['DUKPT', 'dukpt'],
    ['AES DUKPT', 'aes-dukpt'], ['ISO 9564', 'iso-9564'], ['ISO 9564-1:2017', 'iso-9564-1'],
    ['ARQC', 'arqc'], ['ARPC', 'arpc'],
  ]) identity(name, id);
  for (const i of [0, 1, 3, 4]) identity('ISO PIN block ' + i, 'iso-pin-block-' + i);
  assert.equal(lookup(snapshot, 'ISO PIN block 2').identification, 'unrecognized');
});

test('named curves and AES-GCM parameters are separate identities with no implicit operation', () => {
  for (const name of ['Curve25519', 'Curve448', 'BN254']) identity(name, name.toLowerCase());
  for (const [bits, suffix] of [[256, 7], [384, 11], [512, 13]]) {
    identity('1.3.36.3.3.2.8.1.1.' + suffix, 'brainpoolp' + bits + 'r1', 'asn1.oid');
  }
  assert.equal(lookup(snapshot, 'curveSM2').identification, 'restricted');
  identity('41', 'curve-sm2', 'iana.tls-supported-groups');
  assert.equal(lookup(snapshot, 'alt_bn128').identification, 'unrecognized');
  identity('AES-GCM', 'aes-gcm');
  identity('2.16.840.1.101.3.4.1.6', 'aes-128-gcm', 'asn1.oid');
  identity('2.16.840.1.101.3.4.1.26', 'aes-192-gcm', 'asn1.oid');
});
