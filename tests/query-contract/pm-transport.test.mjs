import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';

const snapshot = publicDataset(buildDataset());

function checkIdentity(value, namespace, id, evidenceId, observations = {}, conditional = []) {
  if (id.startsWith('tls-ecdhe-')) conditional = [id + '-agreement-decision'];
  const result = lookup(snapshot, value, namespace, 'full', observations);
  assert.equal(result.status, 'matched', value);
  assert.equal(result.identification, 'matched', value);
  assert.deepEqual(result.entities.map((entity) => entity.id), [id], value);
  const [entity] = result.entities;
  assert.equal(entity.decision_coverage, conditional.length ? 'conditional' : 'no-decision', value);
  assert.deepEqual(entity.decisions.map(d => [d.id, d.applicability]),
    conditional.map(decision => [decision, 'conditional']), value);
  assert.deepEqual(entity.bindings, [], value);
  assert.ok(result.evidence.some((source) => source.id === evidenceId && source.url.startsWith('https://')), value);
  return { result, entity };
}

test('TLS 1.2 AES-GCM suites resolve by canonical name, exact IANA byte pair and OpenSSL name', () => {
  const suites = [
    ['TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', '0xC0,0x2B', 'ECDHE-ECDSA-AES128-GCM-SHA256'],
    ['TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', '0xC0,0x2C', 'ECDHE-ECDSA-AES256-GCM-SHA384'],
    ['TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', '0xC0,0x2F', 'ECDHE-RSA-AES128-GCM-SHA256'],
    ['TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', '0xC0,0x30', 'ECDHE-RSA-AES256-GCM-SHA384'],
  ];
  for (const [name, code, openssl] of suites) {
    const id = name.toLowerCase().replaceAll('_', '-');
    const { entity, result } = checkIdentity(
      name, undefined, id, 'iana-tls-cipher-suites-ecdhe-aes-gcm', { protocol: 'TLS 1.2' },
    );
    checkIdentity(code, 'iana.tls-cipher-suites', id, 'iana-tls-cipher-suites-ecdhe-aes-gcm');
    checkIdentity(openssl, 'openssl.cipher', id, 'openssl-ciphers-ecdhe-aes-gcm');
    checkIdentity(openssl, undefined, id, 'openssl-ciphers-ecdhe-aes-gcm');
    for (const suffix of ['record-protection', 'prf', 'key-exchange-and-authentication']) {
      assert.ok(entity.definitions.some(({ fact, applicability }) =>
        fact === id + '-' + suffix && applicability === 'matched'), suffix);
    }
    assert.ok(result.evidence.some(({ id }) => id === 'rfc5289-tls-ecdhe-aes-gcm'));
    assert.ok(result.evidence.some(({ id }) => id === 'rfc8422-tls-ecdhe-authentication'));
    const otherProtocol = lookup(snapshot, name, undefined, 'full', { protocol: 'TLS 1.3' });
    assert.equal(otherProtocol.status, 'matched');
    assert.equal(otherProtocol.entities[0].decision_coverage, 'excluded');
    assert.ok(!otherProtocol.entities[0].definitions.some(({ fact }) => fact === id + '-prf'));
    assert.equal(lookup(snapshot, openssl, 'iana.tls-cipher-suites').status, 'unrecognized');
  }
  assert.equal(lookup(snapshot, '0x00,0x2F', 'iana.tls-cipher-suites').entities[0].id,
    'tls-rsa-with-aes-128-cbc-sha');
});

test('SSH signature and key exchange names resolve with independent scopes and sources', () => {
  const methods = [
    ['rsa-sha2-256', 'ssh-rsa-sha2-256', 'pubkey', 'digital-signature', 'rfc8332-rsa-key-format'],
    ['rsa-sha2-512', 'ssh-rsa-sha2-512', 'pubkey', 'digital-signature', 'rfc8332-rsa-key-format'],
    ['ssh-ed25519', 'ssh-ed25519', 'pubkey', 'digital-signature', 'rfc8709-ssh-ed25519'],
    ['curve25519-sha256', 'ssh-curve25519-sha256', 'kex', 'ssh-key-exchange', 'rfc8731-ssh-curve25519-sha256'],
  ];
  for (const [name, id, registry, use, evidenceId] of methods) {
    const namespace = 'iana.ssh.' + registry;
    const observations = { protocol: 'SSH', use };
    const cases = name === 'ssh-ed25519' ? ['ssh-ed25519-host-signature-decision', 'ssh-ed25519-user-signature-decision']
      : name.startsWith('rsa-sha2-') ? ['host-short', 'host', 'user-short', 'user'].map(role => id + '-' + role + '-decision') : [];
    const { entity, result } = checkIdentity(name, namespace, id, evidenceId, observations, cases);
    checkIdentity(name, undefined, id, evidenceId, observations, cases);
    assert.ok(entity.definitions.some(({ fact, applicability }) => applicability === 'matched' &&
      result.facts.some((entry) => entry.id === fact && entry.evidence.includes(evidenceId))));
    const wrongNamespace = registry === 'kex' ? 'iana.ssh.pubkey' : 'iana.ssh.kex';
    assert.equal(lookup(snapshot, name, wrongNamespace).status, 'unrecognized', name);
  }
  checkIdentity('curve25519-sha256@libssh.org', undefined, 'ssh-curve25519-sha256', 'rfc8731-ssh-curve25519-sha256',
    {}, ['ssh-curve25519-sha256-selected-ecdh-decision']);
  assert.equal(lookup(snapshot, 'curve25519-sha256@libssh.org', 'iana.ssh.kex').status, 'unrecognized');
  assert.deepEqual(lookup(snapshot, 'ssh-rsa').entities.map(({ id }) => id), ['ssh-rsa']);
});
