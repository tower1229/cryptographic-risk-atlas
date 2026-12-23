import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { jsonBytes } from '../../scripts/cli-files.mjs';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { inspectBom, summary } from '../../examples/cyclonedx/adapter.mjs';
import input from '../../examples/cyclonedx/input.cdx.json' with { type: 'json' };
import expected from '../../examples/cyclonedx/expected.json' with { type: 'json' };

const snapshot = publicDataset(buildDataset());
const report = inspectBom(snapshot, input);

test('CBOM identities, unresolved rows and risk coverage remain separate', () => {
  assert.deepEqual(summary(report), expected);
  assert.equal(report.rows.length, 20);
  const [ambiguous, , rsa, , aes, , kem, dsa] = report.rows;
  assert.equal(ambiguous.status, 'ambiguous');
  assert.equal(rsa.identifiers[0].declared.keyLength, 2048);
  assert.deepEqual(rsa.risk.constraints, { when: { signature_hash: 'SHA-256' } });
  assert.ok(rsa.risk.branches.some((b) => b.requirements.some((r) => r.parameter === 'observed_modulus_length')));
  assert.ok(!rsa.risk.branches.some((b) => b.scope.when?.signature_hash === 'SHA-1'));
  assert.equal(aes.identifiers[0].scope, 'primitive');
  assert.equal(dsa.identifiers.length, 2);
  assert.ok(kem.risk.branches[0].requirements.some((r) => r.parameter === 'rbg_strength'));
  for (const row of report.rows) {
    if (row.status !== 'matched') assert.ok(!row.risk);
    else {
      assert.equal(row.risk.branches.length === 0, row.risk.status === 'no-decision');
      for (const branch of row.risk.branches) {
        assert.equal(branch.applicability, 'conditional');
        assert.ok(!Object.hasOwn(branch, 'status'));
        assert.ok(branch.citations.length);
        for (const citation of branch.citations) {
          assert.ok(snapshot.evidence.some(({ id }) => id === citation.source));
        }
      }
    }
  }
});

test('nested CBOM assets retain paths and cannot override conflicts with an asserted rating', () => {
  const [aes, dsa] = [input.components[4], input.components[7]];
  const components = [
    { ...aes, cryptoProperties: { assetType: 'algorithm', algorithmProperties: { mode: 'cbc' } } },
    { ...dsa, cryptoProperties: { assetType: 'algorithm', oid: 123 } },
    { ...aes, cryptoProperties: { assetType: 'related-crypto-material' } },
    { ...dsa, cryptoProperties: { ...dsa.cryptoProperties, algorithmProperties: { nistQuantumSecurityLevel: 2 } } },
  ];
  const nested = inspectBom(snapshot, { ...input, specVersion: '1.7', components: [
    { type: 'library', name: 'container', components },
  ] });
  assert.equal(nested.ignored, 1);
  assert.deepEqual(nested.rows.map((row) => row.status), ['conflict', 'invalid-input', 'unsupported-asset', 'matched']);
  assert.equal(nested.rows[3].pointer, '/components/0/components/3');
  assert.equal(nested.rows[3].risk.status, 'conditional');
});

test('unexpected CBOM envelopes and malformed component lists fail visibly', () => {
  for (const patch of [{ bomFormat: 'other' }, { specVersion: '1.5' }, { components: [null] },
    { components: [{ type: 'library', components: {} }] }]) {
    assert.throws(() => inspectBom(snapshot, { ...input, ...patch }), /CycloneDX|component/);
  }
});

test('a matched branch without applicability_details keeps its status and has no pending requirements', () => {
  // Synthetic scope for exercising the query result shape only.
  const fixture = structuredClone(snapshot);
  const decision = fixture.decisions.find((row) => row.scope.entity === 'ml-kem-768');
  decision.scope = { entity: 'ml-kem-768' };
  const [row] = inspectBom(fixture, { ...input, components: [input.components[6]] }).rows;
  const branch = row.risk.branches.find((item) => item.id === decision.id);
  assert.equal(branch.applicability, 'matched');
  assert.deepEqual(branch.requirements, []);
  assert.equal(branch.status, decision.status);
});

test('scope and namespace are explicit for primitives, families and TLS registrations', () => {
  const rows = summary(report);
  assert.equal(rows[4].scope, 'primitive');
  assert.equal(rows[3].scope, 'family');
  assert.equal(rows[3].entityId, null);
  assert.equal(rows[3].risk, null);
  assert.equal(rows[8].status, 'unrecognized');
  assert.equal(rows[9].status, 'unrecognized');
  assert.equal(rows[18].scope, 'tls-cipher-suite');
  assert.equal(rows[18].risk, 'conditional');
  assert.equal(rows[19].scope, 'tls-group');
  assert.equal(rows[19].risk, 'conditional');
  const [suite, group] = input.components.slice(-2);
  const components = [
    { ...suite, properties: group.properties },
    { ...group, properties: [...suite.properties, ...group.properties] },
    { ...suite, properties: [{ name: 'pqc-risk-db:namespace', value: 'iana.jose.alg' }] },
  ];
  const checked = inspectBom(snapshot, { ...input, components });
  assert.deepEqual(checked.rows.map((row) => row.status), ['unrecognized', 'invalid-input', 'unsupported']);
  assert.ok(checked.rows.every((row) => !row.risk));
});

test('legacy spellings need exact OID, primitive and profile corroboration', () => {
  const cases = [
    ['SHA1', '1.3.14.3.2.26', { primitive: 'hash', parameterSetIdentifier: '160' }, 'sha-1'],
    ['SHA256', '2.16.840.1.101.3.4.2.1', { primitive: 'hash', parameterSetIdentifier: '256' }, 'sha-256'],
    ['SHA512', '2.16.840.1.101.3.4.2.3', { primitive: 'hash', parameterSetIdentifier: '512' }, 'sha-512'],
    ['Ed25519', '1.3.101.112', { primitive: 'signature', curve: 'Edwards25519' }, 'rfc8032-ed25519'],
    ['RSASSA-PSS', '1.2.840.113549.1.1.10', { primitive: 'signature' }, 'rsassa-pss'],
  ];
  for (const [name, oid, fields, expectedId] of cases) {
    const run = (value, algorithmProperties) => inspectBom(snapshot, { ...input, components: [
      { type: 'cryptographic-asset', name, cryptoProperties: {
        assetType: 'algorithm', ...(value && { oid: value }), algorithmProperties,
      } },
    ] }).rows[0];
    const positive = run(oid, fields);
    assert.equal(positive.entityId, expectedId);
    assert.equal(positive.route, 'cbomkit-pair');
    assert.equal(positive.risk.status, 'conditional');
    assert.equal(positive.sources.length, 2);
    for (const invalid of [run(undefined, fields), run('1.2.3', fields), run(oid, {}),
      run(oid, { ...fields, primitive: 'pke' }), run(oid, { ...fields, parameterSetIdentifier: '999' }),
      run(oid, { ...fields, curve: 'Edwards448' }), run(oid, { ...fields, mode: 'cbc' })]) {
      assert.equal(invalid.risk, undefined);
      assert.equal(invalid.entityId, undefined);
    }
  }
});

test('legacy family OIDs cannot promote a component, primitive or family to a deployment', () => {
  const ec = '1.2.840.10045.2.1';
  const aes = '2.16.840.1.101.3.4.1';
  const mac = '1.2.840.113549.2.9';
  const run = (name, oid, algorithmProperties) => inspectBom(snapshot, { ...input, components: [
    { type: 'cryptographic-asset', name, cryptoProperties: { assetType: 'algorithm', oid, algorithmProperties } },
  ] }).rows[0];
  for (const curve of ['secp256r1', 'secp384r1', 'secp521r1']) {
    const name = 'EC-' + curve;
    const row = run(name, ec, { primitive: 'pke', curve });
    assert.equal(row.scope, 'component');
    assert.equal(row.entityId, curve);
    assert.equal(row.identifiers[1].entityId, 'x509-ec-public-key');
    assert.equal(row.identifiers[1].route, 'snapshot');
    assert.equal(row.risk, undefined);
    assert.equal(run(name, ec, { primitive: 'pke' }).status, 'partial');
    assert.equal(run(name, ec, { primitive: 'pke', curve: 'secp256k1' }).status, 'conflict');
    assert.equal(run(name, aes, { primitive: 'pke', curve }).status, 'conflict');
  }
  const block = { primitive: 'block-cipher', parameterSetIdentifier: '128' };
  const cbc = { ...block, mode: 'cbc', padding: 'pkcs5' };
  const gcm = { ...block, primitive: 'ae', mode: 'gcm' };
  for (const [name, fields] of [['AES128', block], ['AES128-CBC-PKCS5', cbc], ['AES128-GCM', gcm]]) {
    const row = run(name, aes, fields);
    assert.equal(row.scope, 'primitive');
    assert.equal(row.entityId, 'aes-128');
    assert.equal(row.declarations.padding, fields.padding);
    assert.equal(row.risk.status, 'conditional');
    assert.ok(row.risk.branches.every((branch) => branch.scope.entity === 'aes-128'));
    for (const key of Object.keys(fields)) {
      const missing = { ...fields };
      delete missing[key];
      assert.equal(run(name, aes, missing).status, 'partial');
      assert.equal(run(name, aes, { ...fields, [key]: 'mismatch' }).status, 'conflict');
    }
    assert.equal(run(name, ec, fields).status, 'conflict');
  }
  assert.equal(run('AES', aes, block).entityId, undefined);
  const row = run('HMAC-SHA256', mac, { primitive: 'mac' });
  assert.equal(row.scope, 'family');
  assert.equal(row.entityId, 'hmac');
  assert.deepEqual(row.risk.constraints, { when: { hash_algorithm: 'SHA-256' } });
  assert.equal(row.risk.status, 'conditional');
  for (const parameter of ['mac_tag_length', 'secret_key_length', 'secret_key_origin']) {
    assert.ok(row.risk.branches[0].requirements.some((r) => r.parameter === parameter));
  }
  assert.equal(run('HMAC-SHA256', '1.2.840.113549.2.11', { primitive: 'mac' }).status, 'conflict');
  assert.equal(run('HMAC-SHA256', mac, { primitive: 'hash' }).status, 'conflict');
});

test('CBOM CLI checks exact snapshot bytes and emits one complete report for a file or stdin', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'cbom-cli-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const file = join(directory, 'public.json');
  const bytes = jsonBytes(snapshot);
  writeFileSync(file, bytes);
  const run = (stdin, ...args) => spawnSync(process.execPath, ['examples/cyclonedx/run.mjs', file, ...args],
    { input: stdin, encoding: 'utf8' });
  const ok = run(jsonBytes(input), '-', '--summary');
  assert.equal(ok.status, 0, ok.stderr);
  assert.deepEqual(JSON.parse(ok.stdout), expected);
  const full = run('', 'examples/cyclonedx/input.cdx.json');
  assert.equal(full.status, 0, full.stderr);
  assert.deepEqual(JSON.parse(full.stdout), JSON.parse(JSON.stringify(report)));
  function rejects(stdin, pattern, ...args) {
    const result = run(stdin, ...args);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, pattern);
    assert.doesNotMatch(result.stderr, /private-fragment/);
  }
  rejects('private-fragment', /Invalid CBOM JSON/, '-');
  rejects(Buffer.from([0xff]), /utf-8/i, '-');
  rejects(jsonBytes({ ...input, specVersion: '1.5' }), /CycloneDX/, '-');
  rejects(jsonBytes({ ...input, components: [...input.components, null] }), /component type/, '-');
  rejects(jsonBytes({ ...input, components: [...input.components, { type: 'cryptographic-asset' }] }),
    /Invalid cryptographic asset at \/components\/20/, '-', '--summary');
  rejects('', /Usage/, '-', '--unknown');
  writeFileSync(file, Buffer.concat([bytes, Buffer.from(' ')]));
  rejects(jsonBytes(input), /Unapproved public snapshot/, '-');
  rejects('', /Unapproved public snapshot/, 'examples/cyclonedx/input.cdx.json');
});
