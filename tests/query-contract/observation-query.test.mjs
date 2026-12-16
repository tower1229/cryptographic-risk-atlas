import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { assembleDataset, buildDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { casesFor, lookup } from '../../scripts/lookup.mjs';
import { rebuildObservationBaseline } from '../../scripts/release/rebuild-observation-baseline.mjs';
import { rebuildT1 } from '../../scripts/release/rebuild-snapshot.mjs';

const full = buildDataset();
const built = publicDataset(full);
const temp = mkdtempSync(join(tmpdir(), 'pqc-observation-query-'));
after(() => rmSync(temp, { recursive: true, force: true }));

function saveFixture(name, snapshot) {
  const path = join(temp, name + '.json');
  writeFileSync(path, JSON.stringify(snapshot, null, 2) + '\n');
  return path;
}

function load(path) {
  const snapshot = JSON.parse(readFileSync(path));
  assertPublicSnapshot(snapshot);
  return snapshot;
}

const afterPath = process.env.PQC_OBSERVATION_AFTER ?? saveFixture('public-from-source', built);
const snapshot = load(afterPath);
const query = (name, namespace, observations) => lookup(snapshot, name, namespace, 'risk', observations);
const byId = (rows, id) => rows.find((row) => row.id === id);
const first = (answer) => answer.entities[0];
const bits = (n) => ({ eq: n, unit: 'bits' });
const signature = { use: 'digital-signature', property: 'signature-authenticity' };
const collision = { use: 'digital-signature', property: 'collision-resistance' };
const quantum = 'CRQC running Shor’s algorithm';
const jose = 'iana.jose.alg';
const family = 'ml-kem';
const domainId = 'ml-kem-parameter-set-domain';

function cli(path, ...args) {
  return JSON.parse(execFileSync(process.execPath,
    ['scripts/lookup.mjs', '--snapshot', path, '--view', 'risk', ...args]));
}

function referenceExample(name) {
  const output = execFileSync(process.execPath,
    ['examples/reference-lookup.mjs', name, '--snapshot', afterPath], { encoding: 'utf8' });
  return output.trimEnd().split('\n').map(JSON.parse);
}

test('data contract example passes typed ML-DSA-44 inputs to the reference CLI', () => {
  const rows = referenceExample('ml-dsa-44').map(first);
  assert.deepEqual(rows.map((row) => row.decision_coverage), ['matched', 'excluded', 'conditional']);
  const [matched, excluded, conditional] = rows;
  assert.deepEqual(matched.decisions.map(({ status, applicability }) => [status, applicability]),
    [['quantum-safe', 'matched']]);
  assert.deepEqual(matched.definitions.find(({ fact }) => fact === 'ml-dsa-44-category-2'),
    { fact: 'ml-dsa-44-category-2', applicability: 'matched' });
  assert.deepEqual(excluded.decisions, []);
  assert.deepEqual(conditional.decisions[0].applicability_details.requirements.map(({ parameter }) => parameter),
    ['signature_interface', 'keygen_rbg_approved_and_compliant']);
});

test('integration guide example passes ML-KEM-768 observations to the reference CLI', () => {
  const answers = referenceExample('ml-kem-768');
  const rows = answers.map(first);
  assert.deepEqual(rows.map((row) => row.id), Array(4).fill('ml-kem-768'));
  assert.deepEqual(rows.map((row) => row.decision_coverage), ['matched', 'conditional', 'invalid-parameter', 'matched']);
  assert.equal(rows[0].parameter_checks.find(({ parameter }) => parameter === 'k').result, 'consistent');
  assert.equal(rows[2].parameter_checks.find(({ parameter }) => parameter === 'k').result, 'conflict');
  assert.deepEqual(rows[2].decisions, []);
  assert.deepEqual(answers[3].unchecked_parameters, ['asset_tag']);
  assert.equal(answers[3].observation_checks.k, undefined);
});

test('A1 OpenSSL, IANA and canonical names cite one suite definition', () => {
  const id = 'tls-rsa-with-aes-256-cbc-sha';
  const definition = id + '-definition';
  for (const [name, namespace] of [
    ['AES256-SHA', 'openssl.cipher'], ['0x00,0x35', 'iana.tls-cipher-suites'],
    ['TLS_RSA_WITH_AES_256_CBC_SHA'], ['AES256-SHA'], [id],
  ]) {
    const answer = query(name, namespace);
    const row = first(answer);
    assert.equal(answer.identification, 'matched');
    assert.equal(row.id, id);
    assert.equal(row.decision_coverage, 'conditional');
    assert.deepEqual(row.decisions.map((d) => d.decision), ['tls-rsa-kt-crqc-premaster-decision']);
    assert.ok(row.decisions[0].applicability_details.requirements.some((r) =>
      r.parameter === 'static_rsa_key_transport_negotiated'));
    assert.ok(byId(answer.facts, definition).evidence.includes('openssl-ciphers-static-rsa-names'));
    assert.ok(byId(answer.evidence, 'openssl-ciphers-static-rsa-names').locator);
  }
  assert.equal(query('AES256-SHA', 'iana.tls-cipher-suites').identification, 'unrecognized');
});

test('TLS static RSA projects only premaster confidentiality, subject to handshake evidence and CRQC', () => {
  const when = {
    static_rsa_key_transport_negotiated: true,
    encrypted_premaster_secret_obtained: true,
    matching_server_rsa_public_key_obtained: true,
  };
  const observations = {
    protocol: 'TLS 1.2', threat: quantum, when: { ...when, observed_modulus_length: bits(2048) },
  };
  const suite = (obs) => first(query('AES256-SHA', 'openssl.cipher', obs));
  const [projection] = suite(observations).decisions;
  assert.equal(projection.applicability, 'matched');
  assert.deepEqual(projection.criteria, ['M-QV-001']);
  assert.equal(projection.scope.property, 'key-transport-confidentiality');
  assert.ok(projection.citations.some(({ source }) => source === 'nist-ir8547-key-establishment'));
  const direct = first(query('tls-rsa-key-transport', undefined, {
    ...observations, use: projection.scope.use, property: projection.scope.property,
  }));
  assert.deepEqual(direct.decisions.map((d) => [d.id, d.applicability]), [[projection.decision, 'matched']]);
  for (const code of ['0x00,0x2F', '0x00,0x35', '0x00,0x3B']) {
    const named = (obs) => first(query(code, 'iana.tls-cipher-suites', obs));
    assert.deepEqual(named().decisions.map((d) => [d.decision, d.applicability]), [[projection.decision, 'conditional']]);
    assert.deepEqual(named(observations).decisions.map((d) => [d.decision, d.applicability]), [[projection.decision, 'matched']]);
    assert.deepEqual(named({ ...observations, property: 'record-confidentiality' }).decisions, []);
  }
  const nullRecords = first(query('tls-null-encryption-record-protection', undefined, {
    use: 'tls-null-record-protection', property: 'record-confidentiality',
  }));
  assert.deepEqual(nullRecords.decisions.map((d) => [d.status, d.criteria]), [['weak', ['R16-C']]]);

  for (const field of Object.keys(when)) {
    const incomplete = { ...observations.when };
    delete incomplete[field];
    assert.equal(suite({ ...observations, when: incomplete }).decision_coverage, 'conditional');
    assert.deepEqual(suite({ ...observations, when: { ...observations.when, [field]: false } }).decisions, []);
  }
  assert.equal(suite({ ...observations, when }).decision_coverage, 'conditional');
  assert.deepEqual(suite({ ...observations, when: { ...when, observed_modulus_length: bits(2047) } }).decisions, []);
  assert.equal(suite({ ...observations, when: { ...when, observed_modulus_length: bits(3072) } }).decision_coverage, 'matched');
  for (const conflict of [
    { protocol: 'TLS 1.3' }, { property: 'record-confidentiality' },
    { property: 'rsa-private-key-signing-oracle' }, { use: 'digital-signature' },
    { threat: 'classical adversary' },
  ]) {
    assert.deepEqual(suite({ ...observations, ...conflict }).decisions, []);
  }
});

test('A2 a bare Ed25519 is ambiguous between RFC 8032 and JWS, and only the selected SHA-1 digest gets the collision verdict', () => {
  const joseAnswer = query('Ed25519', jose, signature);
  assert.equal(joseAnswer.identification, 'matched');
  assert.equal(first(joseAnswer).id, 'jose-ed25519');
  assert.ok(first(joseAnswer).decisions.length);
  assert.ok(first(joseAnswer).decisions.every((d) => d.scope.protocol === 'JWS'));
  const bare = query('Ed25519', undefined, signature);
  assert.equal(bare.identification, 'ambiguous');
  assert.deepEqual(bare.entities.map((entity) => entity.id).sort(), ['jose-ed25519', 'rfc8032-ed25519']);
  assert.deepEqual(bare.entities.flatMap((entity) => entity.decisions), []);
  assert.equal(query('Ed25519', 'iana.tls-cipher-suites').identification, 'unrecognized');

  for (const hash of ['SHA-1', 'SHA-256']) {
    const answer = query('RSASSA-PKCS1-v1_5', undefined, {
      ...collision, when: { signature_hash: hash, observed_modulus_length: bits(2048) },
    });
    assert.equal(answer.query.observations.when.signature_hash, hash);
    const row = first(answer);
    if (hash === 'SHA-1') {
      const [weak] = row.decisions;
      assert.equal(weak.applicability, 'matched');
      assert.equal(weak.decision, 'sha1-signature-r16-a');
      assert.equal(weak.scope.when.signature_hash, hash);
      assert.ok(weak.citations.some(({ source }) => source === 'rfc8017-rsassa-pkcs1-v1-5'));
      assert.ok(weak.citations.some(({ source }) => source === 'nist-sp800-57pt1r5-sha1-signature-strength'));
    } else {
      assert.deepEqual(row.decisions, []);
      assert.equal(row.decision_coverage, 'excluded');
      assert.ok(!answer.evidence.some(({ id }) => id === 'nist-sp800-57pt1r5-sha1-signature-strength'));
    }
  }
  const unspecified = first(query('RSASSA-PKCS1-v1_5', undefined, collision));
  assert.ok(unspecified.decisions.some((d) => d.applicability_details?.requirements.some((t) => t.parameter === 'signature_hash')));
  assert.equal(query('sha1WithRSAEncryption').identification, 'unrecognized');
  const sha256 = query('sha256WithRSAEncryption', undefined, collision);
  assert.equal(sha256.identification, 'matched');
  assert.deepEqual(first(sha256).decisions, []);
});

test('A2 synthetic cross-namespace homonyms stay ambiguous without a namespace', () => {
  const docs = publicAuthorRecords(structuredClone(snapshot));
  const { record } = docs.find(({ record }) => record.id === 'jose-ed25519');
  const other = structuredClone(record);
  other.id = 'synthetic-ed25519';
  other.facts = [{ ...other.facts[0], id: 'fixture-ed25519-registration', scope: { entity: other.id } }];
  other.identifiers = [{ namespace: 'fixture.other', value: 'Ed25519', facts: [other.facts[0].id] }];
  delete other.institutional_stances;
  docs.push({ path: other.id, collection: 'reviewed', record: other });
  const fixture = load(saveFixture('synthetic-homonyms', publicDataset(assembleDataset(docs))));
  const ambiguous = lookup(fixture, 'Ed25519', undefined, 'risk', { ...signature, protocol: 'JWS' });
  assert.equal(ambiguous.identification, 'ambiguous');
  assert.deepEqual(ambiguous.entities.flatMap((entity) => entity.decisions), []);
  assert.equal(first(lookup(fixture, 'Ed25519', jose)).id, 'jose-ed25519');
  other.identifiers[0].namespace = jose;
  assert.throws(() => assembleDataset(docs), /duplicate identifier iana.jose.alg\/Ed25519/);
});

test('A3 the same RS256 rule accepts 1024, requests an unknown modulus and excludes 2048', () => {
  const result = (modulus, threat) => first(query('RS256', jose, {
    ...signature, ...(threat && { threat }), ...(modulus && { when: { observed_modulus_length: bits(modulus) } }),
  }));
  const shortId = 'rsa-short-sig-r16-a';
  const quantumId = 'rsa-2048-signature-authenticity';
  const short = result(1024);
  assert.deepEqual(short.decisions.map((d) => [d.decision, d.status, d.applicability]), [[shortId, 'weak', 'matched']]);
  assert.ok(short.decisions[0].path);
  const unknown = result();
  assert.deepEqual(unknown.decisions.find((d) => d.decision === shortId).applicability_details.requirements,
    [{ field: 'when', parameter: 'observed_modulus_length', predicate: { lt: 2048, unit: 'bits' } }]);
  assert.ok(unknown.decisions.find((d) => d.decision === quantumId).applicability_details.requirements.some((t) =>
    t.field === 'threat' && t.predicate === quantum));
  const long = result(2048);
  assert.ok(long.excluded_decisions.some((d) => d.decision === shortId && !d.applicability_details));
  assert.deepEqual(long.decisions[0].applicability_details.requirements, [{ field: 'threat', predicate: quantum }]);
  assert.equal(result(2048, quantum).decisions[0].applicability, 'matched');
  assert.equal(first(query('RS256', jose, { when: { observed_modulus_length: bits(1024) } })).decision_coverage, 'matched');
  for (const row of [short, unknown, long]) {
    assert.deepEqual(row.parameters.find((p) => p.name === 'required_modulus_length').value, { ge: 2048, unit: 'bits' });
    assert.ok(row.parameters.every((p) => p.name !== 'observed_modulus_length'));
  }
});

test('A3/A7 both CLI options and query APIs reject impossible observed RSA lengths', () => {
  const options = ['scripts/lookup.mjs', '--snapshot', afterPath, '--view', 'risk'];
  const selector = ['RS256', jose];
  const error = /observed_modulus_length must be an exact positive safe integer in bits/;
  const when = (modulus) => ({ when: { observed_modulus_length: modulus } });
  function rejectsCli(...input) {
    const result = spawnSync(process.execPath, [...options, ...input, ...selector], { encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, error);
  }

  for (const size of [0, -1, 1024.5, Number.MAX_SAFE_INTEGER + 1]) {
    const modulus = bits(size);
    rejectsCli(`--modulus=${size}`);
    rejectsCli('--param', `observed_modulus_length=${JSON.stringify(modulus)}`);
    assert.throws(() => query(...selector, when(modulus)), error);
    assert.throws(() => casesFor(snapshot, 'jose-rs256', when(modulus)), error);
  }
  const octets = { eq: 1024, unit: 'octets' };
  rejectsCli('--param', `observed_modulus_length=${JSON.stringify(octets)}`);
  assert.throws(() => query(...selector, when(octets)), error);
  assert.throws(() => query(...selector, when(1024)), error);
  const short = cli(afterPath, '--modulus', '1024', ...selector);
  assert.deepEqual(cli(afterPath, '--param', 'observed_modulus_length={"eq":1024,"unit":"bits"}', ...selector), short);
  assert.deepEqual(query(...selector, when(bits(1024))), short);
  assert.equal(first(short).decisions[0].decision, 'rsa-short-sig-r16-a');
  assert.equal(first(short).decisions[0].applicability, 'matched');
  const otherQuantity = cli(afterPath, '--modulus', '1024', '--param', 'other_quantity={"eq":0.5,"unit":"count"}', ...selector);
  assert.deepEqual(first(otherQuantity).decisions, first(short).decisions);
});

test('A4 the official ML-KEM family domain and the existing variant survive JSON reload', () => {
  const valid = first(query('ML-KEM-768'));
  assert.equal(valid.id, 'ml-kem-768');
  const variantDecision = byId(valid.decisions, 'ml-kem-768-qs');
  assert.equal(variantDecision.applicability, 'conditional');
  const { use, property, threat, conditions } = variantDecision.scope;
  assert.equal(first(query('ML-KEM-768', undefined, { use, property, threat, conditions, when: { rbg_strength: bits(192) } }))
    .decisions[0].applicability, 'matched');
  const invalid = query('ML-KEM-999');
  assert.equal(first(invalid).decision_coverage, 'invalid-parameter');
  assert.deepEqual(first(invalid).parameter_checks, [{
    fact: domainId, parameter: 'parameter_set', value: 'ML-KEM-999', applicability: 'matched', result: 'invalid',
  }]);
  assert.deepEqual(byId(invalid.facts, domainId).parameter_domain.allowed_values, ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']);
  assert.match(byId(invalid.evidence, 'fips203-parameter-sets').locator, /§8.*Table 2/);
  assert.ok(snapshot.evidence_usage['fips203-parameter-sets'].facts.includes(domainId));
  assert.deepEqual(byId(byId(full.entities, family).facts, domainId), byId(invalid.facts, domainId));
  assert.equal(first(query(family, undefined, { when: { parameter_set: 'ML-KEM-768' } })).parameter_checks[0].result, 'allowed');
  assert.equal(first(query(family, undefined, { when: { parameter_set: 'ML-KEM-999' } })).decision_coverage, 'invalid-parameter');
  assert.equal(query('ML-KEM-999', 'iana.jose.alg').identification, 'unrecognized');
  assert.equal(query('ML-KEM-768-with-X25519').identification, 'unrecognized');
});

test('A4 a selected ML-KEM variant checks both the family domain and its fixed parameter set', () => {
  const variant = 'ml-kem-768';
  const { use, property, threat, conditions } = byId(snapshot.decisions, variant + '-qs').scope;
  const selectors = ['--use', use, '--property', property, '--threat', threat, '--condition', conditions[0],
    '--param', 'rbg_strength={"eq":192,"unit":"bits"}'];
  for (const [supplied, expectedChecks] of [
    ['ML-KEM-999', ['invalid']],
    ['ML-KEM-512', ['allowed', 'conflict']],
    ['ML-KEM-768', ['allowed']],
  ]) {
    const observations = { use, property, threat, conditions, when: { rbg_strength: bits(192), parameter_set: supplied } };
    const answer = cli(afterPath, ...selectors, '--param', `parameter_set=${supplied}`, 'ML-KEM-768');
    assert.deepEqual(answer, query('ML-KEM-768', undefined, observations));
    const row = first(answer);
    assert.equal(row.id, variant);
    assert.deepEqual(row.parameter_checks.map((check) => check.result), expectedChecks);
    assert.equal(row.parameter_checks[0].fact, domainId);
    assert.equal(byId(answer.facts, domainId).scope.entity, family);
    assert.match(byId(answer.evidence, 'fips203-parameter-sets').locator, /§8.*Table 2/);
    if (supplied === 'ML-KEM-768') {
      assert.equal(row.decision_coverage, 'matched');
      assert.deepEqual(row.decisions.map((decision) => [decision.id, decision.applicability, decision.status]),
        [[variant + '-qs', 'matched', 'quantum-safe']]);
      assert.equal(casesFor(snapshot, variant, observations)[0].id, variant + '-qs');
    } else {
      assert.equal(row.decision_coverage, 'invalid-parameter');
      assert.deepEqual(row.decisions, []);
      assert.deepEqual(casesFor(snapshot, variant, observations), []);
      if (supplied === 'ML-KEM-512') {
        const [, conflict] = row.parameter_checks;
        assert.equal(conflict.expected, 'ML-KEM-768');
        assert.equal(conflict.fact, variant + '-parameter-set');
        assert.equal(byId(answer.facts, conflict.fact).relation.reuse, false);
      }
    }
  }

  for (const canonical of ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']) {
    const own = first(query(canonical, undefined, { when: { parameter_set: canonical } }));
    assert.deepEqual(own.parameter_checks.map(({ fact, result }) => [fact, result]), [[domainId, 'allowed']]);
  }
});

function withDomain(change) {
  const docs = publicAuthorRecords(structuredClone(snapshot));
  const { record } = docs.find(({ record }) => record.id === family);
  change(record.facts[0], record);
  return publicDataset(assembleDataset(docs));
}

test('A4 synthetic boundaries enforce shape, source lineage and overlapping complete domains', () => {
  const open = withDomain((fact) => { fact.parameter_domain.exhaustive = false; });
  const openPath = saveFixture('synthetic-open-domain', open);
  const openResult = first(cli(openPath, 'ML-KEM-999'));
  assert.equal(openResult.decision_coverage, 'unresolved-identity');
  assert.equal(openResult.parameter_checks[0].result, 'unknown');
  const openVariant = first(cli(openPath, '--param', 'parameter_set=ML-KEM-999', 'ML-KEM-768'));
  assert.deepEqual(openVariant.parameter_checks.map((check) => check.result), ['unknown', 'conflict']);
  assert.deepEqual(openVariant.decisions, []);

  const scoped = withDomain((fact) => { fact.scope.protocol = 'FIXTURE'; });
  assert.equal(first(lookup(scoped, 'ML-KEM-999')).parameter_checks[0].result, 'conditional');
  assert.deepEqual(first(lookup(scoped, 'ML-KEM-999', undefined, 'risk', { protocol: 'TLS' })).parameter_checks, []);

  for (const values of [[], ['ML-KEM-768', 'ML-KEM-768'], ['ML-KEM-768', 768], [' ']]) {
    assert.throws(() => withDomain((fact) => { fact.parameter_domain.allowed_values = values; }), /allowed_values/);
  }
  assert.throws(() => withDomain((fact) => { delete fact.parameter_domain.exhaustive; }), /exhaustive/);
  assert.throws(() => withDomain((fact) => { fact.evidence = []; }), /evidence/);
  assert.throws(() => withDomain((fact) => { fact.evidence = ['fixture-missing-source']; }), /missing evidence reference/);
  const competing = (fact, owner, scope) => owner.facts.push({ ...structuredClone(fact), id: 'fixture-competing-domain',
    scope, parameter_domain: { ...fact.parameter_domain, allowed_values: ['ML-KEM-768'] } });
  assert.throws(() => withDomain((fact, owner) => competing(fact, owner, fact.scope)), /conflicting exhaustive parameter domains/);
  assert.doesNotThrow(() => withDomain((fact, owner) => {
    fact.scope.protocol = 'FIXTURE-A';
    competing(fact, owner, { entity: family, protocol: 'FIXTURE-B' });
  }));
});

test('A5 X25519MLKEM768 has independent scoped component provenance and the SSH hybrid resolves to its own methods', () => {
  const known = query('4588', 'iana.tls-supported-groups');
  const row = first(known);
  assert.equal(row.id, 'tls-x25519mlkem768');
  assert.equal(row.decision_coverage, 'conditional');
  assert.deepEqual(row.decisions.map((decision) => decision.status), ['to-confirm']);
  assert.deepEqual(row.bindings.map((p) => [p.target, p.reuse, p.scope.protocol]).sort(),
    [['ml-kem-768', false, 'TLS 1.3'], ['x25519', false, 'TLS 1.3']]);
  assert.ok(byId(known.evidence, 'rfc10024-x25519mlkem768')?.locator);
  assert.ok(!byId(known.evidence, 'fips203-parameter-sets'));
  assert.equal(first(query('X25519MLKEM768', 'iana.tls-supported-groups')).id, row.id);
  for (const name of ['sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com']) {
    const ssh = query(name);
    assert.equal(ssh.identification, 'matched');
    assert.equal(first(ssh).id, 'ssh-sntrup761x25519-sha512');
    assert.equal(query(name, 'iana.tls-supported-groups').identification, 'unrecognized');
  }
});

test('A6 zero-decisions expose definitions while reviewed to-confirm retains the open question', () => {
  const pbkdf2 = query('PBKDF2', undefined, { use: 'password-based-key-derivation', property: 'derived-key-secrecy', when: { prf: 'HMAC-SHA-256' } });
  assert.equal(first(pbkdf2).decision_coverage, 'excluded');
  assert.deepEqual(first(pbkdf2).decisions, []);
  assert.deepEqual(first(pbkdf2).definitions.find((entry) => entry.fact === 'pbkdf2-definition'),
    { fact: 'pbkdf2-definition', applicability: 'matched' });
  assert.equal(byId(pbkdf2.facts, 'pbkdf2-definition').scope.property, 'derived-key-secrecy');
  assert.ok(byId(pbkdf2.evidence, 'rfc8018-risk-review')?.locator);

  const mac = { use: 'message-authentication-code', property: 'mac-unforgeability' };
  const pending = query('HMAC-MD5', undefined, mac);
  assert.equal(first(pending).decision_coverage, 'matched');
  const [row] = first(pending).decisions;
  assert.equal(row.id, 'hmac-md5-confirm-message-authentication-code-mac-unforgeability');
  assert.equal(row.status, 'to-confirm');
  assert.equal(row.scope.property, 'mac-unforgeability');
  assert.ok(row.question && row.resolution_needed && row.citations[0]);
  assert.ok(byId(pending.evidence, row.citations[0].source)?.locator);
  assert.equal(first(query('sha1-signature-hash', undefined, collision)).decisions[0].id, 'sha1-signature-r16-a');
  const hmac = query('HMAC-SHA1', undefined, mac);
  assert.equal(first(hmac).decision_coverage, 'no-decision');
  assert.ok(!byId(hmac.evidence, 'nist-sp800-57pt1r5-sha1-signature-strength'));
  assert.equal(first(query('sha1-signature-hash', undefined, mac)).decision_coverage, 'no-decision');
});

test('A7 except retains its direction and branch, with no missing predicates on excluded cases', () => {
  // Frozen pre-T3a corpus isolates the withdrawn branch while preserving its original queries.
  const historical = rebuildT1();
  const id = 'dsa-short-sig-r16-a-subgroup';
  const dsa = 'dsa-signature-fips186';
  const conditions = ['Observed DSA domain parameters satisfy L = len(p) < 2048 bits or N = len(q) < 224 bits; does not infer strength for arbitrary 2048-bit groups without knowing N.'];
  const assess = (when) => first(lookup(historical, dsa, undefined, 'risk', { ...signature, conditions, when }));
  const incomplete = byId(assess({ N: bits(160) }).decisions, id);
  assert.equal(incomplete.applicability, 'conditional');
  assert.deepEqual(incomplete.applicability_details.except, [{
    scope: { when: { L: { lt: 2048, unit: 'bits' } } },
    applicability: 'conditional',
    requirements: [{ field: 'when', parameter: 'L', predicate: { lt: 2048, unit: 'bits' } }],
  }]);
  const known = assess({ L: bits(2048), N: bits(160) });
  assert.equal(byId(known.decisions, id).applicability, 'matched');
  assert.equal(byId(assess({ L: bits(2048), N: bits(160), unrelated: 'fixture' }).decisions, id).applicability, 'matched');
  for (const when of [{ L: bits(1024), N: bits(160) }, { L: bits(1024) }]) {
    const excluded = byId(assess(when).excluded_decisions, id);
    assert.equal(excluded.applicability, 'excluded');
    assert.equal(excluded.applicability_details, undefined);
  }
  const incompleteRsa = first(query('RS256', jose, signature)).decisions;
  const weak = incompleteRsa.find((d) => d.status === 'weak');
  const quantumBranch = incompleteRsa.find((d) => d.status === 'quantum-vulnerable');
  assert.ok(weak.applicability_details.requirements.every((term) => term.parameter === 'observed_modulus_length'));
  assert.ok(quantumBranch.applicability_details.requirements.some((term) => term.field === 'threat'));
});

test('A7 synthetic nested except keeps both levels, and one excluded restriction asks for nothing', () => {
  const docs = publicAuthorRecords(structuredClone(snapshot));
  const { record } = docs.find(({ record }) => record.id === 'hmac-md5');
  const decision = record.decisions.find((d) => d.scope.property === 'mac-unforgeability');
  const conditions = ['FIXTURE base premise'];
  decision.scope.conditions = conditions;
  decision.scope.except = [{ when: { tag: 'short' }, except: [{ conditions: ['FIXTURE override'] }] },
    { stage: 'FIXTURE obsolete', conditions: ['FIXTURE unavailable input'] }];
  const fixture = load(saveFixture('synthetic-nested-except', publicDataset(assembleDataset(docs))));
  const observations = { use: 'message-authentication-code', property: 'mac-unforgeability', stage: 'FIXTURE current',
    conditions, when: { tag: 'short' } };
  const [row] = first(lookup(fixture, record.id, undefined, 'risk', observations)).decisions;
  assert.equal(row.applicability, 'conditional');
  const [nested, excluded] = row.applicability_details.except;
  assert.deepEqual(nested.except[0].requirements, [{ field: 'conditions', predicate: 'FIXTURE override' }]);
  assert.equal(excluded.applicability, 'excluded');
  assert.equal(excluded.requirements, undefined);
});

test('A8 the standard CLI and public snapshot match the in-memory source build', () => {
  assert.deepEqual(cli(afterPath, '--use', 'digital-signature', '--property', 'signature-authenticity',
    '--modulus', '1024', 'RS256', jose), lookup(built, 'RS256', jose, 'risk', {
    ...signature, when: { observed_modulus_length: bits(1024) },
  }));
  assert.deepEqual(cli(afterPath, 'ML-KEM-999'), lookup(built, 'ML-KEM-999', undefined, 'risk'));
});

test('A8 validates and queries the unmodified 0.5.0 baseline', () => {
  const suppliedPath = process.env.PQC_OBSERVATION_BEFORE;
  const beforePath = suppliedPath ?? join(temp, 'historical-public.json');
  if (suppliedPath === undefined) writeFileSync(beforePath, rebuildObservationBaseline());
  const old = load(beforePath);
  assert.equal(old.schema_version, '0.5.0');
  assert.equal(createHash('sha256').update(readFileSync(beforePath)).digest('hex'),
    'c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e');
  for (const name of ['ML-KEM-999', 'ML-KEM']) {
    const unknown = cli(beforePath, name);
    assert.equal(unknown.identification, 'unrecognized');
    assert.deepEqual(unknown.entities, []);
    assert.deepEqual(unknown.facts, []);
  }
  assert.deepEqual(cli(beforePath, '--param', 'parameter_set=ML-KEM-999', 'ML-KEM').facts, []);
  assert.equal(cli(beforePath, 'AES256-SHA', 'openssl.cipher').identification, 'unrecognized');
  const args = ['--use', 'digital-signature', '--property', 'signature-authenticity', '--modulus', '1024', 'RS256', jose];
  assert.deepEqual(first(cli(beforePath, ...args)).decisions, first(cli(afterPath, ...args)).decisions);
});

test('PKCS #12 short-key guidance keeps the RFC rejection boundary and the open strength question', () => {
  for (const name of ['PBMAC1', 'PBKDF2', 'scrypt']) {
    const check = (length, used) => first(query(name, undefined, {
      use: name === 'PBMAC1' ? 'message-authentication-code' : 'password-based-key-derivation',
      property: 'key-search-resistance',
      when: { profile: 'PKCS12-PBMAC1', mac: 'HMAC-SHA-256', derived_key_used_as_mac_key: used,
        derived_key_length: { eq: length, unit: 'bytes' } },
    }));
    assert.equal(check(19, true).decisions[0].status, 'to-confirm');
    assert.equal(check(19, true).decision_coverage, 'matched');
    assert.equal(check(20, true).decision_coverage, 'excluded');
    assert.equal(check(13, false).decision_coverage, 'excluded');
  }
});
