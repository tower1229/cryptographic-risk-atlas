import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test, { after } from 'node:test';
import { assertPublicSnapshot, publicAuthorRecords, publicDataRevision, publicDataset } from '../../scripts/export-public.mjs';
import { quantumPremise, withCutoff } from '../../scripts/rehearse-release.mjs';
import { readRepository } from '../../scripts/validate-data.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const directory = mkdtempSync(join(tmpdir(), 'pqc-decision-reason-'));
after(() => rmSync(directory, { recursive: true }));

const family = 'rsa-2048-signature-authenticity';
const factId = 'rsa-2048-sig-classical-strength';
const byId = (rows, id) => rows.find((row) => row.id === id);
const read = (path) => JSON.parse(readFileSync(path));
const run = (script, args = []) => execFileSync(process.execPath, [`scripts/${script}.mjs`, ...args],
  { cwd: root, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
const disk = (name, text) => {
  const path = join(directory, name);
  writeFileSync(path, text);
  return path;
};
const formalPath = disk('formal.json', run('export-public'));
const formal = read(formalPath);
const trial = withCutoff(formal, 128);
const sourceDocs = readRepository(root).documents;
const caseArgs = ['--use', 'digital-signature', '--property', 'signature-authenticity', '--modulus', '2048'];

function lookup(path, entity, args = []) {
  return JSON.parse(run('lookup', ['--snapshot', path, ...args, entity]));
}

function reviewRsa(path, extra = []) {
  const result = lookup(path, 'rsa-2048-signature', [...caseArgs, ...extra]);
  const row = result.entities[0];
  const decision = row.decisions.find((item) => item.decision === family);
  const check = row.criterion_checks.find((item) => item.fact === factId);
  return { result, decision, check };
}

// Rehearsal subprocesses evaluate hypothetical methodology against the reviewed release.
// Candidate records are not part of that release, so the rehearsal hides data/candidates
// unless a test explicitly opts out. Production validation is unchanged.
const candidatesDirectory = resolve(root, 'data', 'candidates');

function runPatched(script, replacements, { hideCandidates = false, extraCandidates = {} } = {}) {
  const files = { ...replacements };
  for (const [name, path] of Object.entries(extraCandidates)) files[resolve(candidatesDirectory, name)] = path;
  const loader = `
    import fs from 'node:fs';
    import path from 'node:path';
    import { syncBuiltinESMExports } from 'node:module';
    const replacements = ${JSON.stringify(files)};
    const hidden = ${JSON.stringify(hideCandidates ? candidatesDirectory : null)};
    const extraDirectory = ${JSON.stringify(candidatesDirectory)};
    const extraNames = ${JSON.stringify(Object.keys(extraCandidates))};
    const read = fs.readFileSync;
    const stat = fs.statSync;
    const list = fs.readdirSync;
    const isHidden = (target) => hidden !== null &&
      (target === hidden || target.startsWith(hidden + path.sep));
    fs.readFileSync = (file, ...options) => read(replacements[file] ?? file, ...options);
    fs.statSync = (file, ...options) => stat(replacements[file] ?? file, ...options);
    fs.readdirSync = (directory, ...options) => {
      const target = typeof directory === 'string' ? path.resolve(directory) : directory;
      if (typeof target === 'string' && isHidden(target)) return [];
      // data/candidates always exists (it holds README.md); its subdirectories may not.
      const entries = list(directory, ...options);
      if (target !== extraDirectory || !options[0]?.withFileTypes) return entries;
      return [...entries, ...extraNames.map((name) => ({
        name, isSymbolicLink: () => false, isDirectory: () => false, isFile: () => true,
      }))];
    };
    syncBuiltinESMExports();
  `;
  return spawnSync(process.execPath,
    ['--import', 'data:text/javascript,' + encodeURIComponent(loader), `scripts/${script}.mjs`],
    { cwd: root, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
}

function exportTrial(script, edit, { isolateCandidates = true, extraCandidates = {} } = {}) {
  const rows = new Map(publicAuthorRecords(trial).filter(({ record }) => record.record_type === 'entity')
    .map(({ record }) => [record.id, record]));
  const methodologyPath = disk('trial-methodology.json', JSON.stringify({
    version: trial.release.methodology_revision, criteria: trial.criteria,
  }));
  const replacements = { [resolve(root, 'methodology', 'criteria.json')]: methodologyPath };
  const base = new Map(publicAuthorRecords(formal).map(({ record }) => [record.id, record.decisions]));
  for (const { path, record } of sourceDocs) {
    const candidate = rows.get(record.id);
    if (!candidate || JSON.stringify(candidate.decisions) === JSON.stringify(base.get(record.id))) continue;
    if (record.id === 'rsa-signatures' && edit) edit(byId(candidate.decisions, family));
    replacements[resolve(root, path)] = disk(`source-${record.id}.json`, JSON.stringify({
      ...record, decisions: candidate.decisions,
    }));
  }

  // Supply changed rehearsal inputs to the regular CLI and reuse the rest of the repository.
  return runPatched(script, replacements, { hideCandidates: isolateCandidates, extraCandidates });
}

test('an actual 112-bit query explanation cannot be an authored reason in either 128-bit exporter', () => {
  const { check } = reviewRsa(formalPath, ['--threat', quantumPremise]);
  assert.equal(check.result, 'excluded');
  const stale = check.explanation.split('. ')[1];
  assert.equal(stale, 'The reviewed bound (112 bits) falls outside the criterion.');
  for (const script of ['export-data', 'export-public']) {
    const blocked = exportTrial(script, (decision) => {
      assert.equal(decision.status, 'weak');
      assert.deepEqual(decision.criteria, ['R16-A']);
      assert.deepEqual(decision.basis, [factId]);
      assert.deepEqual(decision.scope.when, { observed_modulus_length: { eq: 2048, unit: 'bits' } });
      decision.reason = stale;
    });
    assert.equal(blocked.status, 1, blocked.stderr);
    assert.equal(blocked.stdout, '');
    assert.match(blocked.stderr, /rsa-2048-signature-authenticity: reason must contain {{comparison}} once/);
  }
  const contextual = exportTrial('export-public', (decision) => {
    decision.reason = 'The source table estimates 112 bits of classical strength for the reviewed RSA modulus.';
  });
  assert.equal(contextual.status, 1);
  assert.match(contextual.stderr, /rsa-2048-signature-authenticity: reason must contain {{comparison}} once/);
});

test('a numeric reason cannot use two comparison slots, repeat an old rendered result, or restore a second reason field', () => {
  const stale = reviewRsa(formalPath).check.explanation.split('. ')[1];
  const repeated = exportTrial('export-public', (decision) => { decision.reason = '{{comparison}} {{comparison}}'; });
  assert.equal(repeated.status, 1);
  assert.match(repeated.stderr, /reason must contain {{comparison}} once/);
  const mixed = exportTrial('export-public', (decision) => { decision.reason = `{{comparison}} ${stale}`; });
  assert.equal(mixed.status, 1);
  assert.match(mixed.stderr, /reason must use {{comparison}} for the generated bound result/);
  const legacy = exportTrial('export-data', (decision) => { decision.evidence_rationale = 'The reviewed table applies.'; });
  assert.equal(legacy.status, 1);
  assert.match(legacy.stderr, /must NOT have additional properties/);
});

test('both complete 128-bit exports rebuild the reason and the receipt reflects it on disk', () => {
  const full = exportTrial('export-data');
  const publicRun = exportTrial('export-public');
  assert.equal(full.status, 0, full.stderr);
  assert.equal(publicRun.status, 0, publicRun.stderr);
  const fullPath = disk('trial-full.json', full.stdout);
  const publicPath = disk('trial-public.json', publicRun.stdout);
  const published = read(publicPath);
  assert.deepEqual(publicDataset(read(fullPath)), published);
  assertPublicSnapshot(published);
  assert.deepEqual(published, trial);

  const runs = JSON.parse(run('rehearse-release', [formalPath, directory]));
  const entry = runs.find((row) => row.name === '02-from-official-to-128');
  const receiptPath = join(directory, `${entry.name}.review.json`);
  assert.equal(run('review-release', [formalPath, publicPath, receiptPath]).trim(), 'Release review reconciled.');
  const change = read(receiptPath).changes.find((row) => row.kind === 'decisions' && row.id === family);
  assert.equal(change.reason, 'The 112-bit RSA table rating falls below the trial 128-bit R16-A floor.');

  for (const [id, hash] of [['rsa-2048-signature'], ['RS256', 'SHA-256'], ['RS384', 'SHA-384'], ['RS512', 'SHA-512']]) {
    for (const [path, cutoff] of [[formalPath, 112], [publicPath, 128]]) {
      const options = [...caseArgs];
      if (hash) options.push('--protocol', 'JWS');
      if (cutoff === 112) options.push('--threat', quantumPremise);
      const result = lookup(path, id, options);
      const entity = result.entities[0];
      assert.equal(entity.decisions.length, 1);
      const [decision] = entity.decisions;
      const check = entity.criterion_checks.find((row) => row.fact === factId);
      assert.equal(check.result, cutoff === 112 ? 'excluded' : 'matched');
      assert.match(check.explanation, cutoff === 112 ? /falls outside the criterion/ : /meets the criterion/);
      assert.equal(decision.applicability, 'matched');
      assert.equal(decision.scope.threat, cutoff === 112 ? quantumPremise : undefined);
      assert.deepEqual(decision.basis, cutoff === 112 ? ['rsa-2048-sig-crqc', factId] : [factId]);
      assert.equal(decision.reason, cutoff === 112 ? byId(formal.decisions, family).reason : change.reason);
      assert.equal(decision.summary, cutoff === 112 ?
        'The reviewed status is quantum-vulnerable under M-QV-001.' : 'The reviewed status is weak under R16-A.');
      assert.equal(byId(result.facts, factId).values.classical_strength.eq, 112);
      assert.ok(decision.citations.some((c) => c.fact === factId && byId(result.evidence, c.source)?.locator));
      if (hash) {
        assert.equal(decision.scope.protocol, 'JWS');
        assert.equal(decision.parameters.signature_hash.value, hash);
        assert.equal(decision.binding_basis.length, 2);
        assert.ok(decision.citations.some((c) => c.source === 'rfc7518-jose-rs'));
      }
    }
  }
});

test('a reviewed evidence rationale remains attributable and the qualitative reason remains authored', () => {
  const fullPath = disk('formal-full.json', run('export-data'));
  const full = read(fullPath);
  const id = 'ssh-kex-group14-sha1-method-r16-a';
  const author = byId(byId(full.entities, 'ssh-kex-group14-sha1-method').decisions, id);
  const reason = 'RFC 9142 §1.2.2 rates the complete Group 14 + SHA-1 exchange. The reviewed classical strength bound (80 bits) meets R16-A (< 112 bits). The 2048-bit MODP Group 14 component and the Group 14 + SHA2-256 exchange have separate estimates of approximately 112 bits.';
  assert.equal(author.reason, reason);
  assert.equal(Object.hasOwn(author, 'evidence_rationale'), false);
  for (const release of [full, formal]) {
    const decision = byId(release.decisions, id);
    assert.equal(Object.hasOwn(decision, 'evidence_rationale'), false);
    assert.equal(decision.reason, reason);
    assert.ok(decision.citations.some((ref) => ref.source === 'rfc9142-ssh-kex-guidance'));
  }
  const visible = lookup(formalPath, 'ssh-kex-group14-sha1-method');
  const decision = byId(visible.entities[0].decisions, id);
  assert.equal(Object.hasOwn(decision, 'evidence_rationale'), false);
  assert.equal(decision.reason, reason);
  assert.ok(visible.evidence.some((source) => source.id === 'rfc9142-ssh-kex-guidance' && source.locator));
  const risk = lookup(formalPath, 'ssh-kex-group14-sha1-method', ['--view', 'risk']);
  assert.equal(byId(risk.entities[0].decisions, id).reason, reason);
  assert.equal(byId(risk.entities[0].decisions, id).evidence_rationale, undefined);

  const qualitative = 'ml-kem-1024-qs';
  const previous = byId(byId(full.entities, 'ml-kem-1024').decisions, qualitative);
  assert.match(previous.reason, /FIPS 203 assessment/);
  const result = lookup(formalPath, 'ml-kem-1024');
  assert.equal(byId(formal.decisions, qualitative).reason, previous.reason);
  assert.equal(byId(result.entities[0].decisions, qualitative).reason, previous.reason);
  assert.ok(byId(result.entities[0].decisions, qualitative).citations.length);
  const pending = formal.decisions.find((row) => row.status === 'to-confirm');
  const pendingResult = lookup(formalPath, pending.scope.entity);
  assert.equal(byId(pendingResult.entities[0].decisions, pending.id).reason, pending.reason);
});

test('numeric reason tampering cannot turn the published reason into source text on rehydration', () => {
  const changed = structuredClone(trial);
  const stale = byId(changed.decisions, family);
  stale.reason = reviewRsa(formalPath).check.explanation.split('. ')[1];
  for (const projection of changed.projections.filter((row) => row.decision === family)) projection.reason = stale.reason;
  changed.release.data_revision = publicDataRevision(changed);
  assert.throws(() => publicAuthorRecords(changed), /must contain its generated comparison once/);
  assert.throws(() => assertPublicSnapshot(changed), /published decisions differ from reviewed source records/);
  const legit = byId(publicAuthorRecords(formal).find(({ record }) => record.id === 'rsa-signatures').record.decisions, family);
  assert.match(legit.reason, /^{{comparison}} NIST IR 8547/);
});

const probeId = 'rehearsal-isolation-probe';
function probeCandidate(classicalStrength, unit = 'bits') {
  // Passing null for unit omits the unit from the strength bound.
  const fact = probeId + '-collision';
  return {
    schema_version: '0.6.0', record_type: 'entity', id: probeId, name: 'Rehearsal isolation probe', kind: 'scheme',
    review_status: 'candidate', identifiers: [],
    facts: [{
      id: fact, kind: 'strength', scope: { entity: probeId, use: 'hashing', property: 'collision-resistance' },
      statement: 'Test-only candidate supplied to a subprocess; it is never written to data/.',
      evidence: ['nist-ir8547-symmetric-strengths'],
      values: { classical_strength: { eq: classicalStrength, ...(unit === null ? {} : { unit }) }, nist_security_category: { lt: 1, unit: 'category' } },
    }],
    decisions: [{ id: fact + '-decision', scope: { from: fact }, status: 'quantum-vulnerable', criteria: ['M-QV-002'] }],
  };
}
const probeFile = (label, record) => ({ [probeId + '.yaml']: disk(label + '.yaml', JSON.stringify(record)) });
const recordCount = (stdout) => Number(/Data validation passed: (\d+) records/.exec(stdout)?.[1]);

test('the 128-bit rehearsal hides unrelated candidates while normal validation still evaluates them', () => {
  const valid = probeFile('probe-112', probeCandidate(112));
  const plain = runPatched('validate-data', {});
  const production = runPatched('validate-data', {}, { extraCandidates: valid });
  assert.equal(plain.status, 0, plain.stderr);
  assert.equal(production.status, 0, production.stderr);
  assert.equal(recordCount(production.stdout), recordCount(plain.stdout) + 1, 'normal validation reads the candidate');
  const productionExport = runPatched('export-public', {}, { extraCandidates: valid });
  assert.equal(productionExport.status, 0, productionExport.stderr);
  assert.deepEqual(JSON.parse(productionExport.stdout), formal, 'candidates stay out of the production export');

  // Without isolation the hypothetical 128-bit floor is applied to the candidate and rejects it.
  const leaked = exportTrial('export-public', undefined, { isolateCandidates: false, extraCandidates: valid });
  assert.equal(leaked.status, 1);
  assert.match(leaked.stderr, /rehearsal-isolation-probe-collision-decision: reviewed matching weak criterion preempts the quantum decision/);

  for (const script of ['export-data', 'export-public']) {
    const isolated = exportTrial(script, undefined, { extraCandidates: valid });
    assert.equal(isolated.status, 0, isolated.stderr);
    const snapshot = JSON.parse(isolated.stdout);
    assert.deepEqual(script === 'export-public' ? snapshot : publicDataset(snapshot), trial);
  }
});

test('normal validation still rejects genuinely invalid candidates', () => {
  const below = runPatched('validate-data', {}, { extraCandidates: probeFile('probe-80', probeCandidate(80)) });
  assert.equal(below.status, 1);
  assert.match(below.stderr, /rehearsal-isolation-probe\.yaml: rehearsal-isolation-probe-collision-decision: reviewed matching weak criterion preempts the quantum decision/);
  const exported = runPatched('export-public', {}, { extraCandidates: probeFile('probe-80-export', probeCandidate(80)) });
  assert.equal(exported.status, 1);
  assert.equal(exported.stdout, '');
  assert.match(exported.stderr, /preempts the quantum decision/);
  const unitless = runPatched('validate-data', {}, { extraCandidates: probeFile('probe-unitless', probeCandidate(112, null)) });
  assert.equal(unitless.status, 1);
  assert.match(unitless.stderr, /rehearsal-isolation-probe\.yaml/);
  const dangling = probeCandidate(112);
  dangling.facts[0].evidence = ['rehearsal-isolation-missing-source'];
  const unknown = runPatched('validate-data', {}, { extraCandidates: probeFile('probe-dangling', dangling) });
  assert.equal(unknown.status, 1);
  assert.match(unknown.stderr, /rehearsal-isolation-probe\.yaml.*rehearsal-isolation-missing-source/);
});
