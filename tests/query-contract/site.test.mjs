import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { fileURLToPath } from 'node:url';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { jsonBytes, withTemporaryDirectory } from '../../scripts/cli-files.mjs';
import { buildSite } from '../../scripts/site/build.mjs';
import { selections } from '../../scripts/site/topics.mjs';
import { pages } from '../../scripts/site/pages.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const snapshot = publicDataset(buildDataset(root));
const bytes = jsonBytes(snapshot);
const expectedStats = readFileSync(join(root, 'stats.json'), 'utf8');
const coverageStats = JSON.parse(expectedStats).coverage;

test('offline catalogue uses approved bytes and resolves every local link, asset and evidence anchor', () => {
  withTemporaryDirectory(join(tmpdir(), 'pqc-site-'), dir => {
    const out = join(dir, 'site');
    assert.throws(() => buildSite(Buffer.concat([bytes, Buffer.from(' ')]), out), /approved/);
    assert.ok(!existsSync(out));
    buildSite(bytes, out);
    assert.throws(() => buildSite(bytes, out), /EEXIST/);
    const read = path => readFileSync(join(out, path), 'utf8');
    assert.deepEqual(readFileSync(join(out, 'public.json')), bytes);
    assert.deepEqual(readFileSync(join(out, 'banking-catalog.json')), readFileSync(join(root, 'banking-catalog.json')));
    assert.equal(readdirSync(join(out, 'entities')).length, snapshot.entities.length);
    const atlas = read('atlas.html');
    assert.match(atlas, /<section data-profile="tls-x25519mlkem768"\s*>/);
    assert.match(atlas, /<h2>SSH hybrid key exchange<\/h2>/);
    assert.match(atlas, /<h2>TLS 1\.3 hybrid key exchange<\/h2>/);
    assert.match(atlas, /<dt>Group ID<\/dt><dd><code>4588 · 0x11EC<\/code>/);
    assert.doesNotMatch(atlas, /<h2>(TLS|SSH) ·/);
    assert.match(atlas, /<tspan class="variant" [^>]*>X25519 · ML-KEM-768<\/tspan>/);
    assert.match(atlas, /<small class="variant">P-256 with ML-KEM-768<\/small>/);
    assert.equal(atlas.match(/<div class="exchange">/g).length, 8);
    assert.equal(atlas.match(/<dt>Combining hash<\/dt>/g).length, 4);
    assert.match(read('entities/tls-x25519mlkem768.html'), /<h1>TLS 1\.3 hybrid key exchange<\/h1>/);
    const ssh = read('entities/ssh-mlkem768x25519-sha256.html');
    assert.match(ssh, /<code class="alias">mlkem768x25519-sha256<\/code>/);
    const overview = ssh.split('<h2>Component roles</h2>')[0];
    assert.equal(overview.match(/>mlkem768x25519-sha256</g).length, 1);
    assert.match(overview, /<summary>Record ID and lookup fields<\/summary>/);
    assert.doesNotMatch(ssh, /Some components are alternatives/);
    assert.match(read('entities/ikev2-ke-20.html'), /<p class="definition">Key exchange method 20 identifies P-384/);
    assert.match(read('entities/ssh-rsa.html'), /<p class="definition">An ssh-rsa public key can also be used with rsa-sha2-256/);
    assert.match(ssh, /href="x25519.html">X25519<\/a><\/dt><dd>Ephemeral ECDH contribution/);
    assert.match(ssh, /href="sha-256.html">SHA-256<\/a><\/dt>/);
    const coverage = read('coverage.html');
    const composites = snapshot.entities.filter(e => e.kind === 'composite');
    assert.equal(atlas.match(/class="sector"/g).length, composites.length);
    const bends = [...atlas.matchAll(/class="leader" d="M[^L]+L([^L]+)L/g)];
    assert.equal(bends.length, composites.length);
    for (const [, point] of bends) assert.doesNotMatch(point, /\.\d{3}/);
    for (const e of composites) {
      const profile = atlas.split(`data-profile="${e.id}"`)[1].split('</section>')[0];
      assert.ok(profile.includes(`href="entities/${e.id}.html"`));
      const targets = new Set(e.facts.filter(f => f.relation?.kind === 'component').map(f => f.relation.target));
      assert.equal((profile.match(/class="line part"/g) ?? []).length, targets.size);
      for (const id of targets) assert.ok(profile.includes(`href="entities/${id}.html"`));
    }
    assert.equal(read('stats.json'), expectedStats);
    for (const ratio of [coverageStats.cyclonedx.cataloguePresence, coverageStats.cyclonedx.definiteAssessmentCoverage,
      ...Object.values(coverageStats.standards).map(s => s.coverage)]) {
      assert.ok(coverage.includes(`${ratio.numerator} / ${ratio.denominator} · ${ratio.percentage}%`));
    }
    const evidence = read('evidence.html');
    const index = read('index.html');
    const comparison = read('compare.html');
    const byEntity = Map.groupBy([...snapshot.decisions, ...snapshot.projections], d => d.scope.entity);
    for (const s of snapshot.evidence) assert.ok(evidence.includes(`id="${s.id}"`));
    for (const e of snapshot.entities) {
      const path = `entities/${e.id}.html`;
      assert.ok(index.includes(`href="${path}"`));
      assert.ok(comparison.includes(`<template id="${e.id}">`));
      const html = read(path);
      for (const f of e.facts) assert.ok(html.includes(`id="${f.id}"`));
      const rows = byEntity.get(e.id) ?? [];
      const views = [html, comparison.split(`<template id="${e.id}">`)[1].split('</template>')[0]];
      if (e.kind === 'composite') views.push(atlas.split(`data-profile="${e.id}"`)[1].split('</section>')[0]);
      const properties = [...Map.groupBy(rows, d => d.scope.property).values()];
      const groups = properties.filter(group => group.length > 1);
      for (const [single] of properties.filter(group => group.length === 1)) {
        for (const view of views.slice(0, 2)) assert.ok(view.includes(`<h3>${single.scope.property}</h3>`), single.id);
      }
      for (const view of views) {
        const blocks = view.split('<div class="property-group">').slice(1);
        assert.equal(blocks.length, groups.length, e.id);
        blocks.forEach((block, i) => {
          const titles = [...block.matchAll(/<h[45]>([^<]+)<\/h[45]>/g)].map(m => m[1]);
          assert.equal(titles.length, groups[i].length, e.id);
          assert.equal(new Set(titles).size, titles.length, e.id);
          assert.ok(titles.every(t => !/^Scenario \d+$/.test(t)), e.id);
          assert.ok(block.includes(`<small>${titles.length} scenarios</small>`), e.id);
        });
        if (e.id === 'pqxdh') {
          assert.match(view, /Key establishment secrecy<small>2 scenarios/);
          if (view === views[2]) {
            assert.match(view, /Passive recording with the KEM secret protected<\/h5>.*To confirm/);
            assert.match(view, /Last-resort KEM prekey compromise after recording<\/h5>.*Quantum-vulnerable/);
          } else {
            assert.match(view, /status to-confirm[^\n]*\n[^\n]*\n +<h4>Passive recording with the KEM secret protected/);
            assert.match(view, /status quantum-vulnerable[^\n]*\n[^\n]*\n +<h4>Last-resort KEM prekey compromise/);
          }
        }
      }
      for (const d of rows) {
        assert.ok(html.includes(d.id) && comparison.includes(d.id));
      }
      assert.ok(html.includes('issues/new?') && html.includes(encodeURIComponent(snapshot.release.data_revision)));
    }
    const files = ['index.html', 'atlas.html', 'coverage.html', 'compare.html', 'evidence.html', ...snapshot.entities.map(e => `entities/${e.id}.html`)];
    assert.ok(existsSync(join(out, 'share.png')));
    for (const file of files) {
      const html = read(file);
      assert.ok(!html.includes('undefined'), file);
      assert.ok(html.includes(' · Cryptographic Risk Atlas</title>'), file);
      assert.ok(html.includes('>Cryptographic Risk Atlas</a>'), file);
      assert.ok(html.includes('>PQC Risk DB</a>'), file);
      const site = 'https://tower1229.github.io/cryptographic-risk-atlas/';
      const canonical = `<link rel="canonical" href="${site}${file === 'index.html' ? '' : file}">`;
      assert.ok(html.includes(canonical), file);
      assert.ok(html.includes(`property="og:image" content="${site}share.png"`), file);
      assert.doesNotMatch(html.replace(canonical, ''), /<(?:script|link|img)[^>]+(?:href|src)="(?:https?:)?\/\//);
      for (const [, url] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
        if (/^https?:/.test(url)) continue;
        const [path, fragment] = url.split('#');
        if (path) assert.ok(existsSync(resolve(out, dirname(file), path)), url);
        if (path.endsWith('evidence.html') && fragment) assert.ok(evidence.includes(`id="${fragment}"`), url);
      }
    }
  });
});

test('catalogue escapes data and rejects unsafe record paths', () => {
  const changed = structuredClone(snapshot);
  changed.entities[0].name = '"><script>alert(1)</script>';
  const [, index] = pages(changed, 'digest', coverageStats).next().value;
  assert.ok(index.includes('&lt;script&gt;'));
  assert.ok(!index.includes('<script>alert'));
  changed.entities[0].id = '../escape';
  assert.throws(() => pages(changed, 'digest', coverageStats).next(), /Invalid page identifier/);
});

test('browser filters distinguish FIPS 204 from 2048 and mark external OID matches', () => {
  const generator = pages(snapshot, 'digest', coverageStats);
  const [, catalogue] = generator.next().value;
  const [, evidence] = generator.next().value;
  const source = readFileSync(join(root, 'scripts/site/browse.js'), 'utf8');
  function browse(html, value, topic = '', kind = '') {
    const rows = [...html.matchAll(/<(?:article|a) [^>]*data-search="([^"]+)"[^>]*>/g)].map(([tag, search]) => {
      const native = tag.match(/data-native="([^"]+)"/)?.[1];
      const hint = native && { hidden: true };
      const topics = tag.match(/data-topics="([^"]*)"/)?.[1];
      const kind = tag.match(/data-kind="([^"]*)"/)?.[1];
      const keys = tag.match(/data-keys="([^"]*)"/)?.[1];
      const adapter = tag.match(/data-adapter="([^"]*)"/)?.[1];
      const names = tag.match(/data-names="([^"]*)"/)?.[1];
      return { dataset: { search, native, topics, kind, keys, adapter, names }, hint, querySelector: () => hint };
    });
    const form = { querySelector: s => s === 'input' ? { value } : { value: s.includes('topic') ? topic : kind }, addEventListener() {} };
    const document = { querySelector: s => s === 'form.pair' ? null : s === '.count' ? {} : form,
      querySelectorAll: () => rows };
    runInNewContext(source, { document, window: { addEventListener: (_, fn) => fn() } });
    return rows.filter(row => !row.hidden);
  }
  for (const [i, ids] of [...selections.values()].entries()) {
    const visible = browse(catalogue, '', String(i)).map(row => row.dataset.native.split(' ')[0]);
    assert.deepEqual(visible.sort(), [...ids].sort());
  }
  assert.equal(browse(catalogue, 'prime256v1', '0', 'configuration').length, 1);
  assert.equal(browse(catalogue, 'prime256v1', '0', 'scheme').length, 0);
  assert.equal(browse(catalogue, '', String(selections.size)).length, 5);
  assert.equal(browse(catalogue, 'DUKPT', '1').length, 2);
  assert.equal(browse(catalogue, 'bn254', '0').length, 1);
  for (const [term, id] of [
    ['23', 'secp256r1'], ['0x1302', 'tls-aes-256-gcm-sha384'], ['0x13, 0x03', 'tls-chacha20-poly1305-sha256'],
    ['iana.ikev2.ke:20', 'ikev2-ke-20'], ['iana.ikev2.encr:20', 'esp-aes-gcm-16'],
    ['iana.ikev2.ke:31', 'ikev2-ke-31'], ['iana.tls-supported-groups 31', 'brainpoolp256r1'],
    ['iana.tls-supported-groups:0x11ec', 'tls-x25519mlkem768'], ['iana.ssh.kex:curve25519-sha256@libssh.org', 'ssh-curve25519-sha256'],
    ['iana.jose.crv:Ed25519', 'rfc8032-ed25519'], ['iana.jose.alg:Ed25519', 'jose-ed25519'],
    ['iana.tls-signature-schemes:ed25519', 'tls-ed25519'], ['oid:1.3.6.1.5.5.7.6.37', 'x509-mldsa44-rsa2048-pss-sha256'],
    ['ES256', 'jose-es256'], ['RSA-3072', 'rsa'], ['brainpoolP256r1tls13', 'brainpoolp256r1'],
  ]) {
    assert.deepEqual(browse(catalogue, term).map(row => row.dataset.native.split(' ')[0]), [id], term);
  }
  for (const bad of ['1.3.132.0.3', 'iana.jose.crv:29', 'iana.jose.enc:RSA-OAEP', 'iana.tls-supported-groups:0x1301',
    'iana.ssh.kex:curve25519-sha256@other.org', 'iana.ikev2.ke:200', 'iana.jose.alg:ML-DSA']) {
    assert.equal(browse(catalogue, bad).length, 0, bad);
  }
  assert.equal(browse(catalogue, '20').length, 2);
  assert.equal(browse(catalogue, '31').length, 2);
  const sha3 = browse(catalogue, 'SHA-3');
  assert.ok(sha3.some(row => row.dataset.native.startsWith('sha3-256 ')));
  assert.ok(!sha3.some(row => row.dataset.native.startsWith('sha-384 ')));
  const java = browse(catalogue, 'jca.signature SHA256withRSA', String(selections.size + 1));
  assert.equal(java.length, 1);
  assert.equal(java[0].hint.hidden, false);
  assert.match(java[0].dataset.native, /^rsassa-pkcs1-v1-5 /);
  assert.equal(browse(catalogue, 'SSH hybrid').length, 4);
  assert.equal(browse(catalogue, 'TLS 1.3 hybrid key exchange').length, 4);
  assert.equal(browse(catalogue, 'TLS · X25519 + ML-KEM-768').length, 1);
  const results = query => browse(catalogue, query).map(row => row.dataset.native.split(' ')[0]);
  assert.deepEqual(results('RSA').sort(), ['jwk-rsa', 'rsa']);
  assert.deepEqual(results('iana.jose.kty:RSA'), ['jwk-rsa']);
  assert.deepEqual(results('iana.ssh.kex:SSH · X25519 + SHA-256'), []);
  assert.deepEqual(results('TLS · RSA-PSS with SHA-256').sort(), ['tls-rsa-pss-pss-sha256', 'tls-rsa-pss-rsae-sha256']);
  for (const [query, id] of [
    ['TLS 1.3 hybrid key exchange (X25519, ML-KEM-768)', 'tls-x25519mlkem768'],
    ['SSH hybrid key exchange (P-384,ML-KEM-1024)', 'ssh-mlkem1024nistp384-sha384'],
    ['TLS 1.2 cipher suite with ECDHE, RSA and AES-128-GCM', 'tls-ecdhe-rsa-with-aes-128-gcm-sha256'],
    ['TLS 1.2 · ECDHE + RSA · AES-128-GCM + SHA-256', 'tls-ecdhe-rsa-with-aes-128-gcm-sha256'],
    ['DSA (L=2048, N=224) digital signatures', 'dsa-2048-224-signature'],
  ]) assert.deepEqual(results(query), [id], query);
  for (const id of ['secp256r1', 'ecdsa-signature-fips186', 'tls-ecdsa-secp256r1-sha256']) {
    assert.ok(browse(catalogue, 'ECDSA P-256').some(r => r.dataset.native.startsWith(id + ' ')), id);
  }
  assert.ok(browse(catalogue, 'FIPS 204').every(row => row.dataset.native.startsWith('ml-dsa')));
  assert.equal(browse(catalogue, 'FIPS 204').length, 4);
  assert.equal(browse(catalogue, 'mlkem768x25519-sha256').length, 1);
  assert.match(catalogue, /Ed25519 · RFC 8032/);
  assert.match(catalogue, /JWS signature with Ed25519/);
  const hits = browse(evidence, 'FIPS 204');
  assert.ok(hits.some(row => row.dataset.search.includes('fips204-signature-parameter-sets')));
  assert.ok(!hits.some(row => row.dataset.search.includes('fips186')));
  const oid = browse(catalogue, '1.2.840.10045.3.1.7');
  assert.equal(oid.length, 1);
  assert.match(oid[0].dataset.native, /^secp256r1 .*1\.2\.840\.10045\.3\.1\.7/);
  assert.equal(oid[0].hint.hidden, true);
  assert.equal(browse(catalogue, '1.3.132.0.34')[0].hint.hidden, true);
  const external = browse(catalogue, '1.3.132.0.10');
  assert.equal(external.length, 1);
  assert.match(external[0].dataset.native, /^secp256k1 /);
  assert.equal(external[0].hint.hidden, false);
  assert.equal(browse(catalogue, 'secp256r1').find(row => row.dataset.native.startsWith('secp256r1 ')).hint.hidden, true);
  assert.equal(browse(catalogue, '1x2x840x10045x3x1x7').length, 0);
  const details = new Map(generator);
  assert.match(details.get('entities/tr-34.html'), /KDH signing certificate[\s\S]+KRD encryption certificate/);
  assert.match(details.get('entities/tr-34.html'), /Operation sources/);
  assert.match(details.get('entities/arpc.html'), /Response selector · ArpcMethod2/);
  assert.match(details.get('entities/iso-pin-block-2.html'), /offline IC card use/);
  assert.match(details.get('entities/aes-xts.html'), /Per AES key \(bits\) · 256/);
  assert.match(details.get('entities/secp256r1.html'), /Object identifier \(OID\)<\/b> <code>1\.2\.840\.10045\.3\.1\.7<\/code><small>asn1\.oid/);
  assert.match(details.get('entities/secp384r1.html'), /<code>1\.3\.132\.0\.34<\/code><small>asn1\.oid/);
  assert.match(details.get('entities/secp256k1.html'), /asn1.oid · 1\.3\.132\.0\.10/);
  assert.match(details.get('entities/ssh-rsa.html'), /SSH public key algorithm/);
});
