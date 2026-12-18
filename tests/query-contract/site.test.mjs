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
    assert.equal(readdirSync(join(out, 'entities')).length, snapshot.entities.length);
    const atlas = read('atlas.html');
    const coverage = read('coverage.html');
    const composites = snapshot.entities.filter(e => e.kind === 'composite');
    assert.equal(atlas.match(/class="sector"/g).length, composites.length);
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
  function browse(html, value) {
    const rows = [...html.matchAll(/<(?:article|a) [^>]*data-search="([^"]+)"[^>]*>/g)].map(([tag, search]) => {
      const native = tag.match(/data-native="([^"]+)"/)?.[1];
      const hint = native && { hidden: true };
      return { dataset: { search, native }, hint, querySelector: () => hint };
    });
    const form = { querySelector: s => s === 'input' ? { value } : null, addEventListener() {} };
    const document = { querySelector: s => s === 'form.pair' ? null : s === '.count' ? {} : form,
      querySelectorAll: () => rows };
    runInNewContext(source, { document, window: { addEventListener: (_, fn) => fn() } });
    return rows.filter(row => !row.hidden);
  }
  const hits = browse(evidence, 'FIPS 204');
  assert.ok(hits.some(row => row.dataset.search.includes('fips204-signature-parameter-sets')));
  assert.ok(!hits.some(row => row.dataset.search.includes('fips186')));
  const oid = browse(catalogue, '1.2.840.10045.3.1.7');
  assert.equal(oid.length, 1);
  assert.match(oid[0].dataset.native, /^secp256r1 .*1\.2\.840\.10045\.3\.1\.7/);
  assert.equal(oid[0].hint.hidden, true);
  const external = browse(catalogue, '1.3.132.0.34');
  assert.equal(external.length, 1);
  assert.match(external[0].dataset.native, /^secp384r1 /);
  assert.equal(external[0].hint.hidden, false);
  assert.equal(browse(catalogue, 'secp256r1').find(row => row.dataset.native.startsWith('secp256r1 ')).hint.hidden, true);
  assert.equal(browse(catalogue, '1x2x840x10045x3x1x7').length, 0);
  const details = new Map(generator);
  assert.match(details.get('entities/secp256r1.html'), /class="alias">asn1.oid · 1\.2\.840\.10045\.3\.1\.7/);
  assert.match(details.get('entities/secp384r1.html'), /rfc5480#section-2.1.1.1">asn1.oid · 1\.3\.132\.0\.34/);
});
