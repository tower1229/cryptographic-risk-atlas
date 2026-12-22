import { buildCatalog } from '../banking/catalog.mjs';
import { paymentGuide } from '../banking/payments.mjs';
import { exchangeDetails } from './exchange.mjs';
import { browseTerms, declaredParameters, displayName, fieldLabel, hybridExchange, selections } from './topics.mjs';
import { assessments, caseCount, curveReferences, overview, riskViews, sourceLinks } from './risk.mjs';
import { atlas, coverage } from './atlas.mjs';
import { esc } from './escape.mjs';
import { engineeringIdentifiers, fixedIdentifiers, resolveIdentifier } from '../../examples/identifiers/resolve.mjs';
import { benchmark } from '../../examples/identifiers/benchmark.mjs';

const repo = 'https://github.com/tower1229/cryptographic-risk-atlas';
const brand = 'Cryptographic Risk Atlas';
const site = 'https://tower1229.github.io/cryptographic-risk-atlas/';
const summaries = {
  index: 'Search PQC Risk DB for evidence-backed assessments of classical and quantum cryptographic risks by algorithm, parameter or protocol identifier.',
  atlas: 'Explore composite systems and the independent assessments of their components in PQC Risk DB.',
  evidence: 'Find the original documents, versions and locators behind cryptographic risk assessments.',
  compare: 'Compare two cryptographic records and inspect their uses, threat models and prerequisites.',
  coverage: 'Check PQC Risk DB coverage of CycloneDX families, NIST standards and selected IANA entries.',
};
const kinds = { scheme: 'Scheme', configuration: 'Configuration', registry_mapping: 'Registry mapping', composite: 'Composite' };
const list = (rows, fn) => rows.map(fn).join('');
const json = (value) => `<pre>${esc(JSON.stringify(value, null, 2))}</pre>`;
const identifiers = (e) => [...(e.synonyms ?? []), ...e.identifiers.map(i => i.namespace + ' · ' + i.value)];
const search = (values) => esc(values.join(' ').toLowerCase());
const recordLink = (type, id, label) =>
  `<a href="${repo}/${type}/master/data/reviewed/${label}/${id}.yaml">${type === 'blob' ? 'Source' : 'History'}</a>`;

function links({ id }, type, revision) {
  const body = `## Affected records\n${id}\n${revision}\n\n## Primary source\nPublisher, version, URL, precise location and scope\n\n## Proposed correction\n`;
  const query = new URLSearchParams({ title: '[data] ' + id, body });
  return `<div class="actions">${recordLink('blob', id, type)} ${recordLink('commits', id, type)}
    <a href="${repo}/issues/new?${esc(query)}">Report a correction ↗</a></div>`;
}

function engraving() {
  const loops = Array.from({ length: 36 }, (_, i) =>
    `<ellipse cx="150" cy="105" rx="138" ry="47" transform="rotate(${i * 5} 150 105)"/>`);
  return `<svg aria-hidden="true" class="engraving" viewBox="0 -38 300 286" fill="none" stroke="currentColor" stroke-width=".8">${loops.join('')}</svg>`;
}

function heading(title, text) {
  return `<section class="hero"><div><h1>${esc(title)}</h1><p>${text}</p></div>${engraving()}</section>`;
}

function page(title, tab, data, digest, body, prefix = '', entityId = '') {
  const pageTitle = esc(title) + ' · ' + brand;
  const description = entityId ? `Explore ${esc(title)} in PQC Risk DB. Review recorded facts, applicable conditions and supporting sources.` : summaries[tab];
  const url = site + (entityId ? 'entities/' + entityId + '.html' : tab === 'index' ? '' : tab + '.html');
  const { data_revision, methodology_revision } = data.release;
  const nav = [['index', 'Catalogue'], ['atlas', 'Atlas'], ['evidence', 'Evidence'], ['compare', 'Compare'], ['coverage', 'Coverage']];
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${pageTitle}</title>
<meta name="description" content="${description}">
<link rel="canonical" href="${url}">
<meta property="og:site_name" content="${brand}">
<meta property="og:type" content="website">
<meta property="og:title" content="${pageTitle}">
<meta property="og:description" content="${description}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${site}share.png">
<meta property="og:image:alt" content="Cryptographic Risk Atlas · Composite systems and their components">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${prefix}mark.svg" type="image/svg+xml">
<link rel="stylesheet" href="${prefix}style.css">
<script defer src="${prefix}browse.js"></script>${tab === 'atlas' ? '<link rel="stylesheet" href="atlas.css"><script defer src="atlas.js"></script>' : ''}</head>
<body><a class="skip" href="#main">Skip to content</a>
<header><a class="brand" href="${prefix}index.html"><img src="${prefix}mark.svg" alt="" width="35" height="35">${brand}</a>
<nav>${list(nav, ([id, label]) => `<a href="${prefix}${id}.html"${tab === id ? ' aria-current="page"' : ''}>${label}</a>`)}</nav>
<a class="download" href="${prefix}public.json" download>↓ Public JSON</a></header>
<main id="main">${body}</main>
<footer><a href="${repo}">PQC Risk DB</a> · <b>Snapshot</b> <code>${esc(data_revision)}</code><br>
Schema ${esc(data.schema_version)} · Methodology ${esc(methodology_revision)} · <a href="${repo}/blob/master/METHODOLOGY.md">Methodology on GitHub ↗</a>
<br>File SHA-256 <code>${digest}</code><br>Source and history links open the current repository.
<a href="${repo}/blob/master/LICENSE_POLICY.md">License scope ↗</a></footer></body></html>\n`;
}

function filters(label, count, topics) {
  return `<form role="search"><input type="search" aria-label="${label}" placeholder="${label}">
    ${topics ? `<select aria-label="Featured topic" name="topic"><option value="">All topics</option>
      ${list(topics, ([name], i) => `<option value="${i}">${esc(name)}</option>`)}</select>
    <select name="kind" aria-label="Entity type"><option value="">All types</option>${list(Object.entries(kinds),
      ([key, value]) => `<option value="${key}">${value}</option>`)}</select>` : ''}
    <button type="reset">Reset</button></form><p class="count" aria-live="polite">${count} records</p>`;
}

function crosswalks(snapshot) {
  const candidates = [...fixedIdentifiers(snapshot)].map(input => resolveIdentifier(snapshot, input));
  const examples = benchmark(snapshot).rows.filter(row => row.input.namespace === 'cyclonedx');
  return Map.groupBy([...candidates, ...examples].filter(row =>
    row.status === 'matched' && row.route === 'adapter' && row.scope === 'entity'), row => row.entityId);
}

function exactKeys(values) {
  return values.map(s => encodeURIComponent(s.toLowerCase().replace(/\s*,\s*/g, ','))).join(' ');
}

// Keep each namespace/value pair together. Combining separate tokens on a
// multi-field record would accept a real value in the wrong field.
function searchKeys(fields) {
  return exactKeys(fields.flatMap(({ namespace, value }) => [value, namespace + ':' + value]));
}

function catalogue(entities, views, external) {
  const openssl = entities.filter(e => e.identifiers.some(i => i.namespace === 'openssl.cipher'));
  const namespaces = new Set([...engineeringIdentifiers()].map(i => i.namespace));
  const software = [...external].filter(([, rows]) => rows.some(r => namespaces.has(r.input.namespace)));
  const topics = [...selections, ['OpenSSL cipher names', openssl.map(e => e.id)],
    ['Engineering identifiers', software.map(([id]) => id)]];
  return heading('Risk catalogue', 'Find an algorithm, curve or protocol by name, alias or identifier. Explore <a href="entities/secp256r1.html">P-256</a>, <a href="entities/ssh-mlkem768x25519-sha256.html">SSH hybrid key exchange</a> or <a href="entities/ml-kem-768.html">ML-KEM-768</a>.') +
    filters('Search names, identifiers or aliases', entities.length, topics) +
    '<p class="scope-note">For a code shared by several fields, include its namespace. Try <code>iana.ikev2.ke:20</code> or <code>iana.ikev2.encr:20</code>. Curves count recorded uses. Other counts include projected assessments. Pending cases are included.</p>' +
    `<div class="row labels" aria-hidden="true"><span>Entity</span><span>Type</span><span>Assessments</span><span>Facts</span></div>` +
    list(entities, e => {
      const view = views.get(e.id);
      const title = displayName(e);
      const exchange = hybridExchange(e);
      const native = [e.id, e.name, ...identifiers(e), ...(title !== e.name ? [title] : []), ...browseTerms(e)];
      const selected = topics.flatMap(([, ids], i) => ids.includes(e.id) ? [i] : []);
      const aliases = title !== e.name ? [e.name] : [...(e.synonyms ?? []), ...e.identifiers.map(i => i.value)];
      const hint = exchange ? exchange.variant + ' · ' + e.name : [...new Set(aliases)].filter(a => a !== title).slice(0, 3).join(' · ');
      const fields = (external.get(e.id) ?? []).map(row => row.input);
      const extra = fields.flatMap(({ namespace, value }) => [namespace, value]);
      const names = exactKeys(title === e.name ? [e.name] : [e.name, title]);
      return `<a class="row" href="entities/${e.id}.html" data-kind="${e.kind}" data-topics="${selected.join(' ')}" data-names="${names}" data-keys="${searchKeys(e.identifiers)}" data-adapter="${searchKeys(fields)}" data-native="${search(native)}" data-search="${search([...native, ...extra])}">
        <strong>${esc(exchange?.title ?? title)}${e.specification_status === 'draft' ? ' <small>Draft</small>' : ''}${hint ? `<small class="spelling">${esc(hint)}</small>` : ''}${extra.length ? '<small data-crosswalk hidden> · External crosswalk</small>' : ''}</strong>
        <span>${kinds[e.kind]}</span><span>${view.cases ? caseCount(view) : `${view.rows.length}<i> ${view.rows.length === 1 ? 'assessment' : 'assessments'}</i>`}</span><span>${e.facts.length}<i> ${e.facts.length === 1 ? 'fact' : 'facts'}</i></span></a>`;
    });
}

function specification(e) {
  return e.specification_status === 'draft' ? ' · Draft specification'
    : e.specification_status === 'deprecated' ? ' · Deprecated' : '';
}

function definition(e, view) {
  const id = e.id === 'ssh-rsa' ? 'ssh-rsa-public-key-format' : e.id + '-definition';
  return e.facts.find(f => f.id === id)?.statement ?? view.item?.summary ??
    (!view.rows.length && e.facts.find(f => f.statement)?.statement);
}

function identity(e, view, technical = false) {
  const exchange = hybridExchange(e);
  const status = `<small>${kinds[e.kind]}${specification(e)}</small>`;
  const aliases = e.synonyms ?? [];
  if (exchange) {
    // The contribution panel already contains the registered name and code.
    const namespaces = [...new Set(e.identifiers.map(i => i.namespace))];
    return `${technical ? '' : exchangeDetails(e, exchange)}${status}
      <details><summary>Record ID and lookup fields</summary>
      ${list([e.id, ...namespaces, ...aliases], v => `<code class="alias">${esc(v)}</code>`)}</details>`;
  }
  const summary = !technical && definition(e, view);
  const spellings = new Set(e.identifiers.map(i => i.value));
  const title = displayName(e);
  const other = [...new Set([e.name, ...aliases])].filter(v => v !== title && !spellings.has(v));
  return `${summary ? `<p class="definition">${esc(summary)}</p>` : ''}
    ${status} <small>· ${e.id}</small>
    ${list(other, s => `<code class="alias">${esc(s)}</code>`)}
    ${list([...Map.groupBy(e.identifiers, i => i.namespace)], ([ns, group]) =>
      `<div class="field"><b>${esc(fieldLabel(ns))}</b> ${list(group, i => `<code>${esc(i.value)}</code>`)}<small>${esc(ns)}</small></div>`)}`;
}

function operationGuide(guide) {
  if (!guide) return '';
  return `<section class="components"><h2>${esc(guide.operation)}</h2>
    <p>${esc(guide.boundary)}</p>
    <h3>Fields to verify</h3><ul>${list(guide.checks, check => `<li>${esc(check)}</li>`)}</ul>
    <details><summary>Operation sources</summary>
      ${list(guide.sourceIds, id => `<a class="cite" href="../evidence.html#${esc(id)}">${esc(id)}</a>`)}
    </details></section>`;
}

function detail(e, view, context, guide, external = []) {
  const { revision, names, evidence } = context;
  const parts = e.facts.filter(f => f.relation?.kind === 'component');
  const exchange = hybridExchange(e);
  const owned = view.rows.filter(d => d.scope.entity === e.id);
  const summary = !exchange && definition(e, view);
  const group = view.item?.group;
  return `<div class="entity">
    <div class="actions"><a href="../index.html">← Catalogue</a>
      <a href="../compare.html#left=${e.id}">Compare this entity →</a>
      ${e.kind === 'composite' ? `<a href="../atlas.html#${e.id}">Explore in Atlas →</a>` : ''}
      <a href="#records">Technical details ↓</a></div>
    <div class="entity-intro"><div>
      <div class="caption">${esc(group ?? kinds[e.kind])}${specification(e)}</div>
      <h1>${esc(exchange?.title ?? displayName(e))}</h1>
      ${summary ? `<p class="definition">${esc(summary)}</p>` : ''}
      ${exchange ? exchangeDetails(e, exchange) : ''}
    </div>${overview(view)}</div>
    ${assessments(view, context)}
    ${curveReferences(view, context)}
    ${operationGuide(guide)}
    ${parts.length ? `<section class="components"><h2>Component roles</h2>
      <p>Check each role separately. A component assessment applies only within its stated scope.</p>
      <dl>${list(parts, ({ relation: r }) => `<dt><a href="${r.target}.html">${esc(names.get(r.target))}</a></dt><dd>${esc(r.role ?? "Component")}</dd>`)}</dl></section>` : ''}
    <section id="records"><h2>Technical details</h2>
    ${identity(e, view, true)}
    ${external.length ? `<details><summary>External identifier crosswalk · ${external.length}</summary>
      <p>These search aids come from the identifier adapter, outside the approved snapshot. Names alone cannot establish installed support, runtime use or measured parameters.</p>
      ${list(external, ({ input, sources, declared }) => `<a class="cite" href="${esc(sources[0])}">${esc(input.namespace)} · ${esc(input.value)}${Object.keys(declared).length ? ' · ' + esc(declaredParameters(declared)) : ''} ↗</a>`)}</details>` : ''}
    <details${view.rows.length ? '' : ' open'}><summary>Reviewed facts · ${e.facts.length}</summary>
      ${list(e.facts, f => `<article id="${esc(f.id)}"><code>${esc(f.id)}</code>
        ${f.relation?.target ? `<p><a href="${esc(f.relation.target)}.html">${esc(names.get(f.relation.target) ?? f.relation.target)} →</a></p>` : ''}
        ${f.statement ? '<p>' + esc(f.statement) + '</p>' : json(f.relation)}<details><summary>Scope and structured data</summary>${json(f)}</details>
        <div class="source-links">${sourceLinks(f.evidence, evidence)}</div></article>`)}</details>
    ${owned.length ? `<details><summary>Original assessments · ${owned.length}</summary>
      ${list(owned, d => `<a href="#assessment-${esc(d.id)}">${esc(d.id)}</a>${json(d)}`)}</details>` : ''}
    <details><summary>Entity record, notes and institutional positions</summary>${json(e)}</details>
    ${links(e, 'entity', revision)}
    </section></div>`;
}

function evidence(data) {
  const sources = data.evidence;
  return heading('Evidence index', 'Find the source, document version and exact location behind a reviewed claim.') +
    filters('Search sources, titles or locators', sources.length) +
    list(sources, s => {
      if (!/^https?:\/\//.test(s.url)) throw new Error('Invalid source URL');
      return `<article id="${s.id}" data-search="${search([s.id, s.publisher, s.title, s.document_id, s.document_version, s.locator])}">
        <code>${s.id}</code><h3><a href="${esc(s.url)}">${esc(s.title)} ↗</a></h3>
        <small>${esc([s.publisher, s.document_id, s.document_version].filter(Boolean).join(' · '))}</small>
        <p>${esc(s.locator)}</p>${links(s, 'evidence', data.release.data_revision)}</article>`;
    });
}

function compare(entities, views, context) {
  const options = list(entities, e => `<option value="${e.id}">${esc(displayName(e))} · ${e.id}</option>`);
  return heading('Compare scopes', 'Compare assessments under their stated conditions. Curves show specific uses, including assessments recorded on protocols and algorithms.') +
    `<noscript>Enable JavaScript to compare entities.</noscript><form class="pair" action="compare.html">
    <select aria-label="First entity" name="left">${options}</select>
    <select aria-label="Second entity" name="right">${options}</select></form><div class="pair" id="results"></div>` +
    list(entities, e => {
      const view = views.get(e.id);
      return `<template id="${e.id}"><div><h2><a href="entities/${e.id}.html">${esc(displayName(e))} →</a></h2>
        ${overview(view)}
        <details><summary>Identifiers and record details · ${e.facts.length} facts</summary>${identity(e, view)}</details>
        ${assessments(view, context, true)}</div></template>`;
    });
}

export function* pages(data, digest, coverageStats, banking) {
  for (const { id } of [...data.entities, ...data.evidence]) {
    if (!/^[a-z0-9-]+$/.test(id)) throw new Error('Invalid page identifier ' + id);
  }
  banking ??= buildCatalog(data, digest);
  const external = crosswalks(data);
  const facts = new Map(data.entities.flatMap(e => e.facts.map(fact => [fact.id, { entity: e.id, fact }])));
  const byId = Map.groupBy([...data.decisions, ...data.projections], d => d.scope.entity);
  const entities = data.entities.toSorted((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const names = new Map(entities.map(e => [e.id, displayName(e)]));
  const views = riskViews(entities, byId, banking.items);
  const curves = new Map();
  for (const view of views.values()) {
    for (const d of view.rows) {
      if (!view.cases || d.scope.entity === view.id) continue;
      if (!curves.has(d.id)) curves.set(d.id, []);
      curves.get(d.id).push(view.id);
    }
  }
  const context = {
    names, facts, banking, curves, owners: new Map(data.decisions.map(d => [d.id, d.scope.entity])),
    evidence: new Map(data.evidence.map(s => [s.id, s])), revision: data.release.data_revision,
  };
  yield ['index.html', page('Catalogue', 'index', data, digest, catalogue(entities, views, external))];
  yield ['evidence.html', page('Evidence', 'evidence', data, digest, evidence(data))];
  yield ['compare.html', page('Compare', 'compare', data, digest, compare(entities, views, context))];
  yield ['atlas.html', page('Atlas', 'atlas', data, digest, atlas(entities, byId))];
  yield ['coverage.html', page('Coverage', 'coverage', data, digest, coverage(coverageStats))];
  for (const e of entities) {
    yield [`entities/${e.id}.html`, page(displayName(e), 'index', data, digest,
      detail(e, views.get(e.id), context, paymentGuide(e.id, id => facts.get(id).fact.evidence), external.get(e.id)), '../', e.id)];
  }
}
