import { assessmentGroups, lengthText, risk, scopeLabel } from './assessments.mjs';
import { esc } from './escape.mjs';

const list = (values, render) => values.map(render).join('');
const anchor = id => 'assessment-' + esc(id);
const badge = status => `<span class="status ${status}">${risk[status][0]}</span>`;

// The banking catalogue supplies reviewed navigation paths, never additional verdicts.
// Keep the original records for Atlas, provenance links and the unmodified JSON.
export function riskViews(entities, byId, items) {
  return new Map(entities.map(({ id }) => {
    const item = items[id];
    const owned = byId.get(id) ?? [];
    const applications = item?.curveApplications;
    if (!applications) return [id, { id, item, rows: owned }];
    const cases = new Map();
    const rows = applications.map(app => {
      const d = byId.get(app.subject)?.find(r => r.id === app.assessmentId);
      if (!d || cases.has(d.id) || app.path.at(-1) !== id) throw Error('Invalid use on ' + id);
      for (const [key, value] of Object.entries(app.selected ?? {})) {
        const allowed = d.scope.when?.[key];
        if (!Array.isArray(allowed) || !allowed.includes(value)) throw Error('Invalid selector for ' + d.id);
      }
      cases.set(d.id, app);
      return d;
    });
    if (owned.some(d => !cases.has(d.id))) throw Error('Missing curve assessment on ' + id);
    return [id, { id, item, rows, cases }];
  }));
}

export function caseCount({ rows, cases }) {
  const noun = cases ? 'use' : 'assessment';
  return rows.length + ' ' + noun + (rows.length === 1 ? '' : 's');
}

export function overview(view) {
  const groups = Map.groupBy(view.rows, d => d.status);
  const total = view.rows.length;
  const rated = total - (groups.get('to-confirm')?.length ?? 0);
  const entries = Object.keys(risk).filter(key => groups.has(key));
  return `<aside class="risk-summary" aria-label="Risk overview">
    <div class="summary-title"><b>Risk overview</b>${total ? `<span>${caseCount(view)} · ${rated} rated</span>` : badge('none')}</div>
    ${total ? `<div class="distribution" aria-hidden="true">${list(entries, key =>
      `<i class="${key}" style="flex:${groups.get(key).length}"></i>`)}</div>
    ${list(entries, key => `<div class="outcome">${badge(key)}<strong>${groups.get(key).length}</strong></div>`)}
    ${rated < total ? '<p>Cases marked “To confirm” still need evidence for a rating.</p>' : ''}`
    : '<p>No assessment is recorded for this entity. Identifiers and component links alone cannot establish a rating.</p>'}
    </aside>`;
}

function valueText(value) {
  if (Array.isArray(value)) return value.map(valueText).join(' or ');
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'object') return lengthText(value);
  return String(value);
}

function requirements(when) {
  return `<dl class="requirements">${list(Object.entries(when), ([key, value]) =>
    `<dt>${esc(scopeLabel(key))}</dt><dd>${esc(valueText(value))}</dd>`)}</dl>`;
}

function conditions({ when, conditions, except }, selected) {
  return `${conditions ? list(conditions, text => `<p class="condition">${esc(text)}</p>`) : ''}
    ${when ? requirements({ ...when, ...selected }) : ''}
    ${except ? list(except, rule => `<div class="exclusion"><b>Excluded when all of these match</b>${requirements(rule.when)}</div>`) : ''}`;
}

function sourceName(s) {
  const label = s.document_id && s.document_id.length <= 34 ? s.document_id : s.title;
  const version = s.document_version;
  if (!version || version.length > 48) return label;
  if (version === label || version.startsWith(label + '-')) return version;
  if (version === 'Published RFC' && label.startsWith('RFC ')) return label;
  return label + ' · ' + version;
}

export function sourceLinks(ids, evidence, prefix = '../') {
  const sources = [...new Set(ids)].map(id => evidence.get(id));
  const locations = Map.groupBy(sources, sourceName);
  return list(sources, s => {
    const name = sourceName(s);
    const group = locations.get(name);
    const suffix = group.length > 1 ? ' · location ' + (group.indexOf(s) + 1) : '';
    return `<a href="${prefix}evidence.html#${esc(s.id)}" title="${esc(s.title + ' · ' + s.locator)}">${esc(name + suffix)}</a>`;
  });
}

function basis(d, { facts, names, evidence, owners }) {
  const groups = Map.groupBy(d.citations, c => c.fact);
  return `<details class="basis"><summary>Assessment basis and source locations</summary>
    ${d.question ? `<p><b>Open question</b> ${esc(d.question)}</p>` : ''}
    ${!d.decision ? '<p>Direct assessment of this use.</p>' : ''}
    ${d.criteria ? `<p><b>Methodology</b> ${esc(d.criteria.join(', '))}</p>` : ''}
    ${d.decision ? `<p>Projected from <a href="${owners.get(d.decision)}.html#${anchor(d.decision)}">${esc(names.get(owners.get(d.decision)))}</a> through the recorded binding <code>${esc(d.path)}</code>.</p>` : ''}
    ${list([...groups], ([id, citations]) => {
      const { entity, fact } = facts.get(id);
      const passages = [...new Set(citations.map(c => c.passage).filter(Boolean))];
      return `<div class="support"><a href="${entity}.html#${esc(id)}">${esc(names.get(entity))} · Reviewed fact</a>
        ${fact.statement ? `<p>${esc(fact.statement)}</p>` :
          `<p>${esc(fact.relation.role ?? scopeLabel(fact.relation.kind))} · ${esc(names.get(fact.relation.target))}</p>`}
        ${list(passages, text => `<p>${esc(text)}</p>`)}
        ${list(citations, ({ source }) => {
          const s = evidence.get(source);
          return `<p><a href="${esc(s.url)}">${esc(s.title)} ↗</a> · ${esc(s.locator)}</p>`;
        })}</div>`;
    })}</details>`;
}

function provenance(d, app, view, { names, curves }, compare) {
  const prefix = compare ? 'entities/' : '';
  const owner = d.scope.entity;
  const via = app?.path.length === 3 ? app.path[1] : null;
  const related = !app && curves.get(d.id);
  const link = owner !== view.id || compare
    ? `<a href="${prefix}${owner}.html#${anchor(d.id)}">View assessment on ${esc(names.get(owner))} →</a>` : '';
  return `${app?.category === 'Hybrid exchange' ? '<p><b>Applies to the whole hybrid exchange.</b></p>' : ''}
    ${via ? `<p>Via <a href="${prefix}${via}.html">${esc(names.get(via))}</a></p>` : ''}
    ${link ? `<p>${link}</p>` : ''}
    ${related ? `<p>Curve uses · ${related.map(id =>
      `<a href="${prefix}${id}.html#${anchor(d.id)}">${esc(names.get(id))}</a>`).join(', ')}</p>` : ''}`;
}

export function assessments(view, context, compare = false) {
  if (!view.rows.length) return '';
  const index = [];
  function render(d, scenario) {
    const app = view.cases?.get(d.id);
    const { property, use, protocol, threat } = d.scope;
    const title = app?.title ?? scenario ?? scopeLabel(property);
    const subtitle = app || scenario ? scopeLabel(property) : scopeLabel(use);
    const level = scenario ? 4 : 3;
    const id = anchor(d.id);
    const sources = d.citations.map(c => c.source);
    const scope = [subtitle, scenario && scopeLabel(use), protocol]
      .filter(part => part && part !== title && !title.startsWith(part + ' ·'));
    const label = scenario ? scopeLabel(property) + ' · ' + title : title;
    if (!compare) index.push(`<a href="#${id}"><span>${esc(label)}</span>${badge(d.status)}</a>`);
    return `<section class="use-case"${compare ? '' : ` id="${id}"`}>
      <div class="case-heading">
        ${badge(d.status)}${d.decision ? '<small>Projected</small>' : ''}
        <h${level}>${esc(title)}</h${level}>
        ${scope.length ? `<p>${esc([...new Set(scope)].join(' · '))}</p>` : ''}
        ${threat ? `<p class="threat"><b>Threat</b> ${esc(threat)}</p>` : ''}
        ${provenance(d, app, view, context, compare)}
      </div>
      <div class="reason">
        <b class="caption">Why this status</b><p>${esc(d.reason)}</p>
        ${d.resolution_needed ? `<div class="needed"><b class="caption">Evidence needed</b><p>${esc(d.resolution_needed)}</p></div>` : ''}
        ${d.scope.conditions || d.scope.when || d.scope.except ? `<div class="scope-terms"><b class="caption">Applies when</b>
          ${conditions(d.scope, app?.selected)}</div>` : ''}
        <div class="source-links"><b>Sources</b>${sourceLinks(sources, context.evidence, compare ? '' : '../')}</div>
        ${compare ? '' : basis(d, context)}
        ${!compare && view.rows.length > 2 ? '<a class="back" href="#uses">↑ All uses</a>' : ''}
      </div></section>`;
  }
  const body = view.cases ? list(view.rows, d => render(d)) : assessmentGroups(view.rows, 3, render);
  if (compare) return body;
  const intro = view.cases
    ? 'Each status applies to one use under the conditions shown. The curve itself has no overall rating.'
    : 'Check the use and conditions before applying a rating. No deployment has been evaluated.';
  return `<section id="uses"><h2>Risk by use</h2><p class="scope-note">${intro}</p>
    ${index.length > 1 ? `<nav class="case-index" aria-label="Jump to a use">${index.join('')}</nav>` : ''}
    ${body}</section>`;
}

// A catalogue edge can be a registration, supported option or package reference.
// Do not give it the status of its parent or create an entity page for a library.
export function curveReferences({ item, cases }, { banking, evidence }) {
  if (!cases) return '';
  const links = item.usedBy.flatMap(id => {
    const parent = banking.items[id];
    return parent.components.filter(edge => edge.target === item.id && !item.curveApplications.some(app =>
      app.path.at(-2) === id && (app.path.length === 3 || !app.role || app.role === edge.role))).map(edge => {
      const name = esc(parent.displayName);
      const sources = list(edge.sourceIds, ref => {
        if (evidence.has(ref)) return sourceLinks([ref], evidence);
        const s = banking.sources[ref];
        if (!/^https:\/\//.test(s.url)) throw Error('Invalid catalogue URL');
        return `<a href="${esc(s.url)}">${esc(s.version)} ↗</a>`;
      });
      return `<dt>${parent.entityId ? `<a href="${parent.entityId}.html">${name}</a>` : name}</dt>
        <dd>${esc(edge.role)}<div class="source-links">${sources}</div></dd>`;
    });
  });
  if (!links.length) return '';
  return `<section class="references"><h2>Related references</h2>
    <p class="scope-note">These entries mention this curve without a matching assessment for the role shown. They are excluded from the overview.</p>
    <dl>${links.join('')}</dl></section>`;
}
