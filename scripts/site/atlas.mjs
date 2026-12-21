import { exchangeDetails } from './exchange.mjs';
import { displayName, hybridExchange, selections } from './topics.mjs';
import { assessmentGroups } from './assessments.mjs';
import { esc } from './escape.mjs';

const risk = {
  'quantum-vulnerable': ['Quantum-vulnerable', 'amber'],
  weak: ['Classically weak', 'red'],
  'to-confirm': ['To confirm', 'slate'],
  'quantum-safe': ['Quantum-safe', 'green2'],
  none: ['Unassessed', 'unknown'],
};
const keys = Object.keys(risk);
const palette = (k) => `var(--${risk[k][1]})`;
const label = (e) => e.statuses.map((k) => risk[k][0]).join(', ');
const dot = (k) => `<i style="background:${palette(k)}"></i>${risk[k][0]}`;
const badges = (e) => e.statuses.map((k) => `<span class="status ${k}">${dot(k)}</span>`).join('');

// Use equal angular spans. Colours represent distinct outcomes, never severity.
function wheel(sorted) {
  const total = sorted.length;
  const xy = (a, r) => [Math.sin(a) * r, -Math.cos(a) * r];
  const pt = (a, r) =>
    xy(a, r)
      .map((n) => n.toFixed(2))
      .join(' ');
  function wedge(start, end, r1, r2) {
    const big = Number(end - start > Math.PI);
    return `M${pt(start, r1)}L${pt(start, r2)}A${r2} ${r2} 0 ${big} 1 ${pt(end, r2)}L${pt(end, r1)}A${r1} ${r1} 0 ${big} 0 ${pt(start, r1)}Z`;
  }
  const full = 2 * Math.PI;
  function bands(e, mid, angle, inner, outer) {
    return e.statuses
      .map((k, n, all) => {
        const d = angle / all.length,
          a = mid - angle / 2 + n * d;
        return `<path fill="${palette(k)}" d="${wedge(a, a + d, inner, outer)}"/>`;
      })
      .join('');
  }
  function titleLines(name, width) {
    if (name.length <= width) return [name];
    // Balance the two lines inside the label's hit area, including selected text.
    const splits = [...name.matchAll(/\s+|(?<=-)/g)].map(m =>
      [name.slice(0, m.index), name.slice(m.index + m[0].length)]);
    return splits.sort(([a, b], [c, d]) => Math.max(a.length, b.length) - Math.max(c.length, d.length))[0] ?? [name];
  }
  function radial() {
    const small = total > 32,
      step = full / total;
    const R = 229,
      inner = 87,
      max = Math.max(7, ...sorted.map((e) => e.parts.length)),
      pitch = (R - inner - 23) / max;
    const guide = Array.from({ length: max + 1 }, (_, i) => `<circle r="${R - 23 - i * pitch}" />`).join('');
    const ticks = Array.from(
      { length: total * 5 },
      (_, i) => `M${pt((i * step) / 5, 235)}L${pt((i * step) / 5, i % 5 ? 238 : 242)}`,
    ).join('');
    const pieces = sorted
      .map((e, i) => {
        const a = step * (i + 0.5),
          side = i < Math.ceil(total / 2) ? 1 : -1;
        const sideIndex = side > 0 ? i : total - 1 - i,
          count = side > 0 ? Math.ceil(total / 2) : Math.floor(total / 2);
        const y = (sideIndex - (count - 1) / 2) * (count > 1 ? 506 / (count - 1) : 0);
        // Round the bend before using it for both the path and the label offset.
        // The last digits of sin and cos can vary between build platforms.
        const base = xy(a, 248).map(n => Number(n.toFixed(2))),
          x = side * Math.max(Math.abs(base[0]) + 13, Math.sqrt(Math.max(0, 259 ** 2 - y * y)) + 14);
        const start = pt(a, R + 5);
        let lines;
        if (e.exchange) lines = [e.exchange.protocol + ' key exchange', e.exchange.classical + ' · ' + e.exchange.kem];
        else if (e.id === 'ssh-mldsa44-ed25519') lines = ['SSH signature', 'ML-DSA-44 · Ed25519'];
        else if (e.id === 'ssh-mldsa87-p384') lines = ['SSH signature', 'ML-DSA-87 · P-384'];
        else lines = titleLines(displayName(e), Math.floor((438 - Math.abs(x)) / 9.5));
        const name = `<text x="${x + side * 9}" y="${y}" text-anchor="${side > 0 ? 'start' : 'end'}" dominant-baseline="central">${lines.map((t, j) => `<tspan${(e.exchange || e.id.startsWith('ssh-mldsa')) && j ? ' class="variant"' : ''} x="${x + side * 9}" y="${y + (j - (lines.length - 1) / 2) * 15}">${esc(t)}</tspan>`).join('')}</text>`;
        const colored = e.parts
          .map(({ child }, j) => {
            const r = R - 23 - j * pitch;
            return `<g data-part="${j}" class="cell"><title>${esc(displayName(child))} · ${label(child)}</title>${bands(child, a, step * 0.89, r - pitch * 0.8, r)}</g>`;
          })
          .join('');
        return `<g class="sector" data-pick="${i}" tabindex="0" role="button" aria-label="${esc(displayName(e) + ' · ' + label(e) + ' · ' + e.parts.length + ' components')}" style="--tone:${palette(e.statuses[0])}">
   <path class="slice" fill="transparent" d="${wedge(a - step * 0.49, a + step * 0.49, inner - 2, R + 8)}"/>
   <path class="ray" d="M${pt(a - step * 0.5, inner - 2)}L${pt(a - step * 0.5, R + 4)}"/>
   <g class="crown"><title>${esc(displayName(e))} · ${label(e)}</title>${bands(e, a, step * 0.94, R - 16, R)}</g>
   ${colored}
   <path class="selector" d="${wedge(a - step * 0.48, a + step * 0.48, R + 4, R + 7)}"/>
   ${
     small
       ? ''
       : `<path class="leader" d="M${start}L${base.join(' ')}L${x - side * 6} ${y}H${x}"/><circle class="hub" cx="${x}" cy="${y}" r="2.7"/>
   <rect x="${side === 1 ? x : -449}" y="${y - 18}" width="${449 - Math.abs(x)}" height="36" fill="transparent"/>${name}`
   }
   </g>`;
      })
      .join('');
    return `<svg id="wheel" viewBox="${small ? '-252 -252 504 504' : '-450 -282 900 564'}" aria-label="Composite assessments and direct components">
   <g class="rulers" fill="none">${guide}<circle r="211"/><circle r="234"/><circle r="77"/><path d="${ticks}"/></g>
   ${pieces}
   <g text-anchor="middle" class="nucleus"><circle r="72"/><text y="4" class="total">${total}</text><text y="31">composites</text></g>
  </svg>`;
  }
  return radial();
}

function assessment({ scope, status }, scenario) {
  const when = scope.when ?? {};
  const title = scenario ?? [when.bitcoin_output_type ?? scope.protocol ?? scope.property ?? scope.use].flat().join(' · ');
  const conditions = Object.entries(when)
    .filter(([k]) => k !== 'bitcoin_output_type')
    .map(([k, v]) =>
      k === 'signer_public_key_known'
        ? 'Signer public key ' + (v ? 'known' : 'unknown')
        : k.replaceAll('_', ' ') + ' · ' + (Array.isArray(v) ? v.join(', ') : JSON.stringify(v)),
    );
  const use = scope.use.replaceAll('-', ' ');
  return `<div class="scope">${scenario ? `<h5>${esc(title)}</h5>` : `<b>${esc(title)}</b>`} <span class="info">${dot(status)}</span>
    <div class="info">${esc([use[0].toUpperCase() + use.slice(1), ...conditions].join(' · '))}</div>
    <details><summary>Scope</summary>${esc([scope.protocol, scope.property, scope.threat, ...(scope.conditions ?? [])].filter(Boolean).join(' · '))}</details></div>`;
}

function profile(e, i) {
  return `<section data-profile="${e.id}" ${i ? 'hidden' : ''}>
    <h2>${esc(e.exchange?.title ?? displayName(e))}</h2>
    ${e.specification_status === 'draft' ? '<p class="note">Registered with a draft specification.</p>' : ''}
    ${e.id.startsWith('ssh-mldsa') ? `<small class="spelling">${esc(e.identifiers[0].value)}</small>` : ''}
    ${e.exchange ? exchangeDetails(e, e.exchange) : displayName(e) !== e.name ? `<small class="spelling">${esc(e.name)}</small>` : ''}${badges(e)}
    <h3 class="line">Overall assessments<span>${e.ds.length}</span></h3>
    ${assessmentGroups(e.ds, 4, assessment) || '<p class="note">No assessment for this composite.</p>'}
    <h3 class="line">Direct components<span>${e.parts.length}</span></h3>
    ${e.parts.map(({ child, roles }) => `<a class="line part" href="entities/${child.id}.html"><b>${esc(displayName(child))}</b><span>${child.statuses.map(dot).join(' · ')}</span><small>${esc(roles.join(' · '))}</small></a>`).join('')}
    <p class="note">Each component is assessed independently. Its status does not carry over to the whole system.</p>
    <a class="line cta" href="entities/${e.id}.html">View assessments and evidence <span>→</span></a></section>`;
}

function matrixRow(e, i) {
  const tiles = e.parts
    .map(
      ({ child }) =>
        `<span title="${esc(displayName(child))} · ${label(child)}">${child.statuses
          .map((k) => `<i style="background:${palette(k)}"></i>`)
          .join('')}</span>`,
    )
    .join('');
  const title = e.exchange ? `${esc(e.exchange.title)}<small class="variant">${esc(e.exchange.variant)}</small>`
    : esc(displayName(e));
  return `<button class="matrix-row" data-pick="${i}"><strong>${title}</strong>
    <span>${e.statuses.map(dot).join('<br>')}</span><span class="tiles">${tiles || '—'}</span></button>`;
}

export function atlas(entities, byId) {
  const index = new Map(
    entities.map((e) => {
      const ds = byId.get(e.id) ?? [];
      const statuses = [...new Set(ds.map((d) => d.status))];
      return [e.id, { ...e, ds, statuses: statuses.length ? statuses : ['none'] }];
    }),
  );
  const sorted = [...index.values()].filter((e) => e.kind === 'composite');
  if (!sorted.length) return '<h1>No composite systems</h1>';
  for (const e of sorted) {
    e.exchange = hybridExchange(e);
    const links = e.facts.filter(f => f.relation?.kind === 'component');
    const targets = Map.groupBy(links, f => f.relation.target);
    e.parts = [...targets].map(([id, facts]) => ({
      child: index.get(id), roles: [...new Set(facts.map(f => f.relation.role).filter(Boolean))],
    }));
  }
  // Keep related negotiation methods together regardless of assessment status.
  const featured = [...selections.get('TLS'), ...selections.get('SSH')];
  const rank = new Map(featured.map((id, i) => [id, i]));
  sorted.sort((a, b) =>
    (rank.get(a.id) ?? rank.size) - (rank.get(b.id) ?? rank.size) ||
    displayName(a).localeCompare(displayName(b), 'en'));
  return `<div class="top"><div><h1>Composite risk atlas</h1>
    <p>Explore how composite systems and their individual components are assessed.</p></div>
    <div class="switch"><button data-mode="radial" aria-pressed="true">◉ Radial</button><button data-mode="matrix" aria-pressed="false">▦ Matrix</button></div></div>
    <noscript>Enable JavaScript to explore the atlas or open the <a href="index.html">catalogue</a>.</noscript>
    <div class="atlas"><figure>
    <div class="line"><div class="cap">Composite systems</div><div class="info" id="guide"><span><b>Outer ring</b> · Overall assessments</span><span><b>Inner rings</b> · Direct components</span></div></div>
    ${wheel(sorted)}
    <div id="matrix" hidden><div class="matrix-row"><b>Composite</b><b>Overall</b><b>Parts</b></div>${sorted.map(matrixRow).join('')}</div>
    <div class="legend">${keys.map((k) => `<span>${dot(k)}</span>`).join('')}</div></figure>
    <aside><div class="line"><div class="cap">Selected composite</div>
    <div><button data-step="-1" aria-label="Previous composite">←</button> <small id="position">1 / ${sorted.length}</small> <button data-step="1" aria-label="Next composite">→</button></div></div>
    <div aria-live="polite">${sorted.map(profile).join('')}</div></aside></div>
    <p class="note">Select a composite to inspect it. Split colours show distinct outcomes across scopes, including projected assessments. Segment size does not indicate likelihood or impact. Empty grid cells are spacing only.</p>`;
}

function metric(name, ratio) {
  const { numerator, denominator, percentage } = ratio;
  return `<div class="metric"><b>${esc(name)}</b><progress aria-label="${esc(name)}" value="${numerator}" max="${denominator}"></progress>
    <span>${numerator} / ${denominator} · ${percentage}%</span></div>`;
}

export function coverage({ cyclonedx: c, standards }) {
  return `<h1>Catalogue coverage</h1><p>Each reference set has its own denominator. Coverage measures what the database records and does not indicate security.</p>
    <h2>CycloneDX</h2><p>Algorithm families in the <a href="${esc(c.source.registryUrl)}">cryptography registry</a> snapshot dated ${esc(c.source.lastUpdated.slice(0, 10))}.</p>
    ${metric('In the catalogue', c.cataloguePresence)}${metric('At least one definite assessment', c.definiteAssessmentCoverage)}
    <details><summary>Unresolved families</summary>${c.unresolvedFamilies.map((f) => `<div>${esc(f.name)} · ${esc(f.coverage)}</div>`).join('')}</details>
    <h2>Standards and registries</h2><p>IANA counts cover selected entries only. Expand a reference for its scope and counting rules.</p>
    ${Object.values(standards)
      .map(
        (s) => `<section>${metric(s.source.name, s.coverage)}
      <details><summary>Scope and source</summary><p>${esc(s.scope)}</p><p>${esc(s.denominatorRule)}</p>
      <a href="${esc(s.source.url)}">${esc(s.source.name)} ↗</a>
      ${s.groups.map((g) => metric(g.name, g.coverage)).join('')}</details></section>`,
      )
      .join('')}`;
}
