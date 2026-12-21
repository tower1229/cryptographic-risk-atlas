import { esc } from './escape.mjs';
import { exchangeSummary } from './topics.mjs';

// The detail, comparison and Atlas views share the same roles and registry spelling.
export function exchangeDetails(e, x) {
  return `<div class="exchange"><p>${esc(exchangeSummary(x))}</p>
    <dl><dt>Classical exchange</dt><dd>${esc(x.classical)}</dd>
    <dt>Post-quantum KEM</dt><dd>${esc(x.kem)}</dd>
    ${x.hash ? `<dt>Combining hash</dt><dd>${esc(x.hash)}</dd>` : ''}
    <dt>${x.hash ? 'SSH method name' : 'TLS group name'}</dt><dd><code class="alias">${esc(e.name)}</code></dd>
    ${x.groupNumber ? `<dt>Group ID</dt><dd><code>${esc(x.groupNumber)} · ${esc(x.groupHex)}</code></dd>` : ''}</dl></div>`;
}
