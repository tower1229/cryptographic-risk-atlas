// Keep this browser-safe function self-contained for the standalone design.
// Exact technical names take precedence over navigation and related spellings.
export function searchCatalog(catalog, query) {
  const fold = text => text.trim().toLowerCase().replace(/\s*,\s*/g, ',');
  const raw = fold(query);
  const qualified = /^https?:\/\//.test(raw) ? null : /^([a-z][a-z0-9.-]*)\s*:\s*(.+)$/.exec(raw)
    || /^((?:[a-z]+\.)+[a-z][a-z0-9.-]*|oid)\s+(.+)$/.exec(raw);
  const ns = qualified?.[1] === 'oid' ? 'asn1.oid' : qualified?.[1];
  const q = qualified ? qualified[2] : raw;
  if (!q || !/[a-z0-9]/.test(q)) return [];
  const strict = Boolean(ns) || /^(?:\d+(?:\.|$)|0x|ckm_|https?:\/\/|bcrypt_|evp_aead_|oqs_)/.test(q);
  const compact = s => s.replace(/[-_ ]+/g, '');
  const key = compact(q);
  const parts = q.split(/\s+/);
  const matches = [];
  for (const item of Object.values(catalog.items)) {
    const fields = [];
    for (const i of item.identifiers) fields.push(i);
    for (const link of item.components) if (link.value) fields.push(link);
    for (const parent of item.usedBy) for (const link of catalog.items[parent].components) {
      if (link.target === item.id && link.value) fields.push(link);
    }
    if (!ns) {
      for (const value of new Set([item.name, item.displayName, ...item.aliases, ...item.searchTerms])) {
        fields.push({ value });
      }
      // Older catalogues omitted the family name, so a prefix could select SHA-384.
      if (/^sha3-/.test(item.id)) fields.push({ value: 'SHA-3' });
    }
    let best;
    for (const field of fields) {
      const { value, namespace } = field;
      if (ns && ns !== namespace) continue;
      const v = fold(value);
      let score;
      if (q === v) score = 0;
      else if (strict || /^(?:\d+(?:\.|$)|0x)/.test(v)) continue;
      else if (compact(v) === key) score = 1;
      else if (v.startsWith(q)) score = 2;
      else {
        const words = v.split(/[^a-z0-9]+/);
        if (!parts.every(p => words.some(w => w.startsWith(p)))) continue;
        score = 3;
      }
      if (!best || score < best.score) best = { item, score, value, namespace, declared: field.declared };
      if (!score) break;
    }
    if (best) matches.push(best);
  }
  matches.sort((a, b) => a.score - b.score ||
    Number(a.item.dimension === 'libraries') - Number(b.item.dimension === 'libraries'));
  return matches[0]?.score <= 1 ? matches.filter(m => m.score === matches[0].score) : matches;
}
