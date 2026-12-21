const form = document.querySelector('form[role="search"]');
if (form) {
  const input = form.querySelector('input');
  const type = form.querySelector('[name="kind"]');
  const topic = form.querySelector('[name="topic"]');
  const rows = [...document.querySelectorAll('[data-search]')];
  const count = document.querySelector('.count');
  function filter() {
    const raw = input.value.trim().toLowerCase().replace(/\s*,\s*/g, ',');
    const words = raw.split(/\s+/);
    const catalogue = rows[0]?.dataset.native !== undefined;
    const field = catalogue && !/^https?:\/\//.test(raw) && (
      /^([a-z][a-z0-9.-]*)\s*:\s*(.+)$/.exec(raw) ||
      /^((?:[a-z]+\.)+[a-z][a-z0-9.-]*|oid)\s+(.+)$/.exec(raw)
    );
    const key = encodeURIComponent(field ? (field[1] === 'oid' ? 'asn1.oid' : field[1]) + ':' + field[2] : raw);
    const includes = keys => keys?.split(' ').includes(key);
    // An unqualified field value can also be a complete name (e.g. RSA).
    // A qualified query can only match a field, never a display label.
    const exact = field || (catalogue && key && rows.some(row => includes(row.dataset.keys) || includes(row.dataset.adapter)));
    // Keep "FIPS 204" distinct from 2048-bit references. OIDs and other
    // punctuation remain literal, never user-provided regular expressions.
    const matches = words.map(word => {
      if (catalogue) {
        if (!word) return () => true;
        // A number embedded in an OID or curve name is not a group code.
        if (/^(?:\d+(?:\.|$)|0x|ckm_)/.test(word)) return text => text.split(' ').includes(word);
        // Match the start of a name or word. Do not find ES256 in AES256,
        // or let a numeric suffix expand SHA-3 to SHA-384.
        return text => {
          for (let start = text.indexOf(word); start >= 0; start = text.indexOf(word, start + 1)) {
            if (start && /[a-z0-9]/.test(text[start - 1])) continue;
            if (/\d$/.test(word) && /\d/.test(text[start + word.length])) continue;
            return true;
          }
          return false;
        };
      }
      if (!/^\d+$/.test(word)) return text => text.includes(word);
      return text => text.split(/\D+/).includes(word);
    });
    let total = 0;
    for (const row of rows) {
      const native = catalogue && (
        (!field && includes(row.dataset.names)) ||
        (exact ? includes(row.dataset.keys) : matches.every(test => test(row.dataset.native)))
      );
      const hit = native || (exact ? includes(row.dataset.adapter) : matches.every(test => test(row.dataset.search)));
      row.hidden = Boolean(type?.value && row.dataset.kind !== type.value) ||
        Boolean(topic?.value && !row.dataset.topics.split(' ').includes(topic.value)) ||
        !hit;
      const hint = row.querySelector('[data-crosswalk]');
      if (hint) hint.hidden = Boolean(native);
      if (!row.hidden) total++;
    }
    count.textContent = total ? total + (total === 1 ? ' record' : ' records') : 'No matches. Try fewer terms or reset the filters.';
  }
  form.addEventListener('input', filter);
  form.addEventListener('submit', event => event.preventDefault());
  form.addEventListener('reset', () => setTimeout(filter, 0));
  window.addEventListener('pageshow', filter);
}

const pair = document.querySelector('form.pair');
if (pair) {
  const [left, right] = pair.querySelectorAll('select');
  const results = document.getElementById('results');
  function render() {
    const query = new URLSearchParams(location.hash.slice(1) || location.search);
    left.value = query.get('left');
    if (!left.value) left.value = 'ml-dsa-44';
    if (!left.value) left.selectedIndex = 0;
    right.value = query.get('right');
    if (!right.value || right.value === left.value) right.value = left.value === 'ml-dsa-65' ? 'ml-dsa-44' : 'ml-dsa-65';
    if (!right.value) right.selectedIndex = left.selectedIndex === 0 ? 1 : 0;
    for (const [select, other] of [[left, right], [right, left]]) {
      for (const option of select.options) option.disabled = option.value === other.value;
    }
    results.replaceChildren(...[left, right].map(select =>
      document.getElementById(select.value).content.cloneNode(true)));
  }
  pair.addEventListener('change', () => { location.hash = new URLSearchParams(new FormData(pair)).toString(); });
  window.addEventListener('hashchange', render);
  render();
}
