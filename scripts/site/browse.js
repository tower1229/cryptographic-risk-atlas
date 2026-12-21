const form = document.querySelector('form[role="search"]');
if (form) {
  const input = form.querySelector('input');
  const type = form.querySelector('[name="kind"]');
  const topic = form.querySelector('[name="topic"]');
  const rows = [...document.querySelectorAll('[data-search]')];
  const count = document.querySelector('.count');
  function filter() {
    const words = input.value.trim().toLowerCase().split(/\s+/);
    // Keep "FIPS 204" distinct from 2048-bit references. OIDs and other
    // punctuation remain literal, never user-provided regular expressions.
    const matches = words.map(word => {
      if (!/^\d+$/.test(word)) return text => text.includes(word);
      return text => text.split(/\D+/).includes(word);
    });
    let total = 0;
    for (const row of rows) {
      row.hidden = Boolean(type?.value && row.dataset.kind !== type.value) ||
        Boolean(topic?.value && !row.dataset.topics.split(' ').includes(topic.value)) ||
        !matches.every(test => test(row.dataset.search));
      const hint = row.querySelector('[data-crosswalk]');
      if (hint) hint.hidden = matches.every(test => test(row.dataset.native));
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
