const wheel = document.querySelector('#wheel');
if (wheel) {
  const matrix = document.querySelector('#matrix');
  const profiles = [...document.querySelectorAll('[data-profile]')];
  const picks = document.querySelectorAll('[data-pick]');
  const modes = document.querySelectorAll('[data-mode]');
  const narrow = matchMedia('(max-width:740px)');
  const original = wheel.getAttribute('viewBox');
  const resize = () => wheel.setAttribute('viewBox', narrow.matches ? '-252 -252 504 504' : original);
  narrow.addEventListener('change', resize);
  resize();

  let selected = 0;
  function choose(index) {
    selected = (index + profiles.length) % profiles.length;
    if (location.protocol !== 'file:' && (location.hash || selected !== 0)) {
      history.replaceState(null, '', '#' + profiles[selected].dataset.profile);
    }
    profiles.forEach((p, i) => {
      p.hidden = i !== selected;
    });
    for (const pick of picks) pick.setAttribute('aria-pressed', String(+pick.dataset.pick === selected));
    document.querySelector('#position').textContent = selected + 1 + ' / ' + profiles.length;
    const row = matrix.querySelector('[aria-pressed=true]');
    if (
      !matrix.hidden &&
      (row.offsetTop < matrix.scrollTop + 48 ||
        row.offsetTop + row.offsetHeight > matrix.scrollTop + matrix.clientHeight)
    ) {
      matrix.scrollTop = row.offsetTop - matrix.clientHeight / 2;
    }
  }
  function mode(radial) {
    wheel.style.display = radial ? '' : 'none';
    matrix.hidden = radial;
    document.querySelector('#guide').hidden = !radial;
    for (const btn of modes) btn.setAttribute('aria-pressed', String((btn.dataset.mode === 'radial') === radial));
    choose(selected);
  }
  for (const btn of modes) btn.onclick = () => mode(btn.dataset.mode === 'radial');
  for (const btn of document.querySelectorAll('[data-step]'))
    btn.onclick = () => choose(selected + Number(btn.dataset.step));
  for (const pick of picks)
    pick.addEventListener('click', () => {
      choose(+pick.dataset.pick);
      if (matchMedia('(max-width:1100px)').matches)
        document.querySelector('aside').scrollIntoView({ block: 'nearest' });
    });
  wheel.addEventListener('keydown', (event) => {
    const item = event.target.closest('[data-pick]');
    if (!item || !['Enter', ' ', 'ArrowLeft', 'ArrowUp', 'ArrowRight', 'ArrowDown'].includes(event.key)) return;
    event.preventDefault();
    const step = ['Enter', ' '].includes(event.key) ? 0 : ['ArrowLeft', 'ArrowUp'].includes(event.key) ? -1 : 1;
    choose(+item.dataset.pick + step);
    wheel.querySelector('[aria-pressed=true]').focus({ preventScroll: true });
  });
  const linked = profiles.findIndex((p) => p.dataset.profile === location.hash.slice(1));
  if (linked >= 0) selected = linked;
  mode(!narrow.matches && profiles.length <= 32);
}
