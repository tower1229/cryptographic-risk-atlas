const score = ({ coverage: { numerator, denominator, percentage } }) =>
  `${numerator}/${denominator} (${percentage.toFixed(1)}%)`;
const gaps = ({ members }) => members.filter(({ status }) => status !== 'covered');
const gapCounts = ({ counts }) => `${counts.partial} partial, ${counts.missing} missing`;

function locator(label, url) {
  return url ? `[${label}](${url})` : label;
}

function gapList(group) {
  return gaps(group).map(({ name, status }) => `${name} (${status})`).join(', ');
}

function groupNotes(group, { listGaps = true } = {}) {
  return group.notes + (listGaps && gaps(group).length ? ` Gaps include ${gapList(group)}.` : '');
}

export function ir8547Markdown(coverage) {
  const rows = coverage.groups.map((group) =>
    `| ${locator(group.name, group.url)} | ${score(group)} | ${gapCounts(group)} | ${groupNotes(group, { listGaps: group.id !== 'table-8' })} |`);
  return [
    `The catalogue counts ${coverage.denominator} members in the [${coverage.source.version} PDF](${coverage.source.url}). ` +
      `Reviewed fact coverage is ${score(coverage)}, with ${gapCounts(coverage)}.`,
    '',
    '| Source locator | Reviewed coverage | Gaps | Scope |',
    '| --- | ---: | --- | --- |',
    ...rows,
  ].join('\n');
}

function strength({ classical_strength, nist_security_category }) {
  const bound = ({ eq, lt }) => eq ?? `<${lt}`;
  return `${bound(classical_strength)} / ${bound(nist_security_category)}`;
}

export function table8Markdown(group) {
  const covered = group.members.filter(({ status }) => status === 'covered');
  const rows = gaps(group);
  const intro = covered.length ? `Covered variants are ${covered.map(({ name }) => name).join(', ')}.` : 'No variants are fully covered.';
  if (!rows.length) return intro + '\n\nThere are no Table 8 gaps.';
  return [
    intro,
    '',
    `${rows.length} Table 8 ${rows.length === 1 ? 'gap remains' : 'gaps remain'} for review. Each pair gives classical bits / NIST category. ` +
      'A status note counts reviewed to-confirm decisions for the row. They do not count as coverage.',
    '',
    '| Variant and source row | Status | Collision | Preimage | Source premise |',
    '| --- | --- | --- | --- | --- |',
    ...rows.map(({ name, url, status, unresolved = [], sourceStrengths, premise }) =>
      `| ${locator(name, url)} | ${status}${unresolved.length ? `; ${unresolved.length} to-confirm` : ''} | ` +
      `${strength(sourceStrengths['collision-resistance'])} | ` +
      `${strength(sourceStrengths['preimage-resistance'])} | ${premise} |`),
  ].join('\n');
}

export function referenceSamplesMarkdown(standards) {
  const rows = Object.entries(standards).filter(([id]) => id !== 'nist-ir-8547').flatMap(([, catalog]) => {
    const source = locator(catalog.source.name, catalog.source.url);
    return catalog.groups.map((group) => {
      const label = group.url ? `${source} · ${locator(group.name, group.url)}` : `${source} · ${group.name}`;
      return `| ${label} | ${score(group)} | ${gapCounts(group)} | ${groupNotes(group)} |`;
    });
  });
  return [
    '| Source and scope | Reviewed coverage | Gaps | Definition and limits |',
    '| --- | ---: | --- | --- |',
    ...rows,
  ].join('\n');
}

export function hqcMarkdown(snapshot) {
  const count = snapshot.decisions.filter(({ scope }) => scope.entity === 'hqc').length;
  return `HQC falls outside the Tables 2–8 denominator. The reviewed \`hqc\` record covers selection as an alternate KEM and submitted parameters. ` +
    `The public dataset contains ${count} direct risk decision${count === 1 ? '' : 's'} for HQC. ` +
    '[IR 8547 §2.1.2](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=11) · ' +
    '[NIST IR 8545 selection report](https://csrc.nist.gov/pubs/ir/8545/final)';
}
