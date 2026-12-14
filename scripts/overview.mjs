import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMain } from './cli-files.mjs';
import { buildDataset } from './export-data.mjs';
import { publicDataset } from './export-public.mjs';

const kinds = [
  ['scheme', 'Schemes', 'ml-kem-768'],
  ['configuration', 'Configurations', 'bitcoin-taproot'],
  ['registry_mapping', 'Registry mappings', 'jose-rs256'],
  ['composite', 'Composites', 'bitcoin'],
];
const statuses = [
  ['weak', '#c33f51'],
  ['quantum-vulnerable', '#b56512'],
  ['quantum-safe', '#07816b'],
  ['to-confirm', '#68778d'],
];

function counts(records, field, groups) {
  const totals = new Map(groups.map(([key]) => [key, 0]));
  for (const record of records) {
    const key = record[field];
    if (!totals.has(key)) throw new Error(`Unknown overview ${field}: ${key}`);
    totals.set(key, totals.get(key) + 1);
  }
  return totals;
}

export function overview({ entities, decisions, projections, evidence }) {
  const byKind = counts(entities, 'kind', kinds);
  const byStatus = counts(decisions, 'status', statuses);
  const facts = entities.reduce((sum, entity) => sum + entity.facts.length, 0);
  return [
    {
      file: 'entities.svg',
      title: `${entities.length} entities`,
      rows: kinds.map(([kind, label, id]) => {
        const example = entities.find((entity) => entity.id === id && entity.kind === kind);
        if (!example) throw new Error(`Update overview example for ${kind}: ${id}`);
        return { label, example: example.name, count: byKind.get(kind), color: '#2972c7' };
      }),
      footer: `${evidence.length} evidence records · ${facts} facts`,
    },
    {
      file: 'assessments.svg',
      title: `${decisions.length} direct assessments`,
      rows: statuses.map(([label, color]) => ({ label, count: byStatus.get(label), color })),
      footer: `${projections.length} projection${projections.length === 1 ? '' : 's'} excluded`,
    },
  ];
}

function xml(value) {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

function chart({ title, rows, footer }, description) {
  const height = 94 + rows.length * 43;
  const max = Math.max(1, ...rows.map(({ count }) => count));
  const lines = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="350" height="${height}" viewBox="0 0 350 ${height}" role="img" aria-labelledby="title desc">`,
    `<title id="title">${xml(title)}</title>`,
    `<desc id="desc">${xml(description)}</desc>`,
    '<style>',
    'text { font-family: "Segoe UI", Arial, sans-serif; fill: #162f49; font-weight: 600 }',
    '.panel { fill: #f1f6fb } .track { fill: #d9e4ef } .note { fill: #415c76; font-weight: 400 }',
    '@media (prefers-color-scheme: dark) {',
    '  text { fill: #edf5ff } .panel { fill: #172638 } .track { fill: #32465c } .note { fill: #c0d2e5 }',
    '  .bar { filter: brightness(1.35) }',
    '}',
    '</style>',
    '<rect class="panel" width="100%" height="100%" rx="12"/>',
    `<text x="18" y="34" font-size="22">${xml(title)}</text>`,
  ];
  rows.forEach(({ label, example, color, count }, index) => {
    lines.push(
      `<g transform="translate(18 ${65 + 43 * index})">`,
      `  <text font-size="15">${xml(label)}</text>`,
    );
    if (example) lines.push(`  <text class="note" x="256" text-anchor="end" font-size="14">${xml(example)}</text>`);
    lines.push(
      `  <text x="314" text-anchor="end" font-size="17">${count}</text>`,
      '  <rect class="track" y="9" width="314" height="6" rx="3"/>',
      `  <rect class="bar" y="9" width="${(314 * count / max).toFixed(2)}" height="6" rx="3" fill="${color}"/>`,
      '</g>',
    );
  });
  lines.push(`<text class="note" x="18" y="${height - 17}" font-size="15">${xml(footer)}</text>`, '</svg>');
  return lines.join('\n') + '\n';
}

export function syncOverview(root, dataset, write = false) {
  const files = new Map();
  const images = overview(dataset).map((panel) => {
    const groups = panel.rows.map(({ label, count }) => `${label} ${count}`).join(', ');
    const description = `${groups}. ${panel.footer}.`;
    const path = `docs/assets/${panel.file}`;
    files.set(path, chart(panel, description));
    return `![${panel.title}. ${description}](${path})`;
  });
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  const block = /<!-- overview -->[\s\S]*?<!-- \/overview -->/g;
  if (readme.match(block)?.length !== 1) throw new Error('README.md: expected one overview block');
  files.set('README.md', readme.replace(block, `<!-- overview -->\n${images.join(' ')}\n<!-- /overview -->`));

  if (write) mkdirSync(join(root, 'docs/assets'), { recursive: true });
  const errors = [];
  for (const [file, contents] of files) {
    const path = join(root, file);
    const exists = existsSync(path);
    if (exists && readFileSync(path, 'utf8') === contents) continue;
    if (write) writeFileSync(path, contents);
    else errors.push(`${file}: ${exists ? 'stale' : 'missing'} overview`);
  }
  if (errors.length) throw new Error([...errors, 'Run npm run overview'].join('\n'));
}

if (isMain(import.meta)) {
  const root = fileURLToPath(new URL('../', import.meta.url));
  syncOverview(root, publicDataset(buildDataset()), process.argv[2] === '--write');
}
