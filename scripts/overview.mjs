import { fileURLToPath } from 'node:url';
import { isMain } from './cli-files.mjs';
import { buildDataset } from './export-data.mjs';
import { publicDataset } from './export-public.mjs';
import { databaseStats } from './stats/database.mjs';
import { replaceBlock, syncGeneratedFiles } from './stats/files.mjs';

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

export function overview(dataset, stats = databaseStats(dataset)) {
  const { entities } = dataset;
  const { entities: entityCounts, evidenceRecords, facts, directAssessments, projections } = stats;
  return [
    {
      file: 'entities.svg',
      title: `${entityCounts.total} entities`,
      rows: kinds.map(([kind, label, id]) => {
        const example = entities.find((entity) => entity.id === id && entity.kind === kind);
        if (!example) throw new Error(`Update overview example for ${kind}: ${id}`);
        return { label, example: example.name, count: entityCounts.byKind[kind], color: '#2972c7' };
      }),
      footer: `${evidenceRecords} evidence records · ${facts} facts`,
    },
    {
      file: 'assessments.svg',
      title: `${directAssessments.total} direct assessments`,
      rows: statuses.map(([label, color]) => ({ label, count: directAssessments.byStatus[label], color })),
      footer: `${projections} projection${projections === 1 ? '' : 's'} excluded`,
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

function coverageTable({ cyclonedx, standards }) {
  const row = (label, { numerator, denominator, percentage }) =>
    `| ${label} | ${numerator}/${denominator} | ${percentage === null ? 'N/A' : percentage.toFixed(1) + '%'} |`;
  return [
    '| Reference and measure | Covered | Share |',
    '| --- | ---: | ---: |',
    row('CycloneDX families recorded', cyclonedx.cataloguePresence),
    row('CycloneDX families with a definite assessment', cyclonedx.definiteAssessmentCoverage),
    row('NIST IR 8547 Tables 2–8 members with reviewed facts', standards['nist-ir-8547'].coverage),
  ].join('\n');
}

export function overviewFiles(root, dataset, stats, coverage) {
  const files = new Map();
  const images = overview(dataset, stats).map((panel) => {
    const groups = panel.rows.map(({ label, count }) => `${label} ${count}`).join(', ');
    const description = `${groups}. ${panel.footer}.`;
    const path = `docs/assets/${panel.file}`;
    files.set(path, chart(panel, description));
    return `![${panel.title}. ${description}](${path})`;
  });
  const body = coverage ? [coverageTable(coverage), images.join(' ')].join('\n\n') : images.join(' ');
  files.set('README.md', replaceBlock(root, 'README.md', 'overview', body));
  return files;
}

export function syncOverview(root, dataset, write = false, coverage) {
  const files = overviewFiles(root, dataset, databaseStats(dataset), coverage);
  syncGeneratedFiles(root, files, { write, label: 'overview', command: 'npm run overview' });
}

if (isMain(import.meta)) {
  const root = fileURLToPath(new URL('../', import.meta.url));
  try {
    const { computeStats } = await import('./stats/compute.mjs');
    const snapshot = publicDataset(buildDataset(root));
    syncOverview(root, snapshot, process.argv[2] === '--write', computeStats(snapshot).coverage);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
