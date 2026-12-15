import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { isMain, jsonBytes } from '../cli-files.mjs';
import { buildDataset } from '../export-data.mjs';
import { publicDataset } from '../export-public.mjs';
import { overviewFiles } from '../overview.mjs';
import { computeStats } from './compute.mjs';
import { replaceBlock, replaceBlocks, syncGeneratedFiles } from './files.mjs';
import { hqcMarkdown, ir8547Markdown, referenceSamplesMarkdown, table8Markdown } from './standards-markdown.mjs';

function formatPercentage({ percentage }) {
  return percentage === null ? 'N/A' : `${percentage.toFixed(1)}%`;
}

function catalogueMarkdown(coverage) {
  const { source, denominator, counts, recorded, cataloguePresence, definiteAssessmentCoverage, missingFamilies } = coverage;
  return [
    `The [CycloneDX cryptography catalogue](${source.registryUrl}) snapshot dated ${source.lastUpdated.slice(0, 10)} contains ${denominator} families.`,
    '',
    '| Classification | Families |',
    '| --- | ---: |',
    `| At least one definite assessment | ${counts.explicit} |`,
    `| Only \`to-confirm\` assessments | ${counts.pending} |`,
    `| Facts only | ${counts.facts} |`,
    `| Missing | ${counts.missing} |`,
    '',
    `Catalogue presence is ${recorded}/${denominator} (${formatPercentage(cataloguePresence)}). ` +
      `Definite assessment coverage is ${counts.explicit}/${denominator} (${formatPercentage(definiteAssessmentCoverage)}).`,
    '',
    missingFamilies.length ? `The missing families are ${missingFamilies.map(({ name }) => name).join(', ')}.` : 'No families are missing.',
  ].join('\n');
}

function querySamplesMarkdown(stats) {
  const { identityLookups, standardParameterSets, consumerScenarios } = stats.validation.queryScenarios;
  return `The fixtures exercise ${stats.coverage.cyclonedx.denominator} CycloneDX families, ${identityLookups.cases} identity lookups, ` +
    `${standardParameterSets.cases} standard parameter sets, and ${consumerScenarios.cases} consumer scenarios. ` +
    `The independent reader comparison exercises ${stats.validation.readerComparison.cases} cases.`;
}

function renderFiles(root, snapshot, stats) {
  const { cyclonedx, standards } = stats.coverage;
  const ir8547 = standards['nist-ir-8547'];
  return new Map([
    ['stats.json', jsonBytes(stats)],
    ...overviewFiles(root, snapshot, stats.database, stats.coverage),
    ['docs/COVERAGE.md', replaceBlocks(root, 'docs/COVERAGE.md', {
      'stats:cyclonedx': catalogueMarkdown(cyclonedx),
      'stats:ir8547': ir8547Markdown(ir8547),
      'stats:ir8547-hash-gaps': table8Markdown(ir8547.groups.find(({ id }) => id === 'table-8')),
      'stats:hqc': hqcMarkdown(snapshot),
      'stats:reference-samples': referenceSamplesMarkdown(standards),
    })],
    ['docs/DATA_CONTRACT.md', replaceBlock(root, 'docs/DATA_CONTRACT.md', 'stats:member-selection',
      `The current regression sample exercises member selection for ${stats.validation.queryScenarios.standardParameterSets.cases} published standard parameter sets.`)],
    ['tests/query-contract/README.md', replaceBlock(root, 'tests/query-contract/README.md', 'stats:query-samples', querySamplesMarkdown(stats))],
  ]);
}

export function syncStats(root, { snapshot = publicDataset(buildDataset(root)), write = false } = {}) {
  const stats = computeStats(snapshot);
  let files;
  try {
    files = renderFiles(root, snapshot, stats);
  } catch (error) {
    throw new Error(`${error.message}\nRestore the Markdown file and its markers, then run npm run stats.`, { cause: error });
  }
  const updated = syncGeneratedFiles(root, files, { write, label: 'statistics output', command: 'npm run stats' });
  console.log(updated.length ? `Updated ${updated.join(', ')}.` : 'Statistics files are up to date.');
  return files;
}

if (isMain(import.meta)) {
  try {
    const { values } = parseArgs({ options: { write: { type: 'boolean' } } });
    syncStats(fileURLToPath(new URL('../..', import.meta.url)), { write: values.write });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
