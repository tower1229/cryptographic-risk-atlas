import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const { values, positionals } = parseArgs({
  options: { snapshot: { type: 'string' } },
  allowPositionals: true,
});
const [example] = positionals;
if (positionals.length !== 1 || !['ml-dsa-44', 'ml-kem-768'].includes(example)) {
  console.error('Usage: node examples/reference-lookup.mjs <ml-dsa-44|ml-kem-768> [--snapshot public.json]');
  process.exit(1);
}

const cli = fileURLToPath(new URL('../scripts/lookup.mjs', import.meta.url));
const snapshot = values.snapshot === undefined ? [] : ['--snapshot', values.snapshot];
const strength = ['--param', 'rbg_strength=' + JSON.stringify({ eq: 192, unit: 'bits' })];

function query(args) {
  const output = execFileSync(process.execPath, [cli, ...snapshot, '--view', 'risk', ...args]);
  console.log(JSON.stringify(JSON.parse(output)));
}

if (example === 'ml-dsa-44') {
  const scope = ['--use', 'digital-signature', '--property', 'signature-unforgeability',
    '--threat', 'An adversary with quantum computing capabilities.', ...strength];
  const pure = ['--param', 'signature_interface=pure-direct'];
  query([...scope, ...pure, '--param', 'keygen_rbg_approved_and_compliant=true', 'ML-DSA-44']);
  query([...scope, ...pure, '--param', 'keygen_rbg_approved_and_compliant=false', 'ML-DSA-44']);
  query([...scope, 'ML-DSA-44']);
} else {
  const scope = ['--use', 'key-establishment', '--property', 'shared-secret-confidentiality'];
  const member = ['--param', 'parameter_set=ML-KEM-768', 'ML-KEM'];
  const complete = [...scope, '--threat', 'An adversary with access to a quantum computer.',
    '--condition', 'Uses the ML-KEM-768 parameter set and operating requirements in FIPS 203. The security assessment depends on cryptographic assumptions including Module-LWE.',
    ...strength];
  query([...complete, '--param', 'k=' + JSON.stringify({ eq: 3, unit: 'count' }), ...member]);
  query([...scope, ...member]);
  query([...complete, '--param', 'k=' + JSON.stringify({ eq: 4, unit: 'count' }), ...member]);
  query([...complete, '--param', 'asset_tag=demo', ...member]);
}
