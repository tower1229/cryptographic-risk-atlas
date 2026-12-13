import { readFileSync } from 'node:fs';
import { readPublic } from './read-public.mjs';

const [, , packagePath, inputPath, ...extra] = process.argv;
try {
  if (process.versions.node.split('.')[0] !== '24' || !packagePath || !inputPath || extra.length) {
    throw new Error('Usage (Node.js 24): node run.mjs public.json input.json');
  }
  const snapshot = JSON.parse(readFileSync(packagePath, 'utf8'));
  const input = JSON.parse(readFileSync(inputPath, 'utf8'));
  process.stdout.write(JSON.stringify(readPublic(snapshot, input), null, 2) + '\n');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
