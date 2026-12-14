import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

export const isMain = (meta) => meta.main ?? (process.argv[1] && meta.url === pathToFileURL(process.argv[1]).href);
export const jsonBytes = (value) => Buffer.from(JSON.stringify(value, null, 2) + '\n');

export function writeNewFile(path, bytes) {
  let file;
  try {
    file = openSync(path, 'wx');
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    throw new Error(`Output already exists: ${path}`, { cause: error });
  }

  try {
    try {
      writeFileSync(file, bytes);
    } finally {
      closeSync(file);
    }
  } catch (error) {
    rmSync(path, { force: true });
    throw error;
  }
}

export function writeOutput(bytes, path) {
  if (path === undefined) process.stdout.write(bytes);
  else writeNewFile(path, bytes);
}

export function exportJson(build) {
  try {
    const { values } = parseArgs({ options: { output: { type: 'string' } } });
    writeOutput(jsonBytes(build()), values.output);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

export const removeTemporaryDirectory = (directory) => rmSync(directory, {
  recursive: true, force: true, maxRetries: 3,
});

export function withTemporaryDirectory(prefix, run) {
  const directory = mkdtempSync(prefix);
  try {
    return run(directory);
  } finally {
    removeTemporaryDirectory(directory);
  }
}
