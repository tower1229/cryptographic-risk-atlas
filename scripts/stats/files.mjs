import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const generatedMarker = /<!--[ \t]*\/?[ \t]*(overview|stats:[\w-]+?)(?=[\s>]|--|$)/g;

export function replaceBlock(root, path, name, contents) {
  return replaceBlocks(root, path, { [name]: contents });
}

export function replaceBlocks(root, path, replacements) {
  let lines;
  try {
    lines = utf8.decode(readFileSync(join(root, path))).split('\n');
  } catch (error) {
    throw new Error(`${path}: cannot read Markdown (${error.code ?? error.message})`, { cause: error });
  }
  const markers = lines.flatMap((line, index) => [...line.matchAll(generatedMarker)].map((match) => ({ name: match[1], index })));
  const blocks = new Map();
  for (let i = 0; i < markers.length; i += 2) {
    const start = markers[i];
    const end = markers[i + 1];
    if (end?.name !== start.name || lines[start.index] !== `<!-- ${start.name} -->` ||
        lines[end.index] !== `<!-- /${start.name} -->` || blocks.has(start.name)) {
      throw new Error(`${path}: malformed or duplicate ${start.name} block`);
    }
    blocks.set(start.name, [start.index, end.index]);
  }
  for (const name of Object.keys(replacements)) {
    if (!blocks.has(name)) throw new Error(`${path}: missing ${name} block`);
  }
  for (const [name, [first, last]] of [...blocks].reverse()) {
    if (Object.hasOwn(replacements, name)) lines.splice(first + 1, last - first - 1, replacements[name]);
  }
  return lines.join('\n');
}

export function syncGeneratedFiles(root, files, { write, label, command }) {
  const pending = [];
  for (const [file, contents] of files) {
    const path = join(root, file);
    const expected = Buffer.from(contents);
    let current;
    try {
      current = readFileSync(path);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (!current?.equals(expected)) pending.push({ file, path, expected, reason: current ? 'stale' : 'missing' });
  }
  if (!write && pending.length) {
    const errors = pending.map(({ file, reason }) => `${file}: ${reason} ${label}`);
    throw new Error([...errors, `Run ${command}`].join('\n'));
  }
  for (const { path, expected } of pending) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, expected);
  }
  return pending.map(({ file }) => file);
}
