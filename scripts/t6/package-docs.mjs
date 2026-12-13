import assert from 'node:assert/strict';
import { posix } from 'node:path';

const inlineLink = /\[([^\]\n]+)\]\(([^\s)]+)(?:[ \t]+"[^"]*")?\)/g;
const reference = /^\[[^\]\n]+\]:[ \t]*(\S+)/gm;
const fencedCode = /(^ {0,3}`{3,}[^\n]*\n[\s\S]*?^ {0,3}`{3,}[ \t]*$)/gm;
const prose = (markdown) => markdown.split(fencedCode).filter((_, index) => index % 2 === 0).join('\n');
const external = (target) => /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target);
const resolveTarget = (source, path) => path ? posix.join(posix.dirname(source), path) : source;

const repositoryOnly = new Set(['package.json', 'data/candidates/', '.github/ISSUE_TEMPLATE/data-correction.md', 'releases/README.md']);

export function renderPackageDoc(path, bytes) {
  const markdown = bytes.toString('utf8').replaceAll('\r\n', '\n');
  return Buffer.from(markdown.split(fencedCode).map((segment, index) => index % 2 ? segment :
    segment.replace(inlineLink, (original, label, target) => {
      if (external(target)) return original;
      const resolved = resolveTarget(path, target.split('#')[0]);
      // The frozen methodology link points at the historical design in a source checkout.
      // The candidate ships a compatibility summary and has no dependency on that revision file.
      if (resolved === 'docs/SCHEMA_0.5.0_REVISION.md') {
        const compatibility = posix.relative(posix.dirname(path), 'docs/SCHEMA.zh-CN.md');
        return `[Schema compatibility](${compatibility})`;
      }
      if (repositoryOnly.has(resolved)) return `${label} (source repository)`;
      return original;
    })).join(''));
}

export function assertRelativeLinks(files) {
  for (const [path, bytes] of files) {
    if (!path.endsWith('.md')) continue;
    const text = prose(bytes.toString('utf8').replaceAll('\r\n', '\n'));
    const targets = [
      ...Array.from(text.matchAll(inlineLink), (match) => match[2]),
      ...Array.from(text.matchAll(reference), (match) => match[1]),
    ];
    for (const target of targets) {
      if (external(target)) continue;
      const [file, anchor] = target.split('#');
      const resolved = resolveTarget(path, file);
      assert.ok(files.has(resolved) || resolved === 'SHA256SUMS', `${path}: unresolved link ${target}`);
      if (anchor) {
        const linked = files.get(resolved);
        const headings = linked && resolved.endsWith('.md') ?
          [...prose(linked.toString('utf8')).matchAll(/^#+ (.+)$/gm)].map(([, title]) =>
            title.trim().toLowerCase().replace(/[^\p{L}\p{N}_ -]/gu, '').replaceAll(' ', '-')) : [];
        assert.ok(headings.includes(decodeURIComponent(anchor)), `${path}: unresolved heading ${target}`);
      }
    }
  }
}
