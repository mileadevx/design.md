#!/usr/bin/env node
// CycloneDX 1.5 SBOM derived from pnpm-lock.yaml.
//
// Deliberately dependency-free: the tool that inventories the supply chain
// must not itself pull packages in. Parsing is line-oriented against the
// lockfile v9 `packages:` block, whose entry format is stable enough that a
// YAML parser would add risk without adding information.
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TOOL = { vendor: 'design.md', name: 'scripts/sbom.mjs', version: '1.0.0' };

const ENTRY = /^ {2}'(.+)@([^']+)':$/;
const RESOLUTION = /^ {4}resolution: \{integrity: ([a-z0-9]+)-([A-Za-z0-9+/=]+)\}$/;
const ALGORITHMS = { sha1: 'SHA-1', sha256: 'SHA-256', sha512: 'SHA-512' };

function purl(name, version) {
  const scope = name.startsWith('@') && name.includes('/') ? name.slice(0, name.indexOf('/')) : '';
  const base = scope ? name.slice(scope.length + 1) : name;
  const namespace = scope ? `${encodeURIComponent(scope)}/` : '';
  return `pkg:npm/${namespace}${encodeURIComponent(base)}@${encodeURIComponent(version)}`;
}

/** Extracts components from the lockfile's `packages:` block as CycloneDX libraries. */
export function lockPackages(text) {
  const lines = text.split('\n');
  const start = lines.indexOf('packages:');
  if (start < 0) throw new Error('pnpm-lock.yaml is missing a packages: section');

  const components = new Map();
  let current;

  for (let i = start + 1; i < lines.length; i += 1) {
    const line = lines[i];
    // The block ends at the next top-level key (`snapshots:`, or anything else).
    if (/^\S/.test(line)) break;

    const entry = ENTRY.exec(line);
    if (entry) {
      const ref = purl(entry[1], entry[2]);
      current = { type: 'library', 'bom-ref': ref, name: entry[1], version: entry[2], purl: ref, hashes: [] };
      components.set(ref, current);
      continue;
    }

    const resolution = RESOLUTION.exec(line);
    const alg = resolution ? ALGORITHMS[resolution[1]] : undefined;
    if (alg && current) {
      // CycloneDX wants hex; the lockfile stores base64.
      current.hashes.push({ alg, content: Buffer.from(resolution[2], 'base64').toString('hex') });
    }
  }

  return [...components.values()]
    .map(({ hashes, ...component }) => (hashes.length > 0 ? { ...component, hashes } : component))
    .sort((a, b) => (a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name)));
}

export function buildBom(components, { name, version, timestamp = new Date().toISOString(), serial = randomUUID() }) {
  const rootRef = purl(name, version);
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${serial}`,
    version: 1,
    metadata: {
      timestamp,
      tools: [{ ...TOOL }],
      component: { type: 'application', 'bom-ref': rootRef, name, version, purl: rootRef },
    },
    components,
  };
}

function main(argv) {
  const out = argv[2];
  const pkg = JSON.parse(readFileSync(resolve(ROOT, 'package.json'), 'utf8'));
  const components = lockPackages(readFileSync(resolve(ROOT, 'pnpm-lock.yaml'), 'utf8'));
  if (components.length === 0) throw new Error('SBOM would be empty: packages: block parsed to zero components');

  const json = `${JSON.stringify(
    buildBom(components, { name: pkg.name ?? 'design.md', version: pkg.version ?? '0.0.0' }),
    null,
    2,
  )}\n`;

  const destination = out && out !== '-' ? out : 'stdout';
  if (destination === 'stdout') process.stdout.write(json);
  else writeFileSync(out, json);
  process.stderr.write(`sbom: ${components.length} components -> ${destination}\n`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv);
