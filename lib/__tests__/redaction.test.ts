import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

// T22 guards the *sinks*, not the helpers: redactUrl() has its own unit tests.
// A source-level assertion is the only practical way to cover paths that need
// a live Playwright browser to reach.
const root = process.cwd();
const read = (p: string) => fs.readFileSync(path.join(root, p), 'utf8');

describe('T22 redaction invariants', () => {
  it('proof.ts preview-capture failure path interpolates nothing', () => {
    const src = read('lib/engine/proof.ts');
    const anchor = src.indexOf('Preview capture failed');
    expect(anchor).toBeGreaterThan(-1);
    const catchAt = src.lastIndexOf('} catch', anchor);
    expect(catchAt).toBeGreaterThan(-1);
    const block = src.slice(catchAt, src.indexOf('\n  }', anchor));
    // Playwright's error text can echo the file:// target, so it must not reach
    // either the server log or the thrown message.
    expect(block).not.toContain('${');
    expect(block).not.toContain('err.message');
    expect(block).toContain("console.error('  Preview capture failed')");
    expect(block).toContain("throw new Error('Preview capture failed')");
  });

  it('logged or thrown URLs pass through redactUrl', () => {
    const bad: string[] = [];
    for (const file of ['lib/engine/proof.ts', 'lib/engine/extract.ts', 'lib/engine/crawl.ts']) {
      read(file)
        .split('\n')
        .forEach((line, i) => {
          if (!/console\.|throw new Error/.test(line)) return;
          const hit = line.match(/\$\{([^}]*\burl\b[^}]*)\}/i);
          if (hit && !hit[1].includes('redactUrl(')) bad.push(`${file}:${i + 1}: ${line.trim()}`);
        });
    }
    expect(bad).toEqual([]);
  });
});
