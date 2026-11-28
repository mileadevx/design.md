import { describe, it, expect } from 'vitest';
import { readdirSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import config from '../../vitest.config';

// P0-01: a test file that exists but is never collected is worse than no test,
// because it reads as coverage. These assertions fail loudly when the include
// set and the filesystem drift apart in either direction.

const ROOT = join(__dirname, '..', '..');
const SKIP_DIRS = new Set(['node_modules', '.next', '.git', 'output', '.designmd-state']);

/** Minimal glob -> RegExp for the `**` and `*` tokens the include set uses. */
function globToRegExp(pattern: string): RegExp {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '*' && pattern[i + 1] === '*') {
      re += '.*';
      i += 1;
      if (pattern[i + 1] === '/') i += 1;
    } else if (ch === '*') {
      re += '[^/]*';
    } else if ('\\^$+.()|{}[]'.includes(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
  }
  return new RegExp(`^${re}$`);
}

function walk(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(join(dir, entry.name), out);
    } else if (entry.isFile() && entry.name.endsWith('.test.ts')) {
      out.push(relative(ROOT, join(dir, entry.name)).split(sep).join('/'));
    }
  }
  return out;
}

const include = config.test?.include ?? [];
const matchers = include.map(globToRegExp);

describe('vitest test discovery (P0-01)', () => {
  it('declares at least the four trust-boundary suites', () => {
    expect(include.length).toBeGreaterThanOrEqual(4);
  });

  it('collects every .test.ts file on disk', () => {
    const orphans = walk(ROOT).filter((f) => !matchers.some((m) => m.test(f)));
    expect(orphans).toEqual([]);
  });

  it('has no include pattern that matches nothing (dead glob)', () => {
    const onDisk = walk(ROOT);
    const dead = include.filter((_, i) => !onDisk.some((f) => matchers[i].test(f)));
    expect(dead).toEqual([]);
  });
});
