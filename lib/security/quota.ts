import * as fs from 'node:fs';
import * as path from 'node:path';

// Byte budget for one admitted job, shared with the post-write scan() in
// jobs.ts so both agree. Kept here rather than in jobs.ts because jobs.ts
// depends on this module for registration, so importing back would cycle.
export const MAX_JOB_BYTES = 128 * 1024 * 1024;

// Bytes charged against each admitted job root. Module-local and keyed by
// resolved directory; jobs.ts registers on admission and unregisters on
// release, so this cannot grow without bound in a long-lived server.
const used = new Map<string, number>();

export function registerJobRoot(dir: string): void {
  const root = path.resolve(dir);
  // Idempotent: a second registration must not reset bytes already charged.
  if (!used.has(root)) used.set(root, 0);
}

export function unregisterJobRoot(dir: string): void {
  used.delete(path.resolve(dir));
}

// Longest-prefix match on segment boundaries, so /output/ab does not claim
// /output/abcd. Returns null when the target is outside every admitted job;
// CLI and offline writers run there and keep their plain-write behaviour.
function findRoot(target: string): string | null {
  let best: string | null = null;
  for (const root of used.keys()) {
    if (target === root || target.startsWith(root + path.sep)) {
      if (best === null || root.length > best.length) best = root;
    }
  }
  return best;
}

/**
 * Write one job artifact under a byte budget enforced *before* the flush.
 * jobs.ts previously discovered over-budget jobs only by scanning the finished
 * directory, so a runaway generator could fill the disk before the check ran.
 * Throws 'Artifact budget exceeded', the same message scan() uses, so callers
 * and tests do not need a second failure mode.
 */
export function writeArtifact(target: string, data: string | Buffer | Uint8Array): void {
  const resolved = path.resolve(target);
  const size = typeof data === 'string' ? Buffer.byteLength(data) : data.byteLength;
  const root = findRoot(resolved);
  if (root === null) {
    fs.writeFileSync(resolved, data);
    return;
  }
  const bytes = used.get(root) ?? 0;
  if (bytes + size > MAX_JOB_BYTES) throw new Error('Artifact budget exceeded');
  fs.writeFileSync(resolved, data);
  used.set(root, bytes + size);
}
