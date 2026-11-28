# Security validation record

Baseline and after-state for the hardening pass. Per `HANDOFF.md` §9: record commands, exit codes, test counts, versions and unresolved items. Detailed raw evidence stays outside the repository.

Append a new dated block per validation run. Do not overwrite prior numbers.

---

## Record 1 — 2026-11-27T14:48:38Z

### Subject

| Field | Value |
| --- | --- |
| Baseline commit | `2bfc6a1562745ceca0dad759349cea2b9cb978e8` |
| Prior hardening merge | `4cfcd7c` — PR #1, branch `security/hardening` |
| Subject content | 40 modified tracked files, `+1382 / −1375`, plus the new paths listed below; committed on `main` as `security: remediate P0/P1 findings` |
| Host | `Darwin arm64` (macOS) |
| Node | `v24.19.0` |
| pnpm | `9.15.0` via `corepack pnpm` |
| Next.js | `16.4.6` |

**Reproduction note:** every result below was measured against the working tree that is now committed, and no measured content changed between measurement and commit beyond this ledger's own prose. Reproduce by checking out that commit.

### Gates

All eight gates were run separately, with no `|| true` and no suppression. Exit codes were captured after the pipe where output was truncated (`${PIPESTATUS[0]}`), so a pipe into `tail` cannot mask a failure.

| # | Gate | Command | Exit | Observed |
| --- | --- | --- | --- | --- |
| 1 | Frozen install | `corepack pnpm install --frozen-lockfile --ignore-scripts` | 0 | Lockfile satisfied; no lifecycle scripts executed |
| 2 | Typecheck | `corepack pnpm exec tsc --noEmit -p tsconfig.json` | 0 | `strict: true`, no diagnostics |
| 3 | Lint | `corepack pnpm lint` | 0 | **zero warnings** (baseline was 8; 6 after P0-01; 0 after the dead-binding removal) |
| 4 | Unit + security suite | `corepack pnpm test` | 0 | **26 files / 647 tests passed**, vitest 5.1.2. Duration is host-load dependent and not a control: an idle host reports ~1.2–1.3 s (five runs), a loaded one ~7.6–9.2 s (seven runs). Compare counts and exit code, never duration. |
| 5 | Egress proxy suite | `node --test security/egress-proxy.test.mjs` | 0 | **9 / 9 pass**, 0 fail, 0 skipped, 89.23 ms |
| 6 | Production advisory scan | `corepack pnpm audit --prod --audit-level high` | 0 | `No known vulnerabilities found` |
| 7 | Production build | `corepack pnpm build` | 0 | Route table emitted; 4 non-fatal Turbopack tracing warnings (see `R-04`) |
| 8 | SBOM | `node scripts/sbom.mjs /tmp/designmd-sbom.json` | 0 | 208 components; `bomFormat: CycloneDX`, `specVersion: 1.5`, `metadata.component.name: design.md` |

Gates 4 and 5 are counted separately because `security/egress-proxy.test.mjs` is intentionally outside `vitest.config.ts` and runs under Node's own test runner. Keeping both totals prevents the proxy suite from being silently dropped.

A benign `DEP0169 url.parse()` `DeprecationWarning` appears during pnpm runs. It does not affect any exit code.

### Test count derivation

`647` is not an arbitrary number. The delta was tracked as suites were added:

| Stage | Files | Tests |
| --- | --- | --- |
| Baseline | 23 | 632 |
| + `design-md-emit` T16 canaries | 23 | 635 |
| + `test-discovery.test.ts` | 24 | 638 |
| + `quota.test.ts` | 25 | 645 |
| + `redaction.test.ts` | 26 | 647 |

`lib/__tests__/test-discovery.test.ts` independently asserts that every `.test.ts` on disk is collected by the configured include globs, so an orphaned suite now fails the build rather than disappearing.

### Guard mutation proofs

A guard test that has never failed is not evidence. Each of the three new guards was proven by planting the violation it exists to catch, observing a failure, restoring, and re-confirming green.

| Guard | Mutation planted | Observed | Restored |
| --- | --- | --- | --- |
| `test-discovery.test.ts` | `scripts/__fixtures__/orphan.test.ts` created | `AssertionError: expected [ Array(1) ] to deeply equal []`, naming the file; 1 failed / 2 passed | Fixture removed; 3/3 green |
| `quota.test.ts` | `throw new Error('Artifact budget exceeded')` replaced with a no-op | 4 failed / 3 passed; visible `expected [Function] to throw an error` | Restored; 7/7 green |
| `redaction.test.ts` | `proof.ts` preview-capture block reverted to `catch (err)` + `${msg}` at both sinks | `REDACT_MUT_EXIT=1`; `AssertionError: expected '} catch (err) {\n    const msg = err …' not to contain '${'` at `redaction.test.ts:21:23`; 1 failed / 1 passed | Restored; 2/2 green; `${msg}` count 0; `tsc` clean; backup deleted |

The redaction mutation proof is the strongest of the three because it exercises the full cycle **clean → mutate → red → restore → green** and confirms that the second test in the file stayed green while the first failed, proving the two assertions are independent.

### Coverage boundaries

Stated plainly so no reader over-reads this record:

- **Not executed:** anything requiring a Linux network namespace, a Linux container runtime with seccomp introspection, packet capture, or a live authenticated browser pair against a running server. That is T05 and T09 in full, plus the live-browser portions of T03, T04, T06, T07, T11–T14 and T21.
- **Reason:** host is macOS. Per `HANDOFF.md` §10.4 these are blockers, and the release state remains **NO-GO**.
- **No container boot** was performed. Only the Next.js production build.
- **No clean-clone test** was performed. `node_modules/` was already populated, so the frozen install was a fast no-op rather than a from-scratch resolution.
- **Git LFS:** `public/pixelfont.woff2` was a 130-byte LFS pointer in the working copy and was restored to its 28616-byte object (SHA-256 verified against the pointer `oid`). This is an environment artifact of an unfetched LFS checkout, not a repository defect; `ci.yml` already sets `lfs: true`.

### Handoff freshness

`HANDOFF.md` was audited claim-by-claim. **Seventeen** statements were disproven against source — see `FINDINGS.md` Part 4. Two of them (`design-md-emit` unvalidated URL, `proof.ts` raw preview error) described real live defects and were fixed; the rest were already remediated and would have caused unnecessary rewrites if trusted.

### Verification commands for a re-run

```bash
corepack pnpm install --frozen-lockfile --ignore-scripts
corepack pnpm exec tsc --noEmit -p tsconfig.json
corepack pnpm lint
corepack pnpm test
node --test security/egress-proxy.test.mjs
corepack pnpm audit --prod --audit-level high
corepack pnpm build
node scripts/sbom.mjs /tmp/designmd-sbom.json
git diff --check
```

Capture each exit code immediately. Never chain a failure-swallowing `|| true`, and always read `${PIPESTATUS[0]}` when piping output.

### Release state

**NO-GO.** Gates 1–8 are green, but `HANDOFF.md` §10.4 requires independent network, Chromium sandbox and worker-identity validation with controlled fixtures. Those cannot run on this host (`R-06`). The release criteria are not satisfied, and no claim of end-to-end security is made.
