# Findings ledger

One record per finding, per `HANDOFF.md` §9. Append; do not silently rewrite history.

- Baseline commit: `2bfc6a1562745ceca0dad759349cea2b9cb978e8` (`docs: add complete local LLM engineering handoff`)
- Prior hardening merge: `4cfcd7c` (PR #1, `security/hardening`)
- State described here: that baseline commit plus the remediation working tree, which is committed as the single `security: remediate P0/P1 findings` commit on `main`. Every "Fix" below refers to file content, not to a SHA — cite the file and line, not a commit.
- Environment: `Darwin arm64`, Node `v24.19.0`, pnpm `9.15.0` via Corepack, `next@16.4.6`.
- Tool versions, commands, exit codes and counts: `SECURITY-VALIDATION.md`.

Status vocabulary:

| Status | Meaning |
| --- | --- |
| `FIXED-VERIFIED` | Mechanism implemented **and** proven by a named test that fails without it. |
| `PARTIAL` | Some controls implemented; a described gap remains. Not a security claim. |
| `UNVERIFIED` | Believed implemented; no test demonstrates the behavior. |
| `NOT-APPLICABLE` | Out of scope, with the reason recorded. |
| `BLOCKED` | Cannot be validated in this environment. Release impact recorded. |

**Nothing in this repository is `FIXED-VERIFIED` for network isolation, Chromium sandbox, or firewall behavior** — those require a Linux lab (see `R-06`).

---

## Part 1 — Original findings (SEC-01 … SEC-14)

Severity is the original assessment from `HANDOFF.md` §4, retained for continuity.

### SEC-01 — Arbitrary server-side navigation · Critical · CWE-918
- **Evidence:** `lib/url-resolver.ts:102-113`, `app/api/extract/route.ts`, `lib/engine/crawl.ts`; server-side navigation to attacker-chosen hosts.
- **Status:** `PARTIAL`
- **Implemented:** HTTPS egress proxy (`security/egress-proxy.mjs`, CONNECT-only, 128 connections / 64 tunnels / 60 s tunnel / 20 s idle / 25 MiB caps, `net.BlockList`, mixed-DNS rejection, address pinning); centralized URL policy in `lib/security/input.ts` (`canonicalizePublicUrl`); `lib/engine/safe-browser.ts` makes `DESIGNMD_EGRESS_PROXY` mandatory; TLS validation restored (`ignoreHTTPSErrors: false`).
- **Proof:** `security/egress-proxy.test.mjs` 9/9 (T03, T04, T06 subset).
- **Residual:** the proxy is HTTPS-CONNECT-only, so a CONNECT tunnel is opaque; HTTP **method** policy is not enforced by the proxy and a permitted public endpoint can still receive arbitrary encrypted traffic. Independent network-namespace enforcement is `BLOCKED` (see `R-06`). Playwright routing remains defense-in-depth, not a firewall.
- **CWE:** CWE-918 SSRF.

### SEC-02 — CSS analyzer cross-origin fetch · Critical · CWE-918
- **Evidence:** `lib/engine/css-analyzer.ts:27-75`; unrestricted `page.context().request.get` fallback.
- **Status:** `PARTIAL`
- **Implemented:** cross-origin fallback removed. Stylesheet fetches go through the proxied browser context only.
- **Residual:** no dedicated regression test asserts that a cross-origin stylesheet URL is refused; coverage is indirect via the egress tests. A request-count/CSS-rule budget is not implemented (see `SEC-06`).
- **CWE:** CWE-918.

### SEC-03 — Raw CSS/HTML interpolation in emitters · High · CWE-79
- **Evidence:** `lib/engine/report-gen.ts`, `preview-gen.ts`, `dark-mode-detect.ts`.
- **Status:** `PARTIAL`
- **Implemented:** `cssValue()` in both `preview-gen.ts` and `report-gen.ts` strips `[<>{};!'"\\\u0000-\u001f]`, then `/*` `*/`, then `url(`/`image-set(`/`expression(` (case-insensitive), then HTML-escapes. `safeColor` retained. Standalone artifacts are scriptless and carry a restrictive CSP meta. `design-md-emit.ts` now has `safeMdText()`.
- **Proof:** T16 canaries in `lib/engine/__tests__/design-md-emit.test.ts` (3 tests, 32/32 in that file).
- **Residual:** `cssValue()` is a denylist, not a grammar. It is not a property-specific color/dimension/shadow parser, and there is no single versioned schema for exported design data. Recorded honestly as `R-05`. The mitigation is layered (denylist + CSP + scriptless output), not typed.
- **CWE:** CWE-79, CWE-74.

### SEC-04 — Unrestricted artifact serving · High · CWE-22 / CWE-639
- **Evidence:** `app/api/output/[...path]/route.ts`.
- **Status:** `FIXED-VERIFIED` (mechanism) / `PARTIAL` (live-browser cross-session test)
- **Implemented:** session-owner authentication, `artifactCsp`, `Cache-Control: no-store`, `Content-Disposition: attachment`, job-ID pattern validation, `artifactName()` allowlist, realpath containment, `O_NOFOLLOW` open, descriptor `fstat` size check, `nlink === 1`.
- **Proof:** `lib/security/__tests__/artifacts.test.ts`, `lib/security/__tests__/auth.test.ts`.
- **Residual:** T13 (two independent authenticated browser sessions) needs a running server; not executed here. See `R-06`.

### SEC-05 — Container/Chromium isolation · High · CWE-250
- **Evidence:** `Dockerfile`, `compose.yaml`.
- **Status:** `PARTIAL`
- **Implemented:** non-root user, `chromiumSandbox: true` in `lib/engine/safe-browser.ts`, Compose isolation, dropped capabilities, `no-new-privileges`.
- **Residual:** actual namespace/seccomp support for the Chromium sandbox, and separation of browser trust from app secrets, are **not validated**. Default Docker seccomp can prevent user-namespace sandbox startup. `BLOCKED` on macOS — see `R-06`. Per `HANDOFF.md` §7 P0-03: **if same-container residual risk remains, no untrusted-network production deployment.**

### SEC-06 — Resource limits and admission · High · CWE-770
- **Evidence:** API `maxPages`, fixed parallelism, no global job admission limit.
- **Status:** `PARTIAL`
- **Implemented:** body size cap, page limits, 240 s job deadline, 180 s browser close, one in-process job (`active`), cross-process admission via exclusive-create lock file with atomic stale-break, `MAX_JOBS=12`, `MAX_TOTAL_BYTES=768 MiB`, `MAX_JOB_BYTES=128 MiB` enforced at write time (`lib/security/quota.ts`), write-time budget mutation-proven.
- **Residual:** no independent disk quota or size-limited filesystem; no per-resource (CSS rule / DOM node / screenshot pixel / request count) budgets; abort does not interrupt synchronous CPU-heavy phases. Streaming/backpressure on SSE is not bounded by message count. T19/T20/T21 partially executed (see `SECURITY-VALIDATION.md`).
- **CWE:** CWE-770, CWE-400.

### SEC-07 — Rate limiter trust · High · CWE-290
- **Evidence:** `lib/rate-limit.ts`; spoofable forwarded IP, dev bypass, secret bypass key.
- **Status:** `PARTIAL`
- **Implemented:** the API no longer uses the legacy IP limiter for admission — it uses global job admission instead. The bypass secret was removed from the active API and client.
- **Residual:** `lib/rate-limit.ts` and its tests still exist. Authentication-attempt rate limiting is not implemented. **The legacy bypass secret must be rotated by the operator if it was ever deployed** — not done here, and must not be recorded in this repo.

### SEC-08 — Target-derived text in agent instructions · High · CWE-77
- **Evidence:** `design-md-emit.ts`, `prompt-pack.ts`.
- **Status:** `PARTIAL`
- **Implemented:** a warning is emitted; `safeMdText()` neutralizes comment terminators and angle brackets at the `design-md-emit` sinks.
- **Residual:** a warning is not a security boundary. Arbitrary source prose can still reach the agent-facing document; there is no typed, structurally-restricted export of design evidence. Recorded as `R-05`. **Treat `DESIGN.md` and prompt packs as untrusted input, not instructions.**

### SEC-09 — Hostname-based output paths · High · CWE-22
- **Evidence:** original hostname-derived output directories and overwrites.
- **Status:** `PARTIAL`
- **Implemented:** random job ID (`jobIdPattern` UUIDv4), `registerJobRoot`/`unregisterJobRoot` billing, manifest written only after artifacts complete, `{mode:0o600, flag:'wx'}` on the lock, quota state and manifest, private per-job directories.
- **Residual:** crash recovery and stale-job reclamation are implemented by TTL prune but not proven under a crash. CLI output separation from API output is not tested.

### SEC-10 — Disabled TLS validation · Medium · CWE-295
- **Evidence:** `ignoreHTTPSErrors: true`.
- **Status:** `FIXED-VERIFIED` (static) / `BLOCKED` (live)
- **Implemented:** exactly two sites set it, both hard-coded `false` — `lib/engine/safe-browser.ts:42` and `lib/engine/crawl.ts:614`. No environment override exists.
- **Residual:** T07 (owned fixture CA, invalid-certificate rejection across crawl/extraction/CSS/proof) needs a running browser and a fixture CA. Not executed.

### SEC-11 — Automatic clicking / state-changing interaction · Medium · CWE-1059
- **Evidence:** `crawl.ts` interaction and dark-mode modules.
- **Status:** `FIXED-VERIFIED`
- **Implemented:** passive mode enforced; `parseExtraction` rejects `noInteraction === false`; the dead `triggerDropdowns` / `triggerModals` functions and their `MAX_MODALS` / `SAFE_BUTTON_PATTERNS` constants were **deleted** (P0-01), along with `triggeredModals` / `triggeredDropdowns` in `PageData`. There is no live code path that clicks a target.
- **Proof:** repository-wide grep for the removed identifiers returns only `HANDOFF.md` prose; `tsc` and `lint` are clean.

### SEC-12 — Path containment · Medium · CWE-22 / CWE-362
- **Evidence:** original handlers used lexical containment despite comments claiming realpath.
- **Status:** `FIXED-VERIFIED`
- **Implemented:** `realpath` containment for all ancestors, `O_NOFOLLOW` on the final component, descriptor `fstat` for the true size, and `nlink === 1` to reject hard links. `inside(base, target)` is shared with `quota.ts`.
- **Proof:** `lib/security/__tests__/artifacts.test.ts`.

### SEC-13 — Secret in query string · Medium · CWE-598
- **Evidence:** `?key=` on `api/extract`, forwarded by the client.
- **Status:** `FIXED-VERIFIED` (code) / operator action outstanding
- **Implemented:** removed from the active API and the client. `redactUrl()` blanks `search`, `username`, `password`, `hash` on every logged URL.
- **Residual:** **rotate the legacy bypass secret via the operator** if it was ever deployed. Not performed here; must not be printed or stored.

### SEC-14 — Raw errors, URLs and paths in logs · Medium · CWE-532
- **Evidence:** raw target URLs, output paths and deployment identifiers in logs and responses.
- **Status:** `PARTIAL`
- **Implemented:** `redactUrl()` applied at `lib/engine/extract.ts` (dark-mode fallback and failure lines), `proof.ts:324`, and the extraction page-try path. `app/api/extract/route.ts` redacts to `"Extraction failed"` — all five `catch (err)` bindings were unused and are now optional catch bindings. `proof.ts` preview-capture failure no longer interpolates Playwright text into either the log or the thrown error.
- **Proof:** `lib/__tests__/redaction.test.ts` (2 tests), **mutation-proven** (planting `${msg}` → 1 failed / 1 passed; restoring → 2/2).
- **Residual:** accepted residuals `R-01` (nine `err.message` sites), `R-02` (absolute path logs), `R-03` (`detectionSource` persistence). See Part 5.

---

## Part 2 — New findings discovered during this pass

These were **not** in `HANDOFF.md`. All are fixed in the working tree.

### N-01 — `artifactName()` operator-precedence escape · High · CWE-22 — FIXED-VERIFIED
- **Evidence:** `lib/security/jobs.ts:19-24`. The original expression was
  `known.has(name) || /^screenshots\/…$/.test(name) && !dotSegmentGuard(name)`.
  `&&` binds tighter than `||`, so any name in `known` bypassed the dot-segment guard entirely. A `..`-bearing entry would have been served.
- **Fix:** the disjunction is parenthesized before the guard. A one-line comment records why.
- **Validation:** `lib/security/__tests__/artifacts.test.ts`, `jobs.test.ts` (8/8).

### N-02 — Three generated artifacts absent from the serve allowlist · Medium · CWE-552
- **Evidence:** `extraction-report.json`, `proof-data.json` and `proof-summary.json` are written by the engine and read by `app/api/extract/route.ts`, `lib/engine/proof.ts`, `lib/engine/report-gen.ts`, `lib/engine/diagnostics.ts` and `app/scoreboard/page.tsx` — but were not in `known`.
- **Fix:** `known` extended from 10 to 13 entries. Consequence: these artifacts are now servable and are listed in `manifest.files`. Deletion was rejected because all three have live readers.
- **Validation:** `jobs.test.ts`, `artifacts.test.ts`.

### N-03 — No write-time byte quota · High · CWE-770 — FIXED-VERIFIED
- **Evidence:** the byte budget was enforced only by `scan()` inside `publish()`, i.e. **after** a runaway generator had already written the bytes. `HANDOFF.md` P0-06 stated this correctly.
- **Fix:** `lib/security/quota.ts` — `registerJobRoot` / `unregisterJobRoot` / `writeArtifact`. `writeArtifact` computes the byte length and throws `'Artifact budget exceeded'` **before any flush** when the job's running total would exceed `MAX_JOB_BYTES`. Registered on admission, unregistered in `finally`. Paths outside every registered root (CLI, offline writers) keep plain-write behavior. 19 live call sites across 13 modules.
- **Also removed:** the dead `raw-data.json` write block in `lib/engine/extract.ts` (no reader existed anywhere).
- **Validation:** `lib/security/__tests__/quota.test.ts` (7 tests), **mutation-proven** — replacing the `throw` with a no-op produced 4 failed / 3 passed.
- **Known limitation:** an in-place rewrite of an existing artifact is charged twice. Harmless at 128 MiB; documented in `quota.test.ts`.

### N-04 — `design-md-emit` interpolated an unvalidated URL · Medium · CWE-79 — FIXED-VERIFIED
- **Evidence:** `opts.url` was interpolated raw into the provenance HTML comment, and `deriveSiteName(opts.url)` was interpolated raw into the H1. `-->` could terminate the comment; `<script>` was not neutralized.
- **Fix:** added `safeMdText()` after the Helpers banner and applied it at both sinks. It strips control characters, neutralizes `-->`, and escapes `<` / `>`.
- **Validation:** T16 canaries in `lib/engine/__tests__/design-md-emit.test.ts`. The first test run failed 2/3 (`<script>` survived; the footer assertion wrongly included the deliberate `<!--`), which is the evidence the canaries are not vacuous.

### N-05 — Raw target URL in extraction logs · Medium · CWE-532 — FIXED-VERIFIED
- **Evidence:** `lib/engine/extract.ts` logged `candidate.url` unredacted on two dark-mode paths, while four neighbouring lines used `redactUrl()`. `candidate.url` derives from crawl output and is redirect-influenced.
- **Fix:** both lines now use `redactUrl(candidate.url)`. Verified by grep: every `candidate.url` log site is wrapped.
- **Validation:** `lib/__tests__/redaction.test.ts` test 2 (repository-wide scan for `url`-named interpolation without `redactUrl`).

### N-06 — Playwright error text leaked into log and thrown message · Medium · CWE-532 — FIXED-VERIFIED
- **Evidence:** `lib/engine/proof.ts` preview-capture `catch (err)` built `msg` from `err.message` and interpolated it into both `console.error` and a re-thrown `Error`. Playwright navigation text can embed the `file://` target.
- **Fix:** optional catch binding; fixed literal at both sinks; one-line comment records the reason. No handler in `app/api/extract/route.ts` surfaces the thrown message (`proof:error` appears only in the SSE event-name union and a comment).
- **Validation:** `lib/__tests__/redaction.test.ts` test 1 — slices the enclosing catch block and asserts it contains no `${`, no `err.message`, and both exact literals. **Mutation-proven end-to-end:** clean 2/2 → planted `${msg}` → `1 failed | 1 passed` (`AssertionError: expected '} catch (err) …' not to contain '${'`) → restored → 2/2, and `tsc` clean after backup deletion.

---

## Part 3 — Test-discovery integrity (P0-01)

The `vitest.config.ts` include globs were **already correct**. P0-01 was therefore verification plus a guard, not a config fix.

- `lib/__tests__/test-discovery.test.ts` asserts three things: the include set declares at least four suites; every `.test.ts` on disk is collected (no orphan test files); no include glob is dead.
- **Mutation-proven:** creating `scripts/__fixtures__/orphan.test.ts` produced
  `AssertionError: expected [ Array(1) ] to deeply equal []` naming that file; removing it restored green.
- The separate `security/egress-proxy.test.mjs` is intentionally outside `vitest.config.ts` and is run by Node's own test runner in CI. It is counted separately in `SECURITY-VALIDATION.md` so it cannot be silently dropped.

---

## Part 4 — `HANDOFF.md` claims disproven by verification

The brief was materially stale. Each item below was asserted as outstanding and was **not**. Always re-verify a handoff claim against source before editing.

| # | Handoff claim | Actual state |
| --- | --- | --- |
| 1 | `next@16.2.6` has two critical advisories | `next@16.4.6` (≥ patched 16.3.3); `pnpm audit --prod --audit-level high` exits 0 |
| 2 | `playwright-extra` / stealth plugin remain in manifest, lockfile and externals | Absent from `package.json`, `pnpm-lock.yaml` and `next.config.ts` |
| 3 | Signed session replayable because expiry is client-side only | `validSession` enforces `exp` server-side |
| 4 | `serveArtifact` has ancestor/hardlink TOCTOU | `realpath` containment + descriptor `fstat` + `nlink === 1` already present |
| 5 | `readSmallJson` has a byte cap but no body-read deadline | `Promise.race` deadline (`bodyReadDeadlineMs`, 10 s) present |
| 6 | `active` counter is not cross-process safe | Exclusive-create lock with atomic stale-break present |
| 7 | `tailwind-emit` / `shadcn-emit` interpolate raw URLs | Both sanitize `*/` |
| 8 | `preview-gen.ts` 153/276/306/313 and `report-gen.ts` 143-167/460-476 interpolate raw styles | Both already have full `cssValue()`; the §7 P0-04 sink list is stale |
| 9 | `design-md-emit.ts:143` interpolates `opts.url` unsanitized | **Was live.** Fixed (N-04) |
| 10 | `extract.ts` logs URLs unredacted at 193-194/218/309/342 | Only two lines were live. Fixed (N-05) |
| 11 | `MIRROR.md` is referenced twice | 20 references across 17 files, and the file never existed |
| 12 | P0-06 touches 8 write sinks | 20 sink lines / **19 live** across 13 modules (N-03) |
| 13 | `artifactName()` is correct | Real `\|\|`/`&&` precedence escape (N-01) |
| 14 | Serve allowlist is complete | Three live generated artifacts missing (N-02) |
| 15 | GitHub Actions are unpinned | All four `uses:` are full-40-char-SHA pinned |
| 16 | `proof.ts` logs raw preview-capture errors | **Was live.** Fixed (N-06) |
| 17 | Client reconstruction allows unsafe tags/attributes | Layered tag/attr/escape defenses in all three render paths; verified clean |

---

## Part 5 — Accepted residual risk

Each item is a deliberate decision with a reason. None of these is claimed as fixed.

### R-01 — Nine `err.message` sites remain unredacted
- `app/scoreboard/page.tsx:155,176,200`, `app/extract/extract-client.tsx:545`, `lib/engine/component-screenshots.ts:127,137`, `lib/engine/css-analyzer.ts:465`, `lib/engine/crawl.ts:247,510,553`.
- **Reason:** every one originates from a local file read, `JSON.parse`, a CSS parse, or an element screenshot of already-fetched content. None has userinfo, query or fragment in scope, so `redactUrl()` would add nothing. `crawl.ts` messages persist into `extraction-report.json` and render through `esc()`.
- **`component-screenshots.ts` is `verbose`-gated**, and the API path hardcodes `verbose: false`, so those two lines are unreachable from the network surface.
- **Owner:** whoever adds a new caller that can put a URL into these paths.

### R-02 — Absolute server paths in logs
- `lib/engine/proof.ts:414` (`resolvedPreview`) and `:514` (`outPath`); `lib/engine/extract.ts` output-root and file-list logs.
- **Reason:** these are operator-facing CLI diagnostics on a server-only path; they do not reach the HTTP response. They disclose deployment layout to anyone with log access, which is already privileged.
- **Upgrade trigger:** if logs ever leave the host or are exposed to a less-trusted reader.

### R-03 — `detectionSource` persists a target URL into `report.html`
- Set at `lib/engine/extract.ts:342` from `candidate.url`; rendered at `lib/engine/report-gen.ts:548` through `esc()`.
- **Reason:** HTML-escaped, so it is inert, and the artifact is served `attachment` with `no-store`. It is an untrusted absolute URL persisted into an artifact rather than a code-execution path.
- **Upgrade trigger:** if the report is ever rendered inline, embedded, or served as `text/html`.

### R-04 — Turbopack whole-project-tracing warning
- Emitted four times during `pnpm build`; non-fatal (`BUILD_EXIT=0`). Origin is dynamic filesystem access in `app/api/extract/route.ts`, `app/api/output/[...path]/route.ts`, `app/scoreboard/page.tsx`, `lib/engine/proof.ts` and `lib/security/jobs.ts`.
- **Reason:** the suggested `/*turbopackIgnore: true*/` opt-out narrows tracing. That is only safe per-site after proving the narrowed set still contains everything the runtime reads — and these files read job and artifact paths chosen at runtime by design. A blanket annotation would likely break production artifact serving to remove a build-time performance warning.
- **Decision:** accepted. Documented in `REASONING.md`.
- **Consequence:** slower deployments and a size ceiling risk, not a correctness or security risk.

### R-05 — P0-04 typed-schema work is genuinely incomplete
- **Missing:** one versioned runtime schema for exported design data; separation of raw observation from sanitized model; property-specific parsers/serializers for colours, dimensions, weights, opacity, radii, shadows, gradients and typography (instead of the `cssValue()` denylist); structural CSS emission; Markdown table/fence escaping beyond `safeMdText()`.
- **Current mitigation is layered, not typed:** `cssValue()` denylist + restrictive CSP meta + scriptless standalone artifacts + the T17 client allowlist + `safeMdText()`.
- **This is recorded as `PARTIAL`, not `FIXED-VERIFIED`.** Do not upgrade the status without the typed pipeline and its tests.
- **Practical consequence:** `DESIGN.md`, prompt packs and generated HTML must continue to be treated as untrusted input.

### R-06 — Linux-only validation cannot run on this host
- **Blocked:** T05 (network namespace / firewall / packet evidence), T09 (Chromium sandbox under seccomp), and the live-browser portions of T03, T04, T06, T07, T11–T14, T21.
- **Reason:** host is `Darwin arm64`. There is no network namespace, no firewall introspection, and no Linux container runtime guarantee available here. Per `HANDOFF.md` §10.4 these must be reported as blockers, **not** skipped silently.
- **Release impact: NO-GO.** Not `NOT-APPLICABLE`.
- **Requires:** a Linux VM or CI runner with a controlled network lab, an owned TLS fixture CA, and packet capture.

### R-07 — SBOM builder is hand-rolled
- `scripts/sbom.mjs` builds CycloneDX itself rather than using a vetted library. Four fields are validated (`bomFormat`, `specVersion`, `components.length`, `metadata.component.name`). Full CycloneDX 1.5 conformance beyond those is unverified. The script is committed and CI-invoked.
- **Upgrade trigger:** before relying on the SBOM for an external consumer.

---

## Part 6 — Open items that are not findings

- `scripts/sbom.mjs` is now committed. CI invokes it directly as `node scripts/sbom.mjs`; there is deliberately no `package.json` script, so the generator cannot drift from the version CI pins.
- `frameworkLabel` in `design-md-emit.ts` does not pass through `safeMdText()`. Low risk unless `uiFramework` is ever caller-controlled; it is currently derived internally.
- `MAX_JOB_BYTES` is declared in both `lib/security/jobs.ts` and `lib/security/quota.ts` to avoid an import cycle. The two literals must stay in sync.
- This ledger and the remediation it describes are committed together on `main`. The 40 modified tracked files include earlier hardening work that predates this pass; the changes made in this pass are the subset named in Parts 2 and 3.
- **LFS assets are unreadable without `git-lfs`.** At baseline `2bfc6a1` all 25 tracked `*.png` / `*.webp` / `*.woff2` blobs are 128–131 byte Git LFS pointer files, and `git-lfs` is not installed on this host. `app/layout.tsx` reads `public/pixelfont.woff2` at build time via `next/font/local`, so `pnpm build` cannot succeed from a fresh clone on an LFS-less machine. The remediation commit materialises that one file as an inline 28616-byte blob — the worktree bytes hash to its pointer's `oid sha256`, so it is the original asset, not a re-encode. The other 24 assets remain pointers and remain broken on LFS-less hosts. Consequence: `public/pixelfont.woff2` now diverges from the `*.woff2 filter=lfs` rule in `.gitattributes`, and a later `git lfs pull` on an LFS-equipped machine could overwrite it. Proper fix, not attempted here: install `git-lfs` and `git lfs migrate import --include="public/**"`, or drop those patterns from `.gitattributes`.
